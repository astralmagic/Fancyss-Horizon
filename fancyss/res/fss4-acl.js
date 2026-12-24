/* Fancyss Horizon 4.0 read-only ACL normalizer pure model and adapter (Issue #108 PR 1).
 * Pure model: computeAclNormalizeModel(data) where data is acl.normalize request data.
 * Strict envelope: makeRequest(data), computeAclNormalizeEnvelope(dataOrRequest), validateResponse().
 * Local/remote preview: createAclAdapter({capabilities, send}).previewLocal(data) / .normalize(data).
 * Items expose raw/effective/source/notEnteredReason and evidence (predicted|unknown).
 */
(function(root, factory) {
	if (typeof module === 'object' && module.exports) {
		module.exports = factory(require('./fss4-txn.js'));
	} else {
		root.Fss4Acl = factory(root.Fss4Txn);
	}
}(typeof globalThis !== 'undefined' ? globalThis : this, function(Txn) {
	'use strict';

	if (!Txn) throw new Error('Fss4Acl requires Fss4Txn');

	var METHOD = 'acl.normalize';
	var ACL_FIELDS = ['match', 'ip', 'mac', 'name', 'mode', 'port', 'udp', 'quic'];
	var ROW_MODES = ['0', '1', '2', '3', '5', '7'];
	var MAIN_MODES = [0, 1, 2, 3, 5, 6, 7];
	var ENVELOPE_KEYS = ['v', 'method', 'kind', 'data'];
	var FAULT_KEYS = ['code', 'path', 'retry', 'writes', 'requestId', 'expected', 'observed'];
	var DATA_KEYS = ['snapshotId', 'epoch', 'schema', 'view', 'kv', 'rows', 'rowOrder', 'defaults', 'mainMode', 'capabilities', 'entry6', 'dnsHijack', 'neighbors', 'probes', 'previewTargets', 'draft'];
	var ROW_KEYS = ['index', 'id', 'match', 'ip', 'mac', 'name', 'mode', 'port', 'udp', 'quic'];
	var DEFAULTS_KEYS = ['mode', 'format', 'udp', 'quic', 'ports', 'udpAll', 'blockQuic'];
	var CAP_KEYS = ['udp', 'ext', 'mangle'];
	var PROBE_KEYS = ['id', 'entry', 'source4', 'source6', 'mac', 'transport', 'port', 'domain', 'address', 'dnsSource', 'serviceMatched'];
	var EPOCH_KEYS = ['bootId', 'wanEpoch', 'runEpoch', 'savedRevision', 'loadedRevision', 'resourceDigest', 'capabilityDigest'];
	var DRAFT_KEYS = ['op', 'index', 'position', 'row', 'defaults', 'confirm'];
	var ITEM_KEYS = ['id', 'index', 'position', 'kind', 'family', 'label', 'valid', 'applicable', 'raw', 'effective', 'source', 'reason', 'notEnteredReason', 'evidence'];
	var CORE_KEYS = ['acl4', 'acl6', 'hijack', 'ext', 'storedRows', 'issues', 'decisions'];
	var OUT_KEYS = ['acl4', 'acl6', 'hijack', 'ext', 'storedRows', 'issues', 'decisions', 'allowed', 'changed', 'reason', 'before', 'after', 'preview', 'defaultRow', 'snapshotId', 'schema', 'view', 'evidence'];
	var PREVIEW_KEYS = ['changed', 'draftChanged', 'changedIndexes', 'defaultChanged', 'otherRowsUnchanged', 'scopeGateApplicable', 'candidateError', 'scopeExpanded', 'unknown', 'allowed', 'reason', 'cancelReason', 'confirmRequired', 'subjects', 'candidateRows', 'candidateDefaults', 'writes', 'hypotheticalOnly', 'applied'];
	var DECISION_KEYS = ['probeId', 'family', 'entry', 'raw', 'effective', 'source', 'aclId', 'rowIndex', 'entered', 'outcome', 'reason', 'notEnteredReason', 'result', 'reasonCategory', 'evidence', 'skipped', 'dns'];
	var DNS_DECISION_KEYS = ['raw', 'effective', 'source', 'notEnteredReason', 'hijack', 'action', 'reason', 'evidence'];
	var ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;
	var LBL_RE = /^[A-Za-z0-9._:-]{1,64}$/;
	var hasOwn = Object.prototype.hasOwnProperty;
	var TRANSPORT_CAPABILITIES = ['authenticated', 'sameOrigin', 'queryableResponse'];

	function own(o, k) { return hasOwn.call(o, k); }
	function isObj(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }
	function includes(a, v) { return Array.isArray(a) && a.indexOf(v) !== -1; }
	function deepClone(v) {
		if (Array.isArray(v)) return v.map(deepClone);
		if (isObj(v)) {
			var o = {};
			Object.keys(v).forEach(function(k) { o[k] = deepClone(v[k]); });
			return o;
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
	function isUint(n) { return typeof n === 'number' && isFinite(n) && Math.floor(n) === n && n >= 0 && n <= 9007199254740991; }
	function isPosInt(n) { return typeof n === 'number' && isFinite(n) && Math.floor(n) === n && n >= 1 && n <= 999999999; }
	function isId(s) { return typeof s === 'string' && ID_RE.test(s) && s !== '.' && s !== '..'; }
	function isLbl(s) { return typeof s === 'string' && LBL_RE.test(s) && s !== '.' && s !== '..'; }
	function cleanStr(s, max) {
		if (typeof s !== 'string' || s.length > max) return false;
		for (var i = 0; i < s.length; i++) if (s.charCodeAt(i) < 32) return false;
		return true;
	}
	function uniqueSortedNums(a) {
		var seen = Object.create(null), out = [];
		a.forEach(function(x) { if (!own(seen, String(x))) { seen[String(x)] = true; out.push(x); } });
		return out.sort(function(x, y) { return x - y; });
	}

	function validIpv4Host(s) {
		if (typeof s !== 'string') return false;
		var p = s.split('.');
		if (p.length !== 4) return false;
		for (var i = 0; i < p.length; i++) {
			if (!/^(0|[1-9][0-9]{0,2})$/.test(p[i]) || Number(p[i]) > 255) return false;
		}
		return true;
	}
	function ipv4Parts(s) {
		if (typeof s !== 'string') return null;
		var sp = s.split('/');
		if (sp.length === 1) {
			return validIpv4Host(sp[0]) ? {text: sp[0], ip: sp[0], cidr: false, prefix: 32} : null;
		}
		if (sp.length === 2 && /^(0|[1-9][0-9]{0,2})$/.test(sp[1]) && Number(sp[1]) <= 32 && validIpv4Host(sp[0])) {
			return {text: s, ip: sp[0], cidr: true, prefix: Number(sp[1])};
		}
		return null;
	}
	function validIpv6Group(g) { return /^[0-9A-Fa-f]{1,4}$/.test(g); }
	function allGroups(a) {
		for (var i = 0; i < a.length; i++) if (!validIpv6Group(a[i])) return false;
		return true;
	}
	function validIpv6(s) {
		if (typeof s !== 'string' || s.length === 0 || !/^[0-9A-Fa-f:]+$/.test(s) || s.indexOf(':::') !== -1) return false;
		var d = s.split('::');
		if (d.length === 1) {
			var g = s.split(':');
			return g.length === 8 && allGroups(g);
		}
		if (d.length === 2) {
			var l = d[0] === '' ? [] : d[0].split(':');
			var r = d[1] === '' ? [] : d[1].split(':');
			return (l.length + r.length) < 8 && allGroups(l) && allGroups(r);
		}
		return false;
	}
	function validMac(s) { return typeof s === 'string' && /^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$/.test(s); }
	function normMac(s) { return validMac(s) ? s.toLowerCase() : ''; }
	function validPortSpec(s) {
		if (typeof s !== 'string' || s === '') return false;
		if (s === 'all') return true;
		var a = s.split(',');
		if (a.length === 0) return false;
		for (var i = 0; i < a.length; i++) {
			if (!/^[1-9][0-9]{0,4}$/.test(a[i]) || Number(a[i]) > 65535) return false;
		}
		return true;
	}
	function portInPorts(p, spec) {
		if (spec === 'all') return true;
		if (!validPortSpec(spec)) return false;
		var a = spec.split(',').map(Number);
		return a.indexOf(p) !== -1;
	}
	function ipInt(s) {
		var o = s.split('.').map(Number);
		return o[0] * 16777216 + o[1] * 65536 + o[2] * 256 + o[3];
	}
	function ipInSource(src, rule) {
		var sp = ipv4Parts(src), rp = ipv4Parts(rule);
		if (sp === null || rp === null || sp.cidr || sp.ip !== src) return false;
		var blk = Math.pow(2, 32 - rp.prefix);
		return Math.floor(ipInt(sp.ip) / blk) === Math.floor(ipInt(rp.ip) / blk);
	}
	function hex2(n) { return (n % 256).toString(16).padStart(2, '0'); }
	function ipMark(s) {
		var p = ipv4Parts(s);
		if (p === null) return '';
		var mi = p.prefix === 0 ? 0 : (Math.pow(2, p.prefix) - 1) * Math.pow(2, 32 - p.prefix);
		var ni = Math.floor(ipInt(p.ip) / Math.pow(2, 32 - p.prefix)) * Math.pow(2, 32 - p.prefix);
		return '0x' + hex2(Math.floor(ni / 16777216)) + hex2(Math.floor(ni / 65536)) + hex2(Math.floor(ni / 256)) + hex2(ni) +
			'/0x' + hex2(Math.floor(mi / 16777216)) + hex2(Math.floor(mi / 65536)) + hex2(Math.floor(mi / 256)) + hex2(mi);
	}
	function chain4(m) {
		if (m === 0) return 'RETURN';
		if (m === 1) return 'SHADOWSOCKS_GFW';
		if (m === 2) return 'SHADOWSOCKS_CHN';
		if (m === 3) return 'SHADOWSOCKS_GAM';
		if (m === 5) return 'SHADOWSOCKS_GLO';
		if (m === 6) return 'SHADOWSOCKS_HOM';
		if (m === 7) return 'SHADOWSOCKS_SHU';
		return 'RETURN';
	}
	function chain6(m) { return chain4(m).replace(/^SHADOWSOCKS/, 'SHADOWSOCKS6'); }
	function fallbackPorts(m) { return (m === 0 || m === 3) ? 'all' : (m === 1 ? '80,443' : '22,80,443,8080,8443'); }

	function pickRaw(r) {
		var o = {};
		ACL_FIELDS.forEach(function(k) { o[k] = own(r, k) ? r[k] : null; });
		return o;
	}
	function validRowField(v) { return v === null || cleanStr(v, 512); }
	function validateRowObj(r) {
		if (!exactKeys(r, ROW_KEYS)) return 'keys';
		if (r.index !== null && !isPosInt(r.index)) return 'index';
		if (r.id !== null && !isLbl(r.id)) return 'id';
		var vals = [r.match, r.ip, r.mac, r.name, r.mode, r.port, r.udp, r.quic];
		var names = ['match', 'ip', 'mac', 'name', 'mode', 'port', 'udp', 'quic'];
		for (var i = 0; i < vals.length; i++) if (!validRowField(vals[i])) return names[i];
		return null;
	}
	function validateDefaultsObj(o) {
		if (!exactKeys(o, DEFAULTS_KEYS)) return 'keys';
		var vals = DEFAULTS_KEYS.map(function(k) { return o[k]; });
		for (var i = 0; i < vals.length; i++) if (!cleanStr(vals[i], 64)) return 'value';
		return null;
	}
	function kvRowIndexes(kv) {
		var re = /^ss_acl_(match|ip|mac|name|mode|port|udp|quic)_([1-9][0-9]{0,8})$/;
		return uniqueSortedNums(Object.keys(kv || {}).filter(function(k) { return re.test(k); }).map(function(k) { return Number(k.split('_').pop()); }));
	}
	function arraysEqual(a, b) {
		if (a.length !== b.length) return false;
		for (var i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
		return true;
	}

	function faultPath(path) { return {__fault: {code: 'INVALID_REQUEST', path: path, retry: 'preview'}}; }

	function checkRequestData(d, dupKeys) {
		function fault(p) { return faultPath(p); }
		if (dupKeys) return fault('request');
		if (!exactKeys(d, DATA_KEYS)) return fault('data');
		if (!isId(d.snapshotId)) return fault('data.snapshotId');
		if (!exactKeys(d.epoch, EPOCH_KEYS)) return fault('data.epoch');
		if (typeof d.epoch.bootId !== 'string' || typeof d.epoch.resourceDigest !== 'string' || typeof d.epoch.capabilityDigest !== 'string') return fault('data.epoch');
		if (!isUint(d.epoch.wanEpoch) || !isUint(d.epoch.runEpoch) || !isUint(d.epoch.savedRevision)) return fault('data.epoch');
		if (d.epoch.loadedRevision !== null && !isUint(d.epoch.loadedRevision)) return fault('data.epoch.loadedRevision');
		if (typeof d.schema !== 'number' || (d.schema !== 1 && d.schema !== 2)) return fault('data.schema');
		if (!includes(['saved', 'loaded', 'draft'], d.view)) return fault('data.view');
		if (d.kv !== null && !isObj(d.kv)) return fault('data.kv');
		if (d.kv !== null) {
			var kk = Object.keys(d.kv);
			if (kk.length > 1024 || kk.some(function(k) { return !/^[A-Za-z0-9_]{1,128}$/.test(k); }) || kk.some(function(k) { return !cleanStr(d.kv[k], 8192); })) return fault('data.kv');
		}
		if (d.rows !== null && (!Array.isArray(d.rows) || d.rows.length > 256)) return fault('data.rows');
		if (d.kv !== null && d.rows !== null) return fault('data.rows');
		if (d.rows !== null && d.rowOrder !== null) return fault('data.rowOrder');
		if (d.rowOrder !== null) {
			if (!Array.isArray(d.rowOrder) || d.rowOrder.length > 256 || !d.rowOrder.every(isPosInt)) return fault('data.rowOrder');
			if (uniqueSortedNums(d.rowOrder).length !== d.rowOrder.length) return fault('data.rowOrder');
			if (d.kv !== null && !arraysEqual(d.rowOrder.slice().sort(function(a, b) { return a - b; }), kvRowIndexes(d.kv))) return fault('data.rowOrder');
		}
		if (d.rows !== null) {
			for (var i = 0; i < d.rows.length; i++) {
				var w = validateRowObj(d.rows[i]);
				if (w !== null) return fault('data.rows.' + i + '.' + w);
			}
			var ixs = d.rows.map(function(r, ix) { return r.index !== null ? r.index : ix + 1; });
			var ids = d.rows.map(function(r, ix) { return r.id !== null ? r.id : ('acl_' + ixs[ix]); });
			var seenIx = Object.create(null), seenId = Object.create(null);
			for (var j = 0; j < ixs.length; j++) {
				if (own(seenIx, String(ixs[j]))) return fault('data.rows');
				seenIx[String(ixs[j])] = true;
				if (own(seenId, ids[j])) return fault('data.rows');
				seenId[ids[j]] = true;
			}
		}
		if (d.defaults !== null && validateDefaultsObj(d.defaults) !== null) return fault('data.defaults');
		if (d.mainMode !== null && (typeof d.mainMode !== 'number' || Math.floor(d.mainMode) !== d.mainMode || !includes(MAIN_MODES, d.mainMode))) return fault('data.mainMode');
		if (!exactKeys(d.capabilities, CAP_KEYS)) return fault('data.capabilities');
		if (typeof d.capabilities.udp !== 'boolean' || typeof d.capabilities.ext !== 'boolean' || typeof d.capabilities.mangle !== 'boolean') return fault('data.capabilities');
		if (typeof d.entry6 !== 'boolean') return fault('data.entry6');
		if (d.dnsHijack !== null && typeof d.dnsHijack !== 'boolean') return fault('data.dnsHijack');
		if (!isObj(d.neighbors) || Object.keys(d.neighbors).length > 256) return fault('data.neighbors');
		var nkeys = Object.keys(d.neighbors);
		for (var ni = 0; ni < nkeys.length; ni++) if (!validIpv4Host(nkeys[ni]) || !validMac(d.neighbors[nkeys[ni]])) return fault('data.neighbors');
		if (!Array.isArray(d.probes) || d.probes.length > 64) return fault('data.probes');
		for (var pi = 0; pi < d.probes.length; pi++) {
			var p = d.probes[pi], w = null;
			if (!exactKeys(p, PROBE_KEYS)) w = 'keys';
			else if (!isLbl(p.id)) w = 'id';
			else if (!includes(['lan', 'router'], p.entry)) w = 'entry';
			else if (typeof p.source4 !== 'string' || (p.source4 !== '' && !validIpv4Host(p.source4))) w = 'source4';
			else if (typeof p.source6 !== 'string' || (p.source6 !== '' && !validIpv6(p.source6))) w = 'source6';
			else if (typeof p.mac !== 'string' || (p.mac !== '' && !validMac(p.mac))) w = 'mac';
			else if (!includes(['tcp', 'udp'], p.transport)) w = 'transport';
			else if (typeof p.port !== 'number' || Math.floor(p.port) !== p.port || p.port < 1 || p.port > 65535) w = 'port';
			else if (p.domain !== null && !cleanStr(p.domain, 253)) w = 'domain';
			else if (p.address !== null && !validIpv4Host(p.address) && !validIpv6(p.address)) w = 'address';
			else if (!cleanStr(p.dnsSource, 64)) w = 'dnsSource';
			else if (p.serviceMatched !== null && typeof p.serviceMatched !== 'boolean') w = 'serviceMatched';
			if (w !== null) return fault('data.probes.' + pi + '.' + w);
		}
		var seenPid = Object.create(null);
		for (var ppi = 0; ppi < d.probes.length; ppi++) {
			if (own(seenPid, d.probes[ppi].id)) return fault('data.probes');
			seenPid[d.probes[ppi].id] = true;
		}
		if (!Array.isArray(d.previewTargets) || d.previewTargets.length !== 2 || !d.previewTargets.every(isLbl) || d.previewTargets[0] === d.previewTargets[1]) return fault('data.previewTargets');
		if (d.draft === null) return null;
		var dr = d.draft;
		if (!exactKeys(dr, DRAFT_KEYS)) return fault('data.draft');
		if (!includes(['upsert', 'delete', 'set_default'], dr.op)) return fault('data.draft.op');
		if (typeof dr.index !== 'number' || Math.floor(dr.index) !== dr.index || dr.index < 0 || dr.index > 999999999) return fault('data.draft.index');
		if (dr.position !== null && (typeof dr.position !== 'number' || Math.floor(dr.position) !== dr.position || dr.position < 0 || dr.position > 256)) return fault('data.draft.position');
		if (typeof dr.confirm !== 'boolean') return fault('data.draft.confirm');
		if (dr.op === 'upsert') {
			if (dr.index < 1 || dr.row === null) return fault('data.draft.row');
			if (validateRowObj(dr.row) !== null) return fault('data.draft.row');
			if (dr.row.index !== null && dr.row.index !== dr.index) return fault('data.draft.row.index');
			if (dr.defaults !== null) return fault('data.draft.defaults');
			return null;
		}
		if (dr.op === 'delete') {
			if (dr.index < 1 || dr.row !== null || dr.defaults !== null || dr.position !== null) return fault('data.draft');
			return null;
		}
		if (dr.index !== 0 || dr.row !== null || dr.defaults === null || dr.position !== null) return fault('data.draft');
		if (validateDefaultsObj(dr.defaults) !== null) return fault('data.draft.defaults');
		return null;
	}

	function detailPath(d) {
		if (d === 'invalid_match_mode') return 'match';
		if (d === 'missing_mode' || d === 'invalid_mode') return 'mode';
		if (d === 'missing_port' || d === 'invalid_port') return 'port';
		if (d === 'missing_ip' || d === 'invalid_ip' || d === 'invalid_optional_ip' || d === 'cidr_not_allowed') return 'ip';
		return 'mac';
	}
	function detailExpected(d) {
		if (d === 'invalid_match_mode') return 'empty(auto), mac, ip or ip_mac';
		if (d === 'missing_mode' || d === 'invalid_mode') return 'one of 0,1,2,3,5,7';
		if (d === 'missing_port' || d === 'invalid_port') return 'all or comma-separated ports 1..65535';
		if (d === 'missing_ip') return 'required IPv4 source';
		if (d === 'cidr_not_allowed') return 'single IPv4 host (no CIDR)';
		if (d === 'invalid_optional_ip') return 'valid IPv4 or IPv4 CIDR or empty';
		if (d === 'invalid_ip') return 'valid IPv4 source';
		if (d === 'missing_mac') return 'valid MAC';
		return 'valid MAC format';
	}
	function safeObs(v) {
		if (v === null || v === undefined) return null;
		return String(v).slice(0, 64);
	}
	function mkIssue(code, path, expected, observed) {
		return {code: code, path: path, retry: 'repair', writes: 0, requestId: null, expected: expected, observed: safeObs(observed)};
	}

	function sourceCheck(raw, ctx) {
		var m = raw.match === null || raw.match === undefined ? '' : raw.match;
		var ipP = ipv4Parts(raw.ip), nm = normMac(raw.mac), useMac;
		if (!includes(['', 'mac', 'ip', 'ip_mac'], m)) return {code: 'ACL_INVALID', detail: 'invalid_match_mode'};
		if (m === 'mac') {
			if (raw.mac !== null && raw.mac !== '' && raw.mac !== undefined && nm === '') return {code: 'ACL_INVALID', detail: 'invalid_mac'};
			if (raw.ip !== null && raw.ip !== '' && raw.ip !== undefined && ipP === null) return {code: 'ACL_INVALID', detail: 'invalid_optional_ip'};
			if (nm !== '') useMac = nm;
			else if (ipP !== null && !ipP.cidr) useMac = normMac((ctx.neighbors[ipP.ip] !== undefined ? ctx.neighbors[ipP.ip] : ''));
			else useMac = '';
			return useMac === '' ? {code: 'ACL_INVALID', detail: 'missing_mac'} : null;
		}
		if (m === 'ip') {
			if (ipP === null) return {code: 'ACL_INVALID', detail: (raw.ip === null || raw.ip === '' || raw.ip === undefined) ? 'missing_ip' : 'invalid_ip'};
			return null;
		}
		if (m === 'ip_mac') {
			if (raw.ip === null || raw.ip === '' || raw.ip === undefined) return {code: 'ACL_INVALID', detail: 'missing_ip'};
			if (raw.ip.indexOf('/') !== -1) return {code: 'HOST_REQUIRED', detail: 'cidr_not_allowed'};
			if (ipP === null) return {code: 'ACL_INVALID', detail: 'invalid_ip'};
			if (raw.mac === null || raw.mac === '' || raw.mac === undefined) return {code: 'ACL_INVALID', detail: 'missing_mac'};
			if (nm === '') return {code: 'ACL_INVALID', detail: 'invalid_mac'};
			return null;
		}
		if (ipP === null) return {code: 'ACL_INVALID', detail: (raw.ip === null || raw.ip === '' || raw.ip === undefined) ? 'missing_ip' : 'invalid_ip'};
		if (ipP.cidr) return null;
		if (raw.mac !== null && raw.mac !== '' && raw.mac !== undefined && nm === '') return {code: 'ACL_INVALID', detail: 'invalid_mac'};
		return null;
	}

	function policyNorm(x) {
		var m = x.mode, prefUdpB = x.udpRaw === '1', prefQuicB = x.quicRaw === '1';
		var portsPref = x.portsRaw === '' ? fallbackPorts(m) : x.portsRaw;
		var u;
		if (m === 0) u = {udp: false, blockQuic: false, udpLocked: false, quicLocked: false, quicLinkedFix: false, portForced: true};
		else if (!x.udpCapable) u = {udp: false, blockQuic: true, udpLocked: true, quicLocked: true, quicLinkedFix: false, portForced: m === 3};
		else if (m === 3) u = {udp: true, blockQuic: prefQuicB, udpLocked: true, quicLocked: false, quicLinkedFix: false, portForced: true};
		else u = {udp: prefUdpB, blockQuic: prefUdpB ? prefQuicB : true, udpLocked: false, quicLocked: false, quicLinkedFix: !prefUdpB && !prefQuicB, portForced: false};
		var portsEff = u.portForced ? 'all' : portsPref;
		return {
			mode: m, modeSource: x.modeSource, ports: portsEff, portsPreference: portsPref, portsSource: x.portsSource,
			udp: u.udp, blockQuic: u.blockQuic, preference: {udp: prefUdpB, blockQuic: prefQuicB, ports: portsPref},
			udpLocked: u.udpLocked, quicLocked: u.quicLocked, portForced: u.portForced, quicLinkedFix: u.quicLinkedFix,
			action4: chain4(m), action6: chain6(m),
		};
	}
	function policyEffective(match, ip, mac, macOrigin, srcRule, p) {
		return {
			match: match, ip: ip, mac: mac, macOrigin: macOrigin, sourceRule: srcRule,
			mode: p.mode, modeSource: p.modeSource, ports: p.ports, portsSource: p.portsSource, udp: p.udp, blockQuic: p.blockQuic,
			preference: deepClone(p.preference), udpLocked: p.udpLocked, quicLocked: p.quicLocked, portForced: p.portForced,
			quicLinkedFix: p.quicLinkedFix, action: p.action4,
		};
	}

	function rowNorm(r, ctx) {
		var raw = r.raw, m = raw.match === null || raw.match === undefined ? '' : raw.match;
		var ipP = ipv4Parts(raw.ip), nm = normMac(raw.mac), err = null, s, cm, am, a, p;
		if (raw.mode === null || raw.mode === '' || raw.mode === undefined) err = {code: 'ACL_INVALID', detail: 'missing_mode'};
		else if (!includes(ROW_MODES, raw.mode)) err = {code: 'ACL_INVALID', detail: 'invalid_mode'};
		else if (raw.port === null || raw.port === '' || raw.port === undefined) err = {code: 'ACL_INVALID', detail: 'missing_port'};
		else if (!validPortSpec(raw.port)) err = {code: 'ACL_INVALID', detail: 'invalid_port'};
		else err = sourceCheck(raw, ctx);

		if (err !== null) {
			return {
				index: r.index, id: r.id, raw: raw, matchMode: m, kind: null, ip: raw.ip === null || raw.ip === undefined ? '' : raw.ip,
				mac: '', macOrigin: 'none', extMark: '', extIp: null, rule4: null, rule6: null, valid: false,
				errorCode: err.code, detail: err.detail, label4: err.code === 'HOST_REQUIRED' ? 'HOST_REQUIRED' : 'invalid',
				label6: null, not6: null, policy: null,
			};
		}
		if (m === 'mac') {
			cm = nm !== '' ? {mac: nm, origin: 'stored'} : {mac: normMac(ctx.neighbors[ipP.ip] !== undefined ? ctx.neighbors[ipP.ip] : ''), origin: 'neighbor'};
			s = {kind: 'mac', ip: raw.ip || '', mac: cm.mac, macOrigin: cm.origin, extMark: '', extIp: null,
				rule4: '-m mac --mac-source ' + cm.mac, rule6: '-m mac --mac-source ' + cm.mac, label4: 'mac', label6: 'mac', not6: null};
		} else if (m === 'ip') {
			s = {kind: ipP.cidr ? 'cidr' : 'ip', ip: ipP.text, mac: '', macOrigin: (raw.mac !== null && raw.mac !== '' && raw.mac !== undefined) ? 'cleared_explicit_ip' : 'none',
				extMark: ipMark(ipP.text), extIp: ipP.text, rule4: '-s ' + ipP.text, rule6: null,
				label4: ipP.cidr ? 'cidr' : 'ip', label6: null, not6: 'IP_MODE_NO_IPV6'};
		} else if (m === 'ip_mac') {
			s = {kind: 'ip_mac', ip: ipP.text, mac: nm, macOrigin: 'stored', extMark: '', extIp: null,
				rule4: '-s ' + ipP.text + ' -m mac --mac-source ' + nm, rule6: null, label4: 'ip+mac', label6: null, not6: 'IP_MAC_MODE_NO_IPV6'};
		} else {
			if (ipP.cidr) a = {kind: 'cidr', mac: '', macOrigin: (raw.mac !== null && raw.mac !== '' && raw.mac !== undefined) ? 'ignored_cidr' : 'none'};
			else {
				if (nm !== '') am = {mac: nm, origin: 'stored'};
				else {
					am = normMac(ctx.neighbors[ipP.ip] !== undefined ? ctx.neighbors[ipP.ip] : '');
					am = am !== '' ? {mac: am, origin: 'neighbor'} : {mac: '', origin: 'none'};
				}
				a = am.mac !== '' ? {kind: 'mac', mac: am.mac, macOrigin: am.origin} : {kind: 'ip', mac: '', macOrigin: am.origin};
			}
			s = {kind: a.kind, ip: ipP.text, mac: a.mac, macOrigin: a.macOrigin, extMark: ipMark(ipP.text), extIp: ipP.text,
				rule4: a.kind === 'mac' ? ('-m mac --mac-source ' + a.mac) : ('-s ' + ipP.text),
				rule6: a.kind === 'mac' ? ('-m mac --mac-source ' + a.mac) : null,
				label4: a.kind, label6: a.kind === 'mac' ? 'mac' : null,
				not6: a.kind === 'mac' ? null : (ipP.cidr ? 'CIDR_NO_IPV6' : 'MAC_UNAVAILABLE')};
		}
		var udpRaw = (raw.udp !== null && raw.udp !== '' && raw.udp !== undefined) ? raw.udp : (ctx.udpAll === '1' ? '1' : '0');
		var quicRaw = (raw.quic !== null && raw.quic !== '' && raw.quic !== undefined) ? raw.quic : (ctx.blockQuicGlobal !== '' ? ctx.blockQuicGlobal : '1');
		p = policyNorm({mode: Number(raw.mode), modeSource: 'explicit_row', portsRaw: raw.port, portsSource: 'row.ss_acl_port', udpRaw: udpRaw, quicRaw: quicRaw, udpCapable: ctx.udpCapable});
		return {
			index: r.index, id: r.id, raw: raw, matchMode: m, kind: s.kind, ip: s.ip, mac: s.mac, macOrigin: s.macOrigin,
			extMark: s.extMark, extIp: s.extIp, rule4: s.rule4, rule6: s.rule6, valid: true, errorCode: null, detail: null,
			label4: s.label4, label6: s.label6, not6: s.not6, policy: p,
		};
	}

	function rowIssue(n) {
		var f = detailPath(n.detail), obs = n.raw[f];
		if (obs === null || obs === undefined) obs = n.raw.mac !== null && n.raw.mac !== undefined ? n.raw.mac : n.raw.ip;
		return mkIssue(n.errorCode, 'rows.' + n.index + '.' + f, detailExpected(n.detail), obs);
	}
	function buildCfg(d) {
		var kv = d.kv || {}, df = d.defaults, defs;
		function pick(k, key) { return df !== null ? df[k] : (kv[key] !== undefined ? kv[key] : ''); }
		defs = {
			mode: pick('mode', 'ss_acl_default_mode'), format: pick('format', 'ss_acl_default_mode_format'),
			udp: pick('udp', 'ss_acl_default_udp'), quic: pick('quic', 'ss_acl_default_quic'),
			ports: pick('ports', 'ss_acl_default_ports'), udpAll: pick('udpAll', 'ss_basic_udpall'),
			blockQuic: pick('blockQuic', 'ss_basic_block_quic'),
		};
		var mm = d.mainMode, km = kv.ss_basic_mode !== undefined ? kv.ss_basic_mode : '';
		if (mm === null || mm === undefined) mm = (/^[0-7]$/.test(km) && includes(MAIN_MODES, Number(km))) ? Number(km) : 2;
		return {defaults: defs, mainMode: mm};
	}
	function extractRows(d) {
		var out = [], order, kv = d.kv || {};
		if (d.rows !== null) {
			for (var p = 0; p < d.rows.length; p++) {
				(function(r, pos) {
					var ix = r.index !== null ? r.index : pos + 1;
					out.push({index: ix, id: r.id !== null ? r.id : ('acl_' + ix), raw: pickRaw(r)});
				}(d.rows[p], p));
			}
			return out;
		}
		order = d.rowOrder !== null ? d.rowOrder : kvRowIndexes(kv);
		order.forEach(function(ix) {
			var is = String(ix), raw = {};
			ACL_FIELDS.forEach(function(f) { raw[f] = own(kv, 'ss_acl_' + f + '_' + is) ? kv['ss_acl_' + f + '_' + is] : null; });
			out.push({index: ix, id: 'acl_' + is, raw: raw});
		});
		return out;
	}
	function defaultInfo(norms, cfg, ctx) {
		var validCount = norms.filter(function(n) { return n.valid; }).length;
		var hasExc = validCount > 0, rawMode = cfg.defaults.mode;
		var normMode = rawMode === '0' ? '0' : 'follow', legacy = normMode === 'follow' && cfg.defaults.format !== '2';
		var dm = !hasExc ? {mode: cfg.mainMode, source: 'forced_main_zero_exceptions'}
			: (normMode === 'follow' ? {mode: cfg.mainMode, source: 'follow_main'} : {mode: 0, source: 'default_bypass'});
		var udpRaw = legacy ? '0' : (cfg.defaults.udp !== '' ? cfg.defaults.udp : '0');
		var portsRaw = legacy ? '22,80,443,8080,8443' : (cfg.defaults.ports !== '' ? cfg.defaults.ports : fallbackPorts(dm.mode));
		var quicRaw = cfg.defaults.quic !== '' ? cfg.defaults.quic : '1';
		var p = policyNorm({
			mode: dm.mode, modeSource: dm.source, portsRaw: portsRaw,
			portsSource: legacy ? 'legacy_follow' : (cfg.defaults.ports !== '' ? 'explicit_default_ports' : 'fallback_by_mode'),
			udpRaw: udpRaw, quicRaw: quicRaw, udpCapable: ctx.udpCapable,
		});
		return {
			validCount: validCount, hasExceptions: hasExc, legacyFollow: legacy, rawMode: rawMode, normalizedMode: normMode, policy: p,
			raw: {mode: rawMode, format: cfg.defaults.format, udp: cfg.defaults.udp, quic: cfg.defaults.quic, ports: cfg.defaults.ports, udpAll: cfg.defaults.udpAll},
		};
	}

	function aclItem(n, pos, fam, entry6) {
		var eff4 = null, x, label = fam === '6' ? n.label6 : n.label4;
		if (n.valid) {
			eff4 = policyEffective(n.kind, n.ip, n.mac, n.macOrigin, n.rule4, n.policy);
			eff4.action = n.policy.action4;
		}
		if (fam === '4') {
			x = n.valid
				? {applicable: true, effective: eff4, reason: n.policy.mode === 0 ? 'BYPASS_RETURN_COMPILED' : 'ACL_COMPILED', notEnteredReason: null}
				: {applicable: false, effective: null, reason: n.errorCode, notEnteredReason: n.errorCode};
		} else if (!entry6) {
			eff4 = eff4 !== null ? (function(o) { o.sourceRule = null; o.action = 'none'; return o; }(eff4)) : null;
			x = {applicable: false, effective: eff4, reason: 'ENTRY6_DISABLED', notEnteredReason: 'ENTRY6_DISABLED'};
		} else if (!n.valid) {
			x = {applicable: false, effective: null, reason: n.errorCode, notEnteredReason: n.errorCode};
		} else if (n.rule6 === null) {
			eff4.sourceRule = null; eff4.action = 'none';
			x = {applicable: false, effective: eff4, reason: n.not6, notEnteredReason: n.not6};
		} else {
			eff4.sourceRule = n.rule6; eff4.action = n.policy.action6;
			x = {applicable: true, effective: eff4, reason: n.policy.mode === 0 ? 'BYPASS_RETURN_COMPILED' : 'ACL_COMPILED', notEnteredReason: null};
		}
		return {id: n.id, index: n.index, position: pos, kind: 'row', family: fam, label: label,
			valid: n.valid, applicable: x.applicable, raw: deepClone(n.raw), effective: x.effective,
			source: 'ss_acl_' + n.index, reason: x.reason, notEnteredReason: x.notEnteredReason, evidence: 'predicted'};
	}
	function defaultAclItem(di, pos, fam, entry6) {
		var disabled6 = fam === '6' && !entry6;
		var x = disabled6
			? {applicable: false, action: 'none', reason: 'ENTRY6_DISABLED', notEnteredReason: 'ENTRY6_DISABLED'}
			: {applicable: true, action: fam === '4' ? di.policy.action4 : di.policy.action6,
			   reason: di.policy.mode === 0 ? 'DEFAULT_MODE0_RETURN' : 'DEFAULT_COMPILED', notEnteredReason: null};
		var eff = policyEffective('default', '', '', 'default', null, di.policy);
		eff.sourceRule = null;
		eff.action = x.action;
		return {id: 'default', index: null, position: pos, kind: 'default', family: fam, label: 'default', valid: true, applicable: x.applicable,
			raw: deepClone(di.raw), effective: eff, source: 'default:ss_acl_default_mode',
			reason: x.reason, notEnteredReason: x.notEnteredReason, evidence: 'predicted'};
	}
	function hijackItems(norms, di, posDefault, ctx) {
		var out = [];
		norms.forEach(function(n, p) {
			var a4, a6, ap4, ap6, r4, r6, nir;
			if (!ctx.dnsHijack) { a4 = a6 = 'none'; ap4 = ap6 = false; r4 = r6 = nir = 'DNS_HIJACK_DISABLED'; }
			else if (!n.valid) { a4 = a6 = 'none'; ap4 = ap6 = false; r4 = r6 = nir = n.errorCode; }
			else {
				a4 = n.policy.mode === 0 ? 'return' : 'dnat';
				ap4 = true; ap6 = n.rule6 !== null && ctx.entry6;
				a6 = ap6 ? (n.policy.mode === 0 ? 'return' : 'dnat') : 'none';
				r4 = n.policy.mode === 0 ? 'MODE_0_DNS_DIRECT' : 'ACL_DNS_DNAT';
				r6 = !ctx.entry6 ? 'ENTRY6_DISABLED' : (n.rule6 === null ? n.not6 : (n.policy.mode === 0 ? 'MODE_0_DNS_DIRECT' : 'ACL_DNS_DNAT'));
				nir = null;
			}
			out.push({id: n.id, index: n.index, position: p, kind: 'row', family: 'both', label: ctx.dnsHijack ? 'hijack' : null,
				valid: n.valid, applicable: ap4 || ap6, raw: deepClone(n.raw),
				effective: n.valid ? {enabled: ctx.dnsHijack, action4: a4, action6: a6, applicable4: ap4, applicable6: ap6, reason4: r4, reason6: r6, mode: n.policy.mode} : null,
				source: 'ss_acl_' + n.index, reason: n.valid ? 'DNS_HIJACK_ORDERED' : n.errorCode, notEnteredReason: nir, evidence: 'predicted'});
		});
		out.push({id: 'default', index: null, position: posDefault, kind: 'default', family: 'both', label: ctx.dnsHijack ? 'hijack_default' : null,
			valid: true, applicable: ctx.dnsHijack, raw: deepClone(di.raw),
			effective: {enabled: ctx.dnsHijack, action4: ctx.dnsHijack ? 'dnat' : 'none', action6: (ctx.dnsHijack && ctx.entry6) ? 'dnat' : 'none',
				applicable4: ctx.dnsHijack, applicable6: ctx.dnsHijack && ctx.entry6,
				reason4: ctx.dnsHijack ? 'DEFAULT_DNS_DNAT' : 'DNS_HIJACK_DISABLED',
				reason6: !ctx.dnsHijack ? 'DNS_HIJACK_DISABLED' : (!ctx.entry6 ? 'ENTRY6_DISABLED' : 'DEFAULT_DNS_DNAT'), mode: di.policy.mode},
			source: 'default:dns_hijack', reason: ctx.dnsHijack ? 'DEFAULT_DNS_DNAT' : 'DNS_HIJACK_DISABLED',
			notEnteredReason: ctx.dnsHijack ? null : 'DNS_HIJACK_DISABLED', evidence: 'predicted'});
		return out;
	}
	function extItems(norms, di, posDefault, ctx) {
		var out = [];
		norms.forEach(function(n, p) {
			var ap, nir, rsn, eff;
			if (!n.valid) { ap = false; nir = rsn = n.errorCode; eff = null; }
			else if (n.extMark === '') { ap = false; nir = rsn = 'EXT_NO_IP_MARK'; eff = {mark: '', mode: n.policy.mode, ports: n.policy.ports, action: 'none'}; }
			else if (!ctx.extCap) { ap = false; nir = rsn = 'EXT_CAPABILITY_UNAVAILABLE'; eff = {mark: n.extMark, mode: n.policy.mode, ports: n.policy.ports, action: 'none'}; }
			else {
				ap = true; nir = null; rsn = n.policy.mode === 0 ? 'EXT_MODE0_RETURN' : 'EXT_MARK_COMPILED';
				eff = {mark: n.extMark, mode: n.policy.mode, ports: n.policy.ports, action: n.policy.action4};
			}
			out.push({id: n.id, index: n.index, position: p, kind: 'row', family: '4', label: ap ? 'ext' : null,
				valid: n.valid, applicable: ap, raw: deepClone(n.raw), effective: eff, source: 'ss_acl_' + n.index,
				reason: rsn, notEnteredReason: nir, evidence: 'predicted'});
		});
		out.push({id: 'default', index: null, position: posDefault, kind: 'default', family: '4', label: ctx.extCap ? 'ext_default' : null,
			valid: true, applicable: ctx.extCap, raw: deepClone(di.raw),
			effective: {mark: '', mode: di.policy.mode, ports: di.policy.ports, action: ctx.extCap ? di.policy.action4 : 'none'},
			source: 'default:ext_policy', reason: ctx.extCap ? 'EXT_DEFAULT_COMPILED' : 'EXT_CAPABILITY_UNAVAILABLE',
			notEnteredReason: ctx.extCap ? null : 'EXT_CAPABILITY_UNAVAILABLE', evidence: 'predicted'});
		return out;
	}
	function deviceMatch4(n, p) {
		if (n.kind === 'mac') return p.mac.length > 0 && normMac(p.mac) === n.mac;
		if (n.kind === 'ip_mac') return p.source4 === n.ip && p.mac.length > 0 && normMac(p.mac) === n.mac;
		return ipInSource(p.source4, n.ip);
	}
	function deviceMatch6(n, p) { return n.kind === 'mac' && p.mac.length > 0 && normMac(p.mac) === n.mac; }

	function dnsEval(p, fam, norms, di, ctx) {
		var draw = {source4: p.source4, source6: p.source6, mac: p.mac, family: fam, dnsSource: p.dnsSource};
		function pack(action, mode, matchBy, aclIndex, nir, hijack, reason, evidence, source) {
			return {raw: deepClone(draw), effective: {action: action, mode: mode, matchBy: matchBy, aclIndex: aclIndex},
				source: source, notEnteredReason: nir, hijack: hijack, action: action, reason: reason, evidence: evidence};
		}
		if (p.entry !== 'lan') return pack('none', null, 'none', null, 'ROUTER_DNS_NOT_LAN', false, 'ROUTER_DNS_SOURCE', 'predicted', 'dns_hijack');
		if (!ctx.dnsHijack) return pack('none', null, 'none', null, 'DNS_HIJACK_DISABLED', false, 'DNS_HIJACK_DISABLED', 'predicted', 'dns_hijack');
		if (fam === '6' && !ctx.entry6) return pack('none', null, 'none', null, 'ENTRY6_DISABLED', false, 'ENTRY6_DISABLED', 'predicted', 'dns_hijack');
		if ((fam === '4' && p.source4 === '') || (fam === '6' && p.mac === '')) return pack('unknown', null, 'unknown', null, 'DEVICE_SOURCE_UNKNOWN', null, 'DEVICE_SOURCE_UNKNOWN', 'unknown', 'dns_hijack');
		var found = null;
		for (var i = 0; i < norms.length; i++) {
			var n = norms[i];
			if (n.valid && (fam === '4' ? deviceMatch4(n, p) : deviceMatch6(n, p))) { found = n; break; }
		}
		if (found !== null) {
			var by = found.kind === 'mac' ? 'mac' : 'ip';
			if (found.policy.mode === 0) return pack('return', found.policy.mode, by, found.index, 'MODE_0_BYPASS', false, 'MODE_0_DNS_DIRECT', 'predicted', 'ss_acl_' + found.index);
			return pack('dnat', found.policy.mode, by, found.index, null, true, 'ACL_DNS_DNAT', 'predicted', 'ss_acl_' + found.index);
		}
		return pack('dnat', di.policy.mode, 'default', null, null, true, 'DEFAULT_DNS_DNAT', 'predicted', 'default:dns_hijack');
	}

	function evalSelected(sel, isDef, p, fam, priorValid, ctx) {
		var aid = sel !== null ? sel.id : 'default', src = sel !== null ? ('row:ss_acl_' + sel.index) : 'default';
		var pl = sel !== null ? sel.policy : ctx.defaultPolicy, ev, h;
		if (pl.mode === 0) ev = {entered: false, outcome: 'not_entered', reason: 'MODE_0_BYPASS', nir: 'MODE_0_BYPASS', result: 'not_entered', action: 'direct', chain: 'RETURN'};
		else if (!portInPorts(p.port, pl.ports)) ev = {entered: false, outcome: 'not_entered', reason: 'PORT_EXCLUDED', nir: 'PORT_EXCLUDED', result: 'not_entered', action: 'none', chain: null};
		else if (p.transport === 'udp' && !ctx.mangleCap) ev = {entered: false, outcome: 'not_entered', reason: 'MANGLE_UNAVAILABLE', nir: 'MANGLE_UNAVAILABLE', result: 'not_entered', action: 'none', chain: null};
		else if (p.transport === 'udp' && !pl.udp) ev = {entered: false, outcome: 'not_entered', reason: 'UDP_DISABLED', nir: 'UDP_DISABLED', result: 'not_entered', action: 'direct', chain: 'RETURN'};
		else if (p.serviceMatched === false) ev = {entered: true, outcome: 'fallback', reason: 'NO_SERVICE_MATCH', nir: null, result: 'fallback', action: 'proxy_chain', chain: fam === '4' ? pl.action4 : pl.action6};
		else {
			if (p.entry === 'router') h = {reason: 'FIRST_MATCH', result: 'ext_policy'};
			else if (isDef) h = {reason: 'DEFAULT_MATCH', result: 'default'};
			else if (priorValid) h = {reason: 'NEXT_ACL', result: 'next_acl'};
			else h = {reason: 'FIRST_MATCH', result: 'first_match'};
			ev = {entered: true, outcome: 'entered', reason: h.reason, nir: null, result: h.result,
				action: 'proxy_chain', chain: fam === '4' ? pl.action4 : pl.action6};
		}
		return {
			effective: {mode: pl.mode, modeSource: pl.modeSource, ports: pl.ports, udp: pl.udp, blockQuic: pl.blockQuic,
				quicBlocked: p.transport === 'udp' && p.port === 443 && pl.blockQuic && pl.mode !== 0,
				matchKind: sel !== null ? sel.kind : 'default', mac: sel !== null ? sel.mac : '',
				chain: ev.chain, action: ev.action, via: p.entry === 'router' ? 'SHADOWSOCKS_EXT' : (isDef ? 'default' : 'lan_row')},
			source: src, aclId: aid, rowIndex: sel !== null ? sel.index : null,
			entered: ev.entered, outcome: ev.outcome, reason: ev.reason, nir: ev.nir, result: ev.result,
		};
	}
	function terminalBase(skipped, entered, outcome, reason, nir, result, source, aclId, rowIndex, evidence) {
		return {
			terminal: true, skipped: skipped, entered: entered, outcome: outcome, reason: reason, nir: nir, result: result,
			source: source, aclId: aclId, rowIndex: rowIndex,
			effective: {mode: null, modeSource: 'none', ports: null, udp: null, blockQuic: null, quicBlocked: false, matchKind: null, mac: '', chain: null, action: 'none', via: source === 'ext_policy' ? 'SHADOWSOCKS_EXT' : 'none'},
			evidence: evidence,
		};
	}
	function lanDecisionBase(p, fam, norms, di, ctx) {
		if (fam === '6' && !ctx.entry6) return terminalBase([], false, 'not_entered', 'ENTRY6_DISABLED', 'ENTRY6_DISABLED', 'not_entered', 'none', null, null, 'predicted');
		if ((fam === '4' && p.source4 === '') || (fam === '6' && p.mac === '')) return terminalBase([], false, 'unknown', 'DEVICE_SOURCE_UNKNOWN', 'DEVICE_SOURCE_UNKNOWN', 'unknown', 'none', null, null, 'unknown');
		var done = false, skipped = [], priorValid = false, found = null;
		for (var i = 0; i < norms.length; i++) {
			var n = norms[i];
			if (done) break;
			if (!n.valid) skipped.push({index: n.index, id: n.id, reason: n.errorCode});
			else if (fam === '4' ? deviceMatch4(n, p) : deviceMatch6(n, p)) { done = true; found = n; }
			else { priorValid = true; skipped.push({index: n.index, id: n.id, reason: fam === '6' && n.not6 !== null ? n.not6 : 'SOURCE_NOT_MATCHED'}); }
		}
		var ev = evalSelected(found, found === null, p, fam, priorValid, ctx);
		return {terminal: false, skipped: skipped, effective: ev.effective, source: ev.source, aclId: ev.aclId, rowIndex: ev.rowIndex,
			entered: ev.entered, outcome: ev.outcome, reason: ev.reason, nir: ev.nir, result: ev.result, evidence: 'predicted'};
	}
	function extDecisionBase(p, fam, norms, di, ctx) {
		if (fam !== '4' || p.transport !== 'tcp') return terminalBase([], false, 'not_entered', 'EXT_IPV4_TCP_ONLY', 'EXT_IPV4_TCP_ONLY', 'not_entered', 'ext_policy', null, null, 'predicted');
		if (!ctx.extCap) return terminalBase([], false, 'not_entered', 'EXT_ENTRY_UNAVAILABLE', 'EXT_ENTRY_UNAVAILABLE', 'ext_policy', 'ext_policy', null, null, 'predicted');
		if (p.source4 === '') return terminalBase([], false, 'unknown', 'EXT_SOURCE_UNKNOWN', 'EXT_SOURCE_UNKNOWN', 'ext_policy', 'ext_policy', null, null, 'unknown');
		var done = false, skipped = [], found = null;
		for (var i = 0; i < norms.length; i++) {
			var n = norms[i];
			if (done) break;
			if (!n.valid) skipped.push({index: n.index, id: n.id, reason: n.errorCode});
			else if (n.extMark === '') skipped.push({index: n.index, id: n.id, reason: 'EXT_NO_IP_MARK'});
			else if (ipInSource(p.source4, n.extIp)) { done = true; found = n; }
			else skipped.push({index: n.index, id: n.id, reason: 'SOURCE_NOT_MATCHED'});
		}
		var ev = evalSelected(found, found === null, p, '4', false, ctx);
		return {terminal: false, skipped: skipped, effective: ev.effective, source: ev.source, aclId: ev.aclId, rowIndex: ev.rowIndex,
			entered: ev.entered, outcome: ev.outcome === 'not_entered' ? 'not_entered' : 'ext_policy', reason: ev.reason, nir: ev.nir, result: 'ext_policy', evidence: 'predicted'};
	}
	function decisionFor(p, fam, norms, di, ctx) {
		var b = p.entry === 'router' ? extDecisionBase(p, fam, norms, di, ctx) : lanDecisionBase(p, fam, norms, di, ctx);
		return {probeId: p.id, family: fam, entry: p.entry, raw: deepClone(p), effective: b.effective, source: b.source, aclId: b.aclId,
			rowIndex: b.rowIndex, entered: b.entered, outcome: b.outcome, reason: b.reason, notEnteredReason: b.nir, result: b.result,
			reasonCategory: b.result, evidence: b.evidence, skipped: b.skipped, dns: dnsEval(p, fam, norms, di, ctx)};
	}
	function publicCore(w) {
		return {acl4: deepClone(w.acl4), acl6: deepClone(w.acl6), hijack: deepClone(w.hijack), ext: deepClone(w.ext),
			storedRows: w.norms.length, issues: deepClone(w.issues), decisions: deepClone(w.decisions)};
	}
	function buildWorld(data, rows, cfg) {
		var rctx = {neighbors: data.neighbors, udpCapable: data.capabilities.udp, udpAll: cfg.defaults.udpAll, blockQuicGlobal: cfg.defaults.blockQuic};
		var norms = rows.map(function(r) { return rowNorm(r, rctx); });
		var kv = data.kv || {};
		var ctx0 = {mainMode: cfg.mainMode, udpCapable: data.capabilities.udp, neighbors: data.neighbors, udpAll: cfg.defaults.udpAll,
			blockQuicGlobal: cfg.defaults.blockQuic, entry6: data.entry6,
			dnsHijack: data.dnsHijack !== null ? data.dnsHijack : ((kv.ss_basic_dns_hijack !== undefined ? kv.ss_basic_dns_hijack : '1') === '1'),
			extCap: data.capabilities.ext, mangleCap: data.capabilities.mangle};
		var di = defaultInfo(norms, cfg, ctx0), ctx = Object.assign({}, ctx0, {defaultPolicy: di.policy});
		var acl4 = [], acl6 = [];
		norms.forEach(function(n, i) { acl4.push(aclItem(n, i, '4', data.entry6)); acl6.push(aclItem(n, i, '6', data.entry6)); });
		acl4.push(defaultAclItem(di, norms.length, '4', data.entry6));
		acl6.push(defaultAclItem(di, norms.length, '6', data.entry6));
		var decisions = [];
		data.probes.forEach(function(p) { ['4', '6'].forEach(function(fam) { decisions.push(decisionFor(p, fam, norms, di, ctx)); }); });
		return {
			norms: norms, cfg: cfg, defInfo: di, ctx: ctx, acl4: acl4, acl6: acl6,
			hijack: hijackItems(norms, di, norms.length, ctx), ext: extItems(norms, di, norms.length, ctx),
			issues: norms.filter(function(n) { return !n.valid; }).map(rowIssue), decisions: decisions,
		};
	}
	function rowSigMap(rows) {
		var o = {};
		rows.forEach(function(r) { o[String(r.index)] = {id: r.id, raw: deepClone(r.raw)}; });
		return o;
	}
	function applyDraft(rows, cfg, d) {
		var dr = d.draft;
		if (dr === null) return {rows: rows, cfg: cfg};
		if (dr.op === 'set_default') return {rows: rows, cfg: Object.assign({}, cfg, {defaults: deepClone(dr.defaults)})};
		if (dr.op === 'delete') return {rows: rows.filter(function(r) { return r.index !== dr.index; }), cfg: cfg};
		var pos = -1;
		for (var i = 0; i < rows.length; i++) if (rows[i].index === dr.index) { pos = i; break; }
		var old = pos >= 0 ? rows[pos] : null;
		var nr = {index: dr.index, id: dr.row.id !== null ? dr.row.id : (old !== null ? old.id : ('acl_' + dr.index)), raw: pickRaw(dr.row)};
		var nrows;
		if (pos >= 0) nrows = rows.slice(0, pos).concat([nr], rows.slice(pos + 1));
		else if (dr.position !== null) nrows = rows.slice(0, dr.position).concat([nr], rows.slice(dr.position));
		else nrows = rows.concat([nr]);
		return {rows: nrows, cfg: cfg};
	}
	function rowOrderError(d) {
		var ro = d.rowOrder;
		if (ro === null || ro === undefined) return null;
		if (d.kv === null || d.kv === undefined) return 'data.rowOrder';
		if (!Array.isArray(ro) || ro.length > 256 || !ro.every(isPosInt)) return 'data.rowOrder';
		if (uniqueSortedNums(ro).length !== ro.length) return 'data.rowOrder';
		if (d.kv !== null && d.kv !== undefined && !arraysEqual(ro.slice().sort(function(a, b) { return a - b; }), kvRowIndexes(d.kv))) return 'data.rowOrder';
		return null;
	}
	function rowsUniqueError(rows) {
		var ixs = rows.map(function(r) { return r.index; }), ids = rows.map(function(r) { return r.id; });
		if (uniqueSortedNums(ixs).length !== ixs.length) return 'DUPLICATE_ACL_INDEX';
		var seen = Object.create(null);
		for (var i = 0; i < ids.length; i++) {
			if (own(seen, ids[i])) return 'DUPLICATE_ACL_ID';
			seen[ids[i]] = true;
		}
		return null;
	}
	function aclChange(scope, b, a) {
		if (b === null || a === null) return {scope: scope, changed: true, expanded: false, unknown: true, fields: []};
		var badPorts = (b.effective.ports !== null && !validPortSpec(b.effective.ports)) || (a.effective.ports !== null && !validPortSpec(a.effective.ports));
		var unk = b.evidence === 'unknown' || a.evidence === 'unknown' || badPorts, fields = [];
		if (b.effective.mode !== a.effective.mode) fields.push('mode');
		if (b.effective.ports !== a.effective.ports) fields.push('ports');
		if (b.effective.udp !== a.effective.udp) fields.push('udp');
		if (b.effective.blockQuic !== a.effective.blockQuic) fields.push('blockQuic');
		if (b.entered !== a.entered) fields.push('entered');
		var portExp = false;
		if (!unk && b.effective.ports !== a.effective.ports) {
			if (a.effective.ports === 'all' && b.effective.ports !== 'all') portExp = true;
			else if (b.effective.ports === 'all' || a.effective.ports === null || b.effective.ports === null) portExp = false;
			else if (!validPortSpec(b.effective.ports) || !validPortSpec(a.effective.ports)) portExp = false;
			else {
				var ba = b.effective.ports.split(',').map(Number), aa = a.effective.ports.split(',').map(Number);
				portExp = aa.filter(function(x) { return ba.indexOf(x) === -1; }).length > 0;
			}
		}
		var exp = !unk && (((b.effective.mode === 0) !== (a.effective.mode === 0)) ||
			(b.effective.udp === false && a.effective.udp === true) ||
			(b.effective.blockQuic === true && a.effective.blockQuic === false) ||
			(!b.entered && a.entered) || portExp);
		return {scope: scope, changed: unk || fields.length > 0, expanded: exp, unknown: unk, fields: fields};
	}
	function dnsChange(scope, b, a) {
		var qtype = scope === 'dns6' ? 'AAAA' : 'A';
		if (b === null || a === null) return {scope: scope, changed: true, expanded: false, unknown: true, fields: [], queryType: qtype};
		var unk = b.evidence === 'unknown' || a.evidence === 'unknown', fields = [];
		if (b.action !== a.action) fields.push('action');
		if (b.hijack !== a.hijack) fields.push('hijack');
		if (b.effective.matchBy !== a.effective.matchBy) fields.push('matchBy');
		var dexp = (b.hijack === false && a.hijack === true) || (b.effective.matchBy === 'ip' && a.effective.matchBy === 'mac');
		return {scope: scope, changed: unk || fields.length > 0, expanded: !unk && dexp, unknown: unk, fields: fields, queryType: qtype};
	}
	function findDec(core, pid, fam) {
		for (var i = 0; i < core.decisions.length; i++) if (core.decisions[i].probeId === pid && core.decisions[i].family === fam) return core.decisions[i];
		return null;
	}
	function modelFault(code, path) { return {__fault: {code: code, path: path, retry: 'preview'}}; }

	function computeAclNormalizeModel(d) {
		if (!isObj(d)) return modelFault('INVALID_REQUEST', 'data');
		var roe = rowOrderError(d);
		if (roe !== null) return modelFault('INVALID_REQUEST', roe);
		var rows0 = extractRows(d), baseUniqueErr = rowsUniqueError(rows0);
		if (baseUniqueErr !== null) return modelFault('INVALID_REQUEST', 'data.rows');
		var cfg0 = buildCfg(d), bw = buildWorld(d, rows0, cfg0);
		var ap0 = applyDraft(rows0, cfg0, d), integrityErr = rowsUniqueError(ap0.rows);
		var ap = integrityErr !== null ? {rows: rows0, cfg: cfg0} : ap0;
		var cw = buildWorld(d, ap.rows, ap.cfg);
		var m0 = rowSigMap(rows0), m1 = rowSigMap(ap.rows);
		var keySet = Object.create(null);
		Object.keys(m0).concat(Object.keys(m1)).forEach(function(k) { keySet[k] = true; });
		var changedIdx = Object.keys(keySet).map(Number).sort(function(a, b) { return a - b; }).filter(function(i) {
			var a = own(m0, String(i)) ? m0[String(i)] : null, b = own(m1, String(i)) ? m1[String(i)] : null;
			return JSON.stringify(a) !== JSON.stringify(b);
		});
		var bc = publicCore(bw), ac = publicCore(cw);
		var subjects = d.previewTargets.map(function(pid) {
			var b4 = findDec(bc, pid, '4'), b6 = findDec(bc, pid, '6'), a4 = findDec(ac, pid, '4'), a6 = findDec(ac, pid, '6');
			var found = b4 !== null && b6 !== null && a4 !== null && a6 !== null;
			var chs = found ? [aclChange('acl4', b4, a4), aclChange('acl6', b6, a6), dnsChange('dns4', b4.dns, a4.dns), dnsChange('dns6', b6.dns, a6.dns)] : [];
			return {target: pid, found: found, before: found ? {family4: b4, family6: b6} : null, after: found ? {family4: a4, family6: a6} : null, changes: chs};
		});
		var allChanges = [];
		subjects.forEach(function(s) { allChanges = allChanges.concat(s.changes); });
		var unknown = subjects.some(function(s) { return !s.found; }) || allChanges.some(function(c) { return c.unknown; });
		var scopeExp = !unknown && allChanges.some(function(c) { return c.expanded; });
		var defChanged = DEFAULTS_KEYS.some(function(k) { return cfg0.defaults[k] !== ap.cfg.defaults[k]; });
		var draftChanged = changedIdx.length > 0 || defChanged;
		var scopeChanged = allChanges.some(function(c) { return c.changed; });
		var gate = (bw.defInfo.validCount === 0 && cw.defInfo.validCount > 0) || (bw.defInfo.validCount === 1 && cw.defInfo.validCount === 0);
		var candRowErr = null;
		if (d.draft !== null && d.draft.op === 'upsert') {
			for (var i = 0; i < cw.norms.length; i++) if (cw.norms[i].index === d.draft.index && !cw.norms[i].valid) { candRowErr = cw.norms[i].errorCode; break; }
		}
		var candErr = integrityErr !== null ? integrityErr : candRowErr, pa;
		if (d.draft !== null && candErr !== null) pa = {allowed: false, reason: candErr, confirmRequired: false};
		else if (d.draft !== null && gate && draftChanged && unknown) pa = {allowed: false, reason: 'IMPACT_UNKNOWN', confirmRequired: false};
		else if (d.draft !== null && gate && draftChanged && scopeExp) pa = d.draft.confirm ? {allowed: true, reason: 'IMPACT_EXPANDED_CONFIRMED', confirmRequired: false} : {allowed: false, reason: 'IMPACT_EXPANDED', confirmRequired: true};
		else if (d.draft !== null && draftChanged) pa = {allowed: true, reason: 'NO_IMPACT_EXPANSION', confirmRequired: false};
		else if (d.draft !== null) pa = {allowed: true, reason: 'UNCHANGED', confirmRequired: false};
		else pa = {allowed: true, reason: 'NO_DRAFT', confirmRequired: false};
		var otherUnchanged = changedIdx.length === 0 ? true
			: (d.draft !== null && d.draft.op !== 'set_default' && changedIdx.every(function(i) { return i === d.draft.index; }));
		var preview = {
			changed: scopeChanged, draftChanged: draftChanged, changedIndexes: changedIdx, defaultChanged: defChanged,
			otherRowsUnchanged: otherUnchanged, scopeGateApplicable: gate,
			candidateError: candErr, scopeExpanded: scopeExp, unknown: unknown,
			allowed: pa.allowed, reason: pa.reason, cancelReason: pa.allowed ? null : pa.reason,
			confirmRequired: pa.confirmRequired, subjects: subjects,
			candidateRows: ap.rows.map(function(r) { return Object.assign({}, r.raw, {index: r.index, id: r.id}); }), candidateDefaults: deepClone(ap.cfg.defaults),
			writes: 0, hypotheticalOnly: true, applied: false,
		};
		return {
			acl4: bc.acl4, acl6: bc.acl6, hijack: bc.hijack, ext: bc.ext, storedRows: bc.storedRows, issues: bc.issues, decisions: bc.decisions,
			allowed: preview.allowed, changed: scopeChanged, reason: preview.reason, before: bc, after: ac, preview: preview,
			defaultRow: bc.acl4[bc.acl4.length - 1], snapshotId: d.snapshotId, schema: d.schema, view: d.view, evidence: 'predicted',
		};
	}

	function faultEnvelope(code, path, retry, expected, observed) {
		return {v: 1, method: METHOD, kind: 'error', data: {code: code, path: path, retry: retry, writes: 0, requestId: null,
			expected: expected === undefined ? null : expected, observed: observed === undefined ? null : observed}};
	}
	function makeRequest(data) { return {v: 1, method: METHOD, kind: 'request', data: deepClone(data)}; }
	function makeRow(fields) {
		var f = fields || {}, r = {index: null, id: null, match: null, ip: null, mac: null, name: null, mode: null, port: null, udp: null, quic: null};
		Object.keys(r).forEach(function(k) {
			if (own(f, k)) r[k] = f[k] !== null && k !== 'index' && k !== 'id' && typeof f[k] !== 'string' ? String(f[k]) : f[k];
		});
		return r;
	}
	function makeDefaults(fields) {
		var f = fields || {}, d = {mode: '', format: '', udp: '', quic: '', ports: '', udpAll: '', blockQuic: ''};
		DEFAULTS_KEYS.forEach(function(k) { if (own(f, k) && f[k] !== null && f[k] !== undefined) d[k] = String(f[k]); });
		return d;
	}
	function makeProbe(id, fields) {
		var f = fields || {};
		return {
			id: id, entry: f.entry !== undefined ? f.entry : 'lan', source4: f.source4 !== undefined ? f.source4 : '192.0.2.26',
			source6: f.source6 !== undefined ? f.source6 : '2001:db8::26', mac: f.mac !== undefined ? f.mac : '02:00:00:00:00:26',
			transport: f.transport !== undefined ? f.transport : 'tcp', port: f.port !== undefined ? f.port : 443,
			domain: f.domain !== undefined ? f.domain : 'video.invalid', address: f.address !== undefined ? f.address : null,
			dnsSource: f.dnsSource !== undefined ? f.dnsSource : 'trusted', serviceMatched: f.serviceMatched !== undefined ? f.serviceMatched : null,
		};
	}
	function makeData(fields) {
		var f = fields || {};
		var d = {
			snapshotId: 'R12',
			epoch: {bootId: 'B1', wanEpoch: 4, runEpoch: 7, savedRevision: 12, loadedRevision: 12, resourceDigest: 'rules1', capabilityDigest: 'cap1'},
			schema: 2, view: 'saved', kv: {}, rows: null, rowOrder: null, defaults: null, mainMode: null,
			capabilities: {udp: true, ext: true, mangle: true}, entry6: true, dnsHijack: true, neighbors: {}, probes: [],
			previewTargets: ['tv', 'phone'], draft: null,
		};
		Object.keys(d).forEach(function(k) { if (own(f, k)) d[k] = deepClone(f[k]); });
		if (own(f, 'rows') && f.rows !== null && !own(f, 'kv')) d.kv = null;
		if (own(f, 'kv') && f.kv !== null && !own(f, 'rows')) d.rows = null;
		return d;
	}

	function requestEnvelopeFaultPath(msg) {
		if (!exactKeys(msg, ENVELOPE_KEYS)) return 'request';
		if (typeof msg.v !== 'number' || msg.v !== 1) return 'v';
		if (msg.method !== METHOD) return 'method';
		if (msg.kind !== 'request') return 'kind';
		var bad = checkRequestData(msg.data, false);
		return bad === null ? null : bad.__fault.path;
	}
	function checkRequestEnvelope(msg) { return requestEnvelopeFaultPath(msg) === null; }
	function validateFaultData(x) {
		if (!exactKeys(x, FAULT_KEYS)) return false;
		if (typeof x.code !== 'string' || !/^[A-Z0-9_]{1,64}$/.test(x.code)) return false;
		if (typeof x.path !== 'string' || !/^[A-Za-z0-9_.:-]{1,128}$/.test(x.path)) return false;
		if (x.retry !== 'preview' && x.retry !== 'repair') return false;
		if (typeof x.writes !== 'number' || !isUint(x.writes) || x.requestId !== null) return false;
		return true;
	}
	function validEvidence(v) { return v === 'predicted' || v === 'unknown'; }
	function validateItem(it) {
		if (!exactKeys(it, ITEM_KEYS)) return false;
		if (typeof it.id !== 'string' || (it.index !== null && !isPosInt(it.index))) return false;
		if (typeof it.position !== 'number' || it.position < 0 || Math.floor(it.position) !== it.position) return false;
		if (!includes(['row', 'default'], it.kind) || typeof it.family !== 'string') return false;
		if (it.label !== null && typeof it.label !== 'string') return false;
		if (typeof it.valid !== 'boolean' || typeof it.applicable !== 'boolean' || !isObj(it.raw)) return false;
		if (it.effective !== null && !isObj(it.effective)) return false;
		if (typeof it.source !== 'string' || typeof it.reason !== 'string') return false;
		if (it.notEnteredReason !== null && typeof it.notEnteredReason !== 'string') return false;
		return validEvidence(it.evidence);
	}
	function validateDecision(d) {
		if (!exactKeys(d, DECISION_KEYS)) return false;
		if (typeof d.probeId !== 'string' || !includes(['4', '6'], d.family) || !includes(['lan', 'router'], d.entry)) return false;
		if (!isObj(d.raw) || !isObj(d.effective) || typeof d.source !== 'string') return false;
		if (d.aclId !== null && typeof d.aclId !== 'string') return false;
		if (d.rowIndex !== null && !isPosInt(d.rowIndex)) return false;
		if (typeof d.entered !== 'boolean' || typeof d.outcome !== 'string' || typeof d.reason !== 'string' || typeof d.result !== 'string') return false;
		if (!Array.isArray(d.skipped) || !validEvidence(d.evidence)) return false;
		if (!exactKeys(d.dns, DNS_DECISION_KEYS) || !validEvidence(d.dns.evidence)) return false;
		if (d.dns.hijack !== null && typeof d.dns.hijack !== 'boolean') return false;
		return true;
	}
	function validCoreFields(c) {
		if (!isUint(c.storedRows)) return false;
		var arrays = [c.acl4, c.acl6, c.hijack, c.ext];
		for (var i = 0; i < arrays.length; i++) {
			if (!Array.isArray(arrays[i])) return false;
			for (var j = 0; j < arrays[i].length; j++) if (!validateItem(arrays[i][j])) return false;
		}
		if (!Array.isArray(c.issues) || !c.issues.every(validateFaultData)) return false;
		if (!Array.isArray(c.decisions) || !c.decisions.every(validateDecision)) return false;
		return true;
	}
	function validateCore(c) { return exactKeys(c, CORE_KEYS) && validCoreFields(c); }
	function uniqueIdsAndIndices(items) {
		var ids = Object.create(null), ixs = Object.create(null);
		for (var i = 0; i < items.length; i++) {
			var it = items[i];
			if (own(ids, it.id) || own(ixs, String(it.index))) return false;
			ids[it.id] = true; ixs[String(it.index)] = true;
		}
		return true;
	}
	function coreRowsUnique(c) {
		return uniqueIdsAndIndices(c.acl4.filter(function(x) { return x.kind === 'row'; })) &&
			uniqueIdsAndIndices(c.acl6.filter(function(x) { return x.kind === 'row'; })) &&
			uniqueIdsAndIndices(c.hijack.filter(function(x) { return x.kind === 'row'; })) &&
			uniqueIdsAndIndices(c.ext.filter(function(x) { return x.kind === 'row'; }));
	}
	function candidateRowsUnique(rows) {
		if (!Array.isArray(rows)) return false;
		var ids = Object.create(null), ixs = Object.create(null);
		for (var i = 0; i < rows.length; i++) {
			if (!isObj(rows[i]) || typeof rows[i].id !== 'string') return false;
			if (own(ids, rows[i].id) || own(ixs, String(rows[i].index))) return false;
			ids[rows[i].id] = true; ixs[String(rows[i].index)] = true;
		}
		return true;
	}
	function validateDataOut(d) {
		if (!exactKeys(d, OUT_KEYS) || !validCoreFields(d)) return false;
		if (typeof d.allowed !== 'boolean' || typeof d.changed !== 'boolean' || typeof d.reason !== 'string') return false;
		if (!validateCore(d.before) || !validateCore(d.after) || !validateItem(d.defaultRow)) return false;
		if (!coreRowsUnique(d.before) || !coreRowsUnique(d.after) || !coreRowsUnique(d)) return false;
		if (!exactKeys(d.preview, PREVIEW_KEYS) || typeof d.preview.allowed !== 'boolean' || !Array.isArray(d.preview.subjects)) return false;
		if (typeof d.preview.draftChanged !== 'boolean' || typeof d.preview.scopeGateApplicable !== 'boolean') return false;
		if (d.preview.writes !== 0 || d.preview.applied !== false || d.preview.hypotheticalOnly !== true) return false;
		if (d.preview.allowed !== d.allowed || d.preview.changed !== d.changed || d.preview.reason !== d.reason) return false;
		if (!candidateRowsUnique(d.preview.candidateRows)) return false;
		var subChanged = false;
		for (var i = 0; i < d.preview.subjects.length; i++) {
			var chs = d.preview.subjects[i].changes;
			if (!Array.isArray(chs)) return false;
			for (var j = 0; j < chs.length; j++) {
				if (!chs[j] || typeof chs[j].changed !== 'boolean') return false;
				if (chs[j].changed) subChanged = true;
			}
		}
		if (subChanged !== d.changed) return false;
		return validEvidence(d.evidence);
	}
	function validateResponse(msg) {
		if (!exactKeys(msg, ENVELOPE_KEYS) || msg.v !== 1 || msg.method !== METHOD) return false;
		if (msg.kind === 'response') return validateDataOut(msg.data);
		if (msg.kind === 'error') return validateFaultData(msg.data);
		return false;
	}
	function looksLikeDataInput(input) {
		return isObj(input) && own(input, 'snapshotId') && own(input, 'schema') &&
			!own(input, 'v') && !own(input, 'method') && !own(input, 'kind') && !own(input, 'data');
	}
	function computeAclNormalizeEnvelope(input) {
		var d = input;
		if (!looksLikeDataInput(input)) {
			var ep = requestEnvelopeFaultPath(input);
			if (ep !== null) return faultEnvelope('INVALID_REQUEST', ep, 'preview');
			d = input.data;
		} else {
			var bad = checkRequestData(d, false);
			if (bad !== null) return faultEnvelope(bad.__fault.code, bad.__fault.path, bad.__fault.retry);
		}
		var out = computeAclNormalizeModel(d);
		if (isObj(out) && own(out, '__fault')) return faultEnvelope(out.__fault.code, out.__fault.path, out.__fault.retry);
		if (!validateDataOut(out)) return faultEnvelope('INVALID_RESPONSE', 'localModel', 'preview');
		return {v: 1, method: METHOD, kind: 'response', data: out};
	}

	function createAclAdapter(opts) {
		opts = opts || {};
		if (typeof opts.send !== 'function') throw new Error('adapter requires send(rawJson, meta)');
		function missingCaps() {
			var caps = isObj(opts.capabilities) ? opts.capabilities : {};
			return TRANSPORT_CAPABILITIES.filter(function(k) { return caps[k] !== true; });
		}
		function normalize(reqOrData, cb) {
			function done(res) { if (typeof cb === 'function') cb(null, res); return res; }
			if (missingCaps().length) return done(faultEnvelope('TRANSPORT_UNAVAILABLE', 'transport', 'preview'));
			var msg = looksLikeDataInput(reqOrData) ? makeRequest(reqOrData) : reqOrData;
			var reqPath = requestEnvelopeFaultPath(msg);
			if (reqPath !== null) return done(faultEnvelope('INVALID_REQUEST', reqPath, 'preview'));
			var wire;
			try { wire = JSON.stringify(msg); } catch (e) { return done(faultEnvelope('INVALID_REQUEST', 'request', 'preview')); }
			var reply;
			try { reply = opts.send(wire, {transport: opts.transport || 'internal', method: METHOD, contentType: 'application/json', prewrite: false, readOnly: true}); }
			catch (e) { return done(faultEnvelope('TRANSPORT_UNAVAILABLE', 'transport', 'preview')); }
			function handle(val) {
				try {
					var parsed = val;
					if (typeof val === 'string') {
						if (Txn.hasDuplicateJsonKey(val)) return faultEnvelope('INVALID_RESPONSE', 'response', 'preview');
						parsed = JSON.parse(val);
					}
					return validateResponse(parsed) ? parsed : faultEnvelope('INVALID_RESPONSE', 'response', 'preview');
				} catch (e) { return faultEnvelope('INVALID_RESPONSE', 'response', 'preview'); }
			}
			if (reply && typeof reply.then === 'function') return reply.then(handle).then(done);
			return done(handle(reply));
		}
		function previewLocal(dataOrMsg) { return computeAclNormalizeEnvelope(dataOrMsg); }
		return {normalize: normalize, plan: normalize, preview: normalize, previewLocal: previewLocal};
	}

	return {
		METHOD: METHOD,
		ACL_FIELDS: ACL_FIELDS.slice(),
		DATA_KEYS: DATA_KEYS.slice(),
		ITEM_KEYS: ITEM_KEYS.slice(),
		OUT_KEYS: OUT_KEYS.slice(),
		FAULT_KEYS: FAULT_KEYS.slice(),
		makeRow: makeRow,
		makeDefaults: makeDefaults,
		makeProbe: makeProbe,
		makeData: makeData,
		makeRequest: makeRequest,
		deepClone: deepClone,
		exactKeys: exactKeys,
		isId: isId,
		isLbl: isLbl,
		validIpv4Host: validIpv4Host,
		validIpv6: validIpv6,
		validMac: validMac,
		validPortSpec: validPortSpec,
		ipMark: ipMark,
		ipInSource: ipInSource,
		checkRequestData: function(d) { return checkRequestData(d, false) === null; },
		checkRequestEnvelope: checkRequestEnvelope,
		validateFaultData: validateFaultData,
		validateDataOut: validateDataOut,
		validateResponse: validateResponse,
		computeAclNormalizeModel: computeAclNormalizeModel,
		computeAclNormalizeEnvelope: computeAclNormalizeEnvelope,
		computeModel: computeAclNormalizeModel,
		createAclAdapter: createAclAdapter,
		faultEnvelope: faultEnvelope,
		hasDuplicateJsonKey: function(text) { return Txn.hasDuplicateJsonKey(text); },
	};
}));
