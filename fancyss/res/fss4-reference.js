/* Fancyss Horizon 4.0 reference lifecycle precheck, repair preview and page gate model (#89).
 * Pure dry-run boundary: reuses Fss4Refs (refs.plan model) and Fss4Routes (routes.compile model) when present.
 * Never writes business keys, never calls legacy push_data/dummy_script/subscription sync, never publishes caches.
 * Never synthesizes missing/incomplete metadata or loadedEvidence.
 * Real node delete, profile unbind, subscription sync and restore writes remain unopened (realWriteOpen=false).
 */
(function(root, factory) {
	if (typeof module === 'object' && module.exports) {
		module.exports = factory(require('./fss4-refs.js'), require('./fss4-routes.js'));
	} else {
		root.Fss4Reference = factory(root.Fss4Refs || null, root.Fss4Routes || null);
	}
}(typeof globalThis !== 'undefined' ? globalThis : this, function(Refs, Routes) {
	'use strict';

	var METHOD = 'reference.precheck';
	var DATA_KEYS = ['snapshotId','epoch','op','subjects','candidateId','nextEdition','draftRefs','draftKv','savedKv',
		'loadedKv','loadedEvidence','metadata','metadataPresent','sim','repairs','routeSnapshot','routeOptions',
		'disabledSources','localCopyEdits','confirmLocalMigration'];
	var OPS = ['delete','batch.delete','profile.remove','profile.purge','profile.disable','subscription.refresh','restore','edition.change'];
	var REPAIR_ACTIONS = ['retain','replace','local','pause'];
	var INV_REASONS = ['REFERENCE_DANGLING','REFERENCE_PENDING','FRONT_DANGLING','FRONT_PENDING','INVALID_FRONT_TARGET','CHAIN_CYCLE','CHAIN_DEPTH'];
	var RESOLVE_FAIL_ISSUE_CODES = ['SUBSCRIPTION_SYNC_FAILED','CORRUPT_BASE64','CORRUPT_JSON','CORRUPT_RULES','CORRUPT_RULE_ENTRY'];
	var RT_BLOCK_CODES = ['EMPTY_DIRECT_FALLBACK','WEBRTC_TARGET_INVALID','NO_NODE_A','DUPLICATE_RULE_ID','ROW_LIMIT','TARGET_LIMIT','ROUTE_COMPILE_BLOCKED'];
	var KEEP_OLD_REASONS = ['KEEP_OLD_ON_SYNC_FAIL','EMPTY_RESULT_KEEP_OLD'];
	var CONFLICT_REASONS = ['METADATA_STORAGE_DIGEST_MISMATCH','METADATA_REVISION_MISMATCH','CONFLICT','INPUT_CHANGED'];
	var B64_FIELDS = ['password','naive_pass','v2ray_json','xray_json','tuic_json','l3_finalmask_json','wg_secret_key','wg_preshared_key','wg_fm_pass','masque_pass','masque_warp_privkey'];
	var TRACKED_FIELDS = [
		'type','server','port','name','method','password','ss_obfs','ss_obfs_host',
		'xray_uuid','xray_prot','xray_encryption','xray_flow','xray_network','xray_network_security','xray_network_security_sni','xray_network_path','xray_network_host',
		'v2ray_uuid','v2ray_network','v2ray_network_security','v2ray_network_security_sni','v2ray_network_path','v2ray_network_host',
		'trojan_uuid','trojan_sni',
		'hy2_server','hy2_port','hy2_pass','hy2_sni',
		'anytls_server','anytls_port','anytls_pass','anytls_sni',
		'naive_server','naive_port','naive_user','naive_pass',
		'l3_proto','l3_domain_strategy','l3_remote_dns','l3_finalmask_json',
		'wg_secret_key','wg_public_key','wg_preshared_key','wg_local_addr','wg_reserved','wg_mtu','wg_keepalive','wg_no_kernel_tun','wg_fm_mode','wg_fm_pass',
		'masque_mode','masque_alpn','masque_sni','masque_fingerprint','masque_pcs','masque_vcn','masque_host','masque_path','masque_user','masque_pass','masque_warp_privkey','masque_warp_pubkey','masque_local_addr','masque_ip_stack',
		'tuic_json','v2ray_json','xray_json','_dialer_proxy','_dialer_proxy_identity',
	];
	var CAUSE_META = [
		{code: 'manualDelete', label: '主动删除'},
		{code: 'sourceDisabled', label: '停用'},
		{code: 'remoteMissing', label: '远端消失'},
		{code: 'resolveFailed', label: '解析失败'},
		{code: 'identityConflict', label: '身份冲突'},
	];
	var PHASES = ['idle', 'preview', 'repairing', 'ready_preview', 'no_change', 'loaded_unknown', 'blocked', 'conflict', 'cancelled', 'confirmed_preview'];
	var hasOwn = Object.prototype.hasOwnProperty;

	function own(o, k) { return hasOwn.call(o, k); }
	function isObj(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }
	function dflt(v, d) { return (v === null || v === undefined) ? d : v; }
	function nstr(v) { return (v === null || v === undefined) ? '' : String(v); }
	function deepClone(v) {
		if (Array.isArray(v)) return v.map(deepClone);
		if (isObj(v)) {
			var out = {};
			Object.keys(v).forEach(function(k) { out[k] = deepClone(v[k]); });
			return out;
		}
		return v;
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
	function cmpStr(a, b) { return a < b ? -1 : (a > b ? 1 : 0); }
	function uniqSort(arr) {
		var seen = Object.create(null), out = [];
		(arr || []).forEach(function(x) {
			var k = typeof x + ':' + String(x);
			if (!seen[k]) { seen[k] = true; out.push(x); }
		});
		return out.sort(function(a, b) { return cmpStr(String(a), String(b)); });
	}
	function safeLbl(s) {
		var t = nstr(s).replace(/[^A-Za-z0-9._:-]/g, '_').slice(0, 64);
		return t.length > 0 ? t : 'x';
	}
	function pathStr(s) {
		var t = nstr(s).replace(/[^A-Za-z0-9_.:-]/g, '_').slice(0, 128);
		return t.length > 0 ? t : 'refs.unknown';
	}
	function canonKv(kv) {
		var out = {};
		Object.keys(kv || {}).forEach(function(k) { if (kv[k] !== null && kv[k] !== undefined) out[k] = String(kv[k]); });
		return out;
	}
	function applyKvPatch(base, patch) {
		var out = Object.assign({}, base || {});
		Object.keys(patch || {}).forEach(function(k) {
			if (patch[k] === null || patch[k] === undefined) delete out[k];
			else out[k] = String(patch[k]);
		});
		return out;
	}
	function slotKey(r) { return r.owner + '|' + r.role + '|' + r.family; }
	function viewRank(v) { return v === 'saved' ? 0 : (v === 'loaded' ? 1 : 2); }
	function nodeByLoc(nodes, loc) {
		if (loc === null || loc === undefined) return null;
		for (var i = 0; i < (nodes || []).length; i++) if (nodes[i] && nodes[i].locator === loc) return nodes[i];
		return null;
	}
	function nodeByUid(nodes, uid) {
		if (uid === null || uid === undefined) return null;
		for (var i = 0; i < (nodes || []).length; i++) if (nodes[i] && nodes[i].uid === uid) return nodes[i];
		return null;
	}
	function nodeByKey(nodes, key) {
		if (typeof key !== 'string') return null;
		if (key.indexOf('loc:') === 0) {
			var tail = key.slice(4), n = /^\d+$/.test(tail) ? parseInt(tail, 10) : null;
			return nodeByLoc(nodes, n);
		}
		var byU = nodeByUid(nodes, key);
		if (byU) return byU;
		return nodeByLoc(nodes, /^\d+$/.test(key) ? parseInt(key, 10) : null);
	}
	function refAt(refs, k) {
		var list = refs || [];
		for (var i = 0; i < list.length; i++) if (list[i] && slotKey(list[i]) === k) return list[i];
		return null;
	}
	function maxLoc(nodes) {
		var m = 0;
		(nodes || []).forEach(function(n) { if (n && typeof n.locator === 'number' && n.locator > m) m = n.locator; });
		return m;
	}
	function uniqUid(base, used) {
		var b = base;
		while (own(used, b)) b = b.slice(0, 116) + '_x';
		return b;
	}
	function nodeBrief(n) {
		return {uid: dflt(n.uid, null), locator: dflt(n.locator, null), source: dflt(n.source, 'local'),
			identity: dflt(n.identity, null), type: dflt(n.type, null), state: dflt(n.state, null)};
	}
	function routeNode(n, rsNodes) {
		var rn = nodeByUid(rsNodes, n.uid);
		var out = Object.assign({}, n);
		if (rn) {
			['server', 'host', 'a', 'aaaa', 'nodeA', 'nodeAAAA'].forEach(function(k) {
				if (rn[k] !== null && rn[k] !== undefined) out[k] = deepClone(rn[k]);
			});
		}
		var nSrv = n.server !== null && n.server !== undefined, nHost = n.host !== null && n.host !== undefined;
		var rSrv = !!(rn && ((rn.server !== null && rn.server !== undefined) || (rn.host !== null && rn.host !== undefined)));
		var hasA = (n.nodeA !== null && n.nodeA !== undefined) || !!(rn && rn.nodeA !== null && rn.nodeA !== undefined);
		if (!nSrv && !nHost && !rSrv && !hasA) out.nodeA = 1;
		return out;
	}
	function faultItem(code, path) {
		return {code: code, path: pathStr(path), retry: 'repair', writes: 0, requestId: null, expected: null, observed: null};
	}
	function makeMap() { return Object.create(null); }
	function mapToObj(m) {
		var out = {};
		Object.keys(m).forEach(function(k) { out[k] = m[k]; });
		return out;
	}

	function b64DecodeText(raw) {
		var s = String(raw || '').replace(/\s+/g, '');
		if (!s) return '';
		try {
			if (typeof Buffer !== 'undefined') return Buffer.from(s, 'base64').toString('utf8');
			if (typeof atob !== 'undefined') {
				var bin = atob(s);
				var bytes = new Uint8Array(bin.length);
				for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
				if (typeof TextDecoder !== 'undefined') return new TextDecoder('utf-8').decode(bytes);
				var pct = '';
				for (var j = 0; j < bytes.length; j++) {
					var hx = bytes[j].toString(16);
					pct += '%' + (hx.length < 2 ? '0' + hx : hx);
				}
				return decodeURIComponent(pct);
			}
		} catch (e) { return ''; }
		return '';
	}
	function b64DecodeJson(raw) {
		var bin = b64DecodeText(raw);
		if (!bin) return null;
		try { return JSON.parse(bin); } catch (e) { return null; }
	}
	function strictB64Decode(s) {
		if (typeof s !== 'string' || s === '') return '';
		var c = s.replace(/\s+/g, '');
		if (c.length > 0 && (c.length % 4) === 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(c)) {
			var dec = b64DecodeText(c);
			if (dec !== '') return dec;
		}
		return s;
	}
	function kvNodeDoc(kv, loc) {
		kv = kv || {};
		var ls = String(loc);
		if (String(kv.fss_data_schema || '1') === '2') {
			var parsed = b64DecodeJson(kv['fss_node_' + ls]);
			return isObj(parsed) ? parsed : {};
		}
		var doc = {}, pre = 'ssconf_basic_', suf = '_' + ls;
		Object.keys(kv).forEach(function(k) {
			if (k.indexOf(pre) === 0 && k.slice(-suf.length) === suf && k.length > pre.length + suf.length) {
				doc[k.slice(pre.length, k.length - suf.length)] = String(kv[k]);
			}
		});
		return doc;
	}
	function normFieldVal(doc, f, isLegacy) {
		var raw = (doc && own(doc, f) && doc[f] !== null && doc[f] !== undefined) ? String(doc[f]) : '';
		if (raw !== '' && B64_FIELDS.indexOf(f) !== -1 &&
			(isLegacy || (String(dflt(doc._b64_mode, '')) !== 'raw' && String(dflt(doc._source, '')) === 'subscribe'))) {
			return strictB64Decode(raw);
		}
		return raw;
	}
	function parseKvRules(kv) {
		var rawStr = kv && kv.ss_basic_shunt_rules ? String(kv.ss_basic_shunt_rules) : '';
		if (!rawStr) return [];
		var arr = null;
		try { arr = JSON.parse(rawStr); } catch (e) { arr = b64DecodeJson(rawStr); }
		if (!Array.isArray(arr)) return [];
		var out = [];
		arr.forEach(function(r, i) {
			if (!isObj(r)) return;
			var rid = String(dflt(r.id, dflt(r.ruleId, dflt(r.owner, 'rule_' + String(i)))));
			out.push(Object.assign({}, r, {id: rid}));
		});
		return out;
	}

	function applyDialerPatches(extras, patches) {
		var out = Object.assign({}, extras || {});
		(patches || []).forEach(function(p) {
			var ols = String(p.ownerLoc);
			out[ols] = Object.assign({ssObfs: '', dialerRaw: '', dialerIdent: ''}, out[ols] || {}, {
				dialerRaw: String(p.toLoc),
				dialerIdent: dflt(p.toIdent, ''),
			});
		});
		return out;
	}
	function dedupDialerPatches(patches) {
		var byOwner = makeMap(), order = [];
		(patches || []).forEach(function(p) {
			var k = String(p.ownerLoc);
			if (!own(byOwner, k)) order.push(k);
			byOwner[k] = p;
		});
		return order.map(function(k) { return byOwner[k]; });
	}
	function profileChainHit(g, seq, pSrcs) {
		return (seq || []).some(function(l) {
			var cn = own(g.byLoc, String(l)) ? g.byLoc[String(l)] : null;
			return !!(cn && cn.source !== null && cn.source !== undefined && (pSrcs || []).indexOf(cn.source) !== -1);
		});
	}

	function planLocalCopies(req, refsOp, nodes, extras, draftBaseAll, g0) {
		var reqs0 = (req.localCopyEdits || []).map(function(e) {
			var edits = {};
			Object.keys(e.changes || {}).forEach(function(k) {
				if (k === 'type' || k === 'ss_obfs' || k === 'ssObfs' || k === '_dialer_proxy' || k === '_dialer_proxy_identity') edits[k] = e.changes[k];
			});
			return {fromUid: e.uid, changedFields: Object.keys(e.changes || {}).sort(), forceMigrate: req.confirmLocalMigration, edits: edits};
		});
		var loc = maxLoc(nodes) + 1, used = makeMap(), byFrom = makeMap(), bySlot = makeMap(), byFrontSlot = makeMap();
		var nodeDialerUpdates = [], nodesOut = [], extrasOut = {}, issues = [];
		(nodes || []).forEach(function(n) { if (n && n.uid !== null && n.uid !== undefined) used[n.uid] = true; });
		reqs0.forEach(function(er) {
			var orig = nodeByUid(nodes, er.fromUid);
			if (!orig) {
				issues.push({code: 'LOCAL_COPY_SOURCE_MISSING', path: pathStr('nodes.' + er.fromUid)});
				return;
			}
			var aLoc = loc;
			var cuid = uniqUid(('lc.' + safeLbl(er.fromUid) + '.' + String(aLoc)).slice(0, 120), used);
			var nt = Refs.normType(dflt(er.edits.type, null));
			var cnode = Object.assign({}, orig, {uid: cuid, locator: aLoc, source: 'local', state: 'ready', connectionDigest: null});
			if (nt !== null) cnode.type = nt;
			var exKey = String(orig.locator);
			var ex0 = (extras && extras[exKey] !== null && extras[exKey] !== undefined) ? extras[exKey] : {ssObfs: '', dialerRaw: '', dialerIdent: ''};
			var cex = Object.assign({}, ex0);
			if (typeof er.edits.ss_obfs === 'string') cex.ssObfs = er.edits.ss_obfs;
			else if (typeof er.edits.ssObfs === 'string') cex.ssObfs = er.edits.ssObfs;
			if (typeof er.edits._dialer_proxy === 'string') cex.dialerRaw = er.edits._dialer_proxy;
			if (typeof er.edits._dialer_proxy_identity === 'string') cex.dialerIdent = er.edits._dialer_proxy_identity;

			var allFixedSlots = [], allFrontSlots = [], allDialerOwners = [];
			(draftBaseAll || []).forEach(function(r) {
				if (r.binding === 'fixed' && ((r.uid !== null && r.uid !== undefined && r.uid === er.fromUid) || ((r.uid === null || r.uid === undefined) && r.locator === orig.locator))) {
					allFixedSlots.push(slotKey(r));
				}
				if (r.front === 'fixed' && r.frontUid !== null && r.frontUid !== undefined && r.frontUid === er.fromUid) {
					allFrontSlots.push(slotKey(r));
				}
			});
			(nodes || []).forEach(function(n) {
				if (!n || n.locator === null || n.locator === undefined || n.locator === orig.locator) return;
				var nex = (extras && extras[String(n.locator)]) || {};
				var ndp = Refs.parseDialer(dflt(nex.dialerRaw, ''));
				if (!ndp.invalid && !ndp.stop && ndp.loc === orig.locator &&
					(dflt(nex.dialerIdent, '') === '' || dflt(orig.identity, null) === null || nex.dialerIdent === orig.identity)) {
					allDialerOwners.push(n);
				}
			});
			var doMig = !!(er.forceMigrate || req.confirmLocalMigration);
			var migFixedSlots = doMig ? uniqSort(allFixedSlots) : [];
			var migFrontSlots = doMig ? uniqSort(allFrontSlots) : [];
			var migDialerOwners = doMig ? allDialerOwners : [];
			var migSlots = uniqSort(migFixedSlots.concat(migFrontSlots));
			var migDialerKeys = uniqSort(migDialerOwners.map(function(n) { return dflt(n.uid, 'loc:' + String(n.locator)); }));
			var dialerUpds = migDialerOwners.map(function(n) {
				return {ownerLoc: n.locator, ownerUid: dflt(n.uid, null), fromLoc: orig.locator, fromUid: er.fromUid, toLoc: aLoc, toUid: cuid, toIdent: dflt(orig.identity, '')};
			});

			used[cuid] = true;
			nodesOut.push(cnode);
			extrasOut[String(aLoc)] = cex;
			byFrom[er.fromUid] = {
				fromUid: er.fromUid, copyUid: cuid, locator: aLoc, source: 'local',
				identity: dflt(orig.identity, null), type: dflt(cnode.type, null), changedFields: uniqSort(er.changedFields),
				originalRetained: true, resyncOverwrite: false,
				refMigration: (migSlots.length > 0 || migDialerKeys.length > 0) ? 'confirmed_in_preview' : 'confirm_required',
				migratedSlots: migSlots, migratedDialerNodes: migDialerKeys,
			};
			migFixedSlots.forEach(function(sk) { bySlot[sk] = {uid: cuid, locator: aLoc}; });
			migFrontSlots.forEach(function(sk) { byFrontSlot[sk] = {front: 'fixed', frontUid: cuid}; });
			nodeDialerUpdates = nodeDialerUpdates.concat(dialerUpds);
			loc = aLoc + 1;
		});
		var copies = Object.keys(byFrom).sort().map(function(k) { return byFrom[k]; });
		return {copies: copies, byFrom: byFrom, bySlot: bySlot, byFrontSlot: byFrontSlot, nodeDialerUpdates: nodeDialerUpdates, issues: issues, nodes: nodesOut, extras: extrasOut};
	}

	function nodeRequiredCap(r, kvFlags) {
		if (r.role === 'service' || r.role === 'ipv6' || r.role === 'webrtc') return 'shunt';
		if (r.role === 'fallback') return (kvFlags.mode === '7' || kvFlags.mode === '') ? 'shunt' : 'run';
		return 'run';
	}

	function evalSlotCandidate(g, r, cid, removeLocs) {
		var cn = (cid !== null && cid !== undefined && own(g.byUid, cid)) ? g.byUid[cid] : null;
		if (cid === null || cid === undefined || !cn || (cn.state !== null && cn.state !== undefined && cn.state !== 'ready')) return {ok: false, reason: 'CANDIDATE_MISSING'};
		if (removeLocs.indexOf(cn.locator) !== -1) return {ok: false, reason: 'CANDIDATE_SELF'};
		var cr = Refs.expandRefChain(g, r);
		var seq = cr.seq || [];
		var remIdxAll = [];
		for (var k = 0; k < seq.length; k++) if (removeLocs.indexOf(seq[k]) !== -1) remIdxAll.push(k);
		var landHit = (remIdxAll.indexOf(0) !== -1) || cr.code === 'REFERENCE_DANGLING' || cr.code === 'REFERENCE_PENDING' ||
			(r.binding === 'fixed' && r.locator !== null && r.locator !== undefined && removeLocs.indexOf(r.locator) !== -1);
		var frontRemIdx = remIdxAll.filter(function(x) { return x > 0; });
		var branchBroken = r.front === 'fixed' && (cr.code === 'FRONT_DANGLING' || cr.code === 'FRONT_PENDING');

		function checkChain(gUse, rUse, errFallback) {
			var ec = Refs.expandRefChain(gUse, rUse);
			if (ec.kind !== 'node' || (ec.code !== null && ec.code !== undefined)) return {ok: false, reason: dflt(ec.code, errFallback)};
			if ((ec.seq || []).some(function(x) { return removeLocs.indexOf(x) !== -1; })) return {ok: false, reason: 'IN_USE'};
			var land = (own(gUse.byLoc, String(ec.loc)) ? gUse.byLoc[String(ec.loc)] : null) || {type: null};
			var landOk = Refs.nodeCap(land, gUse.extras, gUse.edition, gUse.anytlsUdp)[nodeRequiredCap(r, gUse.kvFlags)] === true;
			var frontsOk = (ec.seq || []).slice(1).every(function(fl) { return Refs.frontCapAt(gUse, fl) === true; });
			if (!landOk || !frontsOk) return {ok: false, reason: 'CAPABILITY_LOSS'};
			return {ok: true, path: ec.path || []};
		}

		if (landHit) {
			if (frontRemIdx.length > 0 && r.front === 'fixed') return {ok: false, reason: 'IN_USE'};
			if (r.front === 'fixed' && r.frontUid !== null && r.frontUid !== undefined && r.frontUid === cid) return {ok: false, reason: 'CANDIDATE_SELF'};
			var r2 = Object.assign({}, r, {binding: 'fixed', uid: cid, locator: cn.locator});
			var c1 = checkChain(g, r2, 'REFERENCE_DANGLING');
			if (!c1.ok) return c1;
			return {ok: true, mode: 'landing', path: c1.path, nextRef: r2, nodeDialerPatch: null};
		}
		if (frontRemIdx.length > 1) return {ok: false, reason: 'IN_USE'};
		if (frontRemIdx.length === 1 || branchBroken) {
			var remIdx = frontRemIdx.length > 0 ? frontRemIdx[0] : 1;
			var r4Inh = (remIdx === 1 && r.role === 'service' && r.family === '6' && r.binding === 'inherit' && r.front === 'inherit')
				? (own(g.refByKey, r.owner + '|' + r.role + '|4') ? g.refByKey[r.owner + '|' + r.role + '|4'] : null) : null;
			var isBranchFront = (r.front === 'fixed' && remIdx === 1) || (r4Inh !== null && r4Inh.front === 'fixed' && remIdx === 1);
			if (isBranchFront) {
				if (seq.length > 0 && cn.locator === seq[0]) return {ok: false, reason: 'CANDIDATE_SELF'};
				var rF = Object.assign({}, r, {front: 'fixed', frontUid: cid});
				var cF = checkChain(g, rF, 'FRONT_DANGLING');
				if (!cF.ok) return cF;
				return {ok: true, mode: 'branch_front', path: cF.path, nextRef: rF, nodeDialerPatch: null};
			}
			var ownerLoc = seq[remIdx - 1], fromLoc = seq[remIdx];
			if (seq.slice(0, remIdx).indexOf(cn.locator) !== -1) return {ok: false, reason: 'CANDIDATE_SELF'};
			var ols = String(ownerLoc);
			var newExtras = Object.assign({}, g.extras || {});
			newExtras[ols] = Object.assign({ssObfs: '', dialerRaw: '', dialerIdent: ''}, newExtras[ols] || {}, {
				dialerRaw: String(cn.locator), dialerIdent: dflt(cn.identity, ''),
			});
			var g2 = Object.assign({}, g, {extras: newExtras});
			var cN = checkChain(g2, r, 'FRONT_DANGLING');
			if (!cN.ok) return cN;
			return {
				ok: true, mode: 'node_front', path: cN.path, nextRef: r,
				nodeDialerPatch: {
					ownerLoc: ownerLoc,
					ownerUid: dflt(own(g.byLoc, ols) ? g.byLoc[ols].uid : null, null),
					fromLoc: fromLoc,
					fromUid: dflt(own(g.byLoc, String(fromLoc)) ? g.byLoc[String(fromLoc)].uid : null, null),
					toLoc: cn.locator,
					toUid: cid,
					toIdent: dflt(cn.identity, ''),
				},
			};
		}
		var rDef = Object.assign({}, r, {binding: 'fixed', uid: cid, locator: cn.locator});
		var cDef = checkChain(g, rDef, 'REFERENCE_DANGLING');
		if (!cDef.ok) return cDef;
		return {ok: true, mode: 'landing', path: cDef.path, nextRef: rDef, nodeDialerPatch: null};
	}

	function evalUnboundDialerCandidate(g, landLoc, cid, removeLocs) {
		var cn = (cid !== null && cid !== undefined && own(g.byUid, cid)) ? g.byUid[cid] : null;
		if (cid === null || cid === undefined || !cn || (cn.state !== null && cn.state !== undefined && cn.state !== 'ready')) return {ok: false, reason: 'CANDIDATE_MISSING'};
		if (removeLocs.indexOf(cn.locator) !== -1) return {ok: false, reason: 'CANDIDATE_SELF'};
		var w = Refs.walkNodeFronts(g, landLoc);
		var seq = w.seq || [], frem = [];
		for (var k = 1; k < seq.length; k++) if (removeLocs.indexOf(seq[k]) !== -1) frem.push(k);
		if (frem.length !== 1) return {ok: false, reason: 'IN_USE'};
		var remIdx = frem[0], ownerLoc = seq[remIdx - 1], fromLoc = seq[remIdx];
		if (seq.slice(0, remIdx).indexOf(cn.locator) !== -1) return {ok: false, reason: 'CANDIDATE_SELF'};
		var ols = String(ownerLoc);
		var newExtras = Object.assign({}, g.extras || {});
		newExtras[ols] = Object.assign({ssObfs: '', dialerRaw: '', dialerIdent: ''}, newExtras[ols] || {}, {
			dialerRaw: String(cn.locator), dialerIdent: dflt(cn.identity, ''),
		});
		var g2 = Object.assign({}, g, {extras: newExtras});
		var w2 = Refs.walkNodeFronts(g2, landLoc);
		if (w2.code !== null && w2.code !== undefined) return {ok: false, reason: w2.code};
		if ((w2.seq || []).some(function(x) { return removeLocs.indexOf(x) !== -1; })) return {ok: false, reason: 'IN_USE'};
		var frontsOk = (w2.seq || []).slice(1).every(function(fl) { return Refs.frontCapAt(g2, fl) === true; });
		if (!frontsOk) return {ok: false, reason: 'CAPABILITY_LOSS'};
		return {
			ok: true, mode: 'node_front',
			path: (w2.seq || []).slice().reverse().map(function(l) { return Refs.keyOfLoc(g2, l); }).slice(0, 8),
			nodeDialerPatch: {
				ownerLoc: ownerLoc,
				ownerUid: dflt(own(g.byLoc, ols) ? g.byLoc[ols].uid : null, null),
				fromLoc: fromLoc,
				fromUid: dflt(own(g.byLoc, String(fromLoc)) ? g.byLoc[String(fromLoc)].uid : null, null),
				toLoc: cn.locator,
				toUid: cid,
				toIdent: dflt(cn.identity, ''),
			},
		};
	}

	function unboundCandidates(g, landLoc, removeLocs) {
		var seen = makeMap(), candidates = [], rejected = {};
		(g.nodes || []).forEach(function(n) {
			var u = dflt(n.uid, null);
			if (u !== null && typeof u === 'string' && seen[u] !== true) {
				seen[u] = true;
				var res = evalUnboundDialerCandidate(g, landLoc, u, removeLocs);
				if (res.ok) candidates.push(u);
				else rejected[u] = res.reason;
			}
		});
		return {candidates: candidates.slice().sort(), rejected: rejected};
	}

	function unboundIndirectForView(viewName, g, removeLocs) {
		var boundLandSet = makeMap();
		(g.refs || []).forEach(function(r) {
			var ec = Refs.expandRefChain(g, r);
			if (ec.kind === 'node' && ec.loc !== null && ec.loc !== undefined) boundLandSet[String(ec.loc)] = true;
		});
		var out = [];
		(g.nodes || []).forEach(function(n) {
			if (!n || n.locator === null || n.locator === undefined) return;
			if (removeLocs.indexOf(n.locator) !== -1) return;
			if (boundLandSet[String(n.locator)] === true) return;
			var w = Refs.walkNodeFronts(g, n.locator);
			var hitFronts = (w.seq || []).slice(1).filter(function(x) { return removeLocs.indexOf(x) !== -1; });
			if (hitFronts.length === 0) return;
			var nKey = Refs.keyOfLoc(g, n.locator);
			var owner = safeLbl(nKey);
			out.push({
				view: viewName, owner: owner, role: 'indirect_landing', family: 'both',
				slotKey: owner + '|indirect_landing|both',
				landingLoc: n.locator, landingUid: dflt(n.uid, null), landingKey: nKey,
				hitFrontLocs: hitFronts,
				hitFrontKeys: uniqSort(hitFronts.map(function(l) { return Refs.keyOfLoc(g, l); })),
				seq: (w.seq || []).slice(),
				path: (w.seq || []).slice().reverse().map(function(l) { return Refs.keyOfLoc(g, l); }).slice(0, 8),
			});
		});
		return out;
	}

	function refreshAdditions(savedNodes, candNodes, refsSubjects, refCtx, refPlan) {
		if (refCtx.mode !== 'ok' || refCtx.inc === null || refCtx.inc === undefined) return {nodes: [], extras: {}};
		var pSrcs = (typeof refCtx.profile === 'string' && refCtx.profile.length > 0) ? [refCtx.profile] : refsSubjects;
		var p0 = (pSrcs.length > 0 ? pSrcs[0] : (refsSubjects.length > 0 ? refsSubjects[0] : 'local'));
		var loc = maxLoc(candNodes) + 1;
		var used = makeMap(), locs = makeMap(), nodesOut = [], extrasOut = {};
		(candNodes || []).forEach(function(n) {
			if (n && n.uid !== null && n.uid !== undefined) used[n.uid] = true;
			if (n && n.locator !== null && n.locator !== undefined) locs[String(n.locator)] = true;
		});
		(refCtx.inc || []).forEach(function(raw) {
			if (!isObj(raw)) return;
			var ni = Refs.normIncoming(raw, p0);
			var src = dflt(ni.source, p0);
			var ident = dflt(ni.identity, null);
			var matchedSaved = (savedNodes || []).some(function(n) {
				return (pSrcs.indexOf(n.source) !== -1 && Refs.refreshIdentMatch(ni, n.identity, n.source)) ||
					(ni.uid !== null && n.uid !== null && n.uid !== undefined && n.uid === ni.uid);
			});
			var collidesSavedLoc = ni.locator !== null && nodeByLoc(savedNodes, ni.locator) !== null;
			if (matchedSaved || collidesSavedLoc) return;
			var aloc = (ni.locator !== null && locs[String(ni.locator)] !== true) ? ni.locator : loc;
			var auid = (ni.uid !== null && used[ni.uid] !== true) ? ni.uid : uniqUid((src + ':' + (ident !== null ? ident : ('new_' + String(aloc)))).slice(0, 120), used);
			used[auid] = true;
			locs[String(aloc)] = true;
			nodesOut.push({uid: auid, source: src, identity: ident, locator: aloc, type: ni.type, state: ident !== null ? 'ready' : 'pending', connectionDigest: null});
			extrasOut[String(aloc)] = {ssObfs: dflt(ni.ssObfs, ''), dialerRaw: nstr(raw._dialer_proxy), dialerIdent: nstr(raw._dialer_proxy_identity)};
			if (aloc >= loc) loc = aloc + 1;
		});
		return {nodes: nodesOut, extras: extrasOut};
	}

	function prepareRestore(rawSubs, uidSubs, rawRestore, savedNodes, mum) {
		var subjPairs = [];
		(savedNodes || []).forEach(function(n) {
			if (n.uid !== null && n.uid !== undefined && uidSubs.indexOf(n.uid) !== -1 && n.identity !== null && n.identity !== undefined) {
				subjPairs.push({source: dflt(n.source, 'local'), identity: n.identity});
			}
		});
		(mum || []).forEach(function(m) {
			if (m.uid !== null && m.uid !== undefined && uidSubs.indexOf(m.uid) !== -1 && m.identity !== null && m.identity !== undefined) {
				subjPairs.push({source: dflt(m.source, 'local'), identity: m.identity});
			}
		});
		(rawSubs || []).forEach(function(s) {
			if (typeof s === 'string' && s.indexOf(':') !== -1) {
				var ix = s.indexOf(':'), src = s.slice(0, ix), ident = s.slice(ix + 1);
				if (src !== '' && ident !== '') subjPairs.push({source: src, identity: ident});
			}
		});
		var allItems = Array.isArray(rawRestore) ? rawRestore : [];
		var locNums = [];
		allItems.forEach(function(raw) {
			if (raw && typeof raw === 'object') {
				var l = Refs.normIncoming(raw, null).locator;
				if (typeof l === 'number') locNums.push(l);
			}
		});
		(savedNodes || []).forEach(function(n) { if (typeof n.locator === 'number') locNums.push(n.locator); });
		var startLoc = (locNums.length === 0 ? 0 : Math.max.apply(null, locNums)) + 1;
		var st = {loc: startLoc, used: makeMap(), restRaw: [], selected: [], excluded: []};
		(savedNodes || []).forEach(function(n) { if (n.uid !== null && n.uid !== undefined) st.used[n.uid] = true; });
		(mum || []).forEach(function(m) { if (m.uid !== null && m.uid !== undefined) st.used[m.uid] = true; });

		allItems.forEach(function(raw, i) {
			if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
				st.excluded.push({index: i, locator: null, source: null, identity: null, reason: 'RESTORE_INVALID_ENTRY'});
				return;
			}
			var ni = Refs.normIncoming(raw, null);
			var ident = dflt(ni.identity, null);
			var srcRaw = dflt(ni.source, null);
			var srcEff = (typeof srcRaw === 'string' && srcRaw.length > 0) ? srcRaw : 'local';
			var loc0 = dflt(ni.locator, null), rawUid = dflt(ni.uid, null);
			var pairHit = subjPairs.some(function(p) { return p.source === srcEff && p.identity === ident; });
			if (ident === null || String(ident) === '') {
				st.excluded.push({index: i, locator: loc0, source: srcEff, identity: null, reason: 'RESTORE_IDENTITY_MISSING'});
				return;
			}
			if (rawSubs.length > 0 && !pairHit) {
				st.excluded.push({index: i, locator: loc0, source: srcEff, identity: ident, reason: 'RESTORE_FILTERED_BY_SUBJECTS'});
				return;
			}
			var sm = null, mm = null, j;
			for (j = 0; j < (savedNodes || []).length; j++) {
				if (savedNodes[j].identity === ident && dflt(savedNodes[j].source, 'local') === srcEff) { sm = savedNodes[j]; break; }
			}
			for (j = 0; j < (mum || []).length; j++) {
				if (mum[j].identity === ident && mum[j].source === srcEff) { mm = mum[j]; break; }
			}
			var lm;
			if (loc0 !== null) lm = {loc: loc0, mode: 'backup_locator'};
			else if (sm !== null) lm = {loc: sm.locator, mode: 'matched_saved_locator'};
			else if (mm !== null && mm.locator !== null && mm.locator !== undefined) lm = {loc: mm.locator, mode: 'matched_meta_locator'};
			else lm = {loc: st.loc, mode: 'assigned_new_locator'};

			var um;
			if (rawUid !== null) um = {uid: rawUid, assigned: false};
			else if (sm !== null && sm.uid !== null && sm.uid !== undefined) um = {uid: sm.uid, assigned: false};
			else if (mm !== null && mm.uid !== null && mm.uid !== undefined) um = {uid: mm.uid, assigned: false};
			else um = {uid: uniqUid(('lr.' + safeLbl(srcEff) + '.' + safeLbl(ident)).slice(0, 120), st.used), assigned: true};

			var prep = Object.assign({}, raw, {locator: lm.loc, _id: String(lm.loc), uid: um.uid, identity: ident, source: srcEff});
			st.restRaw.push(prep);
			st.selected.push({index: i, locator: lm.loc, source: srcEff, identity: ident, uid: um.uid, locatorMode: lm.mode, uidAssigned: um.assigned});
			if (um.uid !== null) st.used[um.uid] = true;
			st.loc = (typeof lm.loc === 'number' && lm.loc >= st.loc) ? (lm.loc + 1) : st.loc;
		});
		return {restRaw: st.restRaw, selected: st.selected, excluded: st.excluded};
	}

	function buildLifecycleStage1(vp) {
		if (!Refs) throw new Error('Fss4Reference requires Fss4Refs for stage1 building');
		var req = vp.req, sv = vp.savedView, savedNodes = sv.nodes || [];
		var candBaseIn = vp.candViewBase;
		var candBase = Object.keys(req.draftKv || {}).length > 0 ? candBaseIn : sv;
		var candBaseRefs = candBase.refs || [];
		var draftBaseAll = Refs.overlayDraft(candBaseRefs, req.draftRefs || []);
		var refsOp = req.op === 'profile.disable' ? 'subscription.refresh' : req.op;
		var rawSubjects = req.subjects || [];
		var refsSubjects = [];
		rawSubjects.forEach(function(s) {
			var mapped = s;
			if (typeof s === 'string' && s.indexOf('loc:') === 0) {
				var tail = s.slice(4), ll = /^\d+$/.test(tail) ? parseInt(tail, 10) : null;
				var mn = nodeByLoc(savedNodes, ll);
				if (mn && mn.uid !== null && mn.uid !== undefined) mapped = mn.uid;
			}
			if (refsSubjects.indexOf(mapped) === -1) refsSubjects.push(mapped);
		});
		var simRaw = Object.assign({}, req.sim || {});
		if (req.op === 'profile.disable') {
			simRaw.refreshResult = (req.sim && req.sim.refreshResult) ? req.sim.refreshResult : {status: 'unchanged', profile: refsSubjects.length > 0 ? refsSubjects[0] : null};
		}
		var simBase = Object.assign({}, simRaw, {nodeOverrides: isObj(simRaw.nodeOverrides) ? simRaw.nodeOverrides : {}});
		var refCtx = Refs.refreshContext(refsOp, simBase);
		var candidateId = dflt(req.candidateId, null);
		var baseEd = vp.baseEdition || 'full';
		var capEd = req.nextEdition || baseEd;
		var au = vp.anytlsUdp || '0';
		var gCandBase = Refs.makeGraph(candBase, {}, au, capEd, false);

		var delRes = Refs.subjectResolve(savedNodes, vp.metaUidMap || [], refsSubjects), subjInfo;
		if (refsOp === 'delete' || refsOp === 'batch.delete') subjInfo = delRes;
		else if (refsOp === 'profile.purge' || refsOp === 'profile.remove') {
			var unresIdx = [];
			refsSubjects.forEach(function(s, i) {
				if (!savedNodes.some(function(n) { return n.source === s; })) unresIdx.push(i);
			});
			subjInfo = {
				unresIdx: unresIdx,
				locs: refsOp === 'profile.purge' ? savedNodes.filter(function(n) { return refsSubjects.indexOf(n.source) !== -1; }).map(function(n) { return n.locator; }) : [],
				conflicts: [],
			};
		} else subjInfo = {unresIdx: [], locs: [], conflicts: []};
		var refPlan = Refs.refreshPlan(savedNodes, refsSubjects, refCtx);
		var baseRemoveLocs = Refs.mergeUniqueLocs(subjInfo.locs.concat(refPlan.extraRem || []));

		var lcPlan = planLocalCopies(req, refsOp, candBase.nodes || [], candBase.extras || {}, draftBaseAll, gCandBase);
		var candCopiesExtras = applyDialerPatches(Object.assign({}, candBase.extras || {}, lcPlan.extras), lcPlan.nodeDialerUpdates);
		var candWithCopies = Object.assign({}, candBase, {
			nodes: (candBase.nodes || []).concat(lcPlan.nodes),
			extras: candCopiesExtras,
		});
		var gLocBase = Refs.makeGraph(Object.assign({}, candWithCopies, {refs: draftBaseAll}), {}, au, capEd, false);

		var locLocs = [], locSkipped = [], locIssues = [];
		(req.repairs || []).forEach(function(rp) {
			if (rp.action !== 'local' || refsOp === 'profile.remove') return;
			var sk = slotKey(rp), targetLocs = [];
			if (rp.role === 'indirect_landing') {
				var un = null;
				for (var ui = 0; ui < (candWithCopies.nodes || []).length; ui++) {
					var candN = candWithCopies.nodes[ui];
					if (safeLbl(Refs.keyOfLoc(gLocBase, candN.locator)) === rp.owner) { un = candN; break; }
				}
				if (un) {
					var uw = Refs.walkNodeFronts(gLocBase, un.locator);
					targetLocs = (uw.seq || []).slice(1).filter(function(x) { return baseRemoveLocs.indexOf(x) !== -1; });
				}
			} else {
				var dr = refAt(draftBaseAll, sk);
				if (dr) {
					var ec = Refs.expandRefChain(gLocBase, dr);
					var hitBase = (ec.seq || []).filter(function(x) { return baseRemoveLocs.indexOf(x) !== -1; });
					if (hitBase.length > 0) targetLocs = hitBase;
					else if (ec.loc !== null && ec.loc !== undefined && nodeByLoc(candWithCopies.nodes, ec.loc) !== null) targetLocs = [ec.loc];
				}
			}
			if (targetLocs.length > 0) {
				targetLocs.forEach(function(tl) { if (locLocs.indexOf(tl) === -1) locLocs.push(tl); });
			} else {
				locSkipped.push({owner: rp.owner, role: rp.role, family: rp.family, action: 'local', reason: 'LOCALIZE_TARGET_MISSING'});
				locIssues.push({code: 'LOCALIZE_TARGET_MISSING', path: pathStr('repairs.' + sk.replace(/\|/g, '.'))});
			}
		});
		var localizeLocs = locLocs.slice().sort(function(a, b) { return a - b; });
		var removeLocs = baseRemoveLocs.filter(function(l) { return localizeLocs.indexOf(l) === -1; });

		var restPrep = prepareRestore(rawSubjects, refsSubjects, simBase.restoreNodes || [], savedNodes, vp.metaUidMap || []);
		var restoreHasInput = !!(own(req.sim || {}, 'restoreNodes') && Array.isArray((req.sim || {}).restoreNodes));
		var simForRefs = Object.assign({}, simBase);
		if (refsOp === 'restore') simForRefs.restoreNodes = restoreHasInput ? deepClone(restPrep.restRaw) : null;

		var simOvBase = Object.assign({}, simForRefs.nodeOverrides || {});
		Object.keys(refPlan.ov || {}).forEach(function(k) {
			simOvBase[k] = Object.assign({}, simOvBase[k] || {}, refPlan.ov[k]);
		});
		var mergedOv = Refs.normOverrides(simOvBase);
		var candBase1 = Refs.applyOverrides(candWithCopies, mergedOv);
		var candLocNodes = (candBase1.nodes || []).map(function(n) {
			return localizeLocs.indexOf(n.locator) !== -1 ? Object.assign({}, n, {source: 'local'}) : n;
		});
		var candLocView = Object.assign({}, candBase1, {nodes: candLocNodes});
		var refreshAdd = refsOp === 'subscription.refresh'
			? refreshAdditions(savedNodes, candLocView.nodes || [], refsSubjects, refCtx, refPlan)
			: {nodes: [], extras: {}};
		var candPostRefresh = Object.assign({}, candLocView, {
			nodes: (candLocView.nodes || []).concat(refreshAdd.nodes),
			extras: Object.assign({}, candLocView.extras || {}, refreshAdd.extras),
		});

		var restInRaw = refsOp === 'restore' ? restPrep.restRaw : [];
		var quarRestoreIn = [];
		if (refsOp === 'edition.change' && req.nextEdition === 'full') {
			var qAll = Refs.normQuarantineList(vp.metaQuarantine || []).concat(Refs.normQuarantineList(simForRefs.quarantineIndex || []));
			var seenQ = makeMap();
			qAll.forEach(function(q) {
				var qk = String(q.locator) + '|' + dflt(q.uid, '');
				if (!seenQ[qk]) { seenQ[qk] = true; quarRestoreIn.push(q); }
			});
		}
		var restAcc0;
		if (refsOp === 'restore') restAcc0 = Refs.restoreApply(candPostRefresh, restInRaw);
		else if (quarRestoreIn.length > 0) restAcc0 = Refs.restoreApply(candPostRefresh, quarRestoreIn);
		else restAcc0 = {nodes: candPostRefresh.nodes, extras: candPostRefresh.extras, conflicts: []};
		var propNodesLocal = restAcc0.nodes.map(function(n) {
			return localizeLocs.indexOf(n.locator) !== -1 ? Object.assign({}, n, {source: 'local'}) : n;
		});
		var restAcc = Object.assign({}, restAcc0, {nodes: propNodesLocal});

		var profUnbind = [];
		if (req.op === 'profile.remove') {
			savedNodes.forEach(function(n) {
				if (refsSubjects.indexOf(n.source) !== -1) profUnbind.push({uid: dflt(n.uid, null), locator: n.locator, identity: dflt(n.identity, null), fromSource: n.source, toSource: 'local'});
			});
		}
		var rowLocalUnbind = savedNodes.filter(function(n) { return localizeLocs.indexOf(n.locator) !== -1; })
			.map(function(n) { return {uid: dflt(n.uid, null), locator: n.locator, identity: dflt(n.identity, null), fromSource: n.source, toSource: 'local'}; });
		var unbindList = [];
		profUnbind.concat(rowLocalUnbind).forEach(function(u) {
			if (!unbindList.some(function(x) { return x.locator === u.locator; })) unbindList.push(u);
		});

		var afterBasePrePatchView = Object.assign({}, candPostRefresh, {nodes: restAcc.nodes, extras: restAcc.extras});
		var gCandEval = Refs.makeGraph(Object.assign({}, afterBasePrePatchView, {refs: draftBaseAll}), {}, au, capEd, false);
		var repBySlotStage = makeMap();
		(req.repairs || []).forEach(function(rp) { repBySlotStage[slotKey(rp)] = rp; });

		var batchRes = {list: draftBaseAll.map(deepClone), applied: [], rejected: [], dialerPatches: []};
		if (candidateId !== null) {
			draftBaseAll.forEach(function(dr, i) {
				var dsk = slotKey(dr);
				if (own(repBySlotStage, dsk)) return;
				var cr0 = Refs.expandRefChain(gCandEval, dr);
				var hitR = (cr0.seq || []).some(function(x) { return removeLocs.indexOf(x) !== -1; }) ||
					(dr.locator !== null && dr.locator !== undefined && removeLocs.indexOf(dr.locator) !== -1);
				if (hitR && (dr.binding === 'fixed' || dr.binding === 'follow' || dr.binding === 'inherit')) {
					var ev = evalSlotCandidate(gCandEval, dr, candidateId, removeLocs);
					if (dr.binding === 'follow' || dr.binding === 'inherit') {
						if (ev.ok && ev.mode === 'branch_front') {
							batchRes.list[i] = deepClone(ev.nextRef);
							batchRes.applied.push(dsk);
						} else if (ev.ok && ev.mode === 'node_front' && ev.nodeDialerPatch) {
							batchRes.dialerPatches.push(ev.nodeDialerPatch);
							batchRes.applied.push(dsk);
						}
					} else {
						if (ev.ok) {
							if (ev.mode === 'node_front' && ev.nodeDialerPatch) {
								batchRes.dialerPatches.push(ev.nodeDialerPatch);
								batchRes.applied.push(dsk);
							} else {
								batchRes.list[i] = deepClone(ev.nextRef);
								batchRes.applied.push(dsk);
							}
						} else {
							batchRes.rejected.push({owner: dr.owner, role: dr.role, family: dr.family, reason: ev.reason});
						}
					}
				}
			});
		}

		var afterCopyList = batchRes.list.map(deepClone);
		Object.keys(lcPlan.bySlot).forEach(function(sk) {
			for (var i = 0; i < afterCopyList.length; i++) {
				if (slotKey(afterCopyList[i]) === sk) {
					afterCopyList[i] = Object.assign({}, afterCopyList[i], {binding: 'fixed', uid: lcPlan.bySlot[sk].uid, locator: lcPlan.bySlot[sk].locator});
					break;
				}
			}
		});
		Object.keys(lcPlan.byFrontSlot).forEach(function(sk) {
			for (var i = 0; i < afterCopyList.length; i++) {
				if (slotKey(afterCopyList[i]) === sk) {
					afterCopyList[i] = Object.assign({}, afterCopyList[i], {front: 'fixed', frontUid: lcPlan.byFrontSlot[sk].frontUid});
					break;
				}
			}
		});

		var rpList = afterCopyList.map(deepClone), rpSkipped = locSkipped.map(deepClone);
		var rpDialerPatches = lcPlan.nodeDialerUpdates.concat(batchRes.dialerPatches).map(deepClone);
		(req.repairs || []).forEach(function(rp) {
			var sk = slotKey(rp);
			if (rp.role === 'indirect_landing') {
				var un = null;
				for (var ui = 0; ui < (afterBasePrePatchView.nodes || []).length; ui++) {
					var candN = afterBasePrePatchView.nodes[ui];
					if (safeLbl(Refs.keyOfLoc(gCandEval, candN.locator)) === rp.owner) { un = candN; break; }
				}
				if (!un) {
					if (rp.action !== 'local') rpSkipped.push({owner: rp.owner, role: rp.role, family: rp.family, action: rp.action, reason: 'SLOT_NOT_FOUND'});
					return;
				}
				if (rp.action === 'retain' || rp.action === 'local' || rp.action === 'pause') return;
				if (rp.action === 'replace') {
					var cidU = dflt(rp.candidateId, candidateId);
					var evU = evalUnboundDialerCandidate(gCandEval, un.locator, cidU, removeLocs);
					if (evU.ok && evU.nodeDialerPatch) rpDialerPatches.push(evU.nodeDialerPatch);
					else rpSkipped.push({owner: rp.owner, role: rp.role, family: rp.family, action: rp.action, reason: dflt(evU.reason, 'CANDIDATE_MISSING')});
				}
				return;
			}
			var ix = -1;
			for (var i = 0; i < rpList.length; i++) if (slotKey(rpList[i]) === sk) { ix = i; break; }
			if (ix < 0) {
				if (rp.action !== 'local') rpSkipped.push({owner: rp.owner, role: rp.role, family: rp.family, action: rp.action, reason: 'SLOT_NOT_FOUND'});
				return;
			}
			if (rp.action === 'retain') {
				rpList[ix] = deepClone(refAt(draftBaseAll, sk) || rpList[ix]);
				return;
			}
			if (rp.action === 'local') return;
			if (rp.action === 'pause') {
				rpList[ix] = Object.assign({}, deepClone(refAt(draftBaseAll, sk) || rpList[ix]), {active: false});
				return;
			}
			if (rp.action === 'replace') {
				var cid = dflt(rp.candidateId, candidateId);
				var origR = refAt(draftBaseAll, sk) || rpList[ix];
				var ev = evalSlotCandidate(gCandEval, origR, cid, removeLocs);
				if (ev.ok) {
					if (ev.mode === 'node_front' && ev.nodeDialerPatch) {
						rpList[ix] = deepClone(origR);
						rpDialerPatches.push(ev.nodeDialerPatch);
					} else {
						rpList[ix] = deepClone(ev.nextRef);
					}
				} else {
					rpSkipped.push({owner: rp.owner, role: rp.role, family: rp.family, action: rp.action, reason: ev.reason});
				}
			}
		});
		var finalDraftRefs = rpList;
		var nodeDialerChanges = dedupDialerPatches(rpDialerPatches);
		var afterExtrasPatched = applyDialerPatches(afterBasePrePatchView.extras, nodeDialerChanges);
		var afterBaseView = Object.assign({}, afterBasePrePatchView, {extras: afterExtrasPatched});
		var candPatchedExtras = applyDialerPatches(candPostRefresh.extras, nodeDialerChanges);
		var candPatchedView = Object.assign({}, candPostRefresh, {extras: candPatchedExtras});

		var slotKeysSet = makeMap();
		(sv.refs || []).forEach(function(r) { slotKeysSet[slotKey(r)] = true; });
		(draftBaseAll || []).forEach(function(r) { slotKeysSet[slotKey(r)] = true; });
		((vp.loadedView && vp.loadedView.refs) || []).forEach(function(r) { slotKeysSet[slotKey(r)] = true; });
		var slotKeys = Object.keys(slotKeysSet).sort();

		var slotRefMap = makeMap(), savedSlotRefs = makeMap(), loadedSlotRefs = makeMap();
		slotKeys.forEach(function(sk) { slotRefMap[sk] = refAt(finalDraftRefs, sk) || refAt(draftBaseAll, sk) || refAt(sv.refs, sk); });
		(sv.refs || []).forEach(function(r) { savedSlotRefs[slotKey(r)] = r; });
		((vp.loadedView && vp.loadedView.refs) || []).forEach(function(r) { loadedSlotRefs[slotKey(r)] = r; });

		var gSaved = Refs.makeGraph(sv, vp.roleBindings || {}, au, baseEd, false);
		var gDraftBase = Refs.makeGraph(Object.assign({}, afterBasePrePatchView, {refs: draftBaseAll}), {}, au, capEd, false);
		var gDraftFinal = Refs.makeGraph(Object.assign({}, afterBaseView, {refs: finalDraftRefs}), {}, au, capEd, false);
		var savedPaths = makeMap(), loadedPaths = makeMap(), draftOldPaths = makeMap();
		(sv.refs || []).forEach(function(r) { savedPaths[slotKey(r)] = Refs.expandRefChain(gSaved, r).path; });
		if (vp.loadedView !== null && vp.loadedView !== undefined) {
			var gl = Refs.makeGraph(vp.loadedView, {}, au, capEd, false);
			(vp.loadedView.refs || []).forEach(function(r) { loadedPaths[slotKey(r)] = Refs.expandRefChain(gl, r).path; });
		}
		(draftBaseAll || []).forEach(function(r) { draftOldPaths[slotKey(r)] = Refs.expandRefChain(gDraftBase, r).path; });

		var draftFinalPaths = makeMap();
		finalDraftRefs.forEach(function(r) { draftFinalPaths[slotKey(r)] = Refs.expandRefChain(gDraftFinal, r).path; });
		var oldPaths = makeMap(), slotRefs = makeMap(), candidatesBySlot = makeMap();
		var candListView = Object.assign({}, afterBasePrePatchView, {refs: draftBaseAll});
		slotKeys.forEach(function(sk) {
			oldPaths['saved|' + sk] = savedPaths[sk] || [];
			oldPaths['loaded|' + sk] = loadedPaths[sk] || [];
			oldPaths['draft|' + sk] = draftOldPaths[sk] || [];
			var srSaved = savedSlotRefs[sk] || slotRefMap[sk], srLoaded = loadedSlotRefs[sk] || slotRefMap[sk], srDraft = refAt(finalDraftRefs, sk) || slotRefMap[sk];
			if (srSaved) slotRefs['saved|' + sk] = srSaved;
			if (srLoaded) slotRefs['loaded|' + sk] = srLoaded;
			if (srDraft) slotRefs['draft|' + sk] = srDraft;
			var dr0 = refAt(draftBaseAll, sk) || refAt(sv.refs, sk) || slotRefMap[sk];
			if (dr0) {
				var ecPre = Refs.expandRefChain(gDraftBase, dr0);
				var hitRem = (ecPre.seq || []).some(function(x) { return removeLocs.indexOf(x) !== -1; });
				var hitBaseRem = (ecPre.seq || []).some(function(x) { return baseRemoveLocs.indexOf(x) !== -1; });
				var effRemLocs = (!hitRem && hitBaseRem) ? baseRemoveLocs : removeLocs;
				var cl = Refs.listRepairCandidates(candListView, dr0, effRemLocs, vp.roleBindings || {}, au, capEd);
				candidatesBySlot[sk] = {candidates: (cl.candidates || []).slice().sort(), rejected: cl.rejected || {}};
			}
		});

		var unboundSaved = unboundIndirectForView('saved', gSaved, removeLocs);
		var unboundDraft = unboundIndirectForView('draft', gDraftFinal, removeLocs);
		unboundSaved.forEach(function(ub) {
			candidatesBySlot[ub.slotKey] = unboundCandidates(gDraftBase, ub.landingLoc, removeLocs);
		});
		var lNorm = Refs.normLoaded({kvProvided: vp.loadedView !== null && vp.loadedView !== undefined, kvDigest: dflt(vp.loadedKvSha, null), evidence: dflt(vp.loadedEvidence, null), view: vp.loadedView}, req.epoch);
		var unboundLoaded = (lNorm.known === true && vp.loadedView !== null && vp.loadedView !== undefined)
			? unboundIndirectForView('loaded', Refs.makeGraph(vp.loadedView, {}, au, capEd, false), removeLocs) : [];

		var disableAffectedRefs = [];
		if (req.op === 'profile.disable') {
			(sv.refs || []).forEach(function(r) {
				var cr = Refs.expandRefChain(gSaved, r);
				if (profileChainHit(gSaved, cr.seq, refsSubjects)) disableAffectedRefs.push({view: 'saved', owner: r.owner, role: r.role, family: r.family, path: cr.path});
			});
			if (lNorm.known === true && vp.loadedView !== null && vp.loadedView !== undefined) {
				var gl2 = Refs.makeGraph(vp.loadedView, {}, au, capEd, false);
				(vp.loadedView.refs || []).forEach(function(r) {
					var cr = Refs.expandRefChain(gl2, r);
					if (profileChainHit(gl2, cr.seq, refsSubjects)) disableAffectedRefs.push({view: 'loaded', owner: r.owner, role: r.role, family: r.family, path: cr.path});
				});
			}
			finalDraftRefs.forEach(function(r) {
				var cr = Refs.expandRefChain(gDraftFinal, r);
				if (profileChainHit(gDraftFinal, cr.seq, refsSubjects)) disableAffectedRefs.push({view: 'draft', owner: r.owner, role: r.role, family: r.family, path: cr.path});
			});
		}

		var ug = Refs.buildUsageGraph(sv, vp.roleBindings || {}, au, baseEd).nodeConsumers || {};
		var consumerMap0 = makeMap();
		Object.keys(ug).forEach(function(k) { consumerMap0[k] = ug[k].slice(); });
		unboundSaved.forEach(function(ub) {
			ub.hitFrontKeys.forEach(function(fk) {
				if (!consumerMap0[fk]) consumerMap0[fk] = [];
				consumerMap0[fk].push(ub.slotKey);
			});
		});
		var consumerMap = makeMap();
		Object.keys(consumerMap0).forEach(function(k) { consumerMap[k] = uniqSort(consumerMap0[k]); });

		var removedKeys = removeLocs.map(function(rl) { return Refs.keyOfLoc(gSaved, rl); });
		var modelCandidateId = (req.repairs || []).length > 0 ? null : candidateId;
		var effBefore = Refs.effectiveRules(sv, [], au, baseEd, null).length;
		var effAfterView = Object.assign({}, afterBaseView, {refs: finalDraftRefs});
		var effAfter = Refs.effectiveRules(effAfterView, removeLocs, au, capEd, modelCandidateId).length;
		var draftUnresolvedSlots = [];
		finalDraftRefs.forEach(function(dr) {
			if (!(dr.active === true && (dr.binding === 'fixed' || dr.binding === 'follow' || dr.binding === 'inherit' || dr.binding === 'legacy'))) return;
			var ec = Refs.expandRefChain(gDraftFinal, dr);
			var hit = (ec.seq || []).some(function(x) { return removeLocs.indexOf(x) !== -1; });
			if ((ec.code !== null && ec.code !== undefined) || hit) draftUnresolvedSlots.push(slotKey(dr));
		});
		draftUnresolvedSlots = uniqSort(draftUnresolvedSlots);

		var mergedKv = applyKvPatch(canonKv(req.savedKv), req.draftKv);
		var ro = req.routeOptions || {};
		var p6kv = mergedKv.ss_basic_proxy_ipv6_priority;
		var routesReqData = {
			snapshotId: req.snapshotId, epoch: deepClone(req.epoch), view: 'draft',
			resolver: (ro.resolver === 'china' || ro.resolver === 'smart') ? ro.resolver : 'china',
			nodeV4Only: typeof ro.nodeV4Only === 'boolean' ? ro.nodeV4Only : String(dflt(mergedKv.ss_basic_node_ipv4_only, '')) === '1',
			entry6: typeof ro.entry6 === 'boolean' ? ro.entry6 : String(dflt(mergedKv.ss_basic_proxy_ipv6, '')) === '1',
			policy6: (ro.policy6 === 'override' || ro.policy6 === 'fallback') ? ro.policy6 : ((p6kv === 'override' || p6kv === 'fallback') ? p6kv : 'fallback'),
		};
		var rs0 = isObj(req.routeSnapshot) ? req.routeSnapshot : {};
		var rsNodes = rs0.nodes || [];
		var routeNodes = (afterBaseView.nodes || []).filter(function(n) { return removeLocs.indexOf(n.locator) === -1; }).map(function(n) { return routeNode(n, rsNodes); });
		var ruleOwnersSet = makeMap();
		finalDraftRefs.forEach(function(r) { if (Refs.isRuleRef(r)) ruleOwnersSet[r.owner] = true; });
		var ruleOwners = Object.keys(ruleOwnersSet).sort();
		var kvRules = parseKvRules(mergedKv);
		var prefOrder0 = (Array.isArray(rs0.rules) && rs0.rules.length > 0)
			? rs0.rules.filter(isObj).map(function(r) { return String(dflt(r.id, dflt(r.ruleId, dflt(r.owner, '')))); }).filter(function(s) { return s !== ''; })
			: kvRules.map(function(r) { return r.id; });
		var orderedRuleOwners = [];
		prefOrder0.concat(ruleOwners).forEach(function(rid) {
			if (ruleOwners.indexOf(rid) !== -1 && orderedRuleOwners.indexOf(rid) === -1) orderedRuleOwners.push(rid);
		});
		var routeRules = orderedRuleOwners.map(function(rid) {
			var kvR = null, rsR = null;
			for (var ki = 0; ki < kvRules.length; ki++) if (kvRules[ki].id === rid) { kvR = kvRules[ki]; break; }
			if (Array.isArray(rs0.rules)) {
				for (var ri = 0; ri < rs0.rules.length; ri++) {
					var candR = rs0.rules[ri];
					if (isObj(candR) && String(dflt(candR.id, dflt(candR.ruleId, dflt(candR.owner, '')))) === rid) { rsR = candR; break; }
				}
			}
			var anyAct = finalDraftRefs.some(function(r) { return Refs.isRuleRef(r) && r.owner === rid && r.active === true; });
			return Object.assign({}, kvR ? deepClone(kvR) : {}, rsR ? deepClone(rsR) : {}, {id: rid, enabled: anyAct ? 1 : 0});
		});
		var viewDraft = {
			nodes: routeNodes, refs: finalDraftRefs, kv: mergedKv, rules: routeRules,
			extras: deepClone(afterBaseView.extras || {}), fronts: deepClone(afterBaseView.fronts || {}),
			acl: (isObj(rs0.acl) || Array.isArray(rs0.acl)) ? deepClone(rs0.acl) : {rows: [], mainMode: 7, dnsHijack: true},
			capabilities: isObj(rs0.capabilities) ? deepClone(rs0.capabilities) : {udp: true, ext: true, mangle: true, entry6: true, tproxy6: true},
			global6: dflt(rs0.global6, null),
		};
		var viewsObj = Object.assign({}, rs0.views || {}, {draft: viewDraft});
		var routesSnap = Object.assign({}, deepClone(rs0), {
			snapshotId: routesReqData.snapshotId, epoch: deepClone(routesReqData.epoch),
			schema: dflt(rs0.schema, dflt(vp.schemaNum, 2)), edition: req.nextEdition || baseEd,
			nodes: routeNodes, refs: finalDraftRefs, kv: mergedKv, rules: routeRules,
			views: viewsObj, draft: {kv: {}, refs: [], replaceRefs: false}, params: {},
		});

		var modelSubjects;
		if (refsOp === 'restore') modelSubjects = [];
		else if (localizeLocs.length > 0 && (refsOp === 'delete' || refsOp === 'batch.delete' || refsOp === 'profile.purge')) {
			modelSubjects = uniqSort(removeLocs.map(function(l) { var n = nodeByLoc(savedNodes, l); return n && n.uid !== null && n.uid !== undefined ? n.uid : null; }).filter(function(u) { return u !== null; }));
		} else modelSubjects = refsSubjects.slice();
		var modelOp = (localizeLocs.length > 0 && refsOp === 'profile.purge') ? 'batch.delete' : refsOp;

		var postModel = {
			req: {snapshotId: req.snapshotId, epoch: deepClone(req.epoch), op: modelOp, subjects: modelSubjects, candidateId: modelCandidateId, nextEdition: dflt(req.nextEdition, null), draftRefs: deepClone(finalDraftRefs)},
			anytlsUdp: au, edition: baseEd,
			hasKvPatch: Object.keys(req.draftKv || {}).length > 0 || lcPlan.nodes.length > 0 || nodeDialerChanges.length > 0 || refreshAdd.nodes.length > 0,
			metaUidMap: deepClone(vp.metaUidMap || []), roleBindings: deepClone(vp.roleBindings || {}),
			metaTombstones: deepClone(vp.metaTombstones || []), metaQuarantine: deepClone(vp.metaQuarantine || []),
			saved: sv, candidate: candPatchedView,
			loaded: {kvProvided: vp.loadedView !== null && vp.loadedView !== undefined, kvDigest: dflt(vp.loadedKvSha, null), evidence: dflt(vp.loadedEvidence, null), view: vp.loadedView},
			sim: deepClone(simForRefs),
		};
		var baseModel = deepClone(postModel);
		baseModel.req.draftRefs = deepClone(draftBaseAll);
		baseModel.candidate = deepClone(candPostRefresh);
		var bgModel = deepClone(postModel);
		bgModel.hasKvPatch = false;
		bgModel.candidate = sv;
		bgModel.sim.nodeOverrides = {};
		bgModel.req.draftRefs = [];
		bgModel.req.candidateId = null;

		var restorePlan = {
			requestedSubjects: deepClone(rawSubjects), selected: deepClone(restPrep.selected), excluded: deepClone(restPrep.excluded),
			mergeConflicts: deepClone(restAcc.conflicts || []), conflictCount: (restAcc.conflicts || []).length,
			missingInput: refsOp === 'restore' ? !restoreHasInput : false,
		};

		return {
			req: deepClone(req), refsOp: refsOp, refsSubjects: refsSubjects,
			postModel: postModel, baseModel: baseModel, bgModel: bgModel,
			removeLocs: removeLocs, baseRemoveLocs: baseRemoveLocs, removedKeys: removedKeys, unbindList: unbindList, localizeLocs: localizeLocs,
			localCopies: lcPlan.copies, localCopyIssues: lcPlan.issues.concat(locIssues).map(function(i) { return {code: i.code, path: i.path}; }),
			nodeDialerChanges: nodeDialerChanges,
			skippedRepairs: rpSkipped, proposedNodes: restAcc.nodes, proposedExtras: afterBaseView.extras,
			draftBaseRefs: draftBaseAll, proposedRefsDraft: finalDraftRefs, candBaseRefs: candBaseRefs,
			oldPaths: mapToObj(oldPaths), slotRefs: mapToObj(slotRefs), candidatesBySlot: mapToObj(candidatesBySlot), consumerMap: mapToObj(consumerMap),
			draftFinalPaths: mapToObj(draftFinalPaths),
			unboundIndirect: unboundSaved.concat(unboundLoaded, unboundDraft),
			disableAffectedRefs: disableAffectedRefs,
			routesReqData: routesReqData, routesSnap: routesSnap,
			activeRulesBefore: effBefore, activeRulesAfter: effAfter,
			loadedKnown: lNorm.known === true, loadedReason: lNorm.reason, loadedUnknown: lNorm.known !== true,
			refreshMode: refCtx.mode, refreshProfile: refCtx.profile,
			disabledSources: uniqSort((req.disabledSources || []).concat(req.op === 'profile.disable' ? refsSubjects : [])),
			refsPlanOptions: Refs.repairOptions(refsOp, true),
			draftUnresolvedSlots: draftUnresolvedSlots, restorePlan: restorePlan,
			candidatePlan: {candidateId: candidateId, appliedSlots: batchRes.applied || [], rejectedSlots: batchRes.rejected || []},
		};
	}

	function updateFields(n, pn, oldEx, newEx, savedKv, mergedKv, incDoc, ovRaw) {
		var loc = n.locator;
		var oldLegacy = String(dflt(savedKv && savedKv.fss_data_schema, '')) !== '2';
		var newLegacy = String(dflt(mergedKv && mergedKv.fss_data_schema, '')) !== '2';
		var oldDoc = kvNodeDoc(savedKv, loc);
		var candDoc = kvNodeDoc(mergedKv, loc);
		var ovObj = isObj(ovRaw) ? (own(ovRaw, String(loc)) ? ovRaw[String(loc)] : (n.uid !== null && n.uid !== undefined && own(ovRaw, n.uid) ? ovRaw[n.uid] : null)) : null;
		var out = [];
		if (dflt(pn.type, null) !== dflt(n.type, null)) out.push('type');
		if (dflt(newEx.ssObfs, '') !== dflt(oldEx.ssObfs, '')) out.push('ssObfs');
		if (dflt(newEx.dialerRaw, '') !== dflt(oldEx.dialerRaw, '') || dflt(newEx.dialerIdent, '') !== dflt(oldEx.dialerIdent, '')) out.push('_dialer_proxy');
		TRACKED_FIELDS.forEach(function(f) {
			var ov = normFieldVal(oldDoc, f, oldLegacy);
			if (own(candDoc, f) && ov !== normFieldVal(candDoc, f, newLegacy)) out.push(f === 'ss_obfs' ? 'ssObfs' : f);
			if (isObj(incDoc) && own(incDoc, f) && ov !== normFieldVal(incDoc, f, false)) out.push(f === 'ss_obfs' ? 'ssObfs' : f);
			if (isObj(ovObj) && own(ovObj, f) && ov !== nstr(ovObj[f])) out.push(f === 'ss_obfs' ? 'ssObfs' : f);
		});
		return uniqSort(out);
	}
	function detSortKey(d) { return [viewRank(d.view), d.owner, d.role, d.family, d.reason, d.status, d.path.join(',')]; }
	function cmpTuple(a, b) {
		for (var i = 0; i < a.length; i++) {
			if (a[i] !== b[i]) return (typeof a[i] === 'number') ? (a[i] - b[i]) : cmpStr(String(a[i]), String(b[i]));
		}
		return 0;
	}
	function vc(arr, st) { return arr.filter(function(x) { return x.status === st; }).length; }
	function jqStrOr(s, fallback) { return nstr(s).replace(/[^A-Z0-9_]/g, '_').slice(0, 64); }
	function jqPathClean(s) { return nstr(s).replace(/[^A-Za-z0-9_.:-]/g, '_').slice(0, 128); }

	function riskFor(imp) {
		var r = imp.reason;
		if (imp.status === 'blocked' || imp.status === 'unknown') {
			if (/IDENTITY_MISMATCH|AMBIGUOUS|MERGE_CONFLICT|TOMBSTONE/.test(r)) return {level: 'high', label: '身份冲突阻断'};
			if (imp.status === 'unknown' || /^LOADED_/.test(r)) return {level: 'high', label: '已加载状态未知'};
			if (r === 'RECOMPILATION_REQUIRED') return {level: 'high', label: '末条有效规则需重编译'};
			if (r === 'CAPABILITY_LOSS' || r === 'ACTIVE_UNSUPPORTED') return {level: 'high', label: '协议或能力不兼容'};
			if (r === 'CHAIN_CYCLE' || r === 'CHAIN_DEPTH') return {level: 'high', label: '前置成环或超深'};
			if (r === 'IN_USE') return {level: 'high', label: '在用引用未解决'};
			return {level: 'high', label: '引用阻断'};
		}
		if (r === 'RECOMPILATION_REQUIRED' && imp.status === 'ok') return {level: 'low', label: '重编译校验通过'};
		if (r === 'SOURCE_DISABLED_KEEP_NODES') return {level: 'low', label: '来源已停用（节点保留）'};
		if (r === 'INDIRECT_DIALER_REMOVED') return {level: 'medium', label: '间接落地前置受影响'};
		if (r === 'KEEP_OLD_ON_SYNC_FAIL') return {level: 'medium', label: '同步失败保留旧组'};
		if (r === 'EMPTY_RESULT_KEEP_OLD') return {level: 'medium', label: '空结果保留旧组'};
		if (imp.status === 'paused') return {level: 'medium', label: '暂停使用'};
		if (imp.status === 'changed') {
			if (r === 'REPLACED') return {level: 'low', label: '替换目标'};
			if (r === 'UNBIND_TO_LOCAL') return {level: 'low', label: '解绑转本地'};
			if (r === 'QUARANTINE_FULL_ONLY') return {level: 'low', label: '降版隔离'};
			if (r === 'RESTORE_FULL_ONLY') return {level: 'low', label: '恢复隔离'};
			return {level: 'low', label: '引用更新'};
		}
		return {level: 'none', label: '保持不变'};
	}
	function defaultAction(req, imp) {
		if (req.op === 'profile.remove') return 'local';
		if (imp.reason === 'KEEP_OLD_ON_SYNC_FAIL' || imp.reason === 'EMPTY_RESULT_KEEP_OLD' || imp.reason === 'SOURCE_DISABLED_KEEP_NODES') return 'retain';
		if (req.candidateId !== null && req.candidateId !== undefined && imp.reason === 'REPLACED') return 'replace';
		return 'retain';
	}

	function buildLifecycleResult(E) {
		var S = E.stage1, req = S.req, envPost = E.refsPost, envBase = E.refsBase, envBg = E.refsBg, rEnv = E.routesEnv;
		var rp = (envPost && typeof envPost === 'object' && envPost.kind === 'response') ? envPost.data :
			{allowed: false, impacts: [], losses: [], issues: (envPost && isObj(envPost.data) ? [envPost.data] : []), requiresConfirm: false};
		var rpBase = (envBase && typeof envBase === 'object' && envBase.kind === 'response') ? envBase.data : {impacts: [], issues: []};
		var rpBg = (envBg && typeof envBg === 'object' && envBg.kind === 'response') ? envBg.data : {allowed: false, issues: []};
		var localCopies = S.localCopies || [];

		var refDiffCount = 0;
		for (var rdi = 0; rdi < S.proposedRefsDraft.length; rdi++) {
			var rdr = S.proposedRefsDraft[rdi], rorig = refAt(S.candBaseRefs, slotKey(rdr));
			if (rorig === null || canon(rorig) !== canon(rdr)) refDiffCount++;
		}
		var dialerDiffCount = (S.nodeDialerChanges || []).length;
		var noEffectIss = (((req.candidateId !== null && req.candidateId !== undefined) || (req.repairs || []).some(function(r) { return r.action === 'replace'; })) && refDiffCount === 0 && dialerDiffCount === 0)
			? [faultItem('CANDIDATE_NO_EFFECT', 'candidateId')] : [];
		var restExIss = ((S.restorePlan && S.restorePlan.excluded || []).length > 0) ? [faultItem('RESTORE_EXCLUDED_ITEMS', 'restore.excluded')] : [];
		var lcIss = S.localCopyIssues.map(function(i) { return faultItem(i.code, i.path); }).concat(noEffectIss, restExIss);
		var postErrIss = (envPost && typeof envPost === 'object' && envPost.kind === 'error') ? [envPost.data] : [];
		var rtOut = (rEnv && typeof rEnv === 'object' && rEnv.kind === 'response') ? rEnv.data : {tableId: null, issues: []};
		var rtIssues = rtOut.issues || [];
		var routesGateOk = !!(rEnv && typeof rEnv === 'object' && rEnv.kind === 'response' && rtOut.tableId !== null);
		var rtIss = [];
		if (rEnv && typeof rEnv === 'object' && rEnv.kind === 'error') {
			rtIss = [{
				code: 'ROUTE_COMPILE_' + dflt(rEnv.data.code, 'ERROR'), path: 'routes.compile.' + dflt(rEnv.data.path, 'model'),
				retry: 'preview', writes: 0, requestId: null, expected: null, observed: null,
			}];
		} else if (rEnv && typeof rEnv === 'object' && rEnv.kind === 'response' && rtOut.tableId === null) {
			var rbi = rtIssues.filter(function(i) { return RT_BLOCK_CODES.indexOf(i.code) !== -1; });
			rtIss = rbi.length > 0 ? rbi : [faultItem('ROUTE_COMPILE_BLOCKED', 'routes.compile')];
		}

		var rawAllIss = (rp.issues || []).concat(lcIss, postErrIss, rtIss).filter(function(x) { return x !== null && typeof x === 'object'; });
		var issSeen = makeMap(), issuesAll = [];
		rawAllIss.forEach(function(i) {
			var k = String(i.code) + '|' + String(i.path);
			if (issSeen[k]) return;
			issSeen[k] = true;
			issuesAll.push({
				code: jqStrOr(i.code, ''), path: jqPathClean(i.path),
				retry: i.retry === 'repair' ? 'repair' : 'preview',
				writes: 0, requestId: null,
				expected: own(i, 'expected') ? deepClone(i.expected) : null,
				observed: own(i, 'observed') ? deepClone(i.observed) : null,
			});
		});

		var recompRequired = (rp.impacts || []).some(function(i) { return i.reason === 'RECOMPILATION_REQUIRED'; }) ||
			(rp.issues || []).some(function(i) { return i.code === 'RECOMPILATION_REQUIRED'; }) || !routesGateOk;

		var repBySlot = makeMap();
		(req.repairs || []).forEach(function(r) { repBySlot[slotKey(r)] = r; });
		var candBaseRefs = S.candBaseRefs, candDirNodes = S.proposedNodes || S.postModel.candidate.nodes || [];
		var savedNodes = S.postModel.saved.nodes, savedExtras = S.postModel.saved.extras || {};
		var propNodes = S.proposedNodes, propExtras = S.proposedExtras || {};
		var removeLocs = S.removeLocs, removedKeys = S.removedKeys, cmap = S.consumerMap || {};
		var remNodes = [];
		removeLocs.forEach(function(l) { var n = nodeByLoc(savedNodes, l); if (n) remNodes.push(n); });
		var unbindList = S.unbindList, disabledSources = S.disabledSources;

		var detailsFromImpacts = (rp.impacts || []).map(function(imp0) {
			var imp = (imp0.reason === 'RECOMPILATION_REQUIRED' && routesGateOk) ? Object.assign({}, imp0, {status: 'ok'}) : imp0;
			var sk = imp.owner + '|' + imp.role + '|' + imp.family, vk = imp.view + '|' + sk;
			var sr = S.slotRefs[vk] || {owner: imp.owner, role: imp.role, family: imp.family, active: true, binding: 'fixed', uid: null, locator: null, front: 'inherit', frontUid: null};
			var oldP = S.oldPaths[vk] || imp.path || [];
			var ch = repBySlot[sk] || null;
			var act = ch ? ch.action : defaultAction(req, imp);
			var kind = imp.role === 'system' ? 'system' : (imp.role === 'fallback' ? 'fallback' : (imp.role === 'backup' ? 'backup' : (imp.role === 'ipv6' ? 'globalIpv6' : (imp.role === 'webrtc' ? 'webrtc' : (imp.family === '6' ? 'dualstack' : 'rule')))));
			var ip = imp.path || [];
			var lastImpP = ip.length > 0 ? ip[ip.length - 1] : null;
			var brFront = (sr.front === 'fixed') && (oldP.length > 1 || /FRONT/.test(imp.reason));
			var nFront = (sr.front === 'inherit') && (oldP.length > 1) && !brFront;
			var hitRemoved = ip.some(function(p) { return removedKeys.indexOf(p) !== -1; });
			var landRemoved = lastImpP !== null && removedKeys.indexOf(lastImpP) !== -1;
			var frontHit = ip.length > 1 && ip.slice(0, -1).some(function(p) { return removedKeys.indexOf(p) !== -1; });
			var indirect = frontHit || ((sr.binding === 'follow' || sr.binding === 'inherit') && hitRemoved);
			var pathKeys = uniqSort(ip.concat(oldP));
			var pnodesRaw = pathKeys.map(function(pk) { return nodeByKey(savedNodes, pk); }).filter(function(n) { return n !== null; });
			var pnodes = [];
			pnodesRaw.forEach(function(n) { if (!pnodes.some(function(x) { return x.locator === n.locator; })) pnodes.push(n); });
			var sources = uniqSort(pnodes.map(function(n) { return dflt(n.source, 'local'); }));
			var src = sources.length > 0 ? sources[0] : 'unknown';
			var maxCons = 0;
			pathKeys.forEach(function(pk) { var l = (cmap[pk] || []).length; if (l > maxCons) maxCons = l; });
			var code0 = jqStrOr(imp.reason, '');
			var rk = riskFor(imp);
			rk.code = code0;
			return {
				view: imp.view, owner: safeLbl(imp.owner), role: safeLbl(imp.role), family: imp.family, slotKey: sk, kind: kind,
				active: sr.active === true, binding: dflt(sr.binding, ''), source: src, sources: sources,
				oldPath: oldP, proposedPath: ip, path: ip,
				status: imp.status, reason: code0,
				action: act, defaultAction: defaultAction(req, imp),
				allowedActions: ['retain', 'replace', 'local', 'pause'], refsPlanActions: S.refsPlanOptions,
				flags: {
					dualstack: imp.family === '6' || imp.role === 'ipv6', branchFront: brFront, nodeFront: nFront,
					indirect: indirect, indirectLanding: false, directLanding: landRemoved, backup: imp.role === 'backup',
					global6: imp.role === 'ipv6', webrtc: imp.role === 'webrtc', shared: maxCons > 1,
				},
				risk: rk,
				affectedUids: uniqSort(pnodes.map(function(n) { return n.uid; }).filter(function(u) { return u !== null && u !== undefined; })),
				affectedIdentities: uniqSort(pnodes.map(function(n) { return n.identity; }).filter(function(u) { return u !== null && u !== undefined && u !== ''; })),
				repairLocation: {
					refPath: pathStr('refs.' + safeLbl(imp.owner) + '.' + safeLbl(imp.role) + '.' + String(imp.family)),
					targetUid: (sr.uid !== null && sr.uid !== undefined) ? sr.uid : lastImpP,
					targetLocator: dflt(sr.locator, null),
					issuePaths: uniqSort(issuesAll.filter(function(i) { return i.code === code0; }).map(function(i) { return i.path; })).slice(0, 8),
				},
				candidates: (S.candidatesBySlot[sk] && S.candidatesBySlot[sk].candidates) || [],
				rejectedCandidates: (S.candidatesBySlot[sk] && S.candidatesBySlot[sk].rejected) || {},
			};
		});

		var detailsUnbound = (S.unboundIndirect || []).map(function(ub) {
			var sk = ub.slotKey;
			var ch = repBySlot[sk] || null;
			var act = ch ? ch.action : 'retain';
			var pnodesRaw = (ub.path || []).map(function(pk) { return nodeByKey(savedNodes, pk); }).filter(function(n) { return n !== null; });
			var pnodes = [];
			pnodesRaw.forEach(function(n) { if (!pnodes.some(function(x) { return x.locator === n.locator; })) pnodes.push(n); });
			var sources = uniqSort(pnodes.map(function(n) { return dflt(n.source, 'local'); }));
			var src = sources.length > 0 ? sources[0] : 'unknown';
			var maxCons = 0;
			(ub.path || []).forEach(function(pk) { var l = (cmap[pk] || []).length; if (l > maxCons) maxCons = l; });
			var rk = riskFor({status: 'paused', reason: 'INDIRECT_DIALER_REMOVED'});
			rk.code = 'INDIRECT_DIALER_REMOVED';
			return {
				view: ub.view, owner: ub.owner, role: 'indirect_landing', family: 'both', slotKey: sk, kind: 'indirectLanding',
				active: false, binding: 'node_dialer', source: src, sources: sources,
				oldPath: ub.path, proposedPath: ub.path, path: ub.path,
				status: 'paused', reason: 'INDIRECT_DIALER_REMOVED',
				action: act, defaultAction: 'retain',
				allowedActions: ['retain', 'replace', 'local', 'pause'], refsPlanActions: S.refsPlanOptions,
				flags: {
					dualstack: false, branchFront: false, nodeFront: true,
					indirect: true, indirectLanding: true, directLanding: false, backup: false,
					global6: false, webrtc: false, shared: maxCons > 1,
				},
				risk: rk,
				affectedUids: uniqSort(pnodes.map(function(n) { return n.uid; }).filter(function(u) { return u !== null && u !== undefined; })),
				affectedIdentities: uniqSort(pnodes.map(function(n) { return n.identity; }).filter(function(u) { return u !== null && u !== undefined && u !== ''; })),
				repairLocation: {
					refPath: pathStr('nodes.' + ub.owner + '.dialer'),
					targetUid: (ub.hitFrontKeys && ub.hitFrontKeys.length > 0) ? ub.hitFrontKeys[0] : dflt(ub.landingUid, null),
					targetLocator: ub.landingLoc,
					issuePaths: [],
				},
				candidates: (S.candidatesBySlot[sk] && S.candidatesBySlot[sk].candidates) || [],
				rejectedCandidates: (S.candidatesBySlot[sk] && S.candidatesBySlot[sk].rejected) || {},
			};
		});

		var detailsDisable = [];
		(S.disableAffectedRefs || []).forEach(function(da) {
			var sk = da.owner + '|' + da.role + '|' + da.family, vk = da.view + '|' + sk;
			if (detailsFromImpacts.some(function(d) { return d.view === da.view && d.slotKey === sk; })) return;
			var sr = S.slotRefs[vk] || {owner: da.owner, role: da.role, family: da.family, active: true, binding: 'fixed', uid: null, locator: null, front: 'inherit', frontUid: null};
			var kind = da.role === 'system' ? 'system' : (da.role === 'fallback' ? 'fallback' : (da.role === 'backup' ? 'backup' : (da.role === 'ipv6' ? 'globalIpv6' : (da.role === 'webrtc' ? 'webrtc' : (da.family === '6' ? 'dualstack' : 'rule')))));
			var brFront = (sr.front === 'fixed') && ((da.path || []).length > 1);
			var nFront = (sr.front === 'inherit') && ((da.path || []).length > 1) && !brFront;
			var pnodesRaw = (da.path || []).map(function(pk) { return nodeByKey(savedNodes, pk); }).filter(function(n) { return n !== null; });
			var pnodes = [];
			pnodesRaw.forEach(function(n) { if (!pnodes.some(function(x) { return x.locator === n.locator; })) pnodes.push(n); });
			var sources = uniqSort(pnodes.map(function(n) { return dflt(n.source, 'local'); }));
			var src = sources.length > 0 ? sources[0] : 'unknown';
			var maxCons = 0;
			(da.path || []).forEach(function(pk) { var l = (cmap[pk] || []).length; if (l > maxCons) maxCons = l; });
			var rk = riskFor({status: 'unchanged', reason: 'SOURCE_DISABLED_KEEP_NODES'});
			rk.code = 'SOURCE_DISABLED_KEEP_NODES';
			detailsDisable.push({
				view: da.view, owner: safeLbl(da.owner), role: safeLbl(da.role), family: da.family, slotKey: sk, kind: kind,
				active: sr.active === true, binding: dflt(sr.binding, ''), source: src, sources: sources,
				oldPath: da.path, proposedPath: da.path, path: da.path,
				status: 'unchanged', reason: 'SOURCE_DISABLED_KEEP_NODES',
				action: 'retain', defaultAction: 'retain',
				allowedActions: ['retain', 'replace', 'local', 'pause'], refsPlanActions: S.refsPlanOptions,
				flags: {
					dualstack: da.family === '6' || da.role === 'ipv6', branchFront: brFront, nodeFront: nFront,
					indirect: (da.path || []).length > 1, indirectLanding: false, directLanding: false, backup: da.role === 'backup',
					global6: da.role === 'ipv6', webrtc: da.role === 'webrtc', shared: maxCons > 1,
				},
				risk: rk,
				affectedUids: uniqSort(pnodes.map(function(n) { return n.uid; }).filter(function(u) { return u !== null && u !== undefined; })),
				affectedIdentities: uniqSort(pnodes.map(function(n) { return n.identity; }).filter(function(u) { return u !== null && u !== undefined && u !== ''; })),
				repairLocation: {
					refPath: pathStr('refs.' + safeLbl(da.owner) + '.' + safeLbl(da.role) + '.' + String(da.family)),
					targetUid: (sr.uid !== null && sr.uid !== undefined) ? sr.uid : ((da.path && da.path.length > 0) ? da.path[da.path.length - 1] : null),
					targetLocator: dflt(sr.locator, null),
					issuePaths: [],
				},
				candidates: [], rejectedCandidates: {},
			});
		});

		var detailsRaw = detailsFromImpacts.concat(detailsUnbound, detailsDisable);
		var detSeen = makeMap(), detailsDedup = [];
		detailsRaw.forEach(function(d) {
			var dk = d.view + '|' + d.slotKey + '|' + d.status + '|' + d.reason + '|' + d.path.join(',');
			if (!detSeen[dk]) { detSeen[dk] = true; detailsDedup.push(d); }
		});
		var details = detailsDedup.slice().sort(function(a, b) { return cmpTuple(detSortKey(a), detSortKey(b)); });

		var pausedRefs = details.filter(function(d) { return d.status === 'paused'; }).length;
		var blockedImpacts = details.filter(function(d) { return d.status === 'blocked'; }).length;
		var unknownImpacts = details.filter(function(d) { return d.status === 'unknown'; }).length;
		var invalidSlots = uniqSort(details.filter(function(d) { return INV_REASONS.indexOf(d.reason) !== -1; }).map(function(d) { return d.slotKey; }));
		var resolveFailSeen = makeMap();
		issuesAll.forEach(function(i) {
			if (RESOLVE_FAIL_ISSUE_CODES.indexOf(i.code) !== -1) resolveFailSeen[i.code + '|' + i.path] = true;
		});
		var resolveFailIssueCount = Object.keys(resolveFailSeen).length;
		var pendingSlots = uniqSort(details.filter(function(d) {
			return d.status === 'blocked' || d.status === 'unknown' || KEEP_OLD_REASONS.indexOf(d.reason) !== -1;
		}).map(function(d) { return d.slotKey; }));
		var identIssueSet = makeMap();
		issuesAll.forEach(function(i) {
			if (/IDENTITY_MISMATCH|AMBIGUOUS|MERGE_CONFLICT|TOMBSTONE|SOURCE_MISMATCH/.test(i.code)) identIssueSet[i.code + '|' + i.path] = true;
		});
		var identIssueCount = Object.keys(identIssueSet).length;

		var removedList = remNodes.map(function(n) {
			return Object.assign(nodeBrief(n), {cause: S.refsOp === 'subscription.refresh' ? 'remoteMissing' : 'manualDelete'});
		});
		var addedList = [];
		propNodes.forEach(function(pn) {
			if (!nodeByLoc(savedNodes, pn.locator) && (pn.uid === null || pn.uid === undefined || !nodeByUid(savedNodes, pn.uid))) addedList.push(nodeBrief(pn));
		});
		var savedKvCanon = canonKv(req.savedKv);
		var mergedKvCanon = applyKvPatch(savedKvCanon, req.draftKv);
		var refreshIncRaw = (S.refsOp === 'subscription.refresh' && S.refreshMode === 'ok' && req.sim && req.sim.refreshResult && Array.isArray(req.sim.refreshResult.nodes)) ? req.sim.refreshResult.nodes : [];
		var restoreIncRaw = (S.refsOp === 'restore' && req.sim && Array.isArray(req.sim.restoreNodes)) ? req.sim.restoreNodes : [];
		var refreshPSrcs = (typeof S.refreshProfile === 'string' && S.refreshProfile.length > 0) ? [S.refreshProfile] : S.refsSubjects;
		var refreshP0 = refreshPSrcs.length > 0 ? refreshPSrcs[0] : (S.refsSubjects.length > 0 ? S.refsSubjects[0] : null);

		var nacc = {upd: [], unb: [], unch: [], kept: []};
		savedNodes.forEach(function(n) {
			if (removeLocs.indexOf(n.locator) !== -1) return;
			var pn = nodeByLoc(propNodes, n.locator), isUnb = unbindList.some(function(u) { return u.locator === n.locator; });
			var matchedInc = null;
			if (S.refsOp === 'subscription.refresh' && refreshPSrcs.indexOf(n.source) !== -1) {
				var mR = refreshIncRaw.filter(function(r) { return isObj(r) && Refs.refreshIdentMatch(Refs.normIncoming(r, refreshP0), n.identity, n.source); });
				if (mR.length === 1) matchedInc = mR[0];
			} else if (S.refsOp === 'restore') {
				var mB = restoreIncRaw.filter(function(r) {
					if (!isObj(r)) return false;
					var ni = Refs.normIncoming(r, null);
					return (ni.identity !== null && n.identity !== null && n.identity !== undefined && ni.identity === n.identity && dflt(ni.source, 'local') === dflt(n.source, 'local')) ||
						(ni.uid !== null && n.uid !== null && n.uid !== undefined && ni.uid === n.uid);
				});
				if (mB.length === 1) matchedInc = mB[0];
			}
			var uFields = updateFields(n, pn || n, savedExtras[String(n.locator)] || {}, propExtras[String(n.locator)] || {}, savedKvCanon, mergedKvCanon, matchedInc, (req.sim && req.sim.nodeOverrides) || {});
			nacc.kept.push(n);
			if (isUnb) nacc.unb.push(n);
			if (uFields.length > 0 && !isUnb) nacc.upd.push(Object.assign({}, n, {__fields: uFields}));
			if (uFields.length === 0 && !isUnb) nacc.unch.push(n);
		});
		var updList = nacc.upd.map(function(n) {
			var b = nodeBrief(n);
			b.fields = n.__fields;
			return b;
		});
		var unbOut = unbindList;
		var disKept = savedNodes.filter(function(n) {
			return n.source !== null && n.source !== undefined && disabledSources.indexOf(n.source) !== -1 && removeLocs.indexOf(n.locator) === -1;
		}).map(function(n) { return Object.assign(nodeBrief(n), {reason: 'SOURCE_DISABLED'}); });
		var quarKeys = uniqSort(details.filter(function(d) { return d.reason === 'QUARANTINE_FULL_ONLY'; }).map(function(d) {
			return (d.proposedPath[0] !== undefined && d.proposedPath[0] !== null) ? d.proposedPath[0] : d.path[0];
		}));
		var quarList = [];
		quarKeys.forEach(function(qk) {
			var n = nodeByKey(savedNodes, qk);
			if (n) quarList.push(Object.assign(nodeBrief(n), {reason: 'QUARANTINE_FULL_ONLY'}));
		});
		var keptCount = nacc.kept.length, remCount = removedList.length, updCount = updList.length, unbCount = unbOut.length;

		var detByV = {saved: [], loaded: [], draft: []};
		details.forEach(function(d) { if (detByV[d.view]) detByV[d.view].push(d); });
		var byView = {};
		['saved', 'loaded', 'draft'].forEach(function(vw) {
			var a = detByV[vw];
			byView[vw] = {total: a.length, blocked: vc(a, 'blocked'), unknown: vc(a, 'unknown'), changed: vc(a, 'changed'), paused: vc(a, 'paused'), ok: vc(a, 'ok'), unchanged: vc(a, 'unchanged')};
		});
		var srcAllSet = makeMap();
		propNodes.concat(savedNodes).forEach(function(n) { srcAllSet[dflt(n.source, 'local')] = true; });
		var allSources = Object.keys(srcAllSet).sort();
		var bySource = {};
		allSources.forEach(function(src) {
			bySource[src] = {
				added: addedList.filter(function(x) { return x.source === src; }).length,
				updated: updList.filter(function(x) { return x.source === src; }).length,
				kept: savedNodes.filter(function(n) { return dflt(n.source, 'local') === src && removeLocs.indexOf(n.locator) === -1; }).length,
				removed: removedList.filter(function(x) { return x.source === src; }).length,
				unboundLocal: unbOut.filter(function(x) { return x.fromSource === src; }).length,
				invalid: uniqSort(details.filter(function(d) { return d.source === src && INV_REASONS.indexOf(d.reason) !== -1; }).map(function(d) { return d.slotKey; })).length,
				pendingRepair: uniqSort(details.filter(function(d) { return d.source === src && (d.status === 'blocked' || d.status === 'unknown' || KEEP_OLD_REASONS.indexOf(d.reason) !== -1); }).map(function(d) { return d.slotKey; })).length,
			};
		});

		var refsOp = S.refsOp, syncDisp;
		if (req.op === 'profile.disable') syncDisp = {mode: 'source_disabled', reason: 'SOURCE_DISABLED_KEEP_NODES', message: '来源停用：保留全部节点，不删除节点', businessWrites: 0, keepOldGroup: true, removedCount: remCount};
		else if (refsOp !== 'subscription.refresh') syncDisp = {mode: 'none', reason: 'NOT_SUBSCRIPTION_REFRESH', message: '', businessWrites: 0, keepOldGroup: false, removedCount: remCount};
		else if (S.refreshMode === 'failed') syncDisp = {mode: 'failed', reason: 'KEEP_OLD_ON_SYNC_FAIL', message: '订阅同步失败，已保留旧节点组，未按全删处理', businessWrites: 0, keepOldGroup: true, removedCount: remCount};
		else if (S.refreshMode === 'empty') syncDisp = {mode: 'empty', reason: 'EMPTY_RESULT_KEEP_OLD', message: '订阅返回空结果，已保留旧节点组并待确认，未解释为全部删除', businessWrites: 0, keepOldGroup: true, removedCount: remCount};
		else if (S.refreshMode === 'unchanged') syncDisp = {mode: 'unchanged', reason: 'UNCHANGED_ZERO_WRITE', message: '订阅内容无变化，业务写入为零', businessWrites: 0, keepOldGroup: false, removedCount: remCount};
		else if (S.refreshMode === 'ok') {
			syncDisp = {
				mode: 'ok', reason: remCount > 0 ? 'REMOTE_MISSING_PENDING_CONFIRM' : 'NO_NODE_REMOVED',
				message: remCount > 0 ? '远端有节点未再返回，需确认后才会移除并迁移引用' : '同步未发现需要移除的旧节点',
				businessWrites: 0, keepOldGroup: false, removedCount: remCount,
			};
		} else syncDisp = {mode: 'input_required', reason: 'REFRESH_INPUT_REQUIRED', message: '缺少订阅结果输入，保留旧组', businessWrites: 0, keepOldGroup: true, removedCount: remCount};

		var consumerSummary = removedKeys.map(function(rk0) {
			var cons = cmap[rk0] || [];
			var cRefs = cons.map(function(s) { var p = s.split('|'); return {owner: p[0], role: p.length > 1 ? p[1] : '', family: p.length > 2 ? p[2] : 'both'}; });
			return {
				key: rk0, consumers: cons, consumerCount: cons.length, shared: cons.length > 1,
				affectedServices: uniqSort(cRefs.filter(function(c) { return c.role !== 'indirect_landing'; }).map(function(c) { return c.owner; })),
				indirectLandings: uniqSort(cRefs.filter(function(c) { return c.role === 'indirect_landing'; }).map(function(c) { return c.owner; })),
				consumerRefs: cRefs,
			};
		});
		var affSvc = uniqSort(details.filter(function(d) {
			return d.role !== 'node' && d.role !== 'identity' && d.role !== 'merge' && d.role !== 'usage' && d.role !== 'indirect_landing';
		}).map(function(d) { return d.owner; }));

		var hardCodes = [
			'SUBJECT_NOT_FOUND','IDENTITY_MISMATCH','AMBIGUOUS','AMBIGUOUS_IDENTITY','MERGE_CONFLICT','TOMBSTONE_REUSED','SOURCE_MISMATCH',
			'METADATA_MISSING','METADATA_INVALID','METADATA_REVISION_MISSING','METADATA_STORAGE_DIGEST_MISSING',
			'METADATA_REVISION_MISMATCH','METADATA_STORAGE_DIGEST_MISMATCH',
			'CORRUPT_BASE64','CORRUPT_JSON','CORRUPT_RULES','CORRUPT_RULE_ENTRY','SNAPSHOT_INVALID','UNKNOWN_SCHEMA',
			'SUBSCRIPTION_SYNC_FAILED','SUBSCRIPTION_EMPTY_RESULT','REFRESH_INPUT_REQUIRED','RESTORE_INPUT_REQUIRED',
			'LOCAL_COPY_SOURCE_MISSING','PRECHECK_MODEL_ERROR','PRECHECK_TRANSPORT_UNAVAILABLE','INVALID_REQUEST','INVALID_RESPONSE',
			'LOCALIZE_TARGET_MISSING','RESTORE_EXCLUDED_ITEMS','CANDIDATE_NO_EFFECT',
			'EMPTY_DIRECT_FALLBACK','WEBRTC_TARGET_INVALID','NO_NODE_A','DUPLICATE_RULE_ID','ROW_LIMIT','TARGET_LIMIT','ROUTE_COMPILE_BLOCKED',
		];
		var hardIssues = issuesAll.filter(function(i) {
			return hardCodes.indexOf(i.code) !== -1 || i.code.indexOf('LOADED_') === 0 || i.code.indexOf('ROUTE_COMPILE_') === 0;
		});
		var bgHardIssues = (rpBg.issues || []).filter(function(i) {
			return i && typeof i.code === 'string' && (hardCodes.indexOf(i.code) !== -1 || i.code.indexOf('LOADED_') === 0 || i.code.indexOf('ROUTE_COMPILE_') === 0);
		});
		var draftBlockKeys = uniqSort(details.filter(function(d) { return d.view === 'draft' && (d.status === 'blocked' || d.status === 'unknown'); }).map(function(d) { return d.slotKey; }).concat(S.draftUnresolvedSlots || []));
		var recompPostNeeded = (recompRequired || (S.activeRulesBefore > 0 && S.activeRulesAfter === 0)) && !routesGateOk;
		var loadedClear = details.filter(function(d) { return d.view === 'loaded' && (d.status === 'blocked' || d.status === 'unknown'); }).length === 0;
		var rawReasons = hardIssues.map(function(i) { return {code: i.code, path: i.path, view: '', owner: '', role: '', family: 'both'}; })
			.concat(details.filter(function(d) {
				return ((d.view === 'draft' || d.view === 'loaded') && (d.status === 'blocked' || d.status === 'unknown')) || KEEP_OLD_REASONS.indexOf(d.reason) !== -1;
			}).map(function(d) {
				return {code: d.reason, path: d.repairLocation.refPath, view: d.view, owner: d.owner, role: d.role, family: d.family};
			}));
		if (recompPostNeeded) rawReasons.push({code: 'RECOMPILATION_REQUIRED', path: 'routes.compile', view: 'draft', owner: '', role: '', family: 'both'});
		var rSeen = makeMap(), rList = [];
		rawReasons.forEach(function(r) {
			var rk0 = [dflt(r.code, 'BLOCKED'), dflt(r.path, ''), dflt(r.view, ''), dflt(r.owner, ''), dflt(r.role, ''), dflt(r.family, 'both')].map(String);
			var key = rk0.join('|');
			if (rSeen[key]) return;
			rSeen[key] = true;
			rList.push({
				code: rk0[0].replace(/[^A-Z0-9_]/g, '_').slice(0, 64),
				path: rk0[1].replace(/[^A-Za-z0-9_.:-]/g, '_').slice(0, 128),
				view: rk0[2], owner: rk0[3].length > 0 ? safeLbl(rk0[3]) : '',
				role: rk0[4].length > 0 ? safeLbl(rk0[4]) : '',
				family: (rk0[5] === '4' || rk0[5] === '6' || rk0[5] === 'both') ? rk0[5] : 'both',
			});
		});
		var reasons = rList.slice().sort(function(a, b) { return cmpTuple([a.code, a.path, a.view, a.owner, a.role, a.family], [b.code, b.path, b.view, b.owner, b.role, b.family]); });

		var opScope = (req.sim && typeof req.sim.scope === 'string' && req.sim.scope.length > 0) ? req.sim.scope : null;
		var gateState;
		if (S.loadedUnknown) gateState = 'loaded_unknown';
		else if (!envPost || typeof envPost !== 'object' || envPost.kind !== 'response') gateState = 'blocked';
		else if (req.op === 'subscription.refresh' && S.refreshMode === 'unchanged' && pendingSlots.length === 0 && remCount === 0 && updCount === 0 && addedList.length === 0 && unbCount === 0 && hardIssues.length === 0 && draftBlockKeys.length === 0 && loadedClear && routesGateOk && lcIss.length === 0 && postErrIss.length === 0) gateState = 'no_change';
		else if (req.op === 'batch.delete' && (req.subjects || []).length === 0 && opScope !== 'clear_config' && pendingSlots.length === 0 && remCount === 0 && updCount === 0 && addedList.length === 0 && unbCount === 0 && hardIssues.length === 0 && draftBlockKeys.length === 0 && loadedClear && routesGateOk && lcIss.length === 0 && postErrIss.length === 0) gateState = 'no_change';
		else if (draftBlockKeys.length === 0 && loadedClear && hardIssues.length === 0 && !recompPostNeeded && routesGateOk && rEnv && typeof rEnv === 'object' && rEnv.kind === 'response' && lcIss.length === 0 && postErrIss.length === 0) gateState = 'ready_preview';
		else gateState = 'blocked';

		var canConfirm = gateState === 'ready_preview';
		var bgAllowed = !!(S.loadedKnown && envBg && typeof envBg === 'object' && envBg.kind === 'response' && rpBg.allowed === true && bgHardIssues.length === 0 && routesGateOk && lcIss.length === 0);
		var byCause = {
			manualDelete: removedList.filter(function(x) { return x.cause === 'manualDelete'; }).length,
			sourceDisabled: disKept.length,
			remoteMissing: removedList.filter(function(x) { return x.cause === 'remoteMissing'; }).length,
			resolveFailed: invalidSlots.length + resolveFailIssueCount,
			identityConflict: identIssueCount,
		};
		var causes = CAUSE_META.map(function(c) { return {code: c.code, label: c.label, count: byCause[c.code]}; });

		var refBindingChanges = [];
		for (var i = 0; i < S.proposedRefsDraft.length; i++) {
			var dr = S.proposedRefsDraft[i], origR = refAt(candBaseRefs, slotKey(dr));
			if (origR === null || canon(origR) !== canon(dr)) {
				refBindingChanges.push({owner: dr.owner, role: dr.role, family: dr.family, binding: dr.binding, active: dr.active, uid: dr.uid, locator: dr.locator, front: dr.front, frontUid: dr.frontUid, path: (S.draftFinalPaths[slotKey(dr)] || [])});
			}
		}
		var copyLocs = localCopies.map(function(c) { return c.locator; });
		var nodeDialerOut = (S.nodeDialerChanges || []).map(function(p) {
			return {ownerLoc: p.ownerLoc, ownerUid: p.ownerUid, fromLoc: p.fromLoc, fromUid: p.fromUid, toLoc: p.toLoc, toUid: p.toUid};
		});
		var clearAffectedScopes = opScope === 'clear_config'
			? ((req.sim && Array.isArray(req.sim.affectedScopes) && req.sim.affectedScopes.length > 0) ? deepClone(req.sim.affectedScopes) : ['nodes', 'rules', 'acl', 'dns', 'profiles', 'settings'])
			: null;
		var pdHashInput = {
			op: req.op, refsOp: refsOp, scope: opScope, subjects: req.subjects, nextEdition: dflt(req.nextEdition, null), removeLocs: removeLocs,
			refBindings: refBindingChanges, nodeDialerChanges: nodeDialerOut,
			disabledSources: req.op === 'profile.disable' ? disabledSources : [],
			localCopies: localCopies.map(function(c) { return {copyUid: c.copyUid, locator: c.locator, fromUid: c.fromUid}; }),
		};
		var effects = ['precheck_revalidated'];
		if (refBindingChanges.length > 0) effects.push('update_ref_bindings');
		if (nodeDialerOut.length > 0) effects.push('update_node_dialers');
		if (localCopies.length > 0) effects.push('stage_local_copies');
		if (unbOut.length > 0) effects.push('unbind_profile_to_local');
		if (req.op === 'profile.disable') effects.push('disable_subscription_profile');
		if (opScope === 'clear_config') effects.push('clear_config_scope');
		if (removedList.length > 0) effects.push('stage_node_removals');
		if (recompRequired || refBindingChanges.length > 0) effects.push('verify_routes_compile');
		effects.push('confirm_in_open_txn_scope_required');
		var pendingDiff = {
			planId: 'RDP' + hash32(canon(pdHashInput)),
			baseRevision: req.epoch.savedRevision, op: req.op, refsOp: refsOp, view: 'draft',
			scope: opScope, affectedScopes: clearAffectedScopes,
			nodeRemovals: removedList.map(function(x) { return {uid: x.uid, locator: x.locator, identity: x.identity, source: x.source, cause: x.cause}; }),
			sourceChanges: unbOut.map(function(x) { return {uid: x.uid, locator: x.locator, fromSource: x.fromSource, toSource: 'local'}; }),
			disabledSources: req.op === 'profile.disable' ? deepClone(disabledSources) : [],
			nodeAdditions: localCopies.map(function(c) { return {uid: c.copyUid, locator: c.locator, source: 'local', fromUid: c.fromUid}; })
				.concat(addedList.filter(function(x) { return copyLocs.indexOf(x.locator) === -1; }).map(function(x) { return {uid: x.uid, locator: x.locator, source: x.source}; })),
			localCopies: localCopies,
			refBindings: refBindingChanges,
			nodeDialerChanges: nodeDialerOut,
			quarantinedUids: quarList.map(function(x) { return x.uid; }).filter(function(u) { return u !== null && u !== undefined; }),
			routeRecompilation: {
				required: recompRequired, called: true, ok: routesGateOk,
				result: (rEnv && typeof rEnv === 'object' && rEnv.kind === 'response') ? (rtOut.tableId !== null ? 'ok' : dflt(rtIssues[0] && rtIssues[0].code, 'blocked')) : 'error',
			},
			effects: effects,
			predictedOnly: true, canConfirm: canConfirm, realWriteOpen: false, executed: false, persisted: false,
			cachePublished: false, cacheRefreshed: false, businessWrites: 0, writes: 0, ttlSec: 300, expiresAt: null,
		};

		var repairPlan = (req.repairs || []).map(function(rpIt) {
			var sk = slotKey(rpIt);
			var bImp = rpBase.impacts.filter(function(x) { return x.view === 'draft' && (x.owner + '|' + x.role + '|' + x.family) === sk; })[0] ||
				rpBase.impacts.filter(function(x) { return x.view === 'saved' && (x.owner + '|' + x.role + '|' + x.family) === sk; })[0] || null;
			var aImp = (rp.impacts || []).filter(function(x) { return x.view === 'draft' && (x.owner + '|' + x.role + '|' + x.family) === sk; })[0] ||
				(rp.impacts || []).filter(function(x) { return x.view === 'saved' && (x.owner + '|' + x.role + '|' + x.family) === sk; })[0] || null;
			var wasApplied = !S.skippedRepairs.some(function(s) { return s.owner === rpIt.owner && s.role === rpIt.role && s.family === rpIt.family; });
			return {
				slot: rpIt.owner + '.' + rpIt.role + '.' + rpIt.family, owner: rpIt.owner, role: rpIt.role, family: rpIt.family,
				action: rpIt.action, candidateId: dflt(rpIt.candidateId, null),
				applied: wasApplied,
				before: bImp ? {status: bImp.status, reason: bImp.reason, path: bImp.path} : null,
				after: aImp ? {status: aImp.status, reason: aImp.reason, path: aImp.path} : null,
				resolved: aImp ? (aImp.status !== 'blocked' && aImp.status !== 'unknown') : wasApplied,
			};
		});

		return {
			op: req.op, refsOp: refsOp, snapshotId: req.snapshotId, epoch: deepClone(req.epoch), baseRevision: req.epoch.savedRevision,
			allowed: canConfirm,
			gate: {
				state: gateState, canConfirm: canConfirm,
				loadedKnown: S.loadedKnown, loadedReason: S.loadedReason, loadedUnknown: S.loadedUnknown,
				reasons: reasons, backgroundAllowed: bgAllowed, backgroundUsesDraft: false, draftAuthorized: false,
				draftOverlayMatchesServer: true, realWriteOpen: false, writeScope: null, mode: 'read_only_precheck', readOnlyPrecheck: true,
			},
			summary: {
				added: addedList.length, updated: updCount, kept: keptCount, unchanged: nacc.unch.length,
				removed: remCount, invalid: invalidSlots.length, pendingRepair: pendingSlots.length,
				unboundLocal: unbCount, quarantined: quarList.length, pausedRefs: pausedRefs,
				blockedImpacts: blockedImpacts, unknownImpacts: unknownImpacts,
				byCause: byCause, bySource: bySource, byView: byView,
			},
			causes: causes,
			details: details,
			affectedServices: affSvc,
			consumerSummary: consumerSummary,
			nodeChanges: {
				added: addedList, updated: updList, removed: removedList, keptCount: keptCount,
				unboundToLocal: unbOut, disabledKept: disKept, quarantined: quarList, localCopies: localCopies,
			},
			localCopies: localCopies,
			nodeDirectory: candDirNodes.map(nodeBrief).sort(function(a, b) { return a.locator - b.locator; }),
			syncDisposition: syncDisp,
			recompilation: {
				required: recompRequired, called: true, method: 'routes.compile',
				ok: routesGateOk,
				candidateTableId: (rEnv && rEnv.kind === 'response') ? rtOut.tableId : null,
				keepOld: (rEnv && rEnv.kind === 'response') ? (rtOut.tableId === null) : true,
				result: (rEnv && rEnv.kind === 'response') ? (rtOut.tableId !== null ? 'ok' : dflt(rtIssues[0] && rtIssues[0].code, 'BLOCKED')) : 'ERROR',
				tablePublished: false, applied: false, writes: 0,
				activeRulesBefore: S.activeRulesBefore, activeRulesAfter: S.activeRulesAfter,
				issues: rtIssues.map(function(x) { return {code: x.code, path: x.path}; }).slice(0, 16),
			},
			repairOptions: ['retain', 'replace', 'local', 'pause'],
			refsPlanActions: S.refsPlanOptions,
			repairPlan: repairPlan,
			pendingDiff: pendingDiff,
			issues: issuesAll,
			refsPlan: deepClone(rp), restorePlan: deepClone(S.restorePlan), candidatePlan: deepClone(S.candidatePlan),
			businessWrites: 0, writes: 0, persisted: false, cachePublished: false, cacheRefreshed: false,
		};
	}

	function makePrecheckData(fields) {
		fields = fields || {};
		var epoch = fields.epoch || {bootId: 'B1', wanEpoch: 1, runEpoch: 1, savedRevision: 1, loadedRevision: 1, resourceDigest: 'r1', capabilityDigest: 'c1'};
		var metaVal = fields.metadata === undefined ? null : deepClone(fields.metadata);
		var metaPresent = fields.metadataPresent === undefined ? (metaVal !== null) : fields.metadataPresent;
		return {
			snapshotId: dflt(fields.snapshotId, 'SNAP1'),
			epoch: deepClone(epoch),
			op: dflt(fields.op, 'delete'),
			subjects: deepClone(dflt(fields.subjects, [])),
			candidateId: dflt(fields.candidateId, null),
			nextEdition: dflt(fields.nextEdition, null),
			draftRefs: deepClone(dflt(fields.draftRefs, [])),
			draftKv: deepClone(dflt(fields.draftKv, {})),
			savedKv: deepClone(dflt(fields.savedKv, {})),
			loadedKv: fields.loadedKv === undefined ? null : deepClone(fields.loadedKv),
			loadedEvidence: fields.loadedEvidence === undefined ? null : deepClone(fields.loadedEvidence),
			metadata: metaVal,
			metadataPresent: metaPresent,
			sim: deepClone(dflt(fields.sim, {})),
			repairs: deepClone(dflt(fields.repairs, [])),
			routeSnapshot: fields.routeSnapshot === undefined ? null : deepClone(fields.routeSnapshot),
			routeOptions: fields.routeOptions === undefined ? null : deepClone(fields.routeOptions),
			disabledSources: deepClone(dflt(fields.disabledSources, [])),
			localCopyEdits: deepClone(dflt(fields.localCopyEdits, [])),
			confirmLocalMigration: fields.confirmLocalMigration === undefined ? false : fields.confirmLocalMigration,
		};
	}
	function makePrecheckRequest(fields) {
		return {v: 1, method: METHOD, kind: 'request', data: makePrecheckData(fields)};
	}
	function makeRepair(owner, role, family, action, candidateId) {
		return {owner: String(owner), role: String(role), family: String(family || '4'), action: String(action), candidateId: dflt(candidateId, null)};
	}

	function computePrecheckFromStage1(stage1, opts) {
		opts = opts || {};
		var refsMod = opts.refs || Refs, routesMod = opts.routes || Routes;
		if (!refsMod) throw new Error('Fss4Refs required for local precheck');
		var postEnv = refsMod.computeRefsPlanEnvelope(stage1.postModel);
		var baseEnv = refsMod.computeRefsPlanEnvelope(stage1.baseModel);
		var bgEnv = refsMod.computeRefsPlanEnvelope(stage1.bgModel);
		var routesEnv;
		if (routesMod) {
			var snapMap = {};
			snapMap[stage1.routesReqData.snapshotId] = stage1.routesSnap;
			routesEnv = routesMod.computeRoutesCompileEnvelope(stage1.routesReqData, {snapshots: snapMap, ctx: {}});
		} else {
			routesEnv = {v: 1, method: 'routes.compile', kind: 'error', data: {code: 'ROUTE_COMPILE_UNAVAILABLE', path: 'routes.compile', retry: 'preview', writes: 0, requestId: null, expected: null, observed: null}};
		}
		var data = buildLifecycleResult({stage1: stage1, refsPost: postEnv, refsBase: baseEnv, refsBg: bgEnv, routesEnv: routesEnv});
		return {v: 1, method: METHOD, kind: 'response', data: data};
	}

	var KIND_LABELS = {
		system: '系统', fallback: '兜底', dualstack: '双栈', rule: '分流规则', backup: '备用', globalIpv6: '全局IPv6', webrtc: 'WebRTC', indirectLanding: '间接落地节点',
	};
	var ACTION_LABELS = {retain: '保留', replace: '替换', local: '转本地', pause: '暂停'};

	function buildPreviewViewModel(result, phase, confirmAllowed) {
		if (!result || !result.summary) return null;
		function rowVm(d) {
			var tags = [];
			if (d.flags.dualstack) tags.push('双栈');
			if (d.flags.branchFront) tags.push('分支级前置');
			if (d.flags.nodeFront) tags.push('节点级前置');
			if (d.flags.indirect) tags.push('间接依赖');
			if (d.flags.indirectLanding) tags.push('间接落地');
			if (d.flags.shared) tags.push('共享前置');
			if (d.flags.backup) tags.push('备用');
			if (d.flags.global6) tags.push('全局IPv6');
			if (d.flags.webrtc) tags.push('WebRTC');
			return {
				key: d.view + '|' + d.slotKey, view: d.view, owner: d.owner, role: d.role, family: d.family,
				kind: d.kind, kindLabel: KIND_LABELS[d.kind] || d.kind, tags: tags,
				source: d.source, sources: d.sources, active: d.active, binding: d.binding,
				oldPathText: d.oldPath.join(' → '), newPathText: d.proposedPath.join(' → '),
				oldPath: deepClone(d.oldPath), proposedPath: deepClone(d.proposedPath),
				status: d.status, reason: d.reason, riskLevel: d.risk.level, riskLabel: d.risk.label, riskText: d.risk.label,
				action: d.action, actionLabel: ACTION_LABELS[d.action] || d.action, allowedActions: deepClone(d.allowedActions),
				candidateCount: d.candidates.length, candidates: deepClone(d.candidates),
				refPath: d.repairLocation.refPath, repairRef: d.repairLocation.refPath,
				targetUid: d.repairLocation.targetUid, targetLocator: d.repairLocation.targetLocator,
				affectedUids: deepClone(d.affectedUids), affectedIdentities: deepClone(d.affectedIdentities),
			};
		}
		var views = [
			{view: 'saved', label: '已保存', rows: result.details.filter(function(d) { return d.view === 'saved'; }).map(rowVm)},
			{view: 'loaded', label: '已加载', rows: result.details.filter(function(d) { return d.view === 'loaded'; }).map(rowVm)},
			{view: 'draft', label: '草稿', rows: result.details.filter(function(d) { return d.view === 'draft'; }).map(rowVm)},
		];
		var s = result.summary;
		var pdScope = (result.pendingDiff && result.pendingDiff.scope) || null;
		var pdAffectedScopes = (result.pendingDiff && result.pendingDiff.affectedScopes) || null;
		return {
			phase: phase || result.gate.state, canConfirm: confirmAllowed === undefined ? result.gate.canConfirm : confirmAllowed,
			loadedUnknown: result.gate.loadedUnknown, loadedInUse: result.gate.loadedReason !== 'OK',
			scope: pdScope, affectedScopes: deepClone(pdAffectedScopes),
			summaryCards: [
				{key: 'added', label: '新增', value: s.added}, {key: 'updated', label: '更新', value: s.updated},
				{key: 'kept', label: '保留', value: s.kept}, {key: 'removed', label: '删除', value: s.removed},
				{key: 'invalid', label: '失效', value: s.invalid}, {key: 'pendingRepair', label: '待修', value: s.pendingRepair},
			],
			causes: deepClone(result.causes), summary: deepClone(s),
			syncDisposition: deepClone(result.syncDisposition), syncMessage: result.syncDisposition.message || '',
			affectedServices: deepClone(result.affectedServices), consumerSummary: deepClone(result.consumerSummary),
			localCopies: deepClone(result.localCopies), issues: deepClone(result.issues), reasons: deepClone(result.gate.reasons),
			recompilation: deepClone(result.recompilation), views: views,
			actionOptions: REPAIR_ACTIONS.map(function(a) { return {value: a, label: ACTION_LABELS[a]}; }),
			realWriteOpen: false, businessWrites: 0,
			notice: pdScope === 'clear_config'
				? '清空配置涉及节点、分流规则、ACL、DNS、订阅档案与设置；当前仅只读预检预览，不会执行真实清空或刷新运行缓存。'
				: '当前仅生成修复预览与待执行差异，不会删除节点、修改配置或刷新运行缓存。真实删除/解绑/同步/恢复写入本阶段未开放。',
		};
	}

	function createReferenceGate(opts) {
		opts = opts || {};
		if (typeof opts.compute !== 'function') throw new Error('createReferenceGate requires a read-only compute(data, meta) transport');
		var st = {
			phase: 'idle', history: ['idle'], transitions: [],
			kind: null, entrySnapshot: null, entryInput: null, baseInput: null,
			baseRevision: null, baseStorageDigest: null, baseKvHash: null,
			repairs: [], candidateId: null, lastResult: null, gateError: null,
			liveConflict: null, conflictInfo: null, pendingDiff: null,
			draftAuthRejected: false, serverConsistency: null,
		};
		function normDigest(s) {
			return (typeof s === 'string' && s.length > 0) ? s.replace(/^sha256:/, '') : null;
		}
		function pushPhase(p) {
			if (st.phase !== p) st.transitions.push({from: st.phase, to: p});
			st.phase = p;
			st.history.push(p);
		}
		function conflictCodesInReasons(reasons) {
			return (reasons || []).some(function(r) { return CONFLICT_REASONS.indexOf(r.code) !== -1; });
		}
		function phaseFromResult(res) {
			if (st.gateError || !res || !res.gate) return 'blocked';
			if (st.liveConflict) return 'conflict';
			if (res.gate.loadedUnknown) return 'loaded_unknown';
			if (conflictCodesInReasons(res.gate.reasons)) return 'conflict';
			if (res.gate.state === 'no_change') return 'no_change';
			if (res.gate.canConfirm) return 'ready_preview';
			return 'blocked';
		}
		function unwrapReply(reply) {
			if (reply && typeof reply.then === 'function') throw new Error('async transport requires computeSync wrapper; provide synchronous read-only compute');
			if (reply && typeof reply === 'object' && reply.v === 1 && own(reply, 'kind')) {
				if (reply.kind === 'error') {
					st.gateError = reply.data || {code: 'PRECHECK_ERROR'};
					return null;
				}
				st.gateError = null;
				return reply.data;
			}
			if (reply && typeof reply === 'object' && own(reply, 'gate')) { st.gateError = null; return reply; }
			st.gateError = {code: 'INVALID_RESPONSE'};
			return null;
		}
		function currentInput() {
			var d = deepClone(st.baseInput || {});
			d.repairs = deepClone(st.repairs);
			d.candidateId = st.candidateId === undefined ? null : st.candidateId;
			return d;
		}
		function runCompute() {
			var inp = currentInput();
			try {
				st.lastResult = unwrapReply(opts.compute(deepClone(inp), {method: METHOD, readOnly: true, prewrite: false, realWriteOpen: false}));
			} catch (e) {
				st.gateError = {code: 'TRANSPORT_UNAVAILABLE'};
				st.lastResult = null;
			}
			return st.lastResult;
		}
		function liveMismatch(liveState) {
			if (!liveState) return false;
			if (st.baseRevision === null) return false;
			var lr = liveState.savedRevision !== undefined ? liveState.savedRevision :
				(liveState.epoch && liveState.epoch.savedRevision !== undefined ? liveState.epoch.savedRevision : null);
			if (lr !== null && lr !== st.baseRevision) return true;
			var lsd = normDigest(liveState.storageDigest);
			if (lsd && st.baseStorageDigest && lsd !== st.baseStorageDigest) return true;
			if (lsd && !st.baseStorageDigest && lsd.length === 32 && lsd !== st.baseKvHash) return true;
			if (isObj(liveState.kv) && hash32(canon(canonKv(liveState.kv))) !== st.baseKvHash) return true;
			return false;
		}

		function begin(kind, input, meta) {
			meta = meta || {};
			var d = makePrecheckData(input || {});
			st.kind = kind || d.op;
			st.baseInput = deepClone(d);
			st.entryInput = deepClone(d);
			st.entrySnapshot = typeof opts.captureDraft === 'function' ? deepClone(opts.captureDraft()) : {draftRefs: deepClone(d.draftRefs || [])};
			st.baseRevision = d.epoch.savedRevision;
			st.baseKvHash = hash32(canon(canonKv(d.savedKv || {})));
			st.baseStorageDigest = (d.metadata && isObj(d.metadata)) ? normDigest(d.metadata.storageDigest) : null;
			st.repairs = deepClone(d.repairs || []);
			st.candidateId = d.candidateId;
			st.gateError = null;
			st.liveConflict = null;
			st.conflictInfo = null;
			st.pendingDiff = null;
			st.draftAuthRejected = meta.grantFromDraft === true;
			st.serverConsistency = null;
			pushPhase('preview');
			runCompute();
			pushPhase(phaseFromResult(st.lastResult));
			return gateDecision();
		}

		function setRepair(a, b, c, dAct, eCand) {
			var item;
			if (isObj(a)) item = {owner: a.owner, role: a.role, family: a.family, action: a.action, candidateId: dflt(a.candidateId, null)};
			else item = {owner: String(a), role: String(b), family: String(c), action: String(dAct), candidateId: dflt(eCand, null)};
			if (!item.owner || !item.role || REPAIR_ACTIONS.indexOf(item.action) === -1) {
				return {ok: false, code: 'INVALID_REPAIR_ACTION', decision: gateDecision()};
			}
			var found = false;
			for (var i = 0; i < st.repairs.length; i++) {
				if (st.repairs[i].owner === item.owner && st.repairs[i].role === item.role && st.repairs[i].family === item.family) {
					st.repairs[i] = item; found = true; break;
				}
			}
			if (!found) st.repairs.push(item);
			pushPhase('repairing');
			runCompute();
			pushPhase(phaseFromResult(st.lastResult));
			return gateDecision();
		}
		function applyRepairs(list) {
			(list || []).forEach(function(it) {
				if (!it || REPAIR_ACTIONS.indexOf(it.action) === -1) return;
				var item = {owner: it.owner, role: it.role, family: it.family, action: it.action, candidateId: dflt(it.candidateId, null)};
				var found = false;
				for (var i = 0; i < st.repairs.length; i++) {
					if (st.repairs[i].owner === item.owner && st.repairs[i].role === item.role && st.repairs[i].family === item.family) {
						st.repairs[i] = item; found = true; break;
					}
				}
				if (!found) st.repairs.push(item);
			});
			pushPhase('repairing');
			runCompute();
			pushPhase(phaseFromResult(st.lastResult));
			return gateDecision();
		}
		function batchReplace(candidateId) {
			st.candidateId = candidateId === undefined ? null : candidateId;
			pushPhase('repairing');
			runCompute();
			pushPhase(phaseFromResult(st.lastResult));
			return gateDecision();
		}
		function setDraftRefs(draftRefs) {
			if (!st.baseInput) return gateDecision();
			st.baseInput.draftRefs = deepClone(draftRefs || []);
			pushPhase('repairing');
			runCompute();
			pushPhase(phaseFromResult(st.lastResult));
			return gateDecision();
		}
		function recompute(liveState) {
			if (liveMismatch(liveState)) {
				st.liveConflict = {code: 'CONFLICT', expectedRevision: st.baseRevision, liveRevision: dflt(liveState.savedRevision !== undefined ? liveState.savedRevision : (liveState.epoch && liveState.epoch.savedRevision), null), writes: 0};
				st.conflictInfo = deepClone(st.liveConflict);
			} else {
				st.liveConflict = null;
			}
			runCompute();
			pushPhase(phaseFromResult(st.lastResult));
			return gateDecision(liveState);
		}
		function updateInput(patchFields) {
			if (!st.baseInput || !isObj(patchFields)) return gateDecision();
			Object.keys(patchFields).forEach(function(k) {
				if (DATA_KEYS.indexOf(k) !== -1) st.baseInput[k] = deepClone(patchFields[k]);
			});
			if (own(patchFields, 'repairs')) st.repairs = deepClone(patchFields.repairs || []);
			if (own(patchFields, 'candidateId')) st.candidateId = patchFields.candidateId;
			pushPhase('repairing');
			runCompute();
			pushPhase(phaseFromResult(st.lastResult));
			return gateDecision();
		}
		function rebase(newBaseInput) {
			if (!isObj(newBaseInput)) return gateDecision();
			var d = makePrecheckData(Object.assign({}, newBaseInput, {repairs: st.repairs, candidateId: st.candidateId}));
			st.baseInput = deepClone(d);
			st.baseRevision = d.epoch.savedRevision;
			st.baseKvHash = hash32(canon(canonKv(d.savedKv || {})));
			st.baseStorageDigest = (d.metadata && isObj(d.metadata)) ? normDigest(d.metadata.storageDigest) : null;
			st.liveConflict = null;
			st.conflictInfo = null;
			runCompute();
			pushPhase(phaseFromResult(st.lastResult));
			return gateDecision();
		}

		function gateDecision(liveState) {
			var lcNow = liveMismatch(liveState);
			if (lcNow && !st.liveConflict) {
				var lrv = liveState.savedRevision !== undefined ? liveState.savedRevision : (liveState.epoch && liveState.epoch.savedRevision);
				st.liveConflict = {code: 'CONFLICT', expectedRevision: st.baseRevision, liveRevision: dflt(lrv, null), writes: 0};
				st.conflictInfo = deepClone(st.liveConflict);
			}
			var hasConflict = !!st.liveConflict || lcNow;
			var r = st.lastResult;
			var unresolved = r ? r.details.filter(function(d) { return d.status === 'blocked' || d.status === 'unknown'; }) : [];
			var locsSeen = makeMap(), repairLocations = [];
			unresolved.forEach(function(d) {
				var rl = d.repairLocation, k = d.view + '|' + rl.refPath;
				if (locsSeen[k]) return;
				locsSeen[k] = true;
				repairLocations.push({view: d.view, refPath: rl.refPath, owner: d.owner, role: d.role, family: d.family, targetUid: rl.targetUid, targetLocator: rl.targetLocator, reason: d.reason});
			});
			var loadedUnknown = !r || r.gate.loadedUnknown === true;
			var loadedBlocked = r ? r.details.filter(function(d) { return d.view === 'loaded' && d.status === 'blocked'; }).length : 0;
			var loadedInUse = r ? r.details.some(function(d) { return d.view === 'loaded' && (d.status === 'blocked' || d.status === 'unknown'); }) : false;
			var phaseReady = st.phase === 'ready_preview' && !!(r && r.gate.canConfirm);
			var confirmAllowed = !!(phaseReady && !hasConflict && !st.gateError);
			var draftRejected = st.draftAuthRejected || !!(liveState && liveState.grantFromDraft);
			var bgAllowed = !!(r && r.gate.backgroundAllowed && !hasConflict && !draftRejected);
			return {
				ok: true, phase: st.phase, state: st.phase, kind: st.kind,
				openAllowed: true, confirmAllowed: confirmAllowed, allowed: confirmAllowed,
				loadedUnknown: loadedUnknown, loadedInUse: loadedInUse, loadedBlockedCount: loadedBlocked,
				unresolvedCount: unresolved.length,
				unresolvedRefs: unresolved.slice(0, 64).map(function(d) { return {view: d.view, owner: d.owner, role: d.role, family: d.family, reason: d.reason}; }),
				repairLocations: repairLocations.slice(0, 64),
				conflict: hasConflict, conflictInfo: deepClone(st.conflictInfo),
				reasons: r ? deepClone(r.gate.reasons) : (st.gateError ? [{code: st.gateError.code, path: 'precheck'}] : []),
				gateError: deepClone(st.gateError),
				background: {allowed: bgAllowed, usesDraft: false, draftAuthorized: false, draftAuthRejected: draftRejected, loadedUnknown: loadedUnknown},
				backgroundAllowed: bgAllowed, backgroundUsesDraft: false, draftAuthorized: false, draftAuthRejected: draftRejected,
				realWriteOpen: false, businessWrites: 0, writes: 0,
			};
		}

		function cancel() {
			var restoreErr = null, restored = false;
			if (typeof opts.restoreDraft === 'function') {
				try { opts.restoreDraft(deepClone(st.entrySnapshot)); restored = true; }
				catch (e) { restoreErr = String(e && e.message || e); }
			} else {
				restored = true;
			}
			if (st.entryInput) {
				st.baseInput = deepClone(st.entryInput);
				st.repairs = deepClone(st.entryInput.repairs || []);
				st.candidateId = st.entryInput.candidateId;
			}
			st.liveConflict = null;
			st.conflictInfo = null;
			st.pendingDiff = null;
			pushPhase('cancelled');
			return {
				ok: restoreErr === null, phase: 'cancelled', state: 'cancelled',
				restored: restored, draftRestored: restored, restoreError: restoreErr,
				snapshot: deepClone(st.entrySnapshot), restoredSnapshot: deepClone(st.entrySnapshot),
				businessWrites: 0, writes: 0, persisted: false, executed: false, cachePublished: false, cacheRefreshed: false,
			};
		}

		function confirmPreview() {
			var gd = gateDecision();
			if (!gd.confirmAllowed) {
				var code = st.phase === 'loaded_unknown' ? 'LOADED_UNKNOWN' : (gd.conflict ? 'CONFLICT' : (st.phase === 'no_change' ? 'NO_CHANGE' : 'GATE_BLOCKED'));
				return {
					ok: false, confirmed: false, code: code, state: st.phase, phase: st.phase,
					businessWrites: 0, writes: 0, persisted: false, executed: false, cachePublished: false, cacheRefreshed: false,
					repairLocations: gd.repairLocations, reasons: gd.reasons, realWriteOpen: false,
				};
			}
			st.pendingDiff = deepClone(st.lastResult.pendingDiff);
			pushPhase('confirmed_preview');
			return {
				ok: true, confirmed: true, code: null, state: 'confirmed_preview', phase: 'confirmed_preview',
				pendingDiff: st.pendingDiff, planId: st.pendingDiff.planId,
				executed: false, persisted: false, realWriteOpen: false, businessWrites: 0, writes: 0,
				cachePublished: false, cacheRefreshed: false,
				message: '已生成待执行差异（仅预览）；真实节点删除、档案解绑、订阅同步与恢复写入本阶段未开放',
			};
		}

		function verifyAgainstServer(serverReply) {
			var srvData = null;
			if (serverReply && serverReply.kind === 'response') srvData = serverReply.data;
			else if (serverReply && serverReply.gate) srvData = serverReply;
			var match = !!(srvData && st.lastResult && canon(srvData) === canon(st.lastResult));
			st.serverConsistency = match;
			return {match: match, consistent: match, draftOverlayMatchesServer: match, backgroundUsesDraft: false};
		}

		function getState() {
			return {
				phase: st.phase, kind: st.kind, history: deepClone(st.history), transitions: deepClone(st.transitions),
				baseRevision: st.baseRevision, baseStorageDigest: st.baseStorageDigest || st.baseKvHash,
				repairs: deepClone(st.repairs), candidateId: st.candidateId,
				draftRefs: deepClone(st.baseInput ? st.baseInput.draftRefs : []),
				lastResult: deepClone(st.lastResult), entrySnapshot: deepClone(st.entrySnapshot),
				pendingDiff: deepClone(st.pendingDiff), conflictInfo: deepClone(st.conflictInfo),
				serverConsistency: st.serverConsistency,
			};
		}

		return {
			begin: begin, setRepair: setRepair, applyRepairs: applyRepairs, batchReplace: batchReplace, updateInput: updateInput,
			setDraftRefs: setDraftRefs, recompute: recompute, rebase: rebase, cancel: cancel,
			confirmPreview: confirmPreview, confirm: confirmPreview, gateDecision: gateDecision,
			verifyAgainstServer: verifyAgainstServer, getState: getState,
		};
	}

	function nodeDocAt(kv, loc) {
		return kvNodeDoc(kv, loc);
	}
	function nodeLocatorsFromKv(kv) {
		kv = kv || {};
		if (String(kv.fss_data_schema || '1') === '2' && kv.fss_node_order !== undefined) {
			return String(kv.fss_node_order || '').split(',').map(function(s) { return s.trim(); })
				.filter(function(s) { return /^[1-9]\d{0,8}$/.test(s); }).map(Number).sort(function(a, b) { return a - b; });
		}
		var seen = makeMap();
		Object.keys(kv).forEach(function(k) {
			var m = /^ssconf_basic_[A-Za-z0-9_]+_([1-9]\d{0,8})$/.exec(k);
			if (m) seen[Number(m[1])] = true;
			if (/^fss_node_[1-9]\d{0,8}$/.test(k)) seen[Number(k.slice(9))] = true;
		});
		return Object.keys(seen).map(Number).sort(function(a, b) { return a - b; });
	}
	function isSubscriptionNodeDoc(doc) {
		if (!doc) return false;
		var src = String(doc._source || '').trim().toLowerCase();
		if (src === 'manual' || src === 'local') return false;
		if (src === 'subscribe') return true;
		if (doc._profile_id !== undefined && doc._profile_id !== null && String(doc._profile_id).trim() !== '') return true;
		if (doc.group !== undefined && doc.group !== null && String(doc.group).trim() !== '') return true;
		return false;
	}
	function subscriptionLocatorsFromKv(kv) {
		return nodeLocatorsFromKv(kv).filter(function(loc) { return isSubscriptionNodeDoc(nodeDocAt(kv, loc)); });
	}
	function profileIdsFromKv(kv) {
		kv = kv || {};
		var ids = [];
		['ss_sub_profiles', 'fss_sub_profiles'].forEach(function(k) {
			if (!kv[k]) return;
			var raw = String(kv[k]), parsed = null;
			try { parsed = JSON.parse(raw); } catch (e) { parsed = b64DecodeJson(raw); }
			if (Array.isArray(parsed)) {
				parsed.forEach(function(p) {
					if (isObj(p) && p.id !== undefined && p.id !== null && String(p.id).trim() !== '') ids.push(String(p.id).trim());
				});
			}
		});
		nodeLocatorsFromKv(kv).forEach(function(loc) {
			var doc = nodeDocAt(kv, loc);
			if (!isSubscriptionNodeDoc(doc)) return;
			if (doc._profile_id !== undefined && doc._profile_id !== null && String(doc._profile_id).trim() !== '') {
				ids.push(String(doc._profile_id).trim());
			} else if (doc._source_scope !== undefined && doc._source_scope !== null && String(doc._source_scope).trim() !== '' && String(doc._source_scope).trim() !== 'local') {
				ids.push(String(doc._source_scope).trim());
			} else if (doc.group !== undefined && doc.group !== null && String(doc.group).trim() !== '') {
				ids.push(String(doc.group).trim());
			}
		});
		return uniqSort(ids);
	}

	// Map legacy entry names to precheck fields. Returns dry-run input fields only; never performs legacy action.
	function buildLegacyPrecheckFields(kind, payload) {
		payload = payload || {};
		var kv = payload.savedKv || payload.kv || {};
		var locs;
		switch (kind) {
		case 'remove':
			return {op: 'delete', subjects: (payload.subjects || ['loc:' + String(payload.locator)])};
		case 'batchAll':
			locs = Array.isArray(payload.locators) ? payload.locators : nodeLocatorsFromKv(kv);
			return {
				op: 'batch.delete',
				subjects: locs.map(function(l) { return 'loc:' + String(l); }),
				scope: 'delete_all_nodes',
				sim: Object.assign({}, payload.sim || {}, {scope: 'delete_all_nodes'}),
			};
		case 'batchSub':
			locs = Array.isArray(payload.locators) ? payload.locators : (payload.subscriptionLocators || subscriptionLocatorsFromKv(kv));
			return {
				op: 'batch.delete',
				subjects: locs.map(function(l) { return 'loc:' + String(l); }),
				scope: 'delete_sub_nodes',
				emptyTargets: locs.length === 0,
				sim: Object.assign({}, payload.sim || {}, {scope: 'delete_sub_nodes'}),
			};
		case 'clearAll': {
			locs = Array.isArray(payload.locators) ? payload.locators : nodeLocatorsFromKv(kv);
			var clearScopes = ['nodes', 'rules', 'acl', 'dns', 'profiles', 'settings'];
			return {
				op: 'batch.delete',
				subjects: locs.map(function(l) { return 'loc:' + String(l); }),
				scope: 'clear_config',
				affectedScopes: clearScopes.slice(),
				scopeNote: '清空全部配置（含节点、分流规则、ACL、DNS、订阅档案与基础设置），当前仅只读预检，未开放真实清空写入',
				sim: Object.assign({}, payload.sim || {}, {
					scope: 'clear_config',
					affectedScopes: clearScopes,
					zeroNodeConfig: locs.length === 0,
				}),
			};
		}
		case 'profileRemove':
			return {op: 'profile.remove', subjects: [String(payload.profileId)]};
		case 'profilePurge':
			return {op: 'profile.purge', subjects: [String(payload.profileId)]};
		case 'profileDisable':
			return {op: 'profile.disable', subjects: [String(payload.profileId)]};
		case 'sync':
		case 'subscription.refresh': {
			var subj;
			if (Array.isArray(payload.subjects) && payload.subjects.length) subj = payload.subjects;
			else if (payload.profileId) subj = [String(payload.profileId)];
			else if (Array.isArray(payload.profileIds) && payload.profileIds.length) subj = payload.profileIds.map(String);
			else if (payload.refreshResult && payload.refreshResult.profile) subj = [String(payload.refreshResult.profile)];
			else {
				var kvProfs = profileIdsFromKv(kv);
				subj = kvProfs.length > 0 ? kvProfs : ['default'];
			}
			var sim = Object.assign({}, payload.sim || {});
			if (payload.refreshResult !== undefined) sim.refreshResult = deepClone(payload.refreshResult);
			return {op: 'subscription.refresh', subjects: subj.map(String), sim: sim};
		}
		case 'restore':
			return {op: 'restore', subjects: (payload.subjects || []), sim: Object.assign({}, payload.sim || {},
				Array.isArray(payload.restoreNodes) ? {restoreNodes: payload.restoreNodes} : {})};
		case 'editionLite':
			return {op: 'edition.change', subjects: [], nextEdition: 'lite'};
		case 'editionFull':
			return {op: 'edition.change', subjects: [], nextEdition: 'full'};
		default:
			return {op: payload.op || 'delete', subjects: payload.subjects || []};
		}
	}

	function evaluateBackgroundGuard(replyOrData) {
		var raw = replyOrData;
		var g = (raw && typeof raw === 'object' && isObj(raw.gate)) ? raw.gate :
			(raw && typeof raw === 'object' && isObj(raw.data) && isObj(raw.data.gate) ? raw.data.gate : null);
		if (!g) {
			return {mode: 'read_only_precheck', precheckPassed: false, backgroundAllowed: false, loadedUnknown: true,
				clearAllowed: false, writeAllowed: false, canClear: false, willClear: false, executed: false, realWriteOpen: false,
				writes: 0, businessWrites: 0, code: 'INVALID_PRECHECK', reasons: ['INVALID_PRECHECK']};
		}
		var lu = (g.loadedUnknown === true || g.loadedKnown !== true);
		var bg = (g.backgroundAllowed === true && g.backgroundUsesDraft === false && g.draftAuthorized === false);
		var codes = [];
		(g.reasons || []).forEach(function(r) { if (r && typeof r.code === 'string') codes.push(r.code); });
		return {mode: 'read_only_precheck', precheckPassed: bg && !lu, backgroundAllowed: bg, loadedUnknown: lu,
			clearAllowed: false, writeAllowed: false, canClear: false, willClear: false, executed: false, realWriteOpen: false,
			writes: 0, businessWrites: 0,
			code: lu ? 'LOADED_UNKNOWN' : (!bg ? 'REFS_UNRESOLVED' : 'REAL_WRITE_CLOSED'),
			reasons: uniqSort(codes).slice(0, 16)};
	}

	return {
		METHOD: METHOD, DATA_KEYS: DATA_KEYS.slice(), OPS: OPS.slice(), PHASES: PHASES.slice(),
		REPAIR_ACTIONS: REPAIR_ACTIONS.slice(), KIND_LABELS: Object.assign({}, KIND_LABELS), ACTION_LABELS: Object.assign({}, ACTION_LABELS),
		makePrecheckData: makePrecheckData, makePrecheckRequest: makePrecheckRequest, makeRepair: makeRepair,
		buildLifecycleStage1: buildLifecycleStage1, buildLifecycleResult: buildLifecycleResult,
		computePrecheckFromStage1: computePrecheckFromStage1,
		createReferenceGate: createReferenceGate, buildPreviewViewModel: buildPreviewViewModel,
		buildLegacyPrecheckFields: buildLegacyPrecheckFields, evaluateBackgroundGuard: evaluateBackgroundGuard,
		nodeLocatorsFromKv: nodeLocatorsFromKv, subscriptionLocatorsFromKv: subscriptionLocatorsFromKv,
		isSubscriptionNodeDoc: isSubscriptionNodeDoc, profileIdsFromKv: profileIdsFromKv,
		b64DecodeJson: b64DecodeJson,
		canon: canon, hash32: hash32, deepClone: deepClone,
	};
}));
