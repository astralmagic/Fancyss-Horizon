/* Fancyss Horizon 4.0 device/ingress/DNS/IPv6 scope summary and WebRTC controls (Issue #90).
 * ES5 UMD module: window.Fss4Network / module.exports.
 * Strictly read-only / in-memory draft preview:
 * - Consumes #108 (Fss4Acl + Fss4Routes routes.compile / routes.trace) and #106/#89 (Fss4Refs refs.plan).
 * - Fails closed with unknown / DEPENDENCY_MISSING when required #108/#106 dependencies are absent.
 * - DOM createElement/textContent only (no raw HTML injection or inline event handlers).
 * - Pure read-only preview with zero DBus, service, script, or browser storage writes.
 * - Preserves all 3.6.10 WebRTC/IPv6/ACL/ingress keys, hidden controls, and zero silent fixed-to-follow conversion.
 */
(function(root, factory) {
	if (typeof module === 'object' && module.exports) {
		var txn = null, acl = null, routes = null, refs = null;
		try { txn = require('./fss4-txn.js'); } catch (e1) {}
		try { acl = require('./fss4-acl.js'); } catch (e2) {}
		try { routes = require('./fss4-routes.js'); } catch (e3) {}
		try { refs = require('./fss4-refs.js'); } catch (e4) {}
		module.exports = factory(root, txn, acl, routes, refs);
	} else {
		root.Fss4Network = factory(
			root,
			root.Fss4Txn || null,
			root.Fss4Acl || null,
			root.Fss4Routes || null,
			root.Fss4Refs || null
		);
	}
}(typeof globalThis !== 'undefined' ? globalThis : this, function(root, Txn, Acl, Routes, Refs) {
	'use strict';

	var ROUTES = ['devices', 'rtc'];
	var ACL_FIELDS = ['match', 'ip', 'mac', 'name', 'mode', 'port', 'udp', 'quic'];
	var ACL_MATCH_MODES = ['', 'mac', 'ip', 'ip_mac'];
	var WEBRTC_KEYS = [
		'ss_basic_block_webrtc',
		'ss_basic_block_webrtc_action',
		'ss_basic_block_webrtc_node',
		'ss_basic_block_webrtc_ports',
		'ss_basic_block_webrtc_ipv6'
	];
	var WEBRTC_COMMON_PORTS = '3478-3481,5349,19302-19309';
	var WEBRTC_ALL_PRESERVED_SERVICES = [
		{service: 'DNS', port: '53', protocol: 'udp', family: 'both', label: 'DNS (53)'},
		{service: 'DHCP', port: '67-68', protocol: 'udp', family: '4', label: 'DHCP (67-68)'},
		{service: 'DHCPv6', port: '546-547', protocol: 'udp', family: '6', label: 'DHCPv6 (546-547)'},
		{service: 'NTP', port: '123', protocol: 'udp', family: 'both', label: 'NTP (123)'}
	];
	var WEBRTC_CALL_IMPACT_WARNING = '启用“直接拦截（reject）”将丢弃 WebRTC STUN/TURN UDP 流量，可能导致语音/视频通话、会议和屏幕共享中断；如需保持通话可用，请选择“通过节点转发（proxy）”并确认当前核心支持 UDP/TPROXY。';
	var MAIN_MODE_LABELS = {
		'0': '直连/不代理',
		'1': 'GFWList 模式',
		'2': '大陆白名单模式',
		'3': '游戏模式',
		'5': '全局模式',
		'6': '回国模式',
		'7': 'Xray 分流模式'
	};
	var SHUNT_INGRESS_MODES = {
		'2': {
			value: '2',
			label: '大陆白名单引流（2）',
			summary: '仅把海外目标流量交给 Xray 入口，国内直连不经过分流规则。'
		},
		'5': {
			value: '5',
			label: '全量引流（5）',
			summary: '将符合设备与端口条件的流量全部交给 Xray，再由分流规则按顺序细分。'
		}
	};
	var DNS_PLAN_LABELS = {
		'1': 'ChinaDNS-NG',
		'2': 'SmartDNS',
		'3': '其他 / 仅国内方案'
	};
	var IPV6_OUTBOUND_LABELS = {
		follow: '跟随当前主节点 / 分流规则',
		node: '指定 IPv6 出口节点',
		reject: '拦截并回退 IPv4（防泄漏）',
		direct: '直连放行（direct）'
	};
	var IPV6_PRIORITY_LABELS = {
		override: '统一出口（优先于分流规则）',
		fallback: '仅作默认兜底（低于分流规则）'
	};
	var PROTOCOL_NAMES = {
		'0': 'Shadowsocks (SS)',
		'1': 'ShadowsocksR (SSR)',
		'3': 'VMess',
		'4': 'VLESS',
		'5': 'Trojan',
		'6': 'NaïveProxy',
		'7': 'TUIC',
		'8': 'Hysteria2 (HY2)',
		'9': 'AnyTLS',
		'10': 'L3 隧道 (WireGuard / MASQUE)'
	};
	var SENSITIVE_KEY_RE = /(^fss_node_\d+$|^ss_subprof_|^ss_online_links$|^ss_base64_links$|^ss_basic_.*_json$|^ss_basic_.*_pass$|password|passwd|secret|token|cookie|authorization|uuid|publickey|privatekey|privkey|preshared|fmpass|finalmask|shortid|subscribe|sub[_-]?url|naive_pass|anytls_pass|hy2_pass|hy2_obfs_pass|wg_secret_key|wg_preshared_key|wg_fm_pass|masque_pass|masque_warp_privkey|l3_finalmask_json|credential|(^|[_.-])(pass|auth|private|rss|link|links|url|server|pbk|sid|psk|pwd|pw)($|[_.-]))/i;
	var DEFAULT_EPOCH = {
		bootId: 'B1',
		wanEpoch: 1,
		runEpoch: 1,
		savedRevision: 1,
		loadedRevision: null,
		resourceDigest: 'rules1',
		capabilityDigest: 'cap1'
	};

	var hasOwn = Object.prototype.hasOwnProperty;
	var mountIdCounter = 0;

	function own(o, k) {
		return o !== null && o !== undefined && hasOwn.call(o, k);
	}
	function resolveDnsExec(override) {
		if (override !== undefined) {
			return (override && typeof override.buildPageObservation === 'function') ? override : null;
		}
		if (root && root.Fss4DnsExec && typeof root.Fss4DnsExec.buildPageObservation === 'function') {
			return root.Fss4DnsExec;
		}
		if (typeof module === 'object' && module.exports && typeof require === 'function') {
			try {
				var mod = require('./fss4-dns-exec.js');
				if (mod && typeof mod.buildPageObservation === 'function') return mod;
			} catch (e) {}
		}
		return null;
	}
	function isObj(v) {
		return v !== null && typeof v === 'object' && !Array.isArray(v);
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
	function mergeObj(a, b) {
		var out = {}, k;
		a = isObj(a) ? a : {};
		b = isObj(b) ? b : {};
		for (k in a) if (own(a, k)) out[k] = deepClone(a[k]);
		for (k in b) if (own(b, k) && b[k] !== undefined) out[k] = deepClone(b[k]);
		return out;
	}
	function strVal(v, dflt) {
		if (v === null || v === undefined) return dflt === undefined ? '' : dflt;
		return String(v);
	}
	function trimStr(v) {
		return strVal(v, '').replace(/^\s+|\s+$/g, '');
	}
	function escapeRegExp(s) {
		return String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
	}

	function decodeBase64Utf8(raw) {
		if (typeof raw !== 'string') return null;
		var cleaned = raw.replace(/\s+/g, '');
		if (!cleaned || !/^[A-Za-z0-9+/]+={0,2}$/.test(cleaned) || (cleaned.length % 4) === 1) return null;
		if (typeof Buffer === 'function' && typeof Buffer.from === 'function') {
			try { return Buffer.from(cleaned, 'base64').toString('utf8'); } catch (e1) { return null; }
		}
		var chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
		var bytes = [], buf = 0, bits = 0, i;
		for (i = 0; i < cleaned.length; i++) {
			var c = cleaned.charAt(i);
			if (c === '=') break;
			var idx = chars.indexOf(c);
			if (idx < 0) return null;
			buf = (buf << 6) | idx;
			bits += 6;
			if (bits >= 8) {
				bits -= 8;
				bytes.push((buf >> bits) & 255);
			}
		}
		var out = '', p = 0;
		while (p < bytes.length) {
			var b0 = bytes[p++];
			if (b0 < 128) { out += String.fromCharCode(b0); continue; }
			if (b0 < 224 && p < bytes.length) { out += String.fromCharCode(((b0 & 31) << 6) | (bytes[p++] & 63)); continue; }
			if (b0 < 240 && p + 1 < bytes.length) {
				var b1 = bytes[p++], b2 = bytes[p++];
				out += String.fromCharCode(((b0 & 15) << 12) | ((b1 & 63) << 6) | (b2 & 63));
				continue;
			}
			if (p + 2 < bytes.length) {
				var c1 = bytes[p++], c2 = bytes[p++], c3 = bytes[p++];
				var cp = ((b0 & 7) << 18) | ((c1 & 63) << 12) | ((c2 & 63) << 6) | (c3 & 63);
				cp -= 0x10000;
				out += String.fromCharCode(0xD800 + (cp >> 10), 0xDC00 + (cp & 1023));
				continue;
			}
			return null;
		}
		return out;
	}

	function parseJsonOrB64(raw) {
		if (Array.isArray(raw) || isObj(raw)) return deepClone(raw);
		if (typeof raw !== 'string') return null;
		var t = trimStr(raw);
		if (!t) return null;
		try { return JSON.parse(t); } catch (e1) {}
		var dec = decodeBase64Utf8(t);
		if (dec) {
			try { return JSON.parse(dec); } catch (e2) {}
		}
		return null;
	}

	function collectSecretsFromKv(kv) {
		var out = [], seen = Object.create(null);
		function add(v) {
			if (typeof v !== 'string') return;
			var s = trimStr(v);
			if (!s || s.length < 3 || own(seen, s)) return;
			seen[s] = true;
			out.push(s);
		}
		function scanObj(obj) {
			if (!isObj(obj)) return;
			var keys = Object.keys(obj);
			for (var i = 0; i < keys.length; i++) {
				var k = keys[i], val = obj[k];
				if (typeof val === 'string') {
					if (/^fss_node_\d+$/.test(k) || /^ss_subprof_/.test(k)) {
						var parsed = parseJsonOrB64(val);
						if (isObj(parsed)) scanObj(parsed);
						else add(val);
					} else if (SENSITIVE_KEY_RE.test(k)) {
						add(val);
					}
				} else if (isObj(val)) {
					scanObj(val);
				}
			}
		}
		scanObj(kv || {});
		return out;
	}

	function collectAllSecrets(state, extraSecrets) {
		var out = [], seen = Object.create(null);
		function pushList(list) {
			if (!Array.isArray(list)) return;
			for (var i = 0; i < list.length; i++) {
				var s = list[i];
				if (typeof s === 'string' && s.length >= 3 && !own(seen, s)) {
					seen[s] = true;
					out.push(s);
				}
			}
		}
		if (isObj(state)) {
			pushList(collectSecretsFromKv(state.kv));
			pushList(collectSecretsFromKv(state.loadedKv));
			pushList(state.secrets);
		}
		pushList(extraSecrets);
		return out;
	}

	function redactText(text, secrets) {
		var s = strVal(text, '');
		if (!s) return s;
		var list = Array.isArray(secrets) ? secrets.filter(function(x) { return typeof x === 'string' && x.length >= 3; }) : [];
		if (list.length > 0) {
			list.sort(function(a, b) { return b.length - a.length; });
			var pat = list.map(escapeRegExp).join('|');
			s = s.replace(new RegExp(pat, 'g'), '[redacted]');
		}
		s = s.replace(/\b(?:https?|ss|ssr|vmess|vless|trojan|hy2|hysteria2|tuic|anytls|naive\+https|wg|wireguard|masque):\/\/[^\s"'<>]+/gi, '[redacted-uri]');
		return s;
	}

	function redactTree(val, secrets) {
		if (typeof val === 'string') return redactText(val, secrets);
		if (Array.isArray(val)) {
			var arr = [];
			for (var i = 0; i < val.length; i++) arr.push(redactTree(val[i], secrets));
			return arr;
		}
		if (isObj(val)) {
			var out = {};
			var keys = Object.keys(val);
			for (var j = 0; j < keys.length; j++) out[keys[j]] = redactTree(val[keys[j]], secrets);
			return out;
		}
		return val;
	}

	function normalizeMainMode(raw) {
		var s = trimStr(raw);
		if (/^[0123567]$/.test(s)) return Number(s);
		return 2;
	}

	function normalizeShuntIngressMode(raw) {
		var s = trimStr(raw);
		return s === '5' ? '5' : '2';
	}

	function normalizeWebrtcAction(raw) {
		var s = trimStr(raw).toLowerCase();
		if (s === 'proxy' || s === 'forward') {
			return {
				dbusValue: 'proxy',
				actionKind: 'forward',
				label: '通过节点转发（保持语音/视频可用）',
				affectsCalls: false
			};
		}
		return {
			dbusValue: 'reject',
			actionKind: 'block',
			label: '直接拦截（彻底防泄漏，可能影响语音/视频）',
			affectsCalls: true
		};
	}

	function normalizeWebrtcPorts(raw) {
		var s = trimStr(raw).toLowerCase();
		if (s === 'all') {
			return {
				value: 'all',
				spec: 'all',
				label: '所有端口（保留 DNS/DHCP/DHCPv6/NTP）',
				preservesCoreUdp: true,
				preservedServices: WEBRTC_ALL_PRESERVED_SERVICES.map(function(x) { return x.label; }),
				preservedPorts: deepClone(WEBRTC_ALL_PRESERVED_SERVICES)
			};
		}
		return {
			value: 'common',
			spec: WEBRTC_COMMON_PORTS,
			label: '常见端口（3478–3481, 5349, 19302–19309）',
			preservesCoreUdp: true,
			preservedServices: WEBRTC_ALL_PRESERVED_SERVICES.map(function(x) { return x.label; }),
			preservedPorts: deepClone(WEBRTC_ALL_PRESERVED_SERVICES)
		};
	}

	/* Strictly delegates protocol capabilities to Fss4Refs.capForType; fails closed if Fss4Refs is absent. */
	function capabilityForProtocol(type, ssObfs, edition, anytlsUdp, useJson) {
		var ed = trimStr(edition).toLowerCase() === 'lite' ? 'lite' : 'full';
		var au = (anytlsUdp === true || anytlsUdp === 1 || String(anytlsUdp) === '1') ? '1' : '0';
		if (Refs && typeof Refs.capForType === 'function') {
			return Refs.capForType(type, ssObfs || '0', ed, au, useJson);
		}
		return {save: false, run: false, shunt: false, front: false, udp: false, share: false, unknown: true};
	}

	function detectStorageSchema(kv, explicitSchema) {
		if (explicitSchema === 1 || explicitSchema === 2) return explicitSchema;
		if (kv && String(kv.fss_data_schema || '') === '2') return 2;
		return 1;
	}

	function detectCustomL3MetaNet(typeNum, doc) {
		if (!isObj(doc)) return null;
		var tn = Number(typeNum);
		var rawJson = '';
		if (tn === 4 && (String(doc.xray_use_json || '') === '1' || doc.xray_use_json === true || doc.useJson === true)) {
			rawJson = strVal(doc.xray_json, '');
		} else if (tn === 3 && (String(doc.v2ray_use_json || '') === '1' || doc.v2ray_use_json === true || doc.useJson === true)) {
			rawJson = strVal(doc.v2ray_json, '');
		} else {
			return null;
		}
		var txt = trimStr(rawJson);
		if (!txt) return null;
		if (txt.charAt(0) !== '{') txt = trimStr(decodeBase64Utf8(txt) || '');
		if (!txt || txt.charAt(0) !== '{') return null;
		try {
			var parsed = JSON.parse(txt);
			var ob = (parsed && isObj(parsed.outbound)) ? parsed.outbound
				: (parsed && Array.isArray(parsed.outbounds) && parsed.outbounds.length > 0 ? parsed.outbounds[0] : null);
			var p = (ob && ob.protocol) ? trimStr(ob.protocol).toLowerCase() : '';
			if (p === 'wireguard') {
				var wAddrs = (ob.settings && Array.isArray(ob.settings.address)) ? ob.settings.address.map(String).join(',') : '';
				return {customL3Proto: 'wireguard', l3V6Ready: wAddrs.indexOf(':') !== -1};
			}
			if (p === 'masque') {
				var alpnArr = ob.streamSettings && ob.streamSettings.tlsSettings && ob.streamSettings.tlsSettings.alpn;
				var alpn = (Array.isArray(alpnArr) && alpnArr.length > 0 && trimStr(alpnArr[0]).toLowerCase() === 'h2') ? 'h2' : 'h3';
				var warp = ob.streamSettings && ob.streamSettings.masqueSettings && ob.streamSettings.masqueSettings.warp;
				var isWarp = isObj(warp);
				var v6 = true;
				if (isWarp) {
					var mAddrs = Array.isArray(warp.address) ? warp.address.map(String).join(',') : '';
					v6 = mAddrs.indexOf(':') !== -1;
				}
				return {customL3Proto: 'masque', masqueMode: isWarp ? 'warp' : 'standard', masqueAlpn: alpn, l3V6Ready: v6};
			}
		} catch (e) {}
		return null;
	}

	function extractNodesFromKv(kv, opts) {
		opts = opts || {};
		var edition = trimStr(opts.edition).toLowerCase() === 'lite' ? 'lite' : 'full';
		var anytlsUdp = opts.anytlsUdp !== undefined ? opts.anytlsUdp : (kv ? kv.ss_basic_anytls_udp : '0');
		var metaUidMap = isObj(opts.metaUidMap) ? opts.metaUidMap : {};
		var secrets = collectAllSecrets(opts, opts.secrets);
		var rawNodes = [];
		var i, k, m;

		if (Array.isArray(opts.nodes)) {
			for (i = 0; i < opts.nodes.length; i++) {
				var rn = opts.nodes[i];
				if (!isObj(rn)) continue;
				var loc = rn.locator !== undefined && rn.locator !== null ? Number(rn.locator) : (rn._id ? Number(rn._id) : i + 1);
				var typeNum = rn.type !== undefined && rn.type !== null && /^\d+$/.test(String(rn.type)) ? Number(rn.type) : null;
				var obfs = strVal(rn.ssObfs !== undefined ? rn.ssObfs : rn.ss_obfs, '0');
				var useJson = Boolean(rn.useJson || rn.v2ray_use_json === '1' || rn.xray_use_json === '1');
				var cap = capabilityForProtocol(typeNum, obfs, edition, anytlsUdp, useJson);
				var src = strVal(rn.source || rn._profile_id || (rn._source === 'subscribe' ? 'sub' : 'local'), 'local');
				var ident = rn.identity !== undefined && rn.identity !== null ? strVal(rn.identity) : (rn._identity ? strVal(rn._identity) : '');
				var uid = rn.uid ? strVal(rn.uid) : (own(metaUidMap, String(loc)) ? strVal(metaUidMap[String(loc)]) : (ident ? (ident.indexOf(':') >= 0 ? ident : src + ':' + ident) : ('local:loc' + loc)));
				var cL3Rn = detectCustomL3MetaNet(typeNum, rn);
				var custProtoRn = (cL3Rn && cL3Rn.customL3Proto) || strVal(rn.customL3Proto, '');
				var lmRn = (isObj(rn.l3Meta) && rn.l3Meta.isL3)
					? deepClone(rn.l3Meta)
					: ((Refs && typeof Refs.l3MetaForNode === 'function')
						? Refs.l3MetaForNode(mergeObj(mergeObj(rn, {type: typeNum, locator: loc}), cL3Rn || {}), {})
						: null);
				if (lmRn && lmRn.isL3) {
					if (custProtoRn && !lmRn.customL3Proto) lmRn.customL3Proto = custProtoRn;
					cap.front = false;
				}
				rawNodes.push({
					locator: loc,
					uid: uid,
					identity: ident || uid,
					source: src,
					name: redactText(strVal(rn.name, '节点 #' + loc), secrets),
					type: typeNum,
					protocolName: PROTOCOL_NAMES[String(typeNum)] || ('协议 #' + String(typeNum)),
					ssObfs: obfs,
					useJson: useJson,
					dialerRaw: strVal(rn.dialerRaw !== undefined ? rn.dialerRaw : rn._dialer_proxy, ''),
					dialerIdent: strVal(rn.dialerIdent !== undefined ? rn.dialerIdent : rn._dialer_proxy_identity, ''),
					l3Meta: (lmRn && lmRn.isL3) ? lmRn : null,
					state: strVal(rn.state, 'ready'),
					server: rn.server !== undefined ? rn.server : undefined,
					a: Array.isArray(rn.a) ? rn.a.slice() : undefined,
					aaaa: Array.isArray(rn.aaaa) ? rn.aaaa.slice() : undefined,
					capability: cap
				});
			}
			return rawNodes;
		}

		kv = isObj(kv) ? kv : {};
		var schema = detectStorageSchema(kv, opts.schema);
		if (schema === 2) {
			var order = [];
			if (typeof kv.fss_node_order === 'string' && trimStr(kv.fss_node_order)) {
				kv.fss_node_order.split(',').forEach(function(part) {
					var p = trimStr(part);
					if (/^[1-9]\d*$/.test(p) && order.indexOf(p) === -1) order.push(p);
				});
			}
			Object.keys(kv).sort().forEach(function(key) {
				m = /^fss_node_([1-9]\d*)$/.exec(key);
				if (m && order.indexOf(m[1]) === -1) order.push(m[1]);
			});
			for (i = 0; i < order.length; i++) {
				var nid = order[i];
				var parsed = parseJsonOrB64(kv['fss_node_' + nid]);
				if (!isObj(parsed)) continue;
				var nloc = Number(nid);
				var ntype = /^\d+$/.test(String(parsed.type)) ? Number(parsed.type) : null;
				var nobfs = strVal(parsed.ss_obfs, '0');
				var njson = parsed.v2ray_use_json === '1' || parsed.xray_use_json === '1' || parsed.use_json === '1';
				var nsrc = strVal(parsed._profile_id || (parsed._source === 'subscribe' ? 'sub' : 'local'), 'local');
				var nident = strVal(parsed._identity, '');
				var nuid = own(metaUidMap, nid) ? strVal(metaUidMap[nid]) : (nident ? (nident.indexOf(':') >= 0 ? nident : nsrc + ':' + nident) : ('local:loc' + nid));
				var cL3S2 = detectCustomL3MetaNet(ntype, parsed);
				var lmS2 = (Refs && typeof Refs.l3MetaForNode === 'function')
					? Refs.l3MetaForNode(mergeObj(mergeObj(parsed, {type: ntype, locator: nloc}), cL3S2 || {}), {})
					: null;
				var capS2 = capabilityForProtocol(ntype, nobfs, edition, anytlsUdp, njson);
				if (lmS2 && lmS2.isL3) {
					if (cL3S2 && cL3S2.customL3Proto) lmS2.customL3Proto = cL3S2.customL3Proto;
					capS2.front = false;
				}
				rawNodes.push({
					locator: nloc,
					uid: nuid,
					identity: nident || nuid,
					source: nsrc,
					name: redactText(strVal(parsed.name, '节点 #' + nid), secrets),
					type: ntype,
					protocolName: PROTOCOL_NAMES[String(ntype)] || ('协议 #' + String(ntype)),
					ssObfs: nobfs,
					useJson: njson,
					dialerRaw: strVal(parsed._dialer_proxy, ''),
					dialerIdent: strVal(parsed._dialer_proxy_identity, ''),
					l3Meta: (lmS2 && lmS2.isL3) ? lmS2 : null,
					state: 'ready',
					capability: capS2
				});
			}
			return rawNodes;
		}

		// Schema 1 extraction
		var ids = [], seenIds = Object.create(null);
		var keys = Object.keys(kv).sort();
		for (k = 0; k < keys.length; k++) {
			m = /^ssconf_basic_(?:type|name|server)_([1-9]\d*)$/.exec(keys[k]);
			if (m && !own(seenIds, m[1])) {
				seenIds[m[1]] = true;
				ids.push(Number(m[1]));
			}
		}
		ids.sort(function(a, b) { return a - b; });
		for (i = 0; i < ids.length; i++) {
			var idStr = String(ids[i]);
			var tRaw = kv['ssconf_basic_type_' + idStr];
			var tNum = /^\d+$/.test(String(tRaw || '')) ? Number(tRaw) : 0;
			var oRaw = strVal(kv['ssconf_basic_ss_obfs_' + idStr], '0');
			var jRaw = kv['ssconf_basic_v2ray_use_json_' + idStr] === '1' || kv['ssconf_basic_xray_use_json_' + idStr] === '1';
			var idt = strVal(kv['ssconf_basic__identity_' + idStr] || kv['ssconf_basic_identity_' + idStr], '');
			var u1 = own(metaUidMap, idStr) ? strVal(metaUidMap[idStr]) : (idt ? (idt.indexOf(':') >= 0 ? idt : 'local:' + idt) : ('local:loc' + idStr));
			var lmS1 = null;
			if (tNum === 10 && Refs && typeof Refs.l3MetaForNode === 'function') {
				lmS1 = Refs.l3MetaForNode({
					type: 10,
					locator: ids[i],
					l3_proto: kv['ssconf_basic_l3_proto_' + idStr],
					masque_mode: kv['ssconf_basic_masque_mode_' + idStr],
					masque_alpn: kv['ssconf_basic_masque_alpn_' + idStr],
					masque_ip_stack: kv['ssconf_basic_masque_ip_stack_' + idStr],
					masque_local_addr: kv['ssconf_basic_masque_local_addr_' + idStr],
					wg_local_addr: kv['ssconf_basic_wg_local_addr_' + idStr],
					wg_mtu: kv['ssconf_basic_wg_mtu_' + idStr],
					wg_fm_mode: kv['ssconf_basic_wg_fm_mode_' + idStr],
					l3_finalmask_json: kv['ssconf_basic_l3_finalmask_json_' + idStr]
				}, {});
			} else if ((tNum === 3 || tNum === 4) && jRaw && Refs && typeof Refs.l3MetaForNode === 'function') {
				var cL3S1 = detectCustomL3MetaNet(tNum, {
					xray_use_json: kv['ssconf_basic_xray_use_json_' + idStr],
					xray_json: kv['ssconf_basic_xray_json_' + idStr],
					v2ray_use_json: kv['ssconf_basic_v2ray_use_json_' + idStr],
					v2ray_json: kv['ssconf_basic_v2ray_json_' + idStr]
				});
				if (cL3S1) {
					lmS1 = Refs.l3MetaForNode(mergeObj({type: tNum, locator: ids[i]}, cL3S1), {});
					if (lmS1 && lmS1.isL3) lmS1.customL3Proto = cL3S1.customL3Proto;
				}
			}
			var capS1 = capabilityForProtocol(tNum, oRaw, edition, anytlsUdp, jRaw);
			if (lmS1 && lmS1.isL3) capS1.front = false;
			rawNodes.push({
				locator: ids[i],
				uid: u1,
				identity: idt || u1,
				source: 'local',
				name: redactText(strVal(kv['ssconf_basic_name_' + idStr], '节点 #' + idStr), secrets),
				type: tNum,
				protocolName: PROTOCOL_NAMES[String(tNum)] || ('协议 #' + String(tNum)),
				ssObfs: oRaw,
				useJson: jRaw,
				dialerRaw: strVal(kv['ssconf_basic_dialer_proxy_' + idStr], ''),
				dialerIdent: strVal(kv['ssconf_basic_dialer_proxy_identity_' + idStr], ''),
				l3Meta: (lmS1 && lmS1.isL3) ? lmS1 : null,
				state: 'ready',
				capability: capS1
			});
		}
		return rawNodes;
	}

	function sanitizeNodeSummary(n, secrets) {
		if (!isObj(n)) return null;
		return {
			locator: n.locator,
			uid: n.uid,
			identity: n.identity,
			source: n.source,
			name: redactText(strVal(n.name, '节点 #' + String(n.locator)), secrets),
			type: n.type,
			protocolName: n.protocolName || PROTOCOL_NAMES[String(n.type)] || ('协议 #' + String(n.type)),
			state: n.state || 'ready',
			capability: deepClone(n.capability || {})
		};
	}

	function extractAclRowsAndDefaults(kv, opts) {
		opts = opts || {};
		kv = isObj(kv) ? kv : {};
		var rows = [];
		if (Array.isArray(opts.aclRows)) {
			for (var i = 0; i < opts.aclRows.length; i++) {
				var r = opts.aclRows[i];
				if (!isObj(r)) continue;
				var ix = r.index !== undefined && r.index !== null ? Number(r.index) : (i + 1);
				rows.push({
					index: ix,
					id: r.id ? String(r.id) : ('acl_' + ix),
					match: r.match !== undefined && r.match !== null ? String(r.match) : '',
					ip: r.ip !== undefined && r.ip !== null ? String(r.ip) : '',
					mac: r.mac !== undefined && r.mac !== null ? String(r.mac) : '',
					name: r.name !== undefined && r.name !== null ? String(r.name) : '',
					mode: r.mode !== undefined && r.mode !== null ? String(r.mode) : '',
					port: r.port !== undefined && r.port !== null ? String(r.port) : '',
					udp: r.udp !== undefined && r.udp !== null ? String(r.udp) : null,
					quic: r.quic !== undefined && r.quic !== null ? String(r.quic) : null
				});
			}
		} else {
			var idxSet = Object.create(null), idxList = [];
			var re = /^ss_acl_(match|ip|mac|name|mode|port|udp|quic)_([1-9]\d*)$/;
			Object.keys(kv).forEach(function(k) {
				var m = re.exec(k);
				if (m && !own(idxSet, m[2])) {
					idxSet[m[2]] = true;
					idxList.push(Number(m[2]));
				}
			});
			idxList.sort(function(a, b) { return a - b; });
			for (var j = 0; j < idxList.length; j++) {
				var n = idxList[j], ns = String(n);
				rows.push({
					index: n,
					id: 'acl_' + ns,
					match: own(kv, 'ss_acl_match_' + ns) ? strVal(kv['ss_acl_match_' + ns]) : '',
					ip: own(kv, 'ss_acl_ip_' + ns) ? strVal(kv['ss_acl_ip_' + ns]) : '',
					mac: own(kv, 'ss_acl_mac_' + ns) ? strVal(kv['ss_acl_mac_' + ns]) : '',
					name: own(kv, 'ss_acl_name_' + ns) ? strVal(kv['ss_acl_name_' + ns]) : '',
					mode: own(kv, 'ss_acl_mode_' + ns) ? strVal(kv['ss_acl_mode_' + ns]) : '',
					port: own(kv, 'ss_acl_port_' + ns) ? strVal(kv['ss_acl_port_' + ns]) : '',
					udp: own(kv, 'ss_acl_udp_' + ns) ? strVal(kv['ss_acl_udp_' + ns]) : null,
					quic: own(kv, 'ss_acl_quic_' + ns) ? strVal(kv['ss_acl_quic_' + ns]) : null
				});
			}
		}

		var defIn = isObj(opts.aclDefaults) ? opts.aclDefaults : {};
		var defaults = {
			mode: defIn.mode !== undefined ? strVal(defIn.mode) : strVal(kv.ss_acl_default_mode, ''),
			format: defIn.format !== undefined ? strVal(defIn.format) : strVal(kv.ss_acl_default_mode_format, ''),
			udp: defIn.udp !== undefined ? strVal(defIn.udp) : strVal(kv.ss_acl_default_udp, ''),
			quic: defIn.quic !== undefined ? strVal(defIn.quic) : strVal(kv.ss_acl_default_quic, ''),
			ports: defIn.ports !== undefined ? strVal(defIn.ports) : strVal(kv.ss_acl_default_ports || kv.ss_acl_default_port, ''),
			udpAll: defIn.udpAll !== undefined ? strVal(defIn.udpAll) : strVal(kv.ss_basic_udpall, ''),
			blockQuic: defIn.blockQuic !== undefined ? strVal(defIn.blockQuic) : strVal(kv.ss_basic_block_quic, '')
		};
		return {rows: rows, defaults: defaults};
	}

	function extractShuntRules(kv, opts) {
		if (opts && Array.isArray(opts.rules)) return deepClone(opts.rules);
		if (kv && kv.ss_basic_shunt_rules) {
			var parsed = parseJsonOrB64(kv.ss_basic_shunt_rules);
			if (Array.isArray(parsed)) return parsed;
		}
		return [];
	}

	// Stable fields must all agree on exactly one node. A locator is only a legacy hint.
	function resolveBinding(nodes, raw, uid, identity) {
		var loc = /^[1-9]\d*$/.test(raw) ? Number(raw) : null;
		var matches = [], occupied = false, uidMatches = 0;
		for (var i = 0; i < nodes.length; i++) {
			var n = nodes[i];
			if (loc !== null && n.locator === loc) occupied = true;
			if (uid && n.uid === uid) uidMatches++;
			if (uid && n.uid !== uid) continue;
			if (identity && n.identity !== identity && n.uid !== identity) continue;
			if (!uid && !identity && (loc === null || n.locator !== loc)) continue;
			matches.push(n);
		}
		var match = matches.length === 1 && uidMatches <= 1 ? matches[0] : null;
		return {
			follow: !raw && !uid && !identity,
			node: match,
			locator: match ? match.locator : loc,
			conflict: !match && Boolean(occupied || uidMatches || matches.length)
		};
	}

	function rtcBinding(state, nodes) {
		var kv = state.kv || {};
		return resolveBinding(nodes, trimStr(kv.ss_basic_block_webrtc_node),
			trimStr(state.webrtcTargetUid !== undefined ? state.webrtcTargetUid : kv.ss_basic_block_webrtc_node_uid),
			trimStr(state.webrtcTargetIdentity !== undefined ? state.webrtcTargetIdentity : kv.ss_basic_block_webrtc_node_identity));
	}

	function findSystemNode(kv, nodes, opts) {
		opts = opts || {};
		var locRaw = opts.systemLocator !== undefined ? String(opts.systemLocator) : strVal(kv.fss_node_current || kv.ssconf_basic_node, '');
		var identRaw = opts.systemIdentity !== undefined ? strVal(opts.systemIdentity) : strVal(kv.fss_node_current_identity || kv.fss_current_node_identity, '');
		var uidRaw = opts.systemUid !== undefined ? strVal(opts.systemUid) : '';
		return resolveBinding(nodes, locRaw, uidRaw, identRaw).node;
	}

	function deriveEffectiveCapabilities(kv, nodes, opts) {
		opts = opts || {};
		var capsIn = isObj(opts.capabilities) ? opts.capabilities : {};
		var edition = trimStr(opts.edition || (kv && kv.ss_basic_pkg_type) || 'full').toLowerCase() === 'lite' ? 'lite' : 'full';
		var anytlsUdp = opts.anytlsUdp !== undefined ? opts.anytlsUdp : (kv ? kv.ss_basic_anytls_udp : '0');
		var secrets = collectAllSecrets(opts, opts.secrets);
		var sysNode = findSystemNode(kv || {}, nodes || [], opts);
		var udpByNode = true;
		var udpReason = 'protocol_supported';
		if (sysNode && sysNode.capability && typeof sysNode.capability.udp === 'boolean') {
			udpByNode = sysNode.capability.udp;
			if (!udpByNode) {
				if (sysNode.type === 9) udpReason = 'anytls_udp_disabled';
				else if (sysNode.type === 6) udpReason = 'naive_no_udp';
				else udpReason = 'protocol_no_udp';
			} else if (sysNode.type === 9) {
				udpReason = 'anytls_udp_enabled';
			}
		}
		var udpCap = capsIn.udp !== undefined ? Boolean(capsIn.udp) : udpByNode;
		var extCap = capsIn.ext !== undefined ? Boolean(capsIn.ext) : true;
		var mangleCap = capsIn.mangle !== undefined ? Boolean(capsIn.mangle) : true;
		return {
			udp: udpCap,
			ext: extCap,
			mangle: mangleCap,
			edition: edition,
			anytlsUdp: (anytlsUdp === true || anytlsUdp === 1 || String(anytlsUdp) === '1') ? '1' : '0',
			udpReason: udpReason,
			systemNode: sanitizeNodeSummary(sysNode, secrets)
		};
	}

	function dependencyMissingEnvelope(method, depName) {
		return {
			v: 1,
			method: method,
			kind: 'error',
			data: {
				code: 'DEPENDENCY_MISSING',
				path: depName,
				retry: 'preview',
				writes: 0,
				requestId: null,
				expected: depName,
				observed: 'missing'
			}
		};
	}

	function buildAclRequestData(state, extra) {
		extra = extra || {};
		var kv = isObj(state.kv) ? state.kv : {};
		var aclParsed = extractAclRowsAndDefaults(kv, state);
		var rows = (extra.rows !== undefined ? extra.rows : aclParsed.rows).map(function(r, idx) {
			var fields = {
				index: r.index !== undefined && r.index !== null ? Number(r.index) : (idx + 1),
				id: r.id ? String(r.id) : ('acl_' + (r.index !== undefined && r.index !== null ? r.index : (idx + 1))),
				match: r.match !== undefined ? r.match : null,
				ip: r.ip !== undefined ? r.ip : null,
				mac: r.mac !== undefined ? r.mac : null,
				name: r.name !== undefined ? r.name : null,
				mode: r.mode !== undefined ? r.mode : null,
				port: r.port !== undefined ? r.port : null,
				udp: r.udp !== undefined ? r.udp : null,
				quic: r.quic !== undefined ? r.quic : null
			};
			return Acl && typeof Acl.makeRow === 'function' ? Acl.makeRow(fields) : fields;
		});
		var defsRaw = extra.defaults !== undefined ? extra.defaults : aclParsed.defaults;
		var defaults = Acl && typeof Acl.makeDefaults === 'function' ? Acl.makeDefaults(defsRaw) : defsRaw;
		var mainMode = extra.mainMode !== undefined ? Number(extra.mainMode) : normalizeMainMode(kv.ss_basic_mode);
		var normNodes = extractNodesFromKv(kv, state);
		var caps = deriveEffectiveCapabilities(kv, normNodes, state);
		var entry6 = extra.entry6 !== undefined ? Boolean(extra.entry6) : (String(kv.ss_basic_proxy_ipv6 || '0') === '1');
		var dnsHijack = extra.dnsHijack !== undefined ? Boolean(extra.dnsHijack) : (String(kv.ss_basic_dns_hijack !== undefined ? kv.ss_basic_dns_hijack : '1') === '1');
		var probes = Array.isArray(extra.probes) ? extra.probes.map(function(p) {
			var normP = isObj(p) ? mergeObj(p, {}) : {};
			if (normP.source4 === undefined && normP.ip !== undefined) normP.source4 = normP.ip;
			return Acl && typeof Acl.makeProbe === 'function' ? Acl.makeProbe(normP.id, normP) : normP;
		}) : [];
		var previewTargets = Array.isArray(extra.previewTargets) && extra.previewTargets.length === 2
			? extra.previewTargets.slice()
			: ['device_row', 'other_device'];
		var epoch = mergeObj(DEFAULT_EPOCH, state.epoch || {});
		var reqObj = {
			snapshotId: state.snapshotId || 'R_LIVE',
			epoch: epoch,
			schema: detectStorageSchema(kv, state.schema),
			view: extra.view || state.view || 'saved',
			kv: null,
			rows: rows,
			rowOrder: null,
			defaults: defaults,
			mainMode: mainMode,
			capabilities: {udp: caps.udp, ext: caps.ext, mangle: caps.mangle},
			entry6: entry6,
			dnsHijack: dnsHijack,
			neighbors: isObj(extra.neighbors) ? deepClone(extra.neighbors) : (isObj(state.neighbors) ? deepClone(state.neighbors) : {}),
			probes: probes,
			previewTargets: previewTargets,
			draft: extra.draft !== undefined ? deepClone(extra.draft) : null
		};
		return Acl && typeof Acl.makeData === 'function' ? Acl.makeData(reqObj) : reqObj;
	}

	/* Strictly delegates to Fss4Acl or aclAdapter; fails closed with DEPENDENCY_MISSING when Fss4Acl is absent. */
	function runAclNormalize(state, extra, opts) {
		opts = opts || {};
		var data = buildAclRequestData(state, extra);
		if (opts.aclAdapter && typeof opts.aclAdapter.normalize === 'function' && Acl && typeof Acl.makeRequest === 'function') {
			return {requestData: data, envelope: opts.aclAdapter.normalize(Acl.makeRequest(data))};
		}
		if (Acl && typeof Acl.computeAclNormalizeEnvelope === 'function') {
			return {requestData: data, envelope: Acl.computeAclNormalizeEnvelope(data)};
		}
		return {requestData: data, envelope: dependencyMissingEnvelope('acl.normalize', 'Fss4Acl')};
	}

	function buildRefsArrayForSnapshot(state, nodes) {
		if (Array.isArray(state.refs)) return deepClone(state.refs);
		var kv = isObj(state.kv) ? state.kv : {};
		var refs = [];
		var sysNode = findSystemNode(kv, nodes, state);
		if (sysNode) {
			refs.push({owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: sysNode.uid, locator: sysNode.locator, front: 'inherit', frontUid: null});
		}

		// Decision C (#106): empty or FOLLOW ss_basic_shunt_default_node MUST stay binding:'follow' (never 'fixed').
		var defLocRaw = trimStr(kv.ss_basic_shunt_default_node);
		var defUpper = defLocRaw.toUpperCase();
		if (/^[1-9]\d*$/.test(defLocRaw)) {
			var dn = null, i;
			for (i = 0; i < nodes.length; i++) if (nodes[i].locator === Number(defLocRaw)) { dn = nodes[i]; break; }
			refs.push({owner: 'def', role: 'fallback', family: 'both', active: true, binding: 'fixed', uid: dn ? dn.uid : null, locator: Number(defLocRaw), front: 'inherit', frontUid: null});
		} else if (defUpper === 'DIRECT') {
			refs.push({owner: 'def', role: 'fallback', family: 'both', active: true, binding: 'direct', uid: null, locator: null, front: 'none', frontUid: null});
		} else if (defUpper === 'REJECT' || defUpper === 'BLOCK') {
			refs.push({owner: 'def', role: 'fallback', family: 'both', active: true, binding: 'reject', uid: null, locator: null, front: 'none', frontUid: null});
		} else {
			refs.push({owner: 'def', role: 'fallback', family: 'both', active: true, binding: 'follow', uid: null, locator: null, front: 'inherit', frontUid: null});
		}

		// WebRTC refs (explicit follow vs fixed bound by stable uid/identity)
		var wOn = String(kv.ss_basic_block_webrtc || '0') === '1';
		var wAct = normalizeWebrtcAction(kv.ss_basic_block_webrtc_action).dbusValue;
		var wActive4 = wOn && wAct === 'proxy';
		var v6ProxyOn = String(kv.ss_basic_proxy_ipv6 || '0') === '1';
		var v6Outbound = strVal(kv.ss_basic_proxy_ipv6_outbound, 'follow');
		var wV6On = kv.ss_basic_block_webrtc_ipv6 === undefined ? true : String(kv.ss_basic_block_webrtc_ipv6) !== '0';
		// rtc.6 is only emitted/active when business IPv6 proxy is enabled AND outbound is follow (matches ss_fss4_routes.sh & ssconfig.sh)
		var wActive6 = wActive4 && wV6On && v6ProxyOn && v6Outbound === 'follow';

		var rtc = rtcBinding(state, nodes);
		function mkRtcRef(fam, activeFlag) {
			return {owner: 'rtc', role: 'webrtc', family: fam, active: activeFlag,
				binding: rtc.follow ? 'follow' : 'fixed', uid: rtc.node ? rtc.node.uid : null,
				locator: rtc.node ? rtc.node.locator : null, front: 'inherit', frontUid: null};
		}
		refs.push(mkRtcRef('4', wActive4));
		if (wV6On && v6ProxyOn) {
			refs.push(mkRtcRef('6', wActive6));
		}

		// Service rule refs (both active and paused rules so refs.plan reports paused impacts per S106-18)
		var shuntRules = extractShuntRules(kv, state);
		for (var ri = 0; ri < shuntRules.length; ri++) {
			var sr = shuntRules[ri];
			if (!isObj(sr)) continue;
			var rid = strVal(sr.id || sr.ruleId || ('rule_' + (ri + 1)));
			var sActive = sr.enabled === undefined ? true : String(sr.enabled) !== '0';
			var tRaw = trimStr(sr.target_node_id || sr.target || '');
			if (/^[1-9]\d*$/.test(tRaw)) {
				var tLoc = Number(tRaw);
				var tNode = null;
				for (var ti = 0; ti < nodes.length; ti++) if (nodes[ti].locator === tLoc) { tNode = nodes[ti]; break; }
				var tUid = sr.targetUid4 || (tNode ? tNode.uid : (sr.target_node_identity ? ('A:' + sr.target_node_identity) : null));
				refs.push({owner: rid, role: 'service', family: '4', active: sActive, binding: 'fixed', uid: tUid, locator: tLoc, front: 'inherit', frontUid: null});
			}
		}
		return refs;
	}

	function buildRoutesSnapshot(state, opts) {
		opts = opts || {};
		var kv = isObj(state.kv) ? deepClone(state.kv) : {};
		var nodes = extractNodesFromKv(kv, state);
		var aclParsed = extractAclRowsAndDefaults(kv, state);
		var rules = extractShuntRules(kv, state);
		var refs = buildRefsArrayForSnapshot(state, nodes);
		var caps = deriveEffectiveCapabilities(kv, nodes, state);
		var epoch = mergeObj(DEFAULT_EPOCH, state.epoch || {});
		var routeNodes = nodes.map(function(n) {
			var rn = {
				locator: n.locator,
				uid: n.uid,
				identity: n.identity,
				source: n.source,
				type: n.type,
				state: n.state || 'ready'
			};
			if (n.server !== undefined) rn.server = n.server;
			if (n.a !== undefined) rn.a = n.a.slice();
			if (n.aaaa !== undefined) rn.aaaa = n.aaaa.slice();
			return rn;
		});
		var extras = {};
		nodes.forEach(function(n) {
			var ex = {ssObfs: n.ssObfs || '0', dialerRaw: n.dialerRaw || '', dialerIdent: n.dialerIdent || ''};
			if (n.l3Meta && n.l3Meta.isL3) {
				if (n.l3Meta.customL3Proto) ex.customL3Proto = n.l3Meta.customL3Proto;
				ex.l3Proto = n.l3Meta.proto;
				if (n.l3Meta.masqueMode) ex.masqueMode = n.l3Meta.masqueMode;
				if (n.l3Meta.masqueAlpn) ex.masqueAlpn = n.l3Meta.masqueAlpn;
				ex.l3V6Ready = n.l3Meta.v6Ready;
				if (n.l3Meta.mtu !== null && n.l3Meta.mtu !== undefined) ex.wgMtu = n.l3Meta.mtu;
				if (n.l3Meta.hasFinalMask) ex.l3HasFm = true;
			}
			extras[String(n.locator)] = ex;
		});
		var snap = {
			snapshotId: state.snapshotId || 'R_LIVE',
			epoch: epoch,
			schema: detectStorageSchema(kv, state.schema),
			edition: caps.edition,
			anytlsUdp: caps.anytlsUdp,
			nodes: routeNodes,
			extras: extras,
			refs: refs,
			rules: rules,
			kv: kv,
			acl: {
				rows: aclParsed.rows.map(function(r) {
					return {
						index: r.index, id: r.id, match: r.match, ip: r.ip || null, mac: r.mac || null,
						name: r.name || null, mode: r.mode, port: r.port, udp: r.udp, quic: r.quic
					};
				}),
				defaults: aclParsed.defaults,
				mainMode: normalizeMainMode(kv.ss_basic_mode),
				dnsHijack: String(kv.ss_basic_dns_hijack !== undefined ? kv.ss_basic_dns_hijack : '1') === '1',
				neighbors: isObj(state.neighbors) ? deepClone(state.neighbors) : {}
			},
			capabilities: {udp: caps.udp, ext: caps.ext, mangle: caps.mangle}
		};
		if (state.wan6 !== undefined) snap.wan6 = deepClone(state.wan6);
		if (isObj(state.dnsRecords)) snap.dnsRecords = deepClone(state.dnsRecords);
		if (Array.isArray(state.dnsSources)) snap.dnsSources = deepClone(state.dnsSources);
		if (Array.isArray(state.lists)) {
			snap.lists = deepClone(state.lists);
		} else if (trimStr(kv.ss_wan_white_domain) || trimStr(kv.ss_wan_black_domain)) {
			var derivedLists = [];
			function parseDomainLines(rawStr) {
				var decoded = decodeBase64Utf8(trimStr(rawStr));
				var text = (decoded && /^[a-z0-9._\-\r\n\s#:/]+$/i.test(decoded)) ? decoded : strVal(rawStr, '');
				return text.split(/\r?\n/).map(trimStr).filter(function(l) { return l && l.charAt(0) !== '#'; });
			}
			var wd = parseDomainLines(kv.ss_wan_white_domain);
			var bd = parseDomainLines(kv.ss_wan_black_domain);
			if (wd.length > 0) derivedLists.push({list: 'direct', line: 1, domains: wd});
			if (bd.length > 0) derivedLists.push({list: 'proxy', line: 1, domains: bd});
			if (derivedLists.length > 0) snap.lists = derivedLists;
		}
		if (isObj(state.global6)) snap.global6 = deepClone(state.global6);
		if (isObj(state.loadedEvidence)) snap.loadedEvidence = deepClone(state.loadedEvidence);
		if (isObj(state.special)) snap.special = deepClone(state.special);
		return snap;
	}

	function buildRoutesCompileRequestData(state, opts) {
		opts = opts || {};
		var kv = isObj(state.kv) ? state.kv : {};
		var epoch = mergeObj(DEFAULT_EPOCH, state.epoch || {});
		var resolver = opts.resolver || (String(kv.ss_basic_dns_plan || '1') === '2' ? 'smart' : 'china');
		var nodeV4Only = opts.nodeV4Only !== undefined ? Boolean(opts.nodeV4Only) : (String(kv.ss_basic_node_ipv4_only || '0') === '1');
		var entry6 = opts.entry6 !== undefined ? Boolean(opts.entry6) : (String(kv.ss_basic_proxy_ipv6 || '0') === '1');
		var policy6 = opts.policy6 || (String(kv.ss_basic_proxy_ipv6_priority || 'override') === 'fallback' ? 'fallback' : 'override');
		var view = opts.view || state.view || 'saved';
		var cd = {
			snapshotId: state.snapshotId || 'R_LIVE',
			epoch: epoch,
			view: view,
			resolver: resolver,
			nodeV4Only: nodeV4Only,
			entry6: entry6,
			policy6: policy6
		};
		return Routes && typeof Routes.makeCompileData === 'function' ? Routes.makeCompileData(cd) : cd;
	}

	function buildDiagHandoff(deviceOrProbe, opts) {
		opts = opts || {};
		var d = isObj(deviceOrProbe) ? deviceOrProbe : {};
		var secrets = Array.isArray(opts.secrets) ? opts.secrets : [];
		var fam = opts.family === '4' || opts.family === '6' || opts.family === 'both'
			? opts.family
			: (d.family || (isObj(d.ipv6) && typeof d.ipv6.coveredByRow === 'boolean' ? (d.ipv6.coveredByRow ? 'both' : '4') : 'both'));
		var rawDomain = opts.domain !== undefined ? opts.domain : (d.domain !== undefined ? d.domain : null);
		var targetDomain = rawDomain ? redactText(String(rawDomain), secrets) : null;
		var targetAddr = opts.address !== undefined ? opts.address : (d.address !== undefined ? d.address : null);
		var transport = opts.transport || d.transport || 'tcp';
		var port = opts.port !== undefined ? Number(opts.port) : (d.port !== undefined ? Number(d.port) : 443);
		var safeName = redactText(strVal(d.name || d.id || '其他设备（默认规则）'), secrets);
		var payload = {
			device: {
				id: strVal(d.id || d.probeId || 'default'),
				name: safeName,
				entry: d.entry === 'router' ? 'router' : 'lan',
				source4: strVal(d.source4 !== undefined ? d.source4 : d.ip, ''),
				source6: strVal(d.source6, ''),
				mac: strVal(d.mac, ''),
				rowIndex: d.rowIndex !== undefined ? d.rowIndex : (d.index !== undefined ? d.index : null),
				matchMode: strVal(d.matchMode !== undefined ? d.matchMode : (d.match || ''), '')
			},
			family: fam,
			target: {
				domain: targetDomain,
				address: targetAddr || null,
				transport: transport,
				port: port
			}
		};
		return {
			targetPage: 'diag-path',
			hash: '#diag',
			params: {
				source: 'devices',
				device: payload.device.id,
				family: payload.family,
				target: payload.target.domain || payload.target.address || ''
			},
			payload: payload
		};
	}

	function formatSkippedExplanation(skipped) {
		if (!Array.isArray(skipped) || skipped.length === 0) return '无更早规则被跳过（首条命中或直接进入默认规则）。';
		return '此前跳过 ' + String(skipped.length) + ' 条规则：' + skipped.map(function(sk) {
			return strVal(sk.id || ('acl_' + sk.index)) + '(' + strVal(sk.reason, 'SKIPPED') + ')';
		}).join(' → ');
	}

	function classifyTraceOutcome(aclDec, routeTrace, opts) {
		opts = opts || {};
		var entry = (aclDec && aclDec.entry) || opts.entry || 'lan';
		var hasAny = Boolean(aclDec || routeTrace);
		var entered = hasAny && (aclDec ? Boolean(aclDec.entered) : true) && (routeTrace ? Boolean(routeTrace.entered) : true);
		var reason = (aclDec && !aclDec.entered && aclDec.reason) || (routeTrace && !routeTrace.entered && routeTrace.reason) || (routeTrace && routeTrace.reason) || (aclDec && aclDec.reason) || 'UNKNOWN';
		var ruleId = routeTrace ? routeTrace.ruleId : null;
		var aclId = (aclDec && aclDec.aclId) || (routeTrace && routeTrace.aclId) || null;
		var evidence = (routeTrace && routeTrace.evidence) || (aclDec && aclDec.evidence) || 'predicted';
		var skipped = (aclDec && Array.isArray(aclDec.skipped)) ? deepClone(aclDec.skipped) : [];
		var skippedSummary = formatSkippedExplanation(skipped);
		var bindingBasis = (aclDec && aclDec.effective)
			? (strVal(aclDec.effective.matchKind, 'none') + (aclDec.effective.mac ? (' / ' + aclDec.effective.mac) : '') + (aclDec.source ? (' (' + aclDec.source + ')') : ''))
			: (aclId || 'none');
		var traceMeta = {
			skipped: skipped,
			skippedSummary: skippedSummary,
			matchedRowIndex: aclDec && aclDec.rowIndex !== undefined ? aclDec.rowIndex : null,
			bindingBasis: bindingBasis,
			dnsA: routeTrace ? routeTrace.dnsA : null,
			dnsAAAA: routeTrace ? routeTrace.dnsAAAA : null,
			nodeLookup: routeTrace ? routeTrace.nodeLookup : null,
			probeOnlyIsolation: (entry === 'status_probe' || entry === 'status_probe6' || entry === 'statusProbe' || entry === 'statusProbe6')
				? 'status_probe_isolated'
				: 'lan_or_router_isolated_from_status_probe'
		};

		if (entry === 'router' || (routeTrace && routeTrace.ext === true)) {
			return mergeObj(traceMeta, {
				outcomeCode: entered ? 'router_ext_policy' : 'not_entered:router_ext',
				category: 'ext_policy',
				entered: entered,
				isNotEntered: !entered,
				isFallback: false,
				reason: reason,
				aclId: aclId,
				matchedRuleId: ruleId,
				evidence: evidence,
				label: entered ? '路由器本机扩展策略（SHADOWSOCKS_EXT）' : '路由器本机流量未进入扩展策略',
				explanation: '路由器本机流量与 LAN 设备 ACL（ip_mac / mac）严格分离，不会误纳入 LAN 设备组合匹配。',
				nextStep: {hash: '#diag', pageId: 'diag-path', label: '在路径诊断核对本机流量策略'}
			});
		}

		if (!entered) {
			if (reason === 'MODE_0_BYPASS') {
				return mergeObj(traceMeta, {
					outcomeCode: 'not_entered:device_bypass',
					category: 'not_entered',
					entered: false,
					isNotEntered: true,
					isFallback: false,
					reason: 'MODE_0_BYPASS',
					aclId: aclId,
					matchedRuleId: null,
					evidence: evidence,
					label: '未进入代理（设备已设为直连/不代理）',
					explanation: '该设备命中访问控制模式 0（不代理），流量直接 RETURN 放行，并非分流规则未命中或兜底。',
					nextStep: {hash: '#acl', pageId: 'acl', fieldId: aclId && aclId.indexOf('acl_') === 0 ? ('ss_acl_mode_' + aclId.slice(4)) : 'ss_acl_default_mode', label: '前往访问控制调整设备模式'}
				});
			}
			if (reason === 'PORT_EXCLUDED') {
				return mergeObj(traceMeta, {
					outcomeCode: 'not_entered:port_excluded',
					category: 'not_entered',
					entered: false,
					isNotEntered: true,
					isFallback: false,
					reason: 'PORT_EXCLUDED',
					aclId: aclId,
					matchedRuleId: null,
					evidence: evidence,
					label: '未进入代理（目标端口不在设备代理端口范围内）',
					explanation: '该流量在访问控制端口过滤阶段被排除，尚未进入代理/分流引擎，不能归类为规则未命中或兜底。',
					nextStep: {hash: '#acl', pageId: 'acl', fieldId: aclId && aclId.indexOf('acl_') === 0 ? ('ss_acl_port_' + aclId.slice(4)) : 'ss_acl_default_ports', label: '前往访问控制放行目标端口'}
				});
			}
			if (reason === 'UDP_DISABLED') {
				return mergeObj(traceMeta, {
					outcomeCode: 'not_entered:udp_disabled',
					category: 'not_entered',
					entered: false,
					isNotEntered: true,
					isFallback: false,
					reason: 'UDP_DISABLED',
					aclId: aclId,
					matchedRuleId: null,
					evidence: evidence,
					label: '未进入代理（设备未开启 UDP 代理或协议不支持 UDP）',
					explanation: 'UDP 流量未进入代理链路，不视为规则未命中或兜底。',
					nextStep: {hash: '#acl', pageId: 'acl', label: '检查访问控制 UDP 设置与节点协议能力'}
				});
			}
			if (reason === 'ENTRY6_DISABLED' || reason === 'WAN6_PENDING') {
				return mergeObj(traceMeta, {
					outcomeCode: reason === 'WAN6_PENDING' ? 'not_entered:wan6_pending' : 'not_entered:entry6_disabled',
					category: 'not_entered',
					entered: false,
					isNotEntered: true,
					isFallback: false,
					reason: reason,
					aclId: aclId,
					matchedRuleId: null,
					evidence: evidence,
					label: reason === 'WAN6_PENDING' ? 'IPv6 入口等待 WAN6 就绪' : '未进入代理（IPv6 代理入口未开启）',
					explanation: '业务 IPv6 入口未激活，流量不进入 IPv6 代理表。',
					nextStep: {hash: '#dual', pageId: 'ipv6', label: '前往 IPv6 页面检查入口状态'}
				});
			}
			return mergeObj(traceMeta, {
				outcomeCode: 'not_entered:' + String(reason).toLowerCase(),
				category: 'not_entered',
				entered: false,
				isNotEntered: true,
				isFallback: false,
				reason: reason,
				aclId: aclId,
				matchedRuleId: null,
				evidence: evidence,
				label: '未进入代理（' + String(reason) + '）',
				explanation: '流量在入口阶段未进入代理链路，并非分流未命中或兜底。',
				nextStep: {hash: '#acl', pageId: 'acl', label: '检查访问控制与入口条件'}
			});
		}

		if (routeTrace && routeTrace.action === 'blocked') {
			return mergeObj(traceMeta, {
				outcomeCode: 'blocked:' + String(reason).toLowerCase(),
				category: 'blocked',
				entered: true,
				isNotEntered: false,
				isFallback: false,
				reason: reason,
				aclId: aclId,
				matchedRuleId: ruleId,
				evidence: evidence,
				label: '出口受阻（' + String(reason) + '）',
				explanation: '流量已进入规则匹配，但目标出口当前受阻或失效，需先修复引用。',
				nextStep: {hash: '#rules', pageId: 'shunt-rules', label: '检查分流规则与节点引用'}
			});
		}

		var isFallback = reason === 'NO_SERVICE_MATCH' || (routeTrace && (routeTrace.ruleId === 'def' || routeTrace.source === 'default')) || (aclDec && aclDec.result === 'fallback');
		if (isFallback) {
			return mergeObj(traceMeta, {
				outcomeCode: 'entered:fallback',
				category: 'fallback',
				entered: true,
				isNotEntered: false,
				isFallback: true,
				reason: 'NO_SERVICE_MATCH',
				aclId: aclId,
				matchedRuleId: ruleId || 'def',
				evidence: evidence,
				label: '已进入代理，未命中特定业务规则 → 走默认兜底出口',
				explanation: '流量已通过设备与端口入口检查进入分流引擎，顺序遍历业务规则均未命中，最终由默认兜底出口处理。',
				nextStep: {hash: '#rules', pageId: 'shunt-rules', label: '查看分流规则顺序与默认兜底出口'}
			});
		}

		if (routeTrace && ruleId && ruleId !== 'def') {
			return mergeObj(traceMeta, {
				outcomeCode: 'entered:service_rule_matched',
				category: 'matched',
				entered: true,
				isNotEntered: false,
				isFallback: false,
				reason: reason,
				aclId: aclId,
				matchedRuleId: ruleId,
				evidence: evidence,
				label: '已进入代理并命中业务规则：' + String(ruleId),
				explanation: '流量已进入代理并命中分流规则 ' + String(ruleId) + '（动作：' + strVal(routeTrace.action, 'proxy') + '）。',
				nextStep: {hash: '#rules', pageId: 'shunt-rules', params: {rule: ruleId}, label: '查看命中规则 ' + String(ruleId)}
			});
		}

		return mergeObj(traceMeta, {
			outcomeCode: 'entered:mode_proxy',
			category: aclDec && aclDec.result === 'next_acl' ? 'next_acl' : 'matched',
			entered: true,
			isNotEntered: false,
			isFallback: false,
			reason: reason,
			aclId: aclId,
			matchedRuleId: ruleId,
			evidence: evidence,
			label: '已进入代理链路',
			explanation: '设备已命中访问控制并按对应代理模式处理。',
			nextStep: {hash: '#diag', pageId: 'diag-path', label: '打开路径诊断核对实机证据'}
		});
	}

	function resolveEvidenceLayer(state) {
		var le = isObj(state.loadedEvidence) ? state.loadedEvidence : null;
		var hasLoaded = Boolean(le && le.verified === true && isObj(state.loadedKv));
		return {
			verified: hasLoaded,
			evidenceStatus: hasLoaded ? 'loaded' : 'prediction_only',
			verificationState: hasLoaded ? 'verified' : 'pending_verification',
			label: hasLoaded ? '已核验运行证据（saved / draft / loaded 分离）' : '仅配置预测（缺少已核验运行证据，待对账/探测）',
			savedRevision: state.epoch && state.epoch.savedRevision !== undefined ? state.epoch.savedRevision : null,
			loadedRevision: hasLoaded ? (le.loadedRevision !== undefined ? le.loadedRevision : null) : null
		};
	}

	function buildDualDnsSummary(savedState, draftState, loadedState, compileEnv, probeResults, secrets) {
		var savedKv = isObj(savedState.kv) ? savedState.kv : {};
		var draftKv = isObj(draftState.kv) ? draftState.kv : savedKv;
		var secs = Array.isArray(secrets) ? secrets : collectAllSecrets(savedState, collectSecretsFromKv(draftKv));
		var ev = resolveEvidenceLayer(savedState);
		var loadedKv = ev.verified && isObj(loadedState && loadedState.kv) ? loadedState.kv : null;

		var savedPlan = strVal(savedKv.ss_basic_dns_plan, '1');
		var draftPlan = strVal(draftKv.ss_basic_dns_plan, '1');
		var loadedPlan = loadedKv ? strVal(loadedKv.ss_basic_dns_plan, '1') : null;
		var activeResolver = draftPlan === '2' ? 'smart' : 'china';
		var dnsHijack = String(draftKv.ss_basic_dns_hijack !== undefined ? draftKv.ss_basic_dns_hijack : '1') === '1';

		var compileData = (compileEnv && compileEnv.kind === 'response' && isObj(compileEnv.data)) ? compileEnv.data : null;
		var allIssues = compileData && Array.isArray(compileData.issues) ? compileData.issues : [];
		var policyConflicts = allIssues.filter(function(x) { return x && x.code === 'DNS_POLICY_CONFLICT'; });
		var listConflicts = allIssues.filter(function(x) { return x && x.code === 'LIST_CONFLICT'; });
		var capabilityIssues = allIssues.filter(function(x) { return x && x.code === 'DNS_CAPABILITY_LIMITED'; });
		var tracePolicies = (Array.isArray(probeResults) ? probeResults : [])
			.filter(function(pr) { return pr && pr.routeTrace; })
			.map(function(pr) {
				return {
					probeId: pr.probeId,
					family: pr.family,
					domain: pr.domain ? redactText(pr.domain, secs) : null,
					dnsA: pr.routeTrace.dnsA,
					dnsAAAA: pr.routeTrace.dnsAAAA,
					nodeLookup: pr.routeTrace.nodeLookup,
					hijack: pr.routeTrace.hijack
				};
			});

		return {
			evidenceStatus: ev.evidenceStatus,
			verificationState: ev.verificationState,
			activeResolver: activeResolver,
			saved: {plan: savedPlan, label: DNS_PLAN_LABELS[savedPlan] || savedPlan},
			draft: {plan: draftPlan, label: DNS_PLAN_LABELS[draftPlan] || draftPlan},
			loaded: loadedPlan !== null ? {plan: loadedPlan, label: DNS_PLAN_LABELS[loadedPlan] || loadedPlan} : null,
			chinaDnsActive: draftPlan === '1',
			smartDnsActive: draftPlan === '2',
			dnsHijack: dnsHijack,
			dns4: compileData && Array.isArray(compileData.dns4) ? compileData.dns4.slice() : [],
			dns6: compileData && Array.isArray(compileData.dns6) ? compileData.dns6.slice() : [],
			policyConflicts: deepClone(policyConflicts),
			listConflicts: deepClone(listConflicts),
			capabilityIssues: deepClone(capabilityIssues),
			hasConflicts: policyConflicts.length > 0 || listConflicts.length > 0,
			tracePolicies: tracePolicies,
			locateHash: activeResolver === 'smart' ? '#smart' : '#china',
			planHash: '#dns',
			wblistHash: '#wan'
		};
	}

	function buildIpv6DnsThreeRows(savedState, draftState, loadedState) {
		var savedKv = isObj(savedState.kv) ? savedState.kv : {};
		var draftKv = isObj(draftState.kv) ? draftState.kv : savedKv;
		var ev = resolveEvidenceLayer(savedState);
		var loadedKv = ev.verified && isObj(loadedState && loadedState.kv) ? loadedState.kv : null;

		var savedV4Only = String(savedKv.ss_basic_node_ipv4_only || '0') === '1';
		var draftV4Only = String(draftKv.ss_basic_node_ipv4_only || '0') === '1';
		var loadedV4Only = loadedKv ? (String(loadedKv.ss_basic_node_ipv4_only || '0') === '1') : null;
		var nodeLookupInput = isObj(draftState.nodeLookupInput) ? mergeObj(draftState.nodeLookupInput, {nodeV4Only: draftV4Only}) : {
			nodeV4Only: draftV4Only,
			nodeA: 1,
			nodeAAAA: 1,
			wan6: true
		};
		var nodeLookup = Routes && typeof Routes.nodeLookupDecision === 'function'
			? Routes.nodeLookupDecision(nodeLookupInput)
			: {code: null, query: 'unknown', businessIPv6Changed: false, unavailable: false, unknown: true};

		// Row 2: WAN6 runtime state (ready / waiting / unavailable)
		var wan6Raw = draftState.wan6 !== undefined ? draftState.wan6 : savedState.wan6;
		var wan6Status = 'unavailable';
		var wan6Detail = '未读取到实机 WAN6 状态，保持待核验（prediction_only）。';
		if (isObj(wan6Raw)) {
			if (wan6Raw.state === 'ready' || (wan6Raw.ready === true && wan6Raw.pending !== true)) {
				wan6Status = 'ready';
				wan6Detail = 'WAN6 已就绪，业务 IPv6 代理链路可承载流量。';
			} else if (wan6Raw.state === 'waiting' || wan6Raw.pending === true) {
				wan6Status = 'waiting';
				wan6Detail = 'WAN6 处于等待/重协商中：保留已保存的业务 IPv6 配置，IPv4 链路不受影响。';
			} else if (wan6Raw.state === 'unavailable' || wan6Raw.ready === false) {
				wan6Status = 'unavailable';
				wan6Detail = 'WAN6 当前不可用：业务 IPv6 暂无法激活，IPv4 代理正常保持。';
			}
		} else if (wan6Raw === true) {
			wan6Status = 'ready';
			wan6Detail = 'WAN6 已就绪。';
		} else if (wan6Raw === false) {
			wan6Status = 'unavailable';
			wan6Detail = 'WAN6 当前不可用。';
		}
		var wan6Trans = null;
		if (Routes && typeof Routes.wan6Transition === 'function') {
			var ep = mergeObj(DEFAULT_EPOCH, draftState.epoch || {});
			var cbEp = isObj(wan6Raw) && wan6Raw.callbackEpoch !== undefined ? wan6Raw.callbackEpoch : ep.wanEpoch;
			wan6Trans = Routes.wan6Transition({wan6: wan6Raw, rules: extractShuntRules(draftKv, draftState)}, ep, cbEp);
		}

		// Row 3: Business IPv6 proxy egress
		var savedV6On = String(savedKv.ss_basic_proxy_ipv6 || '0') === '1';
		var draftV6On = String(draftKv.ss_basic_proxy_ipv6 || '0') === '1';
		var loadedV6On = loadedKv ? (String(loadedKv.ss_basic_proxy_ipv6 || '0') === '1') : null;
		var savedOut = strVal(savedKv.ss_basic_proxy_ipv6_outbound, 'follow');
		var draftOut = strVal(draftKv.ss_basic_proxy_ipv6_outbound, 'follow');
		var loadedOut = loadedKv ? strVal(loadedKv.ss_basic_proxy_ipv6_outbound, 'follow') : null;
		var draftPrio = strVal(draftKv.ss_basic_proxy_ipv6_priority, 'override');

		return [
			{
				rowIndex: 1,
				key: 'node_dns_v4_only',
				title: '1. 节点域名仅解析 IPv4（DNS 解析限制）',
				dbusKeys: ['ss_basic_node_ipv4_only'],
				saved: {enabled: savedV4Only, raw: own(savedKv, 'ss_basic_node_ipv4_only') ? strVal(savedKv.ss_basic_node_ipv4_only) : '(3.6.9 缺键按关闭)'},
				draft: {enabled: draftV4Only, raw: strVal(draftKv.ss_basic_node_ipv4_only, '0')},
				loaded: loadedKv ? {enabled: loadedV4Only, raw: strVal(loadedKv.ss_basic_node_ipv4_only, '0')} : null,
				evidenceStatus: ev.evidenceStatus,
				verificationState: ev.verificationState,
				status: nodeLookup.code === 'NO_NODE_A' ? 'blocked_no_node_a' : (draftV4Only ? 'ipv4_only_lookup' : 'dual_stack_lookup'),
				doesNotDisableBusinessIpv6: true,
				nodeLookup: nodeLookup,
				summary: draftV4Only
					? '仅限制代理节点与前置节点域名只查询 A 记录，不关闭业务 IPv6 代理出口。'
					: '允许节点域名查询 A/AAAA（未强制仅解析 IPv4），与业务 IPv6 出口独立。',
				locateHash: '#dns',
				locateField: 'ss_basic_node_ipv4_only',
				crossHash: '#dual'
			},
			{
				rowIndex: 2,
				key: 'wan6_runtime',
				title: '2. WAN6 运行状态',
				dbusKeys: ['wan6'],
				saved: {state: wan6Status},
				draft: {state: wan6Status},
				loaded: (ev.verified || (isObj(wan6Raw) && wan6Raw.runtimeObserved === true)) ? {state: wan6Status} : null,
				evidenceStatus: (ev.verified || (isObj(wan6Raw) && wan6Raw.runtimeObserved === true)) ? 'loaded' : 'prediction_only',
				verificationState: (ev.verified || (isObj(wan6Raw) && wan6Raw.runtimeObserved === true)) ? 'verified' : 'pending_verification',
				status: wan6Status,
				runtimeState: wan6Status,
				ipv4Unaffected: true,
				wan6Transition: wan6Trans,
				summary: wan6Detail,
				locateHash: '#dual',
				locateField: 'ss_basic_proxy_ipv6',
				crossHash: '#diag'
			},
			{
				rowIndex: 3,
				key: 'business_ipv6_egress',
				title: '3. 业务 IPv6 代理出口',
				dbusKeys: ['ss_basic_proxy_ipv6', 'ss_basic_proxy_ipv6_outbound', 'ss_basic_proxy_ipv6_node', 'ss_basic_proxy_ipv6_priority'],
				saved: {enabled: savedV6On, outbound: savedOut, outboundLabel: IPV6_OUTBOUND_LABELS[savedOut] || savedOut},
				draft: {
					enabled: draftV6On,
					outbound: draftOut,
					outboundLabel: IPV6_OUTBOUND_LABELS[draftOut] || draftOut,
					node: strVal(draftKv.ss_basic_proxy_ipv6_node, ''),
					priority: draftPrio,
					priorityLabel: IPV6_PRIORITY_LABELS[draftPrio] || draftPrio
				},
				loaded: loadedKv ? {enabled: loadedV6On, outbound: loadedOut, outboundLabel: IPV6_OUTBOUND_LABELS[loadedOut] || loadedOut} : null,
				evidenceStatus: ev.evidenceStatus,
				verificationState: ev.verificationState,
				status: draftV6On ? ('enabled:' + draftOut) : 'disabled',
				summary: draftV6On
					? ('业务 IPv6 代理已开启（策略：' + (IPV6_OUTBOUND_LABELS[draftOut] || draftOut) + '；优先级：' + (IPV6_PRIORITY_LABELS[draftPrio] || draftPrio) + '）。')
					: '业务 IPv6 代理已关闭；节点域名解析限制与 WAN6 状态仍独立记录，互不混淆。',
				locateHash: '#dual',
				locateField: 'ss_basic_proxy_ipv6',
				crossHash: '#dns'
			}
		];
	}

	function buildRuleRejectVsGlobalBlock(kv, rules, secrets) {
		kv = isObj(kv) ? kv : {};
		rules = Array.isArray(rules) ? rules : [];
		var ruleRejects = [];
		for (var i = 0; i < rules.length; i++) {
			var r = rules[i];
			if (!isObj(r)) continue;
			var enabled = r.enabled === undefined ? true : String(r.enabled) !== '0';
			var target4 = strVal(r.target_node_id || r.target || '', '').toUpperCase();
			var v6m = strVal(r.ipv6_mode || r.ipv6Mode || 'inherit', 'inherit').toLowerCase();
			var v4Rej = target4 === 'REJECT' || target4 === 'BLOCK';
			var v6Rej = v6m === 'reject';
			if (v4Rej || v6Rej) {
				ruleRejects.push({
					ruleId: strVal(r.id || r.ruleId || ('rule_' + (i + 1))),
					remark: redactText(strVal(r.remark || r.name || r.id || ''), secrets),
					enabled: enabled,
					v4Reject: v4Rej,
					v6Reject: v6Rej,
					dnsAaaaFilter: v6Rej,
					scope: 'rule_level_reject',
					note: v6Rej && !v4Rej
						? '仅对命中本规则的业务域名拒绝 IPv6 并过滤 AAAA，不影响全局 AAAA 或其他规则。'
						: '仅对命中本规则的流量执行规则级 REJECT，独立于全局拦截/黑名单。'
				});
			}
		}

		var globalItems = [];
		if (String(kv.ss_basic_proxy_ipv6 || '0') === '1' && strVal(kv.ss_basic_proxy_ipv6_outbound, 'follow') === 'reject') {
			globalItems.push({key: 'ss_basic_proxy_ipv6_outbound', kind: 'global_ipv6_reject', label: '全局 IPv6 拦截并回退 IPv4', locateHash: '#dual'});
		}
		if (String(kv.ss_basic_block_webrtc || '0') === '1' && normalizeWebrtcAction(kv.ss_basic_block_webrtc_action).dbusValue === 'reject') {
			globalItems.push({key: 'ss_basic_block_webrtc_action', kind: 'global_webrtc_reject', label: '全局 WebRTC UDP 直接拦截', locateHash: '#rtc'});
		}
		if (String(kv.ss_basic_block_quic !== undefined ? kv.ss_basic_block_quic : '1') === '1') {
			globalItems.push({key: 'ss_basic_block_quic', kind: 'global_quic_block', label: '全局屏蔽 QUIC（UDP 443）', locateHash: '#acl'});
		}
		if (trimStr(kv.ss_wan_black_domain) || trimStr(kv.ss_wan_black_ip)) {
			globalItems.push({key: 'ss_wan_black', kind: 'global_blacklist', label: '黑白名单全局强制代理黑名单', locateHash: '#wan'});
		}

		return {
			separated: true,
			ruleRejects: ruleRejects,
			globalBlocking: globalItems,
			explanation: '规则级 REJECT 仅作用于对应分流规则命中的流量，与全局 IPv6 回退拦截、WebRTC 拦截、QUIC 屏蔽及黑白名单分开展示。'
		};
	}

	function buildQuickSettings(savedState, draftState, loadedState, ingress, webrtc, aclData, secrets) {
		var savedKv = isObj(savedState.kv) ? savedState.kv : {};
		var draftKv = isObj(draftState.kv) ? draftState.kv : savedKv;
		var ev = resolveEvidenceLayer(savedState);
		var loadedKv = ev.verified && isObj(loadedState && loadedState.kv) ? loadedState.kv : null;
		var unv = '未核验（prediction_only）';

		var savedUdp = String(savedKv.ss_acl_default_udp || savedKv.ss_basic_udpall || '0') === '1' ? '开启' : '关闭';
		var draftUdp = (aclData && aclData.defaultRow && aclData.defaultRow.effective)
			? (aclData.defaultRow.effective.udp ? '开启' : (aclData.defaultRow.effective.udpLocked ? '锁定关闭（协议不支持）' : '关闭'))
			: (String(draftKv.ss_acl_default_udp || draftKv.ss_basic_udpall || '0') === '1' ? '开启' : '关闭');
		var loadedUdp = loadedKv ? (String(loadedKv.ss_acl_default_udp || loadedKv.ss_basic_udpall || '0') === '1' ? '开启' : '关闭') : unv;

		var savedV6 = String(savedKv.ss_basic_proxy_ipv6 || '0') === '1'
			? ('开启（' + (IPV6_OUTBOUND_LABELS[strVal(savedKv.ss_basic_proxy_ipv6_outbound, 'follow')] || strVal(savedKv.ss_basic_proxy_ipv6_outbound, 'follow')) + '）')
			: '关闭';
		var draftV6 = String(draftKv.ss_basic_proxy_ipv6 || '0') === '1'
			? ('开启（' + (IPV6_OUTBOUND_LABELS[strVal(draftKv.ss_basic_proxy_ipv6_outbound, 'follow')] || strVal(draftKv.ss_basic_proxy_ipv6_outbound, 'follow')) + '）')
			: '关闭';
		var loadedV6 = loadedKv
			? (String(loadedKv.ss_basic_proxy_ipv6 || '0') === '1'
				? ('开启（' + (IPV6_OUTBOUND_LABELS[strVal(loadedKv.ss_basic_proxy_ipv6_outbound, 'follow')] || strVal(loadedKv.ss_basic_proxy_ipv6_outbound, 'follow')) + '）')
				: '关闭')
			: unv;

		var draftNodes = extractNodesFromKv(draftKv, draftState);
		var sysNode = findSystemNode(draftKv, draftNodes, draftState);
		var exitSaved = ingress.mainMode.savedLabel + (savedKv.ss_basic_shunt_default_node ? (' / 兜底 #' + strVal(savedKv.ss_basic_shunt_default_node)) : ' / 跟随主节点');
		var exitDraft = ingress.mainMode.draftLabel + (sysNode ? (' / 主节点 ' + redactText(sysNode.name, secrets)) : '');
		var exitLoaded = loadedKv ? (ingress.mainMode.loadedLabel) : unv;

		var wSaved = webrtc.saved.ss_basic_block_webrtc === '1'
			? ('开启 / ' + webrtc.saved.ss_basic_block_webrtc_action + ' / ' + webrtc.saved.nodeLabel)
			: '关闭';
		var wDraft = webrtc.draft.ss_basic_block_webrtc === '1'
			? ('开启 / ' + webrtc.draft.ss_basic_block_webrtc_action + ' / ' + webrtc.draft.nodeLabel)
			: '关闭';
		var wLoaded = webrtc.loaded
			? (webrtc.loaded.ss_basic_block_webrtc === '1' ? ('开启 / ' + webrtc.loaded.ss_basic_block_webrtc_action) : '关闭')
			: unv;

		return [
			{
				key: 'ingress',
				title: '分流入口',
				saved: ingress.shuntIngress.savedMeta.label,
				draft: ingress.shuntIngress.draftMeta.label,
				loaded: ingress.shuntIngress.loadedMeta ? ingress.shuntIngress.loadedMeta.label : unv,
				locateHash: '#rules'
			},
			{
				key: 'udp',
				title: 'UDP 代理',
				saved: savedUdp,
				draft: draftUdp,
				loaded: loadedUdp,
				locateHash: '#acl'
			},
			{
				key: 'ipv6',
				title: 'IPv6 出口',
				saved: savedV6,
				draft: draftV6,
				loaded: loadedV6,
				locateHash: '#dual'
			},
			{
				key: 'global_exit',
				title: '全局出口与模式',
				saved: redactText(exitSaved, secrets),
				draft: redactText(exitDraft, secrets),
				loaded: redactText(exitLoaded, secrets),
				locateHash: ingress.mainMode.draft === 7 ? '#rules' : '#home'
			},
			{
				key: 'webrtc',
				title: 'WebRTC 防泄漏',
				saved: wSaved,
				draft: wDraft,
				loaded: wLoaded,
				locateHash: '#rtc'
			}
		];
	}

	function buildIngressSummary(savedState, draftState, loadedState, aclData, secrets) {
		var savedKv = isObj(savedState.kv) ? savedState.kv : {};
		var draftKv = isObj(draftState.kv) ? draftState.kv : savedKv;
		var ev = resolveEvidenceLayer(savedState);
		var loadedKv = ev.verified && isObj(loadedState && loadedState.kv) ? loadedState.kv : null;
		var depMissing = aclData === null && !Acl;

		var savedMode = normalizeMainMode(savedKv.ss_basic_mode);
		var draftMode = normalizeMainMode(draftKv.ss_basic_mode);
		var loadedMode = loadedKv ? normalizeMainMode(loadedKv.ss_basic_mode) : null;

		var savedIngress = normalizeShuntIngressMode(savedKv.ss_basic_shunt_ingress_mode);
		var draftIngress = normalizeShuntIngressMode(draftKv.ss_basic_shunt_ingress_mode);
		var loadedIngress = loadedKv ? normalizeShuntIngressMode(loadedKv.ss_basic_shunt_ingress_mode) : null;

		var isShuntActive = draftMode === 7;
		var rules = extractShuntRules(draftKv, draftState);
		var hasPausedShunt = !isShuntActive && (own(draftKv, 'ss_basic_shunt_ingress_mode') || rules.length > 0 || Boolean(trimStr(draftKv.ss_basic_shunt_default_node)));
		var newBingOn = draftKv.ss_basic_proxy_newb === undefined ? true : String(draftKv.ss_basic_proxy_newb) !== '0';

		var aclRows = aclData ? aclData.acl4.filter(function(x) { return x.kind === 'row'; }) : [];
		var validAclCount = aclRows.filter(function(x) { return x.valid; }).length;
		var defRow = aclData ? aclData.defaultRow : null;
		var dormantDefaultBypass = validAclCount === 0 && strVal((defRow && defRow.raw && defRow.raw.mode) || draftKv.ss_acl_default_mode, '') === '0';

		var rejectSplit = buildRuleRejectVsGlobalBlock(draftKv, rules, secrets);

		var singleNodeEntry = !isShuntActive ? {
			active: true,
			mode: draftMode,
			modeLabel: MAIN_MODE_LABELS[String(draftMode)] || String(draftMode),
			locateHash: '#home',
			configHash: '#config',
			wblistHash: '#wan',
			summary: '当前运行单节点策略（' + (MAIN_MODE_LABELS[String(draftMode)] || String(draftMode)) + '）：单节点出口与黑白名单独立生效，已保存的分流入口与规则原样暂停保留。'
		} : null;

		return {
			evidenceStatus: depMissing ? 'unknown' : ev.evidenceStatus,
			verificationState: depMissing ? 'dependency_missing' : ev.verificationState,
			evidenceLabel: depMissing ? '缺少 #108 依赖（Fss4Acl），范围计算保持 Fail-Closed（unknown）' : ev.label,
			savedRevision: ev.savedRevision,
			loadedRevision: ev.loadedRevision,
			mainMode: {
				saved: savedMode,
				savedLabel: MAIN_MODE_LABELS[String(savedMode)] || String(savedMode),
				draft: draftMode,
				draftLabel: MAIN_MODE_LABELS[String(draftMode)] || String(draftMode),
				loaded: loadedMode,
				loadedLabel: loadedMode !== null ? (MAIN_MODE_LABELS[String(loadedMode)] || String(loadedMode)) : '未核验（仅预测）',
				changedInDraft: savedMode !== draftMode
			},
			singleNodeEntry: singleNodeEntry,
			shuntIngress: {
				key: 'ss_basic_shunt_ingress_mode',
				active: isShuntActive,
				pausedPreserved: hasPausedShunt,
				saved: savedIngress,
				savedMeta: SHUNT_INGRESS_MODES[savedIngress],
				draft: draftIngress,
				draftMeta: SHUNT_INGRESS_MODES[draftIngress],
				loaded: loadedIngress,
				loadedMeta: loadedIngress !== null ? SHUNT_INGRESS_MODES[loadedIngress] : null,
				changedInDraft: savedIngress !== draftIngress,
				preservedNote: isShuntActive
					? '当前处于模式 7（Xray 分流），分流入口策略已生效；切换大陆白名单（2）与全量引流（5）不会自动扩大 ACL、UDP、IPv6 或 WebRTC 范围。'
					: '当前处于单节点模式，分流入口策略（' + SHUNT_INGRESS_MODES[draftIngress].label + '）与 ' + String(rules.length) + ' 条分流规则完整保留并处于暂停状态，切回模式 7 时原样恢复。'
			},
			scopeFactors: [
				{
					key: 'devices_acl',
					title: '设备入口（ACL）',
					summary: depMissing
						? '缺少 Fss4Acl 依赖，无法计算有效设备 ACL 范围（unknown）。'
						: ('显式设备规则 ' + String(validAclCount) + ' 条；其他设备当前遵循：' + (defRow && defRow.effective ? (MAIN_MODE_LABELS[String(defRow.effective.mode)] || String(defRow.effective.mode)) + '（来源：' + defRow.effective.modeSource + '）' : '跟随主模式') + (dormantDefaultBypass ? '；已保存的默认不代理处于休眠态（零例外强制跟随）' : '')),
					locateHash: '#acl'
				},
				{
					key: 'ports',
					title: '代理端口范围',
					summary: '默认端口：' + strVal(defRow && defRow.effective ? defRow.effective.ports : draftKv.ss_acl_default_ports, '22,80,443,8080,8443') + '；未放行端口直接返回 not_entered:port_excluded，不记为规则未命中。',
					locateHash: '#acl'
				},
				{
					key: 'wblist',
					title: '黑白名单与代理域名',
					summary: '直连白名单优先放行，强制代理黑名单优先入代理；单节点模式下与 GFWList/CHNRoute 协同决定目标是否进入代理。',
					locateHash: '#wan'
				},
				{
					key: 'new_bing',
					title: 'New Bing 附加域名',
					summary: newBingOn ? '已开启（ss_basic_proxy_newb=1），将 New Bing 相关域名纳入代理范围。' : '已关闭（ss_basic_proxy_newb=0），不额外扩展 New Bing 域名范围。',
					enabled: newBingOn,
					locateHash: '#wan'
				}
			],
			dormantDefaultBypass: dormantDefaultBypass,
			ruleRejectSummary: rejectSplit.ruleRejects,
			globalBlockingSummary: rejectSplit.globalBlocking,
			rejectSeparationNote: rejectSplit.explanation,
			noAutoExpansionGuarantee: true
		};
	}

	function buildDeviceSummaryList(aclData, state, secrets) {
		var kv = isObj(state.kv) ? state.kv : {};
		var nodes = extractNodesFromKv(kv, state);
		var caps = deriveEffectiveCapabilities(kv, nodes, state);
		var acl4 = aclData.acl4 || [];
		var acl6 = aclData.acl6 || [];
		var validRowCount = acl4.filter(function(x) { return x.kind === 'row' && x.valid; }).length;
		var byId6 = Object.create(null);
		for (var i = 0; i < acl6.length; i++) byId6[acl6[i].id] = acl6[i];

		var out = [];
		for (var j = 0; j < acl4.length; j++) {
			var r4 = acl4[j];
			var r6 = byId6[r4.id] || null;
			var isDef = r4.kind === 'default';
			var raw = r4.raw || {};
			var matchMode = isDef ? 'default' : strVal(raw.match, '');
			var matchDisplay = isDef ? '默认（其他设备）' : (matchMode === '' ? 'auto（兼容自动）' : matchMode);
			var eff4 = r4.effective;
			var eff6 = r6 ? r6.effective : null;
			var ipv6CoveredByRow = Boolean(r6 && r6.applicable);
			var ipv6FallbackNote = '';
			if (isDef) {
				ipv6FallbackNote = ipv6CoveredByRow ? '未命中上方 MAC 规则的其他设备 IPv6 遵循本默认策略。' : 'IPv6 代理入口未开启（ENTRY6_DISABLED），其他设备 IPv6 不进入代理。';
			} else if (!r4.valid) {
				ipv6FallbackNote = '当前行配置无效（' + strVal(r4.reason) + '），不参与 IPv4/IPv6 匹配。';
			} else if (!ipv6CoveredByRow) {
				if (r6 && r6.notEnteredReason === 'IP_MODE_NO_IPV6') {
					ipv6FallbackNote = '显式 ip 模式仅匹配 IPv4（即使记录过 MAC 也不覆盖 IPv6）；该设备 IPv6 会落到后续 MAC 规则或有效默认规则。';
				} else if (r6 && r6.notEnteredReason === 'IP_MAC_MODE_NO_IPV6') {
					ipv6FallbackNote = '显式 ip_mac 组合模式仅匹配 IPv4（不会因存在 MAC 而宣称覆盖 IPv6）；该设备 IPv6 会落到后续 MAC 规则或有效默认规则。';
				} else if (r6 && r6.notEnteredReason === 'CIDR_NO_IPV6') {
					ipv6FallbackNote = 'IPv4 CIDR 网段不覆盖 IPv6，设备 IPv6 遵循后续 MAC 规则或有效默认规则。';
				} else if (r6 && r6.notEnteredReason === 'MAC_UNAVAILABLE') {
					ipv6FallbackNote = 'auto 模式缺少可用 MAC，仅匹配 IPv4，IPv6 遵循有效默认规则。';
				} else if (r6 && r6.notEnteredReason === 'ENTRY6_DISABLED') {
					ipv6FallbackNote = '业务 IPv6 代理总开关关闭（ENTRY6_DISABLED）。';
				} else {
					ipv6FallbackNote = '该行不覆盖 IPv6，回退至后续 MAC 规则或有效默认规则。';
				}
			} else {
				ipv6FallbackNote = '按 MAC 同时匹配 IPv4 与 IPv6（DHCP 更换 IP 后仍保持命中）。';
			}

			var modeSource = eff4 ? eff4.modeSource : 'invalid';
			var followSourceLabel = modeSource === 'explicit_row' ? '显式设备行'
				: (modeSource === 'forced_main_zero_exceptions' ? '零例外强制跟随主模式（已保存默认不代理休眠）'
				: (modeSource === 'follow_main' ? '跟随主模式'
				: (modeSource === 'default_bypass' ? '默认不代理（模式 0）' : '无效行（已跳过）')));

			var dormantBypass = isDef && validRowCount === 0 && strVal(raw.mode, '') === '0';
			var aclLocate = isDef
				? {hash: '#acl', pageId: 'acl', fieldId: 'ss_acl_default_mode', rowIndex: null, params: {field: 'ss_acl_default_mode'}}
				: {hash: '#acl', pageId: 'acl', fieldId: 'ss_acl_match_' + String(r4.index), rowIndex: r4.index, params: {field: 'ss_acl_match_' + String(r4.index), focus: 'ss_acl_row_' + String(r4.index)}};

			var safeName = redactText(isDef ? '其他设备（默认规则）' : (trimStr(raw.name) || ('设备 #' + String(r4.index))), secrets);
			var bindingBasisRaw = isDef
				? '默认兜底（所有未命中前置设备行的 LAN 设备）'
				: (eff4 && eff4.sourceRule
					? (eff4.sourceRule + (eff4.macOrigin ? (' [' + eff4.macOrigin + ']') : ''))
					: ('原始字段 ip=' + strVal(raw.ip, '-') + ' mac=' + strVal(raw.mac, '-')));
			var bindingBasis = redactText(bindingBasisRaw, secrets);

			var item = {
				id: r4.id,
				index: r4.index,
				position: r4.position,
				priority: r4.position + 1,
				kind: r4.kind,
				name: safeName,
				matchMode: matchMode,
				matchDisplay: matchDisplay,
				bindingBasis: bindingBasis,
				ip: isDef ? '' : strVal(raw.ip, ''),
				mac: isDef ? '' : strVal(raw.mac, ''),
				valid: r4.valid,
				errorCode: r4.valid ? null : r4.reason,
				exceptionCount: validRowCount,
				dormantDefaultBypass: dormantBypass,
				followSource: modeSource,
				followSourceLabel: followSourceLabel,
				firmwareCapability: {
					udpCapable: caps.udp,
					anytlsUdp: caps.anytlsUdp,
					udpReason: caps.udpReason,
					extCapable: caps.ext,
					mangleCapable: caps.mangle,
					edition: caps.edition,
					udpLocked: Boolean(eff4 && eff4.udpLocked),
					quicLocked: Boolean(eff4 && eff4.quicLocked)
				},
				ipv4: {
					applicable: r4.applicable,
					label: r4.label,
					mode: eff4 ? eff4.mode : null,
					modeLabel: eff4 ? (MAIN_MODE_LABELS[String(eff4.mode)] || String(eff4.mode)) : '无效',
					ports: eff4 ? eff4.ports : null,
					udp: eff4 ? eff4.udp : null,
					blockQuic: eff4 ? eff4.blockQuic : null,
					action: eff4 ? eff4.action : 'none',
					sourceRule: eff4 ? eff4.sourceRule : null,
					reason: r4.reason,
					notEnteredReason: r4.notEnteredReason
				},
				ipv6: {
					applicable: ipv6CoveredByRow,
					coveredByRow: ipv6CoveredByRow,
					label: r6 ? r6.label : null,
					mode: (r6 && r6.applicable && eff6) ? eff6.mode : null,
					modeLabel: (r6 && r6.applicable && eff6) ? (MAIN_MODE_LABELS[String(eff6.mode)] || String(eff6.mode)) : '未由本行覆盖',
					ports: (r6 && r6.applicable && eff6) ? eff6.ports : null,
					udp: (r6 && r6.applicable && eff6) ? eff6.udp : null,
					blockQuic: (r6 && r6.applicable && eff6) ? eff6.blockQuic : null,
					action: eff6 ? eff6.action : 'none',
					sourceRule: eff6 ? eff6.sourceRule : null,
					reason: r6 ? r6.reason : 'UNKNOWN',
					notEnteredReason: r6 ? r6.notEnteredReason : null,
					fallbackNote: ipv6FallbackNote
				},
				aclLocate: aclLocate,
				diagHandoff: buildDiagHandoff({
					id: r4.id,
					name: safeName,
					entry: 'lan',
					source4: isDef ? '' : strVal(raw.ip, ''),
					mac: isDef ? '' : strVal(raw.mac, ''),
					rowIndex: r4.index,
					matchMode: matchMode
				}, {family: ipv6CoveredByRow ? 'both' : '4', secrets: secrets})
			};
			out.push(item);
		}
		return out;
	}

	function buildEgressProfileSummary(node, extras, chainPath) {
		var prof = (Routes && typeof Routes.egressProfile === 'function')
			? Routes.egressProfile(node || {type: null}, extras || {}, chainPath || [])
			: {
				carrier: (node && Number(node.type) === 10) ? 'wireguard' : 'l4_proxy',
				protocolLabel: (node && Number(node.type) === 10) ? 'L3 Tunnel' : 'L4 TCP/UDP Proxy',
				transportLayer: (node && Number(node.type) === 10) ? 'L3 IP' : 'L4 TCP/UDP',
				eliminatesRttScissors: Boolean(node && Number(node.type) === 10),
				requiresUdpFront: Boolean(node && Number(node.type) === 10),
				v6Ready: true,
				chained: Array.isArray(chainPath) && chainPath.length > 1
			};
		return {
			carrier: prof.carrier,
			protocolLabel: prof.protocolLabel,
			transportLayer: prof.transportLayer,
			eliminatesRttScissors: Boolean(prof.eliminatesRttScissors),
			requiresUdpFront: Boolean(prof.requiresUdpFront),
			v6Ready: Boolean(prof.v6Ready),
			chained: Boolean(prof.chained),
			summaryText: prof.eliminatesRttScissors
				? ('L3 IP 隧道（消除 TCP/TLS RTT 剪刀差） · ' + prof.protocolLabel)
				: ('L4 TCP/UDP 代理（存在 TCP/TLS RTT 剪刀差） · ' + prof.protocolLabel),
			hardwareNote: '实机抓包验证 RTT_TCP 与 RTT_TLS 差值需在物理路由器执行'
		};
	}

	function evaluateDeviceMatrix(state, probes, opts) {
		opts = opts || {};
		var secrets = collectAllSecrets(state, opts.secrets);
		var probeList = Array.isArray(probes) ? probes : [];
		var aclRes = runAclNormalize(state, {probes: probeList, previewTargets: opts.previewTargets}, opts);
		var aclData = aclRes.envelope && aclRes.envelope.kind === 'response' ? aclRes.envelope.data : null;
		if (!aclData) {
			var isDepMiss = Boolean(aclRes.envelope && aclRes.envelope.data && aclRes.envelope.data.code === 'DEPENDENCY_MISSING');
			return {
				ok: false,
				dependencyMissing: isDepMiss,
				evidenceStatus: 'unknown',
				verificationState: isDepMiss ? 'dependency_missing' : 'error',
				aclEnvelope: aclRes.envelope,
				compileEnvelope: null,
				routeOrder: {order4: [], order6: [], dns4: [], dns6: [], statusProbeIsolated: {v4: false, v6: false, note: '依赖缺失，规则顺序未知'}},
				devices: [],
				probeResults: [],
				issues: aclRes.envelope && aclRes.envelope.data ? [aclRes.envelope.data] : []
			};
		}

		var compileDetail = null;
		var compileEnv = null;
		var routeTable = null;
		var snap = buildRoutesSnapshot(state, opts);
		var cReqData = buildRoutesCompileRequestData(state, opts);

		if (opts.routesAdapter && typeof opts.routesAdapter.compile === 'function' && Routes) {
			compileEnv = opts.routesAdapter.compile(Routes.makeCompileRequest(cReqData));
			if (typeof Routes.computeRoutesCompileDetailed === 'function') {
				compileDetail = Routes.computeRoutesCompileDetailed(cReqData, snap);
				routeTable = compileDetail.table;
			}
		} else if (Routes && typeof Routes.computeRoutesCompileDetailed === 'function') {
			compileDetail = Routes.computeRoutesCompileDetailed(cReqData, snap);
			compileEnv = compileDetail.env;
			routeTable = compileDetail.table;
		} else {
			compileEnv = dependencyMissingEnvelope('routes.compile', 'Fss4Routes');
		}

		var devices = buildDeviceSummaryList(aclData, state, secrets);
		var probeResults = [];
		for (var i = 0; i < probeList.length; i++) {
			var p = probeList[i];
			var families = Array.isArray(p.families) ? p.families : ['4', '6'];
			for (var fi = 0; fi < families.length; fi++) {
				var fam = String(families[fi]);
				var aclDec = null;
				for (var di = 0; di < aclData.decisions.length; di++) {
					if (aclData.decisions[di].probeId === p.id && aclData.decisions[di].family === fam) {
						aclDec = aclData.decisions[di];
						break;
					}
				}
				var traceEnv = null;
				var routeTrace = null;
				var traceTableId = (compileEnv && compileEnv.kind === 'response' && compileEnv.data.tableId) || (routeTable && routeTable.tableId) || null;
				if (traceTableId && Routes && (p.domain || p.address)) {
					var devReq = Routes.makeDevice({
						entry: p.entry || 'lan',
						source4: p.source4 !== undefined ? p.source4 : (p.ip || ''),
						mac: p.mac || '',
						family: fam,
						transport: p.transport || 'tcp',
						port: p.port !== undefined ? Number(p.port) : 443,
						domain: p.domain !== undefined ? p.domain : null,
						address: p.address !== undefined ? p.address : null,
						dnsSource: p.dnsSource || 'trusted'
					});
					var tData = Routes.makeTraceData({
						tableId: traceTableId,
						epoch: cReqData.epoch,
						device: devReq
					});
					if (opts.routesAdapter && typeof opts.routesAdapter.trace === 'function') {
						traceEnv = opts.routesAdapter.trace(Routes.makeTraceRequest(tData));
					} else if (routeTable) {
						traceEnv = Routes.computeRoutesTraceEnvelope(tData, {table: routeTable});
					}
					if (traceEnv && traceEnv.kind === 'response') routeTrace = traceEnv.data;
				}
				var classified = classifyTraceOutcome(aclDec, routeTrace, {entry: p.entry || 'lan'});
				var probeEgress = null;
				if (routeTrace && routeTrace.action === 'proxy' && Array.isArray(routeTrace.path) && routeTrace.path.length > 0) {
					var landUid = routeTrace.path[routeTrace.path.length - 1];
					var landNode = null;
					var sNodes = Array.isArray(snap.nodes) ? snap.nodes : [];
					for (var lni = 0; lni < sNodes.length; lni++) {
						if (sNodes[lni] && sNodes[lni].uid === landUid) { landNode = sNodes[lni]; break; }
					}
					probeEgress = buildEgressProfileSummary(landNode, snap.extras, routeTrace.path);
				}
				var routerSelfExcluded = (p.entry === 'router')
					? (!aclDec || !aclDec.aclId || aclDec.source === 'ext_policy' || (aclDec.skipped || []).every(function(sk) { return sk.reason === 'EXT_NO_IP_MARK' || sk.reason === 'SOURCE_NOT_MATCHED' || sk.reason === 'ACL_INVALID'; }))
					: null;
				probeResults.push({
					probeId: p.id,
					family: fam,
					entry: p.entry || 'lan',
					transport: p.transport || 'tcp',
					port: p.port !== undefined ? Number(p.port) : 443,
					domain: p.domain !== undefined && p.domain !== null ? redactText(p.domain, secrets) : null,
					address: p.address !== undefined ? p.address : null,
					aclDecision: redactTree(aclDec, secrets),
					routeTrace: routeTrace,
					traceEnvelope: traceEnv,
					classified: redactTree(classified, secrets),
					egressProfile: probeEgress,
					routerSelfExcluded: routerSelfExcluded,
					diagHandoff: buildDiagHandoff(p, {family: fam, secrets: secrets})
				});
			}
		}

		var cData = (compileEnv && compileEnv.kind === 'response' && isObj(compileEnv.data)) ? compileEnv.data : null;
		var ord4 = cData && Array.isArray(cData.order4) ? cData.order4.slice() : [];
		var ord6 = cData && Array.isArray(cData.order6) ? cData.order6.slice() : [];
		var routeOrder = {
			order4: ord4,
			order6: ord6,
			dns4: cData && Array.isArray(cData.dns4) ? cData.dns4.slice() : [],
			dns6: cData && Array.isArray(cData.dns6) ? cData.dns6.slice() : [],
			statusProbeIsolated: {
				v4: ord4.indexOf('statusProbe') !== -1,
				v6: ord6.indexOf('statusProbe6') !== -1,
				note: '专用探测入口（statusProbe / statusProbe6）仅限 probeOnly 内部探测使用，与 LAN 设备及普通转发流量严格隔离。'
			}
		};

		return {
			ok: true,
			dependencyMissing: !Routes,
			evidenceStatus: !Routes ? 'unknown' : 'predicted',
			aclEnvelope: aclRes.envelope,
			compileEnvelope: compileEnv,
			tableId: cData ? cData.tableId : null,
			routeOrder: routeOrder,
			devices: devices,
			probeResults: probeResults,
			issues: (aclData.issues || []).concat(cData ? (cData.issues || []) : (compileEnv && compileEnv.data ? [compileEnv.data] : []))
		};
	}

	function synthesizeNeutralTransitionProbes(state, draftOp) {
		var aclParsed = extractAclRowsAndDefaults(isObj(state.kv) ? state.kv : {}, state);
		var refRow = (isObj(draftOp) && isObj(draftOp.row)) ? draftOp.row : (aclParsed.rows[0] || null);
		var rowIp = (refRow && trimStr(refRow.ip) && trimStr(refRow.ip).indexOf('/') === -1) ? trimStr(refRow.ip) : '198.51.100.10';
		var rowMac = (refRow && trimStr(refRow.mac)) ? trimStr(refRow.mac) : '02:00:00:00:00:10';
		var otherIp = rowIp === '198.51.100.11' ? '198.51.100.12' : '198.51.100.11';
		var otherMac = rowMac.toLowerCase() === '02:00:00:00:00:11' ? '02:00:00:00:00:12' : '02:00:00:00:00:11';
		return [
			{id: 'device_row', entry: 'lan', source4: rowIp, source6: '2001:db8::10', mac: rowMac, transport: 'tcp', port: 443, domain: null},
			{id: 'other_device', entry: 'lan', source4: otherIp, source6: '2001:db8::11', mac: otherMac, transport: 'tcp', port: 443, domain: null}
		];
	}

	function previewAclExceptionTransition(state, draftOp, opts) {
		opts = opts || {};
		var probes = Array.isArray(opts.probes) && opts.probes.length >= 2
			? opts.probes
			: synthesizeNeutralTransitionProbes(state, draftOp);
		var previewTargets = Array.isArray(opts.previewTargets) && opts.previewTargets.length === 2
			? opts.previewTargets
			: [probes[0].id, probes[1].id];
		var res = runAclNormalize(state, {draft: draftOp, probes: probes, previewTargets: previewTargets}, opts);
		if (!res.envelope || res.envelope.kind !== 'response') {
			var errCode = (res.envelope && res.envelope.data && res.envelope.data.code) ? res.envelope.data.code : 'DEPENDENCY_MISSING';
			return {
				ok: false,
				dependencyMissing: errCode === 'DEPENDENCY_MISSING',
				evidenceStatus: 'unknown',
				allowed: false,
				confirmRequired: true,
				reason: errCode,
				cancelReason: errCode,
				envelope: res.envelope,
				writes: 0,
				hypotheticalOnly: true,
				applied: false
			};
		}
		var d = res.envelope.data;
		var beforeDef = d.before.acl4[d.before.acl4.length - 1];
		var afterDef = d.after.acl4[d.after.acl4.length - 1];
		var validBefore = d.before.acl4.filter(function(x) { return x.kind === 'row' && x.valid; }).length;
		var validAfter = d.after.acl4.filter(function(x) { return x.kind === 'row' && x.valid; }).length;
		var transitionKind = (validBefore === 0 && validAfter > 0) ? 'first_exception_added'
			: ((validBefore > 0 && validAfter === 0) ? 'last_exception_deleted' : 'standard_change');
		var otherId = previewTargets[1];
		var bOther4 = null, aOther4 = null, i;
		for (i = 0; i < d.before.decisions.length; i++) if (d.before.decisions[i].probeId === otherId && d.before.decisions[i].family === '4') bOther4 = d.before.decisions[i];
		for (i = 0; i < d.after.decisions.length; i++) if (d.after.decisions[i].probeId === otherId && d.after.decisions[i].family === '4') aOther4 = d.after.decisions[i];

		return {
			ok: true,
			dependencyMissing: false,
			transitionKind: transitionKind,
			validCountBefore: validBefore,
			validCountAfter: validAfter,
			dormantDefaultBypassBefore: validBefore === 0 && strVal(beforeDef.raw.mode, '') === '0',
			dormantDefaultBypassAfter: validAfter === 0 && strVal(afterDef.raw.mode, '') === '0',
			defaultBefore: beforeDef,
			defaultAfter: afterDef,
			otherDeviceId: otherId,
			otherDeviceBeforeMode: bOther4 ? bOther4.effective.mode : beforeDef.effective.mode,
			otherDeviceAfterMode: aOther4 ? aOther4.effective.mode : afterDef.effective.mode,
			scopeGateApplicable: d.preview.scopeGateApplicable,
			scopeExpanded: d.preview.scopeExpanded,
			confirmRequired: d.preview.confirmRequired,
			allowed: d.allowed,
			reason: d.reason,
			cancelReason: d.preview.cancelReason,
			writes: d.preview.writes,
			hypotheticalOnly: d.preview.hypotheticalOnly,
			applied: d.preview.applied,
			candidateRows: d.preview.candidateRows,
			aclEnvelope: res.envelope
		};
	}

	function buildRefsPlanForWebrtc(state, nodes, targetInfo, opts) {
		opts = opts || {};
		if (!Refs || typeof Refs.computeRefsPlanEnvelope !== 'function') {
			return {
				available: false,
				dependencyMissing: true,
				loadedEvidenceKnown: false,
				allowed: false,
				impacts: [],
				losses: [],
				issues: [dependencyMissingEnvelope('refs.plan', 'Fss4Refs').data],
				repairOptions: ['replace', 'pause', 'retain']
			};
		}
		var kv = isObj(state.kv) ? state.kv : {};
		var edition = trimStr(state.edition || kv.ss_basic_pkg_type || 'full').toLowerCase() === 'lite' ? 'lite' : 'full';
		var anytlsUdp = state.anytlsUdp !== undefined ? String(state.anytlsUdp) : strVal(kv.ss_basic_anytls_udp, '0');
		var epoch = mergeObj(DEFAULT_EPOCH, state.epoch || {});
		var refs = buildRefsArrayForSnapshot(state, nodes);
		var viewNodes = nodes.map(function(n) {
			return {
				uid: n.uid, source: n.source || 'local', identity: n.identity,
				locator: n.locator, type: n.type, state: n.state || 'ready', connectionDigest: 'c' + n.locator
			};
		});
		var extras = {};
		nodes.forEach(function(n) {
			extras[String(n.locator)] = {ssObfs: n.ssObfs || '0', dialerRaw: n.dialerRaw || '', dialerIdent: n.dialerIdent || ''};
		});
		var view = {
			state: 'ready',
			nodes: viewNodes,
			refs: refs,
			issues: [],
			extras: extras,
			fronts: {},
			kvFlags: {mode: strVal(kv.ss_basic_mode, '7')}
		};
		var op = opts.op || (targetInfo.reasonCode === 'ACTIVE_UNSUPPORTED' ? 'edition.change' : 'delete');
		var subjects = [];
		if (op === 'edition.change') {
			subjects = [];
		} else if (targetInfo.expectedUid) {
			subjects = [targetInfo.expectedUid];
		} else if (targetInfo.locator !== null) {
			subjects = ['loc:' + String(targetInfo.locator)];
		}

		// NEVER fabricate verified loaded evidence! Pass real verified evidence only when supplied by caller.
		var evIn = isObj(state.loadedEvidence) ? state.loadedEvidence : null;
		var hasRealLoaded = Boolean(
			evIn && evIn.verified === true &&
			isObj(state.loadedKv) &&
			typeof evIn.kvDigest === 'string' && evIn.kvDigest.length > 0 &&
			evIn.loadedRevision !== null && evIn.loadedRevision !== undefined
		);
		// NEVER overwrite planEpoch with stale evIn! Keep planEpoch from state.epoch and pass evIn verbatim so Fss4Refs enforces LOADED_EVIDENCE_STALE.
		var planEpoch = deepClone(epoch);
		var loadedArg;
		if (hasRealLoaded) {
			var loadedNodes = extractNodesFromKv(state.loadedKv, mergeObj(state, {nodes: undefined, kv: state.loadedKv}));
			var loadedRefs = buildRefsArrayForSnapshot(mergeObj(state, {refs: undefined, kv: state.loadedKv}), loadedNodes.length ? loadedNodes : nodes);
			var loadedViewNodes = (loadedNodes.length ? loadedNodes : nodes).map(function(n) {
				return {
					uid: n.uid, source: n.source || 'local', identity: n.identity,
					locator: n.locator, type: n.type, state: n.state || 'ready', connectionDigest: 'c' + n.locator
				};
			});
			loadedArg = {
				kvProvided: true,
				kvDigest: evIn.kvDigest,
				evidence: {
					verified: evIn.verified,
					loadedRevision: evIn.loadedRevision,
					runEpoch: evIn.runEpoch !== undefined ? evIn.runEpoch : null,
					bootId: evIn.bootId !== undefined ? evIn.bootId : null,
					wanEpoch: evIn.wanEpoch !== undefined ? evIn.wanEpoch : null,
					kvDigest: evIn.kvDigest
				},
				view: {
					state: 'ready',
					nodes: loadedViewNodes,
					refs: loadedRefs,
					issues: [],
					extras: extras,
					fronts: {},
					kvFlags: {mode: strVal(state.loadedKv.ss_basic_mode, '7')}
				}
			};
		} else {
			planEpoch.loadedRevision = null;
			loadedArg = {
				kvProvided: false,
				kvDigest: null,
				evidence: evIn ? deepClone(evIn) : null,
				view: null
			};
		}
		var loadedCheck = typeof Refs.normLoaded === 'function'
			? Refs.normLoaded(loadedArg, planEpoch)
			: {known: false, reason: 'LOADED_EVIDENCE_MISSING'};
		var loadedEvidenceKnown = Boolean(loadedCheck && loadedCheck.known === true);
		var loadedEvidenceReason = loadedCheck ? loadedCheck.reason : 'LOADED_EVIDENCE_MISSING';

		var reqData = Refs.makeRefsData({
			snapshotId: state.snapshotId || 'R_LIVE',
			epoch: planEpoch,
			op: op,
			subjects: subjects,
			candidateId: opts.candidateId || null,
			nextEdition: op === 'edition.change' ? edition : null,
			draftRefs: Array.isArray(opts.draftRefs) ? opts.draftRefs : []
		});

		if (opts.refsAdapter && typeof opts.refsAdapter.plan === 'function') {
			var adEnv = opts.refsAdapter.plan(Refs.makeRequest(reqData));
			return {
				available: true,
				loadedEvidenceKnown: loadedEvidenceKnown,
				loadedEvidenceReason: loadedEvidenceReason,
				reconcileRequired: !loadedEvidenceKnown,
				envelope: adEnv,
				allowed: adEnv.kind === 'response' ? adEnv.data.allowed : false,
				impacts: adEnv.kind === 'response' ? adEnv.data.impacts : [],
				losses: adEnv.kind === 'response' ? adEnv.data.losses : [],
				issues: adEnv.kind === 'response' ? adEnv.data.issues : (adEnv.data ? [adEnv.data] : []),
				repairOptions: Refs.repairOptions(op, targetInfo.active)
			};
		}

		var env = Refs.computeRefsPlanEnvelope({
			req: reqData,
			anytlsUdp: anytlsUdp,
			edition: op === 'edition.change' ? 'full' : edition,
			hasKvPatch: false,
			metaUidMap: [],
			roleBindings: isObj(state.roleBindings) ? deepClone(state.roleBindings) : {},
			saved: view,
			candidate: view,
			loaded: loadedArg,
			sim: {nodeOverrides: {}}
		});
		return {
			available: true,
			loadedEvidenceKnown: loadedEvidenceKnown,
			loadedEvidenceReason: loadedEvidenceReason,
			reconcileRequired: !loadedEvidenceKnown,
			envelope: env,
			allowed: env.kind === 'response' ? env.data.allowed : false,
			impacts: env.kind === 'response' ? env.data.impacts : [],
			losses: env.kind === 'response' ? env.data.losses : [],
			issues: env.kind === 'response' ? env.data.issues : (env.data ? [env.data] : []),
			repairOptions: Refs.repairOptions(op, targetInfo.active)
		};
	}

	function evaluateWebrtcState(savedState, draftState, loadedState, opts) {
		opts = opts || {};
		var savedKv = isObj(savedState.kv) ? savedState.kv : {};
		var draftKv = isObj(draftState.kv) ? draftState.kv : savedKv;
		var secrets = collectAllSecrets(savedState, opts.secrets).concat(collectSecretsFromKv(draftKv));
		var ev = resolveEvidenceLayer(savedState);
		var loadedKv = ev.verified && isObj(loadedState && loadedState.kv) ? loadedState.kv : null;

		var nodes = extractNodesFromKv(draftKv, mergeObj(draftState, {secrets: secrets}));
		var caps = deriveEffectiveCapabilities(draftKv, nodes, mergeObj(draftState, {secrets: secrets}));
		var sysNode = findSystemNode(draftKv, nodes, draftState);

		function readKeys(kv) {
			var act = normalizeWebrtcAction(kv.ss_basic_block_webrtc_action);
			var ports = normalizeWebrtcPorts(kv.ss_basic_block_webrtc_ports);
			return {
				ss_basic_block_webrtc: String(kv.ss_basic_block_webrtc || '0') === '1' ? '1' : '0',
				ss_basic_block_webrtc_action: act.dbusValue,
				actionKind: act.actionKind,
				ss_basic_block_webrtc_node: trimStr(kv.ss_basic_block_webrtc_node),
				ss_basic_block_webrtc_ports: ports.value,
				ss_basic_block_webrtc_ipv6: kv.ss_basic_block_webrtc_ipv6 === undefined ? '1' : (String(kv.ss_basic_block_webrtc_ipv6) === '0' ? '0' : '1')
			};
		}

		var savedKeys = readKeys(savedKv);
		var draftKeys = readKeys(draftKv);
		savedKeys.nodeLabel = rtcBinding(savedState, nodes).follow ? 'follow' : (savedKeys.ss_basic_block_webrtc_node ? '#' + savedKeys.ss_basic_block_webrtc_node : '固定身份');
		draftKeys.nodeLabel = rtcBinding(draftState, nodes).follow ? 'follow' : (draftKeys.ss_basic_block_webrtc_node ? '#' + draftKeys.ss_basic_block_webrtc_node : '固定身份');
		var loadedKeys = loadedKv ? readKeys(loadedKv) : null;

		var enabled = draftKeys.ss_basic_block_webrtc === '1';
		var actInfo = normalizeWebrtcAction(draftKeys.ss_basic_block_webrtc_action);
		var portsInfo = normalizeWebrtcPorts(draftKeys.ss_basic_block_webrtc_ports);
		var ipv6Toggle = draftKeys.ss_basic_block_webrtc_ipv6 === '1';
		var rawNode = draftKeys.ss_basic_block_webrtc_node;
		var expectedUid = draftState.webrtcTargetUid !== undefined
			? trimStr(draftState.webrtcTargetUid)
			: trimStr(draftKv.ss_basic_block_webrtc_node_uid);
		var expectedIdent = draftState.webrtcTargetIdentity !== undefined
			? trimStr(draftState.webrtcTargetIdentity)
			: trimStr(draftKv.ss_basic_block_webrtc_node_identity);
		var activeForward = enabled && actInfo.dbusValue === 'proxy';

		var showNodePicker = enabled && actInfo.dbusValue === 'proxy';
		var hiddenPreserved = {
			masterDisabledSubKeysPreserved: !enabled,
			nodePickerHidden: !showNodePicker,
			nodeValuePreserved: Boolean(!showNodePicker && rawNode !== ''),
			preservedNodeValue: rawNode,
			preservedNodeUid: expectedUid || null,
			preservedNodeIdentity: expectedIdent || null,
			preservedSubValues: {
				ss_basic_block_webrtc_action: draftKeys.ss_basic_block_webrtc_action,
				ss_basic_block_webrtc_node: draftKeys.ss_basic_block_webrtc_node,
				ss_basic_block_webrtc_ports: draftKeys.ss_basic_block_webrtc_ports,
				ss_basic_block_webrtc_ipv6: draftKeys.ss_basic_block_webrtc_ipv6
			}
		};

		// Evaluate node capability helper (shared by both explicit follow and fixed modes)
		function checkNodeForwardCap(nd) {
			var nCap = nd.capability || capabilityForProtocol(nd.type, nd.ssObfs, caps.edition, caps.anytlsUdp, nd.useJson);
			if (nCap.unknown === true) {
				return {ok: false, status: 'invalid', reasonCode: 'DEPENDENCY_MISSING', msg: '缺少 Fss4Refs 依赖，无法验证节点协议能力（Fail-Closed）。'};
			}
			if (!nCap.run) {
				return {ok: false, status: 'invalid', reasonCode: 'ACTIVE_UNSUPPORTED', msg: '节点 ' + redactText(nd.name, secrets) + '（' + nd.protocolName + '）不受当前 ' + caps.edition.toUpperCase() + ' 安装包支持。'};
			}
			if (!nCap.shunt) {
				return {ok: false, status: 'invalid', reasonCode: 'UNSUPPORTED_PROTOCOL', msg: '节点 ' + redactText(nd.name, secrets) + '（' + nd.protocolName + '）不支持作为 WebRTC 节点转发出口。'};
			}
			if (!nCap.udp) {
				return {ok: false, status: 'invalid', reasonCode: 'UNSUPPORTED_UDP', msg: '节点 ' + redactText(nd.name, secrets) + '（' + nd.protocolName + '）当前不支持 UDP 转发（AnyTLS UDP=' + caps.anytlsUdp + '）。'};
			}
			return {ok: true, status: 'healthy', reasonCode: null, msg: ''};
		}

		var rtc = rtcBinding(draftState, nodes);
		var binding;
		var i;
		if (rtc.follow) {
			var fStatus = 'following_system';
			var fReason = null;
			var fSummary = '';
			if (!sysNode || sysNode.state === 'invalid') {
				fStatus = 'dangling';
				fReason = 'REFERENCE_DANGLING';
				fSummary = '显式跟随当前主节点，但当前尚未选定有效系统主节点。';
			} else if (sysNode.state !== 'ready') {
				fStatus = 'dangling';
				fReason = 'REFERENCE_PENDING';
				fSummary = '显式跟随当前主节点，但主节点尚未就绪（' + sysNode.state + '）。';
			} else {
				var sysCapCheck = checkNodeForwardCap(sysNode);
				if (!sysCapCheck.ok) {
					fStatus = sysCapCheck.status;
					fReason = sysCapCheck.reasonCode;
					fSummary = '显式跟随当前主节点，但主节点能力受限：' + sysCapCheck.msg;
				} else {
					fSummary = '显式跟随当前主节点：' + redactText(sysNode.name, secrets) + '（UID ' + sysNode.uid + ' / #' + sysNode.locator + '，' + sysNode.protocolName + '）';
				}
			}
			var fBad = fStatus !== 'following_system';
			binding = {
				mode: 'follow',
				explicitFollow: true,
				active: activeForward,
				status: fStatus,
				reasonCode: fReason,
				rawLocator: '',
				expectedUid: null,
				expectedIdentity: null,
				resolvedUid: sysNode && !fBad ? sysNode.uid : null,
				resolvedLocator: sysNode && !fBad ? sysNode.locator : null,
				resolvedNode: sanitizeNodeSummary(sysNode, secrets),
				blocked: activeForward && fBad,
				keepOldPathOrProtected: activeForward && fBad,
				repairRequired: fBad,
				reportPaused: !activeForward && fBad,
				silentConvertedToFollow: false,
				autoFallbackToSystemCount: 0,
				summary: redactText(fSummary, secrets)
			};
		} else {
			var locNum = rtc.locator;
			var matched = rtc.node;
			var status = matched ? 'healthy' : 'dangling';
			var reasonCode = matched ? null : (rtc.conflict ? 'IDENTITY_MISMATCH' : 'REFERENCE_DANGLING');
			var detail = rtc.conflict ? '固定 WebRTC 节点身份冲突，请核对原引用。' : '固定 WebRTC 节点缺失，保留原绑定。';

			if (matched) {
				if (matched.state === 'invalid') {
					status = 'dangling';
					reasonCode = 'REFERENCE_DANGLING';
					detail = '固定 WebRTC 节点状态无效（invalid）。';
				} else if (matched.state !== 'ready') {
					status = 'dangling';
					reasonCode = 'REFERENCE_PENDING';
					detail = '固定 WebRTC 节点尚未就绪（' + matched.state + '）。';
				} else {
					var capChk = checkNodeForwardCap(matched);
					if (!capChk.ok) {
						status = capChk.status;
						reasonCode = capChk.reasonCode;
						detail = capChk.msg + '严禁静默回退为跟随系统节点。';
					} else {
						status = 'healthy';
						reasonCode = null;
						detail = '固定绑定有效节点：' + redactText(matched.name, secrets) + '（UID ' + matched.uid + ' / #' + matched.locator + '，' + matched.protocolName + '）。系统切换或故障转移时保持固定不变。';
					}
				}
			}

			var isBad = status !== 'healthy';
			var blocked = activeForward && isBad;
			binding = {
				mode: 'fixed',
				explicitFollow: false,
				active: activeForward,
				status: status,
				reasonCode: reasonCode,
				rawLocator: rawNode,
				expectedUid: expectedUid || (matched ? matched.uid : null),
				expectedIdentity: expectedIdent || (matched ? matched.identity : null),
				resolvedUid: matched && !isBad ? matched.uid : null,
				resolvedLocator: matched && !isBad ? matched.locator : null,
				resolvedNode: sanitizeNodeSummary(matched, secrets),
				blocked: blocked,
				keepOldPathOrProtected: isBad,
				repairRequired: isBad,
				reportPaused: !activeForward && isBad,
				silentConvertedToFollow: false,
				autoFallbackToSystemCount: 0,
				repairLink: '#nodes',
				summary: redactText(detail, secrets)
			};

			if (isBad || opts.alwaysAttachRefsPlan) {
				binding.refsPlan = buildRefsPlanForWebrtc(draftState, nodes, {
					active: activeForward,
					blocked: blocked,
					reasonCode: reasonCode,
					expectedUid: binding.expectedUid,
					locator: locNum
				}, opts);
				if (Routes && typeof Routes.computeRoutesCompileEnvelope === 'function') {
					var rSnap = buildRoutesSnapshot(draftState, opts);
					var rReq = buildRoutesCompileRequestData(draftState, opts);
					var rEnv = opts.routesAdapter && typeof opts.routesAdapter.compile === 'function'
						? opts.routesAdapter.compile(Routes.makeCompileRequest(rReq))
						: Routes.computeRoutesCompileEnvelope(rReq, rSnap);
					binding.routeCompileEnvelope = rEnv;
					binding.routeCompileBlocked = Boolean(rEnv && rEnv.kind === 'response' && rEnv.data.tableId === null);
					binding.routeBlockCode = (rEnv && rEnv.kind === 'response' && rEnv.data.issues && rEnv.data.issues.length > 0)
						? rEnv.data.issues[0].code : null;
				}
			}
		}

		// Available node candidates for picker (pure metadata, redacted names, zero secrets)
		var nodeOptions = [{value: '', uid: '', label: '跟随当前主节点（显式 follow）', binding: 'follow', supported: true}];
		for (i = 0; i < nodes.length; i++) {
			var nd = nodes[i];
			var capN = nd.capability || {};
			var sup = Boolean(nd.state === 'ready' && capN.run && capN.shunt && capN.udp);
			nodeOptions.push({
				value: String(nd.locator),
				uid: nd.uid,
				identity: nd.identity,
				label: redactText('#' + String(nd.locator) + ' ' + nd.name + ' [' + nd.protocolName + ']' + (sup ? '' : '（不支持转发）'), secrets),
				binding: 'fixed',
				supported: sup
			});
		}

		var v6ProxyOn = String(draftKv.ss_basic_proxy_ipv6 || '0') === '1';
		var v6Outbound = strVal(draftKv.ss_basic_proxy_ipv6_outbound, 'follow');
		var udpForwardCapable = caps.udp && caps.mangle;

		return {
			evidenceStatus: ev.evidenceStatus,
			verificationState: ev.verificationState,
			evidenceLabel: ev.label,
			saved: savedKeys,
			draft: draftKeys,
			loaded: loadedKeys,
			enabled: enabled,
			action: actInfo,
			callImpactWarning: WEBRTC_CALL_IMPACT_WARNING,
			showCallImpactWarning: !enabled || actInfo.dbusValue === 'reject',
			ports: portsInfo,
			ipv6: {
				enabled: ipv6Toggle,
				businessIpv6Enabled: v6ProxyOn,
				businessIpv6Outbound: v6Outbound,
				proxyIpv6Eligible: enabled && ipv6Toggle && actInfo.dbusValue === 'proxy' && v6ProxyOn && v6Outbound === 'follow',
				note: ipv6Toggle
					? (actInfo.dbusValue === 'proxy'
						? (v6ProxyOn && v6Outbound === 'follow'
							? 'IPv6 WebRTC 转发条件满足（ss_basic_block_webrtc_ipv6=1 且业务 IPv6 跟随出口；全端口保留 DNS 53 / DHCPv6 546–547 / NTP 123）。'
							: 'IPv6 WebRTC 开关已开，但当前业务 IPv6 未开启或出口策略非 follow，仅 IPv4 转发或保持 IPv6 拦截。')
						: 'IPv6 WebRTC 与 IPv4 同步执行直接拦截（reject）。')
					: '已关闭 IPv6 WebRTC 处理（ss_basic_block_webrtc_ipv6=0），仅处理 IPv4 WebRTC 流量。'
			},
			firmwareCapability: {
				udpCapable: caps.udp,
				mangleCapable: caps.mangle,
				anytlsUdp: caps.anytlsUdp,
				edition: caps.edition,
				forwardRuntimeCapable: udpForwardCapable,
				fallbackWarning: (enabled && actInfo.dbusValue === 'proxy' && !udpForwardCapable)
					? '当前核心不支持 UDP 或未启用 TPROXY（mangle），实机转发链路不可用，将保持受保护/需调整配置。'
					: null
			},
			controlsVisible: {
				action: enabled,
				node: showNodePicker,
				ports: enabled,
				ipv6: enabled
			},
			hiddenPreserved: hiddenPreserved,
			binding: binding,
			nodeOptions: nodeOptions,
			autoFallbackToSystemCount: binding.autoFallbackToSystemCount
		};
	}

	function simulateSystemNodeSwitch(state, nextOrScenario, opts) {
		opts = opts || {};
		var kv = isObj(state.kv) ? state.kv : {};
		var nodes = extractNodesFromKv(kv, state);
		var rtc = rtcBinding(state, nodes);
		var isFollow = rtc.follow;
		var fixedLoc = rtc.locator;
		var fixedNode = rtc.node, i;
		var expectedUid = trimStr(state.webrtcTargetUid !== undefined ? state.webrtcTargetUid : kv.ss_basic_block_webrtc_node_uid);

		// Support S109-18 three-candidate failover scenario object: {system, backup, order, latency}
		if (isObj(nextOrScenario) && Array.isArray(nextOrScenario.order)) {
			var sys0 = Number(nextOrScenario.system);
			var bak0 = Number(nextOrScenario.backup);
			var order = nextOrScenario.order.map(Number);
			var lat = Array.isArray(nextOrScenario.latency) ? nextOrScenario.latency : [];

			var candBackup = {mode: 'backup', chosen: bak0, newBackup: sys0};
			var curIdx = order.indexOf(sys0);
			var nextLoc = curIdx >= 0 ? order[(curIdx + 1) % order.length] : bak0;
			var candOrder = {mode: 'order', chosen: nextLoc, newBackup: bak0};
			var bestLoc = null, bestLat = Infinity;
			for (i = 0; i < order.length; i++) {
				var lVal = lat[i];
				if (order[i] === sys0) continue;
				if (typeof lVal === 'number' && isFinite(lVal) && lVal < bestLat) {
					bestLat = lVal;
					bestLoc = order[i];
				}
			}
			var candLatency = {mode: 'latency', chosen: bestLoc !== null ? bestLoc : bak0, newBackup: bak0};
			var steps = [candBackup, candOrder, candLatency].map(function(c) {
				var chosenNode = null;
				for (var k = 0; k < nodes.length; k++) if (nodes[k].locator === c.chosen) { chosenNode = nodes[k]; break; }
				return {
					mode: c.mode,
					chosen: c.chosen,
					chosenUid: chosenNode ? chosenNode.uid : ('A:u' + c.chosen),
					newBackup: c.newBackup,
					newFollow: c.chosen,
					followTargetUid: chosenNode ? chosenNode.uid : ('A:u' + c.chosen),
					fixedLocator: fixedLoc !== null ? fixedLoc : sys0,
					fixedTargetUid: fixedNode ? fixedNode.uid : (expectedUid || null),
					webrtcTargetLocator: isFollow ? c.chosen : (fixedNode ? fixedNode.locator : null),
					webrtcFollowed: isFollow,
					fixedUnchanged: true,
					autoFallbackToSystemCount: 0
				};
			});
			return {
				scenario: 'S109-18',
				webrtcBindingMode: isFollow ? 'follow' : 'fixed',
				chosen: steps.map(function(s) { return s.chosen; }),
				newBackup: steps.map(function(s) { return s.newBackup; }),
				newFollow: steps.map(function(s) { return s.newFollow; }),
				fixed: fixedLoc !== null ? fixedLoc : sys0,
				steps: steps,
				autoFallbackToSystemCount: 0
			};
		}

		// Simple A -> B system switch
		var nextLoc2 = null, nextUid2 = null;
		if (isObj(nextOrScenario)) {
			nextLoc2 = nextOrScenario.locator !== undefined ? Number(nextOrScenario.locator) : null;
			nextUid2 = nextOrScenario.uid || null;
		} else if (typeof nextOrScenario === 'number' || /^[1-9]\d*$/.test(String(nextOrScenario))) {
			nextLoc2 = Number(nextOrScenario);
		} else if (typeof nextOrScenario === 'string') {
			nextUid2 = nextOrScenario;
		}
		var targetB = resolveBinding(nodes, String(nextLoc2), nextUid2, '').node;
		var bLoc = targetB ? targetB.locator : nextLoc2;
		var bUid = targetB ? targetB.uid : nextUid2;

		return {
			scenario: 'system_switch',
			nextSystemLocator: bLoc,
			nextSystemUid: bUid,
			webrtcBindingMode: isFollow ? 'follow' : 'fixed',
			followed: isFollow,
			unchanged: !isFollow,
			newTargetLocator: isFollow ? bLoc : (fixedNode ? fixedNode.locator : null),
			newTargetUid: isFollow ? bUid : (fixedNode ? fixedNode.uid : (expectedUid || null)),
			autoFallbackToSystemCount: 0
		};
	}

	/* Sample fixture factory — ONLY for explicit test harnesses (useSampleFixtures: true), never auto-loaded live. */
	function createSampleFixtures(edition) {
		var ed = trimStr(edition).toLowerCase() === 'lite' ? 'lite' : 'full';
		var nodes = [
			{locator: 2, uid: 'A:u2', identity: 'u2', source: 'A', name: 'HK-VLESS-02', type: 4, state: 'ready', server: 'n2.example.invalid', a: ['203.0.113.2'], aaaa: ['2001:db8::2']},
			{locator: 4, uid: 'A:u4', identity: 'u4', source: 'A', name: 'JP-VLESS-04', type: 4, state: 'ready', server: 'n4.example.invalid', a: ['203.0.113.4'], aaaa: ['2001:db8::4']},
			{locator: 7, uid: 'A:u7', identity: 'u7', source: 'A', name: 'SG-TUIC-07', type: 7, state: 'ready', server: 'n7.example.invalid', a: ['203.0.113.7']},
			{locator: 8, uid: 'A:u8', identity: 'u8', source: 'A', name: 'US-VMess-08', type: 3, state: 'ready', server: 'n8.example.invalid', a: ['203.0.113.8']},
			{locator: 41, uid: 'A:u41', identity: 'u41', source: 'A', name: 'TW-HY2-41', type: 8, state: 'ready', server: 'n41.example.invalid', a: ['203.0.113.41'], aaaa: ['2001:db8::41']}
		];
		var rules = [
			{id: 'netflix', preset: 'netflix', enabled: 1, target_node_id: '2', target_node_identity: 'u2', ipv6_mode: 'node', ipv6_node_id: '41', ipv6_node_identity: 'u41', domains: ['netflix.invalid', 'video.invalid'], remark: 'Netflix 流媒体'},
			{id: 'ads_v6', enabled: 1, target_node_id: '2', ipv6_mode: 'reject', domains: ['track.invalid'], remark: '仅拒绝该规则 IPv6'}
		];
		var kv = {
			fss_data_schema: '2',
			ss_basic_mode: '7',
			ss_basic_shunt_ingress_mode: '2',
			ss_basic_shunt_default_node: '2',
			fss_node_current: '2',
			fss_node_current_identity: 'u2',
			ss_basic_dns_plan: '1',
			ss_basic_dns_hijack: '1',
			ss_basic_node_ipv4_only: '0',
			ss_basic_proxy_ipv6: '1',
			ss_basic_proxy_ipv6_outbound: 'follow',
			ss_basic_proxy_ipv6_priority: 'fallback',
			ss_basic_proxy_newb: '1',
			ss_basic_block_quic: '1',
			ss_basic_block_webrtc: '1',
			ss_basic_block_webrtc_action: 'proxy',
			ss_basic_block_webrtc_node: '',
			ss_basic_block_webrtc_ports: 'common',
			ss_basic_block_webrtc_ipv6: '1',
			ss_acl_default_mode: 'follow',
			ss_acl_default_mode_format: '2',
			ss_acl_default_ports: '80,443',
			ss_acl_default_udp: '1',
			ss_acl_default_quic: '1',
			ss_acl_match_1: 'ip_mac',
			ss_acl_ip_1: '192.0.2.26',
			ss_acl_mac_1: '02:00:00:00:00:26',
			ss_acl_name_1: 'TV客厅',
			ss_acl_mode_1: '7',
			ss_acl_port_1: '443',
			ss_acl_udp_1: '1',
			ss_acl_quic_1: '1',
			ss_acl_match_2: 'mac',
			ss_acl_ip_2: '',
			ss_acl_mac_2: '02:00:00:00:00:27',
			ss_acl_name_2: '手机',
			ss_acl_mode_2: '7',
			ss_acl_port_2: '80,443',
			ss_acl_udp_2: '1',
			ss_acl_quic_2: '1'
		};
		return {
			snapshotId: 'R12',
			edition: ed,
			schema: 2,
			epoch: mergeObj(DEFAULT_EPOCH, {savedRevision: 12, loadedRevision: null, bootId: 'B1', wanEpoch: 4, runEpoch: 7}),
			kv: kv,
			nodes: nodes,
			rules: rules,
			wan6: {state: 'ready', ready: true, pending: false},
			capabilities: {udp: true, ext: true, mangle: true}
		};
	}

	function createNetworkCenter(opts) {
		opts = isObj(opts) ? opts : {};
		var saved = {
			snapshotId: opts.snapshotId || 'R_LIVE',
			epoch: mergeObj(DEFAULT_EPOCH, opts.epoch || {}),
			schema: detectStorageSchema(opts.kv || {}, opts.schema !== undefined ? opts.schema : opts.storageSchema),
			edition: trimStr(opts.edition || opts.pkgType || 'full').toLowerCase() === 'lite' ? 'lite' : 'full',
			anytlsUdp: opts.anytlsUdp !== undefined ? opts.anytlsUdp : (opts.kv ? opts.kv.ss_basic_anytls_udp : '0'),
			kv: deepClone(isObj(opts.kv) ? opts.kv : {}),
			nodes: Array.isArray(opts.nodes) ? deepClone(opts.nodes) : undefined,
			refs: Array.isArray(opts.refs) ? deepClone(opts.refs) : undefined,
			rules: Array.isArray(opts.rules) ? deepClone(opts.rules) : undefined,
			aclRows: Array.isArray(opts.aclRows) ? deepClone(opts.aclRows) : undefined,
			aclDefaults: isObj(opts.aclDefaults) ? deepClone(opts.aclDefaults) : undefined,
			neighbors: isObj(opts.neighbors) ? deepClone(opts.neighbors) : {},
			capabilities: isObj(opts.capabilities) ? deepClone(opts.capabilities) : undefined,
			wan6: opts.wan6 !== undefined ? deepClone(opts.wan6) : undefined,
			dnsRecords: isObj(opts.dnsRecords) ? deepClone(opts.dnsRecords) : undefined,
			dnsSources: Array.isArray(opts.dnsSources) ? deepClone(opts.dnsSources) : undefined,
			lists: Array.isArray(opts.lists) ? deepClone(opts.lists) : undefined,
			global6: isObj(opts.global6) ? deepClone(opts.global6) : undefined,
			special: isObj(opts.special) ? deepClone(opts.special) : undefined,
			loadedKv: isObj(opts.loadedKv) ? deepClone(opts.loadedKv) : null,
			loadedEvidence: isObj(opts.loadedEvidence) ? deepClone(opts.loadedEvidence) : null,
			metaUidMap: isObj(opts.metaUidMap) ? deepClone(opts.metaUidMap) : {},
			roleBindings: isObj(opts.roleBindings) ? deepClone(opts.roleBindings) : {},
			webrtcTargetUid: opts.webrtcTargetUid !== undefined ? strVal(opts.webrtcTargetUid) : undefined,
			webrtcTargetIdentity: opts.webrtcTargetIdentity !== undefined ? strVal(opts.webrtcTargetIdentity) : undefined,
			nodeLookupInput: isObj(opts.nodeLookupInput) ? deepClone(opts.nodeLookupInput) : undefined,
			secrets: collectSecretsFromKv(opts.kv || {}).concat(collectSecretsFromKv(opts.loadedKv || {}), Array.isArray(opts.secrets) ? opts.secrets : [])
		};

		var draftKvPatch = {};
		var draftMeta = {
			webrtcTargetUid: undefined,
			webrtcTargetIdentity: undefined
		};
		/* #100 owns this preview. Resetting #90 must only discard #90's own edits. */
		var aclPreview = null;
		function setAclPreview(payload) {
			aclPreview = payload ? {
				rows: deepClone(payload.aclRows),
				defaults: deepClone(payload.aclDefaults)
			} : null;
			lastAclTransitionPreview = null;
			notify();
		}
		var lastAclTransitionPreview = null;
		var lastProbeResults = [];
		var lastDiagHandoff = null;
		var lastSystemSwitchPreview = null;
		var aclAdapter = opts.aclAdapter || null;
		var routesAdapter = opts.routesAdapter || null;
		var refsAdapter = opts.refsAdapter || null;
		var dnsExecOverride = own(opts, 'dnsExec') ? opts.dnsExec : undefined;
		var dnsExecRuntime = isObj(opts.dnsExecRuntime) ? deepClone(opts.dnsExecRuntime) : (isObj(opts.dnsRuntime) ? deepClone(opts.dnsRuntime) : null);
		var dnsExecReceipt = isObj(opts.dnsExecReceipt) ? deepClone(opts.dnsExecReceipt) : (isObj(opts.dnsReceipt) ? deepClone(opts.dnsReceipt) : null);
		var dnsExecPublish = isObj(opts.dnsExecPublish) ? deepClone(opts.dnsExecPublish) : (isObj(opts.dnsPublish) ? deepClone(opts.dnsPublish) : null);
		var dnsExecListeners = isObj(opts.dnsExecListeners) ? deepClone(opts.dnsExecListeners) : null;
		var dnsExecVerify = isObj(opts.dnsExecVerify) ? deepClone(opts.dnsExecVerify) : null;
		var dnsExecBackoff = isObj(opts.dnsExecBackoff) ? deepClone(opts.dnsExecBackoff) : null;
		var dnsExecLastFailure = isObj(opts.dnsExecLastFailure) ? deepClone(opts.dnsExecLastFailure) : null;
		var dnsExecIdleConnection = isObj(opts.dnsExecIdleConnection) ? deepClone(opts.dnsExecIdleConnection) : null;
		var dnsExecScopeState = isObj(opts.dnsExecScopeState) ? deepClone(opts.dnsExecScopeState) : null;
		var onNavigate = typeof opts.onNavigate === 'function' ? opts.onNavigate : null;
		var onDiagHandoff = typeof opts.onDiagHandoff === 'function' ? opts.onDiagHandoff : null;
		var listeners = [];

		function notify() {
			for (var i = 0; i < listeners.length; i++) {
				try { listeners[i](); } catch (e) {}
			}
		}
		function activeSecrets() {
			return collectAllSecrets(saved, collectSecretsFromKv(draftKvPatch));
		}
		function effectiveDraftState() {
			var st = mergeObj(saved, {kv: mergeObj(saved.kv, draftKvPatch), view: Object.keys(draftKvPatch).length > 0 ? 'draft' : 'saved'});
			if (draftMeta.webrtcTargetUid !== undefined) st.webrtcTargetUid = draftMeta.webrtcTargetUid;
			if (draftMeta.webrtcTargetIdentity !== undefined) st.webrtcTargetIdentity = draftMeta.webrtcTargetIdentity;
			if (aclPreview) {
				st.aclRows = deepClone(aclPreview.rows);
				st.aclDefaults = deepClone(aclPreview.defaults);
				st.view = 'draft';
			}
			st.secrets = activeSecrets();
			return st;
		}
		function loadedStateObj() {
			return saved.loadedKv ? mergeObj(saved, {kv: deepClone(saved.loadedKv), view: 'loaded'}) : null;
		}
		function adapterOpts(extra) {
			return mergeObj({aclAdapter: aclAdapter, routesAdapter: routesAdapter, refsAdapter: refsAdapter, secrets: activeSecrets()}, extra || {});
		}

		function setDraftMainMode(nextMode) {
			var norm = String(normalizeMainMode(nextMode));
			var beforeKv = mergeObj(saved.kv, draftKvPatch);
			draftKvPatch.ss_basic_mode = norm;
			var afterKv = mergeObj(saved.kv, draftKvPatch);
			notify();
			return {
				changedKeys: ['ss_basic_mode'],
				beforeMode: normalizeMainMode(beforeKv.ss_basic_mode),
				afterMode: Number(norm),
				aclExpanded: false,
				udpAutoEnabled: false,
				ipv6AutoEnabled: false,
				webrtcAutoEnabled: false,
				preservedPausedShunt: Number(norm) !== 7,
				shuntIngressPreserved: strVal(afterKv.ss_basic_shunt_ingress_mode, '2'),
				writes: 0
			};
		}

		function setDraftShuntIngressMode(nextIngress) {
			var norm = normalizeShuntIngressMode(nextIngress);
			var beforeKv = mergeObj(saved.kv, draftKvPatch);
			draftKvPatch.ss_basic_shunt_ingress_mode = norm;
			notify();
			return {
				changedKeys: ['ss_basic_shunt_ingress_mode'],
				beforeIngress: normalizeShuntIngressMode(beforeKv.ss_basic_shunt_ingress_mode),
				afterIngress: norm,
				aclExpanded: false,
				udpAutoEnabled: false,
				ipv6AutoEnabled: false,
				webrtcAutoEnabled: false,
				writes: 0
			};
		}

		function setDraftWebrtc(patch) {
			patch = isObj(patch) ? patch : {};
			var changed = [];
			if (own(patch, 'ss_basic_block_webrtc') || own(patch, 'enabled')) {
				var en = own(patch, 'ss_basic_block_webrtc') ? patch.ss_basic_block_webrtc : patch.enabled;
				draftKvPatch.ss_basic_block_webrtc = (en === true || en === 1 || String(en) === '1') ? '1' : '0';
				changed.push('ss_basic_block_webrtc');
			}
			if (own(patch, 'ss_basic_block_webrtc_action') || own(patch, 'action')) {
				var actRaw = own(patch, 'ss_basic_block_webrtc_action') ? patch.ss_basic_block_webrtc_action : patch.action;
				draftKvPatch.ss_basic_block_webrtc_action = normalizeWebrtcAction(actRaw).dbusValue;
				changed.push('ss_basic_block_webrtc_action');
				// Switching action to reject/block NEVER clears ss_basic_block_webrtc_node or uid/identity!
			}
			if (own(patch, 'ss_basic_block_webrtc_node') || own(patch, 'node')) {
				var nRaw = trimStr(own(patch, 'ss_basic_block_webrtc_node') ? patch.ss_basic_block_webrtc_node : patch.node);
				draftKvPatch.ss_basic_block_webrtc_node = nRaw;
				changed.push('ss_basic_block_webrtc_node');
				if (nRaw === '') {
					draftMeta.webrtcTargetUid = '';
					draftMeta.webrtcTargetIdentity = '';
				} else {
					var curNodes = extractNodesFromKv(mergeObj(saved.kv, draftKvPatch), effectiveDraftState());
					var found = null;
					for (var i = 0; i < curNodes.length; i++) if (String(curNodes[i].locator) === nRaw) { found = curNodes[i]; break; }
					// CRITICAL: NEVER retain a stale UID/identity from the previously selected node when nRaw is missing!
					if (own(patch, 'uid')) {
						draftMeta.webrtcTargetUid = strVal(patch.uid);
					} else {
						draftMeta.webrtcTargetUid = found ? found.uid : '';
					}
					if (own(patch, 'identity')) {
						draftMeta.webrtcTargetIdentity = strVal(patch.identity);
					} else {
						draftMeta.webrtcTargetIdentity = found ? found.identity : '';
					}
				}
				// An explicit selection may change only the identity, e.g. repairing a reused number.
				draftKvPatch.ss_basic_block_webrtc_node_uid = draftMeta.webrtcTargetUid;
				draftKvPatch.ss_basic_block_webrtc_node_identity = draftMeta.webrtcTargetIdentity;
				changed.push('ss_basic_block_webrtc_node_uid', 'ss_basic_block_webrtc_node_identity');
			}
			if (own(patch, 'ss_basic_block_webrtc_ports') || own(patch, 'ports')) {
				var pRaw = own(patch, 'ss_basic_block_webrtc_ports') ? patch.ss_basic_block_webrtc_ports : patch.ports;
				draftKvPatch.ss_basic_block_webrtc_ports = normalizeWebrtcPorts(pRaw).value;
				changed.push('ss_basic_block_webrtc_ports');
			}
			if (own(patch, 'ss_basic_block_webrtc_ipv6') || own(patch, 'ipv6')) {
				var v6Raw = own(patch, 'ss_basic_block_webrtc_ipv6') ? patch.ss_basic_block_webrtc_ipv6 : patch.ipv6;
				draftKvPatch.ss_basic_block_webrtc_ipv6 = (v6Raw === false || v6Raw === 0 || String(v6Raw) === '0') ? '0' : '1';
				changed.push('ss_basic_block_webrtc_ipv6');
			}
			notify();
			return {changedKeys: changed, writes: 0, webrtc: getWebrtcSummary()};
		}

		function resetDraft() {
			draftKvPatch = {};
			draftMeta = {webrtcTargetUid: undefined, webrtcTargetIdentity: undefined};
			lastAclTransitionPreview = null;
			notify();
			return {reset: true, writes: 0};
		}

		function getDraftDiff() {
			var keys = Object.keys(draftKvPatch).sort();
			var ev = resolveEvidenceLayer(saved);
			var loadedKv = ev.verified ? saved.loadedKv : null;
			var secs = activeSecrets();
			var items = [];
			for (var i = 0; i < keys.length; i++) {
				var k = keys[i];
				var sv = own(saved.kv, k) ? strVal(saved.kv[k]) : '';
				var dv = strVal(draftKvPatch[k]);
				if (sv !== dv) {
					items.push({
						key: k,
						saved: redactText(sv, secs),
						draft: redactText(dv, secs),
						loaded: loadedKv ? redactText(strVal(loadedKv[k], ''), secs) : null,
						evidenceStatus: ev.evidenceStatus
					});
				}
			}
			return {dirty: items.length > 0, count: items.length, items: items, writes: 0};
		}

		function getIngressSummary() {
			var dState = effectiveDraftState();
			var aclRes = runAclNormalize(dState, {}, adapterOpts());
			var aclData = aclRes.envelope && aclRes.envelope.kind === 'response' ? aclRes.envelope.data : null;
			return buildIngressSummary(saved, dState, loadedStateObj(), aclData, activeSecrets());
		}

		function getDeviceSummary(probes, extraOpts) {
			return evaluateDeviceMatrix(effectiveDraftState(), probes || [], adapterOpts(extraOpts));
		}

		function getIpv6DnsRows() {
			return buildIpv6DnsThreeRows(saved, effectiveDraftState(), loadedStateObj());
		}

		function getWebrtcSummary(extraOpts) {
			return evaluateWebrtcState(saved, effectiveDraftState(), loadedStateObj(), adapterOpts(extraOpts));
		}

		function evaluateProbe(probeSpec, extraOpts) {
			var p = isObj(probeSpec) ? mergeObj({}, probeSpec) : {id: 'probe_1', entry: 'lan', source4: '', mac: '', transport: 'tcp', port: 443, domain: null};
			if (!p.id) p.id = 'probe_1';
			var res = evaluateDeviceMatrix(effectiveDraftState(), [p], adapterOpts(extraOpts));
			lastProbeResults = res.probeResults;
			notify();
			return res;
		}

		function previewAclTransition(draftOp, extraOpts) {
			var rawPrev = previewAclExceptionTransition(effectiveDraftState(), draftOp, adapterOpts(extraOpts));
			lastAclTransitionPreview = redactTree(rawPrev, activeSecrets());
			notify();
			return lastAclTransitionPreview;
		}

		function previewSystemSwitch(nextOrScenario, extraOpts) {
			lastSystemSwitchPreview = simulateSystemNodeSwitch(effectiveDraftState(), nextOrScenario, extraOpts);
			notify();
			return lastSystemSwitchPreview;
		}

		function triggerDiagHandoff(deviceOrId, extraOpts) {
			var dev = isObj(deviceOrId) ? deviceOrId : null;
			if (!dev) {
				var sum = getDeviceSummary();
				for (var i = 0; i < sum.devices.length; i++) {
					if (sum.devices[i].id === deviceOrId) { dev = sum.devices[i]; break; }
				}
			}
			lastDiagHandoff = buildDiagHandoff(dev || {id: strVal(deviceOrId, 'default')}, mergeObj({secrets: activeSecrets()}, extraOpts || {}));
			if (onDiagHandoff) onDiagHandoff(deepClone(lastDiagHandoff));
			if (onNavigate) onNavigate(lastDiagHandoff.hash, lastDiagHandoff.params, lastDiagHandoff);
			notify();
			return deepClone(lastDiagHandoff);
		}

		function triggerLocate(targetHash, params) {
			if (onNavigate) onNavigate(targetHash, params || {});
			return {hash: targetHash, params: params || {}};
		}

		function requestWebrtcRepairPlan(extraOpts) {
			return getWebrtcSummary(mergeObj(extraOpts || {}, {alwaysAttachRefsPlan: true}));
		}

		function buildDnsExecObservation(dState, compileEnvelope, secs) {
			var de = resolveDnsExec(dnsExecOverride);
			var resDigest = strVal(dState.epoch && dState.epoch.resourceDigest, '');
			var compTableId = (compileEnvelope && compileEnvelope.kind === 'response' && compileEnvelope.data && compileEnvelope.data.tableId)
				? String(compileEnvelope.data.tableId) : null;
			if (!de) {
				return {
					available: false,
					ok: false,
					page: 'devices',
					pageId: '#90',
					linkedPages: ['#90', '#91', '#102', '#103'],
					expected: null,
					running: null,
					sourceConflicts: [],
					listeners: {
						udp: {ready: null, status: 'unknown'},
						tcp: {ready: null, status: 'unknown'},
						dualProtocolReady: false,
						query: {ready: null, aReady: null, aaaaReady: null}
					},
					resourceDigest: {expected: resDigest, running: null, matched: false},
					lastFailure: null,
					nextRetryAt: {scheduled: false, attempts: 0, maxAttempts: 3, delaySec: 0, nextAtSec: 0, exhausted: false},
					evidenceLevel: 'unknown',
					externalProbesSent: 0,
					defaultExternalProbe: false
				};
			}
			var sx = mergeObj(dnsExecScopeState || {}, {});
			if (!Array.isArray(sx.sources) && Array.isArray(dState.dnsSources) && dState.dnsSources.length > 0) {
				sx.sources = deepClone(dState.dnsSources);
			}
			if (compTableId && !sx.tableId) sx.tableId = compTableId;
			var plan = typeof de.compileDnsExecPlan === 'function' ? de.compileDnsExecPlan({
				store: {kv: dState.kv, epoch: dState.epoch},
				nodes: dState.nodes,
				scopeState: sx,
				edition: saved.edition,
				resourceDigest: resDigest,
				tableId: compTableId,
				secrets: secs
			}) : null;
			var obs = de.buildPageObservation({
				page: '#90',
				plan: plan,
				publishResult: dnsExecPublish,
				receipt: dnsExecReceipt,
				runtime: dnsExecRuntime,
				listeners: dnsExecListeners,
				verify: dnsExecVerify,
				backoff: dnsExecBackoff,
				lastFailure: dnsExecLastFailure,
				idleConnection: dnsExecIdleConnection,
				resourceDigest: resDigest,
				secrets: secs
			});
			return mergeObj(obs, {available: true});
		}

		function getDnsExecObservation() {
			var dState = effectiveDraftState();
			var secs = activeSecrets();
			var devMat = evaluateDeviceMatrix(dState, [], adapterOpts());
			return buildDnsExecObservation(dState, devMat.compileEnvelope, secs);
		}

		function getViewModel(route) {
			var r = route === 'rtc' ? 'rtc' : 'devices';
			var dState = effectiveDraftState();
			var secs = activeSecrets();
			var ev = resolveEvidenceLayer(saved);
			var devMat = evaluateDeviceMatrix(dState, [], adapterOpts());
			var aclData = devMat.aclEnvelope && devMat.aclEnvelope.kind === 'response' ? devMat.aclEnvelope.data : null;
			var ingress = buildIngressSummary(saved, dState, loadedStateObj(), aclData, secs);
			var ipv6DnsRows = buildIpv6DnsThreeRows(saved, dState, loadedStateObj());
			var webrtc = evaluateWebrtcState(saved, dState, loadedStateObj(), adapterOpts());
			var dualDns = buildDualDnsSummary(saved, dState, loadedStateObj(), devMat.compileEnvelope, lastProbeResults, secs);
			var dnsExecObservation = buildDnsExecObservation(dState, devMat.compileEnvelope, secs);
			var quickSettings = buildQuickSettings(saved, dState, loadedStateObj(), ingress, webrtc, aclData, secs);
			var depMissing = Boolean(devMat.dependencyMissing);
			return {
				page: r,
				route: r,
				storageSchema: saved.schema,
				edition: saved.edition,
				dependencyMissing: depMissing,
				evidence: depMissing ? mergeObj(ev, {evidenceStatus: 'unknown', verificationState: 'dependency_missing', label: '缺少 #108 依赖（Fss4Acl/Fss4Routes），当前保持 Fail-Closed（unknown）'}) : ev,
				draftDiff: getDraftDiff(),
				ingress: ingress,
				quickSettings: quickSettings,
				dualDns: dualDns,
				dnsExecObservation: dnsExecObservation,
				ipv6DnsRows: ipv6DnsRows,
				routeOrder: devMat.routeOrder,
				devices: devMat.devices,
				aclIssues: redactTree(devMat.issues, secs),
				webrtc: webrtc,
				lastAclTransitionPreview: lastAclTransitionPreview ? redactTree(lastAclTransitionPreview, secs) : null,
				lastProbeResults: redactTree(lastProbeResults, secs),
				lastDiagHandoff: lastDiagHandoff ? redactTree(lastDiagHandoff, secs) : null,
				lastSystemSwitchPreview: lastSystemSwitchPreview,
				writes: 0,
				autoFallbackToSystemCount: webrtc.autoFallbackToSystemCount
			};
		}

		return {
			getViewModel: getViewModel,
			getDnsExecObservation: getDnsExecObservation,
			getIngressSummary: getIngressSummary,
			getDeviceSummary: getDeviceSummary,
			getIpv6DnsRows: getIpv6DnsRows,
			getWebrtcSummary: getWebrtcSummary,
			getDraftDiff: getDraftDiff,
			setDraftMainMode: setDraftMainMode,
			setDraftShuntIngressMode: setDraftShuntIngressMode,
			setDraftWebrtc: setDraftWebrtc,
			setAclPreview: setAclPreview,
			resetDraft: resetDraft,
			evaluateProbe: evaluateProbe,
			previewAclTransition: previewAclTransition,
			previewSystemSwitch: previewSystemSwitch,
			triggerDiagHandoff: triggerDiagHandoff,
			triggerLocate: triggerLocate,
			requestWebrtcRepairPlan: requestWebrtcRepairPlan,
			subscribe: function(fn) {
				if (typeof fn === 'function') listeners.push(fn);
				return function() {
					var ix = listeners.indexOf(fn);
					if (ix !== -1) listeners.splice(ix, 1);
				};
			},
			getDiagnostics: function() {
				var w = getWebrtcSummary();
				return {
					writes: 0,
					autoFallbackToSystemCount: w.autoFallbackToSystemCount,
					aclExpandedCount: 0,
					edition: saved.edition,
					storageSchema: saved.schema
				};
			}
		};
	}

	/* Safe DOM builder helpers (createElement + textContent only). */
	function clearChildren(el) {
		while (el && el.firstChild) el.removeChild(el.firstChild);
	}
	function mkEl(doc, tag, cls, text) {
		var el = doc.createElement(tag);
		if (cls) el.className = cls;
		if (text !== undefined && text !== null) el.textContent = String(text);
		return el;
	}
	function mkBtn(doc, label, cls, onClick, attrs) {
		var b = mkEl(doc, 'button', cls || 'fss4-net-btn', label);
		b.type = 'button';
		if (isObj(attrs)) {
			Object.keys(attrs).forEach(function(k) { b.setAttribute(k, String(attrs[k])); });
		}
		if (typeof onClick === 'function') b.addEventListener('click', onClick);
		return b;
	}

	function renderDevicesView(doc, rootEl, center, prefix) {
		var vm = center.getViewModel('devices');
		var wrap = mkEl(doc, 'div', 'fss4-net-view fss4-net-devices-view');

		// 1. Evidence & Layer Separation Banner
		var evCard = mkEl(doc, 'div', 'fss4-net-card');
		evCard.appendChild(mkEl(doc, 'h3', 'fss4-net-heading', '入口与作用范围总览（#devices）'));
		evCard.appendChild(mkEl(doc, 'div', 'fss4-net-line', '证据层级：' + vm.evidence.label + '（状态：' + vm.evidence.evidenceStatus + ' / ' + vm.evidence.verificationState + '）'));
		if (vm.dependencyMissing) {
			var dm = mkEl(doc, 'div', 'fss4-net-line fss4-net-warn', 'Fail-Closed 提示：当前环境缺少 Fss4Acl / Fss4Routes 依赖，拒绝使用降级估算替代 #108 判定表（状态：unknown / DEPENDENCY_MISSING）。');
			dm.setAttribute('data-fss4-net-notice', 'dependency-missing');
			evCard.appendChild(dm);
		}
		evCard.appendChild(mkEl(doc, 'div', 'fss4-net-line', '已保存（saved）主模式：' + vm.ingress.mainMode.savedLabel + ' ｜ 草稿（draft）：' + vm.ingress.mainMode.draftLabel + ' ｜ 已加载（loaded）：' + vm.ingress.mainMode.loadedLabel));
		if (vm.draftDiff.dirty) {
			evCard.appendChild(mkEl(doc, 'div', 'fss4-net-line fss4-net-warn', '当前存在 ' + String(vm.draftDiff.count) + ' 项会话草稿变更（仅内存预览，尚未写入持久化配置）。'));
			evCard.appendChild(mkBtn(doc, '重置本页预览草稿', 'fss4-net-btn', function() { center.resetDraft(); }));
		}
		wrap.appendChild(evCard);

		// 2. Quick Settings Summary (saved / draft / loaded for ingress, UDP, IPv6, global exit, WebRTC) + Single-node policy entry
		var qsCard = mkEl(doc, 'div', 'fss4-net-card');
		qsCard.setAttribute('data-fss4-net-section', 'quick-settings');
		qsCard.appendChild(mkEl(doc, 'h4', 'fss4-net-subheading', '快捷状态汇总（已保存 / 草稿 / 已加载）'));
		vm.quickSettings.forEach(function(q) {
			var qRow = mkEl(doc, 'div', 'fss4-net-line');
			qRow.setAttribute('data-fss4-net-quick', q.key);
			qRow.textContent = q.title + ' — 已保存：' + q.saved + ' ｜ 草稿：' + q.draft + ' ｜ 已加载：' + q.loaded + ' ';
			qRow.appendChild(mkBtn(doc, '前往 ' + q.locateHash, 'fss4-net-btn', function() { center.triggerLocate(q.locateHash); }));
			qsCard.appendChild(qRow);
		});
		if (vm.ingress.singleNodeEntry) {
			var snBox = mkEl(doc, 'div', 'fss4-net-subrow');
			snBox.setAttribute('data-fss4-net-section', 'single-node-entry');
			snBox.appendChild(mkEl(doc, 'div', 'fss4-net-line', '单节点策略入口：' + vm.ingress.singleNodeEntry.summary));
			var snRow = mkEl(doc, 'div', 'fss4-net-row-actions');
			snRow.appendChild(mkBtn(doc, '方案总览（#home）', 'fss4-net-btn', function() { center.triggerLocate('#home'); }));
			snRow.appendChild(mkBtn(doc, '节点配置（#config）', 'fss4-net-btn', function() { center.triggerLocate('#config'); }));
			snRow.appendChild(mkBtn(doc, '黑白名单（#wan）', 'fss4-net-btn', function() { center.triggerLocate('#wan'); }));
			snBox.appendChild(snRow);
			qsCard.appendChild(snBox);
		}
		wrap.appendChild(qsCard);

		// 3. Traffic Ingress & Mode Preview
		var ingCard = mkEl(doc, 'div', 'fss4-net-card');
		ingCard.appendChild(mkEl(doc, 'h4', 'fss4-net-subheading', '流量入口与模式摘要'));
		var ctrlRow = mkEl(doc, 'div', 'fss4-net-row-actions');

		var modeLbl = mkEl(doc, 'label', 'fss4-net-label', '主模式预览：');
		var modeSel = doc.createElement('select');
		modeSel.setAttribute('id', prefix + '-main-mode');
		modeSel.setAttribute('data-fss4-net-field', 'ss_basic_mode');
		['7', '2', '1', '3', '5', '6'].forEach(function(mv) {
			var opt = doc.createElement('option');
			opt.value = mv;
			opt.textContent = MAIN_MODE_LABELS[mv] + ' (' + mv + ')';
			modeSel.appendChild(opt);
		});
		modeSel.value = String(vm.ingress.mainMode.draft);
		modeSel.addEventListener('change', function() { center.setDraftMainMode(modeSel.value); });
		modeLbl.appendChild(modeSel);
		ctrlRow.appendChild(modeLbl);

		var ingLbl = mkEl(doc, 'label', 'fss4-net-label', '分流入口策略（ss_basic_shunt_ingress_mode）：');
		var ingSel = doc.createElement('select');
		ingSel.setAttribute('id', prefix + '-shunt-ingress');
		ingSel.setAttribute('data-fss4-net-field', 'ss_basic_shunt_ingress_mode');
		['2', '5'].forEach(function(iv) {
			var opt = doc.createElement('option');
			opt.value = iv;
			opt.textContent = SHUNT_INGRESS_MODES[iv].label;
			ingSel.appendChild(opt);
		});
		ingSel.value = vm.ingress.shuntIngress.draft;
		ingSel.addEventListener('change', function() { center.setDraftShuntIngressMode(ingSel.value); });
		ingLbl.appendChild(ingSel);
		ctrlRow.appendChild(ingLbl);
		ingCard.appendChild(ctrlRow);

		ingCard.appendChild(mkEl(doc, 'div', 'fss4-net-line', vm.ingress.shuntIngress.preservedNote));
		ingCard.appendChild(mkEl(doc, 'div', 'fss4-net-line', '当前入口策略（已保存 / 草稿 / 已加载）：' + vm.ingress.shuntIngress.savedMeta.label + ' / ' + vm.ingress.shuntIngress.draftMeta.label + ' / ' + (vm.ingress.shuntIngress.loadedMeta ? vm.ingress.shuntIngress.loadedMeta.label : '未核验（prediction_only）')));
		vm.ingress.scopeFactors.forEach(function(sf) {
			var fLine = mkEl(doc, 'div', 'fss4-net-line', sf.title + '：' + sf.summary);
			fLine.appendChild(mkBtn(doc, '定位 ' + sf.locateHash, 'fss4-net-btn', function() { center.triggerLocate(sf.locateHash); }, {'data-fss4-net-action': 'locate-' + sf.key}));
			ingCard.appendChild(fLine);
		});
		wrap.appendChild(ingCard);

		// 4. Dual-DNS Status, A/AAAA Trace & Conflicts (#102 / #108)
		var dnsCard = mkEl(doc, 'div', 'fss4-net-card');
		dnsCard.setAttribute('data-fss4-net-section', 'dual-dns');
		dnsCard.appendChild(mkEl(doc, 'h4', 'fss4-net-subheading', '双 DNS 方案、A/AAAA 规则与冲突检查（ChinaDNS-NG / SmartDNS）'));
		dnsCard.appendChild(mkEl(doc, 'div', 'fss4-net-line',
			'当前主方案：' + vm.dualDns.draft.label + '（已保存：' + vm.dualDns.saved.label + ' ｜ 已加载：' + (vm.dualDns.loaded ? vm.dualDns.loaded.label : '未核验（prediction_only）') + ' ｜ DNS 重定向：' + (vm.dualDns.dnsHijack ? '开' : '关') + '）'));
		dnsCard.appendChild(mkEl(doc, 'div', 'fss4-net-line',
			'已编译 DNS 域名规则 — IPv4（dns4）：' + (vm.dualDns.dns4.length ? vm.dualDns.dns4.join(', ') : '无') + ' ｜ IPv6（dns6）：' + (vm.dualDns.dns6.length ? vm.dualDns.dns6.join(', ') : '无')));
		if (vm.dualDns.policyConflicts.length > 0) {
			dnsCard.appendChild(mkEl(doc, 'div', 'fss4-net-line fss4-net-warn',
				'DNS 策略冲突（DNS_POLICY_CONFLICT，' + String(vm.dualDns.policyConflicts.length) + ' 项）：' + vm.dualDns.policyConflicts.map(function(c) { return c.path; }).join(', ')));
		}
		if (vm.dualDns.listConflicts.length > 0) {
			dnsCard.appendChild(mkEl(doc, 'div', 'fss4-net-line fss4-net-warn',
				'名单冲突（LIST_CONFLICT，' + String(vm.dualDns.listConflicts.length) + ' 项）：' + vm.dualDns.listConflicts.map(function(c) { return c.path; }).join(', ')));
		}
		if (!vm.dualDns.hasConflicts) {
			dnsCard.appendChild(mkEl(doc, 'div', 'fss4-net-line', '当前未检测到 DNS_POLICY_CONFLICT 或 LIST_CONFLICT。'));
		}
		if (vm.dnsExecObservation) {
			var obs = vm.dnsExecObservation;
			var obsBox = mkEl(doc, 'div', 'fss4-net-subrow');
			obsBox.setAttribute('data-fss4-net-section', 'dns-exec-observation');
			if (!obs.available) {
				obsBox.appendChild(mkEl(doc, 'div', 'fss4-net-line',
					'DNS 执行观测（#125）：未加载 Fss4DnsExec，当前保持只读降级（unknown，不发送外部探测）。'));
			} else {
				obsBox.appendChild(mkEl(doc, 'div', 'fss4-net-line',
					'DNS 执行观测（#125）— 期望：' + strVal(obs.expected && obs.expected.planName, 'unknown') +
					' ｜ 已运行：' + strVal(obs.running && obs.running.planName, '未核验') +
					'（状态：' + strVal(obs.running && obs.running.state, 'unknown') + '，证据：' + strVal(obs.evidenceLevel, 'unknown') + '）'));
				obsBox.appendChild(mkEl(doc, 'div', 'fss4-net-line',
					'双协议监听：UDP=' + strVal(obs.listeners && obs.listeners.udp && obs.listeners.udp.status, 'unknown') +
					' ｜ TCP=' + strVal(obs.listeners && obs.listeners.tcp && obs.listeners.tcp.status, 'unknown') +
					' ｜ 资源摘要：期望=' + strVal(obs.resourceDigest && obs.resourceDigest.expected, '-') +
					' / 运行=' + strVal(obs.resourceDigest && obs.resourceDigest.running, '未核验')));
				obsBox.appendChild(mkEl(doc, 'div', 'fss4-net-line',
					'来源冲突数：' + String((obs.sourceConflicts || []).length) +
					((obs.sourceConflicts && obs.sourceConflicts.length > 0)
						? ('（' + obs.sourceConflicts.map(function(c) { return c.domain + '[' + (c.sources || []).join(',') + ']'; }).join('；') + '）')
						: '') +
					' ｜ 上次失败：' + (obs.lastFailure ? (obs.lastFailure.code + '@' + obs.lastFailure.path) : '无') +
					' ｜ 下次重试：' + (obs.nextRetryAt && obs.nextRetryAt.scheduled ? (String(obs.nextRetryAt.delaySec) + 's') : (obs.nextRetryAt && obs.nextRetryAt.exhausted ? '已达上限' : '无'))));
			}
			dnsCard.appendChild(obsBox);
		}
		var dnsAct = mkEl(doc, 'div', 'fss4-net-row-actions');
		dnsAct.appendChild(mkBtn(doc, 'DNS 方案（#dns）', 'fss4-net-btn', function() { center.triggerLocate('#dns'); }));
		dnsAct.appendChild(mkBtn(doc, vm.dualDns.smartDnsActive ? 'SmartDNS（#smart）' : 'ChinaDNS（#china）', 'fss4-net-btn', function() { center.triggerLocate(vm.dualDns.locateHash); }));
		dnsCard.appendChild(dnsAct);
		wrap.appendChild(dnsCard);

		// 5. 3-Row IPv6 / DNS Separation Card
		var v6Card = mkEl(doc, 'div', 'fss4-net-card');
		v6Card.setAttribute('data-fss4-net-section', 'ipv6-dns-3rows');
		v6Card.appendChild(mkEl(doc, 'h4', 'fss4-net-subheading', 'IPv6 与 DNS 三层独立状态（严禁混为一谈）'));
		vm.ipv6DnsRows.forEach(function(row) {
			var rEl = mkEl(doc, 'div', 'fss4-net-subrow');
			rEl.setAttribute('data-fss4-net-ipv6-row', row.key);
			rEl.appendChild(mkEl(doc, 'div', 'fss4-net-line', row.title + ' — 状态：' + row.status + '（证据：' + row.evidenceStatus + '）'));
			rEl.appendChild(mkEl(doc, 'div', 'fss4-net-line', row.summary));
			rEl.appendChild(mkBtn(doc, '前往 ' + row.locateHash, 'fss4-net-btn', function() { center.triggerLocate(row.locateHash, {field: row.locateField}); }));
			v6Card.appendChild(rEl);
		});
		wrap.appendChild(v6Card);

		// 6. Device & Default ACL Scope Summary + Compiled Route Order & statusProbe Isolation
		var devCard = mkEl(doc, 'div', 'fss4-net-card');
		devCard.setAttribute('data-fss4-net-section', 'device-summary');
		devCard.appendChild(mkEl(doc, 'h4', 'fss4-net-subheading', '设备范围汇总（优先级、绑定依据、显式设备行 + 其他默认设备）'));
		if (vm.routeOrder) {
			devCard.appendChild(mkEl(doc, 'div', 'fss4-net-line',
				'统一判定表规则顺序 — IPv4（order4）：' + (vm.routeOrder.order4.length ? vm.routeOrder.order4.join(' → ') : '无') + ' ｜ IPv6（order6）：' + (vm.routeOrder.order6.length ? vm.routeOrder.order6.join(' → ') : '无')));
			devCard.appendChild(mkEl(doc, 'div', 'fss4-net-line', vm.routeOrder.statusProbeIsolated.note));
		}
		if (vm.devices.length === 0) {
			devCard.appendChild(mkEl(doc, 'div', 'fss4-net-line', vm.dependencyMissing ? '依赖缺失，未渲染降级设备估算。' : '当前暂无已加载设备条目。'));
		}
		vm.devices.forEach(function(dev) {
			var dBox = mkEl(doc, 'div', 'fss4-net-subrow');
			dBox.setAttribute('data-fss4-net-device', dev.id);
			dBox.appendChild(mkEl(doc, 'div', 'fss4-net-line',
				'优先级 #' + String(dev.priority) + ' · ' + dev.name + ' [' + dev.matchDisplay + '] — 跟随来源：' + dev.followSourceLabel));
			dBox.appendChild(mkEl(doc, 'div', 'fss4-net-line',
				'绑定依据：' + dev.bindingBasis));
			dBox.appendChild(mkEl(doc, 'div', 'fss4-net-line',
				'IPv4：' + (dev.ipv4.applicable ? (dev.ipv4.modeLabel + ' / 端口 ' + strVal(dev.ipv4.ports) + ' / UDP ' + (dev.ipv4.udp ? '开' : '关') + ' / 屏蔽QUIC ' + (dev.ipv4.blockQuic ? '开' : '关')) : ('未生效：' + strVal(dev.ipv4.notEnteredReason || dev.ipv4.reason)))));
			dBox.appendChild(mkEl(doc, 'div', 'fss4-net-line',
				'IPv6：' + (dev.ipv6.applicable ? (dev.ipv6.modeLabel + ' / 端口 ' + strVal(dev.ipv6.ports) + ' / UDP ' + (dev.ipv6.udp ? '开' : '关') + ' / 屏蔽QUIC ' + (dev.ipv6.blockQuic ? '开' : '关')) : ('未由本行覆盖：' + strVal(dev.ipv6.notEnteredReason || dev.ipv6.reason))) + ' — ' + dev.ipv6.fallbackNote));
			dBox.appendChild(mkEl(doc, 'div', 'fss4-net-line',
				'固件/协议能力：UDP=' + (dev.firmwareCapability.udpCapable ? '支持' : '不支持') + '（AnyTLS UDP=' + dev.firmwareCapability.anytlsUdp + '，' + dev.firmwareCapability.edition.toUpperCase() + '）'));
			var actRow = mkEl(doc, 'div', 'fss4-net-row-actions');
			actRow.appendChild(mkBtn(doc, '定位 ACL 行（#acl）', 'fss4-net-btn', function() {
				center.triggerLocate(dev.aclLocate.hash, dev.aclLocate.params);
			}, {'data-fss4-net-action': 'locate-acl', 'data-fss4-net-row': dev.id}));
			actRow.appendChild(mkBtn(doc, '带入路径诊断（#diag）', 'fss4-net-btn', function() {
				center.triggerDiagHandoff(dev);
			}, {'data-fss4-net-action': 'handoff-diag', 'data-fss4-net-row': dev.id}));
			dBox.appendChild(actRow);
			devCard.appendChild(dBox);
		});
		if (vm.lastDiagHandoff) {
			devCard.appendChild(mkEl(doc, 'div', 'fss4-net-line',
				'已生成 #91 诊断交接载荷：device=' + vm.lastDiagHandoff.payload.device.id + ' name=' + vm.lastDiagHandoff.payload.device.name + ' family=' + vm.lastDiagHandoff.payload.family + ' target=' + strVal(vm.lastDiagHandoff.payload.target.domain || vm.lastDiagHandoff.payload.target.address || '')));
		}
		if (vm.lastAclTransitionPreview) {
			var tp = vm.lastAclTransitionPreview;
			devCard.appendChild(mkEl(doc, 'div', 'fss4-net-line fss4-net-warn',
				tp.ok
					? ('ACL 例外边界预览（' + tp.transitionKind + '）：其他设备模式 ' + String(tp.otherDeviceBeforeMode) + ' → ' + String(tp.otherDeviceAfterMode) + '，需确认=' + String(tp.confirmRequired) + '，原因=' + tp.reason + '（writes=0）')
					: ('ACL 例外边界预览阻断（Fail-Closed）：原因=' + strVal(tp.reason) + '，需确认=' + String(tp.confirmRequired) + '（writes=0）')));
		}
		wrap.appendChild(devCard);

		// 7. Rule-level REJECT vs Global Blocking Separation
		var rejCard = mkEl(doc, 'div', 'fss4-net-card');
		rejCard.setAttribute('data-fss4-net-section', 'reject-separation');
		rejCard.appendChild(mkEl(doc, 'h4', 'fss4-net-subheading', '规则级 REJECT 与全局拦截分离'));
		rejCard.appendChild(mkEl(doc, 'div', 'fss4-net-line', vm.ingress.rejectSeparationNote));
		rejCard.appendChild(mkEl(doc, 'div', 'fss4-net-line', '规则级 REJECT 条目数：' + String(vm.ingress.ruleRejectSummary.length) + (vm.ingress.ruleRejectSummary.length ? ('（' + vm.ingress.ruleRejectSummary.map(function(x) { return x.ruleId + (x.remark ? (':' + x.remark) : ''); }).join(', ') + '）') : '（无）')));
		rejCard.appendChild(mkEl(doc, 'div', 'fss4-net-line', '全局过滤/拦截项数：' + String(vm.ingress.globalBlockingSummary.length) + (vm.ingress.globalBlockingSummary.length ? ('（' + vm.ingress.globalBlockingSummary.map(function(x) { return x.label; }).join('；') + '）') : '（无）')));
		wrap.appendChild(rejCard);

		// 8. Probe Outcome Verification (never confuse not_entered with fallback; includes skipped & A/AAAA)
		if (vm.lastProbeResults && vm.lastProbeResults.length > 0) {
			var prCard = mkEl(doc, 'div', 'fss4-net-card');
			prCard.setAttribute('data-fss4-net-section', 'probe-results');
			prCard.appendChild(mkEl(doc, 'h4', 'fss4-net-subheading', '入口与规则判定结果（严格区分未进入与未命中兜底）'));
			vm.lastProbeResults.forEach(function(pr) {
				prCard.appendChild(mkEl(doc, 'div', 'fss4-net-line',
					pr.probeId + ' [IPv' + pr.family + ' ' + pr.transport.toUpperCase() + ':' + String(pr.port) + '] → ' + pr.classified.outcomeCode + '：' + pr.classified.label + ' ｜ ' + pr.classified.skippedSummary + (pr.classified.dnsA ? (' ｜ DNS A=' + pr.classified.dnsA + ' AAAA=' + strVal(pr.classified.dnsAAAA)) : '') + '（下一步：' + pr.classified.nextStep.label + '）'));
			});
			wrap.appendChild(prCard);
		}

		clearChildren(rootEl);
		rootEl.appendChild(wrap);
	}

	function renderRtcView(doc, rootEl, center, prefix) {
		var vm = center.getViewModel('rtc');
		var w = vm.webrtc;
		var wrap = mkEl(doc, 'div', 'fss4-net-view fss4-net-rtc-view');

		// 1. Header & Evidence Banner
		var headCard = mkEl(doc, 'div', 'fss4-net-card');
		headCard.appendChild(mkEl(doc, 'h3', 'fss4-net-heading', 'WebRTC 防泄漏与稳定身份绑定（#rtc）'));
		headCard.appendChild(mkEl(doc, 'div', 'fss4-net-line', '证据层级：' + w.evidenceLabel + '（状态：' + w.evidenceStatus + ' / ' + w.verificationState + '）'));
		headCard.appendChild(mkEl(doc, 'div', 'fss4-net-line', '已保存（saved）：' + w.saved.ss_basic_block_webrtc + '/' + w.saved.ss_basic_block_webrtc_action + '/node=' + w.saved.nodeLabel + ' ｜ 草稿（draft）：' + w.draft.ss_basic_block_webrtc + '/' + w.draft.ss_basic_block_webrtc_action + '/node=' + w.draft.nodeLabel + ' ｜ 已加载（loaded）：' + (w.loaded ? (w.loaded.ss_basic_block_webrtc + '/' + w.loaded.ss_basic_block_webrtc_action) : '未核验（prediction_only）')));
		wrap.appendChild(headCard);

		// 2. Call Impact Warning + 5 Preserved 3.6.10 Controls
		var ctlCard = mkEl(doc, 'div', 'fss4-net-card');
		ctlCard.appendChild(mkEl(doc, 'h4', 'fss4-net-subheading', 'WebRTC 控制项（完整保留 5 项 3.6.10 原键与隐藏值）'));
		var warnBox = mkEl(doc, 'div', 'fss4-net-line fss4-net-warn', '通话影响提示：' + w.callImpactWarning);
		warnBox.setAttribute('data-fss4-net-notice', 'webrtc-call-impact');
		ctlCard.appendChild(warnBox);

		// Master switch
		var enRow = mkEl(doc, 'div', 'fss4-net-line');
		var enChk = doc.createElement('input');
		enChk.type = 'checkbox';
		enChk.setAttribute('id', prefix + '-webrtc-enable');
		enChk.setAttribute('data-fss4-net-field', 'ss_basic_block_webrtc');
		enChk.checked = w.enabled;
		enChk.addEventListener('change', function() { center.setDraftWebrtc({ss_basic_block_webrtc: enChk.checked ? '1' : '0'}); });
		enRow.appendChild(enChk);
		enRow.appendChild(mkEl(doc, 'span', '', ' 开启 WebRTC 防泄漏（ss_basic_block_webrtc）'));
		ctlCard.appendChild(enRow);

		// Sub-controls wrapper (hidden when master switch disabled without clearing stored values!)
		var subWrap = mkEl(doc, 'div', 'fss4-net-webrtc-sub');
		subWrap.style.display = w.controlsVisible.action ? 'block' : 'none';

		// Action select
		var actRow = mkEl(doc, 'div', 'fss4-net-line');
		actRow.appendChild(mkEl(doc, 'span', '', '处理行为（ss_basic_block_webrtc_action）：'));
		var actSel = doc.createElement('select');
		actSel.setAttribute('id', prefix + '-webrtc-action');
		actSel.setAttribute('data-fss4-net-field', 'ss_basic_block_webrtc_action');
		[
			['reject', '直接拦截（block/reject — 可能影响语音/视频通话）'],
			['proxy', '通过节点转发（forward/proxy — 保持语音/视频可用）']
		].forEach(function(pair) {
			var o = doc.createElement('option');
			o.value = pair[0];
			o.textContent = pair[1];
			actSel.appendChild(o);
		});
		actSel.value = w.draft.ss_basic_block_webrtc_action;
		actSel.addEventListener('change', function() { center.setDraftWebrtc({ss_basic_block_webrtc_action: actSel.value}); });
		actRow.appendChild(actSel);
		subWrap.appendChild(actRow);

		// Forward node picker row (hidden when action=reject without clearing stored node value!)
		var nodeRow = mkEl(doc, 'div', 'fss4-net-line fss4-net-webrtc-node-row');
		nodeRow.setAttribute('data-fss4-net-row', 'webrtc-node-picker');
		nodeRow.style.display = w.controlsVisible.node ? 'block' : 'none';
		nodeRow.appendChild(mkEl(doc, 'span', '', 'WebRTC 转发节点（ss_basic_block_webrtc_node）：'));
		var nodeSel = doc.createElement('select');
		nodeSel.setAttribute('id', prefix + '-webrtc-node');
		nodeSel.setAttribute('data-fss4-net-field', 'ss_basic_block_webrtc_node');
		w.nodeOptions.forEach(function(optItem) {
			var o = doc.createElement('option');
			o.value = optItem.value;
			o.textContent = optItem.label;
			nodeSel.appendChild(o);
		});
		var selection = w.binding.mode === 'follow' ? '' : (w.binding.resolvedLocator !== null ? String(w.binding.resolvedLocator) : 'unresolved');
		if (selection === 'unresolved') {
			var preservedOpt = doc.createElement('option');
			preservedOpt.value = selection;
			preservedOpt.disabled = true;
			preservedOpt.textContent = '固定节点待修复（' + w.draft.nodeLabel + '）';
			nodeSel.appendChild(preservedOpt);
		}
		nodeSel.value = selection;
		nodeSel.addEventListener('change', function() {
			if (nodeSel.value !== 'unresolved') center.setDraftWebrtc({ss_basic_block_webrtc_node: nodeSel.value});
		});
		nodeRow.appendChild(nodeSel);
		subWrap.appendChild(nodeRow);

		if (w.hiddenPreserved.nodeValuePreserved) {
			subWrap.appendChild(mkEl(doc, 'div', 'fss4-net-line',
				'隐藏项已保留：原转发节点值 #' + w.hiddenPreserved.preservedNodeValue + '（未因切换为直接拦截而清空）。'));
		}

		// Ports select
		var portRow = mkEl(doc, 'div', 'fss4-net-line');
		portRow.appendChild(mkEl(doc, 'span', '', '端口范围（ss_basic_block_webrtc_ports）：'));
		var portSel = doc.createElement('select');
		portSel.setAttribute('id', prefix + '-webrtc-ports');
		portSel.setAttribute('data-fss4-net-field', 'ss_basic_block_webrtc_ports');
		[
			['common', '常见端口（3478–3481, 5349, 19302–19309）'],
			['all', '所有端口（明确保留 DNS 53 / DHCP 67–68 / DHCPv6 546–547 / NTP 123）']
		].forEach(function(pair) {
			var o = doc.createElement('option');
			o.value = pair[0];
			o.textContent = pair[1];
			portSel.appendChild(o);
		});
		portSel.value = w.draft.ss_basic_block_webrtc_ports;
		portSel.addEventListener('change', function() { center.setDraftWebrtc({ss_basic_block_webrtc_ports: portSel.value}); });
		portRow.appendChild(portSel);
		subWrap.appendChild(portRow);
		subWrap.appendChild(mkEl(doc, 'div', 'fss4-net-line',
			'端口说明：' + w.ports.label + '；基础网络放行项：' + w.ports.preservedServices.join(' / ')));

		// IPv6 toggle
		var v6Row = mkEl(doc, 'div', 'fss4-net-line');
		var v6Chk = doc.createElement('input');
		v6Chk.type = 'checkbox';
		v6Chk.setAttribute('id', prefix + '-webrtc-ipv6');
		v6Chk.setAttribute('data-fss4-net-field', 'ss_basic_block_webrtc_ipv6');
		v6Chk.checked = w.ipv6.enabled;
		v6Chk.addEventListener('change', function() { center.setDraftWebrtc({ss_basic_block_webrtc_ipv6: v6Chk.checked ? '1' : '0'}); });
		v6Row.appendChild(v6Chk);
		v6Row.appendChild(mkEl(doc, 'span', '', ' 同时处理 IPv6 WebRTC（ss_basic_block_webrtc_ipv6）'));
		subWrap.appendChild(v6Row);
		subWrap.appendChild(mkEl(doc, 'div', 'fss4-net-line', w.ipv6.note));

		ctlCard.appendChild(subWrap);
		if (!w.enabled && w.hiddenPreserved.preservedNodeValue) {
			ctlCard.appendChild(mkEl(doc, 'div', 'fss4-net-line',
				'总开关关闭时子配置原样保留：行为=' + w.hiddenPreserved.preservedSubValues.ss_basic_block_webrtc_action + '，节点=#' + w.hiddenPreserved.preservedNodeValue + '。'));
		}
		wrap.appendChild(ctlCard);

		// 3. Stable Identity Binding & S106-18 Zero Silent Conversion Card
		var bindCard = mkEl(doc, 'div', 'fss4-net-card');
		bindCard.setAttribute('data-fss4-net-section', 'webrtc-binding');
		bindCard.appendChild(mkEl(doc, 'h4', 'fss4-net-subheading', '稳定身份绑定与引用守卫（#106 / #89）'));
		bindCard.appendChild(mkEl(doc, 'div', 'fss4-net-line',
			'绑定类型：' + w.binding.mode + ' ｜ 健康状态：' + w.binding.status + (w.binding.reasonCode ? ('（' + w.binding.reasonCode + '）') : '') + ' ｜ 自动回退系统节点次数：' + String(w.binding.autoFallbackToSystemCount)));
		bindCard.appendChild(mkEl(doc, 'div', 'fss4-net-line', w.binding.summary));
		if (w.binding.repairRequired) {
			bindCard.appendChild(mkEl(doc, 'div', 'fss4-net-line fss4-net-warn',
				'保持旧路径/受保护分支（严禁静默改为跟随系统节点）；请执行 #89 引用修复（可选：' + (w.binding.refsPlan && w.binding.refsPlan.repairOptions ? w.binding.refsPlan.repairOptions.join(' / ') : 'replace / pause / retain') + '）。'));
			if (w.binding.refsPlan && w.binding.refsPlan.reconcileRequired) {
				bindCard.appendChild(mkEl(doc, 'div', 'fss4-net-line', '已加载运行证据未知（unknown），正式变更前须先执行对账。'));
			}
			bindCard.appendChild(mkBtn(doc, '前往节点库修复引用（#nodes）', 'fss4-net-btn', function() { center.triggerLocate('#nodes'); }));
		}
		if (w.firmwareCapability.fallbackWarning) {
			bindCard.appendChild(mkEl(doc, 'div', 'fss4-net-line fss4-net-warn', w.firmwareCapability.fallbackWarning));
		}
		wrap.appendChild(bindCard);

		clearChildren(rootEl);
		rootEl.appendChild(wrap);
	}

	function mountNetwork(target, opts) {
		opts = isObj(opts) ? opts : {};
		var doc = opts.document || (typeof document !== 'undefined' ? document : null);
		if (!doc) throw new Error('mountNetwork requires document');
		var el = typeof target === 'string' ? doc.getElementById(target) : target;
		if (!el) throw new Error('mountNetwork target element not found');
		var route = opts.route === 'rtc' ? 'rtc' : 'devices';
		var center = opts.center || createNetworkCenter(opts.centerOptions || opts);
		mountIdCounter += 1;
		var prefix = 'fss4-net-m' + String(mountIdCounter) + '-' + route;
		var mounted = true;

		function render() {
			if (!mounted) return;
			if (route === 'rtc') renderRtcView(doc, el, center, prefix);
			else renderDevicesView(doc, el, center, prefix);
		}
		var unsub = center.subscribe(render);
		render();

		return {
			route: route,
			element: el,
			center: center,
			render: render,
			show: function() {
				if (el.style) el.style.display = 'block';
				render();
			},
			hide: function() {
				if (el.style) el.style.display = 'none';
			},
			unmount: function() {
				mounted = false;
				unsub();
				clearChildren(el);
			}
		};
	}

	function mountNetworkRoutes(opts) {
		opts = isObj(opts) ? opts : {};
		var doc = opts.document || (typeof document !== 'undefined' ? document : null);
		if (!doc) throw new Error('mountNetworkRoutes requires document');
		var center = opts.center || createNetworkCenter(opts.centerOptions || opts);
		var devEl = doc.getElementById(opts.devicesId || 'fss4-net-devices');
		var rtcEl = doc.getElementById(opts.rtcId || 'fss4-net-rtc');
		var devHandle = devEl ? mountNetwork(devEl, {document: doc, center: center, route: 'devices'}) : null;
		var rtcHandle = rtcEl ? mountNetwork(rtcEl, {document: doc, center: center, route: 'rtc'}) : null;
		function show(route) {
			var r = String(route || '').replace(/^#/, '') === 'rtc' ? 'rtc' : 'devices';
			if (devHandle) { if (r === 'devices') devHandle.show(); else devHandle.hide(); }
			if (rtcHandle) { if (r === 'rtc') rtcHandle.show(); else rtcHandle.hide(); }
			return r === 'rtc' ? rtcHandle : devHandle;
		}
		return {
			center: center,
			devices: devHandle,
			rtc: rtcHandle,
			show: show
		};
	}

	return {
		ROUTES: ROUTES.slice(),
		ACL_FIELDS: ACL_FIELDS.slice(),
		ACL_MATCH_MODES: ACL_MATCH_MODES.slice(),
		WEBRTC_KEYS: WEBRTC_KEYS.slice(),
		WEBRTC_COMMON_PORTS: WEBRTC_COMMON_PORTS,
		WEBRTC_ALL_PRESERVED_SERVICES: deepClone(WEBRTC_ALL_PRESERVED_SERVICES),
		WEBRTC_CALL_IMPACT_WARNING: WEBRTC_CALL_IMPACT_WARNING,
		MAIN_MODE_LABELS: deepClone(MAIN_MODE_LABELS),
		SHUNT_INGRESS_MODES: deepClone(SHUNT_INGRESS_MODES),
		DNS_PLAN_LABELS: deepClone(DNS_PLAN_LABELS),
		IPV6_OUTBOUND_LABELS: deepClone(IPV6_OUTBOUND_LABELS),
		IPV6_PRIORITY_LABELS: deepClone(IPV6_PRIORITY_LABELS),
		PROTOCOL_NAMES: deepClone(PROTOCOL_NAMES),
		collectSecretsFromKv: collectSecretsFromKv,
		redactText: redactText,
		normalizeMainMode: normalizeMainMode,
		normalizeShuntIngressMode: normalizeShuntIngressMode,
		normalizeWebrtcAction: normalizeWebrtcAction,
		normalizeWebrtcPorts: normalizeWebrtcPorts,
		capabilityForProtocol: capabilityForProtocol,
		detectStorageSchema: detectStorageSchema,
		extractNodesFromKv: extractNodesFromKv,
		sanitizeNodeSummary: sanitizeNodeSummary,
		extractAclRowsAndDefaults: extractAclRowsAndDefaults,
		extractShuntRules: extractShuntRules,
		deriveEffectiveCapabilities: deriveEffectiveCapabilities,
		buildAclRequestData: buildAclRequestData,
		buildRefsArrayForSnapshot: buildRefsArrayForSnapshot,
		buildRoutesSnapshot: buildRoutesSnapshot,
		buildRoutesCompileRequestData: buildRoutesCompileRequestData,
		buildDiagHandoff: buildDiagHandoff,
		classifyTraceOutcome: classifyTraceOutcome,
		buildDualDnsSummary: buildDualDnsSummary,
		buildIpv6DnsThreeRows: buildIpv6DnsThreeRows,
		buildRuleRejectVsGlobalBlock: buildRuleRejectVsGlobalBlock,
		buildQuickSettings: buildQuickSettings,
		buildIngressSummary: buildIngressSummary,
		buildEgressProfileSummary: buildEgressProfileSummary,
		evaluateDeviceMatrix: evaluateDeviceMatrix,
		previewAclExceptionTransition: previewAclExceptionTransition,
		evaluateWebrtcState: evaluateWebrtcState,
		simulateSystemNodeSwitch: simulateSystemNodeSwitch,
		createSampleFixtures: createSampleFixtures,
		createNetworkCenter: createNetworkCenter,
		mountNetwork: mountNetwork,
		mountNetworkRoutes: mountNetworkRoutes
	};
}));
