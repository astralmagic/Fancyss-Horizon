/* Fancyss Horizon 4.0 access-control default scope, device exceptions and UDP/QUIC editor (Issue #100).
 * Pure ES5 UMD module: window.Fss4AclEditor / module.exports.
 * Strictly read-only / in-memory draft & preview editor:
 * - Delegates all normalization, IPv4/IPv6/DNS-hijack/EXT derivation, and Decision F 0->1 / 1->0
 *   scope-expansion previews directly to #108 Fss4Acl (failing closed with DEPENDENCY_MISSING if absent).
 * - Preserves exact 3.6.10 DBus keys: ss_acl_default_ports (plural) vs ss_acl_port_N (singular),
 *   device modes strictly 0/1/2/3/5/7 (never writes follow to device rows), legacy empty ss_acl_match_N
 *   preserved read-only without silent backfill, mac allows empty IP, ip clears MAC on commit,
 *   ip_mac rejects CIDR and requires valid MAC, unknown match values stay pending_repair (zero wildcards).
 * - DOM createElement/textContent only (zero raw HTML injection, zero inline event handlers, zero web storage, zero writes).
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
		root.Fss4AclEditor = factory(
			root,
			root.Fss4Txn || null,
			root.Fss4Acl || null,
			root.Fss4Routes || null,
			root.Fss4Refs || null
		);
	}
}(typeof globalThis !== 'undefined' ? globalThis : (typeof window !== 'undefined' ? window : this), function(root, DefaultTxn, DefaultAcl, DefaultRoutes, DefaultRefs) {
	'use strict';

	var ROUTES = ['acl'];
	var ACL_FIELDS = ['match', 'ip', 'mac', 'name', 'mode', 'port', 'udp', 'quic'];
	var MATCH_MODES = ['', 'mac', 'ip', 'ip_mac'];
	var VALID_DEVICE_MODES = ['0', '1', '2', '3', '5', '7'];
	var PORT_PRESETS = ['80,443', '22,80,443', '22,80,443,8080,8443', 'all'];
	var DEFAULT_EPOCH = {
		bootId: 'B1',
		wanEpoch: 1,
		runEpoch: 1,
		savedRevision: 1,
		loadedRevision: null,
		resourceDigest: 'rules1',
		capabilityDigest: 'cap1'
	};
	var MAIN_MODE_LABELS = {
		'0': '不通过代理',
		'1': 'gfw黑名单模式',
		'2': '大陆白名单模式',
		'3': '游戏模式',
		'5': '全局代理模式',
		'6': '回国模式',
		'7': 'xray分流模式'
	};
	var MATCH_MODE_LABELS = {
		'': '自动（旧空值兼容）',
		'mac': '仅 MAC',
		'ip': '仅 IP/CIDR',
		'ip_mac': '单 IPv4 + MAC'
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
	var QUIC_DISABLE_PROMPTS = {
		udpOff: '不代理 UDP 的情况下，关闭 QUIC 屏蔽会导致访问 HTTP/3 网站走直连，可能导致 ChatGPT、Gemini 等网站检测到国内 IP 而不可用。请确认是否关闭 QUIC 屏蔽？（取消将恢复屏蔽 QUIC）',
		udpOn: '已开启 UDP 代理，关闭 QUIC 屏蔽后 QUIC 流量将经代理转发，可能导致 YouTube 等视频速度变慢或卡顿。请确认是否启用 QUIC 代理？（取消将恢复屏蔽 QUIC）'
	};
	var UDP_DISABLE_QUIC_REVERT_NOTICE = '已关闭 UDP 代理：因原未屏蔽 QUIC，为防止 HTTP/3 流量绕过代理走直连，已自动恢复“屏蔽 QUIC”为开启状态。';
	var IP_MAC_TO_IP_WARNING = '由“单 IPv4 + MAC”改为“仅 IP/CIDR”后，确认提交将清空并解除 MAC 绑定（ss_acl_mac_N 置空，不自动补回 MAC），且本行不生成 MAC 专属 IPv6 规则；取消将恢复原字段。';
	var SENSITIVE_KEY_RE = /(^fss_node_\d+$|^ss_subprof_|^ss_online_links$|^ss_base64_links$|^ss_basic_.*_json$|^ss_basic_.*_pass$|^ssconf_basic_(password|naive_pass|v2ray_json|xray_json|tuic_json|naive_json|hy2_pass|hy2_obfs_pass|anytls_pass|wg_secret_key|wg_preshared_key|wg_fm_pass|masque_pass|masque_warp_privkey|l3_finalmask_json|v2ray_uuid|xray_uuid|trojan_uuid)_|^(v2ray|xray|tuic|naive|l3_finalmask)_json$|password|passwd|secret|token|cookie|authorization|uuid|publickey|privatekey|privkey|preshared|fmpass|finalmask|shortid|subscribe|sub[_-]?url|naive_pass|anytls_pass|hy2_pass|hy2_obfs_pass|wg_secret_key|wg_preshared_key|wg_fm_pass|masque_pass|masque_warp_privkey|credential|(^|[_.-])(pass|auth|private|rss|link|links|url|server|pbk|sid|psk|pwd|pw)($|[_.-]))/i;
	var NODE_JSON_KEY_RE = /(^fss_node_\d+$|^ss_subprof_|^ss_basic_.*_json$|^ssconf_basic_(?:v2ray|xray|tuic|naive|l3_finalmask)_json_\d+$|^(?:v2ray|xray|tuic|naive|l3_finalmask)_json$)/i;
	var NODE_JSON_SENSITIVE_KEY_RE = /^(?:id|uuid|password|passwd|pass|secret|secretkey|presharedkey|token|key|privatekey|privkey|publickey|shortid|address|server|url|authorization|cookie|email)$/i;
	var hasOwn = Object.prototype.hasOwnProperty;
	var mountIdCounter = 0;

	function own(o, k) {
		return o !== null && o !== undefined && hasOwn.call(o, k);
	}
	function isObj(v) {
		return v !== null && typeof v === 'object' && !Array.isArray(v);
	}
	function arrIndexOf(arr, item) {
		if (!Array.isArray(arr)) return -1;
		for (var i = 0; i < arr.length; i++) {
			if (arr[i] === item) return i;
		}
		return -1;
	}
	function arrHas(arr, item) {
		return arrIndexOf(arr, item) !== -1;
	}
	function deepClone(v) {
		var i, k, out, keys;
		if (Array.isArray(v)) {
			out = [];
			for (i = 0; i < v.length; i++) out.push(deepClone(v[i]));
			return out;
		}
		if (isObj(v)) {
			out = {};
			keys = Object.keys(v);
			for (i = 0; i < keys.length; i++) {
				k = keys[i];
				out[k] = deepClone(v[k]);
			}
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
		if (v === null || v === undefined) return dflt === undefined ? '' : String(dflt);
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
		var bytes = [], buf = 0, bits = 0, i, c, idx;
		for (i = 0; i < cleaned.length; i++) {
			c = cleaned.charAt(i);
			if (c === '=') break;
			idx = chars.indexOf(c);
			if (idx < 0) return null;
			buf = (buf << 6) | idx;
			bits += 6;
			if (bits >= 8) {
				bits -= 8;
				bytes.push((buf >> bits) & 255);
			}
		}
		var out = '', p = 0, b0, b1, b2, c1, c2, c3, cp;
		while (p < bytes.length) {
			b0 = bytes[p++];
			if (b0 < 128) { out += String.fromCharCode(b0); continue; }
			if (b0 < 224 && p < bytes.length) {
				out += String.fromCharCode(((b0 & 31) << 6) | (bytes[p++] & 63));
				continue;
			}
			if (b0 < 240 && p + 1 < bytes.length) {
				b1 = bytes[p++];
				b2 = bytes[p++];
				out += String.fromCharCode(((b0 & 15) << 12) | ((b1 & 63) << 6) | (b2 & 63));
				continue;
			}
			if (p + 2 < bytes.length) {
				c1 = bytes[p++];
				c2 = bytes[p++];
				c3 = bytes[p++];
				cp = ((b0 & 7) << 18) | ((c1 & 63) << 12) | ((c2 & 63) << 6) | (c3 & 63);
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
		function addMaybeB64(v) {
			add(v);
			if (typeof v === 'string') {
				var dec = decodeBase64Utf8(v);
				if (dec && /^[\x20-\x7e\u0080-\uffff]+$/.test(dec) && dec.length >= 3) {
					add(dec);
				}
			}
		}
		function scanVal(val, inNodeJson) {
			var i, k, keys;
			if (Array.isArray(val)) {
				for (i = 0; i < val.length; i++) scanVal(val[i], inNodeJson);
				return;
			}
			if (!isObj(val)) return;
			keys = Object.keys(val);
			for (i = 0; i < keys.length; i++) {
				k = keys[i];
				var item = val[k];
				if (typeof item === 'string') {
					if (NODE_JSON_KEY_RE.test(k)) {
						var parsed = parseJsonOrB64(item);
						if (isObj(parsed) || Array.isArray(parsed)) {
							scanVal(parsed, true);
						} else {
							addMaybeB64(item);
						}
					} else if (SENSITIVE_KEY_RE.test(k) || (inNodeJson && NODE_JSON_SENSITIVE_KEY_RE.test(k))) {
						addMaybeB64(item);
					}
				} else if (isObj(item) || Array.isArray(item)) {
					scanVal(item, inNodeJson || NODE_JSON_KEY_RE.test(k));
				}
			}
		}
		scanVal(kv || {}, false);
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
			if (Array.isArray(state.nodes)) {
				for (var ni = 0; ni < state.nodes.length; ni++) {
					pushList(collectSecretsFromKv(state.nodes[ni]));
				}
			}
			pushList(state.secrets);
		}
		pushList(extraSecrets);
		return out;
	}

	function redactText(text, secrets) {
		var s = strVal(text, '');
		if (!s) return s;
		var list = [];
		var i;
		if (Array.isArray(secrets)) {
			for (i = 0; i < secrets.length; i++) {
				if (typeof secrets[i] === 'string' && secrets[i].length >= 3) list.push(secrets[i]);
			}
		}
		if (list.length > 0) {
			list.sort(function(a, b) { return b.length - a.length; });
			var escaped = [];
			for (i = 0; i < list.length; i++) escaped.push(escapeRegExp(list[i]));
			s = s.replace(new RegExp(escaped.join('|'), 'g'), '[redacted]');
		}
		s = s.replace(/\b(?:https?|ss|ssr|vmess|vless|trojan|hy2|hysteria2|tuic|anytls|naive\+https|wg|wireguard|masque):\/\/[^\s"'<>]+/gi, '[redacted-uri]');
		s = s.replace(/\b(authorization\s*[:=]\s*(?:bearer|basic|token)\s+)[^\s"',;]+/gi, '$1[redacted]');
		s = s.replace(/\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}/gi, '$1 [redacted]');
		s = s.replace(/\b(password|passwd|pwd|token|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key)(\s*[=:]\s*)[^\s"',;&]+/gi, '$1$2[redacted]');
		s = s.replace(/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi, '[redacted-uuid]');
		return s;
	}

	function redactTree(val, secrets) {
		var i, out, keys;
		if (typeof val === 'string') return redactText(val, secrets);
		if (Array.isArray(val)) {
			out = [];
			for (i = 0; i < val.length; i++) out.push(redactTree(val[i], secrets));
			return out;
		}
		if (isObj(val)) {
			out = {};
			keys = Object.keys(val);
			for (i = 0; i < keys.length; i++) out[keys[i]] = redactTree(val[keys[i]], secrets);
			return out;
		}
		return val;
	}

	function validIpv4Host(s) {
		if (typeof s !== 'string') return false;
		var p = s.split('.');
		if (p.length !== 4) return false;
		for (var i = 0; i < 4; i++) {
			if (!/^(0|[1-9][0-9]{0,2})$/.test(p[i]) || Number(p[i]) > 255) return false;
		}
		return true;
	}

	function parseIpv4Cidr(s) {
		if (typeof s !== 'string') return null;
		var sp = s.split('/');
		if (sp.length === 1) {
			if (!validIpv4Host(sp[0])) return null;
			return {text: sp[0], ip: sp[0], cidr: false, prefix: 32};
		}
		if (sp.length === 2 && /^(0|[1-9][0-9]{0,2})$/.test(sp[1]) && Number(sp[1]) <= 32 && validIpv4Host(sp[0])) {
			return {text: s, ip: sp[0], cidr: true, prefix: Number(sp[1])};
		}
		return null;
	}

	function ipv4ToUint(s) {
		var p = s.split('.');
		return ((Number(p[0]) * 16777216) + (Number(p[1]) * 65536) + (Number(p[2]) * 256) + Number(p[3]));
	}

	function cidrRange(spec) {
		var p = parseIpv4Cidr(spec);
		if (!p) return null;
		var size = Math.pow(2, 32 - p.prefix);
		var start = Math.floor(ipv4ToUint(p.ip) / size) * size;
		return {start: start, end: start + size - 1, prefix: p.prefix, cidr: p.cidr, ip: p.ip, text: p.text};
	}

	function validMac(s) {
		return typeof s === 'string' && /^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$/.test(s);
	}

	function normMac(s) {
		return validMac(s) ? s.toLowerCase() : '';
	}

	function validPortSpec(s) {
		if (typeof s !== 'string' || s === '') return false;
		if (s === 'all') return true;
		var parts = s.split(',');
		if (!parts.length) return false;
		for (var i = 0; i < parts.length; i++) {
			if (!/^[1-9][0-9]{0,4}$/.test(parts[i]) || Number(parts[i]) > 65535) return false;
		}
		return true;
	}

	function normalizeMainMode(raw) {
		var s = trimStr(raw);
		if (/^[0123567]$/.test(s)) return Number(s);
		return 2;
	}

	function normalizeAclDefaultRawMode(raw) {
		var s = trimStr(raw);
		if (s === '0') return '0';
		if (s === 'follow' || s === '' || s === '1' || s === '2' || s === '3' || s === '5' || s === '6') return 'follow';
		return 'follow';
	}

	function isLegacyDefaultFollowProfile(defaults) {
		if (!isObj(defaults)) return false;
		return normalizeAclDefaultRawMode(defaults.mode) === 'follow' && strVal(defaults.format, '') !== '2';
	}

	function fallbackPortsForMode(modeNum) {
		if (modeNum === 0 || modeNum === 3) return 'all';
		if (modeNum === 1) return '80,443';
		return '22,80,443,8080,8443';
	}

	function getModeLabel(mode) {
		var k = strVal(mode, '');
		return own(MAIN_MODE_LABELS, k) ? MAIN_MODE_LABELS[k] : ('模式 ' + k);
	}

	function getMatchModeLabel(matchMode) {
		var k = strVal(matchMode, '');
		if (own(MATCH_MODE_LABELS, k)) return MATCH_MODE_LABELS[k];
		return '未知匹配方式（待修：' + k + '）';
	}

	/* Canonical schema detection: explicit fss_data_schema === '1' takes strict precedence! */
	function detectStorageSchema(kv, explicitSchema) {
		if (isObj(kv)) {
			var raw = trimStr(kv.fss_data_schema);
			if (raw === '1') return 1;
			if (raw === '2') return 2;
		}
		if (explicitSchema === 1 || explicitSchema === 2) return explicitSchema;
		if (isObj(kv)) {
			if (typeof kv.fss_node_order === 'string' && trimStr(kv.fss_node_order)) return 2;
			var keys = Object.keys(kv);
			for (var i = 0; i < keys.length; i++) {
				if (/^fss_node_[1-9]\d*$/.test(keys[i])) return 2;
			}
		}
		return 1;
	}

	function capabilityForProtocol(type, ssObfs, edition, anytlsUdp, useJson, refsDep) {
		var RefsMod = refsDep || DefaultRefs;
		var ed = trimStr(edition).toLowerCase() === 'lite' ? 'lite' : 'full';
		var au = (anytlsUdp === true || anytlsUdp === 1 || strVal(anytlsUdp, '') === '1') ? '1' : '0';
		if (RefsMod && typeof RefsMod.capForType === 'function') {
			return RefsMod.capForType(type, ssObfs || '0', ed, au, Boolean(useJson));
		}
		var t = (type === null || type === undefined || trimStr(type) === '') ? NaN : Number(type);
		if (!isFinite(t) || !own(PROTOCOL_NAMES, String(t))) {
			return {save: false, run: false, shunt: false, front: false, udp: false, share: false, unknown: true};
		}
		var fullOnly = t === 6 || t === 7 || t === 9;
		if (ed === 'lite' && fullOnly) {
			return {save: false, run: false, shunt: false, front: false, udp: false, share: false};
		}
		if (t === 6) return {save: true, run: true, shunt: false, front: false, udp: false, share: true};
		if (t === 9) return {save: true, run: true, shunt: false, front: false, udp: au === '1', share: true};
		if (t === 7) return {save: true, run: true, shunt: false, front: false, udp: true, share: true};
		if (t === 1) return {save: true, run: true, shunt: false, front: false, udp: true, share: true};
		if (t === 0 && strVal(ssObfs, '0') === 'tls') return {save: true, run: true, shunt: false, front: false, udp: true, share: true};
		return {save: true, run: true, shunt: true, front: true, udp: true, share: true};
	}

	function extractNodesFromKv(kv, opts) {
		opts = opts || {};
		var edition = trimStr(opts.edition || (kv && kv.ss_basic_pkg_type) || 'full').toLowerCase() === 'lite' ? 'lite' : 'full';
		var anytlsUdp = opts.anytlsUdp !== undefined ? opts.anytlsUdp : (kv ? kv.ss_basic_anytls_udp : '0');
		var refsDep = opts.refs || DefaultRefs;
		var secrets = collectAllSecrets(opts, opts.secrets);
		var rawNodes = [];
		var i, k, m;

		if (Array.isArray(opts.nodes)) {
			for (i = 0; i < opts.nodes.length; i++) {
				var rn = opts.nodes[i];
				if (!isObj(rn)) continue;
				var loc = rn.locator !== undefined && rn.locator !== null ? Number(rn.locator) : (rn._id !== undefined ? Number(rn._id) : (i + 1));
				var tNum = rn.type !== undefined && rn.type !== null && /^\d+$/.test(String(rn.type)) ? Number(rn.type) : null;
				var obfs = strVal(rn.ssObfs !== undefined ? rn.ssObfs : rn.ss_obfs, '0');
				var uJson = Boolean(rn.useJson || rn.v2ray_use_json === '1' || rn.xray_use_json === '1' || rn.use_json === '1');
				var src = strVal(rn.source || rn._profile_id || (rn._source === 'subscribe' ? 'sub' : 'local'), 'local');
				var ident = rn.identity !== undefined && rn.identity !== null ? strVal(rn.identity) : strVal(rn._identity, '');
				var uid = rn.uid ? strVal(rn.uid) : (ident ? (src + ':' + ident) : ('local:loc' + loc));
				rawNodes.push({
					locator: loc,
					uid: uid,
					identity: ident,
					source: src,
					name: redactText(strVal(rn.name, '节点 #' + loc), secrets),
					type: tNum,
					protocolName: PROTOCOL_NAMES[String(tNum)] || ('协议 #' + String(tNum)),
					ssObfs: obfs,
					useJson: uJson,
					capability: capabilityForProtocol(tNum, obfs, edition, anytlsUdp, uJson, refsDep)
				});
			}
			return rawNodes;
		}

		kv = isObj(kv) ? kv : {};
		var schema = detectStorageSchema(kv, opts.schema);
		if (schema === 2) {
			var order = [];
			if (typeof kv.fss_node_order === 'string' && trimStr(kv.fss_node_order)) {
				var parts = kv.fss_node_order.split(',');
				for (i = 0; i < parts.length; i++) {
					var p = trimStr(parts[i]);
					if (/^[1-9]\d*$/.test(p) && !arrHas(order, p)) order.push(p);
				}
			}
			var keys2 = Object.keys(kv).sort();
			for (i = 0; i < keys2.length; i++) {
				m = /^fss_node_([1-9]\d*)$/.exec(keys2[i]);
				if (m && !arrHas(order, m[1])) order.push(m[1]);
			}
			for (i = 0; i < order.length; i++) {
				var nid = order[i];
				var parsed = parseJsonOrB64(kv['fss_node_' + nid]);
				if (!isObj(parsed)) continue;
				var nloc = Number(nid);
				var rawTypeStr = parsed.type === undefined || parsed.type === null ? '' : trimStr(parsed.type);
				var ntype = rawTypeStr === '' ? 0 : (/^\d+$/.test(rawTypeStr) ? Number(rawTypeStr) : null);
				var nobfs = strVal(parsed.ss_obfs, '0');
				var njson = parsed.v2ray_use_json === '1' || parsed.xray_use_json === '1' || parsed.use_json === '1';
				var nsrc = strVal(parsed._profile_id || (parsed._source === 'subscribe' ? 'sub' : 'local'), 'local');
				var nident = strVal(parsed._identity, '');
				var nuid = nident ? (nsrc + ':' + nident) : ('local:loc' + nid);
				rawNodes.push({
					locator: nloc,
					uid: nuid,
					identity: nident,
					source: nsrc,
					name: redactText(strVal(parsed.name, '节点 #' + nid), secrets),
					type: ntype,
					protocolName: PROTOCOL_NAMES[String(ntype)] || ('协议 #' + String(ntype)),
					ssObfs: nobfs,
					useJson: njson,
					capability: capabilityForProtocol(ntype, nobfs, edition, anytlsUdp, njson, refsDep)
				});
			}
			return rawNodes;
		}

		/* Schema 1 extraction (canonical ssconf_basic__identity_N + fallback ssconf_basic_identity_N) */
		var ids = [], seenIds = Object.create(null);
		var keys1 = Object.keys(kv).sort();
		for (k = 0; k < keys1.length; k++) {
			m = /^ssconf_basic_(?:type|name|server)_([1-9]\d*)$/.exec(keys1[k]);
			if (m && !own(seenIds, m[1])) {
				seenIds[m[1]] = true;
				ids.push(Number(m[1]));
			}
		}
		ids.sort(function(a, b) { return a - b; });
		for (i = 0; i < ids.length; i++) {
			var idStr = String(ids[i]);
			var tRaw = kv['ssconf_basic_type_' + idStr];
			var tNum1 = /^\d+$/.test(String(tRaw || '')) ? Number(tRaw) : 0;
			var oRaw = strVal(kv['ssconf_basic_ss_obfs_' + idStr], '0');
			var jRaw = kv['ssconf_basic_v2ray_use_json_' + idStr] === '1' || kv['ssconf_basic_xray_use_json_' + idStr] === '1';
			var idt = own(kv, 'ssconf_basic__identity_' + idStr)
				? strVal(kv['ssconf_basic__identity_' + idStr], '')
				: strVal(kv['ssconf_basic_identity_' + idStr], '');
			var u1 = idt ? ('local:' + idt) : ('local:loc' + idStr);
			rawNodes.push({
				locator: ids[i],
				uid: u1,
				identity: idt,
				source: 'local',
				name: redactText(strVal(kv['ssconf_basic_name_' + idStr], '节点 #' + idStr), secrets),
				type: tNum1,
				protocolName: PROTOCOL_NAMES[String(tNum1)] || ('协议 #' + String(tNum1)),
				ssObfs: oRaw,
				useJson: jRaw,
				capability: capabilityForProtocol(tNum1, oRaw, edition, anytlsUdp, jRaw, refsDep)
			});
		}
		return rawNodes;
	}

	/* Strict active system node resolution: detects identity/locator mismatch & duplicate identity; NEVER falls back to nodes[0]! */
	function resolveActiveSystemNode(kv, nodes, opts) {
		opts = opts || {};
		kv = isObj(kv) ? kv : {};
		nodes = Array.isArray(nodes) ? nodes : [];
		var schema = detectStorageSchema(kv, opts.schema);
		var hasExplicitLoc = opts.systemLocator !== undefined && opts.systemLocator !== null && trimStr(opts.systemLocator) !== '';
		var hasExplicitIdent = opts.systemIdentity !== undefined && opts.systemIdentity !== null && trimStr(opts.systemIdentity) !== '';
		var uidRaw = opts.systemUid !== undefined && opts.systemUid !== null ? trimStr(opts.systemUid) : '';
		var identRaw;
		if (hasExplicitIdent) {
			identRaw = trimStr(opts.systemIdentity);
		} else if (hasExplicitLoc) {
			/* Explicit runtime locator override (e.g. setRuntimeContext({systemLocator})) ignores stale kv identity */
			identRaw = '';
		} else {
			identRaw = trimStr(kv.fss_node_current_identity || kv.fss_current_node_identity || '');
		}
		var locRaw;
		if (hasExplicitLoc) {
			locRaw = trimStr(opts.systemLocator);
		} else if (schema === 1) {
			locRaw = trimStr(kv.ssconf_basic_node || '');
		} else {
			locRaw = trimStr(kv.fss_node_current || '');
		}
		var i, matches, locNode = null;
		if (/^[1-9]\d*$/.test(locRaw)) {
			var locN = Number(locRaw);
			for (i = 0; i < nodes.length; i++) {
				if (nodes[i].locator === locN) { locNode = nodes[i]; break; }
			}
		}
		if (uidRaw) {
			matches = [];
			for (i = 0; i < nodes.length; i++) {
				if (nodes[i].uid === uidRaw) matches.push(nodes[i]);
			}
			if (matches.length > 1) return {node: null, conflict: true, reason: 'duplicate_identity'};
			if (matches.length === 0) return {node: null, conflict: Boolean(locNode), reason: locNode ? 'identity_mismatch' : 'uid_missing'};
			if (locRaw && (!locNode || locNode.locator !== matches[0].locator)) {
				return {node: null, conflict: true, reason: 'identity_mismatch'};
			}
			return {node: matches[0], conflict: false, reason: 'ok'};
		}
		if (identRaw) {
			matches = [];
			for (i = 0; i < nodes.length; i++) {
				if (nodes[i].identity === identRaw || nodes[i].uid === identRaw) matches.push(nodes[i]);
			}
			if (matches.length > 1) return {node: null, conflict: true, reason: 'duplicate_identity'};
			if (matches.length === 0) return {node: null, conflict: Boolean(locNode), reason: locNode ? 'identity_mismatch' : 'identity_missing'};
			if (locRaw && (!locNode || locNode.locator !== matches[0].locator)) {
				return {node: null, conflict: true, reason: 'identity_mismatch'};
			}
			return {node: matches[0], conflict: false, reason: 'ok'};
		}
		if (locRaw) {
			return {node: locNode, conflict: false, reason: locNode ? 'ok' : 'locator_missing'};
		}
		return {node: null, conflict: false, reason: 'unset'};
	}

	function findActiveSystemNode(kv, nodes, opts) {
		return resolveActiveSystemNode(kv, nodes, opts).node;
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
			capability: deepClone(n.capability || {})
		};
	}

	function deriveNodeCapabilities(kv, nodes, opts) {
		opts = opts || {};
		kv = isObj(kv) ? kv : {};
		var capsIn = isObj(opts.capabilities) ? opts.capabilities : {};
		var edition = trimStr(opts.edition || kv.ss_basic_pkg_type || 'full').toLowerCase() === 'lite' ? 'lite' : 'full';
		var anytlsUdp = opts.anytlsUdp !== undefined ? opts.anytlsUdp : kv.ss_basic_anytls_udp;
		var anytlsUdpStr = (anytlsUdp === true || anytlsUdp === 1 || strVal(anytlsUdp, '') === '1') ? '1' : '0';
		var secrets = collectAllSecrets(opts, opts.secrets);
		var resolved = resolveActiveSystemNode(kv, nodes, opts);
		var sysNode = resolved.node;
		var udpByNode = true;
		var udpReason = 'protocol_supported';
		var lockReason = '';

		if (resolved.conflict) {
			udpReason = resolved.reason;
		} else if (sysNode && isObj(sysNode.capability) && typeof sysNode.capability.udp === 'boolean') {
			udpByNode = sysNode.capability.udp;
			if (!udpByNode) {
				if (sysNode.capability.unknown) {
					udpReason = 'protocol_unknown';
					lockReason = '当前节点协议未知，已按 Fail-Closed 锁定关闭 UDP 并强制屏蔽 QUIC（保留原始偏好）。';
				} else if (edition === 'lite' && (sysNode.type === 6 || sysNode.type === 7 || sysNode.type === 9)) {
					udpReason = 'lite_protocol_unsupported';
					lockReason = '当前 Lite 包不支持 ' + sysNode.protocolName + '，UDP 已锁定关闭且 QUIC 锁定屏蔽（保留原始偏好）。';
				} else if (sysNode.type === 6) {
					udpReason = 'naive_no_udp';
					lockReason = '当前 NaïveProxy 节点不支持 UDP 代理，已锁定关闭 UDP 并强制屏蔽 QUIC（保留原始偏好）。';
				} else if (sysNode.type === 9) {
					udpReason = 'anytls_udp_disabled';
					lockReason = '当前 AnyTLS 节点未开启 UDP 能力（ss_basic_anytls_udp=0），已锁定关闭 UDP 并强制屏蔽 QUIC（保留原始偏好）。';
				} else {
					udpReason = 'protocol_no_udp';
					lockReason = '当前节点协议不支持 UDP 代理，已锁定关闭 UDP 并强制屏蔽 QUIC（保留原始偏好）。';
				}
			} else if (sysNode.type === 9) {
				udpReason = 'anytls_udp_enabled';
			}
		}

		var udpCap = capsIn.udp !== undefined ? Boolean(capsIn.udp) : udpByNode;
		if (!udpCap && !lockReason) {
			if (sysNode && sysNode.type === 6) {
				udpReason = 'naive_no_udp';
				lockReason = '当前 NaïveProxy 节点不支持 UDP 代理，已锁定关闭 UDP 并强制屏蔽 QUIC（保留原始偏好）。';
			} else if (sysNode && sysNode.type === 9) {
				udpReason = 'anytls_udp_disabled';
				lockReason = '当前 AnyTLS 节点无 UDP 能力，已锁定关闭 UDP 并强制屏蔽 QUIC（保留原始偏好）。';
			} else {
				udpReason = 'capability_udp_unavailable';
				lockReason = '当前固件或节点能力不支持 UDP 代理，已锁定关闭 UDP 并强制屏蔽 QUIC（保留原始偏好）。';
			}
		}
		var extCap = capsIn.ext !== undefined ? Boolean(capsIn.ext) : true;
		var mangleCap = capsIn.mangle !== undefined ? Boolean(capsIn.mangle) : true;
		return {
			udp: udpCap,
			ext: extCap,
			mangle: mangleCap,
			edition: edition,
			anytlsUdp: anytlsUdpStr,
			udpReason: udpReason,
			lockReason: lockReason,
			nodeResolved: sysNode !== null,
			identityMismatch: resolved.conflict,
			nodeResolutionReason: resolved.reason,
			systemNode: sanitizeNodeSummary(sysNode, secrets)
		};
	}

	function extractAclRowsAndDefaults(kv, opts) {
		opts = opts || {};
		kv = isObj(kv) ? kv : {};
		var rows = [];
		var i, j, m, n, ns;
		if (Array.isArray(opts.aclRows)) {
			for (i = 0; i < opts.aclRows.length; i++) {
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
					quic: r.quic !== undefined && r.quic !== null ? String(r.quic) : null,
					hadMatchKey: r.hadMatchKey !== undefined ? Boolean(r.hadMatchKey) : (r.match !== undefined && r.match !== null && r.match !== '')
				});
			}
		} else {
			var idxSet = Object.create(null), idxList = [];
			var re = /^ss_acl_(match|ip|mac|name|mode|port|udp|quic)_([1-9]\d*)$/;
			var kvKeys = Object.keys(kv);
			for (i = 0; i < kvKeys.length; i++) {
				m = re.exec(kvKeys[i]);
				if (m && !own(idxSet, m[2])) {
					idxSet[m[2]] = true;
					idxList.push(Number(m[2]));
				}
			}
			idxList.sort(function(a, b) { return a - b; });
			for (j = 0; j < idxList.length; j++) {
				n = idxList[j];
				ns = String(n);
				/* Ignore cleared rows where every key is empty string */
				var hasAnyNonEmpty = false;
				for (i = 0; i < ACL_FIELDS.length; i++) {
					if (own(kv, 'ss_acl_' + ACL_FIELDS[i] + '_' + ns) && strVal(kv['ss_acl_' + ACL_FIELDS[i] + '_' + ns], '') !== '') {
						hasAnyNonEmpty = true;
						break;
					}
				}
				if (!hasAnyNonEmpty) continue;
				rows.push({
					index: n,
					id: 'acl_' + ns,
					match: own(kv, 'ss_acl_match_' + ns) ? strVal(kv['ss_acl_match_' + ns], '') : '',
					ip: own(kv, 'ss_acl_ip_' + ns) ? strVal(kv['ss_acl_ip_' + ns], '') : '',
					mac: own(kv, 'ss_acl_mac_' + ns) ? strVal(kv['ss_acl_mac_' + ns], '') : '',
					name: own(kv, 'ss_acl_name_' + ns) ? strVal(kv['ss_acl_name_' + ns], '') : '',
					mode: own(kv, 'ss_acl_mode_' + ns) ? strVal(kv['ss_acl_mode_' + ns], '') : '',
					port: own(kv, 'ss_acl_port_' + ns) ? strVal(kv['ss_acl_port_' + ns], '') : '',
					udp: own(kv, 'ss_acl_udp_' + ns) && strVal(kv['ss_acl_udp_' + ns], '') !== '' ? strVal(kv['ss_acl_udp_' + ns], '') : null,
					quic: own(kv, 'ss_acl_quic_' + ns) && strVal(kv['ss_acl_quic_' + ns], '') !== '' ? strVal(kv['ss_acl_quic_' + ns], '') : null,
					hadMatchKey: own(kv, 'ss_acl_match_' + ns)
				});
			}
		}

		var defIn = isObj(opts.aclDefaults) ? opts.aclDefaults : {};
		var portsVal;
		if (defIn.ports !== undefined) portsVal = strVal(defIn.ports, '');
		else if (own(kv, 'ss_acl_default_ports')) portsVal = strVal(kv.ss_acl_default_ports, '');
		else if (own(kv, 'ss_acl_default_port')) portsVal = strVal(kv.ss_acl_default_port, '');
		else portsVal = '';

		var defaults = {
			mode: defIn.mode !== undefined ? strVal(defIn.mode, '') : strVal(kv.ss_acl_default_mode, ''),
			format: defIn.format !== undefined ? strVal(defIn.format, '') : strVal(kv.ss_acl_default_mode_format, ''),
			udp: defIn.udp !== undefined ? strVal(defIn.udp, '') : strVal(kv.ss_acl_default_udp, ''),
			quic: defIn.quic !== undefined ? strVal(defIn.quic, '') : strVal(kv.ss_acl_default_quic, ''),
			ports: portsVal,
			udpAll: defIn.udpAll !== undefined ? strVal(defIn.udpAll, '') : strVal(kv.ss_basic_udpall, ''),
			blockQuic: defIn.blockQuic !== undefined ? strVal(defIn.blockQuic, '') : strVal(kv.ss_basic_block_quic, '')
		};
		return {rows: rows, defaults: defaults};
	}

	function dependencyMissingEnvelope(method, depName) {
		return {
			v: 1,
			method: method || 'acl.normalize',
			kind: 'error',
			data: {
				code: 'DEPENDENCY_MISSING',
				path: depName || 'Fss4Acl',
				retry: 'preview',
				writes: 0,
				requestId: null,
				expected: depName || 'Fss4Acl',
				observed: 'missing'
			}
		};
	}

	function getAclDependency(opts) {
		if (opts && own(opts, 'acl')) return opts.acl || null;
		return DefaultAcl || null;
	}

	function getRoutesDependency(opts) {
		if (opts && own(opts, 'routes')) return opts.routes || null;
		return DefaultRoutes || null;
	}

	function getRefsDependency(opts) {
		if (opts && own(opts, 'refs')) return opts.refs || null;
		return DefaultRefs || null;
	}

	function toFss4AclRow(r, fallbackIdx, AclMod) {
		var ix = r.index !== undefined && r.index !== null ? Number(r.index) : fallbackIdx;
		var fields = {
			index: ix,
			id: r.id ? String(r.id) : ('acl_' + ix),
			match: r.match !== undefined ? r.match : '',
			ip: r.ip !== undefined ? r.ip : '',
			mac: r.mac !== undefined ? r.mac : '',
			name: r.name !== undefined ? r.name : '',
			mode: r.mode !== undefined ? r.mode : '',
			port: r.port !== undefined ? r.port : '',
			udp: r.udp !== undefined ? r.udp : null,
			quic: r.quic !== undefined ? r.quic : null
		};
		return AclMod && typeof AclMod.makeRow === 'function' ? AclMod.makeRow(fields) : fields;
	}

	function buildAclRequestData(state, extra, opts) {
		extra = extra || {};
		opts = opts || {};
		var AclMod = getAclDependency(opts);
		var kv = isObj(state.kv) ? state.kv : {};
		var srcRows = extra.rows !== undefined ? extra.rows : (Array.isArray(state.rows) ? state.rows : extractAclRowsAndDefaults(kv, state).rows);
		var rows = [];
		for (var i = 0; i < srcRows.length; i++) {
			rows.push(toFss4AclRow(srcRows[i], i + 1, AclMod));
		}
		var defsRaw = extra.defaults !== undefined ? extra.defaults : (isObj(state.defaults) ? state.defaults : extractAclRowsAndDefaults(kv, state).defaults);
		var defaults = AclMod && typeof AclMod.makeDefaults === 'function' ? AclMod.makeDefaults(defsRaw) : mergeObj({mode: '', format: '', udp: '', quic: '', ports: '', udpAll: '', blockQuic: ''}, defsRaw);
		var mainMode = extra.mainMode !== undefined ? Number(extra.mainMode) : (state.mainMode !== undefined ? Number(state.mainMode) : normalizeMainMode(kv.ss_basic_mode));
		var nodes = Array.isArray(state.nodes) ? state.nodes : extractNodesFromKv(kv, state);
		var caps = deriveNodeCapabilities(kv, nodes, state);
		var capOverride = isObj(extra.capabilities) ? extra.capabilities : {};
		var entry6 = extra.entry6 !== undefined ? Boolean(extra.entry6) : (state.entry6 !== undefined ? Boolean(state.entry6) : (strVal(kv.ss_basic_proxy_ipv6, '0') === '1'));
		var dnsHijack = extra.dnsHijack !== undefined ? Boolean(extra.dnsHijack) : (state.dnsHijack !== undefined ? Boolean(state.dnsHijack) : (strVal(kv.ss_basic_dns_hijack, '1') === '1'));
		var probesIn = Array.isArray(extra.probes) ? extra.probes : (Array.isArray(state.probes) ? state.probes : []);
		var probes = [];
		for (var pi = 0; pi < probesIn.length; pi++) {
			var pr = isObj(probesIn[pi]) ? deepClone(probesIn[pi]) : {};
			if (pr.source4 === undefined && pr.ip !== undefined) pr.source4 = pr.ip;
			probes.push(AclMod && typeof AclMod.makeProbe === 'function' ? AclMod.makeProbe(pr.id, pr) : pr);
		}
		var previewTargets = Array.isArray(extra.previewTargets) && extra.previewTargets.length === 2
			? extra.previewTargets.slice()
			: (Array.isArray(state.previewTargets) && state.previewTargets.length === 2 ? state.previewTargets.slice() : ['tv', 'phone']);
		var epoch = mergeObj(DEFAULT_EPOCH, state.epoch || {});
		var draftObj = extra.draft !== undefined ? deepClone(extra.draft) : null;
		if (draftObj && draftObj.op === 'upsert' && draftObj.row) {
			draftObj.row = toFss4AclRow(draftObj.row, draftObj.index, AclMod);
		}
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
			capabilities: {
				udp: capOverride.udp !== undefined ? Boolean(capOverride.udp) : caps.udp,
				ext: capOverride.ext !== undefined ? Boolean(capOverride.ext) : caps.ext,
				mangle: capOverride.mangle !== undefined ? Boolean(capOverride.mangle) : caps.mangle
			},
			entry6: entry6,
			dnsHijack: dnsHijack,
			neighbors: isObj(extra.neighbors) ? deepClone(extra.neighbors) : (isObj(state.neighbors) ? deepClone(state.neighbors) : {}),
			probes: probes,
			previewTargets: previewTargets,
			draft: draftObj
		};
		return AclMod && typeof AclMod.makeData === 'function' ? AclMod.makeData(reqObj) : reqObj;
	}

	/* Strictly delegates to Fss4Acl / aclAdapter; fails closed with DEPENDENCY_MISSING when Fss4Acl is absent! */
	function runAclNormalize(state, extra, opts) {
		opts = opts || {};
		var AclMod = getAclDependency(opts);
		var data = buildAclRequestData(state, extra, opts);
		if (!AclMod || typeof AclMod.computeAclNormalizeEnvelope !== 'function') {
			return {ok: false, dependencyMissing: true, requestData: data, envelope: dependencyMissingEnvelope('acl.normalize', 'Fss4Acl')};
		}
		var env;
		if (opts.aclAdapter && typeof opts.aclAdapter.normalize === 'function' && typeof AclMod.makeRequest === 'function') {
			env = opts.aclAdapter.normalize(AclMod.makeRequest(data));
		} else {
			env = AclMod.computeAclNormalizeEnvelope(data);
		}
		return {
			ok: Boolean(env && env.kind === 'response'),
			dependencyMissing: false,
			requestData: data,
			envelope: env
		};
	}

	function getDeviceModeCandidates(opts) {
		opts = opts || {};
		var edition = trimStr(opts.edition || 'full').toLowerCase() === 'lite' ? 'lite' : 'full';
		var caps = isObj(opts.capabilities) ? opts.capabilities : {udp: true, ext: true, mangle: true};
		var sysNode = isObj(caps.systemNode) ? caps.systemNode : null;
		var mainMode = opts.mainMode !== undefined ? Number(opts.mainMode) : 7;
		var shuntSupported = !sysNode || !isObj(sysNode.capability) || sysNode.capability.shunt !== false;
		var list = [
			{value: '0', label: '不通过代理', supported: true, disabled: false, reason: '设备流量直连，UDP 与 QUIC 开关失效。'},
			{value: '1', label: 'gfw黑名单模式', supported: true, disabled: false, reason: ''},
			{value: '2', label: '大陆白名单模式', supported: true, disabled: false, reason: ''},
			{
				value: '3',
				label: '游戏模式',
				supported: Boolean(caps.udp && caps.mangle),
				disabled: false,
				reason: !caps.udp
					? (caps.lockReason || '当前节点不支持 UDP，游戏模式无法转发 UDP 且 QUIC 锁定屏蔽。')
					: (!caps.mangle ? '当前固件缺少 mangle 表能力，UDP 无法转发。' : '强制开启 UDP 且代理端口固定为 all，QUIC 仍可单独选择。')
			},
			{value: '5', label: '全局代理模式', supported: true, disabled: false, reason: ''},
			{
				value: '7',
				label: 'xray分流模式',
				supported: shuntSupported,
				disabled: false,
				reason: !shuntSupported
					? ('当前节点协议（' + (sysNode ? sysNode.protocolName : '未知') + '）不支持 Xray 分流，仅保留选项并标注受限原因。')
					: (edition === 'lite' ? 'Lite 包 Xray 分流仅支持六类基础协议。' : '')
			}
		];
		if (mainMode === 6) {
			return [
				{value: '0', label: '不通过代理', supported: true, disabled: false, reason: '主模式为回国模式（6）时设备行候选收窄为不通过代理（与 3.6.10 表单一致）。'}
			];
		}
		return list;
	}

	function getDefaultModeCandidates(hasExceptions, mainMode) {
		var resolvedLabel = '跟随方案（' + getModeLabel(mainMode) + '）';
		if (!hasExceptions) {
			return [
				{value: 'follow', label: resolvedLabel + ' · 零例外强制跟随', forced: true, disabled: true}
			];
		}
		return [
			{value: 'follow', label: resolvedLabel, forced: false, disabled: false},
			{value: '0', label: '不通过代理（绕过）', forced: false, disabled: false}
		];
	}

	function buildPortCandidates(currentRaw) {
		var out = [];
		var cur = trimStr(currentRaw);
		var labels = {
			'80,443': '80,443',
			'22,80,443': '22,80,443',
			'22,80,443,8080,8443': '22,80,443,8080,8443',
			'all': 'all（全部端口）'
		};
		for (var i = 0; i < PORT_PRESETS.length; i++) {
			var p = PORT_PRESETS[i];
			out.push({value: p, label: labels[p] || p, custom: false});
		}
		if (cur && !arrHas(PORT_PRESETS, cur) && validPortSpec(cur)) {
			out.push({value: cur, label: cur + '（已保存自定义端口）', custom: true});
		}
		return out;
	}

	function describeLockReasons(eff, caps) {
		var reasons = [];
		if (!isObj(eff)) return reasons;
		if (eff.mode === 0) {
			reasons.push('不通过代理（模式 0）：TCP/UDP/QUIC 全部走本地网络直连，UDP 与 QUIC 开关失效，端口固定为 all。');
			return reasons;
		}
		if (caps && caps.udp === false) {
			reasons.push(caps.lockReason || '当前节点/协议不支持 UDP 代理，UDP 已锁定关闭、QUIC 已锁定屏蔽，原始选择已保留。');
		}
		if (eff.mode === 3) {
			if (!caps || caps.udp !== false) {
				reasons.push('游戏模式（模式 3）：强制开启 UDP 代理且端口固定为 all，QUIC 仍可独立选择。');
			} else {
				reasons.push('游戏模式（模式 3）：端口固定为 all；因节点无 UDP 能力，UDP 保持锁定关闭、QUIC 锁定屏蔽。');
			}
		}
		if (eff.quicLinkedFix) {
			reasons.push('UDP 已关闭且原始 QUIC 为不屏蔽：#108 有效推导保持屏蔽 QUIC 保护（quicLinkedFix），避免 HTTP/3 直连泄漏；原始偏好仍保留。');
		}
		return reasons;
	}

	/* Pure helper exposing distinct raw / effective / submitted values backed by Fss4Acl. */
	function computeUdpQuicPolicyMatrix(input, opts) {
		opts = opts || {};
		var AclMod = getAclDependency(opts);
		if (!AclMod || typeof AclMod.computeAclNormalizeEnvelope !== 'function') {
			return {
				ok: false,
				dependencyMissing: true,
				error: dependencyMissingEnvelope('acl.normalize', 'Fss4Acl').data
			};
		}
		var isDef = Boolean(input && input.isDefault);
		var modeNum = input && input.mode !== undefined ? Number(input.mode) : 7;
		var mainMode = input && input.mainMode !== undefined ? Number(input.mainMode) : modeNum;
		var rawUdp = input && input.rawUdp !== undefined && input.rawUdp !== null ? strVal(input.rawUdp, '0') : '0';
		var rawQuic = input && input.rawQuic !== undefined && input.rawQuic !== null ? strVal(input.rawQuic, '1') : '1';
		var rawPort = input && input.rawPort !== undefined && input.rawPort !== null ? strVal(input.rawPort, '') : '80,443';
		var format = input && input.format !== undefined ? strVal(input.format, '2') : '2';
		var hasExceptions = input && input.hasExceptions !== undefined ? Boolean(input.hasExceptions) : true;
		var udpCapable = input && input.udpCapable !== undefined ? Boolean(input.udpCapable) : true;
		var caps = {
			udp: udpCapable,
			ext: true,
			mangle: input && input.mangleCapable !== undefined ? Boolean(input.mangleCapable) : true,
			lockReason: input && input.lockReason ? strVal(input.lockReason) : ''
		};

		var rows = [];
		var defaults = {mode: 'follow', format: format, udp: rawUdp, quic: rawQuic, ports: rawPort, udpAll: '0', blockQuic: '1'};
		if (isDef) {
			defaults.mode = input && input.defaultRawMode !== undefined ? strVal(input.defaultRawMode, 'follow') : (modeNum === 0 ? '0' : 'follow');
			if (hasExceptions) {
				rows.push({index: 1, id: 'acl_1', match: 'mac', ip: '', mac: '02:00:00:00:00:01', name: 'ref', mode: '1', port: '80,443', udp: '0', quic: '1'});
			}
		} else {
			var safeModeStr = arrHas(VALID_DEVICE_MODES, strVal(modeNum, '')) ? strVal(modeNum, '') : '2';
			var safePortStr = validPortSpec(rawPort) ? rawPort : fallbackPortsForMode(Number(safeModeStr));
			rows.push({
				index: 1, id: 'acl_1', match: 'mac', ip: '', mac: '02:00:00:00:00:01', name: 'row',
				mode: safeModeStr, port: safePortStr, udp: rawUdp, quic: rawQuic
			});
		}

		var res = runAclNormalize({
			snapshotId: 'R_MATRIX',
			schema: 2,
			mainMode: mainMode,
			rows: rows,
			defaults: defaults,
			capabilities: caps,
			entry6: true,
			dnsHijack: true
		}, {}, opts);
		if (!res.ok) {
			return {ok: false, dependencyMissing: res.dependencyMissing, error: res.envelope.data};
		}
		var item = isDef ? res.envelope.data.defaultRow : res.envelope.data.acl4[0];
		var eff = item && item.effective ? item.effective : null;
		if (!eff) {
			return {ok: false, dependencyMissing: false, error: {code: 'ACL_INVALID', path: 'policyMatrix', writes: 0}};
		}
		var legacyFollow = isDef && isLegacyDefaultFollowProfile(defaults);
		var submittedPort = legacyFollow ? eff.ports : (rawPort || fallbackPortsForMode(eff.mode));
		var submitted = {
			mode: isDef ? normalizeAclDefaultRawMode(defaults.mode) : strVal(modeNum, '7'),
			ports: submittedPort,
			udp: legacyFollow ? '0' : (rawUdp === '1' ? '1' : '0'),
			quic: rawQuic === '1' ? '1' : '0'
		};
		return {
			ok: true,
			dependencyMissing: false,
			raw: {
				mode: isDef ? defaults.mode : strVal(modeNum, '7'),
				format: isDef ? defaults.format : null,
				ports: rawPort,
				udp: rawUdp === '1' ? '1' : '0',
				quic: rawQuic === '1' ? '1' : '0',
				legacyFollow: legacyFollow
			},
			effective: {
				mode: eff.mode,
				modeSource: eff.modeSource,
				ports: eff.ports,
				portsSource: eff.portsSource,
				udp: Boolean(eff.udp),
				blockQuic: Boolean(eff.blockQuic),
				udpLocked: Boolean(eff.udpLocked),
				quicLocked: Boolean(eff.quicLocked),
				portForced: Boolean(eff.portForced),
				quicLinkedFix: Boolean(eff.quicLinkedFix),
				bypassInactive: eff.mode === 0
			},
			submitted: submitted,
			udpLocked: Boolean(eff.udpLocked || eff.mode === 0),
			quicLocked: Boolean(eff.quicLocked || eff.mode === 0),
			portForced: Boolean(eff.portForced),
			quicLinkedFix: Boolean(eff.quicLinkedFix),
			lockReasons: describeLockReasons(eff, caps),
			quicPromptKind: eff.udp ? 'udpOn' : 'udpOff'
		};
	}

	function evaluateMatchModeSource(matchMode, ip, mac, opts) {
		opts = opts || {};
		var m = strVal(matchMode, '');
		var ipStr = trimStr(ip);
		var macStr = trimStr(mac);
		var nm = normMac(macStr);
		var ipP = parseIpv4Cidr(ipStr);
		var neighbors = isObj(opts.neighbors) ? opts.neighbors : {};
		var entry6 = opts.entry6 !== undefined ? Boolean(opts.entry6) : true;
		var allowNeighborMac = opts.allowNeighborMac === true;

		if (!arrHas(MATCH_MODES, m)) {
			return {
				ok: false, status: 'pending_repair', code: 'ACL_INVALID', field: 'match',
				reason: '未知匹配方式（' + m + '）：保留为待修状态，禁止编译成通配规则。',
				ipv4Preview: '未编译（待修，不匹配任何主机）', ipv6Preview: '未编译（待修）', extApplicable: false
			};
		}
		if (m === 'mac') {
			if (macStr !== '' && nm === '') {
				return {
					ok: false, status: 'pending_repair', code: 'ACL_INVALID', field: 'mac',
					reason: 'MAC 地址格式无效（应为 aa:bb:cc:dd:ee:ff）。',
					ipv4Preview: '未编译（MAC 无效）', ipv6Preview: '未编译', extApplicable: false
				};
			}
			if (ipStr !== '' && ipP === null) {
				return {
					ok: false, status: 'pending_repair', code: 'ACL_INVALID', field: 'ip',
					reason: '可选参考 IP 格式无效（留空或填合法 IPv4/CIDR）。',
					ipv4Preview: '未编译（可选 IP 无效）', ipv6Preview: '未编译', extApplicable: false
				};
			}
			var useMac = nm;
			var macOrigin = nm ? 'stored' : 'none';
			if (!useMac && allowNeighborMac && ipP && !ipP.cidr && own(neighbors, ipP.ip)) {
				useMac = normMac(neighbors[ipP.ip]);
				if (useMac) macOrigin = 'neighbor';
			}
			if (!useMac) {
				return {
					ok: false, status: 'pending_repair', code: 'ACL_INVALID', field: 'mac',
					reason: '仅 MAC 模式必须填写合法 MAC 地址（IP 允许留空）。',
					ipv4Preview: '未编译（缺少 MAC）', ipv6Preview: '未编译', extApplicable: false
				};
			}
			return {
				ok: true, status: 'valid', code: null, field: null,
				normalizedMatch: 'mac', normalizedIp: ipStr, normalizedMac: useMac, macOrigin: macOrigin,
				ipv4Preview: 'IPv4 按源 MAC（' + useMac + '）匹配' + (ipStr === '' ? '（IP 允许留空，DHCP 换址仍命中）' : '（参考 IP ' + ipStr + '，DHCP 换址仍命中）'),
				ipv6Preview: entry6 ? ('IPv6 按源 MAC（' + useMac + '）匹配') : '业务 IPv6 已关闭（保留 MAC 规则，启用 IPv6 后按 MAC 生效）',
				extApplicable: false,
				extNote: '仅 MAC 模式不写入路由器 EXT 路径（SHADOWSOCKS_EXT 不适用）。'
			};
		}
		if (m === 'ip') {
			if (!ipStr || ipP === null) {
				return {
					ok: false, status: 'pending_repair', code: 'ACL_INVALID', field: 'ip',
					reason: !ipStr ? '仅 IP/CIDR 模式必须填写单 IPv4 或 IPv4 CIDR。' : 'IP/CIDR 格式无效。',
					ipv4Preview: '未编译（IP 无效）', ipv6Preview: '不适用', extApplicable: false
				};
			}
			return {
				ok: true, status: 'valid', code: null, field: null,
				normalizedMatch: 'ip', normalizedIp: ipP.text, normalizedMac: '', macOrigin: macStr ? 'cleared_explicit_ip' : 'none',
				clearsMacOnCommit: true,
				ipv4Preview: 'IPv4 按 ' + (ipP.cidr ? 'CIDR ' : '单 IP ') + ipP.text + ' 匹配（提交清空 MAC，不自动补回）',
				ipv6Preview: '不生成 MAC 专属 IPv6 规则（IP_MODE_NO_IPV6）；该设备 IPv6 继续匹配后续规则或默认规则。',
				extApplicable: true,
				extNote: '写入路由器 IPv4 EXT IP 标记（支持同 MAC 多 IP 独立分流）。'
			};
		}
		if (m === 'ip_mac') {
			if (!ipStr) {
				return {
					ok: false, status: 'pending_repair', code: 'ACL_INVALID', field: 'ip',
					reason: '单 IPv4 + MAC 组合模式必须填写单 IPv4 地址。',
					ipv4Preview: '未编译（缺少 IP）', ipv6Preview: '不适用', extApplicable: false
				};
			}
			if (ipStr.indexOf('/') !== -1) {
				return {
					ok: false, status: 'pending_repair', code: 'HOST_REQUIRED', field: 'ip',
					reason: '单 IPv4 + MAC 组合模式拒绝 CIDR（HOST_REQUIRED），请填写单个 IPv4 主机地址。',
					ipv4Preview: '拒绝 CIDR（HOST_REQUIRED）', ipv6Preview: '不适用', extApplicable: false
				};
			}
			if (ipP === null) {
				return {
					ok: false, status: 'pending_repair', code: 'ACL_INVALID', field: 'ip',
					reason: 'IPv4 地址格式无效。',
					ipv4Preview: '未编译（IP 无效）', ipv6Preview: '不适用', extApplicable: false
				};
			}
			if (!macStr || nm === '') {
				return {
					ok: false, status: 'pending_repair', code: 'ACL_INVALID', field: 'mac',
					reason: !macStr ? '单 IPv4 + MAC 组合模式必须填写合法 MAC 地址。' : 'MAC 地址格式无效。',
					ipv4Preview: '未编译（缺少合法 MAC）', ipv6Preview: '不适用', extApplicable: false
				};
			}
			return {
				ok: true, status: 'valid', code: null, field: null,
				normalizedMatch: 'ip_mac', normalizedIp: ipP.text, normalizedMac: nm, macOrigin: 'stored',
				ipv4Preview: 'IPv4 需同时命中单 IP ' + ipP.text + ' 与 MAC ' + nm + '（不可退化为单条件）',
				ipv6Preview: '不生成 MAC 专属 IPv6 规则（IP_MAC_MODE_NO_IPV6）；IPv6 继续匹配后续规则或默认规则。',
				extApplicable: false,
				extNote: '组合模式不写入路由器 EXT 路径（路由器本机流量不被误纳入）。'
			};
		}
		/* Legacy auto ("") mode */
		if (!ipStr || ipP === null) {
			return {
				ok: false, status: 'pending_repair', code: 'ACL_INVALID', field: 'ip',
				reason: !ipStr ? '自动兼容行缺少 IPv4/CIDR（保留为待修，不编译为通配）。' : '自动兼容行 IPv4/CIDR 格式无效。',
				ipv4Preview: '未编译（待修）', ipv6Preview: '未编译', extApplicable: false
			};
		}
		if (ipP.cidr) {
			return {
				ok: true, status: 'valid', code: null, field: null,
				normalizedMatch: '', normalizedIp: ipP.text, normalizedMac: '', macOrigin: 'none',
				ipv4Preview: '自动兼容（CIDR）：IPv4 按 ' + ipP.text + ' 匹配（只读保留旧空值，不补写 ss_acl_match_N）',
				ipv6Preview: 'CIDR 不适用 IPv6（CIDR_NO_IPV6）；IPv6 继续匹配后续规则或默认规则。',
				extApplicable: true,
				extNote: '沿用已有 IP 标记条件。'
			};
		}
		if (macStr !== '' && nm === '') {
			return {
				ok: false, status: 'pending_repair', code: 'ACL_INVALID', field: 'mac',
				reason: '自动兼容行 MAC 格式无效。',
				ipv4Preview: '未编译（MAC 无效）', ipv6Preview: '未编译', extApplicable: false
			};
		}
		var autoMac = nm;
		var autoOrigin = nm ? 'stored' : 'none';
		if (!autoMac && own(neighbors, ipP.ip)) {
			autoMac = normMac(neighbors[ipP.ip]);
			if (autoMac) autoOrigin = 'neighbor';
		}
		if (autoMac) {
			return {
				ok: true, status: 'valid', code: null, field: null,
				normalizedMatch: '', normalizedIp: ipP.text, normalizedMac: autoMac, macOrigin: autoOrigin,
				ipv4Preview: '自动兼容：IPv4 按 MAC（' + autoMac + (autoOrigin === 'neighbor' ? '，邻居表只读解析，不回写' : '') + '）匹配',
				ipv6Preview: entry6 ? ('IPv6 按 MAC（' + autoMac + '）匹配') : '业务 IPv6 已关闭（已关联 MAC ' + autoMac + '）',
				extApplicable: true,
				extNote: '沿用已有 IP 标记条件；邻居解析仅作解释，不回写 DBus。'
			};
		}
		return {
			ok: true, status: 'valid', code: null, field: null,
			normalizedMatch: '', normalizedIp: ipP.text, normalizedMac: '', macOrigin: 'none',
			ipv4Preview: '自动兼容（缺 MAC）：IPv4 仅按单 IP ' + ipP.text + ' 匹配',
			ipv6Preview: '自动行缺少 MAC（MAC_UNAVAILABLE）：当前无法生成 IPv6 ACL，该设备 IPv6 回落至后续规则或默认规则；补全 MAC 后可启用 IPv6 匹配。',
			extApplicable: true,
			extNote: '沿用已有 IP 标记条件。'
		};
	}

	/* Overlap & order analysis in exact saved row order. */
	function analyzeRuleOverlaps(rows, acl4Items, neighbors) {
		var warnings = [];
		var byRowIndex = Object.create(null);
		var validEntries = [];
		var i, j, a, b;
		neighbors = isObj(neighbors) ? neighbors : {};

		function pushWarn(w) {
			warnings.push(w);
			var idxs = w.rowIndexes || [];
			for (var k = 0; k < idxs.length; k++) {
				var key = String(idxs[k]);
				if (!own(byRowIndex, key)) byRowIndex[key] = [];
				byRowIndex[key].push(w);
			}
		}

		for (i = 0; i < rows.length; i++) {
			var r = rows[i];
			var item4 = null;
			if (Array.isArray(acl4Items)) {
				for (j = 0; j < acl4Items.length; j++) {
					if (acl4Items[j].kind === 'row' && acl4Items[j].index === r.index) {
						item4 = acl4Items[j];
						break;
					}
				}
			}
			if (!item4 || !item4.valid || !item4.effective) {
				pushWarn({
					kind: 'pending_repair',
					severity: 'warn',
					rowIndexes: [r.index],
					message: '规则 #' + r.index + ' 当前无效（' + (item4 ? item4.reason : 'ACL_INVALID') + '），处于待修状态，已跳过编译且绝不扩大范围。'
				});
				continue;
			}
			var eff = item4.effective;
			var range = eff.ip ? cidrRange(eff.ip) : null;
			var knownMac = eff.mac || normMac(r.mac) || (range && !range.cidr && own(neighbors, range.ip) ? normMac(neighbors[range.ip]) : '');
			validEntries.push({
				position: i,
				index: r.index,
				id: r.id,
				matchMode: strVal(r.match, ''),
				kind: eff.match,
				ip: eff.ip || '',
				mac: eff.mac || '',
				knownMac: knownMac,
				range: range,
				mode: eff.mode
			});
		}

		for (i = 0; i < validEntries.length; i++) {
			a = validEntries[i];
			/* DHCP IP change advisory for IP-bound rows */
			if ((a.kind === 'ip' || a.kind === 'ip_mac') && a.range && !a.range.cidr) {
				pushWarn({
					kind: 'dhcp_ip_change',
					severity: 'info',
					rowIndexes: [a.index],
					message: '规则 #' + a.index + '（' + getMatchModeLabel(a.matchMode) + '）绑定单 IPv4 ' + a.ip + '：若设备 DHCP 换址将不再命中本行，需改为静态分配或改用“仅 MAC”模式。'
				});
			}
			for (j = i + 1; j < validEntries.length; j++) {
				b = validEntries[j];
				/* 1. Exact duplicate MAC */
				if (a.kind === 'mac' && b.kind === 'mac' && a.mac && a.mac === b.mac) {
					pushWarn({
						kind: 'duplicate_mac',
						severity: 'warn',
						rowIndexes: [a.index, b.index],
						message: '规则 #' + a.index + '（顺序靠前）与 #' + b.index + ' 均按相同 MAC ' + a.mac + ' 匹配，靠后的 #' + b.index + ' 将被遮挡。'
					});
					continue;
				}
				/* 2. Earlier MAC rule shadowing later IP/IP+MAC rule for same known MAC */
				if (a.kind === 'mac' && a.mac && b.knownMac && a.mac === b.knownMac) {
					pushWarn({
						kind: 'mac_shadows_ip',
						severity: 'warn',
						rowIndexes: [a.index, b.index],
						message: '同 MAC（' + a.mac + '）：靠前的“仅 MAC”规则 #' + a.index + ' 将先于规则 #' + b.index + '（' + b.ip + '）命中，导致 #' + b.index + ' 被遮挡。'
					});
					continue;
				}
				/* 3. Same MAC with multiple IPv4 addresses (ip / ip_mac split) */
				if (a.knownMac && b.knownMac && a.knownMac === b.knownMac && a.ip && b.ip && a.ip !== b.ip) {
					if ((a.kind === 'ip' || a.kind === 'ip_mac') && (b.kind === 'ip' || b.kind === 'ip_mac')) {
						pushWarn({
							kind: 'same_mac_multi_ip',
							severity: 'info',
							rowIndexes: [a.index, b.index],
							message: '同 MAC 多 IP（' + a.knownMac + '）：规则 #' + a.index + '（' + a.ip + '）与 #' + b.index + '（' + b.ip + '）在 IPv4 独立匹配；两者均不生成 MAC 专属 IPv6 规则，IPv6 走后续 MAC 行或默认规则。'
						});
					}
				}
				/* 4. IP / CIDR overlap comparison in saved order */
				if (a.range && b.range && (a.kind === 'ip' || a.kind === 'cidr' || a.kind === 'ip_mac') && (b.kind === 'ip' || b.kind === 'cidr' || b.kind === 'ip_mac')) {
					var overlaps = !(a.range.end < b.range.start || b.range.end < a.range.start);
					if (overlaps) {
						var aCoversB = a.range.start <= b.range.start && a.range.end >= b.range.end;
						if (a.range.start === b.range.start && a.range.end === b.range.end && a.kind === b.kind && a.mac === b.mac) {
							pushWarn({
								kind: 'duplicate_ip',
								severity: 'warn',
								rowIndexes: [a.index, b.index],
								message: '规则 #' + a.index + ' 与 #' + b.index + ' 匹配范围完全重叠（' + a.ip + '），按保存顺序仅 #' + a.index + ' 生效。'
							});
						} else if (aCoversB && a.kind !== 'ip_mac') {
							pushWarn({
								kind: 'cidr_shadowed',
								severity: 'warn',
								rowIndexes: [a.index, b.index],
								message: 'CIDR 重叠遮挡：靠前的规则 #' + a.index + '（' + a.ip + '）覆盖了靠后的规则 #' + b.index + '（' + b.ip + '），后者可能永不命中。'
							});
						} else {
							pushWarn({
								kind: 'cidr_ordered_override',
								severity: 'info',
								rowIndexes: [a.index, b.index],
								message: '按保存顺序重叠：规则 #' + a.index + '（' + a.ip + '）优先于网段规则 #' + b.index + '（' + b.ip + '）命中，其余地址再落入 #' + b.index + '。'
							});
						}
					}
				}
			}
		}

		return {warnings: warnings, byRowIndex: byRowIndex};
	}

	function extractLanClients(opts, secrets) {
		opts = opts || {};
		var out = [], seen = Object.create(null);
		var i, k, item;

		function pushClient(ip, mac, name, src) {
			var cip = trimStr(ip);
			var cmac = normMac(mac);
			var cname = redactText(trimStr(name || cip || cmac), secrets);
			if (!cip && !cmac) return;
			var key = cip + '|' + cmac;
			if (own(seen, key)) return;
			seen[key] = true;
			out.push({ip: cip, mac: cmac, name: cname, source: src || 'lan'});
		}

		if (Array.isArray(opts.lanClients)) {
			for (i = 0; i < opts.lanClients.length; i++) {
				item = opts.lanClients[i];
				if (isObj(item)) pushClient(item.ip, item.mac, item.name || item.nickName || item.alias, item.source || 'lan');
			}
		}
		var winClientList = opts.clientList !== undefined ? opts.clientList : (root && root.clientList);
		if (winClientList !== null && typeof winClientList === 'object') {
			var cKeys = Object.keys(winClientList);
			for (i = 0; i < cKeys.length; i++) {
				k = cKeys[i];
				if (k === 'length') continue;
				item = winClientList[k];
				if (isObj(item) && (item.ip || item.mac)) {
					pushClient(item.ip, item.mac || (validMac(k) ? k : ''), item.nickName || item.name || item.hostname, 'clientList');
				}
			}
		}
		if (isObj(opts.neighbors)) {
			var nKeys = Object.keys(opts.neighbors).sort();
			for (i = 0; i < nKeys.length; i++) {
				pushClient(nKeys[i], opts.neighbors[nKeys[i]], 'ARP ' + nKeys[i], 'neighbor');
			}
		}
		return out;
	}

	function normalizeRowForComparison(r) {
		return {
			index: r.index,
			match: strVal(r.match, ''),
			ip: trimStr(r.ip),
			mac: normMac(r.mac) || trimStr(r.mac),
			name: strVal(r.name, ''),
			mode: strVal(r.mode, ''),
			port: strVal(r.port, ''),
			udp: r.udp === null || r.udp === undefined ? '' : strVal(r.udp, ''),
			quic: r.quic === null || r.quic === undefined ? '' : strVal(r.quic, '')
		};
	}

	/* Exact 3.6.10 DBus key patch generator (zero writes executed!).
	 * Guarantees:
	 * - Default port key is ALWAYS ss_acl_default_ports (plural, NEVER ss_acl_default_port!)
	 * - Device port key is ALWAYS ss_acl_port_N (singular)
	 * - Device mode is NEVER 'follow'
	 * - Untouched legacy empty ss_acl_match_N rows NEVER backfill ss_acl_match_N
	 * - Explicit ip mode clears ss_acl_mac_N to ''
	 * - Explicit mac mode preserves empty ss_acl_ip_N: ''
	 */
	function buildSubmitKvPatch(baseline, draft) {
		var baseRows = Array.isArray(baseline && baseline.rows) ? baseline.rows : [];
		var draftRows = Array.isArray(draft && draft.rows) ? draft.rows : [];
		var baseDef = isObj(baseline && baseline.defaults) ? baseline.defaults : {mode: '', format: '', udp: '', quic: '', ports: ''};
		var draftDef = isObj(draft && draft.defaults) ? draft.defaults : {mode: '', format: '', udp: '', quic: '', ports: ''};
		var patch = {};
		var changedKeys = [];
		var baseByIdx = Object.create(null);
		var draftByIdx = Object.create(null);
		var i, k, idx;

		function setKey(key, val) {
			patch[key] = strVal(val, '');
			if (!arrHas(changedKeys, key)) changedKeys.push(key);
		}

		/* 1. Default row diff (never activate hidden stale legacy format-1 udp/ports!) */
		var defModeChanged = baseDef.mode !== draftDef.mode;
		var defUdpChanged = baseDef.udp !== draftDef.udp;
		var defQuicChanged = baseDef.quic !== draftDef.quic;
		var defPortsChanged = baseDef.ports !== draftDef.ports;
		var defFormatChanged = baseDef.format !== draftDef.format;
		if (defModeChanged || defUdpChanged || defQuicChanged || defPortsChanged || defFormatChanged) {
			var wasLegacy = isLegacyDefaultFollowProfile(baseDef) && draftDef.format !== '2';
			var effPortsOut = (wasLegacy && !defPortsChanged) ? '22,80,443,8080,8443' : (draftDef.ports || '22,80,443,8080,8443');
			var effUdpOut = (wasLegacy && !defUdpChanged) ? '0' : (draftDef.udp === '1' ? '1' : '0');
			setKey('ss_acl_default_mode', normalizeAclDefaultRawMode(draftDef.mode));
			setKey('ss_acl_default_mode_format', '2');
			setKey('ss_acl_default_ports', effPortsOut);
			setKey('ss_acl_default_udp', effUdpOut);
			setKey('ss_acl_default_quic', draftDef.quic === '0' ? '0' : '1');
		}

		/* 2. Per-device rows diff */
		for (i = 0; i < baseRows.length; i++) baseByIdx[String(baseRows[i].index)] = baseRows[i];
		for (i = 0; i < draftRows.length; i++) draftByIdx[String(draftRows[i].index)] = draftRows[i];

		var allIdx = [];
		for (k in baseByIdx) if (own(baseByIdx, k) && !arrHas(allIdx, Number(k))) allIdx.push(Number(k));
		for (k in draftByIdx) if (own(draftByIdx, k) && !arrHas(allIdx, Number(k))) allIdx.push(Number(k));
		allIdx.sort(function(a, b) { return a - b; });

		for (i = 0; i < allIdx.length; i++) {
			idx = allIdx[i];
			var isStr = String(idx);
			var br = own(baseByIdx, isStr) ? baseByIdx[isStr] : null;
			var dr = own(draftByIdx, isStr) ? draftByIdx[isStr] : null;
			if (br && !dr) {
				/* Deleted row: clear all 8 keys */
				for (var fi = 0; fi < ACL_FIELDS.length; fi++) {
					setKey('ss_acl_' + ACL_FIELDS[fi] + '_' + isStr, '');
				}
				continue;
			}
			if (dr) {
				var normB = br ? normalizeRowForComparison(br) : null;
				var normD = normalizeRowForComparison(dr);
				if (normB && JSON.stringify(normB) === JSON.stringify(normD)) continue;
				var matchOut = strVal(dr.match, '');
				var macOut = matchOut === 'ip' ? '' : (normMac(dr.mac) || trimStr(dr.mac));
				var ipOut = trimStr(dr.ip);
				var modeOut = arrHas(VALID_DEVICE_MODES, strVal(dr.mode, '')) ? strVal(dr.mode, '') : '0';
				setKey('ss_acl_ip_' + isStr, ipOut);
				setKey('ss_acl_mac_' + isStr, macOut);
				setKey('ss_acl_name_' + isStr, strVal(dr.name, ''));
				setKey('ss_acl_mode_' + isStr, modeOut);
				setKey('ss_acl_port_' + isStr, strVal(dr.port, '') || fallbackPortsForMode(Number(modeOut)));
				if (dr.udp !== null && dr.udp !== undefined) {
					setKey('ss_acl_udp_' + isStr, dr.udp === '1' ? '1' : '0');
				} else if (br && br.udp !== null && br.udp !== undefined) {
					setKey('ss_acl_udp_' + isStr, '');
				}
				if (dr.quic !== null && dr.quic !== undefined) {
					setKey('ss_acl_quic_' + isStr, dr.quic === '0' ? '0' : '1');
				} else if (br && br.quic !== null && br.quic !== undefined) {
					setKey('ss_acl_quic_' + isStr, '');
				}
				/* Legacy empty auto rows: only write ss_acl_match_N if non-empty or key existed previously */
				if (matchOut !== '' || (br && br.hadMatchKey)) {
					setKey('ss_acl_match_' + isStr, matchOut);
				}
			}
		}

		changedKeys.sort();
		return {
			dirty: changedKeys.length > 0,
			changedKeys: changedKeys,
			patch: patch,
			writes: 0,
			applied: false,
			hypotheticalOnly: true
		};
	}

	function uintToIpv4(n) {
		var u = Math.floor(n);
		return [
			Math.floor(u / 16777216) % 256,
			Math.floor(u / 65536) % 256,
			Math.floor(u / 256) % 256,
			u % 256
		].join('.');
	}

	function ipInCidr(ip, range) {
		if (!range || !validIpv4Host(ip)) return false;
		var v = ipv4ToUint(ip);
		return v >= range.start && v <= range.end;
	}

	function buildDualPreviewProbes(targetRow, existingRows, state) {
		var probes = [];
		var tvIp = '192.0.2.26';
		var tvMac = '02:00:00:00:00:26';
		var phoneIp = '192.0.2.27';
		var phoneMac = '02:00:00:00:00:27';
		var targetRange = null;
		var srcRow = isObj(targetRow) ? targetRow : (Array.isArray(existingRows) && existingRows.length > 0 ? existingRows[0] : null);
		if (isObj(srcRow)) {
			var p = parseIpv4Cidr(trimStr(srcRow.ip));
			if (p) {
				targetRange = cidrRange(p.text);
				if (!p.cidr) {
					tvIp = p.ip;
				} else if (targetRange) {
					tvIp = targetRange.prefix <= 30 ? uintToIpv4(targetRange.start + 1) : p.ip;
				}
			}
			var tm = normMac(srcRow.mac);
			if (tm) tvMac = tm;
		}
		var phoneCandidates = ['192.0.2.27', '192.0.2.29', '198.51.100.27', '203.0.113.27'];
		for (var ci = 0; ci < phoneCandidates.length; ci++) {
			var cand = phoneCandidates[ci];
			if (cand !== tvIp && (!targetRange || !ipInCidr(cand, targetRange))) {
				phoneIp = cand;
				break;
			}
		}
		if (phoneMac === tvMac) phoneMac = '02:00:00:00:00:29';

		if (Array.isArray(state.probes) && state.probes.length >= 2) {
			return {probes: deepClone(state.probes), previewTargets: Array.isArray(state.previewTargets) && state.previewTargets.length === 2 ? state.previewTargets.slice() : [state.probes[0].id, state.probes[1].id]};
		}
		probes.push({
			id: 'tv', entry: 'lan', source4: tvIp, source6: '2001:db8::26', mac: tvMac,
			transport: 'tcp', port: 443, domain: 'video.invalid', address: null, dnsSource: 'trusted', serviceMatched: null
		});
		probes.push({
			id: 'phone', entry: 'lan', source4: phoneIp, source6: '2001:db8::27', mac: phoneMac,
			transport: 'tcp', port: 443, domain: 'video.invalid', address: null, dnsSource: 'trusted', serviceMatched: null
		});
		return {probes: probes, previewTargets: ['tv', 'phone']};
	}

	function createSampleFixtures(edition) {
		var ed = trimStr(edition).toLowerCase() === 'lite' ? 'lite' : 'full';
		var nodes = [
			{locator: 2, uid: 'A:u2', identity: 'u2', source: 'A', type: 4, name: 'HK-VLESS-02', ssObfs: '0', useJson: false},
			{locator: 8, uid: 'A:u8', identity: 'u8', source: 'A', type: 8, name: 'SG-HY2-08', ssObfs: '0', useJson: false},
			{locator: 41, uid: 'A:u41', identity: 'u41', source: 'A', type: 4, name: 'JP-VLESS-41', ssObfs: '0', useJson: false}
		];
		if (ed === 'full') {
			nodes.push({locator: 6, uid: 'A:u6', identity: 'u6', source: 'A', type: 6, name: 'US-Naive-06', ssObfs: '0', useJson: false});
			nodes.push({locator: 9, uid: 'A:u9', identity: 'u9', source: 'A', type: 9, name: 'TW-AnyTLS-09', ssObfs: '0', useJson: false});
		}
		return {
			snapshotId: 'R12',
			edition: ed,
			schema: 2,
			epoch: {bootId: 'B1', wanEpoch: 4, runEpoch: 7, savedRevision: 12, loadedRevision: 12, resourceDigest: 'rules1', capabilityDigest: 'cap1'},
			kv: {
				fss_data_schema: '2',
				fss_node_current: '2',
				fss_node_current_identity: 'u2',
				ss_basic_mode: '7',
				ss_basic_proxy_ipv6: '1',
				ss_basic_dns_hijack: '1',
				ss_basic_anytls_udp: '0',
				ss_acl_default_mode: '0',
				ss_acl_default_mode_format: '2',
				ss_acl_default_ports: '22,80,443,8080,8443',
				ss_acl_default_udp: '0',
				ss_acl_default_quic: '1',
				ss_acl_match_1: 'mac',
				ss_acl_ip_1: '',
				ss_acl_mac_1: '02:00:00:00:00:26',
				ss_acl_name_1: 'TV客厅',
				ss_acl_mode_1: '7',
				ss_acl_port_1: '80,443',
				ss_acl_udp_1: '0',
				ss_acl_quic_1: '1'
			},
			nodes: nodes,
			lanClients: [
				{ip: '192.0.2.26', mac: '02:00:00:00:00:26', name: 'TV客厅', source: 'lan'},
				{ip: '192.0.2.27', mac: '02:00:00:00:00:27', name: '手机', source: 'lan'},
				{ip: '192.0.2.30', mac: '02:00:00:00:00:30', name: '游戏主机', source: 'lan'}
			]
		};
	}

	function createAclEditor(opts) {
		opts = isObj(opts) ? opts : {};
		var depOpts = {
			acl: own(opts, 'acl') ? opts.acl : DefaultAcl,
			routes: own(opts, 'routes') ? opts.routes : DefaultRoutes,
			refs: own(opts, 'refs') ? opts.refs : DefaultRefs,
			aclAdapter: opts.aclAdapter || null
		};
		var listeners = [];
		var onNavigate = typeof opts.onNavigate === 'function' ? opts.onNavigate : null;
		var onNetworkSync = typeof opts.onNetworkSync === 'function' ? opts.onNetworkSync : null;
		var onDiagHandoff = typeof opts.onDiagHandoff === 'function' ? opts.onDiagHandoff : null;

		var state = null;
		var baseline = null;
		var draft = null;
		var addForm = null;
		var editSession = null;
		var pendingQuicConfirm = null;
		var pendingScopeConfirm = null;
		var pendingMacUnbind = null;
		var lastNotice = '';
		var focusedTarget = null;
		var lastNetworkSyncPayload = null;

		function defaultAddForm() {
			var isReturnMode = Boolean(state && state.mainMode === 6);
			return {
				match: 'mac',
				ip: '',
				mac: '',
				name: '',
				mode: isReturnMode ? '0' : '2',
				port: isReturnMode ? 'all' : '22,80,443,8080,8443',
				udp: '0',
				quic: '1',
				selectedClient: ''
			};
		}

		function initStateFromOpts(inOpts) {
			var kv = isObj(inOpts.kv) ? deepClone(inOpts.kv) : {};
			var schema = detectStorageSchema(kv, inOpts.schema);
			var edition = trimStr(inOpts.edition || inOpts.pkgType || kv.ss_basic_pkg_type || 'full').toLowerCase() === 'lite' ? 'lite' : 'full';
			var secrets = collectAllSecrets(inOpts, inOpts.secrets);
			var nodes = extractNodesFromKv(kv, mergeObj(inOpts, {schema: schema, edition: edition, refs: depOpts.refs, secrets: secrets}));
			var parsed = extractAclRowsAndDefaults(kv, inOpts);
			var mainMode = inOpts.mainMode !== undefined ? Number(inOpts.mainMode) : normalizeMainMode(kv.ss_basic_mode);
			var entry6 = inOpts.entry6 !== undefined ? Boolean(inOpts.entry6) : (strVal(kv.ss_basic_proxy_ipv6, '0') === '1');
			var dnsHijack = inOpts.dnsHijack !== undefined ? Boolean(inOpts.dnsHijack) : (strVal(kv.ss_basic_dns_hijack, '1') === '1');
			var caps = deriveNodeCapabilities(kv, nodes, mergeObj(inOpts, {schema: schema, edition: edition, refs: depOpts.refs, secrets: secrets}));

			state = {
				snapshotId: inOpts.snapshotId || 'R_LIVE',
				epoch: mergeObj(DEFAULT_EPOCH, inOpts.epoch || {}),
				schema: schema,
				edition: edition,
				view: inOpts.view || 'saved',
				kv: kv,
				loadedKv: isObj(inOpts.loadedKv) ? deepClone(inOpts.loadedKv) : null,
				nodes: nodes,
				hasExplicitNodes: Array.isArray(inOpts.nodes),
				mainMode: mainMode,
				entry6: entry6,
				dnsHijack: dnsHijack,
				explicitCapabilities: isObj(inOpts.capabilities) ? deepClone(inOpts.capabilities) : null,
				capabilities: caps,
				neighbors: isObj(inOpts.neighbors) ? deepClone(inOpts.neighbors) : {},
				probes: Array.isArray(inOpts.probes) ? deepClone(inOpts.probes) : [],
				previewTargets: Array.isArray(inOpts.previewTargets) && inOpts.previewTargets.length === 2 ? inOpts.previewTargets.slice() : ['tv', 'phone'],
				lanClients: extractLanClients({lanClients: inOpts.lanClients, clientList: inOpts.clientList, neighbors: inOpts.neighbors}, secrets),
				secrets: secrets,
				systemLocator: inOpts.systemLocator,
				systemIdentity: inOpts.systemIdentity,
				systemUid: inOpts.systemUid,
				anytlsUdp: inOpts.anytlsUdp !== undefined ? inOpts.anytlsUdp : kv.ss_basic_anytls_udp,
				rules: Array.isArray(inOpts.rules) ? deepClone(inOpts.rules) : []
			};
			baseline = {
				rows: deepClone(parsed.rows),
				defaults: deepClone(parsed.defaults)
			};
			draft = {
				rows: deepClone(parsed.rows),
				defaults: deepClone(parsed.defaults)
			};
			addForm = defaultAddForm();
			editSession = null;
			pendingQuicConfirm = null;
			pendingScopeConfirm = null;
			pendingMacUnbind = null;
			lastNotice = '';
		}

		initStateFromOpts(opts);

		function notify() {
			for (var i = 0; i < listeners.length; i++) {
				try { listeners[i](); } catch (e) {}
			}
		}

		function nextRowIndex() {
			var maxIdx = 0, i;
			for (i = 0; i < baseline.rows.length; i++) if (baseline.rows[i].index > maxIdx) maxIdx = baseline.rows[i].index;
			for (i = 0; i < draft.rows.length; i++) if (draft.rows[i].index > maxIdx) maxIdx = draft.rows[i].index;
			return maxIdx + 1;
		}

		function findDraftRow(index) {
			var idx = Number(index);
			for (var i = 0; i < draft.rows.length; i++) {
				if (draft.rows[i].index === idx) return {pos: i, row: draft.rows[i]};
			}
			return null;
		}

		function runCurrentNormalize(extra) {
			var curState = mergeObj(state, {rows: draft.rows, defaults: draft.defaults});
			return runAclNormalize(curState, extra || {}, depOpts);
		}

		function buildDiagHandoff(rowOrDefault, family) {
			var fam = strVal(family, '4') === '6' ? '6' : '4';
			var isDef = !rowOrDefault || rowOrDefault === 'default' || rowOrDefault.kind === 'default';
			var devId = isDef ? 'default' : strVal(rowOrDefault.id || ('acl_' + rowOrDefault.index), 'default');
			var payload = {
				source: 'acl',
				device: devId,
				family: fam,
				ip: isDef ? '' : trimStr(rowOrDefault.ip),
				mac: isDef ? '' : normMac(rowOrDefault.mac),
				name: isDef ? '其余设备（默认规则）' : redactText(strVal(rowOrDefault.name, devId), state.secrets),
				hash: '#diag',
				params: {
					device: devId,
					family: fam,
					source: 'acl'
				}
			};
			return redactTree(payload, state.secrets);
		}

		function emitNetworkSync() {
			var payload = buildNetworkSyncPayload();
			lastNetworkSyncPayload = payload;
			if (onNetworkSync) {
				try { onNetworkSync(deepClone(payload)); } catch (e) {}
			}
			return payload;
		}

		function buildNetworkSyncPayload() {
			var normRes = runCurrentNormalize({});
			var validCount = 0;
			var invalidIndexes = [];
			var defEffMode = state.mainMode;
			var defDormantBypass = false;
			var ev = normRes.ok ? 'predicted' : 'unknown';
			if (normRes.ok) {
				var d = normRes.envelope.data;
				for (var i = 0; i < d.acl4.length; i++) {
					if (d.acl4[i].kind === 'row') {
						if (d.acl4[i].valid) validCount++;
						else invalidIndexes.push(d.acl4[i].index);
					}
				}
				defEffMode = d.defaultRow.effective.mode;
				defDormantBypass = validCount === 0 && normalizeAclDefaultRawMode(draft.defaults.mode) === '0';
			}
			var cleanRows = [];
			for (var ri = 0; ri < draft.rows.length; ri++) {
				var r = draft.rows[ri];
				cleanRows.push({
					index: r.index,
					id: r.id,
					match: strVal(r.match, ''),
					ip: strVal(r.ip, ''),
					mac: strVal(r.mac, ''),
					name: redactText(strVal(r.name, ''), state.secrets),
					mode: strVal(r.mode, ''),
					port: strVal(r.port, ''),
					udp: r.udp,
					quic: r.quic
				});
			}
			return redactTree({
				source: 'acl-editor',
				ok: normRes.ok,
				dependencyMissing: normRes.dependencyMissing,
				effectiveDeviceCount: validCount,
				validRowCount: validCount,
				invalidRowCount: invalidIndexes.length,
				storedRowCount: draft.rows.length,
				hasExceptions: validCount > 0,
				defaultEffectiveMode: defEffMode,
				defaultEffectiveModeLabel: getModeLabel(defEffMode),
				defaultDormantBypass: defDormantBypass,
				pendingRepairIndexes: invalidIndexes,
				aclRows: cleanRows,
				aclDefaults: deepClone(draft.defaults),
				evidence: ev,
				writes: 0
			}, state.secrets);
		}

		function getScopeSummary() {
			return buildNetworkSyncPayload();
		}

		function getDraftDiff() {
			return redactTree(buildSubmitKvPatch(baseline, draft), state.secrets);
		}

		/* Build full redacted ViewModel */
		function getViewModel() {
			var normRes = runCurrentNormalize({});
			var draftDiff = getDraftDiff();
			if (!normRes.ok) {
				return redactTree({
					ok: false,
					dependencyMissing: normRes.dependencyMissing,
					dependencyError: normRes.envelope ? normRes.envelope.data : dependencyMissingEnvelope('acl.normalize', 'Fss4Acl').data,
					evidence: 'unknown',
					edition: state.edition,
					schema: state.schema,
					snapshotId: state.snapshotId,
					mainMode: state.mainMode,
					mainModeLabel: getModeLabel(state.mainMode),
					entry6: state.entry6,
					dnsHijack: state.dnsHijack,
					capabilities: deepClone(state.capabilities),
					defaultRow: null,
					rows: [],
					overlaps: [],
					lanClients: deepClone(state.lanClients),
					addForm: deepClone(addForm),
					addFormPreview: null,
					editSession: null,
					pendingQuicConfirm: null,
					pendingScopeConfirm: null,
					pendingMacUnbind: null,
					lastNotice: lastNotice || '依赖模块 Fss4Acl 缺失（DEPENDENCY_MISSING），已按 Fail-Closed 保护拦截编辑与预览。',
					draftDiff: draftDiff,
					scopeSummary: buildNetworkSyncPayload(),
					focusedTarget: deepClone(focusedTarget),
					writes: 0
				}, state.secrets);
			}

			var data = normRes.envelope.data;
			var defItem4 = data.defaultRow;
			var defItem6 = data.acl6[data.acl6.length - 1];
			var defHijack = data.hijack[data.hijack.length - 1];
			var defExt = data.ext[data.ext.length - 1];
			var validRowCount = 0;
			var invalidRowCount = 0;
			var i, j;
			for (i = 0; i < data.acl4.length; i++) {
				if (data.acl4[i].kind === 'row') {
					if (data.acl4[i].valid) validRowCount++;
					else invalidRowCount++;
				}
			}
			var hasExceptions = validRowCount > 0;
			var normDefMode = normalizeAclDefaultRawMode(draft.defaults.mode);
			var dormantBypass = !hasExceptions && normDefMode === '0';
			var legacyFollow = isLegacyDefaultFollowProfile(draft.defaults);
			var defEff = defItem4.effective;
			var defRawUdp = draft.defaults.udp === '1' ? '1' : '0';
			var defRawQuic = draft.defaults.quic === '0' ? '0' : '1';
			var defRawPorts = draft.defaults.ports || (legacyFollow ? '22,80,443,8080,8443' : fallbackPortsForMode(defEff.mode));

			var defaultRowVm = {
				id: 'default',
				kind: 'default',
				title: hasExceptions ? '其余设备（默认规则）' : '所有主机（零例外默认范围）',
				hasExceptions: hasExceptions,
				validRowCount: validRowCount,
				storedRowCount: draft.rows.length,
				invalidRowCount: invalidRowCount,
				dormantBypass: dormantBypass,
				dormantNotice: dormantBypass ? '零例外时有效默认强制跟随主模式（' + getModeLabel(state.mainMode) + '）；原绕过值（0）保留为休眠值，新增首条有效例外后自动恢复为其余设备绕过。' : '',
				legacyFollow: legacyFollow,
				legacyFollowNotice: legacyFollow ? '旧默认跟随格式（format != 2）：有效 UDP 固定关闭、有效端口为 22,80,443,8080,8443；保存修改后升级为格式 2 显式值。' : '',
				raw: {
					mode: draft.defaults.mode,
					normalizedMode: normDefMode,
					format: draft.defaults.format,
					ports: draft.defaults.ports,
					udp: defRawUdp,
					quic: defRawQuic
				},
				effective: {
					mode: defEff.mode,
					modeLabel: getModeLabel(defEff.mode),
					modeSource: defEff.modeSource,
					ports: defEff.ports,
					portsSource: defEff.portsSource,
					udp: Boolean(defEff.udp),
					blockQuic: Boolean(defEff.blockQuic),
					udpLocked: Boolean(defEff.udpLocked || defEff.mode === 0),
					quicLocked: Boolean(defEff.quicLocked || defEff.mode === 0),
					portForced: Boolean(defEff.portForced),
					quicLinkedFix: Boolean(defEff.quicLinkedFix),
					bypassInactive: defEff.mode === 0,
					action4: defEff.action,
					action6: defItem6 ? defItem6.effective.action : 'none'
				},
				submitted: {
					ss_acl_default_mode: normDefMode,
					ss_acl_default_mode_format: legacyFollow ? (draft.defaults.format || '1') : '2',
					ss_acl_default_ports: legacyFollow ? defEff.ports : defRawPorts,
					ss_acl_default_udp: legacyFollow ? '0' : defRawUdp,
					ss_acl_default_quic: defRawQuic
				},
				lockReasons: describeLockReasons(defEff, state.capabilities),
				modeCandidates: getDefaultModeCandidates(hasExceptions, state.mainMode),
				portCandidates: buildPortCandidates(draft.defaults.ports || defEff.ports),
				ipv4Summary: 'IPv4 默认：' + getModeLabel(defEff.mode) + ' · 端口 ' + defEff.ports + ' · UDP ' + (defEff.udp ? '开' : '关') + ' · QUIC ' + (defEff.mode === 0 ? '失效（直连）' : (defEff.blockQuic ? '屏蔽' : '放行')),
				ipv6Summary: state.entry6
					? ('IPv6 默认：' + getModeLabel(defEff.mode) + '（' + (defItem6 ? defItem6.effective.action : 'none') + '）')
					: '业务 IPv6 已关闭（ENTRY6_DISABLED），保留默认配置',
				hijack: deepClone(defHijack),
				ext: deepClone(defExt),
				diagHandoff4: buildDiagHandoff('default', '4'),
				diagHandoff6: buildDiagHandoff('default', '6')
			};

			var overlapInfo = analyzeRuleOverlaps(draft.rows, data.acl4, state.neighbors);
			var rowVms = [];
			for (i = 0; i < draft.rows.length; i++) {
				var r = draft.rows[i];
				var it4 = null, it6 = null, hj = null, ex = null;
				for (j = 0; j < data.acl4.length; j++) if (data.acl4[j].kind === 'row' && data.acl4[j].index === r.index) { it4 = data.acl4[j]; break; }
				for (j = 0; j < data.acl6.length; j++) if (data.acl6[j].kind === 'row' && data.acl6[j].index === r.index) { it6 = data.acl6[j]; break; }
				for (j = 0; j < data.hijack.length; j++) if (data.hijack[j].kind === 'row' && data.hijack[j].index === r.index) { hj = data.hijack[j]; break; }
				for (j = 0; j < data.ext.length; j++) if (data.ext[j].kind === 'row' && data.ext[j].index === r.index) { ex = data.ext[j]; break; }

				var srcEval = evaluateMatchModeSource(r.match, r.ip, r.mac, {neighbors: state.neighbors, entry6: state.entry6, allowNeighborMac: true});
				var isValid = Boolean(it4 && it4.valid && it4.effective);
				var reff = isValid ? it4.effective : null;
				var rowRawUdp = r.udp === '1' ? '1' : (r.udp === '0' ? '0' : (draft.defaults.udpAll === '1' ? '1' : '0'));
				var rowRawQuic = r.quic === '0' ? '0' : (r.quic === '1' ? '1' : (draft.defaults.blockQuic === '0' ? '0' : '1'));
				var rowIssues = [];
				for (j = 0; j < data.issues.length; j++) {
					if (data.issues[j].path && data.issues[j].path.indexOf('rows.' + r.index + '.') === 0) {
						rowIssues.push(deepClone(data.issues[j]));
					}
				}
				var ipv6FallbackNote = '';
				if (!isValid) {
					ipv6FallbackNote = '待修规则不参与 IPv4/IPv6 编译，已跳过并交由后续规则或默认规则处理。';
				} else if (it6 && it6.applicable) {
					ipv6FallbackNote = 'IPv6 按源 MAC（' + reff.mac + '）生效：' + getModeLabel(reff.mode) + '。';
				} else if (!state.entry6) {
					ipv6FallbackNote = '业务 IPv6 入口已关闭（ENTRY6_DISABLED），保留规则不生效。';
				} else if (it6 && it6.notEnteredReason === 'MAC_UNAVAILABLE') {
					ipv6FallbackNote = '自动兼容行缺少 MAC（MAC_UNAVAILABLE）：IPv6 不命中本行，回落至后续规则或默认规则（' + getModeLabel(defEff.mode) + '）。';
				} else if (it6 && (it6.notEnteredReason === 'IP_MODE_NO_IPV6' || it6.notEnteredReason === 'IP_MAC_MODE_NO_IPV6' || it6.notEnteredReason === 'CIDR_NO_IPV6')) {
					ipv6FallbackNote = '不生成 MAC 专属 IPv6 规则（' + it6.notEnteredReason + '）：该设备 IPv6 回落至后续 MAC 规则或默认规则（' + getModeLabel(defEff.mode) + '）。';
				}

				var submittedRow = {};
				submittedRow['ss_acl_ip_' + r.index] = trimStr(r.ip);
				submittedRow['ss_acl_mac_' + r.index] = strVal(r.match, '') === 'ip' ? '' : (normMac(r.mac) || trimStr(r.mac));
				submittedRow['ss_acl_name_' + r.index] = redactText(strVal(r.name, ''), state.secrets);
				submittedRow['ss_acl_mode_' + r.index] = arrHas(VALID_DEVICE_MODES, strVal(r.mode, '')) ? strVal(r.mode, '') : strVal(r.mode, '');
				submittedRow['ss_acl_port_' + r.index] = strVal(r.port, '');
				if (r.udp !== null && r.udp !== undefined) submittedRow['ss_acl_udp_' + r.index] = rowRawUdp;
				if (r.quic !== null && r.quic !== undefined) submittedRow['ss_acl_quic_' + r.index] = rowRawQuic;
				if (strVal(r.match, '') !== '' || r.hadMatchKey) {
					submittedRow['ss_acl_match_' + r.index] = strVal(r.match, '');
				}

				rowVms.push({
					index: r.index,
					id: r.id,
					position: i,
					name: redactText(strVal(r.name, r.index + '号机'), state.secrets),
					matchMode: strVal(r.match, ''),
					matchLabel: getMatchModeLabel(r.match),
					status: isValid ? 'valid' : 'pending_repair',
					valid: isValid,
					errorCode: isValid ? null : (it4 ? it4.reason : 'ACL_INVALID'),
					errorMessage: isValid ? '' : (srcEval.reason || '规则字段无效（' + (it4 ? it4.reason : 'ACL_INVALID') + '），保留为待修。'),
					issues: rowIssues,
					raw: {
						match: strVal(r.match, ''),
						ip: strVal(r.ip, ''),
						mac: strVal(r.mac, ''),
						name: redactText(strVal(r.name, ''), state.secrets),
						mode: strVal(r.mode, ''),
						port: strVal(r.port, ''),
						udp: r.udp === null || r.udp === undefined ? null : rowRawUdp,
						quic: r.quic === null || r.quic === undefined ? null : rowRawQuic,
						inheritedUdp: rowRawUdp,
						inheritedQuic: rowRawQuic
					},
					effective: isValid ? {
						match: reff.match,
						ip: reff.ip,
						mac: reff.mac,
						macOrigin: reff.macOrigin,
						sourceRule4: reff.sourceRule,
						sourceRule6: it6 && it6.effective ? it6.effective.sourceRule : null,
						mode: reff.mode,
						modeLabel: getModeLabel(reff.mode),
						ports: reff.ports,
						udp: Boolean(reff.udp),
						blockQuic: Boolean(reff.blockQuic),
						udpLocked: Boolean(reff.udpLocked || reff.mode === 0),
						quicLocked: Boolean(reff.quicLocked || reff.mode === 0),
						portForced: Boolean(reff.portForced),
						quicLinkedFix: Boolean(reff.quicLinkedFix),
						bypassInactive: reff.mode === 0,
						ipv6Applicable: Boolean(it6 && it6.applicable),
						ipv6NotEnteredReason: it6 ? it6.notEnteredReason : null,
						extApplicable: Boolean(ex && ex.applicable),
						extReason: ex ? ex.reason : null,
						hijackAction4: hj && hj.effective ? hj.effective.action4 : 'none',
						hijackAction6: hj && hj.effective ? hj.effective.action6 : 'none'
					} : null,
					submitted: submittedRow,
					lockReasons: isValid ? describeLockReasons(reff, state.capabilities) : [],
					ipv4Summary: isValid
						? ('IPv4: ' + reff.sourceRule + ' -> ' + getModeLabel(reff.mode) + ' · 端口 ' + reff.ports + ' · UDP ' + (reff.udp ? '开' : '关') + ' · QUIC ' + (reff.mode === 0 ? '失效' : (reff.blockQuic ? '屏蔽' : '放行')))
						: ('待修（' + (it4 ? it4.reason : 'ACL_INVALID') + '）：未编译，绝不生成通配规则'),
					ipv6Summary: ipv6FallbackNote,
					ipv6FallbackNote: ipv6FallbackNote,
					extSummary: ex && ex.applicable ? ('路由器 EXT 标记：' + ex.effective.mark) : ('不写入路由器 EXT（' + (ex ? ex.reason : 'EXT_NO_IP_MARK') + '）'),
					dnsHijackSummary: hj && hj.effective ? ('DNS 劫持 IPv4=' + hj.effective.action4 + ' / IPv6=' + hj.effective.action6) : 'DNS 劫持跳过（待修）',
					overlaps: own(overlapInfo.byRowIndex, String(r.index)) ? deepClone(overlapInfo.byRowIndex[String(r.index)]) : [],
					diagHandoff4: buildDiagHandoff(r, '4'),
					diagHandoff6: buildDiagHandoff(r, '6')
				});
			}

			var addSourcePreview = evaluateMatchModeSource(addForm.match, addForm.ip, addForm.mac, {neighbors: state.neighbors, entry6: state.entry6, allowNeighborMac: false});
			var addPolicyPreview = computeUdpQuicPolicyMatrix({
				isDefault: false,
				mode: Number(addForm.mode || '2'),
				mainMode: state.mainMode,
				rawUdp: addForm.udp,
				rawQuic: addForm.quic,
				rawPort: addForm.port,
				udpCapable: state.capabilities.udp,
				mangleCapable: state.capabilities.mangle,
				lockReason: state.capabilities.lockReason
			}, depOpts);

			var editVm = null;
			if (editSession) {
				var editSourcePreview = evaluateMatchModeSource(editSession.working.match, editSession.working.ip, editSession.working.mac, {neighbors: state.neighbors, entry6: state.entry6, allowNeighborMac: false});
				var editPolicyPreview = computeUdpQuicPolicyMatrix({
					isDefault: false,
					mode: Number(editSession.working.mode || '2'),
					mainMode: state.mainMode,
					rawUdp: (editSession.working.udp !== null && editSession.working.udp !== undefined) ? editSession.working.udp : (draft.defaults.udpAll === '1' ? '1' : '0'),
					rawQuic: (editSession.working.quic !== null && editSession.working.quic !== undefined) ? editSession.working.quic : (draft.defaults.blockQuic === '0' ? '0' : '1'),
					rawPort: editSession.working.port,
					udpCapable: state.capabilities.udp,
					mangleCapable: state.capabilities.mangle,
					lockReason: state.capabilities.lockReason
				}, depOpts);
				editVm = {
					index: editSession.index,
					originalSnapshot: deepClone(editSession.originalSnapshot),
					working: deepClone(editSession.working),
					sourcePreview: editSourcePreview,
					policyPreview: editPolicyPreview,
					matchSwitchWarning: editSession.matchSwitchWarning || '',
					portCandidates: buildPortCandidates(editSession.working.port)
				};
			}

			return redactTree({
				ok: true,
				dependencyMissing: false,
				dependencyError: null,
				evidence: data.evidence || 'predicted',
				edition: state.edition,
				schema: state.schema,
				snapshotId: state.snapshotId,
				mainMode: state.mainMode,
				mainModeLabel: getModeLabel(state.mainMode),
				entry6: state.entry6,
				dnsHijack: state.dnsHijack,
				capabilities: deepClone(state.capabilities),
				deviceModeCandidates: getDeviceModeCandidates({edition: state.edition, capabilities: state.capabilities, mainMode: state.mainMode}),
				defaultRow: defaultRowVm,
				rows: rowVms,
				overlaps: overlapInfo.warnings,
				issues: deepClone(data.issues),
				acl4: deepClone(data.acl4),
				acl6: deepClone(data.acl6),
				hijack: deepClone(data.hijack),
				ext: deepClone(data.ext),
				lanClients: deepClone(state.lanClients),
				addForm: deepClone(addForm),
				addFormPreview: {source: addSourcePreview, policy: addPolicyPreview, portCandidates: buildPortCandidates(addForm.port)},
				editSession: editVm,
				pendingQuicConfirm: deepClone(pendingQuicConfirm),
				pendingScopeConfirm: deepClone(pendingScopeConfirm),
				pendingMacUnbind: deepClone(pendingMacUnbind),
				lastNotice: lastNotice,
				draftDiff: draftDiff,
				scopeSummary: buildNetworkSyncPayload(),
				focusedTarget: deepClone(focusedTarget),
				writes: 0
			}, state.secrets);
		}

		function failClosedIfMissing() {
			var AclMod = getAclDependency(depOpts);
			if (!AclMod || typeof AclMod.computeAclNormalizeEnvelope !== 'function') {
				return {ok: false, code: 'DEPENDENCY_MISSING', writes: 0, error: dependencyMissingEnvelope('acl.normalize', 'Fss4Acl').data};
			}
			return null;
		}

		/* Upgrade legacy format-1 default to format-2 using EFFECTIVE values (never activating hidden stale udp/ports!) */
		function upgradeLegacyDefaultIfNeeded() {
			if (isLegacyDefaultFollowProfile(draft.defaults)) {
				draft.defaults.udp = '0';
				draft.defaults.ports = '22,80,443,8080,8443';
				draft.defaults.format = '2';
			}
		}

		/* Default row operations */
		function setDefaultMode(mode) {
			var fail = failClosedIfMissing();
			if (fail) return fail;
			var vm = getViewModel();
			if (!vm.defaultRow.hasExceptions) {
				lastNotice = '零例外时有效默认强制跟随主模式，无法切换其余设备策略（原休眠绕过值保持不变）。';
				notify();
				return {ok: false, locked: true, reason: lastNotice, writes: 0};
			}
			var norm = normalizeAclDefaultRawMode(mode);
			upgradeLegacyDefaultIfNeeded();
			draft.defaults.mode = norm;
			draft.defaults.format = '2';
			lastNotice = '';
			emitNetworkSync();
			notify();
			return {ok: true, mode: norm, writes: 0};
		}

		function setDefaultPort(port) {
			var fail = failClosedIfMissing();
			if (fail) return fail;
			var vm = getViewModel();
			if (vm.defaultRow.effective.portForced) {
				lastNotice = vm.defaultRow.lockReasons[0] || '当前默认规则代理端口已固定为 all，无法修改。';
				notify();
				return {ok: false, locked: true, reason: lastNotice, writes: 0};
			}
			var p = trimStr(port);
			if (!validPortSpec(p)) {
				return {ok: false, code: 'ACL_INVALID', field: 'ss_acl_default_ports', writes: 0};
			}
			upgradeLegacyDefaultIfNeeded();
			draft.defaults.ports = p;
			draft.defaults.format = '2';
			lastNotice = '';
			emitNetworkSync();
			notify();
			return {ok: true, ports: p, writes: 0};
		}

		function toggleDefaultUdp(enabled) {
			var fail = failClosedIfMissing();
			if (fail) return fail;
			var vm = getViewModel();
			if (vm.defaultRow.effective.udpLocked) {
				lastNotice = vm.defaultRow.lockReasons[0] || '当前默认规则 UDP 已锁定，无法修改（保留原始选择）。';
				notify();
				return {ok: false, locked: true, reason: lastNotice, writes: 0};
			}
			upgradeLegacyDefaultIfNeeded();
			var nextUdp = enabled ? '1' : '0';
			var quicAutoReverted = false;
			draft.defaults.udp = nextUdp;
			draft.defaults.format = '2';
			if (nextUdp === '0' && draft.defaults.quic === '0') {
				draft.defaults.quic = '1';
				quicAutoReverted = true;
				lastNotice = UDP_DISABLE_QUIC_REVERT_NOTICE;
			} else {
				lastNotice = '';
			}
			emitNetworkSync();
			notify();
			return {ok: true, udp: nextUdp, quic: draft.defaults.quic, quicAutoReverted: quicAutoReverted, notice: lastNotice, writes: 0};
		}

		function requestDefaultQuicToggle(blockQuic) {
			var fail = failClosedIfMissing();
			if (fail) return fail;
			var vm = getViewModel();
			if (vm.defaultRow.effective.quicLocked) {
				lastNotice = vm.defaultRow.lockReasons[0] || '当前默认规则 QUIC 已锁定，无法修改（保留原始选择）。';
				notify();
				return {ok: false, locked: true, reason: lastNotice, writes: 0};
			}
			if (blockQuic) {
				upgradeLegacyDefaultIfNeeded();
				draft.defaults.quic = '1';
				draft.defaults.format = '2';
				pendingQuicConfirm = null;
				lastNotice = '';
				emitNetworkSync();
				notify();
				return {ok: true, quic: '1', confirmRequired: false, writes: 0};
			}
			var udpOn = Boolean(vm.defaultRow.effective.udp);
			var promptKind = udpOn ? 'udpOn' : 'udpOff';
			pendingQuicConfirm = {
				target: 'default',
				udpEffective: udpOn,
				promptKind: promptKind,
				message: QUIC_DISABLE_PROMPTS[promptKind],
				previousRawQuic: draft.defaults.quic === '0' ? '0' : '1',
				defaultAction: 'cancel'
			};
			notify();
			return {ok: true, confirmRequired: true, promptKind: promptKind, message: pendingQuicConfirm.message, writes: 0};
		}

		function applyTargetQuic(target, nextVal) {
			if (target === 'default') {
				upgradeLegacyDefaultIfNeeded();
				draft.defaults.quic = nextVal;
				draft.defaults.format = '2';
				emitNetworkSync();
				return;
			}
			if (target === 'add') {
				addForm.quic = nextVal;
				return;
			}
			if (target === 'edit' && editSession) {
				editSession.working.quic = nextVal;
				editSession.quicTouched = true;
				return;
			}
			var m = /^row:(\d+)$/.exec(strVal(target, ''));
			if (m) {
				var found = findDraftRow(Number(m[1]));
				if (found) {
					found.row.quic = nextVal;
					emitNetworkSync();
				}
			}
		}

		function confirmQuicToggle() {
			var fail = failClosedIfMissing();
			if (fail) return fail;
			if (!pendingQuicConfirm) return {ok: false, code: 'NO_PENDING_CONFIRM', writes: 0};
			var t = pendingQuicConfirm.target;
			var kind = pendingQuicConfirm.promptKind;
			pendingQuicConfirm = null;
			applyTargetQuic(t, '0');
			lastNotice = kind === 'udpOff'
				? '已确认关闭 QUIC 屏蔽（UDP 未开启，注意 HTTP/3 直连风险；原始偏好已记录为 0）。'
				: '已确认关闭 QUIC 屏蔽（QUIC 流量将经代理转发；原始偏好已记录为 0）。';
			notify();
			return {ok: true, target: t, quic: '0', promptKind: kind, writes: 0};
		}

		function cancelQuicToggle() {
			if (!pendingQuicConfirm) return {ok: false, code: 'NO_PENDING_CONFIRM', writes: 0};
			var t = pendingQuicConfirm.target;
			var prevQ = pendingQuicConfirm.previousRawQuic;
			pendingQuicConfirm = null;
			/* Cancel must NOT mutate draft (zero dirty diff on cancel!) */
			lastNotice = '已取消关闭 QUIC 屏蔽，保持原设置不变（零修改）。';
			notify();
			return {ok: true, target: t, quic: prevQ, restored: true, writes: 0};
		}

		/* Per-row direct UDP/QUIC toggles */
		function toggleRowUdp(index, enabled) {
			var fail = failClosedIfMissing();
			if (fail) return fail;
			var found = findDraftRow(index);
			if (!found) return {ok: false, code: 'ROW_NOT_FOUND', writes: 0};
			var vm = getViewModel();
			var rVm = null;
			for (var i = 0; i < vm.rows.length; i++) if (vm.rows[i].index === Number(index)) { rVm = vm.rows[i]; break; }
			if (rVm && rVm.effective && rVm.effective.udpLocked) {
				lastNotice = rVm.lockReasons[0] || '当前行 UDP 已锁定，无法修改（保留原始选择）。';
				notify();
				return {ok: false, locked: true, reason: lastNotice, writes: 0};
			}
			var nextUdp = enabled ? '1' : '0';
			var quicAutoReverted = false;
			var rowQuicWasOff = found.row.quic === '0' || (found.row.quic === null && draft.defaults.blockQuic === '0');
			found.row.udp = nextUdp;
			if (nextUdp === '0' && rowQuicWasOff) {
				found.row.quic = '1';
				quicAutoReverted = true;
				lastNotice = UDP_DISABLE_QUIC_REVERT_NOTICE;
			} else {
				lastNotice = '';
			}
			emitNetworkSync();
			notify();
			return {ok: true, index: Number(index), udp: nextUdp, quic: found.row.quic, quicAutoReverted: quicAutoReverted, notice: lastNotice, writes: 0};
		}

		function requestRowQuicToggle(index, blockQuic) {
			var fail = failClosedIfMissing();
			if (fail) return fail;
			var found = findDraftRow(index);
			if (!found) return {ok: false, code: 'ROW_NOT_FOUND', writes: 0};
			var vm = getViewModel();
			var rVm = null;
			for (var i = 0; i < vm.rows.length; i++) if (vm.rows[i].index === Number(index)) { rVm = vm.rows[i]; break; }
			if (rVm && rVm.effective && rVm.effective.quicLocked) {
				lastNotice = rVm.lockReasons[0] || '当前行 QUIC 已锁定，无法修改（保留原始选择）。';
				notify();
				return {ok: false, locked: true, reason: lastNotice, writes: 0};
			}
			if (blockQuic) {
				found.row.quic = '1';
				pendingQuicConfirm = null;
				lastNotice = '';
				emitNetworkSync();
				notify();
				return {ok: true, quic: '1', confirmRequired: false, writes: 0};
			}
			var udpOn = Boolean(rVm && rVm.effective && rVm.effective.udp);
			var promptKind = udpOn ? 'udpOn' : 'udpOff';
			pendingQuicConfirm = {
				target: 'row:' + String(index),
				udpEffective: udpOn,
				promptKind: promptKind,
				message: QUIC_DISABLE_PROMPTS[promptKind],
				previousRawQuic: found.row.quic === '0' ? '0' : '1',
				defaultAction: 'cancel'
			};
			notify();
			return {ok: true, confirmRequired: true, promptKind: promptKind, message: pendingQuicConfirm.message, writes: 0};
		}

		/* Add form controls */
		function setAddFormField(field, value, fieldOpts) {
			fieldOpts = fieldOpts || {};
			if (!own(addForm, field)) return {ok: false, code: 'UNKNOWN_FIELD', writes: 0};
			if (field === 'mode') {
				var mStr = strVal(value, '');
				if (!arrHas(VALID_DEVICE_MODES, mStr)) {
					return {ok: false, code: 'INVALID_DEVICE_MODE', reason: '设备行仅允许 0/1/2/3/5/7，禁止写入 follow。', writes: 0};
				}
				if (state.mainMode === 6 && mStr !== '0') {
					lastNotice = '主模式为回国模式（6）时设备行候选仅允许不通过代理（0）。';
					if (!fieldOpts.silent) notify();
					return {ok: false, code: 'INVALID_DEVICE_MODE', reason: lastNotice, writes: 0};
				}
				addForm.mode = mStr;
			} else if (field === 'port') {
				var addPortPol = computeUdpQuicPolicyMatrix({
					isDefault: false, mode: Number(addForm.mode || '2'), mainMode: state.mainMode,
					rawUdp: addForm.udp, rawQuic: addForm.quic, rawPort: addForm.port,
					udpCapable: state.capabilities.udp, mangleCapable: state.capabilities.mangle,
					lockReason: state.capabilities.lockReason
				}, depOpts);
				if (addPortPol.ok && addPortPol.portForced) {
					lastNotice = addPortPol.lockReasons[0] || '当前新增表单代理端口已固定为 all，无法修改。';
					if (!fieldOpts.silent) notify();
					return {ok: false, locked: true, reason: lastNotice, writes: 0};
				}
				addForm.port = strVal(value, '');
			} else if (field === 'udp') {
				var addUdpPol = computeUdpQuicPolicyMatrix({
					isDefault: false, mode: Number(addForm.mode || '2'), mainMode: state.mainMode,
					rawUdp: addForm.udp, rawQuic: addForm.quic, rawPort: addForm.port,
					udpCapable: state.capabilities.udp, mangleCapable: state.capabilities.mangle,
					lockReason: state.capabilities.lockReason
				}, depOpts);
				if (addUdpPol.ok && addUdpPol.udpLocked) {
					lastNotice = addUdpPol.lockReasons[0] || '当前新增表单 UDP 已锁定，无法修改。';
					if (!fieldOpts.silent) notify();
					return {ok: false, locked: true, reason: lastNotice, writes: 0};
				}
				var nextU = (value === true || value === '1') ? '1' : '0';
				addForm.udp = nextU;
				if (nextU === '0' && addForm.quic === '0') {
					addForm.quic = '1';
					lastNotice = UDP_DISABLE_QUIC_REVERT_NOTICE;
				}
			} else if (field === 'quic') {
				var blk = (value === true || value === '1');
				var pol = computeUdpQuicPolicyMatrix({
					isDefault: false, mode: Number(addForm.mode || '2'), mainMode: state.mainMode,
					rawUdp: addForm.udp, rawQuic: addForm.quic, rawPort: addForm.port,
					udpCapable: state.capabilities.udp, mangleCapable: state.capabilities.mangle,
					lockReason: state.capabilities.lockReason
				}, depOpts);
				if (!pol.ok || pol.quicLocked) {
					lastNotice = (pol.ok && pol.lockReasons[0]) || '当前新增表单 QUIC 已锁定，无法修改（保留原始选择）。';
					if (!fieldOpts.silent) notify();
					return {ok: false, locked: true, reason: lastNotice, writes: 0};
				}
				if (!blk) {
					var pk = pol.effective.udp ? 'udpOn' : 'udpOff';
					pendingQuicConfirm = {
						target: 'add', udpEffective: pol.effective.udp, promptKind: pk,
						message: QUIC_DISABLE_PROMPTS[pk], previousRawQuic: addForm.quic === '0' ? '0' : '1', defaultAction: 'cancel'
					};
					if (!fieldOpts.silent) notify();
					return {ok: true, confirmRequired: true, promptKind: pk, message: pendingQuicConfirm.message, writes: 0};
				}
				addForm.quic = '1';
			} else {
				addForm[field] = strVal(value, '');
			}
			if (!fieldOpts.silent) notify();
			return {ok: true, field: field, value: addForm[field], writes: 0};
		}

		function selectLanClient(clientIndexOrIp, target) {
			var picked = null, i;
			if (typeof clientIndexOrIp === 'number' && clientIndexOrIp >= 0 && clientIndexOrIp < state.lanClients.length) {
				picked = state.lanClients[clientIndexOrIp];
			} else {
				var needle = trimStr(clientIndexOrIp);
				for (i = 0; i < state.lanClients.length; i++) {
					if (state.lanClients[i].ip === needle || state.lanClients[i].mac === needle.toLowerCase()) {
						picked = state.lanClients[i];
						break;
					}
				}
			}
			if (!picked) return {ok: false, code: 'CLIENT_NOT_FOUND', writes: 0};
			var formTarget = (target === 'edit' && editSession) ? editSession.working : addForm;
			formTarget.ip = picked.ip;
			formTarget.mac = picked.mac;
			formTarget.name = picked.name;
			if (formTarget === addForm) addForm.selectedClient = picked.ip || picked.mac;
			lastNotice = '已带入在线客户端：' + picked.name + '（IP: ' + (picked.ip || '空') + '，MAC: ' + (picked.mac || '空') + '）。';
			notify();
			return {ok: true, client: deepClone(picked), writes: 0};
		}

		/* Add row with strict #108 validation + Decision F 0->1 scope expansion gate */
		function requestAddRow(rowOverride) {
			var fail = failClosedIfMissing();
			if (fail) return fail;
			var src = isObj(rowOverride) ? mergeObj(addForm, rowOverride) : deepClone(addForm);
			var modeStr = strVal(src.mode, '');
			if (!arrHas(VALID_DEVICE_MODES, modeStr)) {
				lastNotice = '设备行模式仅允许 0/1/2/3/5/7，严禁向设备行写入 follow。';
				notify();
				return {ok: false, code: 'INVALID_DEVICE_MODE', writes: 0};
			}
			if (state.mainMode === 6 && modeStr !== '0') {
				lastNotice = '主模式为回国模式（6）时新增设备行仅允许不通过代理（0）。';
				notify();
				return {ok: false, code: 'INVALID_DEVICE_MODE', reason: lastNotice, writes: 0};
			}
			var matchStr = strVal(src.match, '');
			var check = evaluateMatchModeSource(matchStr, src.ip, src.mac, {neighbors: state.neighbors, entry6: state.entry6, allowNeighborMac: false});
			if (!check.ok) {
				lastNotice = check.reason;
				notify();
				return {ok: false, code: check.code, field: check.field, reason: check.reason, writes: 0};
			}
			var idx = nextRowIndex();
			var candidateRow = {
				index: idx,
				id: 'acl_' + idx,
				match: matchStr,
				ip: trimStr(src.ip),
				mac: matchStr === 'ip' ? '' : (normMac(src.mac) || trimStr(src.mac)),
				name: trimStr(src.name),
				mode: modeStr,
				port: trimStr(src.port) || fallbackPortsForMode(Number(modeStr)),
				udp: src.udp === '1' ? '1' : '0',
				quic: src.quic === '0' ? '0' : '1',
				hadMatchKey: matchStr !== ''
			};
			var dual = buildDualPreviewProbes(candidateRow, draft.rows, state);
			var prevRes = runCurrentNormalize({
				probes: dual.probes,
				previewTargets: dual.previewTargets,
				draft: {op: 'upsert', index: idx, position: draft.rows.length, row: candidateRow, defaults: null, confirm: false}
			});
			if (!prevRes.ok) {
				return {ok: false, code: prevRes.envelope.data.code, writes: 0, error: prevRes.envelope.data};
			}
			var pv = prevRes.envelope.data.preview;
			if (pv.candidateError) {
				lastNotice = '新增设备校验失败：' + pv.candidateError;
				notify();
				return redactTree({ok: false, code: pv.candidateError, preview: deepClone(pv), writes: 0}, state.secrets);
			}
			if (!pv.allowed && !pv.confirmRequired) {
				lastNotice = '无法判定双设备范围影响（' + pv.reason + '），按安全策略阻止新增（零写入）。';
				notify();
				return redactTree({ok: false, code: pv.reason, blocked: true, confirmRequired: false, preview: deepClone(pv), writes: 0}, state.secrets);
			}
			if (pv.confirmRequired) {
				pendingScopeConfirm = {
					op: 'upsert',
					isEdit: false,
					index: idx,
					position: draft.rows.length,
					row: deepClone(candidateRow),
					preview: deepClone(pv),
					defaultAction: 'cancel',
					confirmRequired: true,
					reason: pv.reason,
					title: '首条例外范围变更预览（0 → 1，默认取消）',
					summary: '新增首条设备例外将激活其余设备的默认策略（' + getModeLabel(prevRes.envelope.data.after.acl4[prevRes.envelope.data.after.acl4.length - 1].effective.mode) + '），请核对双设备前后影响后确认；默认取消不写入。'
				};
				notify();
				return redactTree({
					ok: true,
					confirmRequired: true,
					defaultAction: 'cancel',
					reason: pv.reason,
					preview: deepClone(pv),
					writes: 0
				}, state.secrets);
			}
			draft.rows.push(candidateRow);
			addForm = defaultAddForm();
			lastNotice = '已将设备 #' + idx + ' 加入草稿（尚未写入 DBus）。';
			emitNetworkSync();
			notify();
			return redactTree({ok: true, added: true, confirmRequired: false, row: deepClone(candidateRow), preview: deepClone(pv), writes: 0}, state.secrets);
		}

		/* Edit existing row with immutable originalSnapshot & ip_mac -> ip warning */
		function beginEditRow(index) {
			var fail = failClosedIfMissing();
			if (fail) return fail;
			var found = findDraftRow(index);
			if (!found) return {ok: false, code: 'ROW_NOT_FOUND', writes: 0};
			var snap = deepClone(found.row);
			editSession = {
				index: found.row.index,
				originalSnapshot: snap,
				working: deepClone(found.row),
				preservedMacSnapshot: strVal(found.row.mac, ''),
				matchSwitchWarning: '',
				ipMacToIpConfirmed: false,
				udpTouched: false,
				quicTouched: false
			};
			pendingMacUnbind = null;
			notify();
			return redactTree({ok: true, index: found.row.index, snapshot: deepClone(snap), writes: 0}, state.secrets);
		}

		function setEditField(field, value, fieldOpts) {
			fieldOpts = fieldOpts || {};
			if (!editSession) return {ok: false, code: 'NO_EDIT_SESSION', writes: 0};
			if (field === 'mode') {
				if (!arrHas(VALID_DEVICE_MODES, strVal(value, ''))) {
					return {ok: false, code: 'INVALID_DEVICE_MODE', reason: '设备行仅允许 0/1/2/3/5/7，禁止写入 follow。', writes: 0};
				}
				editSession.working.mode = strVal(value, '');
			} else if (field === 'match') {
				var prevMatch = strVal(editSession.working.match, '');
				var nextMatch = strVal(value, '');
				if (editSession.working.mac) {
					editSession.preservedMacSnapshot = editSession.working.mac;
				}
				editSession.working.match = nextMatch;
				editSession.ipMacToIpConfirmed = false;
				if ((prevMatch === 'ip_mac' || editSession.originalSnapshot.match === 'ip_mac') && nextMatch === 'ip') {
					editSession.matchSwitchWarning = IP_MAC_TO_IP_WARNING;
				} else {
					editSession.matchSwitchWarning = '';
					if (nextMatch === 'ip_mac' && !editSession.working.mac && editSession.preservedMacSnapshot) {
						editSession.working.mac = editSession.preservedMacSnapshot;
					}
				}
			} else if (field === 'port') {
				var editPortPol = computeUdpQuicPolicyMatrix({
					isDefault: false, mode: Number(editSession.working.mode || '2'), mainMode: state.mainMode,
					rawUdp: (editSession.working.udp !== null && editSession.working.udp !== undefined) ? editSession.working.udp : (draft.defaults.udpAll === '1' ? '1' : '0'),
					rawQuic: (editSession.working.quic !== null && editSession.working.quic !== undefined) ? editSession.working.quic : (draft.defaults.blockQuic === '0' ? '0' : '1'),
					rawPort: editSession.working.port,
					udpCapable: state.capabilities.udp, mangleCapable: state.capabilities.mangle,
					lockReason: state.capabilities.lockReason
				}, depOpts);
				if (editPortPol.ok && editPortPol.portForced) {
					lastNotice = editPortPol.lockReasons[0] || '当前编辑行代理端口已固定为 all，无法修改。';
					if (!fieldOpts.silent) notify();
					return {ok: false, locked: true, reason: lastNotice, writes: 0};
				}
				editSession.working.port = strVal(value, '');
			} else if (field === 'udp') {
				var editUdpPol = computeUdpQuicPolicyMatrix({
					isDefault: false, mode: Number(editSession.working.mode || '2'), mainMode: state.mainMode,
					rawUdp: editSession.working.udp !== null ? editSession.working.udp : (draft.defaults.udpAll === '1' ? '1' : '0'),
					rawQuic: editSession.working.quic !== null ? editSession.working.quic : (draft.defaults.blockQuic === '0' ? '0' : '1'),
					rawPort: editSession.working.port,
					udpCapable: state.capabilities.udp, mangleCapable: state.capabilities.mangle,
					lockReason: state.capabilities.lockReason
				}, depOpts);
				if (editUdpPol.ok && editUdpPol.udpLocked) {
					lastNotice = editUdpPol.lockReasons[0] || '当前编辑行 UDP 已锁定，无法修改。';
					if (!fieldOpts.silent) notify();
					return {ok: false, locked: true, reason: lastNotice, writes: 0};
				}
				var nu = (value === true || value === '1') ? '1' : '0';
				var editQuicWasOff = editSession.working.quic === '0' || (editSession.working.quic === null && draft.defaults.blockQuic === '0');
				editSession.working.udp = nu;
				editSession.udpTouched = true;
				if (nu === '0' && editQuicWasOff) {
					editSession.working.quic = '1';
					editSession.quicTouched = true;
					lastNotice = UDP_DISABLE_QUIC_REVERT_NOTICE;
				}
			} else if (field === 'quic') {
				var bq = (value === true || value === '1');
				var epol = computeUdpQuicPolicyMatrix({
					isDefault: false, mode: Number(editSession.working.mode || '2'), mainMode: state.mainMode,
					rawUdp: (editSession.working.udp !== null && editSession.working.udp !== undefined) ? editSession.working.udp : (draft.defaults.udpAll === '1' ? '1' : '0'),
					rawQuic: (editSession.working.quic !== null && editSession.working.quic !== undefined) ? editSession.working.quic : (draft.defaults.blockQuic === '0' ? '0' : '1'),
					rawPort: editSession.working.port,
					udpCapable: state.capabilities.udp, mangleCapable: state.capabilities.mangle,
					lockReason: state.capabilities.lockReason
				}, depOpts);
				if (!epol.ok || epol.quicLocked) {
					lastNotice = (epol.ok && epol.lockReasons[0]) || '当前编辑行 QUIC 已锁定，无法修改（保留原始选择）。';
					if (!fieldOpts.silent) notify();
					return {ok: false, locked: true, reason: lastNotice, writes: 0};
				}
				if (!bq) {
					var epk = epol.effective.udp ? 'udpOn' : 'udpOff';
					pendingQuicConfirm = {
						target: 'edit', udpEffective: epol.effective.udp, promptKind: epk,
						message: QUIC_DISABLE_PROMPTS[epk],
						previousRawQuic: editSession.working.quic === '0' ? '0' : '1',
						defaultAction: 'cancel'
					};
					if (!fieldOpts.silent) notify();
					return {ok: true, confirmRequired: true, promptKind: epk, message: pendingQuicConfirm.message, writes: 0};
				}
				editSession.working.quic = '1';
				editSession.quicTouched = true;
			} else if (arrHas(ACL_FIELDS, field)) {
				editSession.working[field] = strVal(value, '');
				if (field === 'mac' && value) editSession.preservedMacSnapshot = strVal(value, '');
			} else {
				return {ok: false, code: 'UNKNOWN_FIELD', writes: 0};
			}
			if (!fieldOpts.silent) notify();
			return {ok: true, field: field, value: editSession.working[field], matchSwitchWarning: editSession.matchSwitchWarning, writes: 0};
		}

		function cancelEditRow() {
			if (!editSession) return {ok: false, code: 'NO_EDIT_SESSION', writes: 0};
			var restored = deepClone(editSession.originalSnapshot);
			var found = findDraftRow(editSession.index);
			if (found) draft.rows[found.pos] = restored;
			editSession = null;
			pendingMacUnbind = null;
			pendingQuicConfirm = null;
			lastNotice = '已取消编辑，恢复原字段（含原匹配方式与 MAC）。';
			notify();
			return redactTree({ok: true, cancelled: true, restored: restored, writes: 0}, state.secrets);
		}

		function commitEditRow(commitOpts) {
			var fail = failClosedIfMissing();
			if (fail) return fail;
			commitOpts = isObj(commitOpts) ? commitOpts : {};
			if (!editSession) return {ok: false, code: 'NO_EDIT_SESSION', writes: 0};
			var w = editSession.working;
			var orig = editSession.originalSnapshot;
			if (!arrHas(VALID_DEVICE_MODES, strVal(w.mode, ''))) {
				lastNotice = '设备行模式仅允许 0/1/2/3/5/7，严禁写入 follow。';
				notify();
				return {ok: false, code: 'INVALID_DEVICE_MODE', writes: 0};
			}
			var portClean = trimStr(w.port);
			if (portClean !== '' && !validPortSpec(portClean)) {
				lastNotice = '代理端口格式无效（允许 all 或逗号分隔 1..65535 端口）。';
				notify();
				return {ok: false, code: 'ACL_INVALID', field: 'port', reason: lastNotice, writes: 0};
			}
			var chk = evaluateMatchModeSource(w.match, w.ip, w.mac, {neighbors: state.neighbors, entry6: state.entry6, allowNeighborMac: false});
			if (!chk.ok) {
				lastNotice = chk.reason;
				notify();
				return {ok: false, code: chk.code, field: chk.field, reason: chk.reason, writes: 0};
			}
			var needsMacUnbindConfirm = orig.match === 'ip_mac' && w.match === 'ip' && Boolean(trimStr(orig.mac)) && !commitOpts.confirmMacUnbind && !editSession.ipMacToIpConfirmed;
			if (needsMacUnbindConfirm) {
				pendingMacUnbind = {
					index: editSession.index,
					fromMatch: 'ip_mac',
					toMatch: 'ip',
					previousMac: orig.mac,
					warning: IP_MAC_TO_IP_WARNING,
					defaultAction: 'cancel'
				};
				notify();
				return {ok: true, confirmMacUnbindRequired: true, warning: IP_MAC_TO_IP_WARNING, defaultAction: 'cancel', writes: 0};
			}

			var found = findDraftRow(editSession.index);
			if (!found) return {ok: false, code: 'ROW_NOT_FOUND', writes: 0};
			var nextRow = {
				index: editSession.index,
				id: orig.id || ('acl_' + editSession.index),
				match: strVal(w.match, ''),
				ip: trimStr(w.ip),
				mac: strVal(w.match, '') === 'ip' ? '' : (normMac(w.mac) || trimStr(w.mac)),
				name: trimStr(w.name),
				mode: strVal(w.mode, ''),
				port: portClean || fallbackPortsForMode(Number(w.mode)),
				udp: (editSession.udpTouched || (w.udp !== null && w.udp !== undefined)) ? (w.udp === '1' ? '1' : '0') : null,
				quic: (editSession.quicTouched || (w.quic !== null && w.quic !== undefined)) ? (w.quic === '0' ? '0' : '1') : null,
				hadMatchKey: orig.hadMatchKey || strVal(w.match, '') !== ''
			};

			/* Route commitEditRow through #108 Fss4Acl for full validation & Decision F 0->1 repair gate! */
			var dual = buildDualPreviewProbes(nextRow, draft.rows, state);
			var prevRes = runCurrentNormalize({
				probes: dual.probes,
				previewTargets: dual.previewTargets,
				draft: {op: 'upsert', index: nextRow.index, position: found.pos, row: nextRow, defaults: null, confirm: false}
			});
			if (!prevRes.ok) {
				return {ok: false, code: prevRes.envelope.data.code, writes: 0, error: prevRes.envelope.data};
			}
			var pv = prevRes.envelope.data.preview;
			if (pv.candidateError) {
				lastNotice = '修改设备校验失败：' + pv.candidateError;
				notify();
				return redactTree({ok: false, code: pv.candidateError, preview: deepClone(pv), writes: 0}, state.secrets);
			}
			if (!pv.allowed && !pv.confirmRequired) {
				lastNotice = '无法判定双设备范围影响（' + pv.reason + '），按安全策略阻止提交（零写入）。';
				notify();
				return redactTree({ok: false, code: pv.reason, blocked: true, confirmRequired: false, preview: deepClone(pv), writes: 0}, state.secrets);
			}
			if (pv.confirmRequired) {
				pendingScopeConfirm = {
					op: 'upsert',
					isEdit: true,
					index: nextRow.index,
					position: found.pos,
					row: deepClone(nextRow),
					preview: deepClone(pv),
					defaultAction: 'cancel',
					confirmRequired: true,
					reason: pv.reason,
					title: '修复/启用首条有效例外范围变更预览（0 → 1，默认取消）',
					summary: '修复并启用首条有效设备例外将激活其余设备的默认策略（' + getModeLabel(prevRes.envelope.data.after.acl4[prevRes.envelope.data.after.acl4.length - 1].effective.mode) + '），请核对双设备前后影响后确认；默认取消不写入。'
				};
				notify();
				return redactTree({
					ok: true,
					confirmRequired: true,
					defaultAction: 'cancel',
					reason: pv.reason,
					preview: deepClone(pv),
					writes: 0
				}, state.secrets);
			}

			draft.rows[found.pos] = nextRow;
			editSession = null;
			pendingMacUnbind = null;
			lastNotice = '已更新设备 #' + nextRow.index + ' 草稿' + (nextRow.match === 'ip' ? '（MAC 已清空解绑）' : '') + '。';
			emitNetworkSync();
			notify();
			return redactTree({ok: true, updated: true, row: deepClone(nextRow), preview: deepClone(pv), writes: 0}, state.secrets);
		}

		function confirmMacUnbind() {
			if (!editSession || !pendingMacUnbind) return {ok: false, code: 'NO_PENDING_CONFIRM', writes: 0};
			editSession.ipMacToIpConfirmed = true;
			pendingMacUnbind = null;
			return commitEditRow({confirmMacUnbind: true});
		}

		function cancelMacUnbind() {
			if (!editSession) return {ok: false, code: 'NO_EDIT_SESSION', writes: 0};
			pendingMacUnbind = null;
			return cancelEditRow();
		}

		/* Delete row: ALWAYS preview fallback destination & Decision F 1->0 dual-device scope expansion (default cancel!) */
		function requestDeleteRow(index) {
			var fail = failClosedIfMissing();
			if (fail) return fail;
			var found = findDraftRow(index);
			if (!found) return {ok: false, code: 'ROW_NOT_FOUND', writes: 0};
			var targetRow = found.row;
			var dual = buildDualPreviewProbes(targetRow, draft.rows, state);
			var prevRes = runCurrentNormalize({
				probes: dual.probes,
				previewTargets: dual.previewTargets,
				draft: {op: 'delete', index: targetRow.index, position: null, row: null, defaults: null, confirm: false}
			});
			if (!prevRes.ok) {
				return {ok: false, code: prevRes.envelope.data.code, writes: 0, error: prevRes.envelope.data};
			}
			var out = prevRes.envelope.data;
			var pv = out.preview;
			if (!pv.allowed && !pv.confirmRequired) {
				lastNotice = '无法判定删除后的双设备范围影响（' + pv.reason + '），按安全策略阻止删除（零写入）。';
				notify();
				return redactTree({ok: false, code: pv.reason, blocked: true, confirmRequired: false, preview: deepClone(pv), writes: 0}, state.secrets);
			}
			var afterDef = out.after.acl4[out.after.acl4.length - 1];
			var fallbackMode = afterDef ? afterDef.effective.mode : state.mainMode;
			var tvAfterDec = null, phoneBeforeDec = null, phoneAfterDec = null;
			for (var di = 0; di < out.after.decisions.length; di++) {
				var decA = out.after.decisions[di];
				if (decA.probeId === dual.previewTargets[0] && decA.family === '4') tvAfterDec = decA;
				if (decA.probeId === dual.previewTargets[1] && decA.family === '4') phoneAfterDec = decA;
			}
			for (var bi = 0; bi < out.before.decisions.length; bi++) {
				var decB = out.before.decisions[bi];
				if (decB.probeId === dual.previewTargets[1] && decB.family === '4') phoneBeforeDec = decB;
			}
			var fallbackDest = tvAfterDec
				? ('删除后原设备将回落至 ' + (tvAfterDec.aclId === 'default' ? '默认规则' : ('规则 ' + tvAfterDec.aclId)) + '：' + getModeLabel(tvAfterDec.effective.mode) + '（端口 ' + tvAfterDec.effective.ports + '）')
				: ('删除后回落至默认规则：' + getModeLabel(fallbackMode));
			var phoneDeltaText = (phoneBeforeDec && phoneAfterDec)
				? ('其余设备对照（' + dual.previewTargets[1] + '）：' + getModeLabel(phoneBeforeDec.effective.mode) + '（' + phoneBeforeDec.effective.mode + '） → ' + getModeLabel(phoneAfterDec.effective.mode) + '（' + phoneAfterDec.effective.mode + '）')
				: '';

			pendingScopeConfirm = {
				op: 'delete',
				index: targetRow.index,
				position: null,
				row: deepClone(targetRow),
				preview: deepClone(pv),
				defaultAction: 'cancel',
				confirmRequired: true,
				scopeExpanded: Boolean(pv.scopeExpanded),
				reason: pv.reason,
				fallbackDestination: fallbackDest,
				otherDeviceDelta: phoneDeltaText,
				title: pv.scopeGateApplicable
					? '删除末条例外影响预览（1 → 0，默认取消）'
					: '删除设备例外回落预览（默认取消）',
				summary: fallbackDest + (phoneDeltaText ? ('；' + phoneDeltaText) : '') + '。未确认前零写入。'
			};
			notify();
			return redactTree({
				ok: true,
				confirmRequired: true,
				defaultAction: 'cancel',
				scopeExpanded: Boolean(pv.scopeExpanded),
				reason: pv.reason,
				fallbackDestination: fallbackDest,
				otherDeviceDelta: phoneDeltaText,
				preview: deepClone(pv),
				writes: 0
			}, state.secrets);
		}

		function confirmPendingScopeAction() {
			var fail = failClosedIfMissing();
			if (fail) return fail;
			if (!pendingScopeConfirm) return {ok: false, code: 'NO_PENDING_CONFIRM', writes: 0};
			var act = pendingScopeConfirm;
			var dual = buildDualPreviewProbes(act.row, draft.rows, state);
			var confRes = runCurrentNormalize({
				probes: dual.probes,
				previewTargets: dual.previewTargets,
				draft: {
					op: act.op,
					index: act.index,
					position: act.op === 'upsert' ? act.position : null,
					row: act.op === 'upsert' ? act.row : null,
					defaults: null,
					confirm: true
				}
			});
			if (!confRes.ok || !confRes.envelope.data.allowed) {
				var reason = confRes.ok ? confRes.envelope.data.reason : confRes.envelope.data.code;
				lastNotice = '确认校验未通过（' + reason + '），未执行变更。';
				notify();
				return {ok: false, code: reason, writes: 0};
			}
			pendingScopeConfirm = null;
			if (act.op === 'upsert') {
				var existingEdit = findDraftRow(act.index);
				if (existingEdit) {
					draft.rows[existingEdit.pos] = deepClone(act.row);
					editSession = null;
					pendingMacUnbind = null;
					lastNotice = '已确认修复/更新设备 #' + act.index + ' 并写入草稿（尚未写入 DBus）。';
				} else {
					draft.rows.push(deepClone(act.row));
					addForm = defaultAddForm();
					lastNotice = '已确认首条例外变更并加入草稿（设备 #' + act.index + '，尚未写入 DBus）。';
				}
			} else if (act.op === 'delete') {
				var nextRows = [];
				for (var i = 0; i < draft.rows.length; i++) {
					if (draft.rows[i].index !== act.index) nextRows.push(draft.rows[i]);
				}
				draft.rows = nextRows;
				if (editSession && editSession.index === act.index) editSession = null;
				lastNotice = '已确认删除设备 #' + act.index + '（' + act.fallbackDestination + '；尚未写入 DBus）。';
			}
			emitNetworkSync();
			notify();
			return redactTree({ok: true, confirmed: true, op: act.op, index: act.index, preview: deepClone(confRes.envelope.data.preview), writes: 0}, state.secrets);
		}

		function cancelPendingScopeAction() {
			if (!pendingScopeConfirm) return {ok: false, code: 'NO_PENDING_CONFIRM', writes: 0};
			var op = pendingScopeConfirm.op;
			pendingScopeConfirm = null;
			lastNotice = op === 'delete'
				? '已取消删除设备例外，原有规则与其余设备范围保持不变（零写入）。'
				: '已取消新增设备例外，原有范围保持不变（零写入）。';
			notify();
			return {ok: true, cancelled: true, op: op, writes: 0};
		}

		/* Runtime context update (mode / node / capabilities / entry6) WITHOUT mutating stored raw preferences! */
		function setRuntimeContext(patch) {
			if (!isObj(patch)) return {ok: false, writes: 0};
			if (patch.kv && isObj(patch.kv)) state.kv = mergeObj(state.kv, patch.kv);
			if (patch.kv || Array.isArray(patch.nodes) || Array.isArray(patch.secrets)) {
				state.secrets = collectAllSecrets(mergeObj(state, {nodes: Array.isArray(patch.nodes) ? patch.nodes : state.nodes}), patch.secrets);
			}
			if (patch.schema === 1 || patch.schema === 2) state.schema = patch.schema;
			if (patch.edition) state.edition = trimStr(patch.edition).toLowerCase() === 'lite' ? 'lite' : 'full';
			if (patch.mainMode !== undefined) {
				state.mainMode = Number(patch.mainMode);
				if (state.mainMode === 6 && addForm && addForm.mode !== '0') {
					addForm.mode = '0';
				}
			}
			if (patch.entry6 !== undefined) state.entry6 = Boolean(patch.entry6);
			if (patch.dnsHijack !== undefined) state.dnsHijack = Boolean(patch.dnsHijack);
			if (patch.anytlsUdp !== undefined) {
				state.anytlsUdp = patch.anytlsUdp;
				state.kv.ss_basic_anytls_udp = (patch.anytlsUdp === true || patch.anytlsUdp === 1 || strVal(patch.anytlsUdp, '') === '1') ? '1' : '0';
			}
			if (own(patch, 'capabilities')) {
				state.explicitCapabilities = isObj(patch.capabilities) ? deepClone(patch.capabilities) : null;
			}
			if (patch.systemLocator !== undefined) state.systemLocator = patch.systemLocator;
			if (patch.systemIdentity !== undefined) state.systemIdentity = patch.systemIdentity;
			if (patch.systemUid !== undefined) state.systemUid = patch.systemUid;
			if (Array.isArray(patch.nodes)) {
				state.hasExplicitNodes = true;
				state.nodes = extractNodesFromKv(state.kv, {
					nodes: patch.nodes,
					schema: state.schema,
					edition: state.edition,
					anytlsUdp: state.anytlsUdp,
					secrets: state.secrets,
					refs: depOpts.refs
				});
			} else if (patch.kv || patch.anytlsUdp !== undefined || patch.edition !== undefined) {
				var nodeExtractOpts = {
					schema: state.schema,
					edition: state.edition,
					anytlsUdp: state.anytlsUdp,
					secrets: state.secrets,
					refs: depOpts.refs
				};
				if (state.hasExplicitNodes && !patch.kv) nodeExtractOpts.nodes = state.nodes;
				state.nodes = extractNodesFromKv(state.kv, nodeExtractOpts);
			}
			state.capabilities = deriveNodeCapabilities(state.kv, state.nodes, {
				schema: state.schema,
				edition: state.edition,
				anytlsUdp: state.anytlsUdp,
				systemLocator: state.systemLocator,
				systemIdentity: state.systemIdentity,
				systemUid: state.systemUid,
				capabilities: state.explicitCapabilities || {},
				secrets: state.secrets,
				refs: depOpts.refs
			});
			emitNetworkSync();
			notify();
			return {ok: true, capabilities: deepClone(state.capabilities), mainMode: state.mainMode, writes: 0};
		}

		/* Optional real #108 Fss4Routes integration (routes.compile + routes.trace) for TV bypass vs Phone inclusion */
		function evaluateWithRoutes(traceDevices, rOpts) {
			rOpts = rOpts || {};
			var RoutesMod = getRoutesDependency(depOpts);
			if (!RoutesMod || typeof RoutesMod.computeRoutesCompileDetailed !== 'function' || typeof RoutesMod.computeRoutesTraceEnvelope !== 'function') {
				return {ok: false, dependencyMissing: true, error: dependencyMissingEnvelope('routes.compile', 'Fss4Routes').data};
			}
			var aclRowsForSnap = [];
			for (var i = 0; i < draft.rows.length; i++) {
				var r = draft.rows[i];
				aclRowsForSnap.push({
					index: r.index, id: r.id, match: r.match, ip: r.ip || null, mac: r.mac || null,
					name: r.name ? redactText(r.name, state.secrets) : null, mode: r.mode, port: r.port, udp: r.udp, quic: r.quic
				});
			}
			var snapNodes = [];
			var extras = {};
			for (var ni = 0; ni < state.nodes.length; ni++) {
				var n = state.nodes[ni];
				snapNodes.push({
					locator: n.locator, uid: n.uid, identity: n.identity, source: n.source,
					type: n.type, state: 'ready', a: ['203.0.113.' + String((n.locator % 200) + 1)], aaaa: ['2001:db8::' + String(n.locator)]
				});
				extras[String(n.locator)] = {ssObfs: n.ssObfs || '0', dialerRaw: '', dialerIdent: ''};
			}
			if (!state.capabilities.systemNode) {
				return {
					ok: false,
					code: 'SYSTEM_NODE_UNRESOLVED',
					error: {
						code: 'SYSTEM_NODE_UNRESOLVED',
						path: 'systemNode',
						retry: 'repair',
						writes: 0,
						requestId: null,
						expected: 'resolved active system node',
						observed: state.capabilities.nodeResolutionReason || 'unresolved'
					}
				};
			}
			var sysNode = state.capabilities.systemNode;
			var snap = {
				snapshotId: state.snapshotId,
				epoch: deepClone(state.epoch),
				schema: state.schema,
				edition: state.edition,
				anytlsUdp: state.capabilities.anytlsUdp || '0',
				kv: mergeObj(state.kv, {ss_basic_mode: String(state.mainMode), ss_basic_proxy_ipv6: state.entry6 ? '1' : '0'}),
				nodes: snapNodes,
				extras: extras,
				refs: [
					{owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: sysNode.uid, locator: sysNode.locator, front: 'inherit', frontUid: null},
					{owner: 'def', role: 'fallback', family: 'both', active: true, binding: 'fixed', uid: sysNode.uid, locator: sysNode.locator, front: 'inherit', frontUid: null}
				],
				rules: Array.isArray(rOpts.rules) ? deepClone(rOpts.rules) : deepClone(state.rules),
				acl: {
					rows: aclRowsForSnap,
					defaults: deepClone(draft.defaults),
					mainMode: state.mainMode,
					dnsHijack: state.dnsHijack,
					neighbors: deepClone(state.neighbors)
				},
				capabilities: {udp: state.capabilities.udp, ext: state.capabilities.ext, mangle: state.capabilities.mangle},
				wan6: rOpts.wan6 || 'ready'
			};
			var compileReq = RoutesMod.makeCompileData({
				snapshotId: state.snapshotId,
				epoch: deepClone(state.epoch),
				view: 'draft',
				resolver: rOpts.resolver || 'china',
				nodeV4Only: Boolean(rOpts.nodeV4Only),
				entry6: state.entry6,
				policy6: rOpts.policy6 || 'fallback'
			});
			var snapshotsMap = {};
			snapshotsMap[state.snapshotId] = snap;
			var compRes = RoutesMod.computeRoutesCompileDetailed(compileReq, {snapshots: snapshotsMap});
			if (!compRes || !compRes.env || compRes.env.kind !== 'response' || !compRes.table) {
				return {ok: false, error: compRes && compRes.env ? compRes.env.data : null};
			}
			var tablesMap = {};
			tablesMap[compRes.table.tableId] = compRes.table;
			var traces = [];
			var list = Array.isArray(traceDevices) ? traceDevices : [];
			for (var ti = 0; ti < list.length; ti++) {
				var dev = list[ti];
				var tReq = RoutesMod.makeTraceData({
					tableId: compRes.table.tableId,
					epoch: deepClone(state.epoch),
					device: RoutesMod.makeDevice({
						entry: dev.entry || 'lan',
						source4: dev.source4 || '',
						mac: dev.mac || '',
						family: dev.family === '6' ? '6' : '4',
						transport: dev.transport === 'udp' ? 'udp' : 'tcp',
						port: dev.port || 443,
						domain: dev.domain !== undefined ? dev.domain : 'video.invalid',
						address: dev.address !== undefined ? dev.address : null,
						dnsSource: dev.dnsSource || 'trusted'
					})
				});
				var tEnv = RoutesMod.computeRoutesTraceEnvelope(tReq, {tables: tablesMap});
				traces.push({input: deepClone(dev), envelope: tEnv, trace: tEnv && tEnv.kind === 'response' ? tEnv.data : null});
			}
			return redactTree({ok: true, compiled: compRes.env.data, table: compRes.table, traces: traces}, state.secrets);
		}

		function resetDraft() {
			draft = {
				rows: deepClone(baseline.rows),
				defaults: deepClone(baseline.defaults)
			};
			addForm = defaultAddForm();
			editSession = null;
			pendingQuicConfirm = null;
			pendingScopeConfirm = null;
			pendingMacUnbind = null;
			lastNotice = '已重置访问控制草稿，恢复已保存基线（零写入）。';
			emitNetworkSync();
			notify();
			return {ok: true, reset: true, writes: 0};
		}

		function syncFromExternal(newOpts) {
			var diff = getDraftDiff();
			if (diff.dirty && !(newOpts && newOpts.force === true)) {
				return {ok: false, skippedDirty: true, writes: 0};
			}
			var nextOpts = mergeObj(opts, newOpts || {});
			if (newOpts && own(newOpts, 'clientList')) nextOpts.clientList = newOpts.clientList;
			else if (own(opts, 'clientList')) nextOpts.clientList = opts.clientList;
			initStateFromOpts(nextOpts);
			emitNetworkSync();
			notify();
			return {ok: true, synced: true, writes: 0};
		}

		function setDeepLinkFocus(params) {
			if (!isObj(params)) {
				focusedTarget = null;
				notify();
				return null;
			}
			var field = trimStr(params.field || '');
			var focus = trimStr(params.focus || '');
			var rowIndex = null;
			var m = /_(\d+)$/.exec(focus) || /_(\d+)$/.exec(field);
			if (m) rowIndex = Number(m[1]);
			else if (params.row && /^\d+$/.test(String(params.row))) rowIndex = Number(params.row);
			if (!field && !focus && rowIndex === null) {
				focusedTarget = null;
			} else {
				focusedTarget = {field: field, focus: focus, rowIndex: rowIndex};
			}
			notify();
			return deepClone(focusedTarget);
		}

		function triggerNavigate(targetHash, params) {
			var cleanParams = redactTree(isObj(params) ? deepClone(params) : {}, state.secrets);
			if (onNavigate) {
				try { onNavigate(targetHash, cleanParams); } catch (e) {}
			}
			return {hash: targetHash, params: cleanParams};
		}

		function triggerDiagHandoff(rowOrDefault, family) {
			var payload = buildDiagHandoff(rowOrDefault, family);
			if (onDiagHandoff) {
				try { onDiagHandoff(payload); } catch (e) {}
			}
			triggerNavigate(payload.hash, payload.params);
			return payload;
		}

		function subscribe(fn) {
			if (typeof fn !== 'function') return function() {};
			listeners.push(fn);
			return function() {
				var idx = arrIndexOf(listeners, fn);
				if (idx !== -1) listeners.splice(idx, 1);
			};
		}

		return {
			getViewModel: getViewModel,
			getDraftDiff: getDraftDiff,
			buildSubmitKvPatch: getDraftDiff,
			getScopeSummary: getScopeSummary,
			buildNetworkSyncPayload: buildNetworkSyncPayload,
			getLastNetworkSyncPayload: function() { return deepClone(lastNetworkSyncPayload); },
			buildDiagHandoff: buildDiagHandoff,
			setDefaultMode: setDefaultMode,
			setDefaultPort: setDefaultPort,
			toggleDefaultUdp: toggleDefaultUdp,
			requestDefaultQuicToggle: requestDefaultQuicToggle,
			toggleRowUdp: toggleRowUdp,
			requestRowQuicToggle: requestRowQuicToggle,
			confirmQuicToggle: confirmQuicToggle,
			cancelQuicToggle: cancelQuicToggle,
			setAddFormField: setAddFormField,
			selectLanClient: selectLanClient,
			requestAddRow: requestAddRow,
			beginEditRow: beginEditRow,
			setEditField: setEditField,
			cancelEditRow: cancelEditRow,
			commitEditRow: commitEditRow,
			confirmMacUnbind: confirmMacUnbind,
			cancelMacUnbind: cancelMacUnbind,
			requestDeleteRow: requestDeleteRow,
			confirmPendingScopeAction: confirmPendingScopeAction,
			cancelPendingScopeAction: cancelPendingScopeAction,
			setRuntimeContext: setRuntimeContext,
			evaluateWithRoutes: evaluateWithRoutes,
			resetDraft: resetDraft,
			syncFromExternal: syncFromExternal,
			setDeepLinkFocus: setDeepLinkFocus,
			triggerNavigate: triggerNavigate,
			triggerDiagHandoff: triggerDiagHandoff,
			subscribe: subscribe
		};
	}

	/* ============================================================================
	 * Pure DOM Renderer (createElement / textContent ONLY — ZERO raw HTML injection!)
	 * Preserves input focus, caret selection, and CJK IME composition on input!
	 * ==========================================================================*/
	function clearChildren(el) {
		while (el && el.firstChild) el.removeChild(el.firstChild);
	}
	function mkEl(doc, tag, className, text) {
		var el = doc.createElement(tag);
		if (className) el.className = className;
		if (text !== undefined && text !== null) el.textContent = String(text);
		return el;
	}
	function mkBtn(doc, label, className, onClick, attrs) {
		var b = mkEl(doc, 'button', className || 'fss4-acl-ed-btn', label);
		b.type = 'button';
		if (isObj(attrs)) {
			var ks = Object.keys(attrs);
			for (var i = 0; i < ks.length; i++) b.setAttribute(ks[i], String(attrs[ks[i]]));
		}
		if (typeof onClick === 'function') b.addEventListener('click', onClick);
		return b;
	}
	function isDescendant(rootEl, node) {
		var cur = node;
		while (cur) {
			if (cur === rootEl) return true;
			cur = cur.parentNode;
		}
		return false;
	}
	function findByControlKey(rootEl, key) {
		if (!rootEl || !key) return null;
		if (rootEl.getAttribute && rootEl.getAttribute('data-fss4-acl-control-key') === key) return rootEl;
		var kids = rootEl.childNodes || [];
		for (var i = 0; i < kids.length; i++) {
			var found = findByControlKey(kids[i], key);
			if (found) return found;
		}
		return null;
	}
	function findDeepLinkEl(rootEl, target) {
		if (!rootEl || !target) return null;
		var fieldHit = null, focusHit = null, rowHit = null;
		function walk(el) {
			if (!el) return;
			if (el.getAttribute) {
				var f = el.getAttribute('data-fss4-acl-field');
				var rid = el.getAttribute('data-fss4-acl-row-id');
				var ridx = el.getAttribute('data-fss4-acl-row-index');
				if (!fieldHit && target.field && f === target.field) fieldHit = el;
				if (!focusHit && target.focus && (rid === target.focus || f === target.focus || (ridx && ('ss_acl_row_' + ridx) === target.focus))) focusHit = el;
				if (!rowHit && target.rowIndex !== null && target.rowIndex !== undefined && ridx === String(target.rowIndex)) rowHit = el;
			}
			var kids = el.childNodes || [];
			for (var i = 0; i < kids.length; i++) walk(kids[i]);
		}
		walk(rootEl);
		return fieldHit || focusHit || rowHit;
	}

	function renderAclEditorView(doc, rootEl, editor, prefix, uiState) {
		var vm = editor.getViewModel();
		var prevFocus = null;
		if (doc.activeElement && isDescendant(rootEl, doc.activeElement) && doc.activeElement.getAttribute) {
			var ck = doc.activeElement.getAttribute('data-fss4-acl-control-key');
			if (ck) {
				prevFocus = {
					key: ck,
					start: typeof doc.activeElement.selectionStart === 'number' ? doc.activeElement.selectionStart : null,
					end: typeof doc.activeElement.selectionEnd === 'number' ? doc.activeElement.selectionEnd : null
				};
			}
		}

		var wrap = mkEl(doc, 'div', 'fss4-acl-ed-view');

		/* 1. Header card */
		var headCard = mkEl(doc, 'div', 'fss4-acl-ed-card');
		headCard.setAttribute('data-fss4-acl-section', 'header');
		headCard.appendChild(mkEl(doc, 'h3', 'fss4-acl-ed-heading', '访问控制 · 默认范围、设备例外与 UDP / QUIC 联动（#acl）'));
		headCard.appendChild(mkEl(doc, 'div', 'fss4-acl-ed-line',
			'当前主模式：' + vm.mainModeLabel + '（' + vm.mainMode + '） ｜ 版本：' + vm.edition + ' ｜ 存储：Schema ' + vm.schema + ' ｜ 证据层级：' + vm.evidence));
		headCard.appendChild(mkEl(doc, 'div', 'fss4-acl-ed-line',
			'UDP 能力：' + (vm.capabilities.udp ? '支持' : '受限锁定') + (vm.capabilities.systemNode ? ('（当前系统节点：' + vm.capabilities.systemNode.name + ' / ' + vm.capabilities.systemNode.protocolName + '）') : '（未绑定或未解析系统节点）') + (vm.capabilities.lockReason ? (' — ' + vm.capabilities.lockReason) : '')));
		var navRow = mkEl(doc, 'div', 'fss4-acl-ed-actions');
		navRow.appendChild(mkBtn(doc, '返回入口概览（#devices）', 'fss4-acl-ed-btn', function() { editor.triggerNavigate('#devices', {source: 'acl'}); }, {'data-fss4-acl-action': 'goto-devices'}));
		navRow.appendChild(mkBtn(doc, '黑白名单（#wan）', 'fss4-acl-ed-btn', function() { editor.triggerNavigate('#wan', {source: 'acl'}); }, {'data-fss4-acl-action': 'goto-wan'}));
		navRow.appendChild(mkBtn(doc, 'IPv6 设置（#dual）', 'fss4-acl-ed-btn', function() { editor.triggerNavigate('#dual', {source: 'acl'}); }, {'data-fss4-acl-action': 'goto-dual'}));
		navRow.appendChild(mkBtn(doc, '重置本页草稿', 'fss4-acl-ed-btn', function() { editor.resetDraft(); }, {'data-fss4-acl-action': 'reset-draft'}));
		headCard.appendChild(navRow);
		if (vm.lastNotice) {
			var noticeEl = mkEl(doc, 'div', 'fss4-acl-ed-line fss4-acl-ed-warn', vm.lastNotice);
			noticeEl.setAttribute('data-fss4-acl-notice', 'status');
			headCard.appendChild(noticeEl);
		}
		wrap.appendChild(headCard);

		/* Fail-closed error banner when Fss4Acl is absent */
		if (vm.dependencyMissing || !vm.ok) {
			var depCard = mkEl(doc, 'div', 'fss4-acl-ed-card fss4-acl-ed-warn');
			depCard.setAttribute('data-fss4-acl-section', 'dependency-error');
			depCard.appendChild(mkEl(doc, 'h4', 'fss4-acl-ed-subheading', '依赖缺失（Fail-Closed：DEPENDENCY_MISSING）'));
			depCard.appendChild(mkEl(doc, 'div', 'fss4-acl-ed-line', '错误码：' + (vm.dependencyError ? vm.dependencyError.code : 'DEPENDENCY_MISSING') + ' ｜ 证据状态：' + vm.evidence));
			depCard.appendChild(mkEl(doc, 'div', 'fss4-acl-ed-line', '未检测到 #108 规范化模块 Fss4Acl，已阻止所有编辑、范围推导与草稿写入。'));
			wrap.appendChild(depCard);
			clearChildren(rootEl);
			rootEl.appendChild(wrap);
			return;
		}

		/* 2. Pending interactive confirmation dialogs (QUIC prompt / Decision F scope expansion / ip_mac -> ip unbind) */
		if (vm.pendingQuicConfirm) {
			var qc = vm.pendingQuicConfirm;
			var qCard = mkEl(doc, 'div', 'fss4-acl-ed-card fss4-acl-ed-warn');
			qCard.setAttribute('data-fss4-acl-section', 'quic-confirm');
			qCard.setAttribute('data-fss4-acl-prompt-kind', qc.promptKind);
			qCard.appendChild(mkEl(doc, 'h4', 'fss4-acl-ed-subheading', '关闭 QUIC 屏蔽确认（' + (qc.udpEffective ? 'UDP 已开启' : 'UDP 未开启') + '）'));
			qCard.appendChild(mkEl(doc, 'div', 'fss4-acl-ed-line', qc.message));
			var qActs = mkEl(doc, 'div', 'fss4-acl-ed-actions');
			qActs.appendChild(mkBtn(doc, '取消并恢复屏蔽 QUIC（默认）', 'fss4-acl-ed-btn', function() { editor.cancelQuicToggle(); }, {'data-fss4-acl-action': 'cancel-quic'}));
			qActs.appendChild(mkBtn(doc, '确认关闭 QUIC 屏蔽', 'fss4-acl-ed-btn', function() { editor.confirmQuicToggle(); }, {'data-fss4-acl-action': 'confirm-quic'}));
			qCard.appendChild(qActs);
			wrap.appendChild(qCard);
		}

		if (vm.pendingScopeConfirm) {
			var sc = vm.pendingScopeConfirm;
			var sCard = mkEl(doc, 'div', 'fss4-acl-ed-card fss4-acl-ed-warn');
			sCard.setAttribute('data-fss4-acl-section', 'scope-confirm');
			sCard.setAttribute('data-fss4-acl-scope-op', sc.op);
			sCard.appendChild(mkEl(doc, 'h4', 'fss4-acl-ed-subheading', sc.title));
			sCard.appendChild(mkEl(doc, 'div', 'fss4-acl-ed-line', sc.summary));
			if (sc.otherDeviceDelta) {
				sCard.appendChild(mkEl(doc, 'div', 'fss4-acl-ed-line', sc.otherDeviceDelta));
			}
			if (sc.preview && Array.isArray(sc.preview.subjects)) {
				for (var si = 0; si < sc.preview.subjects.length; si++) {
					var sub = sc.preview.subjects[si];
					if (sub.found && sub.before && sub.after) {
						sCard.appendChild(mkEl(doc, 'div', 'fss4-acl-ed-line',
							'对照设备 ' + sub.target + '：IPv4 模式 ' + sub.before.family4.effective.mode + ' → ' + sub.after.family4.effective.mode +
							' ｜ IPv6 模式 ' + sub.before.family6.effective.mode + ' → ' + sub.after.family6.effective.mode));
					}
				}
			}
			var sActs = mkEl(doc, 'div', 'fss4-acl-ed-actions');
			sActs.appendChild(mkBtn(doc, '取消（默认，零写入）', 'fss4-acl-ed-btn', function() { editor.cancelPendingScopeAction(); }, {'data-fss4-acl-action': 'cancel-scope'}));
			sActs.appendChild(mkBtn(doc, '确认变更到草稿', 'fss4-acl-ed-btn', function() { editor.confirmPendingScopeAction(); }, {'data-fss4-acl-action': 'confirm-scope'}));
			sCard.appendChild(sActs);
			wrap.appendChild(sCard);
		}

		if (vm.pendingMacUnbind) {
			var mu = vm.pendingMacUnbind;
			var mCard = mkEl(doc, 'div', 'fss4-acl-ed-card fss4-acl-ed-warn');
			mCard.setAttribute('data-fss4-acl-section', 'mac-unbind-confirm');
			mCard.appendChild(mkEl(doc, 'h4', 'fss4-acl-ed-subheading', '解除 MAC 绑定确认（IP + MAC → 仅 IP/CIDR）'));
			mCard.appendChild(mkEl(doc, 'div', 'fss4-acl-ed-line', mu.warning));
			var mActs = mkEl(doc, 'div', 'fss4-acl-ed-actions');
			mActs.appendChild(mkBtn(doc, '取消并恢复原字段（默认）', 'fss4-acl-ed-btn', function() { editor.cancelMacUnbind(); }, {'data-fss4-acl-action': 'cancel-mac-unbind'}));
			mActs.appendChild(mkBtn(doc, '确认清空 MAC 并保存草稿', 'fss4-acl-ed-btn', function() { editor.confirmMacUnbind(); }, {'data-fss4-acl-action': 'confirm-mac-unbind'}));
			mCard.appendChild(mActs);
			wrap.appendChild(mCard);
		}

		/* 3. Pinned Default Rule Card */
		var def = vm.defaultRow;
		var defCard = mkEl(doc, 'div', 'fss4-acl-ed-card');
		defCard.setAttribute('data-fss4-acl-section', 'default');
		defCard.appendChild(mkEl(doc, 'h4', 'fss4-acl-ed-subheading', '默认规则（置顶） · ' + def.title));
		defCard.appendChild(mkEl(doc, 'div', 'fss4-acl-ed-line', def.ipv4Summary));
		defCard.appendChild(mkEl(doc, 'div', 'fss4-acl-ed-line', def.ipv6Summary));
		defCard.appendChild(mkEl(doc, 'div', 'fss4-acl-ed-line',
			'原值（raw）：mode=' + (def.raw.mode || '""') + ', format=' + (def.raw.format || '""') + ', ports=' + (def.raw.ports || '""') + ', udp=' + def.raw.udp + ', quic=' + def.raw.quic +
			' ｜ 提交键（submitted）：ss_acl_default_ports=' + def.submitted.ss_acl_default_ports + ', udp=' + def.submitted.ss_acl_default_udp + ', quic=' + def.submitted.ss_acl_default_quic));
		if (def.dormantNotice) {
			defCard.appendChild(mkEl(doc, 'div', 'fss4-acl-ed-line fss4-acl-ed-warn', def.dormantNotice));
		}
		if (def.legacyFollowNotice) {
			defCard.appendChild(mkEl(doc, 'div', 'fss4-acl-ed-line fss4-acl-ed-warn', def.legacyFollowNotice));
		}
		for (var lr = 0; lr < def.lockReasons.length; lr++) {
			defCard.appendChild(mkEl(doc, 'div', 'fss4-acl-ed-line fss4-acl-ed-warn', def.lockReasons[lr]));
		}

		var defCtlRow = mkEl(doc, 'div', 'fss4-acl-ed-actions');
		var defModeSel = doc.createElement('select');
		defModeSel.setAttribute('id', prefix + '-default-mode');
		defModeSel.setAttribute('data-fss4-acl-field', 'ss_acl_default_mode');
		defModeSel.setAttribute('data-fss4-acl-control-key', 'default:mode');
		defModeSel.disabled = !def.hasExceptions;
		for (var dmi = 0; dmi < def.modeCandidates.length; dmi++) {
			var dmOpt = doc.createElement('option');
			dmOpt.value = def.modeCandidates[dmi].value;
			dmOpt.textContent = def.modeCandidates[dmi].label;
			defModeSel.appendChild(dmOpt);
		}
		defModeSel.value = def.hasExceptions ? def.raw.normalizedMode : 'follow';
		defModeSel.addEventListener('change', function() { editor.setDefaultMode(defModeSel.value); });
		defCtlRow.appendChild(mkEl(doc, 'span', '', '其余设备策略：'));
		defCtlRow.appendChild(defModeSel);

		var defPortSel = doc.createElement('select');
		defPortSel.setAttribute('id', prefix + '-default-ports');
		defPortSel.setAttribute('data-fss4-acl-field', 'ss_acl_default_ports');
		defPortSel.setAttribute('data-fss4-acl-control-key', 'default:ports');
		defPortSel.disabled = def.effective.portForced;
		for (var dpi = 0; dpi < def.portCandidates.length; dpi++) {
			var dpOpt = doc.createElement('option');
			dpOpt.value = def.portCandidates[dpi].value;
			dpOpt.textContent = def.portCandidates[dpi].label;
			defPortSel.appendChild(dpOpt);
		}
		defPortSel.value = def.effective.portForced ? 'all' : (def.legacyFollow ? def.effective.ports : (def.raw.ports || def.effective.ports));
		defPortSel.addEventListener('change', function() { editor.setDefaultPort(defPortSel.value); });
		defCtlRow.appendChild(mkEl(doc, 'span', '', '代理端口（ss_acl_default_ports）：'));
		defCtlRow.appendChild(defPortSel);

		var defUdpChk = doc.createElement('input');
		defUdpChk.type = 'checkbox';
		defUdpChk.setAttribute('id', prefix + '-default-udp');
		defUdpChk.setAttribute('data-fss4-acl-field', 'ss_acl_default_udp');
		defUdpChk.setAttribute('data-fss4-acl-control-key', 'default:udp');
		defUdpChk.checked = def.effective.udp;
		defUdpChk.disabled = def.effective.udpLocked;
		defUdpChk.addEventListener('change', function() { editor.toggleDefaultUdp(defUdpChk.checked); });
		defCtlRow.appendChild(defUdpChk);
		defCtlRow.appendChild(mkEl(doc, 'span', '', 'UDP 代理'));

		var defQuicChk = doc.createElement('input');
		defQuicChk.type = 'checkbox';
		defQuicChk.setAttribute('id', prefix + '-default-quic');
		defQuicChk.setAttribute('data-fss4-acl-field', 'ss_acl_default_quic');
		defQuicChk.setAttribute('data-fss4-acl-control-key', 'default:quic');
		defQuicChk.checked = def.effective.quicLocked ? def.effective.blockQuic : (def.raw.quic !== '0');
		defQuicChk.disabled = def.effective.quicLocked;
		defQuicChk.addEventListener('change', function() { editor.requestDefaultQuicToggle(defQuicChk.checked); });
		defCtlRow.appendChild(defQuicChk);
		defCtlRow.appendChild(mkEl(doc, 'span', '', '屏蔽 QUIC'));
		if (def.effective.quicLinkedFix) {
			var defQuicBadge = mkEl(doc, 'span', 'fss4-acl-ed-badge', '有效推导：屏蔽（UDP 未开保护）');
			defQuicBadge.setAttribute('data-fss4-acl-quic-effective', 'blocked_linked_fix');
			defCtlRow.appendChild(defQuicBadge);
		}

		defCtlRow.appendChild(mkBtn(doc, '诊断默认路径（#diag）', 'fss4-acl-ed-btn', function() {
			editor.triggerDiagHandoff('default', '4');
		}, {'data-fss4-acl-action': 'goto-diag-default'}));
		defCard.appendChild(defCtlRow);
		wrap.appendChild(defCard);

		/* 4. Add Device Exception Card (LAN client picker + manual entry + IME-safe inputs) */
		var addCard = mkEl(doc, 'div', 'fss4-acl-ed-card');
		addCard.setAttribute('data-fss4-acl-section', 'add-form');
		addCard.appendChild(mkEl(doc, 'h4', 'fss4-acl-ed-subheading', '新增指定设备例外（在线客户端选择或手动填写）'));

		var clientRow = mkEl(doc, 'div', 'fss4-acl-ed-actions');
		clientRow.appendChild(mkEl(doc, 'span', '', '局域网在线客户端：'));
		var clientSel = doc.createElement('select');
		clientSel.setAttribute('id', prefix + '-lan-client-picker');
		clientSel.setAttribute('data-fss4-acl-field', 'lan_client_picker');
		clientSel.setAttribute('data-fss4-acl-control-key', 'add:client');
		var emptyOpt = doc.createElement('option');
		emptyOpt.value = '';
		emptyOpt.textContent = vm.lanClients.length > 0 ? ('选择在线客户端（共 ' + vm.lanClients.length + ' 台）') : '暂无在线客户端（可手动填写）';
		clientSel.appendChild(emptyOpt);
		for (var ci = 0; ci < vm.lanClients.length; ci++) {
			var cl = vm.lanClients[ci];
			var cOpt = doc.createElement('option');
			cOpt.value = String(ci);
			cOpt.textContent = cl.name + ' (' + (cl.ip || '无IP') + (cl.mac ? (' / ' + cl.mac) : '') + ')';
			clientSel.appendChild(cOpt);
		}
		clientSel.addEventListener('change', function() {
			if (clientSel.value !== '') editor.selectLanClient(Number(clientSel.value), 'add');
		});
		clientRow.appendChild(clientSel);
		addCard.appendChild(clientRow);

		var addPreviewLine = mkEl(doc, 'div', 'fss4-acl-ed-line',
			'匹配预览：' + vm.addFormPreview.source.ipv4Preview + ' ｜ ' + vm.addFormPreview.source.ipv6Preview);
		addPreviewLine.setAttribute('data-fss4-acl-inline-preview', 'add');

		function updateAddInlinePreview() {
			var cur = editor.getViewModel();
			if (cur && cur.addFormPreview && cur.addFormPreview.source) {
				addPreviewLine.textContent = '匹配预览：' + cur.addFormPreview.source.ipv4Preview + ' ｜ ' + cur.addFormPreview.source.ipv6Preview;
			}
		}

		function bindImeSafeTextInput(inputEl, setterFn, afterUpdateFn) {
			var composing = false;
			inputEl.addEventListener('compositionstart', function() { composing = true; });
			inputEl.addEventListener('compositionend', function() {
				composing = false;
				setterFn(inputEl.value, {silent: true});
				if (afterUpdateFn) afterUpdateFn();
			});
			inputEl.addEventListener('input', function() {
				setterFn(inputEl.value, {silent: true});
				if (!composing && afterUpdateFn) afterUpdateFn();
			});
		}

		var addFieldsRow = mkEl(doc, 'div', 'fss4-acl-ed-actions');
		var addMatchSel = doc.createElement('select');
		addMatchSel.setAttribute('id', prefix + '-add-match');
		addMatchSel.setAttribute('data-fss4-acl-field', 'ss_acl_match');
		addMatchSel.setAttribute('data-fss4-acl-control-key', 'add:match');
		for (var mi = 0; mi < MATCH_MODES.length; mi++) {
			var mOpt = doc.createElement('option');
			mOpt.value = MATCH_MODES[mi];
			mOpt.textContent = getMatchModeLabel(MATCH_MODES[mi]);
			addMatchSel.appendChild(mOpt);
		}
		addMatchSel.value = vm.addForm.match;
		addMatchSel.addEventListener('change', function() { editor.setAddFormField('match', addMatchSel.value); });
		addFieldsRow.appendChild(mkEl(doc, 'span', '', '匹配方式：'));
		addFieldsRow.appendChild(addMatchSel);

		var addIpIn = doc.createElement('input');
		addIpIn.type = 'text';
		addIpIn.setAttribute('id', prefix + '-add-ip');
		addIpIn.setAttribute('data-fss4-acl-field', 'ss_acl_ip');
		addIpIn.setAttribute('data-fss4-acl-control-key', 'add:ip');
		addIpIn.setAttribute('placeholder', 'IPv4 / CIDR（仅 MAC 可留空）');
		addIpIn.value = vm.addForm.ip;
		bindImeSafeTextInput(addIpIn, function(v, o) { editor.setAddFormField('ip', v, o); }, updateAddInlinePreview);
		addFieldsRow.appendChild(addIpIn);

		var addMacIn = doc.createElement('input');
		addMacIn.type = 'text';
		addMacIn.setAttribute('id', prefix + '-add-mac');
		addMacIn.setAttribute('data-fss4-acl-field', 'ss_acl_mac');
		addMacIn.setAttribute('data-fss4-acl-control-key', 'add:mac');
		addMacIn.setAttribute('placeholder', 'MAC (aa:bb:cc:dd:ee:ff)');
		addMacIn.value = vm.addForm.mac;
		bindImeSafeTextInput(addMacIn, function(v, o) { editor.setAddFormField('mac', v, o); }, updateAddInlinePreview);
		addFieldsRow.appendChild(addMacIn);

		var addNameIn = doc.createElement('input');
		addNameIn.type = 'text';
		addNameIn.setAttribute('id', prefix + '-add-name');
		addNameIn.setAttribute('data-fss4-acl-field', 'ss_acl_name');
		addNameIn.setAttribute('data-fss4-acl-control-key', 'add:name');
		addNameIn.setAttribute('placeholder', '主机别名');
		addNameIn.value = vm.addForm.name;
		bindImeSafeTextInput(addNameIn, function(v, o) { editor.setAddFormField('name', v, o); }, null);
		addFieldsRow.appendChild(addNameIn);

		var addModeSel = doc.createElement('select');
		addModeSel.setAttribute('id', prefix + '-add-mode');
		addModeSel.setAttribute('data-fss4-acl-field', 'ss_acl_mode');
		addModeSel.setAttribute('data-fss4-acl-control-key', 'add:mode');
		for (var dci = 0; dci < vm.deviceModeCandidates.length; dci++) {
			var dc = vm.deviceModeCandidates[dci];
			var dcOpt = doc.createElement('option');
			dcOpt.value = dc.value;
			dcOpt.textContent = dc.label + (dc.supported ? '' : '（受限）');
			addModeSel.appendChild(dcOpt);
		}
		addModeSel.value = vm.addForm.mode;
		addModeSel.addEventListener('change', function() { editor.setAddFormField('mode', addModeSel.value); });
		addFieldsRow.appendChild(addModeSel);

		var addPortSel = doc.createElement('select');
		addPortSel.setAttribute('id', prefix + '-add-port');
		addPortSel.setAttribute('data-fss4-acl-field', 'ss_acl_port');
		addPortSel.setAttribute('data-fss4-acl-control-key', 'add:port');
		var addPol = vm.addFormPreview.policy;
		addPortSel.disabled = Boolean(addPol && addPol.ok && addPol.portForced);
		for (var api = 0; api < vm.addFormPreview.portCandidates.length; api++) {
			var apOpt = doc.createElement('option');
			apOpt.value = vm.addFormPreview.portCandidates[api].value;
			apOpt.textContent = vm.addFormPreview.portCandidates[api].label;
			addPortSel.appendChild(apOpt);
		}
		addPortSel.value = (addPol && addPol.ok && addPol.portForced) ? 'all' : vm.addForm.port;
		addPortSel.addEventListener('change', function() { editor.setAddFormField('port', addPortSel.value); });
		addFieldsRow.appendChild(addPortSel);

		var addUdpChk = doc.createElement('input');
		addUdpChk.type = 'checkbox';
		addUdpChk.setAttribute('id', prefix + '-add-udp');
		addUdpChk.setAttribute('data-fss4-acl-field', 'ss_acl_udp');
		addUdpChk.setAttribute('data-fss4-acl-control-key', 'add:udp');
		addUdpChk.checked = Boolean(addPol && addPol.ok ? addPol.effective.udp : vm.addForm.udp === '1');
		addUdpChk.disabled = Boolean(addPol && addPol.ok && addPol.udpLocked);
		addUdpChk.addEventListener('change', function() { editor.setAddFormField('udp', addUdpChk.checked ? '1' : '0'); });
		addFieldsRow.appendChild(addUdpChk);
		addFieldsRow.appendChild(mkEl(doc, 'span', '', 'UDP'));

		var addQuicChk = doc.createElement('input');
		addQuicChk.type = 'checkbox';
		addQuicChk.setAttribute('id', prefix + '-add-quic');
		addQuicChk.setAttribute('data-fss4-acl-field', 'ss_acl_quic');
		addQuicChk.setAttribute('data-fss4-acl-control-key', 'add:quic');
		addQuicChk.checked = (addPol && addPol.ok && addPol.quicLocked) ? Boolean(addPol.effective.blockQuic) : (vm.addForm.quic !== '0');
		addQuicChk.disabled = Boolean(addPol && addPol.ok && addPol.quicLocked);
		addQuicChk.addEventListener('change', function() { editor.setAddFormField('quic', addQuicChk.checked ? '1' : '0'); });
		addFieldsRow.appendChild(addQuicChk);
		addFieldsRow.appendChild(mkEl(doc, 'span', '', '屏蔽 QUIC'));
		if (addPol && addPol.ok && addPol.quicLinkedFix) {
			var addQuicBadge = mkEl(doc, 'span', 'fss4-acl-ed-badge', '有效推导：屏蔽（UDP 未开保护）');
			addQuicBadge.setAttribute('data-fss4-acl-quic-effective', 'blocked_linked_fix');
			addFieldsRow.appendChild(addQuicBadge);
		}

		addFieldsRow.appendChild(mkBtn(doc, '新增设备例外', 'fss4-acl-ed-btn', function() { editor.requestAddRow(); }, {'data-fss4-acl-action': 'add-row'}));
		addCard.appendChild(addFieldsRow);
		var addModeReasons = [];
		for (var amri = 0; amri < vm.deviceModeCandidates.length; amri++) {
			var amc = vm.deviceModeCandidates[amri];
			if ((!amc.supported || amc.value === vm.addForm.mode) && amc.reason) {
				addModeReasons.push(amc.label + '：' + amc.reason);
			}
		}
		if (addModeReasons.length > 0) {
			var addModeNote = mkEl(doc, 'div', 'fss4-acl-ed-line fss4-acl-ed-warn', '模式能力说明：' + addModeReasons.join(' ｜ '));
			addModeNote.setAttribute('data-fss4-acl-mode-reasons', 'add');
			addCard.appendChild(addModeNote);
		}
		addCard.appendChild(addPreviewLine);
		wrap.appendChild(addCard);

		/* 5. Device Exceptions List Card */
		var rowsCard = mkEl(doc, 'div', 'fss4-acl-ed-card');
		rowsCard.setAttribute('data-fss4-acl-section', 'rows');
		rowsCard.appendChild(mkEl(doc, 'h4', 'fss4-acl-ed-subheading',
			'指定设备例外列表（按保存顺序匹配 · 有效 ' + def.validRowCount + ' 条 / 待修 ' + def.invalidRowCount + ' 条 / 共 ' + def.storedRowCount + ' 条）'));

		if (vm.rows.length === 0) {
			rowsCard.appendChild(mkEl(doc, 'div', 'fss4-acl-ed-line', '当前无指定设备例外，所有主机遵循上方默认范围（零例外强制跟随当前主模式）。'));
		}

		for (var ri = 0; ri < vm.rows.length; ri++) {
			(function(row) {
				var rowBox = mkEl(doc, 'div', 'fss4-acl-ed-subrow');
				rowBox.setAttribute('data-fss4-acl-row-index', String(row.index));
				rowBox.setAttribute('data-fss4-acl-row-id', row.id);
				rowBox.setAttribute('data-fss4-acl-row-status', row.status);
				rowBox.appendChild(mkEl(doc, 'div', 'fss4-acl-ed-line',
					'#' + row.index + ' ' + row.name + ' ｜ 匹配方式：' + row.matchLabel + '（raw="' + row.raw.match + '"） ｜ 地址：' + (row.raw.ip || '（空）') + ' ｜ MAC：' + (row.raw.mac || '（空）') + ' ｜ 状态：' + row.status));
				rowBox.appendChild(mkEl(doc, 'div', 'fss4-acl-ed-line', row.ipv4Summary));
				rowBox.appendChild(mkEl(doc, 'div', 'fss4-acl-ed-line', row.ipv6Summary));
				rowBox.appendChild(mkEl(doc, 'div', 'fss4-acl-ed-line', row.extSummary + ' ｜ ' + row.dnsHijackSummary));
				if (row.errorMessage) {
					rowBox.appendChild(mkEl(doc, 'div', 'fss4-acl-ed-line fss4-acl-ed-warn', row.errorMessage));
				}
				for (var rl = 0; rl < row.lockReasons.length; rl++) {
					rowBox.appendChild(mkEl(doc, 'div', 'fss4-acl-ed-line fss4-acl-ed-warn', row.lockReasons[rl]));
				}

				/* Inline edit form when this row is being edited */
				if (vm.editSession && vm.editSession.index === row.index) {
					var es = vm.editSession;
					var editWrap = mkEl(doc, 'div', 'fss4-acl-ed-editbox');
					editWrap.setAttribute('data-fss4-acl-editing-row', String(row.index));
					var editPreviewLine = mkEl(doc, 'div', 'fss4-acl-ed-line',
						'编辑预览：' + es.sourcePreview.ipv4Preview + ' ｜ ' + es.sourcePreview.ipv6Preview);
					function updateEditPreview() {
						var cur = editor.getViewModel();
						if (cur && cur.editSession && cur.editSession.sourcePreview) {
							editPreviewLine.textContent = '编辑预览：' + cur.editSession.sourcePreview.ipv4Preview + ' ｜ ' + cur.editSession.sourcePreview.ipv6Preview;
						}
					}
					var efRow = mkEl(doc, 'div', 'fss4-acl-ed-actions');
					var eMatchSel = doc.createElement('select');
					eMatchSel.setAttribute('id', prefix + '-edit-match-' + row.index);
					eMatchSel.setAttribute('data-fss4-acl-field', 'ss_acl_match_' + row.index);
					eMatchSel.setAttribute('data-fss4-acl-control-key', 'edit:' + row.index + ':match');
					for (var emi = 0; emi < MATCH_MODES.length; emi++) {
						var emOpt = doc.createElement('option');
						emOpt.value = MATCH_MODES[emi];
						emOpt.textContent = getMatchModeLabel(MATCH_MODES[emi]);
						eMatchSel.appendChild(emOpt);
					}
					if (!arrHas(MATCH_MODES, es.working.match)) {
						var unkOpt = doc.createElement('option');
						unkOpt.value = es.working.match;
						unkOpt.textContent = getMatchModeLabel(es.working.match);
						eMatchSel.appendChild(unkOpt);
					}
					eMatchSel.value = es.working.match;
					eMatchSel.addEventListener('change', function() { editor.setEditField('match', eMatchSel.value); });
					efRow.appendChild(eMatchSel);

					var eIpIn = doc.createElement('input');
					eIpIn.type = 'text';
					eIpIn.setAttribute('id', prefix + '-edit-ip-' + row.index);
					eIpIn.setAttribute('data-fss4-acl-field', 'ss_acl_ip_' + row.index);
					eIpIn.setAttribute('data-fss4-acl-control-key', 'edit:' + row.index + ':ip');
					eIpIn.value = es.working.ip;
					bindImeSafeTextInput(eIpIn, function(v, o) { editor.setEditField('ip', v, o); }, updateEditPreview);
					efRow.appendChild(eIpIn);

					var eMacIn = doc.createElement('input');
					eMacIn.type = 'text';
					eMacIn.setAttribute('id', prefix + '-edit-mac-' + row.index);
					eMacIn.setAttribute('data-fss4-acl-field', 'ss_acl_mac_' + row.index);
					eMacIn.setAttribute('data-fss4-acl-control-key', 'edit:' + row.index + ':mac');
					eMacIn.value = es.working.mac;
					bindImeSafeTextInput(eMacIn, function(v, o) { editor.setEditField('mac', v, o); }, updateEditPreview);
					efRow.appendChild(eMacIn);

					var eNameIn = doc.createElement('input');
					eNameIn.type = 'text';
					eNameIn.setAttribute('id', prefix + '-edit-name-' + row.index);
					eNameIn.setAttribute('data-fss4-acl-field', 'ss_acl_name_' + row.index);
					eNameIn.setAttribute('data-fss4-acl-control-key', 'edit:' + row.index + ':name');
					eNameIn.value = es.working.name;
					bindImeSafeTextInput(eNameIn, function(v, o) { editor.setEditField('name', v, o); }, null);
					efRow.appendChild(eNameIn);

					var eModeSel = doc.createElement('select');
					eModeSel.setAttribute('id', prefix + '-edit-mode-' + row.index);
					eModeSel.setAttribute('data-fss4-acl-field', 'ss_acl_mode_' + row.index);
					eModeSel.setAttribute('data-fss4-acl-control-key', 'edit:' + row.index + ':mode');
					var eHasMode = false;
					for (var edmi = 0; edmi < vm.deviceModeCandidates.length; edmi++) {
						var edc = vm.deviceModeCandidates[edmi];
						var edOpt = doc.createElement('option');
						edOpt.value = edc.value;
						edOpt.textContent = edc.label + (edc.supported ? '' : '（受限）');
						eModeSel.appendChild(edOpt);
						if (edc.value === es.working.mode) eHasMode = true;
					}
					if (!eHasMode && es.working.mode) {
						var presModeOpt = doc.createElement('option');
						presModeOpt.value = es.working.mode;
						presModeOpt.textContent = getModeLabel(es.working.mode) + '（已保存/受限）';
						eModeSel.appendChild(presModeOpt);
					}
					eModeSel.value = es.working.mode;
					eModeSel.addEventListener('change', function() { editor.setEditField('mode', eModeSel.value); });
					efRow.appendChild(eModeSel);

					var ePol = es.policyPreview;
					var ePortSel = doc.createElement('select');
					ePortSel.setAttribute('id', prefix + '-edit-port-' + row.index);
					ePortSel.setAttribute('data-fss4-acl-field', 'ss_acl_port_' + row.index);
					ePortSel.setAttribute('data-fss4-acl-control-key', 'edit:' + row.index + ':port');
					ePortSel.disabled = Boolean(ePol && ePol.ok && ePol.portForced);
					for (var epi = 0; epi < es.portCandidates.length; epi++) {
						var epOpt = doc.createElement('option');
						epOpt.value = es.portCandidates[epi].value;
						epOpt.textContent = es.portCandidates[epi].label;
						ePortSel.appendChild(epOpt);
					}
					ePortSel.value = (ePol && ePol.ok && ePol.portForced) ? 'all' : es.working.port;
					ePortSel.addEventListener('change', function() { editor.setEditField('port', ePortSel.value); });
					efRow.appendChild(ePortSel);

					var eUdpChk = doc.createElement('input');
					eUdpChk.type = 'checkbox';
					eUdpChk.setAttribute('id', prefix + '-edit-udp-' + row.index);
					eUdpChk.setAttribute('data-fss4-acl-field', 'ss_acl_udp_' + row.index);
					eUdpChk.setAttribute('data-fss4-acl-control-key', 'edit:' + row.index + ':udp');
					eUdpChk.checked = Boolean(ePol && ePol.ok ? ePol.effective.udp : es.working.udp === '1');
					eUdpChk.disabled = Boolean(ePol && ePol.ok && ePol.udpLocked);
					eUdpChk.addEventListener('change', function() { editor.setEditField('udp', eUdpChk.checked ? '1' : '0'); });
					efRow.appendChild(eUdpChk);
					efRow.appendChild(mkEl(doc, 'span', '', 'UDP'));

					var eQuicChk = doc.createElement('input');
					eQuicChk.type = 'checkbox';
					eQuicChk.setAttribute('id', prefix + '-edit-quic-' + row.index);
					eQuicChk.setAttribute('data-fss4-acl-field', 'ss_acl_quic_' + row.index);
					eQuicChk.setAttribute('data-fss4-acl-control-key', 'edit:' + row.index + ':quic');
					var eRawQuicEff = es.working.quic !== null && es.working.quic !== undefined ? es.working.quic : row.raw.inheritedQuic;
					eQuicChk.checked = (ePol && ePol.ok && ePol.quicLocked) ? Boolean(ePol.effective.blockQuic) : (eRawQuicEff !== '0');
					eQuicChk.disabled = Boolean(ePol && ePol.ok && ePol.quicLocked);
					eQuicChk.addEventListener('change', function() { editor.setEditField('quic', eQuicChk.checked ? '1' : '0'); });
					efRow.appendChild(eQuicChk);
					efRow.appendChild(mkEl(doc, 'span', '', '屏蔽 QUIC'));
					if (ePol && ePol.ok && ePol.quicLinkedFix) {
						var eQuicBadge = mkEl(doc, 'span', 'fss4-acl-ed-badge', '有效推导：屏蔽（UDP 未开保护）');
						eQuicBadge.setAttribute('data-fss4-acl-quic-effective', 'blocked_linked_fix');
						efRow.appendChild(eQuicBadge);
					}

					efRow.appendChild(mkBtn(doc, '保存行修改到草稿', 'fss4-acl-ed-btn', function() { editor.commitEditRow(); }, {'data-fss4-acl-action': 'save-edit', 'data-fss4-acl-target-index': String(row.index)}));
					efRow.appendChild(mkBtn(doc, '取消编辑（恢复原字段）', 'fss4-acl-ed-btn', function() { editor.cancelEditRow(); }, {'data-fss4-acl-action': 'cancel-edit', 'data-fss4-acl-target-index': String(row.index)}));
					editWrap.appendChild(efRow);
					var editModeReasons = [];
					for (var emri = 0; emri < vm.deviceModeCandidates.length; emri++) {
						var emc = vm.deviceModeCandidates[emri];
						if ((!emc.supported || emc.value === es.working.mode) && emc.reason) {
							editModeReasons.push(emc.label + '：' + emc.reason);
						}
					}
					if (editModeReasons.length > 0) {
						var editModeNote = mkEl(doc, 'div', 'fss4-acl-ed-line fss4-acl-ed-warn', '模式能力说明：' + editModeReasons.join(' ｜ '));
						editModeNote.setAttribute('data-fss4-acl-mode-reasons', 'edit-' + row.index);
						editWrap.appendChild(editModeNote);
					}
					if (es.matchSwitchWarning) {
						editWrap.appendChild(mkEl(doc, 'div', 'fss4-acl-ed-line fss4-acl-ed-warn', es.matchSwitchWarning));
					}
					editWrap.appendChild(editPreviewLine);
					rowBox.appendChild(editWrap);
				} else {
					var actRow = mkEl(doc, 'div', 'fss4-acl-ed-actions');
					var matchAnchor = mkEl(doc, 'span', 'fss4-acl-ed-badge', '匹配：' + row.matchLabel);
					matchAnchor.setAttribute('data-fss4-acl-field', 'ss_acl_match_' + row.index);
					actRow.appendChild(matchAnchor);

					if (row.valid && row.effective) {
						var rUdpChk = doc.createElement('input');
						rUdpChk.type = 'checkbox';
						rUdpChk.setAttribute('id', prefix + '-row-udp-' + row.index);
						rUdpChk.setAttribute('data-fss4-acl-field', 'ss_acl_udp_' + row.index);
						rUdpChk.setAttribute('data-fss4-acl-control-key', 'row:' + row.index + ':udp');
						rUdpChk.checked = row.effective.udp;
						rUdpChk.disabled = row.effective.udpLocked;
						rUdpChk.addEventListener('change', function() { editor.toggleRowUdp(row.index, rUdpChk.checked); });
						actRow.appendChild(rUdpChk);
						actRow.appendChild(mkEl(doc, 'span', '', 'UDP'));

						var rQuicChk = doc.createElement('input');
						rQuicChk.type = 'checkbox';
						rQuicChk.setAttribute('id', prefix + '-row-quic-' + row.index);
						rQuicChk.setAttribute('data-fss4-acl-field', 'ss_acl_quic_' + row.index);
						rQuicChk.setAttribute('data-fss4-acl-control-key', 'row:' + row.index + ':quic');
						var rRawQuicPref = row.raw.quic !== null && row.raw.quic !== undefined ? row.raw.quic : row.raw.inheritedQuic;
						rQuicChk.checked = row.effective.quicLocked ? row.effective.blockQuic : (rRawQuicPref !== '0');
						rQuicChk.disabled = row.effective.quicLocked;
						rQuicChk.addEventListener('change', function() { editor.requestRowQuicToggle(row.index, rQuicChk.checked); });
						actRow.appendChild(rQuicChk);
						actRow.appendChild(mkEl(doc, 'span', '', '屏蔽 QUIC'));
						if (row.effective.quicLinkedFix) {
							var rQuicBadge = mkEl(doc, 'span', 'fss4-acl-ed-badge', '有效推导：屏蔽（UDP 未开保护）');
							rQuicBadge.setAttribute('data-fss4-acl-quic-effective', 'blocked_linked_fix');
							actRow.appendChild(rQuicBadge);
						}
					}

					actRow.appendChild(mkBtn(doc, '编辑', 'fss4-acl-ed-btn', function() { editor.beginEditRow(row.index); }, {'data-fss4-acl-action': 'edit-row', 'data-fss4-acl-target-index': String(row.index)}));
					actRow.appendChild(mkBtn(doc, '删除例外', 'fss4-acl-ed-btn', function() { editor.requestDeleteRow(row.index); }, {'data-fss4-acl-action': 'delete-row', 'data-fss4-acl-target-index': String(row.index)}));
					actRow.appendChild(mkBtn(doc, '路径诊断（#diag）', 'fss4-acl-ed-btn', function() { editor.triggerDiagHandoff(row, '4'); }, {'data-fss4-acl-action': 'goto-diag', 'data-fss4-acl-target-index': String(row.index)}));
					rowBox.appendChild(actRow);
				}

				rowsCard.appendChild(rowBox);
			}(vm.rows[ri]));
		}
		wrap.appendChild(rowsCard);

		/* 6. Overlap Analysis Card */
		var ovCard = mkEl(doc, 'div', 'fss4-acl-ed-card');
		ovCard.setAttribute('data-fss4-acl-section', 'overlaps');
		ovCard.appendChild(mkEl(doc, 'h4', 'fss4-acl-ed-subheading', '按保存顺序的重叠、DHCP 与待修分析'));
		if (vm.overlaps.length === 0) {
			ovCard.appendChild(mkEl(doc, 'div', 'fss4-acl-ed-line', '当前未发现规则重叠或待修项。'));
		} else {
			for (var oi = 0; oi < vm.overlaps.length; oi++) {
				var ov = vm.overlaps[oi];
				ovCard.appendChild(mkEl(doc, 'div', 'fss4-acl-ed-line' + (ov.severity === 'warn' ? ' fss4-acl-ed-warn' : ''), ov.message));
			}
		}
		wrap.appendChild(ovCard);

		/* 7. Draft Diff Preview Card (read-only / zero writes) */
		var diffCard = mkEl(doc, 'div', 'fss4-acl-ed-card');
		diffCard.setAttribute('data-fss4-acl-section', 'diff-preview');
		diffCard.appendChild(mkEl(doc, 'h4', 'fss4-acl-ed-subheading', '草稿提交键预览（3.6.10 键名对照 · 零直接写入）'));
		if (!vm.draftDiff.dirty) {
			diffCard.appendChild(mkEl(doc, 'div', 'fss4-acl-ed-line', '当前无未保存的访问控制差异（writes=0）。'));
		} else {
			diffCard.appendChild(mkEl(doc, 'div', 'fss4-acl-ed-line', '变更键数：' + vm.draftDiff.changedKeys.length + '（writes=0，仅会话草稿预览）'));
			for (var di = 0; di < vm.draftDiff.changedKeys.length; di++) {
				var dk = vm.draftDiff.changedKeys[di];
				diffCard.appendChild(mkEl(doc, 'div', 'fss4-acl-ed-line', dk + ' = ' + JSON.stringify(vm.draftDiff.patch[dk])));
			}
		}
		wrap.appendChild(diffCard);

		clearChildren(rootEl);
		rootEl.appendChild(wrap);

		/* Apply deep-link focus ONCE when newly triggered; otherwise preserve user's prevFocus/caret! */
		var deepFocusApplied = false;
		if (vm.focusedTarget) {
			var focusKey = JSON.stringify(vm.focusedTarget);
			var deepEl = findDeepLinkEl(rootEl, vm.focusedTarget);
			if (deepEl) {
				deepEl.setAttribute('data-fss4-acl-focused', '1');
				if (uiState && uiState.lastDeepFocusKey !== focusKey) {
					uiState.lastDeepFocusKey = focusKey;
					deepFocusApplied = true;
					if (typeof deepEl.focus === 'function') {
						try { deepEl.focus(); } catch (eF1) {}
					}
				}
			}
		} else if (uiState) {
			uiState.lastDeepFocusKey = '';
		}
		if (!deepFocusApplied && prevFocus) {
			var targetCtrl = findByControlKey(rootEl, prevFocus.key);
			if (targetCtrl && typeof targetCtrl.focus === 'function') {
				try {
					targetCtrl.focus();
					if (prevFocus.start !== null && typeof targetCtrl.setSelectionRange === 'function') {
						targetCtrl.setSelectionRange(prevFocus.start, prevFocus.end);
					}
				} catch (eF2) {}
			}
		}
	}

	function mountAclEditor(target, opts) {
		opts = isObj(opts) ? opts : {};
		var doc = opts.document || (typeof document !== 'undefined' ? document : null);
		if (!doc) throw new Error('mountAclEditor requires document');
		var el = typeof target === 'string' ? doc.getElementById(target) : target;
		if (!el) throw new Error('mountAclEditor target element not found');
		var editor = opts.editor || createAclEditor(opts.editorOptions || opts);
		mountIdCounter += 1;
		var prefix = 'fss4-acl-ed-m' + String(mountIdCounter);
		var mounted = true;
		var uiState = {lastDeepFocusKey: ''};

		function render() {
			if (!mounted) return;
			renderAclEditorView(doc, el, editor, prefix, uiState);
		}
		var unsub = editor.subscribe(render);
		render();

		return {
			route: 'acl',
			element: el,
			editor: editor,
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

	function mountAclEditorRoutes(opts) {
		opts = isObj(opts) ? opts : {};
		var doc = opts.document || (typeof document !== 'undefined' ? document : null);
		if (!doc) throw new Error('mountAclEditorRoutes requires document');
		var editor = opts.editor || createAclEditor(opts.editorOptions || opts);
		var aclEl = doc.getElementById(opts.aclId || 'fss4-acl-main');
		var aclHandle = aclEl ? mountAclEditor(aclEl, {document: doc, editor: editor}) : null;
		return {
			editor: editor,
			acl: aclHandle,
			show: function() {
				if (aclHandle) aclHandle.show();
				return aclHandle;
			}
		};
	}

	return {
		ROUTES: ROUTES.slice(),
		ACL_FIELDS: ACL_FIELDS.slice(),
		MATCH_MODES: MATCH_MODES.slice(),
		VALID_DEVICE_MODES: VALID_DEVICE_MODES.slice(),
		PORT_PRESETS: PORT_PRESETS.slice(),
		MAIN_MODE_LABELS: deepClone(MAIN_MODE_LABELS),
		MATCH_MODE_LABELS: deepClone(MATCH_MODE_LABELS),
		PROTOCOL_NAMES: deepClone(PROTOCOL_NAMES),
		QUIC_DISABLE_PROMPTS: deepClone(QUIC_DISABLE_PROMPTS),
		UDP_DISABLE_QUIC_REVERT_NOTICE: UDP_DISABLE_QUIC_REVERT_NOTICE,
		IP_MAC_TO_IP_WARNING: IP_MAC_TO_IP_WARNING,
		collectSecretsFromKv: collectSecretsFromKv,
		redactText: redactText,
		redactTree: redactTree,
		decodeBase64Utf8: decodeBase64Utf8,
		detectStorageSchema: detectStorageSchema,
		extractNodesFromKv: extractNodesFromKv,
		resolveActiveSystemNode: resolveActiveSystemNode,
		findActiveSystemNode: findActiveSystemNode,
		deriveNodeCapabilities: deriveNodeCapabilities,
		extractAclRowsAndDefaults: extractAclRowsAndDefaults,
		normalizeMainMode: normalizeMainMode,
		normalizeAclDefaultRawMode: normalizeAclDefaultRawMode,
		isLegacyDefaultFollowProfile: isLegacyDefaultFollowProfile,
		getDeviceModeCandidates: getDeviceModeCandidates,
		getDefaultModeCandidates: getDefaultModeCandidates,
		computeUdpQuicPolicyMatrix: computeUdpQuicPolicyMatrix,
		evaluateMatchModeSource: evaluateMatchModeSource,
		analyzeRuleOverlaps: analyzeRuleOverlaps,
		extractLanClients: extractLanClients,
		buildAclRequestData: buildAclRequestData,
		runAclNormalize: runAclNormalize,
		buildSubmitKvPatch: buildSubmitKvPatch,
		createSampleFixtures: createSampleFixtures,
		createAclEditor: createAclEditor,
		mountAclEditor: mountAclEditor,
		mountAclEditorRoutes: mountAclEditorRoutes
	};
}));
