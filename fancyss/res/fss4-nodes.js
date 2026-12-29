/* Fancyss Horizon 4.0 Node Library, Usage View, Explicit Role Operations,
 * Share/QR Isolation & Display/Order Preferences (Issue #86).
 * Pure ES5 UMD module: strict createElement/textContent/addEventListener DOM rendering,
 * zero raw HTML injection, zero inline event handlers, zero browser web storage,
 * and zero automatic routing/service mutations.
 */
(function(root, factory) {
	if (typeof module === 'object' && module.exports) {
		var tryReq = function(p) {
			try { return require(p); } catch (e) { return null; }
		};
		module.exports = factory(
			tryReq('./fss4-roles.js'),
			tryReq('./fss4-refs.js'),
			tryReq('./fss4-drafts.js'),
			tryReq('./fss4-reference.js'),
			tryReq('./fss4-health.js')
		);
	} else {
		root.Fss4Nodes = factory(
			root.Fss4Roles || null,
			root.Fss4Refs || null,
			root.Fss4Drafts || null,
			root.Fss4Reference || null,
			root.Fss4Health || null
		);
	}
}(typeof globalThis !== 'undefined' ? globalThis : this, function(Roles, Refs, Drafts, Reference, Health) {
	'use strict';

	var FULL_TYPES = [0, 1, 3, 4, 5, 6, 7, 8, 9, 10];
	var LITE_TYPES = [0, 1, 3, 4, 5, 8, 10];
	var SINGLE_MODES = ['1', '2', '3', '5'];
	var ROW_MIN = 10;
	var ROW_MAX = 27;
	var ROW_DEFAULT = 15;

	var PREF_KEYS = [
		'ss_basic_row',
		'ss_basic_qrcode',
		'ss_basic_dragable',
		'ss_basic_node_cards',
		'ss_basic_tablet',
		'ss_basic_noserver'
	];

	var PREF_META = {
		ss_basic_row: {
			key: 'ss_basic_row', label: '节点列表最大显示行数', kind: 'int',
			min: ROW_MIN, max: ROW_MAX, defaultValue: String(ROW_DEFAULT),
			note: '控制节点表格/列表单页可视区行数（10–27 行），不改动节点数据或排序。'
		},
		ss_basic_qrcode: {
			key: 'ss_basic_qrcode', label: '开启生成二维码功能', kind: 'bool01',
			defaultValue: '1',
			note: '关闭时禁止生成二维码与分享链接，且不构造任何分享 URI。'
		},
		ss_basic_dragable: {
			key: 'ss_basic_dragable', label: '开启节点排序功能', kind: 'bool01',
			defaultValue: '1',
			note: '关闭时持久化顺序为只读，禁用拖拽与上下移序操作。'
		},
		ss_basic_node_cards: {
			key: 'ss_basic_node_cards', label: '节点管理使用卡片视图', kind: 'bool01',
			defaultValue: '1',
			note: '切换卡片视图与表格视图，两种视图共用同一详情模型、筛选与键盘操作。'
		},
		ss_basic_tablet: {
			key: 'ss_basic_tablet', label: '节点管理页面设为默认标签页', kind: 'bool01',
			defaultValue: '0',
			note: '仅无通知直达与无深链时决定默认首屏；通知直达跳转始终优先于默认标签页偏好。'
		},
		ss_basic_noserver: {
			key: 'ss_basic_noserver', label: '节点管理页面隐藏服务器地址', kind: 'bool01',
			defaultValue: '0',
			note: '持久化隐藏服务器地址；与节点库内临时隐藏（hideName/hideServer）完全分离。'
		}
	};

	var PROTOCOLS = {
		'0': {name: 'Shadowsocks (SS)', shortName: 'SS', fullOnly: false, shunt: true, front: true, udp: true},
		'1': {name: 'ShadowsocksR (SSR)', shortName: 'SSR', fullOnly: false, shunt: false, front: false, udp: true},
		'3': {name: 'VMess', shortName: 'VMess', fullOnly: false, shunt: true, front: true, udp: true},
		'4': {name: 'VLESS / Xray', shortName: 'Xray', fullOnly: false, shunt: true, front: true, udp: true},
		'5': {name: 'Trojan', shortName: 'Trojan', fullOnly: false, shunt: true, front: true, udp: true},
		'6': {name: 'NaïveProxy', shortName: 'Naïve', fullOnly: true, shunt: false, front: false, udp: false},
		'7': {name: 'TUIC', shortName: 'TUIC', fullOnly: true, shunt: false, front: false, udp: true},
		'8': {name: 'Hysteria2 (HY2)', shortName: 'HY2', fullOnly: false, shunt: true, front: true, udp: true},
		'9': {name: 'AnyTLS', shortName: 'AnyTLS', fullOnly: true, shunt: false, front: false, udp: false},
		'10': {name: 'L3 隧道 (WireGuard / MASQUE)', shortName: 'L3隧道', fullOnly: false, shunt: true, front: false, udp: true}
	};

	var FILTER_SCOPES = ['all', 'referenced', 'unreferenced', 'single_node_only'];
	var VIEW_SORTS = ['saved_order', 'name_asc', 'name_desc', 'latency_asc', 'protocol', 'source', 'referenced_first'];
	var ROLE_ACTIONS = ['setSystem', 'setFallback', 'assignToRule', 'createNewRule', 'singleNodeSwitch'];
	var DETAIL_ENTRIES = ['edit', 'latencyTest', 'qrCode', 'copyShareUri', 'removeOrReplace'];

	var ROLE_LABELS = {
		system: '系统代理',
		fallback: '固定未命中出口',
		follow_system: '跟随系统代理',
		rule_ipv4: '分流规则 IPv4',
		rule_ipv6: '分流规则 IPv6',
		front: '前置 / 链式跳',
		backup: '故障转移备用',
		global_ipv6: '全局 IPv6 出口',
		webrtc: 'WebRTC 转发'
	};

	var IDENTITY_LABELS = {
		valid: '身份有效',
		unsupported: '当前包不支持',
		ambiguous: '身份冲突/歧义',
		dangling: '悬空/缺失',
		corrupt: '数据损坏'
	};

	var SINGLE_MODE_LABELS = {
		'1': 'gfwlist 模式',
		'2': '大陆白名单模式',
		'3': '游戏模式',
		'5': '全局模式'
	};

	/* Aligned with fss4-maintenance.js / fss4-drafts.js sensitive key & inline secret patterns. */
	var SENSITIVE_KEY_RE = /(^fss_node_\d+$|^ss_subprof_|^ss_online_links$|^ss_base64_links$|^ss_basic_.*_json$|^ss_basic_.*_pass$|ss_subscribe_profile_payload|password|passwd|secret|token|cookie|authorization|uuid|publickey|privatekey|privkey|preshared|fmpass|finalmask|shortid|subscribe|sub[_-]?url|naive_pass|anytls_pass|hy2_pass|hy2_obfs_pass|wg_secret_key|wg_preshared_key|wg_fm_pass|masque_pass|masque_warp_privkey|l3_finalmask_json|input[_-]?handle|grant[_-]?id|credential|share_?uri|qrdata|(?:api|private|public|auth|secret|access|client|server|session|wg|wireguard|masque|reality|tls|ss_basic_.*|ssconf_.*)[_-]?key|(^|[_.-])(pass|auth|private|rss|link|links|url|pbk|sid|psk|pwd|pw)($|[_.-]))/i;
	var SHARE_URI_RE = /\b(?:ss|ssr|vmess|vless|trojan|naive\+https|naive\+quic|tuic|hysteria2|hy2|anytls|wg|wireguard|masque):\/\/[^\s"'<>]+/gi;
	var HTTP_URL_RE = /\bhttps?:\/\/[^\s"'<>]+/gi;
	var INLINE_SECRET_RE = /(["']?(?:password|passwd|pass|secret|secretKey|secret_key|presharedKey|preshared_key|psk|fmpass|fm_pass|privkey|token|uuid|authorization|auth|cookie|grantId|grant_id|inputHandle|input_handle|subscription|subscribe|sub_url|publickey|shortid|private_key|api_key|pbk|sid|credential)["']?\s*[:=]\s*)("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|(?:(?:Bearer|Basic|Token|Digest|ApiKey)\s+)?[^,;\s}"']+)/gi;
	var AUTH_SCHEME_RE = /\b((?:Bearer|Basic|Token)\s+)[^\s,;"'<>}]+/gi;
	var hasOwn = Object.prototype.hasOwnProperty;
	var mountSeq = 0;

	function own(o, k) { return o !== null && o !== undefined && hasOwn.call(o, k); }
	function isObj(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }
	function nstr(v) { return (v === null || v === undefined) ? '' : String(v); }
	function trimStr(v) { return nstr(v).replace(/^\s+|\s+$/g, ''); }
	function nes(v) { var s = trimStr(v); return s.length > 0 ? s : null; }
	function includes(arr, v) { return Array.isArray(arr) && arr.indexOf(v) !== -1; }
	function isUint(n) { return typeof n === 'number' && isFinite(n) && Math.floor(n) === n && n >= 0 && n <= 9007199254740991; }
	function isTruthyFlag(v) {
		if (v === true || v === 1) return true;
		var s = trimStr(v).toLowerCase();
		return s === '1' || s === 'true' || s === 'yes';
	}

	function extendObj(target) {
		var out = isObj(target) ? target : {};
		for (var i = 1; i < arguments.length; i++) {
			var src = arguments[i];
			if (!isObj(src)) continue;
			var ks = Object.keys(src);
			for (var j = 0; j < ks.length; j++) {
				out[ks[j]] = src[ks[j]];
			}
		}
		return out;
	}

	function deepClone(v) {
		if (Array.isArray(v)) {
			var outA = [];
			for (var i = 0; i < v.length; i++) outA.push(deepClone(v[i]));
			return outA;
		}
		if (isObj(v)) {
			var outO = {};
			var ks = Object.keys(v);
			for (var j = 0; j < ks.length; j++) outO[ks[j]] = deepClone(v[ks[j]]);
			return outO;
		}
		return v;
	}

	function uniq(arr) {
		var out = [];
		for (var i = 0; i < (arr || []).length; i++) {
			if (out.indexOf(arr[i]) === -1) out.push(arr[i]);
		}
		return out;
	}

	function posLoc(v) {
		if (typeof v === 'number' && isFinite(v) && Math.floor(v) === v && v >= 1 && v <= 999999999) return v;
		if (typeof v === 'string' && /^[0-9]{1,9}$/.test(v)) {
			var n = parseInt(v, 10);
			if (n >= 1 && n <= 999999999) return n;
		}
		return null;
	}

	function normType(v) {
		if (typeof v === 'number' && isFinite(v) && Math.floor(v) === v && v >= 0 && v <= 999) return v;
		if (typeof v === 'string' && /^[0-9]{1,3}$/.test(v)) return parseInt(v, 10);
		return null;
	}

	function b64DecodeUtf8(raw) {
		var s = nstr(raw).replace(/\s+/g, '');
		if (!s) return '';
		try {
			if (typeof Buffer !== 'undefined') return Buffer.from(s, 'base64').toString('utf8');
			if (typeof atob === 'function') {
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
		} catch (e) { return null; }
		return null;
	}

	function b64StrictDecodeUtf8(raw) {
		var s = nstr(raw).replace(/\s+/g, '');
		if (!s || !/^[A-Za-z0-9+/]+={0,2}$/.test(s) || (s.length % 4) === 1) return null;
		while (s.length % 4 !== 0) s += '=';
		return b64DecodeUtf8(s);
	}

	function b64EncodeUtf8(str) {
		var s = nstr(str);
		if (typeof Buffer !== 'undefined') return Buffer.from(s, 'utf8').toString('base64');
		if (typeof TextEncoder !== 'undefined' && typeof btoa === 'function') {
			var bytes = new TextEncoder().encode(s);
			var bin = '';
			for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
			return btoa(bin);
		}
		if (typeof btoa === 'function') {
			var enc = encodeURIComponent(s).replace(/%([0-9A-F]{2})/g, function(_, p1) {
				return String.fromCharCode(parseInt(p1, 16));
			});
			return btoa(enc);
		}
		return '';
	}

	function decodeMaybeB64Secret(raw, doc, schema) {
		var s = nstr(raw);
		if (!s) return '';
		if (doc && (String(doc._b64_mode || '') === 'raw' || doc._raw_secret === true)) return s;
		var effSchema = (schema === 1 || schema === 2)
			? schema
			: (doc && (doc._schema === 2 || String(doc._schema) === '2') ? 2 : null);
		if (effSchema === 2 && !(doc && String(doc._source || '') === 'subscribe')) return s;
		var cleaned = s.replace(/\s+/g, '');
		if (cleaned.length >= 4 && (cleaned.length % 4) === 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(cleaned)) {
			var dec = b64DecodeUtf8(cleaned);
			if (dec !== null && dec !== '' && !/[\x00-\x08\x0e-\x1f]/.test(dec)) {
				if (b64EncodeUtf8(dec) === cleaned) return dec;
			}
		}
		return s;
	}

	function detectCustomL3MetaFromDoc(typeNum, doc) {
		if (!isObj(doc)) return null;
		var tn = normType(typeNum !== undefined && typeNum !== null ? typeNum : doc.type);
		var rawJson = '';
		if (tn === 4 && (String(doc.xray_use_json || '') === '1' || doc.xray_use_json === true)) rawJson = nstr(doc.xray_json);
		else if (tn === 3 && (String(doc.v2ray_use_json || '') === '1' || doc.v2ray_use_json === true)) rawJson = nstr(doc.v2ray_json);
		else return null;
		var txt = trimStr(rawJson);
		if (!txt) return null;
		if (txt.charAt(0) !== '{') txt = trimStr(b64DecodeUtf8(txt) || '');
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

	function sanitizeForLog(v) {
		if (v === null || v === undefined) return v;
		if (typeof v === 'string') {
			return v
				.replace(SHARE_URI_RE, '[share-uri-redacted]')
				.replace(HTTP_URL_RE, '[url-redacted]')
				.replace(INLINE_SECRET_RE, '$1[redacted]')
				.replace(AUTH_SCHEME_RE, '$1[redacted]');
		}
		if (Array.isArray(v)) {
			var a = [];
			for (var i = 0; i < v.length; i++) a.push(sanitizeForLog(v[i]));
			return a;
		}
		if (isObj(v)) {
			var out = {};
			var ks = Object.keys(v);
			for (var j = 0; j < ks.length; j++) {
				var k = ks[j];
				if (SENSITIVE_KEY_RE.test(k) || k === 'uri' || k === 'shareUri' || k === 'qrData') {
					out[k] = '[redacted]';
				} else {
					out[k] = sanitizeForLog(v[k]);
				}
			}
			return out;
		}
		return v;
	}

	function isUseJsonDoc(doc) {
		if (!isObj(doc)) return false;
		return String(doc.v2ray_use_json || '') === '1' ||
			String(doc.xray_use_json || '') === '1' ||
			String(doc.use_json || '') === '1' ||
			doc.useJson === true;
	}

	function computeL3NodeBadge(typeVal, doc) {
		var tn = normType(typeVal);
		var d = isObj(doc) ? doc : {};
		if (Refs && typeof Refs.l3MetaForNode === 'function') {
			var lm = Refs.l3MetaForNode(extendObj({}, d, {type: tn}), {});
			if (!lm || !lm.isL3) return null;
			var carrier;
			if (tn === 10) {
				if (lm.proto === 'masque') {
					var alpnUp = (lm.masqueAlpn === 'h2') ? 'H2' : 'H3';
					carrier = lm.masqueMode === 'warp' ? ('MQ·' + alpnUp + '·W') : ('MQ·' + alpnUp);
				} else {
					carrier = lm.hasFinalMask ? 'WG·FM' : 'WG·L3';
				}
			} else {
				carrier = lm.proto === 'masque' ? 'MQ·JSON' : 'WG·JSON';
			}
			var stackTag = lm.v6Ready ? '[v4+v6]' : '[v4]';
			return {
				isL3: true,
				l3Proto: lm.proto,
				carrierBadge: carrier,
				stackBadge: stackTag,
				v6Ready: Boolean(lm.v6Ready),
				requiresUdpFront: Boolean(lm.requiresUdpFront),
				displayText: carrier + ' ' + stackTag
			};
		}
		if (tn !== 10) return null;
		var l3p = trimStr(d.l3_proto || 'wireguard').toLowerCase();
		if (l3p === 'masque') {
			var mm = trimStr(d.masque_mode || 'standard').toLowerCase();
			var ma = trimStr(d.masque_alpn || 'h3').toLowerCase() === 'h2' ? 'H2' : 'H3';
			var mc = mm === 'warp' ? ('MQ·' + ma + '·W') : ('MQ·' + ma);
			var mv6 = mm === 'warp'
				? (nstr(d.masque_local_addr).indexOf(':') !== -1)
				: (trimStr(d.masque_ip_stack || 'dual').toLowerCase() !== 'v4only');
			var mTag = mv6 ? '[v4+v6]' : '[v4]';
			return {isL3: true, l3Proto: 'masque', carrierBadge: mc, stackBadge: mTag, v6Ready: mv6, requiresUdpFront: ma !== 'H2', displayText: mc + ' ' + mTag};
		}
		var hasFm = Boolean((trimStr(d.wg_fm_mode || '0') !== '' && trimStr(d.wg_fm_mode || '0') !== '0') || trimStr(d.l3_finalmask_json || ''));
		var wc = hasFm ? 'WG·FM' : 'WG·L3';
		var wv6 = nstr(d.wg_local_addr).indexOf(':') !== -1;
		var wTag = wv6 ? '[v4+v6]' : '[v4]';
		return {isL3: true, l3Proto: 'wireguard', carrierBadge: wc, stackBadge: wTag, v6Ready: wv6, requiresUdpFront: true, displayText: wc + ' ' + wTag};
	}

	function getProtocolCapability(typeVal, edition, docOrExtras) {
		var ed = edition === 'lite' ? 'lite' : 'full';
		var tn = normType(typeVal);
		var extra = isObj(docOrExtras) ? docOrExtras : {};
		var obfs = nstr(extra.ss_obfs !== undefined ? extra.ss_obfs : extra.ssObfs);
		var anytlsUdp = String(extra.anytlsUdp || '0');
		var useJson = isUseJsonDoc(extra);
		var proto = (tn !== null && own(PROTOCOLS, String(tn))) ? PROTOCOLS[String(tn)] : null;
		var baseCap;
		if (Refs && typeof Refs.capForType === 'function') {
			baseCap = Refs.capForType(tn, obfs, ed, anytlsUdp, useJson);
		} else {
			var inPkg = tn !== null && (ed === 'lite' ? includes(LITE_TYPES, tn) : includes(FULL_TYPES, tn));
			var ssOk = (obfs === '' || obfs === '0' || obfs === 'http');
			baseCap = inPkg ? {
				save: true,
				run: true,
				shunt: (tn === 0 && ssOk) || includes([3, 4, 5, 8, 10], tn),
				front: (tn === 0 && ssOk) || includes([3, 4, 5, 8], tn),
				udp: tn === 6 ? false : (tn === 9 ? anytlsUdp === '1' : true),
				share: !useJson
			} : {save: false, run: false, shunt: false, front: false, udp: false, share: false};
			if (inPkg && useJson) baseCap.shareReason = 'UNSUPPORTED_SHARE';
		}
		var l3Badge = computeL3NodeBadge(tn, extra);
		if (l3Badge && l3Badge.isL3) baseCap.front = false;
		var fullOnly = !!(proto && proto.fullOnly);
		var unsupportedInLite = fullOnly && ed === 'lite';
		var singleNodeOnly = Boolean(baseCap.run && !baseCap.shunt);
		var ssTlsObfs = tn === 0 && obfs === 'tls';
		var protoName = proto ? proto.name : ('未知协议(' + nstr(typeVal) + ')');
		var shortName = proto ? proto.shortName : ('T' + nstr(typeVal));
		return {
			type: tn,
			typeStr: tn === null ? '' : String(tn),
			protocolName: protoName,
			shortName: shortName,
			edition: ed,
			fullOnly: fullOnly,
			unsupportedInLite: unsupportedInLite,
			save: Boolean(baseCap.save),
			run: Boolean(baseCap.run),
			shunt: Boolean(baseCap.shunt),
			front: Boolean(baseCap.front),
			udp: Boolean(baseCap.udp),
			l3Tunnel: Boolean(l3Badge && l3Badge.isL3),
			share: Boolean(baseCap.share),
			shareReason: baseCap.shareReason || (unsupportedInLite ? 'UNSUPPORTED_IN_LITE' : (!baseCap.run ? 'UNSUPPORTED_PROTOCOL' : null)),
			singleNodeOnly: singleNodeOnly,
			ssTlsObfs: ssTlsObfs,
			limitation: unsupportedInLite
				? (protoName + ' 为 Full 专属协议；当前 Lite 安装包仅保留只读展示，不支持设为系统/分流/单节点出口或生成分享。')
				: (singleNodeOnly
					? (protoName + (ssTlsObfs ? '（TLS 混淆）' : '') + ' 仅支持单节点使用，不支持分流落地或前置代理。')
					: (tn === 10
						? 'L3 隧道支持单节点运行与分流最终落地（可绑定前置代理），按安全规则 D2 禁止选作链式前置跳。'
						: (!baseCap.run ? ('未知或无效协议类型（' + nstr(typeVal) + '），不能分配代理角色。') : '')))
		};
	}

	function parseShuntRulesFromKv(kv) {
		var raw = nstr(kv && kv.ss_basic_shunt_rules);
		if (!raw) return {rules: [], present: false, corrupt: false};
		var arr = null;
		try {
			var dec = b64DecodeUtf8(raw);
			if (dec) arr = JSON.parse(dec);
		} catch (e1) { arr = null; }
		if (!Array.isArray(arr)) {
			try { arr = JSON.parse(raw); } catch (e2) { arr = null; }
		}
		if (Array.isArray(arr)) return {rules: arr, present: true, corrupt: false};
		return {rules: [], present: true, corrupt: true};
	}

	function encodeShuntRulesToB64(rules) {
		return b64EncodeUtf8(JSON.stringify(rules || []));
	}

	function detectStorageSchema(kv) {
		kv = kv || {};
		var sraw = String(kv.fss_data_schema || '');
		if (sraw === '2') return 2;
		if (sraw === '1') return 1;
		if (own(kv, 'fss_node_order')) return 2;
		var ks = Object.keys(kv);
		for (var i = 0; i < ks.length; i++) {
			if (/^fss_node_[0-9]+$/.test(ks[i])) return 2;
		}
		return 1;
	}

	function splitHostPort(raw) {
		var s = trimStr(raw);
		if (!s) return {host: '', port: ''};
		if (s.charAt(0) === '[') {
			var endB = s.indexOf(']');
			if (endB !== -1) {
				var h6 = s.slice(1, endB);
				var rest6 = s.slice(endB + 1);
				return {host: h6, port: rest6.charAt(0) === ':' ? rest6.slice(1) : ''};
			}
		}
		var parts = s.split(':');
		if (parts.length === 2) return {host: parts[0], port: parts[1]};
		return {host: s, port: ''};
	}

	function extractServerHost(doc) {
		if (!isObj(doc)) return '';
		var t = normType(doc.type);
		if (t === 8) return nstr(doc.hy2_server || doc.server);
		if (t === 6) return nstr(doc.naive_server || doc.server);
		if (t === 9) return nstr(doc.anytls_server || doc.server);
		if (t === 7 && doc.tuic_json) {
			try {
				var dec = decodeMaybeB64Secret(doc.tuic_json, doc);
				var j = JSON.parse(dec);
				if (j && j.relay && j.relay.server) return splitHostPort(j.relay.server).host;
			} catch (e) {}
		}
		return nstr(doc.server || doc.hy2_server || doc.naive_server || doc.anytls_server);
	}

	function extractServerPort(doc) {
		if (!isObj(doc)) return '';
		var t = normType(doc.type);
		if (t === 8) return nstr(doc.hy2_port || doc.port);
		if (t === 6) return nstr(doc.naive_port || doc.port);
		if (t === 9) return nstr(doc.anytls_port || doc.port);
		if (t === 7 && doc.tuic_json) {
			try {
				var dec = decodeMaybeB64Secret(doc.tuic_json, doc);
				var j = JSON.parse(dec);
				if (j && j.relay && j.relay.server) return splitHostPort(j.relay.server).port;
			} catch (e) {}
		}
		return nstr(doc.port || doc.hy2_port || doc.naive_port || doc.anytls_port);
	}

	function sourceOfDoc(doc, schema) {
		if (!isObj(doc)) return 'local';
		var pid = nes(doc._profile_id);
		if (pid) return pid;
		var scope = nes(doc._source_scope);
		if (scope && scope !== 'local') return scope;
		var src = nes(doc._source);
		if (src && src !== 'manual' && src !== 'local') return src;
		var grp = nes(doc.group);
		if (grp && src === 'subscribe') return grp;
		return schema === 2 ? 'local' : (grp ? ('group:' + grp) : 'local');
	}

	function sourceLabelOf(source, profileNames) {
		if (profileNames && own(profileNames, source) && profileNames[source]) return nstr(profileNames[source]);
		if (source === 'local') return '本地手动节点';
		if (source && source.indexOf('group:') === 0) return '分组 · ' + source.slice(6);
		return '订阅来源 · ' + nstr(source);
	}

	function parseUidMapEntries(metaRaw) {
		var um = isObj(metaRaw) ? metaRaw.uidMap : null;
		var out = [];
		if (isObj(um)) {
			Object.keys(um).forEach(function(k) {
				var l = posLoc(k);
				if (l === null) return;
				var v = um[k];
				if (typeof v === 'string' && v) out.push({locator: l, uid: v, source: null, identity: null});
				else if (isObj(v) && nes(v.uid)) out.push({locator: l, uid: nes(v.uid), source: nes(v.source), identity: nes(v.identity)});
			});
		} else if (Array.isArray(um)) {
			um.forEach(function(o) {
				if (!isObj(o)) return;
				var l = posLoc(o.locator !== undefined ? o.locator : (o._id !== undefined ? o._id : o.id));
				var u = nes(o.uid);
				if (l !== null && u) out.push({locator: l, uid: u, source: nes(o.source), identity: nes(o.identity)});
			});
		}
		return out;
	}

	function parseNodeBlobRaw(present, rawVal) {
		if (!present) return {status: 'missing', doc: null};
		if (isObj(rawVal)) return {status: 'ok', doc: deepClone(rawVal)};
		var s = nstr(rawVal);
		if (s === '') return {status: 'empty', doc: null};
		if (s.charAt(0) === '{') {
			try {
				var plain = JSON.parse(s);
				if (isObj(plain)) return {status: 'ok', doc: plain};
			} catch (e1) { return {status: 'bad_json', doc: null}; }
		}
		var dec = b64StrictDecodeUtf8(s);
		if (dec === null) return {status: 'bad_base64', doc: null};
		try {
			var parsed = JSON.parse(dec);
			if (isObj(parsed)) return {status: 'ok', doc: parsed};
		} catch (e2) {}
		return {status: 'bad_json', doc: null};
	}

	function lookupLatency(byUid, byLocator, uid, locator, identityState) {
		if (identityState !== 'valid' || !uid || /^loc:/.test(uid)) return null;
		if (own(byUid, uid)) return byUid[uid];
		var entry = locator !== null && own(byLocator, String(locator)) ? byLocator[String(locator)] : null;
		return entry && (entry.nodeUid || entry.uid) === uid ? entry : null;
	}

	function normalizeLatencyEntry(raw) {
		if (!isObj(raw)) {
			return {
				status: 'untested', ms: null, sampledAt: null, monoMs: null, source: null,
				errorText: null, sampleId: null, seq: null, epoch: null,
				protocol: null, connectionDigest: null, chainDigest: null,
				target: null, method: null, family: null, canceled: false, rawSample: null
			};
		}
		var st = nstr(raw.status || raw.result).toLowerCase();
		var ms = (typeof raw.ms === 'number' && isFinite(raw.ms) && raw.ms >= 0)
			? Math.round(raw.ms)
			: ((typeof raw.latencyMs === 'number' && isFinite(raw.latencyMs) && raw.latencyMs >= 0) ? Math.round(raw.latencyMs) : null);
		var status = 'untested';
		if (st === 'canceled' || st === 'cancelled' || raw.canceled === true) status = 'canceled';
		else if (st === 'ok' || st === 'success' || st === 's' || (st === '' && ms !== null)) status = 'ok';
		else if (st === 'timeout' || st === 't') status = 'timeout';
		else if (['testing', 'queued', 'expired', 'stopped', 'no_timestamp', 'clock_skew', 'config_invalid', 'process_not_ready', 'runtime_config_failed'].indexOf(st) >= 0) status = st;
		else if (st === 'fail' || st === 'failed' || st === 'error' || st === 'f') status = 'failed';
		return {
			status: status,
			ms: status === 'ok' ? ms : null,
			sampledAt: nes(raw.sampledAt || raw.time || raw.timestamp),
			monoMs: isUint(raw.monoMs) ? raw.monoMs : null,
			source: nes(raw.source),
			errorText: status === 'ok' ? null : (nes(raw.errorText || raw.reason) || (status === 'timeout' ? '测速超时' : (status === 'failed' ? '测速失败' : (status === 'canceled' ? '已取消' : null)))),
			sampleId: nes(raw.sampleId),
			seq: isUint(raw.seq) ? raw.seq : null,
			epoch: isObj(raw.epoch) ? deepClone(raw.epoch) : null,
			protocol: nes(raw.protocol),
			connectionDigest: nes(raw.connectionDigest),
			chainDigest: nes(raw.chainDigest),
			target: nes(raw.target),
			method: nes(raw.method),
			family: raw.family !== undefined && raw.family !== null ? String(raw.family) : null,
			canceled: status === 'canceled' || raw.canceled === true,
			rawSample: raw.sampleId && isObj(raw.epoch) ? deepClone(raw) : null
		};
	}

	function parseLibraryNodes(kv, opts) {
		kv = kv || {};
		opts = opts || {};
		var edition = opts.edition === 'lite' ? 'lite' : 'full';
		var schema = opts.schema === 1 || opts.schema === 2 ? opts.schema : detectStorageSchema(kv);
		var metaRaw = isObj(opts.metaRaw) ? opts.metaRaw : {};
		var latencyMap = isObj(opts.latencyByUid) ? opts.latencyByUid : {};
		var latencyByLoc = isObj(opts.latencyByLocator) ? opts.latencyByLocator : {};
		var profileNames = isObj(opts.profileNames) ? opts.profileNames : {};
		var uentries = parseUidMapEntries(metaRaw);
		var uByLoc = {};
		uentries.forEach(function(u) {
			var ls = String(u.locator);
			if (!uByLoc[ls]) uByLoc[ls] = [];
			uByLoc[ls].push(u);
		});

		var rawItems = [];
		var orderLocators = [];
		if (schema === 2) {
			var orderRaw = nstr(kv.fss_node_order);
			var tokens = orderRaw === '' ? [] : orderRaw.split(',');
			var seenInOrder = {};
			for (var ti = 0; ti < tokens.length; ti++) {
				var tok = trimStr(tokens[ti]);
				if (!tok) continue;
				var loc = posLoc(tok);
				if (loc === null) {
					rawItems.push({index: ti, locator: null, token: tok, status: 'bad_token', doc: null, orphan: false});
				} else {
					var ls = String(loc);
					seenInOrder[ls] = true;
					orderLocators.push(loc);
					var k2 = 'fss_node_' + ls;
					var pb = parseNodeBlobRaw(own(kv, k2), kv[k2]);
					rawItems.push({index: ti, locator: loc, token: tok, status: pb.status, doc: pb.doc, orphan: false});
				}
			}
			var orphanLocs = [];
			Object.keys(kv).forEach(function(k) {
				if (/^fss_node_[0-9]{1,9}$/.test(k)) {
					var l2 = posLoc(k.slice('fss_node_'.length));
					if (l2 !== null && !seenInOrder[String(l2)]) orphanLocs.push(l2);
				}
			});
			orphanLocs.sort(function(a, b) { return a - b; });
			orphanLocs.forEach(function(ol) {
				var pbo = parseNodeBlobRaw(true, kv['fss_node_' + String(ol)]);
				rawItems.push({index: rawItems.length, locator: ol, token: String(ol), status: pbo.status, doc: pbo.doc, orphan: true});
			});
		} else {
			var byId = {};
			Object.keys(kv).sort().forEach(function(k) {
				if (!/^ssconf_basic_.+_[0-9]{1,9}$/.test(k)) return;
				var rest = k.slice('ssconf_basic_'.length);
				var ui = rest.lastIndexOf('_');
				if (ui <= 0) return;
				var field = rest.slice(0, ui);
				var idStr = rest.slice(ui + 1);
				var loc1 = posLoc(idStr);
				if (loc1 === null) return;
				if (!byId[idStr]) byId[idStr] = {locator: loc1, sid: idStr, doc: {}};
				byId[idStr].doc[field] = nstr(kv[k]);
			});
			var groups = Object.keys(byId).map(function(k) { return byId[k]; });
			groups.sort(function(a, b) { return a.locator - b.locator; });
			for (var gi = 0; gi < groups.length; gi++) {
				orderLocators.push(groups[gi].locator);
				rawItems.push({index: gi, locator: groups[gi].locator, token: groups[gi].sid, status: 'ok', doc: groups[gi].doc, orphan: false});
			}
		}

		if (rawItems.length === 0 && isObj(opts.confs) && Array.isArray(opts.ssNodes) && opts.ssNodes.length > 0) {
			for (var ci = 0; ci < opts.ssNodes.length; ci++) {
				var cid = posLoc(opts.ssNodes[ci]);
				if (cid === null) continue;
				var cdoc = opts.confs[String(cid)] || opts.confs[cid];
				orderLocators.push(cid);
				rawItems.push({
					index: ci, locator: cid, token: String(cid),
					status: isObj(cdoc) ? 'ok' : 'missing',
					doc: isObj(cdoc) ? deepClone(cdoc) : null,
					orphan: false
				});
			}
		}

		var locFreq = {};
		rawItems.forEach(function(it) {
			if (it.locator !== null) {
				var k = String(it.locator);
				locFreq[k] = (locFreq[k] || 0) + 1;
			}
		});

		var prelim = rawItems.map(function(it, idx) {
			var doc = isObj(it.doc) ? it.doc : {};
			var okBlob = it.status === 'ok';
			var loc = it.locator;
			var dupLoc = loc !== null && (locFreq[String(loc)] || 0) > 1;
			var identity = okBlob ? nes(doc._identity || doc.identity) : null;
			var source = okBlob ? sourceOfDoc(doc, schema) : 'local';
			var typeNum = okBlob ? normType(doc.type) : null;
			var uidCandidate = null;
			var metaUidCandidate = null;
			var uidFallback = false;

			if (loc !== null && uByLoc[String(loc)] && uByLoc[String(loc)].length === 1) {
				var ue = uByLoc[String(loc)][0];
				if ((ue.identity === null || (identity !== null && ue.identity === identity)) &&
					(ue.source === null || ue.source === source)) {
					uidCandidate = ue.uid;
					metaUidCandidate = ue.uid;
				}
			}
			if (!uidCandidate && okBlob) {
				uidCandidate = nes(doc._uid || doc.uid);
			}
			if (!uidCandidate && identity !== null) {
				uidCandidate = identity.indexOf(':') !== -1 ? identity : (source + ':' + identity);
			}
			if (!uidCandidate) {
				uidFallback = true;
				uidCandidate = loc !== null ? ('loc:' + String(loc) + (dupLoc ? ('#' + idx) : '')) : ('bad:' + String(idx));
			}
			return {
				index: idx,
				locator: loc,
				token: it.token,
				status: it.status,
				orphan: it.orphan,
				dupLoc: dupLoc,
				doc: doc,
				okBlob: okBlob,
				identity: identity,
				source: source,
				typeNum: typeNum,
				uidCandidate: uidCandidate,
				metaUidCandidate: metaUidCandidate,
				uidFallback: uidFallback
			};
		});

		var uidFreq = {}, metaUidFreq = {}, identFreq = {}, nameFreq = {};
		prelim.forEach(function(p) {
			uidFreq[p.uidCandidate] = (uidFreq[p.uidCandidate] || 0) + 1;
			if (p.metaUidCandidate !== null) {
				metaUidFreq[p.metaUidCandidate] = (metaUidFreq[p.metaUidCandidate] || 0) + 1;
			}
			if (p.identity !== null) {
				var ik = p.source + '\u0000' + p.identity;
				identFreq[ik] = (identFreq[ik] || 0) + 1;
			}
			var nm = trimStr(p.doc.name);
			if (nm) nameFreq[nm] = (nameFreq[nm] || 0) + 1;
		});

		var nodes = prelim.map(function(p) {
			var dupUid = uidFreq[p.uidCandidate] > 1;
			var ik = p.source + '\u0000' + (p.identity || '');
			var dupIdent = p.identity !== null && (identFreq[ik] || 0) > 1;
			var ambiguous = p.dupLoc || dupUid || dupIdent;
			var customL3 = detectCustomL3MetaFromDoc(p.typeNum, p.doc);
			var capDoc = extendObj({}, p.doc, {anytlsUdp: opts.anytlsUdp || '0'});
			if (customL3) {
				capDoc.customL3Proto = customL3.customL3Proto;
				if (customL3.masqueMode) capDoc.masqueMode = customL3.masqueMode;
				if (customL3.masqueAlpn) capDoc.masqueAlpn = customL3.masqueAlpn;
				capDoc.l3V6Ready = customL3.l3V6Ready;
			}
			var cap = getProtocolCapability(p.typeNum, edition, capDoc);
			var identityState = 'valid';
			var identityReason = null;
			if (p.status === 'missing' || p.status === 'empty') {
				identityState = 'dangling';
				identityReason = p.status === 'missing' ? 'MISSING_NODE' : 'EMPTY_NODE';
			} else if (p.status === 'bad_base64' || p.status === 'bad_json' || p.status === 'bad_token' || p.typeNum === null) {
				identityState = 'corrupt';
				identityReason = p.status !== 'ok' ? p.status.toUpperCase() : 'MISSING_NODE_TYPE';
			} else if (ambiguous) {
				identityState = 'ambiguous';
				identityReason = p.dupLoc ? 'DUPLICATE_LOCATOR' : 'AMBIGUOUS_IDENTITY';
			} else if (!cap.run) {
				identityState = 'unsupported';
				identityReason = cap.unsupportedInLite ? 'UNSUPPORTED_IN_LITE' : 'UNSUPPORTED_PROTOCOL';
			}

			var stableUid = dupUid ? (p.uidCandidate + '#dup' + p.index) : p.uidCandidate;
			var rawName = nes(p.doc.name) || (p.locator !== null ? ('未命名节点 #' + p.locator) : ('损坏节点 #' + (p.index + 1)));
			var rawServer = extractServerHost(p.doc);
			var rawPort = extractServerPort(p.doc);
			var hasDupName = Boolean(nes(p.doc.name) && (nameFreq[trimStr(p.doc.name)] || 0) > 1);
			var latRaw = lookupLatency(latencyMap, latencyByLoc, stableUid, p.locator, identityState);

			return {
				uid: stableUid,
				metaUid: (p.metaUidCandidate && metaUidFreq[p.metaUidCandidate] === 1) ? p.metaUidCandidate : null,
				uidFallback: p.uidFallback,
				locator: p.locator,
				schema: schema,
				orderIndex: p.index,
				orphan: p.orphan,
				source: p.source,
				sourceLabel: sourceLabelOf(p.source, profileNames),
				identity: p.identity,
				identityState: identityState,
				identityLabel: IDENTITY_LABELS[identityState] || identityState,
				identityReason: identityReason,
				identityMissing: p.okBlob && p.identity === null && p.uidFallback,
				name: rawName,
				hasDuplicateName: hasDupName,
				disambiguator: p.source + ' · ' + stableUid + (p.locator !== null ? (' · #' + p.locator) : ''),
				server: rawServer,
				port: rawPort,
				type: p.typeNum,
				typeStr: cap.typeStr,
				protocolName: cap.protocolName,
				shortProtocol: cap.shortName,
				l3Badge: computeL3NodeBadge(p.typeNum, capDoc),
				capabilities: cap,
				singleNodeOnly: identityState === 'valid' && cap.singleNodeOnly,
				compatible: identityState === 'valid' && cap.run,
				shuntCompatible: identityState === 'valid' && cap.shunt,
				dialerProxyRaw: nstr(p.doc._dialer_proxy),
				dialerProxyIdentity: nstr(p.doc._dialer_proxy_identity),
				nodeMode: nes(p.doc.mode),
				latency: normalizeLatencyEntry(latRaw),
				_doc: p.doc
			};
		});

		return {
			schema: schema,
			edition: edition,
			nodes: nodes,
			orderLocators: orderLocators,
			orderUids: nodes.filter(function(n) { return !n.orphan; }).map(function(n) { return n.uid; })
		};
	}

	function parseDialerToken(raw) {
		var s = trimStr(raw);
		var low = s.toLowerCase();
		if (low === '' || low === 'none' || low === '0' || low === 'inherit' || low === 'direct') {
			return {stop: true, locator: null, invalid: false};
		}
		var l = posLoc(s);
		if (l !== null) return {stop: false, locator: l, invalid: false};
		return {stop: false, locator: null, invalid: true};
	}

	function resolveNodeStrictInMaps(byUid, byLoc, locator, expectedIdentity, expectedUid) {
		var byU = expectedUid && own(byUid, expectedUid) ? byUid[expectedUid] : null;
		var atL = locator !== null && locator !== undefined && own(byLoc, String(locator)) ? byLoc[String(locator)] : null;
		if (byU) {
			if (expectedIdentity && byU.identity && byU.identity !== expectedIdentity) {
				return {node: null, status: 'identity_mismatch', code: 'IDENTITY_MISMATCH', expectedUid: expectedUid, observedUid: byU.uid};
			}
			return {node: byU, status: byU.identityState === 'valid' ? 'ok' : byU.identityState, code: byU.identityReason};
		}
		if (expectedUid && !byU) {
			if (atL) {
				return {node: null, status: 'identity_mismatch', code: 'IDENTITY_MISMATCH', expectedUid: expectedUid, observedUid: atL.uid};
			}
			return {node: null, status: 'dangling', code: 'REFERENCE_DANGLING', expectedUid: expectedUid, observedUid: null};
		}
		if (atL) {
			if (expectedIdentity && atL.identity !== expectedIdentity) {
				return {node: null, status: 'identity_mismatch', code: 'IDENTITY_MISMATCH', expectedIdentity: expectedIdentity, observedIdentity: atL.identity, observedUid: atL.uid};
			}
			if (atL.identityState === 'ambiguous') return {node: atL, status: 'invalid', code: 'AMBIGUOUS_IDENTITY'};
			if (atL.identityState === 'corrupt') return {node: atL, status: 'invalid', code: atL.identityReason || 'CORRUPT_NODE'};
			if (atL.identityState === 'dangling') return {node: atL, status: 'dangling', code: atL.identityReason || 'REFERENCE_DANGLING'};
			if (atL.identityState === 'unsupported') return {node: atL, status: 'incompatible', code: atL.identityReason || 'UNSUPPORTED_IN_LITE'};
			return {node: atL, status: 'ok', code: null};
		}
		if (locator !== null && locator !== undefined) {
			return {node: null, status: 'dangling', code: 'REFERENCE_DANGLING'};
		}
		return {node: null, status: 'none', code: null};
	}

	function buildLayerUsage(kv, opts) {
		kv = kv || {};
		opts = opts || {};
		var edition = opts.edition === 'lite' ? 'lite' : 'full';
		var metaRaw = isObj(opts.metaRaw) ? opts.metaRaw : {};
		var metaPresent = opts.metaPresent === true;
		var layer = opts.layer || 'loaded';
		var parsed = parseLibraryNodes(kv, {
			edition: edition, schema: opts.schema, metaRaw: metaRaw,
			anytlsUdp: opts.anytlsUdp || '0', confs: opts.confs, ssNodes: opts.ssNodes,
			profileNames: opts.profileNames
		});
		var nodes = parsed.nodes;
		var byUid = {}, byLoc = {};
		nodes.forEach(function(n) {
			byUid[n.uid] = n;
			if (n.locator !== null && !own(byLoc, String(n.locator))) byLoc[String(n.locator)] = n;
		});

		var roleModel = null;
		if (Roles && typeof Roles.projectRoles === 'function') {
			try {
				roleModel = Roles.projectRoles(kv, {edition: edition, metaRaw: metaRaw, metaPresent: metaPresent, view: layer});
			} catch (e) { roleModel = null; }
		}

		var entriesByUid = {};
		var orphanedInvalid = [];
		function pushUsage(uid, entry) {
			if (!uid) {
				orphanedInvalid.push(entry);
				return;
			}
			if (!own(entriesByUid, uid)) entriesByUid[uid] = [];
			entriesByUid[uid].push(entry);
		}

		function resolveTargetNodeStrict(locator, expectedIdentity, expectedUid) {
			return resolveNodeStrictInMaps(byUid, byLoc, locator, expectedIdentity, expectedUid);
		}

		var roleDetails = (roleModel && isObj(roleModel.roleDetails)) ? roleModel.roleDetails : {};
		var detailKeys = Object.keys(roleDetails).sort();
		var sysDetail = roleDetails['sys|system|both'] || null;
		var bkDetail = roleDetails['bk|backup|both'] || null;
		var sysResolved = null;
		var bkResolved = null;
		if (sysDetail && sysDetail.binding === 'fixed' && sysDetail.state !== 'identity_mismatch') {
			sysResolved = resolveTargetNodeStrict(sysDetail.locator, nes(sysDetail.identityRaw) || sysDetail.identity, sysDetail.uid);
		}
		if (bkDetail && bkDetail.binding === 'fixed' && bkDetail.state !== 'identity_mismatch') {
			bkResolved = resolveTargetNodeStrict(bkDetail.locator, nes(bkDetail.identityRaw) || bkDetail.identity, bkDetail.uid);
		}

		function recordFrontChain(landingNode, branchFrontSpec, slotMeta) {
			var visitedLocs = landingNode && landingNode.locator !== null ? [landingNode.locator] : [];
			var hopIndex = 1;
			var curLoc = null;
			var curExpIdent = null;
			var curExpUid = null;
			var firstOrigin = 'node_dialer';

			if (branchFrontSpec && branchFrontSpec.mode === 'none') return;
			if (branchFrontSpec && branchFrontSpec.mode === 'fixed') {
				curLoc = branchFrontSpec.locator;
				curExpIdent = nes(branchFrontSpec.identityRaw) || branchFrontSpec.identity;
				curExpUid = branchFrontSpec.uid;
				firstOrigin = 'branch_front';
			} else if (landingNode) {
				var dp0 = parseDialerToken(landingNode.dialerProxyRaw);
				if (dp0.invalid) {
					orphanedInvalid.push(extendObj({}, slotMeta, {
						layer: layer, role: 'front', roleLabel: ROLE_LABELS.front,
						hopIndex: 1, frontOrigin: 'node_dialer', status: 'invalid', code: 'INVALID_FRONT_TARGET',
						detail: slotMeta.ownerLabel + ' 前置目标格式无效'
					}));
					return;
				}
				if (dp0.stop) return;
				curLoc = dp0.locator;
				curExpIdent = nes(landingNode.dialerProxyIdentity);
				curExpUid = null;
			}

			while (curLoc !== null) {
				if (visitedLocs.indexOf(curLoc) !== -1) {
					var cycNode = own(byLoc, String(curLoc)) ? byLoc[String(curLoc)] : null;
					pushUsage(cycNode ? cycNode.uid : null, extendObj({}, slotMeta, {
						layer: layer, role: 'front', roleLabel: ROLE_LABELS.front,
						hopIndex: hopIndex, frontOrigin: hopIndex === 1 ? firstOrigin : 'node_dialer',
						status: 'cycle', code: 'CHAIN_CYCLE',
						detail: slotMeta.ownerLabel + ' 前置链存在环路（第 ' + hopIndex + ' 跳）'
					}));
					break;
				}
				var resF = resolveTargetNodeStrict(curLoc, curExpIdent, curExpUid);
				if (!resF.node) {
					orphanedInvalid.push(extendObj({}, slotMeta, {
						layer: layer, role: 'front', roleLabel: ROLE_LABELS.front,
						hopIndex: hopIndex, frontOrigin: hopIndex === 1 ? firstOrigin : 'node_dialer',
						status: resF.status === 'identity_mismatch' ? 'identity_mismatch' : 'dangling',
						code: resF.code || 'FRONT_DANGLING',
						targetLocator: curLoc,
						expectedIdentity: curExpIdent,
						detail: slotMeta.ownerLabel + ' 前置跳失效（#' + curLoc + ' · ' + (resF.code || 'FRONT_DANGLING') + '）'
					}));
					break;
				}
				var fNode = resF.node;
				var fStatus = slotMeta.active ? 'active' : 'paused';
				var fCode = null;
				if (hopIndex >= 8) {
					fStatus = 'invalid';
					fCode = 'CHAIN_DEPTH';
				} else if (resF.status !== 'ok') {
					fStatus = resF.status;
					fCode = resF.code;
				} else if (!fNode.capabilities.front) {
					fStatus = 'incompatible';
					fCode = 'INCOMPATIBLE_PROTOCOL';
				}
				pushUsage(fNode.uid, extendObj({}, slotMeta, {
					layer: layer, role: 'front', roleLabel: ROLE_LABELS.front,
					hopIndex: hopIndex, frontOrigin: hopIndex === 1 ? firstOrigin : 'node_dialer',
					landingUid: landingNode ? landingNode.uid : null,
					landingLocator: landingNode ? landingNode.locator : null,
					status: fStatus, code: fCode,
					detail: slotMeta.ownerLabel + ' 的前置第 ' + hopIndex + ' 跳' + (landingNode ? ('（经 #' + landingNode.locator + '）') : '')
				}));
				if (hopIndex >= 8) break;
				visitedLocs.push(curLoc);
				hopIndex += 1;
				var dpNext = parseDialerToken(fNode.dialerProxyRaw);
				if (dpNext.invalid) {
					orphanedInvalid.push(extendObj({}, slotMeta, {
						layer: layer, role: 'front', roleLabel: ROLE_LABELS.front,
						hopIndex: hopIndex, frontOrigin: 'node_dialer', status: 'invalid', code: 'INVALID_FRONT_TARGET',
						detail: slotMeta.ownerLabel + ' 后续前置目标格式无效'
					}));
					break;
				}
				if (dpNext.stop) break;
				curLoc = dpNext.locator;
				curExpIdent = nes(fNode.dialerProxyIdentity);
				curExpUid = null;
			}
		}

		function roleCategoryForDetail(d) {
			if (d.owner === 'sys' && d.role === 'system') return 'system';
			if (d.owner === 'def' && d.role === 'fallback') return 'fallback';
			if (d.owner === 'bk' && d.role === 'backup') return 'backup';
			if (d.owner === 'sys' && d.role === 'ipv6') return 'global_ipv6';
			if (d.owner === 'rtc' && d.role === 'webrtc') return 'webrtc';
			return d.family === '6' ? 'rule_ipv6' : 'rule_ipv4';
		}

		function ownerLabelForDetail(d) {
			if (d.owner === 'sys' && d.role === 'system') return '系统代理';
			if (d.owner === 'def' && d.role === 'fallback') return '未命中出口';
			if (d.owner === 'bk' && d.role === 'backup') return '故障转移备用';
			if (d.owner === 'sys' && d.role === 'ipv6') return '全局 IPv6 出口';
			if (d.owner === 'rtc' && d.role === 'webrtc') return 'WebRTC (IPv' + d.family + ')';
			return '分流规则 ' + d.owner + ' (IPv' + d.family + ')';
		}

		detailKeys.forEach(function(rk) {
			var d = roleDetails[rk];
			if (!d) return;
			var baseRole = roleCategoryForDetail(d);
			var ownerLbl = ownerLabelForDetail(d);
			var slotMeta = {
				slot: rk,
				owner: d.owner,
				ownerLabel: ownerLbl,
				family: d.family,
				active: d.active === true,
				binding: d.binding
			};

			var followsSystem = false;
			if (rk !== 'sys|system|both') {
				if (d.binding === 'follow') followsSystem = true;
				else if (d.binding === 'inherit' && d.owner === 'sys' && d.role === 'ipv6') followsSystem = true;
				else if (d.binding === 'inherit' && d.family === '6' && d.owner !== 'sys') {
					var r4 = roleDetails[d.owner + '|' + d.role + '|4'];
					if (r4 && r4.binding === 'follow') followsSystem = true;
				}
			}

			var landingNode = null;
			if (d.binding === 'fixed') {
				var expIdent = nes(d.identityRaw) || d.identity;
				var resT = d.state === 'identity_mismatch'
					? {node: null, status: 'identity_mismatch', code: d.targetCode || 'IDENTITY_MISMATCH'}
					: resolveTargetNodeStrict(d.locator, expIdent, d.uid);
				if (!resT.node) {
					orphanedInvalid.push(extendObj({}, slotMeta, {
						layer: layer, role: baseRole, roleLabel: ROLE_LABELS[baseRole] || baseRole,
						status: resT.status === 'identity_mismatch' ? 'identity_mismatch' : 'dangling',
						code: resT.code || d.code || 'REFERENCE_DANGLING',
						targetLocator: d.locator,
						expectedIdentity: expIdent,
						detail: ownerLbl + ' 指向失效节点（#' + nstr(d.locator) + ' · ' + (resT.code || d.code || 'REFERENCE_DANGLING') + '）'
					}));
				} else {
					landingNode = resT.node;
					var st = d.active ? 'active' : 'paused';
					var cd = d.targetCode || d.code || null;
					if (resT.status !== 'ok') {
						st = resT.status;
						cd = resT.code;
					} else if (d.state === 'incompatible' || (baseRole !== 'system' && baseRole !== 'backup' && !landingNode.capabilities.shunt) || !landingNode.capabilities.run) {
						st = 'incompatible';
						cd = 'INCOMPATIBLE_PROTOCOL';
					} else if (d.state === 'identity_mismatch') {
						st = 'identity_mismatch';
						cd = d.targetCode || 'IDENTITY_MISMATCH';
					} else if (d.state === 'invalid' || d.state === 'dangling') {
						st = d.state;
						cd = d.targetCode || d.code;
					}
					pushUsage(landingNode.uid, extendObj({}, slotMeta, {
						layer: layer, role: baseRole, roleLabel: ROLE_LABELS[baseRole] || baseRole,
						status: st, code: cd,
						detail: ownerLbl + (d.active ? '' : '（已暂停/非活动）')
					}));
				}
			} else if (followsSystem) {
				if (sysResolved && sysResolved.node) {
					landingNode = sysResolved.node;
					var fst = d.active ? 'active' : 'paused';
					if (sysResolved.status !== 'ok') fst = sysResolved.status;
					pushUsage(landingNode.uid, extendObj({}, slotMeta, {
						layer: layer, role: 'follow_system', roleLabel: ROLE_LABELS.follow_system,
						baseRole: baseRole, status: fst, code: sysResolved.code || null,
						viaFollow: true,
						detail: ownerLbl + '（跟随系统代理）' + (d.active ? '' : '（已暂停/非活动）')
					}));
				} else {
					orphanedInvalid.push(extendObj({}, slotMeta, {
						layer: layer, role: 'follow_system', roleLabel: ROLE_LABELS.follow_system,
						baseRole: baseRole, status: 'dangling', code: 'SYSTEM_UNRESOLVED',
						viaFollow: true,
						detail: ownerLbl + ' 跟随系统代理，但系统代理未就绪'
					}));
				}
			} else if (d.binding === 'inherit' && d.family === '6' && d.owner !== 'sys') {
				var d4 = roleDetails[d.owner + '|' + d.role + '|4'];
				if (d4 && d4.binding === 'fixed' && d4.state !== 'identity_mismatch') {
					var res4 = resolveTargetNodeStrict(d4.locator, nes(d4.identityRaw) || d4.identity, d4.uid);
					if (res4.node) {
						landingNode = res4.node;
						pushUsage(landingNode.uid, extendObj({}, slotMeta, {
							layer: layer, role: 'rule_ipv6', roleLabel: ROLE_LABELS.rule_ipv6,
							inheritedFromIpv4: true,
							status: d.active ? (res4.status === 'ok' ? 'active' : res4.status) : 'paused',
							code: res4.code || null,
							detail: ownerLbl + '（继承 IPv4 目标）' + (d.active ? '' : '（已暂停/非活动）')
						}));
					}
				}
			} else if (d.binding === 'legacy' && d.legacyLinkage) {
				var llSrc = d.legacyLinkage.source;
				var llLoc = d.legacyLinkage.effectiveLocator;
				if (llSrc === 'system_current' && sysResolved && sysResolved.node && sysResolved.status === 'ok' &&
					llLoc === sysResolved.node.locator) {
					landingNode = sysResolved.node;
					pushUsage(landingNode.uid, extendObj({}, slotMeta, {
						layer: layer, role: baseRole, roleLabel: ROLE_LABELS[baseRole] || baseRole,
						legacyUnconfirmed: true,
						status: d.active ? 'active' : 'paused',
						code: 'LEGACY_UNCONFIRMED',
						detail: ownerLbl + '（3.6 兼容系统节点联动，待确认）'
					}));
				} else if (llSrc === 'first_rule' && llLoc !== null && llLoc !== undefined) {
					var sysMismatchLoc = (sysDetail && sysDetail.state === 'identity_mismatch') ? sysDetail.locator : null;
					var frRes = (sysMismatchLoc !== null && llLoc === sysMismatchLoc) ? {node: null} : resolveTargetNodeStrict(llLoc, null, null);
					if (frRes.node && frRes.status === 'ok') {
						landingNode = frRes.node;
						pushUsage(landingNode.uid, extendObj({}, slotMeta, {
							layer: layer, role: baseRole, roleLabel: ROLE_LABELS[baseRole] || baseRole,
							legacyUnconfirmed: true,
							status: d.active ? 'active' : 'paused',
							code: 'LEGACY_UNCONFIRMED',
							detail: ownerLbl + '（3.6 兼容首条分流规则联动，待确认）'
						}));
					} else if (d.active) {
						orphanedInvalid.push(extendObj({}, slotMeta, {
							layer: layer, role: baseRole, roleLabel: ROLE_LABELS[baseRole] || baseRole,
							legacyUnconfirmed: true, status: 'invalid', code: 'LEGACY_UNCONFIRMED',
							detail: ownerLbl + '（首条规则目标异常，待确认）'
						}));
					}
				} else if (d.active && (llSrc === 'first_node' || llSrc === 'system_current' || llSrc === 'none')) {
					orphanedInvalid.push(extendObj({}, slotMeta, {
						layer: layer, role: baseRole, roleLabel: ROLE_LABELS[baseRole] || baseRole,
						legacyUnconfirmed: true,
						status: 'invalid',
						code: (sysDetail && sysDetail.state === 'identity_mismatch') ? 'IDENTITY_MISMATCH' : 'LEGACY_UNCONFIRMED',
						detail: ownerLbl + '（未显式绑定或系统身份冲突，待确认，不回退首节点）'
					}));
				}
			}

			// Evaluate front / dialer hops INCLUDING system node's _dialer_proxy chain!
			if (rk === 'sys|system|both') {
				if (landingNode) recordFrontChain(landingNode, {mode: 'inherit'}, slotMeta);
			} else if (rk !== 'bk|backup|both' && d.frontApplicable && d.front) {
				var fSpec = d.front;
				if (d.family === '6' && d.binding === 'inherit' && fSpec.mode === 'inherit') {
					var d4f = roleDetails[d.owner + '|' + d.role + '|4'];
					if (d4f && d4f.front && d4f.front.mode !== 'inherit') fSpec = d4f.front;
				}
				recordFrontChain(landingNode, fSpec, slotMeta);
			}
		});

		// Also inspect standalone node _dialer_proxy references (unbound landing nodes pointing to a front node)
		nodes.forEach(function(n) {
			var dp = parseDialerToken(n.dialerProxyRaw);
			if (dp.stop || dp.invalid) return;
			var alreadyRecordedForLanding = false;
			Object.keys(entriesByUid).forEach(function(u) {
				entriesByUid[u].forEach(function(e) {
					if (e.role === 'front' && e.landingUid === n.uid) alreadyRecordedForLanding = true;
				});
			});
			if (!alreadyRecordedForLanding) {
				recordFrontChain(n, {mode: 'inherit'}, {
					slot: 'node_dialer:' + n.uid,
					owner: n.uid,
					ownerLabel: '节点 #' + nstr(n.locator) + ' 链式前置',
					family: 'both',
					active: false,
					binding: 'fixed'
				});
			}
		});

		return {
			layer: layer,
			parsed: parsed,
			byUid: byUid,
			byLoc: byLoc,
			roleModel: roleModel,
			systemNode: (sysResolved && sysResolved.node && sysResolved.status === 'ok') ? sysResolved.node : null,
			backupNode: (bkResolved && bkResolved.node && bkResolved.status === 'ok') ? bkResolved.node : null,
			entriesByUid: entriesByUid,
			orphanedInvalid: orphanedInvalid
		};
	}

	function buildBadgeSummary(entries) {
		var seen = {};
		var out = [];
		(entries || []).forEach(function(e) {
			var k = e.role + '|' + e.layer + '|' + e.status;
			if (!seen[k]) {
				seen[k] = {
					role: e.role,
					roleLabel: e.roleLabel || ROLE_LABELS[e.role] || e.role,
					layer: e.layer,
					status: e.status,
					code: e.code || null,
					count: 0
				};
				out.push(seen[k]);
			}
			seen[k].count += 1;
		});
		return out;
	}

	function normalizeDisplayPrefs(kv) {
		kv = kv || {};
		var values = {};
		var present = {};
		PREF_KEYS.forEach(function(k) {
			present[k] = own(kv, k) && kv[k] !== undefined && kv[k] !== null && String(kv[k]) !== '';
			var meta = PREF_META[k];
			if (!present[k]) {
				values[k] = meta.defaultValue;
			} else if (meta.kind === 'int') {
				var n = parseInt(String(kv[k]), 10);
				values[k] = (isFinite(n) && n >= meta.min && n <= meta.max) ? String(n) : meta.defaultValue;
			} else {
				values[k] = String(kv[k]) === '1' ? '1' : '0';
			}
		});
		return {values: values, present: present};
	}

	function validateDisplayPref(key, rawValue) {
		if (!own(PREF_META, key)) {
			return {ok: false, code: 'UNKNOWN_PREF_KEY', reason: '未知的显示偏好键：' + nstr(key)};
		}
		var meta = PREF_META[key];
		var s = trimStr(rawValue);
		if (meta.kind === 'int') {
			if (!/^[0-9]+$/.test(s)) {
				return {ok: false, code: 'INVALID_VALUE', reason: meta.label + ' 必须为 ' + meta.min + ' 到 ' + meta.max + ' 的整数'};
			}
			var n = parseInt(s, 10);
			if (n < meta.min || n > meta.max) {
				return {ok: false, code: 'OUT_OF_RANGE', reason: meta.label + ' 超出范围（允许 ' + meta.min + '–' + meta.max + '）'};
			}
			return {ok: true, key: key, value: String(n)};
		}
		if (rawValue === true || s === '1') return {ok: true, key: key, value: '1'};
		if (rawValue === false || s === '0') return {ok: true, key: key, value: '0'};
		return {ok: false, code: 'INVALID_VALUE', reason: meta.label + ' 只能为 0 或 1'};
	}

	function resolveLandingPage(opts) {
		opts = opts || {};
		var notif = nes(opts.notificationTarget);
		if (notif) {
			return {
				pageHash: notif.charAt(0) === '#' ? notif : ('#' + notif),
				source: 'notification_direct_jump',
				overrodeDefaultTab: true
			};
		}
		var hash = nes(opts.hash);
		if (hash && hash !== '#') {
			return {
				pageHash: hash.charAt(0) === '#' ? hash : ('#' + hash),
				source: 'explicit_hash',
				overrodeDefaultTab: false
			};
		}
		var tablet = isObj(opts.prefs) ? String(opts.prefs.ss_basic_tablet || '0') : String(opts.ss_basic_tablet || '0');
		return {
			pageHash: tablet === '1' ? '#nodes' : '#home',
			source: tablet === '1' ? 'ss_basic_tablet' : 'default_home',
			overrodeDefaultTab: false
		};
	}

	function formatShareHost(host) {
		var h = trimStr(host);
		if (h.indexOf(':') !== -1 && h.charAt(0) !== '[') return '[' + h + ']';
		return h;
	}

	function appendShareParam(params, key, val) {
		var s = nstr(val);
		if (s !== '') params.push(encodeURIComponent(key) + '=' + encodeURIComponent(s));
	}

	function normalizeHy2PortSpec(raw) {
		var text = trimStr(raw);
		if (!text) return '';
		var items = text.split(/[,/]/);
		var out = [];
		for (var i = 0; i < items.length; i++) {
			var item = trimStr(items[i]);
			if (!item) return '';
			var bounds = item.split(/[-:]/);
			if (bounds.length < 1 || bounds.length > 2) return '';
			var nums = [];
			for (var j = 0; j < bounds.length; j++) {
				var b = trimStr(bounds[j]);
				if (!/^[0-9]+$/.test(b)) return '';
				var p = parseInt(b, 10);
				if (!isFinite(p) || p < 1 || p > 65535) return '';
				nums.push(p);
			}
			if (nums.length === 2 && nums[1] < nums[0]) return '';
			out.push(nums.length === 2 ? (nums[0] + '-' + nums[1]) : String(nums[0]));
		}
		return out.join(',');
	}

	/* Single source of truth for BOTH eligibility validation (buildUri=false) and lossless #106 URI construction (buildUri=true). */
	function evaluateAndBuildShareUri(node, buildUri) {
		if (!node || !isObj(node._doc)) {
			return {ok: false, code: 'INVALID_NODE', reason: '节点数据不完整，无法生成分享链接', uri: null};
		}
		var c = node._doc;
		var cap = node.capabilities || {};
		if (cap.unsupportedInLite) {
			return {ok: false, code: 'UNSUPPORTED_IN_LITE', reason: cap.protocolName + ' 为 Full 专属协议，当前 Lite 包不支持生成分享链接与二维码', uri: null};
		}
		if (!cap.run) {
			return {ok: false, code: 'UNSUPPORTED_PROTOCOL', reason: '当前节点协议不受支持，无法生成分享链接', uri: null};
		}
		if (node.identityState === 'corrupt' || node.identityState === 'dangling') {
			return {ok: false, code: 'INVALID_NODE', reason: '节点数据损坏或缺失，无法生成分享链接', uri: null};
		}
		if (!cap.share) {
			return {ok: false, code: 'UNSUPPORTED_SHARE', reason: '自定义 JSON 配置或当前节点参数不支持生成标准分享链接与二维码', uri: null};
		}

		var t = node.type;
		var name = nstr(c.name);
		var hashTag = name ? ('#' + encodeURIComponent(name)) : '';

		if (t === 0) {
			var method = nstr(c.method), pass = decodeMaybeB64Secret(c.password, c), srv = nstr(c.server), port = nstr(c.port);
			if (!method || !pass || !srv || !port) {
				return {ok: false, code: 'INCOMPLETE_NODE_CONFIG', reason: 'SS 节点缺少服务器、端口、加密方式或密码，无法生成标准链接', uri: null};
			}
			if (!buildUri) return {ok: true, code: null, reason: null, uri: null};
			var userInfo = b64EncodeUtf8(method + ':' + pass + '@' + formatShareHost(srv) + ':' + port);
			var ssUri = (c.ss_obfs === 'http' || c.ss_obfs === 'tls')
				? ('ss://' + userInfo + '/?plugin=obfs-local%3Bobfs%3D' + encodeURIComponent(c.ss_obfs) + '%3Bobfs-host%3D' + encodeURIComponent(nstr(c.ss_obfs_host)) + hashTag)
				: ('ss://' + userInfo + hashTag);
			return {ok: true, code: null, reason: null, uri: ssUri};
		}

		if (t === 1) {
			var ssrPass = nstr(c.password).replace(/=+$/, '');
			if (!c.server || !c.port || !c.rss_protocol || !c.method || !c.rss_obfs || !ssrPass) {
				return {ok: false, code: 'INCOMPLETE_NODE_CONFIG', reason: 'SSR 节点缺少基础连接参数，无法生成标准链接', uri: null};
			}
			if (!buildUri) return {ok: true, code: null, reason: null, uri: null};
			var bObfs = b64EncodeUtf8(nstr(c.rss_obfs_param)).replace(/=+$/, '');
			var bProto = b64EncodeUtf8(nstr(c.rss_protocol_param)).replace(/=+$/, '');
			var bRem = b64EncodeUtf8(name).replace(/=+$/, '');
			var bGrp = b64EncodeUtf8(nstr(c.group)).replace(/=+$/, '');
			var cfg = c.server + ':' + c.port + ':' + c.rss_protocol + ':' + c.method + ':' + c.rss_obfs + ':' + ssrPass +
				'/?obfsparam=' + bObfs + '&protoparam=' + bProto + '&remarks=' + bRem + '&group=' + bGrp;
			return {ok: true, code: null, reason: null, uri: 'ssr://' + b64EncodeUtf8(cfg).replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_')};
		}

		if (t === 3) {
			if (String(c.v2ray_use_json || '') === '1') {
				return {ok: false, code: 'UNSUPPORTED_SHARE', reason: '暂不支持 V2Ray 自定义 JSON 配置生成标准二维码或分享链接', uri: null};
			}
			if (!c.server || !c.port || !c.v2ray_uuid) {
				return {ok: false, code: 'INCOMPLETE_NODE_CONFIG', reason: 'VMess 节点缺少服务器、端口或 UUID，无法生成标准链接', uri: null};
			}
			if (!buildUri) return {ok: true, code: null, reason: null, uri: null};
			var vobj = {
				ps: name, v: '2', add: nstr(c.server), port: nstr(c.port),
				id: nstr(c.v2ray_uuid), aid: nstr(c.v2ray_alterid || '0'),
				net: nstr(c.v2ray_network || 'tcp'), host: nstr(c.v2ray_network_host),
				path: nstr(c.v2ray_network_path), tls: nstr(c.v2ray_network_security)
			};
			if (c.v2ray_network_security_sni) vobj.sni = nstr(c.v2ray_network_security_sni);
			if (vobj.net === 'tcp') vobj.type = nstr(c.v2ray_headtype_tcp || 'none');
			else if (vobj.net === 'kcp') vobj.type = nstr(c.v2ray_headtype_kcp || 'none');
			else if (vobj.net === 'quic') vobj.type = nstr(c.v2ray_headtype_quic || 'none');
			return {ok: true, code: null, reason: null, uri: 'vmess://' + b64EncodeUtf8(JSON.stringify(vobj))};
		}

		if (t === 4) {
			if (String(c.xray_use_json || '') === '1') {
				return {ok: false, code: 'UNSUPPORTED_SHARE', reason: '暂不支持 Xray 自定义 JSON 配置生成标准二维码或分享链接', uri: null};
			}
			var xprot = nstr(c.xray_prot || 'vless');
			if (xprot !== 'vless' && xprot !== 'vmess') {
				return {ok: false, code: 'UNSUPPORTED_SHARE', reason: '暂不支持该 Xray 协议子类型生成标准分享链接', uri: null};
			}
			if (!c.server || !c.port || !c.xray_uuid) {
				return {ok: false, code: 'INCOMPLETE_NODE_CONFIG', reason: 'Xray 节点缺少服务器、端口或 UUID，无法生成标准链接', uri: null};
			}
			if (xprot === 'vmess' && c.xray_alterid && String(c.xray_alterid) !== '0') {
				return {ok: false, code: 'UNSUPPORTED_SHARE', reason: '暂不支持带非零 alterId 的旧版 Xray VMess 生成标准分享链接', uri: null};
			}
			var xnet = nstr(c.xray_network || 'tcp');
			if (xnet === 'quic' || (xnet === 'tcp' && c.xray_headtype_tcp === 'http')) {
				return {ok: false, code: 'UNSUPPORTED_SHARE', reason: '暂不支持 QUIC 或 TCP+HTTP 伪装的 Xray 节点生成标准分享链接', uri: null};
			}
			var xsec = nstr(c.xray_network_security || 'none');
			if (xsec === 'reality' && !c.xray_publickey) {
				return {ok: false, code: 'INCOMPLETE_NODE_CONFIG', reason: 'Reality 节点缺少公钥（pbk），无法生成标准分享链接', uri: null};
			}
			if (!buildUri) return {ok: true, code: null, reason: null, uri: null};
			var xparams = [];
			var shareType = xnet === 'h2' ? 'http' : xnet;
			appendShareParam(xparams, 'type', shareType);
			appendShareParam(xparams, 'encryption', c.xray_encryption || (xprot === 'vmess' ? 'auto' : 'none'));
			appendShareParam(xparams, 'flow', c.xray_flow);
			if (shareType === 'grpc') {
				appendShareParam(xparams, 'serviceName', c.xray_network_path);
				appendShareParam(xparams, 'authority', c.xray_grpc_authority);
				appendShareParam(xparams, 'mode', c.xray_grpc_mode);
			} else {
				if (shareType === 'tcp' && c.xray_headtype_tcp && c.xray_headtype_tcp !== 'none') {
					appendShareParam(xparams, 'headerType', c.xray_headtype_tcp);
				}
				if (shareType === 'kcp') {
					if (c.xray_headtype_kcp && c.xray_headtype_kcp !== 'none') {
						appendShareParam(xparams, 'headerType', c.xray_headtype_kcp);
					}
					appendShareParam(xparams, 'seed', c.xray_kcp_seed);
				}
				if (shareType === 'ws' || shareType === 'http' || shareType === 'httpupgrade' || shareType === 'xhttp') {
					appendShareParam(xparams, 'host', c.xray_network_host);
					appendShareParam(xparams, 'path', c.xray_network_path);
				}
				if (shareType === 'xhttp') {
					appendShareParam(xparams, 'mode', c.xray_xhttp_mode);
				}
			}
			if (xsec !== 'none') appendShareParam(xparams, 'security', xsec);
			if (xsec === 'tls' || xsec === 'reality') {
				appendShareParam(xparams, 'sni', c.xray_network_security_sni);
				appendShareParam(xparams, 'fp', c.xray_fingerprint || (xsec === 'reality' ? 'chrome' : ''));
			}
			if (xsec === 'tls') {
				if (isTruthyFlag(c.xray_network_security_ai)) {
					appendShareParam(xparams, 'allowInsecure', '1');
				} else {
					appendShareParam(xparams, 'pcs', c.xray_pcs);
					appendShareParam(xparams, 'vcn', c.xray_vcn);
				}
				var alpn = [];
				if (xnet === 'xhttp' && isTruthyFlag(c.xray_network_security_alpn_h3)) {
					alpn.push('h3');
				} else {
					if (isTruthyFlag(c.xray_network_security_alpn_h2)) alpn.push('h2');
					if (isTruthyFlag(c.xray_network_security_alpn_http)) alpn.push('http/1.1');
				}
				if (alpn.length) appendShareParam(xparams, 'alpn', alpn.join(','));
			}
			if (xsec === 'reality') {
				appendShareParam(xparams, 'pbk', c.xray_publickey);
				appendShareParam(xparams, 'sid', c.xray_shortid);
				appendShareParam(xparams, 'spx', c.xray_spiderx);
			}
			var xUri = xprot + '://' + encodeURIComponent(c.xray_uuid) + '@' + formatShareHost(c.server) + ':' + c.port +
				(xparams.length ? ('?' + xparams.join('&')) : '') + hashTag;
			return {ok: true, code: null, reason: null, uri: xUri};
		}

		if (t === 5) {
			if (!c.server || !c.port || !c.trojan_uuid) {
				return {ok: false, code: 'INCOMPLETE_NODE_CONFIG', reason: 'Trojan 节点缺少服务器、端口或密码，无法生成标准链接', uri: null};
			}
			if (!buildUri) return {ok: true, code: null, reason: null, uri: null};
			var tparams = [];
			appendShareParam(tparams, 'security', 'tls');
			appendShareParam(tparams, 'sni', c.trojan_sni);
			if (isTruthyFlag(c.trojan_ai)) {
				appendShareParam(tparams, 'allowInsecure', '1');
			} else {
				appendShareParam(tparams, 'pcs', c.trojan_pcs);
				appendShareParam(tparams, 'vcn', c.trojan_vcn);
			}
			if (isTruthyFlag(c.trojan_tfo)) appendShareParam(tparams, 'tfo', '1');
			if (c.trojan_obfs === 'websocket') {
				appendShareParam(tparams, 'type', 'ws');
				appendShareParam(tparams, 'host', c.trojan_obfshost);
				appendShareParam(tparams, 'path', c.trojan_obfsuri);
			} else if (c.trojan_plugin) {
				appendShareParam(tparams, 'plugin', c.trojan_plugin);
				appendShareParam(tparams, 'obfs', c.trojan_obfs);
				appendShareParam(tparams, 'obfs-host', c.trojan_obfshost);
				appendShareParam(tparams, 'obfs-uri', c.trojan_obfsuri);
			}
			var tUri = 'trojan://' + encodeURIComponent(c.trojan_uuid) + '@' + formatShareHost(c.server) + ':' + c.port +
				(tparams.length ? ('?' + tparams.join('&')) : '') + hashTag;
			return {ok: true, code: null, reason: null, uri: tUri};
		}

		if (t === 6) {
			var nprot = nstr(c.naive_prot || 'https');
			var npass = decodeMaybeB64Secret(c.naive_pass, c);
			if (!c.naive_server || !c.naive_user || !npass || (nprot !== 'https' && nprot !== 'quic')) {
				return {ok: false, code: 'INCOMPLETE_NODE_CONFIG', reason: 'NaïveProxy 节点缺少协议、服务器、账户或密码，无法生成标准链接', uri: null};
			}
			if (!buildUri) return {ok: true, code: null, reason: null, uri: null};
			var nUri = 'naive+' + nprot + '://' + encodeURIComponent(c.naive_user) + ':' + encodeURIComponent(npass) + '@' +
				formatShareHost(c.naive_server) + (c.naive_port ? (':' + c.naive_port) : '') + hashTag;
			return {ok: true, code: null, reason: null, uri: nUri};
		}

		if (t === 7) {
			if (!c.tuic_json) {
				return {ok: false, code: 'INCOMPLETE_NODE_CONFIG', reason: 'TUIC 节点缺少 tuic_json 配置，无法生成标准链接', uri: null};
			}
			var tj = null;
			try { tj = JSON.parse(decodeMaybeB64Secret(c.tuic_json, c)); } catch (e3) { tj = null; }
			if (!tj || !tj.relay || !tj.relay.server || !tj.relay.uuid || !tj.relay.password) {
				return {ok: false, code: 'INCOMPLETE_NODE_CONFIG', reason: 'TUIC JSON 缺少 relay.server / uuid / password，无法生成标准链接', uri: null};
			}
			var relay = tj.relay;
			var srvInfo = splitHostPort(relay.server);
			if (!srvInfo.host) {
				return {ok: false, code: 'INCOMPLETE_NODE_CONFIG', reason: 'TUIC relay.server 缺少主机地址，无法生成标准链接', uri: null};
			}
			if (!buildUri) return {ok: true, code: null, reason: null, uri: null};
			var tuicParams = [];
			if (isTruthyFlag(relay.skip_cert_verify)) appendShareParam(tuicParams, 'allow_insecure', '1');
			if (Array.isArray(relay.alpn)) appendShareParam(tuicParams, 'alpn', relay.alpn.join(','));
			else appendShareParam(tuicParams, 'alpn', relay.alpn);
			appendShareParam(tuicParams, 'congestion_control', relay.congestion_control);
			appendShareParam(tuicParams, 'udp_relay_mode', relay.udp_relay_mode);
			appendShareParam(tuicParams, 'sni', relay.sni || relay.server_name);
			if (isTruthyFlag(relay.disable_sni)) appendShareParam(tuicParams, 'disable_sni', '1');
			if (isTruthyFlag(relay.zero_rtt_handshake)) appendShareParam(tuicParams, 'zero_rtt_handshake', '1');
			appendShareParam(tuicParams, 'ip', relay.ip);
			var tuicUri = 'tuic://' + encodeURIComponent(relay.uuid) + ':' + encodeURIComponent(relay.password) + '@' +
				formatShareHost(srvInfo.host) + (srvInfo.port ? (':' + srvInfo.port) : '') +
				(tuicParams.length ? ('?' + tuicParams.join('&')) : '') + hashTag;
			return {ok: true, code: null, reason: null, uri: tuicUri};
		}

		if (t === 8) {
			if (!c.hy2_server || !c.hy2_pass) {
				return {ok: false, code: 'INCOMPLETE_NODE_CONFIG', reason: 'Hysteria2 节点缺少服务器或认证密码，无法生成标准链接', uri: null};
			}
			if (!buildUri) return {ok: true, code: null, reason: null, uri: null};
			var hparams = [];
			var rawPort = nstr(c.hy2_port);
			var normPort = normalizeHy2PortSpec(rawPort) || rawPort;
			var authorityPort = normPort;
			if (normPort && (normPort.indexOf(',') !== -1 || normPort.indexOf('-') !== -1)) {
				authorityPort = normPort.split(/[,-]/)[0];
				appendShareParam(hparams, 'mport', normPort);
			}
			appendShareParam(hparams, 'hop-interval', c.hy2_hop_interval);
			var hyObfs = nstr(c.hy2_obfs);
			if (hyObfs === '1') hyObfs = 'salamander';
			else if (hyObfs === '0') hyObfs = '';
			appendShareParam(hparams, 'obfs', hyObfs);
			appendShareParam(hparams, 'obfs-password', c.hy2_obfs_pass);
			appendShareParam(hparams, 'sni', c.hy2_sni);
			if (isTruthyFlag(c.hy2_ai)) appendShareParam(hparams, 'insecure', '1');
			appendShareParam(hparams, 'pinSHA256', c.hy2_pcs);
			var hyUri = 'hysteria2://' + encodeURIComponent(c.hy2_pass) + '@' + formatShareHost(c.hy2_server) +
				(authorityPort && authorityPort !== '443' ? (':' + authorityPort) : '') + '/' +
				(hparams.length ? ('?' + hparams.join('&')) : '') + hashTag;
			return {ok: true, code: null, reason: null, uri: hyUri};
		}

		if (t === 9) {
			var apass = decodeMaybeB64Secret(c.anytls_pass, c);
			if (!c.anytls_server || !apass) {
				return {ok: false, code: 'INCOMPLETE_NODE_CONFIG', reason: 'AnyTLS 节点缺少服务器或认证密码，无法生成标准链接', uri: null};
			}
			if (!buildUri) return {ok: true, code: null, reason: null, uri: null};
			var aparams = [];
			appendShareParam(aparams, 'sni', c.anytls_sni);
			if (isTruthyFlag(c.anytls_ai)) appendShareParam(aparams, 'insecure', '1');
			var anyUri = 'anytls://' + encodeURIComponent(apass) + '@' + formatShareHost(c.anytls_server) +
				(c.anytls_port ? (':' + c.anytls_port) : '') + '/' +
				(aparams.length ? ('?' + aparams.join('&')) : '') + hashTag;
			return {ok: true, code: null, reason: null, uri: anyUri};
		}

		if (t === 10) {
			var l3p = trimStr(c.l3_proto || 'wireguard').toLowerCase();
			if (l3p === 'masque') {
				var mMode = trimStr(c.masque_mode || 'standard').toLowerCase();
				var mAlpn = trimStr(c.masque_alpn || 'h3').toLowerCase() === 'h2' ? 'h2' : 'h3';
				if (!c.server) {
					return {ok: false, code: 'INCOMPLETE_NODE_CONFIG', reason: 'MASQUE 节点缺少服务器地址，无法生成标准链接', uri: null};
				}
				var wPriv = mMode === 'warp' ? decodeMaybeB64Secret(c.masque_warp_privkey, c, node.schema) : '';
				if (mMode === 'warp' && (!wPriv || !c.masque_warp_pubkey || !c.masque_local_addr)) {
					return {ok: false, code: 'INCOMPLETE_NODE_CONFIG', reason: 'MASQUE WARP 节点缺少密钥或本地地址，无法生成标准链接', uri: null};
				}
				if (!buildUri) return {ok: true, code: null, reason: null, uri: null};
				var mparams = [];
				appendShareParam(mparams, 'alpn', mAlpn);
				appendShareParam(mparams, 'sni', c.masque_sni);
				appendShareParam(mparams, 'fp', c.masque_fingerprint);
				appendShareParam(mparams, 'pcs', c.masque_pcs);
				appendShareParam(mparams, 'vcn', c.masque_vcn);
				appendShareParam(mparams, 'host', c.masque_host);
				appendShareParam(mparams, 'path', c.masque_path);
				if (c.l3_domain_strategy && c.l3_domain_strategy !== 'ForceIP') appendShareParam(mparams, 'ds', c.l3_domain_strategy);
				appendShareParam(mparams, 'dns', c.l3_remote_dns);
				var mAuth = '';
				if (mMode === 'warp') {
					appendShareParam(mparams, 'mode', 'warp');
					appendShareParam(mparams, 'privkey', wPriv);
					appendShareParam(mparams, 'pubkey', c.masque_warp_pubkey);
					appendShareParam(mparams, 'address', c.masque_local_addr);
					mAuth = 'warp@';
				} else {
					var mPass = decodeMaybeB64Secret(c.masque_pass, c, node.schema);
					if (c.masque_user || mPass) {
						mAuth = encodeURIComponent(nstr(c.masque_user)) + (mPass ? (':' + encodeURIComponent(mPass)) : '') + '@';
					}
					var mStack = trimStr(c.masque_ip_stack || '').toLowerCase();
					if (mStack === 'v4only' || mStack === 'v6only') appendShareParam(mparams, 'stack', mStack);
				}
				var mqUri = 'masque://' + mAuth + formatShareHost(c.server) +
					':' + nstr(c.port || '443') + (mparams.length ? ('?' + mparams.join('&')) : '') + hashTag;
				return {ok: true, code: null, reason: null, uri: mqUri};
			}
			var wgSec = decodeMaybeB64Secret(c.wg_secret_key, c, node.schema);
			if (!c.server || !wgSec || !c.wg_public_key || !c.wg_local_addr) {
				return {ok: false, code: 'INCOMPLETE_NODE_CONFIG', reason: 'WireGuard 节点缺少服务器、密钥或本地隧道地址，无法生成标准链接', uri: null};
			}
			if (!buildUri) return {ok: true, code: null, reason: null, uri: null};
			var wparams = [];
			appendShareParam(wparams, 'publickey', c.wg_public_key);
			var wgPsk = decodeMaybeB64Secret(c.wg_preshared_key, c, node.schema);
			if (wgPsk) appendShareParam(wparams, 'psk', wgPsk);
			appendShareParam(wparams, 'address', c.wg_local_addr);
			appendShareParam(wparams, 'reserved', c.wg_reserved);
			if (c.wg_mtu && c.wg_mtu !== '1280') appendShareParam(wparams, 'mtu', c.wg_mtu);
			if (c.wg_keepalive && c.wg_keepalive !== '25') appendShareParam(wparams, 'keepalive', c.wg_keepalive);
			if (c.wg_fm_mode && c.wg_fm_mode !== '0') appendShareParam(wparams, 'fm', c.wg_fm_mode);
			var wgFmPass = decodeMaybeB64Secret(c.wg_fm_pass, c, node.schema);
			if (wgFmPass) appendShareParam(wparams, 'fmpass', wgFmPass);
			if (c.l3_domain_strategy && c.l3_domain_strategy !== 'ForceIP') appendShareParam(wparams, 'ds', c.l3_domain_strategy);
			appendShareParam(wparams, 'dns', c.l3_remote_dns);
			var wgUri = 'wg://' + encodeURIComponent(wgSec) + '@' + formatShareHost(c.server) +
				':' + nstr(c.port || '51820') + (wparams.length ? ('?' + wparams.join('&')) : '') + hashTag;
			return {ok: true, code: null, reason: null, uri: wgUri};
		}

		return {ok: false, code: 'UNSUPPORTED_PROTOCOL', reason: '未知协议类型，无法生成分享链接', uri: null};
	}

	function buildStandardShareUri(node) {
		return evaluateAndBuildShareUri(node, true);
	}

	function checkShareEligibility(node, prefs, temporaryHide) {
		prefs = prefs || {};
		temporaryHide = temporaryHide || {};
		var qrEnabled = String(prefs.ss_basic_qrcode !== undefined ? prefs.ss_basic_qrcode : '1') === '1';
		if (!qrEnabled) {
			return {
				allowed: false,
				code: 'QRCODE_DISABLED',
				reason: '二维码与分享功能已关闭（ss_basic_qrcode=0），未构造任何分享 URI；可在「显示与排序」页开启。'
			};
		}
		if (temporaryHide.hideName === true || temporaryHide.hideServer === true) {
			return {
				allowed: false,
				code: 'TEMPORARY_HIDE_ACTIVE',
				reason: '已开启临时隐私隐藏（' +
					(temporaryHide.hideName && temporaryHide.hideServer ? '名称与服务器地址' : (temporaryHide.hideName ? '名称' : '服务器地址')) +
					'），为防止隐私暴露暂不生成明文二维码或分享链接；请先关闭临时隐藏后再显式生成。'
			};
		}
		if (!node) {
			return {allowed: false, code: 'NODE_NOT_FOUND', reason: '未选择有效节点。'};
		}
		var check = evaluateAndBuildShareUri(node, false);
		return {allowed: check.ok, code: check.code, reason: check.reason};
	}

	function maskDisplayName(node, temporaryHide) {
		if (!node) return '';
		if (temporaryHide && temporaryHide.hideName === true) {
			return '节点 #' + (node.locator !== null ? String(node.locator) : '?') + '（名称已隐藏）';
		}
		return node.name;
	}

	function maskDisplayServer(node, prefs, temporaryHide) {
		if (!node) return '';
		var hideServer = Boolean(
			(temporaryHide && temporaryHide.hideServer === true) ||
			(prefs && String(prefs.ss_basic_noserver || '0') === '1')
		);
		if (hideServer) return '[地址已隐藏]';
		if (!node.server) return '—';
		return node.port ? (node.server + ':' + node.port) : node.server;
	}

	function buildMaskedCopyPreview(node, prefs, temporaryHide) {
		if (!node) return '';
		var l3Scheme = (node._doc && trimStr(node._doc.l3_proto || '').toLowerCase() === 'masque') ? 'masque' : 'wg';
		var scheme = ({
			'0': 'ss', '1': 'ssr', '3': 'vmess', '4': nstr((node._doc && node._doc.xray_prot) || 'vless'),
			'5': 'trojan', '6': 'naive+' + nstr((node._doc && node._doc.naive_prot) || 'https'),
			'7': 'tuic', '8': 'hysteria2', '9': 'anytls', '10': l3Scheme
		})[node.typeStr] || 'node';
		var shownHost = maskDisplayServer(node, prefs, temporaryHide);
		var shownName = maskDisplayName(node, temporaryHide);
		return scheme + '://***@' + shownHost + '#' + shownName + '（凭据已脱敏，预览不含明文 URI）';
	}

	/* Walk a node's own _dialer_proxy chain for failover & front conflict validation (fallback when Health is null). */
	function validateNodeFrontChain(startNode, nodesByLoc, edition) {
		if (!startNode) return {ok: false, reason: 'MISSING'};
		var visited = startNode.locator !== null ? [startNode.locator] : [];
		var dp = parseDialerToken(startNode.dialerProxyRaw);
		var expIdent = nes(startNode.dialerProxyIdentity);
		var hops = 1;
		var needsUdp = Boolean(startNode.l3Badge && startNode.l3Badge.requiresUdpFront);
		while (!dp.stop) {
			if (dp.invalid) return {ok: false, reason: 'LINK_INVALID', code: 'INVALID_FRONT_TARGET'};
			if (visited.indexOf(dp.locator) !== -1) return {ok: false, reason: 'CHAIN_CYCLE', code: 'CHAIN_CYCLE'};
			var fn = own(nodesByLoc, String(dp.locator)) ? nodesByLoc[String(dp.locator)] : null;
			if (!fn || fn.identityState !== 'valid') return {ok: false, reason: 'LINK_INVALID', code: 'FRONT_DANGLING'};
			if (expIdent && fn.identity !== expIdent && fn.uid !== expIdent) {
				return {ok: false, reason: 'IDENTITY_MISMATCH', code: 'IDENTITY_MISMATCH'};
			}
			if (fn.type === 10 || (fn.l3Badge && fn.l3Badge.isL3)) {
				return {ok: false, reason: 'INCOMPATIBLE', code: 'L3_FRONT_DISALLOWED'};
			}
			if (!fn.capabilities.front) return {ok: false, reason: 'INCOMPATIBLE', code: 'FRONT_INCOMPATIBLE'};
			if (needsUdp && fn.capabilities && fn.capabilities.udp === false) {
				return {ok: false, reason: 'INCOMPATIBLE', code: 'FRONT_UDP_UNSUPPORTED'};
			}
			hops += 1;
			if (hops > 8) return {ok: false, reason: 'LINK_INVALID', code: 'CHAIN_DEPTH'};
			visited.push(dp.locator);
			dp = parseDialerToken(fn.dialerProxyRaw);
			expIdent = nes(fn.dialerProxyIdentity);
		}
		return {ok: true, reason: 'OK', code: null};
	}

	function parseFailoverPeriodSec(kv, explicit) {
		if (typeof explicit === 'number' && isFinite(explicit) && explicit > 0) return explicit;
		var raw = parseInt(nstr(kv && kv.ss_basic_lt_web_time), 10);
		if (includes([900, 1200, 1800, 3600], raw)) return raw;
		return 900;
	}

	function epochMatchesBasic(a, b) {
		if (!isObj(a) || !isObj(b)) return false;
		if (a.bootId !== b.bootId || a.wanEpoch !== b.wanEpoch || a.runEpoch !== b.runEpoch) return false;
		if (!isUint(a.loadedRevision) || !isUint(b.loadedRevision) || a.loadedRevision !== b.loadedRevision) return false;
		if (a.resourceDigest !== b.resourceDigest || a.capabilityDigest !== b.capabilityDigest) return false;
		return true;
	}

	/* #83 Failover Next Candidate computation — delegates to Fss4Health.selectCandidate for ALL strategies
	 * including best_latency (with full TTL/epoch/front-chain validation), with strict parity fallback if Health === null.
	 */
	function computeNextFailoverCandidate(orderUids, opts) {
		opts = opts || {};
		var nodesByUid = opts.nodesByUid || {};
		var kv = opts.kv || {};
		var edition = opts.edition === 'lite' ? 'lite' : 'full';
		var systemUid = opts.systemUid || null;
		var strategy = opts.strategy || (function() {
			var s = String(kv.ss_failover_s4_2 || '2');
			if (s === '1') return 'backup';
			if (s === '3') return 'best_latency';
			return 'next';
		}());
		var backupUid = opts.backupUid || null;
		var shuntMode = opts.shuntMode !== undefined ? Boolean(opts.shuntMode) : (String(kv.ss_basic_mode || '') === '7');
		var ord = uniq((orderUids || []).filter(function(u) { return typeof u === 'string' && u.length > 0; }));
		var periodSec = parseFailoverPeriodSec(kv, opts.periodSec);
		var epoch = isObj(opts.epoch) ? opts.epoch : null;
		var nowMs = isUint(opts.nowMs) ? opts.nowMs : null;

		var nodesByLoc = {};
		var viewNodes = [];
		var viewExtras = {};
		var metaByUid = {};
		var healthCandidates = [];

		ord.forEach(function(u) {
			var n = nodesByUid[u];
			if (!n) return;
			if (n.locator !== null) nodesByLoc[String(n.locator)] = n;
			viewNodes.push({
				uid: n.uid,
				locator: n.locator,
				type: n.type,
				identity: n.identity,
				state: n.identityState === 'valid' ? 'ready' : 'invalid'
			});
			if (n.locator !== null) {
				var xMeta = {
					ssObfs: nstr(n._doc && n._doc.ss_obfs),
					dialerRaw: n.dialerProxyRaw || '',
					dialerIdent: n.dialerProxyIdentity || ''
				};
				if (n.l3Badge && n.l3Badge.isL3) {
					var badgeProto = n.l3Badge.l3Proto || 'wireguard';
					if (n.type === 10) {
						xMeta.l3Proto = badgeProto;
						if (badgeProto === 'masque') {
							xMeta.masqueAlpn = n.l3Badge.requiresUdpFront === false ? 'h2' : 'h3';
						}
					} else {
						xMeta.customL3Proto = badgeProto;
					}
					xMeta.l3V6Ready = n.l3Badge.v6Ready === true;
				}
				viewExtras[String(n.locator)] = xMeta;
			}
			var lat = n.latency || {};
			var candMeta = {
				uid: n.uid,
				locator: n.locator,
				type: n.type,
				ssObfs: nstr(n._doc && n._doc.ss_obfs),
				edition: edition,
				shuntRequired: shuntMode,
				compatible: shuntMode ? n.shuntCompatible : n.compatible,
				identityValid: n.identityState === 'valid',
				state: n.identityState === 'valid' ? 'ready' : 'invalid'
			};
			if (lat.protocol) candMeta.protocol = lat.protocol;
			if (lat.connectionDigest) candMeta.connectionDigest = lat.connectionDigest;
			if (lat.chainDigest) candMeta.chainDigest = lat.chainDigest;
			if (lat.source) candMeta.sampleSource = lat.source;
			if (opts.candidateMetaByUid && isObj(opts.candidateMetaByUid[u])) {
				extendObj(candMeta, opts.candidateMetaByUid[u]);
			}
			metaByUid[u] = candMeta;
			if (lat.rawSample) {
				healthCandidates.push(deepClone(lat.rawSample));
			}
		});

		if (Array.isArray(opts.healthSamples) && opts.healthSamples.length > 0) {
			opts.healthSamples.forEach(function(hs) {
				if (isObj(hs)) healthCandidates.push(deepClone(hs));
			});
		}

		var useHealthEngine = opts.forceFallback !== true && Health && typeof Health.selectCandidate === 'function';
		if (useHealthEngine) {
			var hInput = {
				strategy: strategy,
				system: systemUid,
				backup: backupUid,
				order: ord,
				metaByUid: metaByUid,
				candidates: healthCandidates,
				shunt: shuntMode,
				policy: {strategy: strategy, backup: backupUid, testPeriodSec: periodSec},
				periodSec: periodSec,
				view: {
					nodes: viewNodes,
					extras: viewExtras,
					edition: edition,
					anytlsUdp: opts.anytlsUdp || '0',
					kv: {
						ss_basic_mode: shuntMode ? '7' : String(kv.ss_basic_mode || '2'),
						ss_basic_proxy_ipv6: nstr(kv.ss_basic_proxy_ipv6),
						ss_basic_proxy_ipv6_outbound: nstr(kv.ss_basic_proxy_ipv6_outbound)
					},
					kvFlags: {mode: shuntMode ? '7' : String(kv.ss_basic_mode || '2')}
				}
			};
			if (epoch) hInput.epoch = epoch;
			if (nowMs !== null) hInput.nowMs = nowMs;
			if (opts.target) hInput.target = opts.target;
			if (opts.method) hInput.method = opts.method;
			if (opts.family) hInput.family = opts.family;
			if (opts.configEquivalent === true) hInput.configEquivalent = true;
			var res = Health.selectCandidate(hInput);
			return {
				strategy: res.strategy || strategy,
				candidateUid: res.candidate || null,
				reason: res.reason || 'NO_CANDIDATE',
				rejected: deepClone(res.rejected || []),
				engine: 'Fss4Health'
			};
		}

		/* Pure ES5 fallback with exact front-chain + TTL + epoch parity when Fss4Health is unavailable. */
		function eligible(u) {
			if (u === systemUid) return {ok: false, reason: 'SELF'};
			var n = nodesByUid[u];
			if (!n) return {ok: false, reason: 'MISSING'};
			if (n.identityState !== 'valid') return {ok: false, reason: 'LINK_INVALID'};
			if (shuntMode ? !n.shuntCompatible : !n.compatible) return {ok: false, reason: 'INCOMPATIBLE'};
			var v6FollowOn = nstr(kv.ss_basic_proxy_ipv6) === '1' && (nstr(kv.ss_basic_proxy_ipv6_outbound) || 'follow') === 'follow';
			if (v6FollowOn && n.l3Badge && n.l3Badge.isL3 && n.l3Badge.v6Ready === false) {
				return {ok: false, reason: 'INCOMPATIBLE'};
			}
			var fc = validateNodeFrontChain(n, nodesByLoc, edition);
			if (!fc.ok) return {ok: false, reason: fc.reason};
			return {ok: true, reason: 'OK'};
		}

		var rejected = [];
		if (strategy === 'backup') {
			if (!backupUid) return {strategy: strategy, candidateUid: null, reason: 'NO_CANDIDATE', rejected: [{uid: null, reason: 'BACKUP_UNSET'}], engine: 'fallback'};
			if (ord.indexOf(backupUid) === -1) return {strategy: strategy, candidateUid: null, reason: 'NO_CANDIDATE', rejected: [{uid: backupUid, reason: 'MISSING'}], engine: 'fallback'};
			var eb = eligible(backupUid);
			return eb.ok
				? {strategy: strategy, candidateUid: backupUid, reason: 'OK', rejected: [], engine: 'fallback'}
				: {strategy: strategy, candidateUid: null, reason: 'NO_CANDIDATE', rejected: [{uid: backupUid, reason: eb.reason}], engine: 'fallback'};
		}

		if (strategy === 'best_latency') {
			var samplesByUid = {};
			healthCandidates.forEach(function(s) {
				if (!isObj(s) || typeof s.uid !== 'string') return;
				if (!samplesByUid[s.uid]) samplesByUid[s.uid] = [];
				samplesByUid[s.uid].push(s);
			});
			var scored = [];
			for (var bi = 0; bi < ord.length; bi++) {
				var bu = ord[bi];
				var ebl = eligible(bu);
				if (!ebl.ok) { rejected.push({uid: bu, reason: ebl.reason}); continue; }
				var meta = metaByUid[bu] || {};
				var ssrc = nes(meta.sampleSource) || 'webtest';
				if (!nes(meta.protocol) || !nes(meta.connectionDigest) || !nes(meta.chainDigest)) {
					rejected.push({uid: bu, reason: 'CANDIDATE_METADATA_MISSING'});
					continue;
				}
				var slist = samplesByUid[bu] || [];
				var validSamples = [], lastRsn = null;
				for (var sj = 0; sj < slist.length; sj++) {
					var s = slist[sj];
					var rsn = null;
					if (!nes(s.source) || !nes(s.protocol) || !nes(s.connectionDigest) || !nes(s.chainDigest)) rsn = 'CANDIDATE_METADATA_MISSING';
					else if (s.source !== ssrc) rsn = 'SOURCE_MISMATCH';
					else if (s.canceled === true || s.result === 'canceled' || s.result === 'cancelled') rsn = 'CANCELED';
					else if (opts.target && s.target !== opts.target) rsn = 'TARGET_MISMATCH';
					else if (opts.method && s.method !== opts.method) rsn = 'METHOD_MISMATCH';
					else if (opts.family && String(s.family) !== String(opts.family)) rsn = 'FAMILY_MISMATCH';
					else if (s.protocol !== meta.protocol) rsn = 'PROTOCOL_MISMATCH';
					else if (s.connectionDigest !== meta.connectionDigest) rsn = 'CONNECTION_MISMATCH';
					else if (s.chainDigest !== meta.chainDigest) rsn = 'CHAIN_MISMATCH';
					else if (!isUint(s.monoMs) || !nes(s.sampledAt) || nowMs === null) rsn = 'NO_TIME';
					else if (nowMs - s.monoMs < 0) rsn = 'FUTURE_SAMPLE';
					else if (nowMs - s.monoMs >= periodSec * 1000) rsn = 'STALE_SAMPLE';
					else if (!epoch || !isObj(s.epoch) || !epochMatchesBasic(s.epoch, epoch) || (!opts.configEquivalent && s.epoch.savedRevision !== epoch.savedRevision)) rsn = 'OLD_GENERATION';
					if (rsn) lastRsn = rsn;
					else validSamples.push(s);
				}
				if (validSamples.length === 0) {
					rejected.push({uid: bu, reason: lastRsn || 'NO_FRESH_SAMPLE'});
					continue;
				}
				validSamples.sort(function(a, b) {
					return (a.monoMs - b.monoMs) || ((a.seq || 0) - (b.seq || 0));
				});
				var latest = validSamples[validSamples.length - 1];
				if ((latest.result !== 'ok' && latest.result !== 'S' && latest.result !== 'success') || !isUint(latest.latencyMs)) {
					rejected.push({uid: bu, reason: 'NO_SUCCESS'});
					continue;
				}
				scored.push({uid: bu, ms: latest.latencyMs, idx: bi});
			}
			scored.sort(function(a, b) { return (a.ms - b.ms) || (a.idx - b.idx); });
			return scored.length
				? {strategy: strategy, candidateUid: scored[0].uid, reason: 'OK', rejected: rejected, engine: 'fallback'}
				: {strategy: strategy, candidateUid: null, reason: 'NO_CANDIDATE', rejected: rejected, engine: 'fallback'};
		}

		if (ord.length === 0) return {strategy: 'next', candidateUid: null, reason: 'NO_CANDIDATE', rejected: [], engine: 'fallback'};
		var si = ord.indexOf(systemUid);
		for (var k = 0; k < ord.length; k++) {
			var u2 = ord[(si >= 0 ? si + 1 + k : k) % ord.length];
			var en = eligible(u2);
			if (en.ok) return {strategy: 'next', candidateUid: u2, reason: 'OK', rejected: rejected, engine: 'fallback'};
			rejected.push({uid: u2, reason: en.reason});
		}
		return {strategy: 'next', candidateUid: null, reason: 'NO_CANDIDATE', rejected: rejected, engine: 'fallback'};
	}

	function computeNextFailoverCandidateDiff(beforeOrderUids, afterOrderUids, opts) {
		opts = opts || {};
		var beforeRes = computeNextFailoverCandidate(beforeOrderUids, opts);
		var afterRes = computeNextFailoverCandidate(afterOrderUids, opts);
		var nodesByUid = opts.nodesByUid || {};
		var tempHide = opts.temporaryHide || null;
		var changed = beforeRes.candidateUid !== afterRes.candidateUid;
		var labelOf = function(u) {
			if (!u) return '无可用候选';
			var n = nodesByUid[u];
			return n ? (maskDisplayName(n, tempHide) + ' (' + u + ')') : u;
		};
		return {
			strategy: beforeRes.strategy,
			engine: beforeRes.engine,
			systemUid: opts.systemUid || null,
			beforeCandidate: beforeRes.candidateUid,
			afterCandidate: afterRes.candidateUid,
			beforeLabel: labelOf(beforeRes.candidateUid),
			afterLabel: labelOf(afterRes.candidateUid),
			changed: changed,
			activeRouteUnchanged: true,
			routingWrites: 0,
			exitWrites: 0,
			summaryText: changed
				? ('持久化顺序变更后，#83 故障转移下一候选节点将从「' + labelOf(beforeRes.candidateUid) + '」变为「' + labelOf(afterRes.candidateUid) + '」；当前活动路由与所有分流/出口配置保持不变。')
				: ('持久化顺序变更不会改变当前活动路由，#83 故障转移下一候选节点仍为「' + labelOf(beforeRes.candidateUid) + '」（零路由/出口写入）。')
		};
	}

	function checkRuleFrontConflict(rule, targetNode, nodesByLoc, family) {
		if (!isObj(rule) || !targetNode) return {conflict: false, code: null, reason: null, delegatedTo: null};
		var fam = family === '6' ? '6' : '4';

		function walkFrom(startLoc, startIdent, initialVisited, startHops) {
			var visited = initialVisited.slice();
			var curLoc = startLoc;
			var curIdent = startIdent;
			var hops = startHops;
			while (curLoc !== null) {
				if (visited.indexOf(curLoc) !== -1) {
					return {conflict: true, code: 'CHAIN_CYCLE', delegatedTo: '#88', reason: '目标节点与该规则前置链形成环路，请前往 #88 统一调整前置配置。'};
				}
				var fn = own(nodesByLoc, String(curLoc)) ? nodesByLoc[String(curLoc)] : null;
				if (!fn || fn.identityState !== 'valid') {
					return {conflict: true, code: 'FRONT_DANGLING', delegatedTo: '#88', reason: '前置节点 #' + curLoc + ' 缺失或异常，请前往 #88 处理前置冲突。'};
				}
				if (curIdent && fn.identity !== curIdent && fn.uid !== curIdent) {
					return {conflict: true, code: 'IDENTITY_MISMATCH', delegatedTo: '#88', reason: '前置节点 #' + curLoc + ' 身份不匹配，请前往 #88 修复前置引用。'};
				}
				if (!fn.capabilities.front) {
					return {conflict: true, code: 'FRONT_INCOMPATIBLE', delegatedTo: '#88', reason: '前置节点 #' + curLoc + ' 不支持作前置代理，请前往 #88 处理。'};
				}
				hops += 1;
				if (hops > 8) {
					return {conflict: true, code: 'CHAIN_DEPTH', delegatedTo: '#88', reason: '前置链超过 8 跳上限，请前往 #88 缩减前置链。'};
				}
				visited.push(curLoc);
				var dp = parseDialerToken(fn.dialerProxyRaw);
				if (dp.invalid) {
					return {conflict: true, code: 'INVALID_FRONT_TARGET', delegatedTo: '#88', reason: '前置链后续目标格式无效，请前往 #88 修复。'};
				}
				if (dp.stop) break;
				curLoc = dp.locator;
				curIdent = nes(fn.dialerProxyIdentity);
			}
			return {conflict: false, code: null, reason: null, delegatedTo: null};
		}

		function checkBranchFront(rawFrontStr, rawFrontIdent, includeNodeSelfDialer) {
			var branchFront = parseDialerToken(rawFrontStr);
			var upperFront = trimStr(rawFrontStr).toUpperCase();
			if (branchFront.invalid) {
				return {conflict: true, code: 'INVALID_FRONT_TARGET', delegatedTo: '#88', reason: '该规则的前置目标格式无效，请前往 #88 修复后再绑定规则。'};
			}
			var baseVisited = targetNode.locator !== null ? [targetNode.locator] : [];
			if (!branchFront.stop) {
				if (branchFront.locator === targetNode.locator) {
					return {
						conflict: true,
						code: 'CHAIN_CYCLE',
						delegatedTo: '#88',
						reason: '该节点已是此规则的固定前置节点，同时设为规则落地会形成前置环路；请前往 #88（分流/前置链）统一调整前置配置。'
					};
				}
				return walkFrom(branchFront.locator, rawFrontIdent, baseVisited, 1);
			}
			if (upperFront === 'NONE' || upperFront === 'DIRECT' || !includeNodeSelfDialer) {
				return {conflict: false, code: null, reason: null, delegatedTo: null};
			}
			var selfDp = parseDialerToken(targetNode.dialerProxyRaw);
			if (selfDp.invalid) {
				return {conflict: true, code: 'INVALID_FRONT_TARGET', delegatedTo: '#88', reason: '该节点自带前置链目标无效，请前往 #88 修复前置配置。'};
			}
			if (selfDp.stop) return {conflict: false, code: null, reason: null, delegatedTo: null};
			return walkFrom(selfDp.locator, nes(targetNode.dialerProxyIdentity), baseVisited, 1);
		}

		var primaryFrontStr = fam === '6'
			? (nes(rule.ipv6_dialer_node_id) !== null ? nstr(rule.ipv6_dialer_node_id) : (nstr(rule.ipv6_mode || 'inherit') === 'inherit' ? nstr(rule.dialer_node_id) : ''))
			: nstr(rule.dialer_node_id);
		var primaryFrontIdent = fam === '6'
			? (nes(rule.ipv6_dialer_node_id) !== null ? nes(rule.ipv6_dialer_node_identity) : (nstr(rule.ipv6_mode || 'inherit') === 'inherit' ? nes(rule.dialer_node_identity) : null))
			: nes(rule.dialer_node_identity);
		var primaryRes = checkBranchFront(primaryFrontStr, primaryFrontIdent, true);
		if (primaryRes.conflict) return primaryRes;

		/* When assigning IPv4 on a rule with ipv6_mode=inherit, IPv6 inherits this same landing target behind ipv6_dialer_node_id! */
		if (fam === '4' && nstr(rule.ipv6_mode || 'inherit') === 'inherit' && nes(rule.ipv6_dialer_node_id) !== null) {
			var v6Res = checkBranchFront(nstr(rule.ipv6_dialer_node_id), nes(rule.ipv6_dialer_node_identity), false);
			if (v6Res.conflict) return v6Res;
		}
		return {conflict: false, code: null, reason: null, delegatedTo: null};
	}

	function evaluateRoleActions(node, ctx) {
		ctx = ctx || {};
		var cap = node ? node.capabilities : {run: false, shunt: false, protocolName: ''};
		var idOk = Boolean(node && node.identityState === 'valid');
		var idReason = !node ? '未选择节点' : (
			node.identityState === 'unsupported'
				? cap.limitation
				: ('节点身份状态为「' + node.identityLabel + '」（' + nstr(node.identityReason) + '），不能直接分配代理角色。')
		);
		var runOk = idOk && cap.run;
		var shuntOk = idOk && cap.shunt;
		var runDisabledReason = runOk ? null : idReason;
		var shuntDisabledReason = shuntOk ? null : (idOk ? (cap.limitation || (cap.protocolName + ' 不支持分流落地或前置代理。')) : idReason);
		var shuntRules = Array.isArray(ctx.shuntRules) ? ctx.shuntRules : [];

		return {
			setSystem: {
				id: 'setSystem', label: '设为系统代理',
				enabled: runOk,
				disabledReason: runDisabledReason,
				code: runOk ? null : (cap.unsupportedInLite ? 'UNSUPPORTED_IN_LITE' : (!idOk ? 'IDENTITY_INVALID' : 'INCOMPATIBLE_PROTOCOL')),
				note: '仅更新系统代理角色；不会静默拖走同号固定未命中出口。'
			},
			setFallback: {
				id: 'setFallback', label: '设为未命中出口',
				enabled: shuntOk,
				disabledReason: shuntDisabledReason,
				code: shuntOk ? null : (cap.unsupportedInLite ? 'UNSUPPORTED_IN_LITE' : (!idOk ? 'IDENTITY_INVALID' : 'SHUNT_UNSUPPORTED')),
				note: '仅更新分流未命中兜底出口；不会改变系统代理。'
			},
			assignToRule: {
				id: 'assignToRule', label: '用于指定规则',
				enabled: shuntOk && shuntRules.length > 0,
				disabledReason: !shuntOk ? shuntDisabledReason : (shuntRules.length === 0 ? '当前暂无已有分流规则，可改用「新建分流规则」。' : null),
				code: !shuntOk ? (cap.unsupportedInLite ? 'UNSUPPORTED_IN_LITE' : (!idOk ? 'IDENTITY_INVALID' : 'SHUNT_UNSUPPORTED')) : (shuntRules.length === 0 ? 'NO_RULES' : null),
				defaultFamily: '4',
				note: '默认仅修改所选规则的 IPv4 目标，保持该规则 IPv6 与前置配置不变；前置冲突转交 #88。'
			},
			createNewRule: {
				id: 'createNewRule', label: '新建分流规则',
				enabled: shuntOk,
				disabledReason: shuntDisabledReason,
				code: shuntOk ? null : (cap.unsupportedInLite ? 'UNSUPPORTED_IN_LITE' : (!idOk ? 'IDENTITY_INVALID' : 'SHUNT_UNSUPPORTED')),
				owner: '#87',
				note: '以该节点为 IPv4 目标建立新分流规则预览（交由 #87）。'
			},
			singleNodeSwitch: {
				id: 'singleNodeSwitch', label: '单节点模式切换',
				enabled: runOk,
				disabledReason: runDisabledReason,
				code: runOk ? null : (cap.unsupportedInLite ? 'UNSUPPORTED_IN_LITE' : (!idOk ? 'IDENTITY_INVALID' : 'INCOMPATIBLE_PROTOCOL')),
				allowedModes: SINGLE_MODES.slice(),
				note: '显式以单节点模式（1/2/3/5，绝非模式 7）切换为此节点，不改分流规则或兜底。'
			}
		};
	}

	function evaluateDetailEntries(node, prefs, temporaryHide) {
		var shareCheck = checkShareEligibility(node, prefs, temporaryHide);
		var canEdit = Boolean(node && node.identityState !== 'dangling' && !(node.capabilities && node.capabilities.unsupportedInLite));
		var editReason = !node ? '未选择节点' : (
			node.capabilities && node.capabilities.unsupportedInLite
				? node.capabilities.limitation
				: (node.identityState === 'dangling' ? '节点缺失，无法打开配置编辑' : null)
		);
		var canLatency = Boolean(node && node.identityState === 'valid' && node.capabilities && node.capabilities.run);
		var latReason = canLatency ? null : (!node ? '未选择节点' : (node.capabilities && node.capabilities.unsupportedInLite ? node.capabilities.limitation : '节点状态异常或协议不支持测速'));
		return {
			edit: {
				id: 'edit', label: '编辑节点 (#96)', issue: '#96', targetHash: '#config',
				enabled: canEdit, disabledReason: editReason,
				nodeUid: node ? node.uid : null, locator: node ? node.locator : null
			},
			latencyTest: {
				id: 'latencyTest', label: '测速 (#97)', issue: '#97', targetHash: '#speed',
				enabled: canLatency, disabledReason: latReason,
				independentTask: true, draftIncluded: false,
				nodeUid: node ? node.uid : null, locator: node ? node.locator : null
			},
			qrCode: {
				id: 'qrCode', label: '生成二维码',
				enabled: shareCheck.allowed, disabledReason: shareCheck.reason, code: shareCheck.code
			},
			copyShareUri: {
				id: 'copyShareUri', label: '复制分享链接',
				enabled: shareCheck.allowed, disabledReason: shareCheck.reason, code: shareCheck.code
			},
			removeOrReplace: {
				id: 'removeOrReplace', label: '删除 / 替换预检 (#89)', issue: '#89',
				enabled: Boolean(node), disabledReason: node ? null : '未选择节点',
				precheckOnly: true, directDeleteForbidden: true,
				nodeUid: node ? node.uid : null, locator: node ? node.locator : null
			}
		};
	}

	function normalizeRoleBindingsToUidStrings(rawRb) {
		var out = {};
		if (!isObj(rawRb)) return out;
		Object.keys(rawRb).forEach(function(k) {
			var v = rawRb[k];
			if (typeof v === 'string' && v) out[k] = v;
			else if (isObj(v) && v.binding === 'fixed' && typeof v.uid === 'string' && v.uid) out[k] = v.uid;
		});
		return out;
	}

	function buildRefsViewFromLayer(lu, kvSrc) {
		var extras = {};
		var vNodes = lu.parsed.nodes.map(function(n) {
			if (n.locator !== null) {
				extras[String(n.locator)] = {
					ssObfs: nstr(n._doc && n._doc.ss_obfs),
					dialerRaw: n.dialerProxyRaw || '',
					dialerIdent: n.dialerProxyIdentity || ''
				};
			}
			/* Lite Full-only nodes (identityState==='unsupported') have valid saved metadata;
			   Fss4Refs checks edition support via capForType() (ACTIVE_UNSUPPORTED/QUARANTINE_FULL_ONLY) rather than REFERENCE_DANGLING! */
			var refNodeState = (n.identityState === 'valid' || n.identityState === 'unsupported')
				? 'ready'
				: (n.identityState === 'ambiguous' ? 'pending' : 'invalid');
			return {
				uid: n.uid, locator: n.locator, source: n.source, identity: n.identity,
				type: n.type, state: refNodeState
			};
		});
		var fronts = {};
		var roleDetails = (lu.roleModel && isObj(lu.roleModel.roleDetails)) ? lu.roleModel.roleDetails : {};
		var refsList = (lu.roleModel && Array.isArray(lu.roleModel.refs)) ? lu.roleModel.refs.map(function(r) {
			var rk = r.owner + '|' + r.role + '|' + r.family;
			var d = roleDetails[rk] || null;
			var nr = deepClone(r);
			if (nr.binding === 'fixed' && (!nr.uid) && nr.locator !== null && d && d.state !== 'identity_mismatch') {
				var resolved = resolveNodeStrictInMaps(lu.byUid, lu.byLoc, nr.locator, nes(d.identityRaw) || d.identity, nr.uid);
				if (resolved.node) nr.uid = resolved.node.uid;
			}
			if (nr.front === 'fixed' && d && d.front && d.front.locator !== null) {
				fronts[rk] = {loc: d.front.locator, ident: d.front.identityRaw || d.front.identity || ''};
				if (!nr.frontUid) {
					var fRes = resolveNodeStrictInMaps(lu.byUid, lu.byLoc, d.front.locator, nes(d.front.identityRaw) || d.front.identity, null);
					if (fRes.node) nr.frontUid = fRes.node.uid;
				}
			}
			return nr;
		}) : [];
		var sysRawStr = lu.parsed.schema === 2 ? nstr(kvSrc && kvSrc.fss_node_current) : nstr(kvSrc && kvSrc.ssconf_basic_node);
		var defFrontRaw = nstr(kvSrc && kvSrc.ss_basic_shunt_default_dialer_node);
		return {
			state: (lu.roleModel && lu.roleModel.state) || 'ready',
			nodes: vNodes,
			refs: refsList,
			extras: extras,
			fronts: fronts,
			kvFlags: {
				mode: nstr(kvSrc && kvSrc.ss_basic_mode),
				sysRaw: sysRawStr,
				legacySysLoc: posLoc(sysRawStr),
				defFrontLoc: posLoc(defFrontRaw),
				fallbackRaw: nstr(kvSrc && kvSrc.ss_basic_shunt_default_node)
			},
			issues: []
		};
	}

	function buildRefPrecheckSummary(node, pendingUsage, savedKv, loadedKv, metaRaw, edition, opts) {
		opts = opts || {};
		var candidateUid = opts.candidateUid || null;
		var anytlsUdp = String(opts.anytlsUdp || '0');
		var loadedEvidence = isObj(opts.loadedEvidence) ? opts.loadedEvidence : null;
		var epoch = isObj(opts.epoch) ? opts.epoch : null;
		var impacts = [];
		var issues = [];
		var usedInLoaded = (pendingUsage.loaded || []).length > 0;
		var usedInPending = (pendingUsage.pending || []).length > 0;
		var allRefs = (pendingUsage.loaded || []).concat(pendingUsage.pending || []);

		var refsPlan = null;
		if (Refs && typeof Refs.computeRefsPlanModel === 'function' && node && node.locator !== null) {
			try {
				var savedLu = buildLayerUsage(savedKv, {edition: edition, metaRaw: metaRaw, metaPresent: opts.metaPresent === true, layer: 'saved', anytlsUdp: anytlsUdp});
				var savedView = buildRefsViewFromLayer(savedLu, savedKv);
				var loadedView = null;
				var loadedKvDigest = null;
				if (loadedKv) {
					var loadedLu = buildLayerUsage(loadedKv, {edition: edition, metaRaw: opts.loadedMetaRaw || metaRaw, metaPresent: opts.metaPresent === true, layer: 'loaded', anytlsUdp: anytlsUdp});
					loadedView = buildRefsViewFromLayer(loadedLu, loadedKv);
					loadedKvDigest = opts.loadedKvDigest || (Roles && typeof Roles.storageDigestOf === 'function' ? Roles.storageDigestOf(loadedKv) : null);
				}

				/* Never fabricate verified loadedEvidence! Only mark kvProvided=true when genuine loadedKv + evidence exist. */
				var reqEpoch = epoch ? deepClone(epoch) : {
					bootId: loadedEvidence && loadedEvidence.bootId ? String(loadedEvidence.bootId) : 'unknown',
					wanEpoch: loadedEvidence && isUint(loadedEvidence.wanEpoch) ? loadedEvidence.wanEpoch : 0,
					runEpoch: loadedEvidence && isUint(loadedEvidence.runEpoch) ? loadedEvidence.runEpoch : 0,
					savedRevision: Roles && typeof Roles.savedRevisionOf === 'function' ? Roles.savedRevisionOf(savedKv) : 0,
					loadedRevision: loadedEvidence && isUint(loadedEvidence.loadedRevision) ? loadedEvidence.loadedRevision : null,
					resourceDigest: '',
					capabilityDigest: ''
				};

				var loadedPayload = (loadedKv && loadedView && loadedEvidence) ? {
					kvProvided: true,
					kvDigest: loadedKvDigest,
					evidence: deepClone(loadedEvidence),
					view: loadedView
				} : {
					kvProvided: false,
					view: loadedView
				};

				var metaUidMap = savedLu.parsed.nodes.filter(function(n) {
					return n.locator !== null && !n.uidFallback;
				}).map(function(n) {
					return {uid: n.uid, locator: n.locator, source: n.source, identity: n.identity};
				});

				refsPlan = Refs.computeRefsPlanModel({
					req: {
						snapshotId: 'PAGE',
						epoch: reqEpoch,
						op: 'delete',
						subjects: [node.uid],
						candidateId: candidateUid,
						nextEdition: null,
						draftRefs: []
					},
					saved: savedView,
					loaded: loadedPayload,
					edition: edition,
					anytlsUdp: anytlsUdp,
					roleBindings: normalizeRoleBindingsToUidStrings(metaRaw && metaRaw.roleBindings),
					metaUidMap: metaUidMap
				});
			} catch (e) { refsPlan = null; }
		}

		var loadedUnknownReasons = ['LOADED_EVIDENCE_MISSING', 'LOADED_REVISION_UNKNOWN', 'LOADED_EVIDENCE_UNVERIFIED', 'LOADED_EVIDENCE_STALE', 'LOADED_EVIDENCE_MISMATCH', 'LOADED_SNAPSHOT_INVALID'];
		var loadedUnknown = false;
		var loadedUnknownReason = null;

		if (refsPlan) {
			impacts = refsPlan.impacts || [];
			issues = refsPlan.issues || [];
			for (var ii = 0; ii < issues.length; ii++) {
				if (includes(loadedUnknownReasons, issues[ii].code)) {
					loadedUnknown = true;
					loadedUnknownReason = issues[ii].code;
					break;
				}
			}
		} else {
			loadedUnknown = !(loadedKv && loadedEvidence && loadedEvidence.verified === true);
			loadedUnknownReason = loadedUnknown ? 'LOADED_EVIDENCE_MISSING' : null;
			allRefs.forEach(function(e) {
				impacts.push({
					view: e.layer,
					owner: e.owner,
					role: e.role,
					family: e.family,
					path: [node ? node.uid : 'unknown'],
					status: e.active ? 'blocked' : 'paused',
					reason: e.active ? 'IN_USE' : 'TARGET_REMOVED'
				});
			});
			if (allRefs.some(function(e) { return e.active; })) {
				issues.push({code: 'IN_USE', path: 'nodes.' + (node ? node.uid : 'unknown'), retry: 'repair', writes: 0, requestId: null, expected: null, observed: null});
			}
			if (loadedUnknown) {
				issues.push({code: 'LOADED_EVIDENCE_MISSING', path: 'loaded', retry: 'preview', writes: 0, requestId: null, expected: null, observed: null});
			}
		}

		var blockedByActiveRef = impacts.some(function(im) { return im.status === 'blocked'; });
		var allowed = refsPlan ? Boolean(refsPlan.allowed) : (!blockedByActiveRef && !loadedUnknown);
		var note;
		if (blockedByActiveRef) {
			note = '该节点正被运行中或活动角色引用，已拦截直接删除并转入 #89 影响预检；请先选择替换、暂停或保留路径。';
		} else if (loadedUnknown) {
			note = '缺少已验证的运行态已加载证据（' + nstr(loadedUnknownReason) + '），无法证明运行态未引用该节点；已进入未知/人工对账保护，未执行删除。';
		} else {
			note = '未发现活动引用且已加载证据核验通过；删除操作仍须在 #89 预检确认后执行，本页未执行直接删除。';
		}

		return {
			owner: '#89',
			op: 'delete',
			subjectUid: node ? node.uid : null,
			subjectLocator: node ? node.locator : null,
			precheckOnly: true,
			deleted: false,
			writes: 0,
			usedInLoaded: usedInLoaded,
			usedInPending: usedInPending,
			blockedByActiveRef: blockedByActiveRef,
			loadedUnknown: loadedUnknown,
			loadedUnknownReason: loadedUnknownReason,
			allowed: allowed,
			requiresConfirm: refsPlan ? Boolean(refsPlan.requiresConfirm) : allowed,
			impacts: deepClone(impacts),
			losses: refsPlan ? deepClone(refsPlan.losses || []) : [],
			issues: deepClone(issues),
			repairOptions: (Refs && typeof Refs.repairOptions === 'function') ? Refs.repairOptions('delete', blockedByActiveRef) : ['replace', 'pause', 'retain'],
			note: note
		};
	}

	function createNodeLibraryStore(opts) {
		opts = opts || {};
		var edition = opts.edition === 'lite' ? 'lite' : 'full';
		var savedKv = deepClone(opts.kv || opts.savedKv || {});
		var hasLoadedInput = own(opts, 'loadedKv') && opts.loadedKv !== null && opts.loadedKv !== undefined;
		var loadedKv = hasLoadedInput ? deepClone(opts.loadedKv) : null;
		var loadedKnown = opts.loadedKnown !== undefined ? Boolean(opts.loadedKnown) : hasLoadedInput;
		var loadedEvidence = isObj(opts.loadedEvidence) ? deepClone(opts.loadedEvidence) : null;
		var loadedKvDigest = nes(opts.loadedKvDigest);
		var epoch = isObj(opts.epoch) ? deepClone(opts.epoch) : null;
		var nowMs = isUint(opts.nowMs) ? opts.nowMs : null;
		var healthSamples = Array.isArray(opts.healthSamples) ? deepClone(opts.healthSamples) : [];
		var candidateMetaByUid = isObj(opts.candidateMetaByUid) ? deepClone(opts.candidateMetaByUid) : {};
		var metaRaw = deepClone(opts.metaRaw || opts.metadata || {});
		var loadedMetaRaw = own(opts, 'loadedMetaRaw') && opts.loadedMetaRaw !== null ? deepClone(opts.loadedMetaRaw) : deepClone(metaRaw);
		var metaPresent = opts.metaPresent !== undefined ? Boolean(opts.metaPresent) : (Object.keys(metaRaw).length > 0);
		var profileNames = deepClone(opts.profileNames || {});
		var latencyByUid = deepClone(opts.latencyByUid || {});
		var latencyByLocator = deepClone(opts.latencyByLocator || {});
		var latencyNotice = null;
		function latencyRow(n) {
			if (!n || n.uidFallback || n.identityState !== 'valid' || typeof opts.getLatencyController !== 'function') return null;
			var ctl = opts.getLatencyController();
			if (!ctl || typeof ctl.getNodeSampleView !== 'function') return null;
			var row = ctl.getNodeSampleView(n.uid);
			return row && row.nodeUid === n.uid && String(row.locator) === String(n.locator) ? row : null;
		}
		var confsFallback = isObj(opts.confs) ? deepClone(opts.confs) : null;
		var ssNodesFallback = Array.isArray(opts.ssNodes) ? opts.ssNodes.slice() : null;
		var draftSession = opts.draftSession || null;
		var anytlsUdp = String(opts.anytlsUdp || '0');
		var failoverStrategyOverride = opts.failoverStrategy || null;
		var forceFailoverFallback = opts.forceFailoverFallback === true;
		var onNavigate = typeof opts.onNavigate === 'function' ? opts.onNavigate : null;
		var onCopyClipboard = typeof opts.onCopyClipboard === 'function' ? opts.onCopyClipboard : null;

		var savedPrefs = normalizeDisplayPrefs(savedKv);
		var state = {
			route: opts.route === 'prefs' ? 'prefs' : 'nodes',
			viewMode: savedPrefs.values.ss_basic_node_cards === '0' ? 'table' : 'card',
			filterScope: 'all',
			sourceFilter: 'all',
			searchQuery: '',
			viewSort: 'saved_order',
			pageIndex: 0,
			collapsedGroups: {},
			temporaryHide: {hideName: false, hideServer: false},
			selectedUid: null,
			focusedUid: null,
			detailOpen: false,
			scrollTop: 0,
			roleEditor: null,
			precheckPanel: null,
			pendingKvPatch: {},
			pendingPrefsPatch: {},
			pendingRoleMetaPatch: {},
			pendingDraftIntents: [],
			prefsDraft: deepClone(savedPrefs.values),
			prefsDirty: false,
			prefsError: null,
			orderDraftUids: null,
			orderDirty: false,
			orderError: null,
			notice: null,
			auditLog: [],
			stats: {
				businessWrites: 0,
				storageWrites: 0,
				serviceSwitches: 0,
				formMutations: 0,
				shareRequests: 0,
				shareBlocked: 0,
				shareCleared: 0
			}
		};

		/* Strictly private closure for ephemeral share URI & QR data: NEVER serialized into ViewModels, logs, diffs or drafts! */
		var activeShare = null;

		function effectivePrefs() {
			return extendObj({}, savedPrefs.values, state.pendingPrefsPatch);
		}

		function clearShareState(reason) {
			if (activeShare !== null) {
				activeShare = null;
				state.stats.shareCleared += 1;
				recordAudit('share_cleared', {reason: reason || 'closed'});
				return true;
			}
			return false;
		}

		function recordAudit(event, detail) {
			state.auditLog.push({
				seq: state.auditLog.length + 1,
				event: nstr(event),
				detail: sanitizeForLog(detail || {})
			});
			if (state.auditLog.length > 200) state.auditLog.shift();
		}

		function computePendingKv() {
			return extendObj({}, savedKv, state.pendingKvPatch, state.pendingPrefsPatch);
		}

		function computePendingMeta() {
			var m = deepClone(metaRaw);
			if (Array.isArray(m.roleBindings)) {
				var mapRb = {};
				m.roleBindings.forEach(function(it) {
					if (isObj(it) && it.owner && it.role) {
						mapRb[String(it.owner) + '|' + String(it.role) + '|' + nstr(it.family || 'both')] = it;
					}
				});
				m.roleBindings = mapRb;
			}
			if (!isObj(m.roleBindings)) m.roleBindings = {};
			Object.keys(state.pendingRoleMetaPatch).forEach(function(k) {
				m.roleBindings[k] = deepClone(state.pendingRoleMetaPatch[k]);
			});
			return m;
		}

		function buildSnapshot() {
			var pendingKv = computePendingKv();
			var pendingMeta = computePendingMeta();
			var pendingLayer = buildLayerUsage(pendingKv, {
				edition: edition, metaRaw: pendingMeta, metaPresent: metaPresent, layer: 'pending',
				anytlsUdp: anytlsUdp, confs: confsFallback, ssNodes: ssNodesFallback, profileNames: profileNames
			});
			var loadedLayer = loadedKnown && loadedKv !== null
				? buildLayerUsage(loadedKv, {
					edition: edition, metaRaw: loadedMetaRaw, metaPresent: metaPresent, layer: 'loaded',
					anytlsUdp: anytlsUdp, confs: confsFallback, ssNodes: ssNodesFallback, profileNames: profileNames
				})
				: null;

			var nodes = pendingLayer.parsed.nodes.map(function(n) {
				var latRaw = lookupLatency(latencyByUid, latencyByLocator, n.uid, n.locator, n.identityState);
				var live = latencyRow(n);
				if (live) {
					latRaw = {status: live.state, latencyMs: live.latencyMs, sampledAt: live.sampledAt,
						errorText: live.displayText, method: live.method, family: live.family};
				}
				var loadedEntries = loadedLayer && own(loadedLayer.entriesByUid, n.uid) ? loadedLayer.entriesByUid[n.uid] : [];
				var allPendingEntries = own(pendingLayer.entriesByUid, n.uid) ? pendingLayer.entriesByUid[n.uid] : [];
				var loadedSig = {};
				loadedEntries.forEach(function(e) {
					loadedSig[e.slot + '|' + e.role + '|' + e.status + '|' + nstr(e.hopIndex)] = true;
				});
				var pendingSig = {};
				allPendingEntries.forEach(function(e) {
					pendingSig[e.slot + '|' + e.role + '|' + e.status + '|' + nstr(e.hopIndex)] = true;
				});
				var pendingDiffEntries = allPendingEntries.filter(function(e) {
					if (!loadedLayer) return true;
					return !loadedSig[e.slot + '|' + e.role + '|' + e.status + '|' + nstr(e.hopIndex)];
				});
				var pendingRemovedEntries = loadedEntries.filter(function(e) {
					return !pendingSig[e.slot + '|' + e.role + '|' + e.status + '|' + nstr(e.hopIndex)];
				});
				var combined = loadedEntries.concat(pendingDiffEntries);
				var invalidRefs = combined.filter(function(e) { return e.status !== 'active'; });
				var counts = {
					loaded: loadedEntries.length,
					pending: pendingDiffEntries.length,
					pendingRemoved: pendingRemovedEntries.length,
					active: combined.filter(function(e) { return e.status === 'active'; }).length,
					paused: combined.filter(function(e) { return e.status === 'paused'; }).length,
					invalid: combined.filter(function(e) { return e.status !== 'active' && e.status !== 'paused'; }).length,
					front: combined.filter(function(e) { return e.role === 'front'; }).length,
					follow: combined.filter(function(e) { return e.role === 'follow_system'; }).length
				};
				return extendObj({}, n, {
					latency: normalizeLatencyEntry(latRaw),
					usage: {
						loadedKnown: Boolean(loadedLayer),
						loaded: loadedEntries,
						pending: pendingDiffEntries,
						pendingRemoved: pendingRemovedEntries,
						effectivePendingAll: allPendingEntries,
						all: combined,
						invalidRefs: invalidRefs,
						counts: counts,
						isReferenced: loadedEntries.length > 0 || allPendingEntries.length > 0,
						badges: buildBadgeSummary(combined)
					}
				});
			});

			var nodesByUid = {}, nodesByLoc = {};
			nodes.forEach(function(n) {
				nodesByUid[n.uid] = n;
				if (n.locator !== null && !own(nodesByLoc, String(n.locator))) nodesByLoc[String(n.locator)] = n;
			});

			var rulesParsed = parseShuntRulesFromKv(pendingKv);
			var shuntRules = rulesParsed.rules.map(function(r, idx) {
				return {
					index: idx,
					id: nstr((isObj(r) && (r.id || r.owner || r.preset)) || ('rule_' + idx)),
					name: nstr((isObj(r) && (r.name || r.label || r.preset || r.id)) || ('规则 #' + (idx + 1))),
					enabled: !isObj(r) || String(r.enabled !== undefined ? r.enabled : '1') !== '0',
					raw: isObj(r) ? deepClone(r) : {}
				};
			});

			return {
				schema: pendingLayer.parsed.schema,
				edition: edition,
				pendingKv: pendingKv,
				pendingMeta: pendingMeta,
				nodes: nodes,
				nodesByUid: nodesByUid,
				nodesByLoc: nodesByLoc,
				savedOrderUids: pendingLayer.parsed.orderUids.slice(),
				roleModel: pendingLayer.roleModel,
				shuntRules: shuntRules,
				/* Identity-verified system/backup UIDs (never hijacked by locator-only replacement). */
				systemUid: pendingLayer.systemNode ? pendingLayer.systemNode.uid : null,
				backupUid: pendingLayer.backupNode ? pendingLayer.backupNode.uid : null,
				orphanedInvalidLoaded: loadedLayer ? loadedLayer.orphanedInvalid : [],
				orphanedInvalidPending: pendingLayer.orphanedInvalid
			};
		}

		function failoverOptsFor(snap) {
			return {
				nodesByUid: snap.nodesByUid,
				kv: snap.pendingKv,
				edition: edition,
				systemUid: snap.systemUid,
				backupUid: snap.backupUid,
				strategy: failoverStrategyOverride,
				anytlsUdp: anytlsUdp,
				epoch: epoch,
				nowMs: nowMs,
				healthSamples: healthSamples,
				candidateMetaByUid: candidateMetaByUid,
				temporaryHide: state.temporaryHide,
				forceFallback: forceFailoverFallback
			};
		}

		function nodeMatchesFilters(n, effPrefs) {
			if (state.sourceFilter !== 'all' && n.source !== state.sourceFilter) return false;
			if (state.filterScope === 'referenced' && !n.usage.isReferenced) return false;
			if (state.filterScope === 'unreferenced' && n.usage.isReferenced) return false;
			if (state.filterScope === 'single_node_only' && !n.singleNodeOnly) return false;
			var q = trimStr(state.searchQuery).toLowerCase();
			if (q) {
				var parts = [n.source, n.sourceLabel, n.uid, n.protocolName, n.shortProtocol, n.locator !== null ? ('#' + n.locator) : ''];
				if (!state.temporaryHide.hideName) parts.push(n.name);
				if (!state.temporaryHide.hideServer && effPrefs.ss_basic_noserver !== '1') parts.push(n.server);
				var hay = parts.join(' ').toLowerCase();
				if (hay.indexOf(q) === -1) return false;
			}
			return true;
		}

		function sortNodesForView(list, orderUidsOverride) {
			var arr = list.slice();
			var mode = state.viewSort;
			var orderIdxMap = null;
			if (Array.isArray(orderUidsOverride)) {
				orderIdxMap = {};
				for (var oi = 0; oi < orderUidsOverride.length; oi++) orderIdxMap[orderUidsOverride[oi]] = oi;
			}
			function ordOf(n) {
				return (orderIdxMap && own(orderIdxMap, n.uid)) ? orderIdxMap[n.uid] : n.orderIndex;
			}
			if (mode === 'saved_order') {
				arr.sort(function(a, b) { return ordOf(a) - ordOf(b); });
			} else if (mode === 'name_asc') {
				arr.sort(function(a, b) {
					var na = maskDisplayName(a, state.temporaryHide), nb = maskDisplayName(b, state.temporaryHide);
					return na < nb ? -1 : (na > nb ? 1 : (ordOf(a) - ordOf(b)));
				});
			} else if (mode === 'name_desc') {
				arr.sort(function(a, b) {
					var na = maskDisplayName(a, state.temporaryHide), nb = maskDisplayName(b, state.temporaryHide);
					return na > nb ? -1 : (na < nb ? 1 : (ordOf(a) - ordOf(b)));
				});
			} else if (mode === 'latency_asc') {
				arr.sort(function(a, b) {
					var la = (a.latency.status === 'ok' && a.latency.ms !== null) ? a.latency.ms : 9999999;
					var lb = (b.latency.status === 'ok' && b.latency.ms !== null) ? b.latency.ms : 9999999;
					return (la - lb) || (ordOf(a) - ordOf(b));
				});
			} else if (mode === 'protocol') {
				arr.sort(function(a, b) {
					return a.protocolName < b.protocolName ? -1 : (a.protocolName > b.protocolName ? 1 : (ordOf(a) - ordOf(b)));
				});
			} else if (mode === 'source') {
				arr.sort(function(a, b) {
					return a.source < b.source ? -1 : (a.source > b.source ? 1 : (ordOf(a) - ordOf(b)));
				});
			} else if (mode === 'referenced_first') {
				arr.sort(function(a, b) {
					var ra = a.usage.isReferenced ? 0 : 1;
					var rb = b.usage.isReferenced ? 0 : 1;
					return (ra - rb) || (ordOf(a) - ordOf(b));
				});
			}
			return arr;
		}

		function publicNodeView(n, effPrefs) {
			return {
				uid: n.uid,
				locator: n.locator,
				orderIndex: n.orderIndex,
				orphan: n.orphan,
				source: n.source,
				sourceLabel: n.sourceLabel,
				identity: n.identity,
				identityState: n.identityState,
				identityLabel: n.identityLabel,
				identityReason: n.identityReason,
				displayName: maskDisplayName(n, state.temporaryHide),
				displayServer: maskDisplayServer(n, effPrefs, state.temporaryHide),
				hasDuplicateName: n.hasDuplicateName,
				disambiguator: n.disambiguator,
				type: n.type,
				typeStr: n.typeStr,
				protocolName: n.protocolName,
				shortProtocol: n.shortProtocol,
				l3Badge: n.l3Badge ? deepClone(n.l3Badge) : null,
				capabilities: deepClone(n.capabilities),
				singleNodeOnly: n.singleNodeOnly,
				compatible: n.compatible,
				shuntCompatible: n.shuntCompatible,
				latency: deepClone(n.latency),
				usage: deepClone(n.usage),
				copyPreview: buildMaskedCopyPreview(n, effPrefs, state.temporaryHide)
			};
		}

		function getDetailViewModel(uid, cachedSnap) {
			var snap = cachedSnap || buildSnapshot();
			var effPrefs = effectivePrefs();
			var targetUid = uid !== undefined ? uid : state.selectedUid;
			if (!targetUid || !own(snap.nodesByUid, targetUid)) return null;
			var n = snap.nodesByUid[targetUid];
			var pv = publicNodeView(n, effPrefs);
			var shareStatus = activeShare && activeShare.uid === n.uid ? {
				open: true,
				mode: activeShare.mode,
				hasQr: activeShare.mode === 'qr',
				copied: activeShare.copied === true,
				maskedPreview: pv.copyPreview,
				uriIsolated: true
			} : {open: false, mode: null, hasQr: false, copied: false, maskedPreview: pv.copyPreview, uriIsolated: true};

			return {
				node: pv,
				actions: evaluateRoleActions(n, {shuntRules: snap.shuntRules}),
				entries: evaluateDetailEntries(n, effPrefs, state.temporaryHide),
				latencyNotice: latencyNotice && latencyNotice.uid === n.uid ? latencyNotice.message : null,
				shuntRules: snap.shuntRules.map(function(r) {
					var conflict4 = checkRuleFrontConflict(r.raw, n, snap.nodesByLoc, '4');
					var conflict6 = checkRuleFrontConflict(r.raw, n, snap.nodesByLoc, '6');
					return {
						id: r.id, index: r.index, name: r.name, enabled: r.enabled,
						frontConflict: conflict4,
						frontConflict6: conflict6
					};
				}),
				roleEditor: state.roleEditor && state.roleEditor.uid === n.uid ? deepClone(state.roleEditor) : null,
				precheckPanel: state.precheckPanel && state.precheckPanel.subjectUid === n.uid ? deepClone(state.precheckPanel) : null,
				shareStatus: shareStatus
			};
		}

		function getLibraryViewModel() {
			var snap = buildSnapshot();
			var effPrefs = effectivePrefs();
			var allNodes = snap.nodes;
			var activeOrderUids = state.orderDraftUids ? state.orderDraftUids.slice() : snap.savedOrderUids.slice();
			var filtered = sortNodesForView(allNodes.filter(function(n) { return nodeMatchesFilters(n, effPrefs); }), activeOrderUids);
			var sourcesSeen = {};
			var sources = [];
			allNodes.forEach(function(n) {
				if (!sourcesSeen[n.source]) {
					sourcesSeen[n.source] = true;
					sources.push({id: n.source, label: n.sourceLabel, count: 0});
				}
				for (var si = 0; si < sources.length; si++) {
					if (sources[si].id === n.source) sources[si].count += 1;
				}
			});

			/* Pagination / row windowing governed by ss_basic_row (10–27) */
			var rowLimit = parseInt(effPrefs.ss_basic_row, 10);
			if (!isFinite(rowLimit) || rowLimit < ROW_MIN || rowLimit > ROW_MAX) rowLimit = ROW_DEFAULT;
			var totalPages = Math.max(1, Math.ceil(filtered.length / rowLimit));
			if (state.pageIndex >= totalPages) state.pageIndex = totalPages - 1;
			if (state.pageIndex < 0) state.pageIndex = 0;
			var startIdx = state.pageIndex * rowLimit;
			var endIdx = Math.min(filtered.length, startIdx + rowLimit);
			var pageItems = filtered.slice(startIdx, endIdx);

			function groupNodes(list) {
				var gMap = {}, gArr = [];
				list.forEach(function(n) {
					if (!own(gMap, n.source)) {
						gMap[n.source] = {
							source: n.source,
							label: n.sourceLabel,
							collapsed: Boolean(state.collapsedGroups[n.source]),
							items: []
						};
						gArr.push(gMap[n.source]);
					}
					gMap[n.source].items.push(publicNodeView(n, effPrefs));
				});
				return gArr;
			}

			var groups = groupNodes(filtered);
			var pagedGroups = groupNodes(pageItems);
			var visibleFlat = [];
			groups.forEach(function(g) {
				if (!g.collapsed) g.items.forEach(function(it) { visibleFlat.push(it); });
			});
			var pagedVisibleFlat = [];
			pagedGroups.forEach(function(g) {
				if (!g.collapsed) g.items.forEach(function(it) { pagedVisibleFlat.push(it); });
			});

			var fOpts = failoverOptsFor(snap);
			var failoverCurrent = computeNextFailoverCandidate(snap.savedOrderUids, fOpts);
			var orderDiff = state.orderDirty
				? computeNextFailoverCandidateDiff(snap.savedOrderUids, activeOrderUids, fOpts)
				: null;

			return {
				route: 'nodes',
				schema: snap.schema,
				edition: edition,
				viewMode: state.viewMode,
				systemUid: snap.systemUid,
				backupUid: snap.backupUid,
				summary: {
					totalCount: allNodes.length,
					compatibleCount: allNodes.filter(function(n) { return n.compatible; }).length,
					shuntCompatibleCount: allNodes.filter(function(n) { return n.shuntCompatible; }).length,
					singleNodeOnlyCount: allNodes.filter(function(n) { return n.singleNodeOnly; }).length,
					incompatibleCount: allNodes.filter(function(n) { return !n.compatible; }).length,
					referencedCount: allNodes.filter(function(n) { return n.usage.isReferenced; }).length,
					unreferencedCount: allNodes.filter(function(n) { return !n.usage.isReferenced; }).length,
					filteredCount: filtered.length,
					editionProtocolCount: edition === 'lite' ? LITE_TYPES.length : FULL_TYPES.length
				},
				pagination: {
					rowLimit: rowLimit,
					pageIndex: state.pageIndex,
					totalItems: filtered.length,
					totalPages: totalPages,
					visibleStart: filtered.length ? (startIdx + 1) : 0,
					visibleEnd: endIdx,
					visibleCount: pagedVisibleFlat.length
				},
				filters: {
					scope: state.filterScope,
					source: state.sourceFilter,
					searchQuery: state.searchQuery,
					viewSort: state.viewSort,
					temporaryHide: deepClone(state.temporaryHide)
				},
				prefs: deepClone(effPrefs),
				dragEnabled: effPrefs.ss_basic_dragable === '1',
				qrEnabled: effPrefs.ss_basic_qrcode === '1',
				orderDirty: state.orderDirty,
				orderDiff: orderDiff,
				orderDraftUids: activeOrderUids,
				sources: sources,
				groups: groups,
				pagedGroups: pagedGroups,
				flatNodes: visibleFlat,
				pagedFlatNodes: pagedVisibleFlat,
				selectedUid: state.selectedUid,
				focusedUid: state.focusedUid,
				detailOpen: state.detailOpen,
				/* Reuses snap to avoid duplicate buildSnapshot() per render! */
				detail: state.detailOpen ? getDetailViewModel(state.selectedUid, snap) : null,
				scrollTop: state.scrollTop,
				orphanedInvalidLoaded: deepClone(snap.orphanedInvalidLoaded),
				orphanedInvalidPending: deepClone(snap.orphanedInvalidPending),
				failoverNextCandidate: failoverCurrent,
				pendingDraftCount: state.pendingDraftIntents.length,
				notice: state.notice ? deepClone(state.notice) : null,
				stats: deepClone(state.stats)
			};
		}

		function getPrefsViewModel() {
			var snap = buildSnapshot();
			var effPrefs = effectivePrefs();
			var dragEnabled = effPrefs.ss_basic_dragable === '1';
			var effectiveOrder = state.orderDraftUids ? state.orderDraftUids.slice() : snap.savedOrderUids.slice();
			var orderItems = effectiveOrder.map(function(u, idx) {
				var n = snap.nodesByUid[u];
				return n ? {
					index: idx,
					uid: n.uid,
					locator: n.locator,
					source: n.source,
					sourceLabel: n.sourceLabel,
					displayName: maskDisplayName(n, state.temporaryHide),
					protocolName: n.protocolName,
					identityState: n.identityState
				} : {index: idx, uid: u, locator: null, source: 'unknown', sourceLabel: '未知来源', displayName: u, protocolName: '', identityState: 'dangling'};
			});

			/* Group persistent order items by source group while preserving global order indices */
			var orderGroupMap = {};
			var orderGroups = [];
			orderItems.forEach(function(it) {
				if (!own(orderGroupMap, it.source)) {
					orderGroupMap[it.source] = {source: it.source, label: it.sourceLabel, items: []};
					orderGroups.push(orderGroupMap[it.source]);
				}
				orderGroupMap[it.source].items.push(it);
			});

			var failoverDiff = computeNextFailoverCandidateDiff(snap.savedOrderUids, effectiveOrder, failoverOptsFor(snap));

			var fields = PREF_KEYS.map(function(k) {
				var meta = PREF_META[k];
				return {
					key: k,
					label: meta.label,
					kind: meta.kind,
					min: meta.min,
					max: meta.max,
					savedValue: savedPrefs.values[k],
					effectiveValue: effPrefs[k],
					draftValue: state.prefsDraft[k],
					presentInSaved: savedPrefs.present[k],
					changed: state.prefsDraft[k] !== savedPrefs.values[k],
					note: meta.note
				};
			});

			return {
				route: 'prefs',
				schema: snap.schema,
				edition: edition,
				fields: fields,
				prefsSaved: deepClone(savedPrefs.values),
				prefsEffective: deepClone(effPrefs),
				prefsDraft: deepClone(state.prefsDraft),
				prefsDirty: state.prefsDirty || Object.keys(state.pendingPrefsPatch).length > 0,
				prefsError: state.prefsError ? deepClone(state.prefsError) : null,
				temporaryHide: deepClone(state.temporaryHide),
				temporaryHideSeparated: true,
				landingPreview: {
					withoutJump: resolveLandingPage({prefs: state.prefsDraft}),
					withNotificationJump: resolveLandingPage({prefs: state.prefsDraft, notificationTarget: '#main'})
				},
				order: {
					dragEnabled: dragEnabled,
					draftDragEnabled: state.prefsDraft.ss_basic_dragable === '1' && dragEnabled,
					readOnlyReason: !dragEnabled
						? '已关闭节点排序功能（ss_basic_dragable=0），持久化顺序处于只读状态。'
						: null,
					savedOrderUids: snap.savedOrderUids.slice(),
					draftOrderUids: effectiveOrder,
					items: orderItems,
					groups: orderGroups,
					dirty: state.orderDirty,
					error: state.orderError ? deepClone(state.orderError) : null,
					nextFailoverCandidateDiff: failoverDiff,
					schemaNote: snap.schema === 1
						? '当前为 Schema 1 存储，排序调整仅形成预览意图，不会自动迁移到 Schema 2。'
						: '确认排序仅更新 fss_node_order 预览意图，不改变当前活动路由与任何分流/出口配置。'
				},
				notice: state.notice ? deepClone(state.notice) : null,
				stats: deepClone(state.stats)
			};
		}

		// ---- Actions (strictly zero silent side-effects!) ----

		function selectNode(uidOrLocator, selectOpts) {
			selectOpts = selectOpts || {};
			var snap = buildSnapshot();
			var target = null;
			if (typeof uidOrLocator === 'string' && own(snap.nodesByUid, uidOrLocator)) {
				target = snap.nodesByUid[uidOrLocator];
			} else {
				var l = posLoc(uidOrLocator);
				if (l !== null && own(snap.nodesByLoc, String(l))) target = snap.nodesByLoc[String(l)];
			}
			if (!target) return {ok: false, code: 'NODE_NOT_FOUND', writes: 0};

			if (state.selectedUid !== target.uid) {
				clearShareState('selection_changed');
				latencyNotice = null;
				state.roleEditor = null;
				state.precheckPanel = null;
			}
			if (selectOpts.scrollTop !== undefined && typeof selectOpts.scrollTop === 'number') {
				state.scrollTop = selectOpts.scrollTop;
			}
			state.selectedUid = target.uid;
			state.focusedUid = target.uid;
			state.detailOpen = true;
			recordAudit('select_node_view_only', {uid: target.uid, locator: target.locator, writes: 0});
			return {ok: true, uid: target.uid, locator: target.locator, writes: 0, detail: getDetailViewModel(target.uid, snap)};
		}

		function closeDetail() {
			clearShareState('detail_closed');
			latencyNotice = null;
			state.roleEditor = null;
			state.precheckPanel = null;
			state.detailOpen = false;
			recordAudit('close_detail', {restoredUid: state.selectedUid, scrollTop: state.scrollTop});
			return {
				ok: true,
				restoredUid: state.selectedUid,
				filters: {scope: state.filterScope, source: state.sourceFilter, searchQuery: state.searchQuery},
				scrollTop: state.scrollTop,
				writes: 0
			};
		}

		function jumpToNode(target, jumpOpts) {
			jumpOpts = jumpOpts || {};
			var snap = buildSnapshot();
			var node = null;
			if (isObj(target)) {
				if (target.uid && own(snap.nodesByUid, target.uid)) node = snap.nodesByUid[target.uid];
				else if (target.locator !== undefined) {
					var l = posLoc(target.locator);
					if (l !== null && own(snap.nodesByLoc, String(l))) node = snap.nodesByLoc[String(l)];
				}
			} else {
				return selectNode(target, jumpOpts);
			}
			if (!node) return {ok: false, code: 'NODE_NOT_FOUND', writes: 0};
			if (state.collapsedGroups[node.source]) {
				state.collapsedGroups[node.source] = false;
			}
			var res = selectNode(node.uid, jumpOpts);
			state.notice = {
				kind: 'info',
				text: '已从告警直达定位到节点「' + maskDisplayName(node, state.temporaryHide) + '」（只读查看，未修改配置）。'
			};
			recordAudit('alert_jump', {uid: node.uid, locator: node.locator, fromAlert: Boolean(jumpOpts.fromAlert), writes: 0});
			return extendObj({}, res, {jumped: true, groupExpanded: true});
		}

		function setViewMode(mode) {
			if (mode !== 'card' && mode !== 'table') return {ok: false, code: 'INVALID_VIEW_MODE', writes: 0};
			state.viewMode = mode;
			recordAudit('set_view_mode', {viewMode: mode, writes: 0});
			return {ok: true, viewMode: mode, writes: 0};
		}

		function setPageIndex(idx) {
			if (typeof idx === 'number' && isFinite(idx) && idx >= 0) {
				state.pageIndex = Math.floor(idx);
			}
			return {ok: true, pageIndex: state.pageIndex, writes: 0};
		}

		function setFilter(patch) {
			patch = isObj(patch) ? patch : {};
			var changed = false;
			if (own(patch, 'scope') && includes(FILTER_SCOPES, patch.scope)) { state.filterScope = patch.scope; changed = true; }
			if (own(patch, 'source')) { state.sourceFilter = nstr(patch.source || 'all'); changed = true; }
			if (own(patch, 'searchQuery')) { state.searchQuery = nstr(patch.searchQuery); changed = true; }
			if (own(patch, 'viewSort') && includes(VIEW_SORTS, patch.viewSort)) { state.viewSort = patch.viewSort; changed = true; }
			if (changed) state.pageIndex = 0;
			recordAudit('set_filter', {scope: state.filterScope, source: state.sourceFilter, viewSort: state.viewSort, writes: 0});
			return {ok: true, filters: getLibraryViewModel().filters, writes: 0};
		}

		function clearFilters() {
			state.filterScope = 'all';
			state.sourceFilter = 'all';
			state.searchQuery = '';
			state.viewSort = 'saved_order';
			state.pageIndex = 0;
			return {ok: true, filters: getLibraryViewModel().filters, writes: 0};
		}

		function toggleGroup(source) {
			var s = nstr(source);
			state.collapsedGroups[s] = !state.collapsedGroups[s];
			return {ok: true, source: s, collapsed: state.collapsedGroups[s], writes: 0};
		}

		function setTemporaryHide(patch) {
			patch = isObj(patch) ? patch : {};
			if (own(patch, 'hideName')) state.temporaryHide.hideName = Boolean(patch.hideName);
			if (own(patch, 'hideServer')) state.temporaryHide.hideServer = Boolean(patch.hideServer);
			if (state.temporaryHide.hideName || state.temporaryHide.hideServer) {
				clearShareState('temporary_hide_enabled');
			}
			recordAudit('set_temporary_hide', {hideName: state.temporaryHide.hideName, hideServer: state.temporaryHide.hideServer, writes: 0});
			return {ok: true, temporaryHide: deepClone(state.temporaryHide), persistedNoserverUnchanged: true, writes: 0};
		}

		function setScrollTop(y) {
			if (typeof y === 'number' && isFinite(y) && y >= 0) state.scrollTop = y;
			return state.scrollTop;
		}

		function handleKey(key, keyOpts) {
			keyOpts = isObj(keyOpts) ? keyOpts : {};
			var vm = getLibraryViewModel();
			var flat = vm.pagedFlatNodes;
			if (keyOpts.currentUid && key !== 'Escape') {
				state.focusedUid = String(keyOpts.currentUid);
			}
			if (key === 'Focus') {
				return {handled: true, action: 'focus_set', focusedUid: state.focusedUid, writes: 0};
			}
			if (key === 'Escape') {
				if (state.roleEditor) return {handled: true, action: 'cancel_role_editor', result: cancelRoleAction()};
				if (state.precheckPanel) { state.precheckPanel = null; return {handled: true, action: 'close_precheck', writes: 0}; }
				if (activeShare) { clearShareState('escape'); return {handled: true, action: 'close_share', writes: 0}; }
				if (state.detailOpen) return {handled: true, action: 'close_detail', result: closeDetail()};
				return {handled: false, writes: 0};
			}
			if (key === 'ArrowDown' || key === 'ArrowUp') {
				if (!flat.length) return {handled: false, writes: 0};
				var curIdx = -1;
				for (var i = 0; i < flat.length; i++) {
					if (flat[i].uid === (state.focusedUid || state.selectedUid)) { curIdx = i; break; }
				}
				var nextIdx = key === 'ArrowDown'
					? (curIdx < flat.length - 1 ? curIdx + 1 : 0)
					: (curIdx > 0 ? curIdx - 1 : flat.length - 1);
				state.focusedUid = flat[nextIdx].uid;
				return {handled: true, action: 'focus_move', focusedUid: state.focusedUid, writes: 0};
			}
			if (key === 'Enter' || key === ' ') {
				var targetUid = state.focusedUid || state.selectedUid || (flat.length ? flat[0].uid : null);
				if (!targetUid) return {handled: false, writes: 0};
				return {handled: true, action: 'open_detail', result: selectNode(targetUid)};
			}
			return {handled: false, writes: 0};
		}

		// ---- Explicit Role Action Lifecycle (Local Editor Snapshot -> Preview -> Cancel/Confirm) ----

		// A prediction only. The runtime must repeat the chain, DNS, listener and
		// firewall checks under the transaction lock. Never run the 3.x save path.
		function switchPlan(snap, target, action, params) {
			var single = action === 'singleNodeSwitch';
			var system = action === 'setSystem' || single;
			var currentMode = nstr(savedKv.ss_basic_mode);
			var mode = single ? params.singleMode : nstr(snap.pendingKv.ss_basic_mode);
			var current = snap.systemUid && snap.nodesByUid[snap.systemUid];
			var isolatedV6 = nstr(savedKv.ss_basic_proxy_ipv6) === '1' &&
				nstr(savedKv.ss_basic_proxy_ipv6_outbound) === 'node';
			function result(route, reason, note) {
				return {route: route, reason: reason, note: note, evidence: 'predicted',
					requiresConfirmation: true, loadedVerified: false, writes: 0};
			}
			if (!system && mode !== '7') {
				return result('draft', 'INACTIVE_SHUNT', '仅调整分流草稿，不切换当前单节点。');
			}
			if (nstr(savedKv.ss_basic_enable) !== '1') {
				return result('draft', 'DISABLED', '当前未启用。保存草稿不会启动服务。');
			}
			if (currentMode !== mode || (mode !== '7' && !includes(SINGLE_MODES, mode))) {
				return result('full', 'MODE_CHANGED', '模式变更或未确认，需预览完整重启。');
			}
			var chain = system && validateNodeFrontChain(target, snap.nodesByLoc, edition);
			if (chain && !chain.ok) {
				return result('blocked', chain.code || 'INVALID_FRONT', '节点前置链未通过检查，请先修复引用。');
			}
			var v6FollowActive = nstr(savedKv.ss_basic_proxy_ipv6) === '1' &&
				(nstr(savedKv.ss_basic_proxy_ipv6_outbound) || 'follow') === 'follow';
			if (system && v6FollowActive && target.l3Badge && target.l3Badge.isL3 && target.l3Badge.v6Ready === false) {
				return result('blocked', 'L3_NO_V6_LOCAL_ADDR', '目标 L3 隧道节点未配置 IPv6 地址，无法承接 IPv6 跟随流量；请补配 IPv6 地址或先调整 IPv6 出口。');
			}
			if (mode === '7') {
				if (system) {
					return result('shunt', 'ROLE_SCOPE', '仅系统和明确跟随项参与切换，保留固定兜底、固定分支、直连与拒绝。逐项核对后决定加载方式。');
				}
				if (nstr(savedKv.ss_basic_shunt_hot_reload) !== '1' || isolatedV6 || params.family === '6') {
					return result('full', 'SHUNT_REBUILD', '热重载未启用或涉及独立 IPv6，需预览完整重启。');
				}
				return result('shunt', 'VERIFY_ROUTES', '按已加载路由核对目标差异，保留未改动的顺序。仅切兜底不确认其他待应用规则。');
			}
			if (nstr(savedKv.ss_basic_status) !== '1' || !current || current.identityState !== 'valid' ||
				!loadedKnown || !loadedKv || !epoch || !loadedEvidence || loadedEvidence.verified !== true ||
				!isUint(epoch.loadedRevision) || epoch.loadedRevision !== epoch.savedRevision ||
				epoch.loadedRevision !== loadedEvidence.loadedRevision || !nes(epoch.bootId) ||
				!isUint(epoch.wanEpoch) || !isUint(epoch.runEpoch) || epoch.bootId !== loadedEvidence.bootId ||
				epoch.wanEpoch !== loadedEvidence.wanEpoch || epoch.runEpoch !== loadedEvidence.runEpoch ||
				!Roles || typeof Roles.storageDigestOf !== 'function' ||
				loadedEvidence.kvDigest !== Roles.storageDigestOf(loadedKv) ||
				loadedEvidence.kvDigest !== Roles.storageDigestOf(savedKv) ||
				state.pendingDraftIntents.length || (draftSession && typeof draftSession.getDraftCount === 'function' && draftSession.getDraftCount())) {
				return result('review', 'RECHECK_RUNTIME', '运行版本尚未核实或还有其他草稿。应用前需重新确认切换范围与回退方式。');
			}
			if (current.uid === target.uid) return result('noop', 'SAME_IDENTITY', '系统节点未变化。');
			if (!current.capabilities.shunt || !target.capabilities.shunt || isUseJsonDoc(target._doc) || isUseJsonDoc(current._doc)) {
				return result('full', 'CHECK_CORE', '节点使用独立核心、特殊传输或自定义配置，不能预设热切。请核对完整重启范围。');
			}
			if (nstr(savedKv.ss_basic_xray_node_hot_switch) !== '1') {
				return isolatedV6
					? result('full', 'IPV6_REBUILD', '独立 IPv6 出口不能轻量重载，需预览完整重启。')
					: result('light', 'HOT_DISABLED', '节点热切已关闭。先核实轻量重载条件，不满足时需确认完整重启。');
			}
			return result('hot', 'VERIFY_RUNTIME', isolatedV6
				? '可尝试热切并保留独立 IPv6，失败时跳过轻量重载，需确认完整重启。'
				: '先核对前置、DNS 与防火墙。可尝试热切，失败时按确认范围轻量重载或完整重启。');
		}

		function openRoleAction(actionId, uid, params) {
			params = isObj(params) ? params : {};
			var snap = buildSnapshot();
			var targetUid = uid || state.selectedUid;
			if (!targetUid || !own(snap.nodesByUid, targetUid)) {
				return {ok: false, code: 'NODE_NOT_FOUND', writes: 0};
			}
			var node = snap.nodesByUid[targetUid];
			var actions = evaluateRoleActions(node, {shuntRules: snap.shuntRules});
			if (!own(actions, actionId)) {
				return {ok: false, code: 'UNKNOWN_ACTION', writes: 0};
			}
			var actMeta = actions[actionId];
			if (!actMeta.enabled) {
				return {ok: false, code: actMeta.code || 'ACTION_DISABLED', reason: actMeta.disabledReason, writes: 0};
			}

			var editorSnapshot = {
				selectedUid: state.selectedUid,
				filterScope: state.filterScope,
				sourceFilter: state.sourceFilter,
				searchQuery: state.searchQuery,
				viewSort: state.viewSort,
				pageIndex: state.pageIndex,
				scrollTop: state.scrollTop,
				otherDraftCount: draftSession && typeof draftSession.getDraftCount === 'function' ? draftSession.getDraftCount() : 0
			};

			var draftParams = {};
			var preview = null;
			var blocked = false;
			var blockReason = null;
			var delegatedTo = null;

			if (actionId === 'setSystem') {
				var resolvedAfter = null;
				if (Roles && typeof Roles.resolveAgainstSystem === 'function' && snap.roleModel) {
					resolvedAfter = Roles.resolveAgainstSystem(snap.roleModel, {
						binding: 'fixed', locator: node.locator, identity: node.identity
					});
				}
				var followAffected = resolvedAfter
					? resolvedAfter.resolved.filter(function(r) { return r.viaFollow && r.active; }).map(function(r) { return r.owner + '|' + r.role + '|' + r.family; })
					: [];
				var fbDetail = snap.roleModel && snap.roleModel.fallback ? snap.roleModel.fallback : null;
				var fbIsFixed = Boolean(fbDetail && fbDetail.binding === 'fixed');
				var fbSameOldLoc = Boolean(fbIsFixed && snap.roleModel.system && fbDetail.locator === snap.roleModel.system.locator);
				preview = {
					scope: 'roles.plan',
					action: 'setSystem',
					targetUid: node.uid,
					targetLocator: node.locator,
					changedSlots: ['sys|system|both'],
					followAffected: followAffected,
					fallbackDragged: false,
					unchangedFixedFallback: fbIsFixed ? {
						preserved: true,
						locator: fbDetail.locator,
						identity: fbDetail.identity,
						wasSameLocatorAsOldSystem: fbSameOldLoc
					} : null,
					persisted: false,
					writes: 0
				};
			} else if (actionId === 'setFallback') {
				var sysBef = snap.roleModel && snap.roleModel.system ? snap.roleModel.system : null;
				preview = {
					scope: 'roles.plan',
					action: 'setFallback',
					targetUid: node.uid,
					targetLocator: node.locator,
					changedSlots: ['def|fallback|both'],
					systemUnchanged: true,
					systemPreservedLocator: sysBef ? sysBef.locator : null,
					persisted: false,
					writes: 0
				};
			} else if (actionId === 'assignToRule') {
				var ruleId = params.ruleId || (snap.shuntRules.length ? snap.shuntRules[0].id : null);
				var ruleObj = null;
				for (var ri = 0; ri < snap.shuntRules.length; ri++) {
					if (snap.shuntRules[ri].id === ruleId) { ruleObj = snap.shuntRules[ri]; break; }
				}
				if (!ruleObj) return {ok: false, code: 'RULE_NOT_FOUND', reason: '未找到指定分流规则', writes: 0};
				var fam = params.family === '6' ? '6' : '4';
				draftParams = {ruleId: ruleObj.id, ruleIndex: ruleObj.index, family: fam};
				var fc = checkRuleFrontConflict(ruleObj.raw, node, snap.nodesByLoc, fam);
				if (fc.conflict) {
					blocked = true;
					blockReason = fc.reason;
					delegatedTo = fc.delegatedTo;
				}
				preview = {
					scope: 'shunt.rules',
					action: 'assignToRule',
					ruleId: ruleObj.id,
					ruleName: ruleObj.name,
					family: fam,
					ipv4OnlyDefault: fam === '4',
					ipv6Preserved: fam === '4',
					frontPreserved: true,
					frontConflict: fc,
					delegatedTo: fc.delegatedTo,
					targetUid: node.uid,
					targetLocator: node.locator,
					systemUnchanged: true,
					fallbackUnchanged: true,
					persisted: false,
					writes: 0
				};
			} else if (actionId === 'createNewRule') {
				/* Mask default ruleName when temporary hideName is active so raw node name never leaks! */
				var defaultRuleName = '规则 · ' + maskDisplayName(node, state.temporaryHide);
				draftParams = {preset: nstr(params.preset || 'custom'), ruleName: nstr(params.ruleName !== undefined ? params.ruleName : defaultRuleName), family: '4'};
				preview = {
					scope: 'shunt.rules',
					owner: '#87',
					action: 'createNewRule',
					preset: draftParams.preset,
					ruleName: draftParams.ruleName,
					targetUid: node.uid,
					targetLocator: node.locator,
					ipv6Mode: 'inherit',
					frontMode: 'inherit',
					systemUnchanged: true,
					fallbackUnchanged: true,
					persisted: false,
					writes: 0
				};
			} else if (actionId === 'singleNodeSwitch') {
				var smode = nstr(params.singleMode || (includes(SINGLE_MODES, nstr(snap.pendingKv.ss_basic_mode)) ? nstr(snap.pendingKv.ss_basic_mode) : (node.nodeMode && includes(SINGLE_MODES, node.nodeMode) ? node.nodeMode : '2')));
				if (!includes(SINGLE_MODES, smode)) {
					return {ok: false, code: 'INVALID_SINGLE_MODE', reason: '单节点模式只能选择 1/2/3/5，不能使用模式 7。', writes: 0};
				}
				draftParams = {singleMode: smode};
				preview = {
					scope: 'roles.plan',
					action: 'singleNodeSwitch',
					singleMode: smode,
					singleModeLabel: SINGLE_MODE_LABELS[smode] || smode,
					targetUid: node.uid,
					targetLocator: node.locator,
					shuntRulesUnchanged: true,
					fallbackUnchanged: true,
					persisted: false,
					writes: 0
				};
			}

			preview.switchPlan = switchPlan(snap, node, actionId, draftParams);
			if (preview.switchPlan.route === 'blocked') {
				blocked = true;
				blockReason = preview.switchPlan.note;
				delegatedTo = '#89';
			}
			state.selectedUid = node.uid;
			state.detailOpen = true;
			state.roleEditor = {
				open: true,
				actionId: actionId,
				label: actMeta.label,
				uid: node.uid,
				locator: node.locator,
				params: draftParams,
				blocked: blocked,
				blockReason: blockReason,
				delegatedTo: delegatedTo,
				preview: preview,
				snapshot: editorSnapshot
			};
			recordAudit('open_role_action', {actionId: actionId, uid: node.uid, blocked: blocked, writes: 0});
			return {ok: true, editor: deepClone(state.roleEditor), writes: 0};
		}

		function updateRoleActionParams(patch) {
			if (!state.roleEditor || !state.roleEditor.open) return {ok: false, code: 'NO_ACTIVE_EDITOR', writes: 0};
			var merged = extendObj({}, state.roleEditor.params, isObj(patch) ? patch : {});
			var origSnap = state.roleEditor.snapshot;
			var res = openRoleAction(state.roleEditor.actionId, state.roleEditor.uid, merged);
			if (res.ok && state.roleEditor) state.roleEditor.snapshot = origSnap;
			return res;
		}

		function cancelRoleAction() {
			if (!state.roleEditor) return {ok: true, restored: false, writes: 0};
			var snap = state.roleEditor.snapshot || {};
			state.roleEditor = null;
			state.selectedUid = snap.selectedUid !== undefined ? snap.selectedUid : state.selectedUid;
			state.filterScope = snap.filterScope || state.filterScope;
			state.sourceFilter = snap.sourceFilter || state.sourceFilter;
			state.searchQuery = snap.searchQuery !== undefined ? snap.searchQuery : state.searchQuery;
			state.viewSort = snap.viewSort || state.viewSort;
			state.pageIndex = snap.pageIndex !== undefined ? snap.pageIndex : state.pageIndex;
			state.scrollTop = snap.scrollTop !== undefined ? snap.scrollTop : state.scrollTop;
			recordAudit('cancel_role_action', {restoredUid: state.selectedUid, scrollTop: state.scrollTop, writes: 0});
			return {
				ok: true,
				restored: true,
				selectedUid: state.selectedUid,
				filters: {scope: state.filterScope, source: state.sourceFilter, searchQuery: state.searchQuery, viewSort: state.viewSort},
				scrollTop: state.scrollTop,
				otherDraftsPreserved: true,
				writes: 0
			};
		}

		function pushDraftField(field, value, scope) {
			if (draftSession && typeof draftSession.setFieldDraft === 'function') {
				draftSession.setFieldDraft(field, nstr(value), {page: '#nodes', scope: scope});
			}
		}

		function confirmRoleAction() {
			if (!state.roleEditor || !state.roleEditor.open) return {ok: false, code: 'NO_ACTIVE_EDITOR', writes: 0};
			var ed = state.roleEditor;
			if (ed.blocked) {
				return {
					ok: false,
					code: (ed.preview && ed.preview.frontConflict && ed.preview.frontConflict.code) || 'ACTION_BLOCKED',
					reason: ed.blockReason,
					delegatedTo: ed.delegatedTo,
					writes: 0
				};
			}
			var snap = buildSnapshot();
			var node = snap.nodesByUid[ed.uid];
			if (!node) return {ok: false, code: 'NODE_NOT_FOUND', writes: 0};
			var nextIdent = node.identity || '';
			var metaBindingUid = node.metaUid || null;

			var intent = {
				id: 'nodes:' + ed.actionId + ':' + node.uid + ':' + String(state.pendingDraftIntents.length + 1),
				actionId: ed.actionId,
				scope: ed.preview.scope,
				targetUid: node.uid,
				targetLocator: node.locator,
				params: deepClone(ed.params),
				preview: deepClone(ed.preview),
				persisted: false,
				writes: 0
			};

			if (ed.actionId === 'setSystem' || ed.actionId === 'singleNodeSwitch') {
				if (ed.actionId === 'singleNodeSwitch') {
					state.pendingKvPatch.ss_basic_mode = ed.params.singleMode;
					pushDraftField('ss_basic_mode', ed.params.singleMode, 'roles.plan');
				}
				if (snap.schema === 2) {
					state.pendingKvPatch.fss_node_current = String(node.locator);
					state.pendingKvPatch.fss_node_current_identity = nextIdent;
					pushDraftField('fss_node_current', String(node.locator), 'roles.plan');
					pushDraftField('fss_node_current_identity', nextIdent, 'roles.plan');
					if (own(savedKv, 'fss_current_node_identity')) {
						state.pendingKvPatch.fss_current_node_identity = nextIdent;
						pushDraftField('fss_current_node_identity', nextIdent, 'roles.plan');
					}
				} else {
					state.pendingKvPatch.ssconf_basic_node = String(node.locator);
					state.pendingKvPatch.fss_current_node_identity = nextIdent;
					pushDraftField('ssconf_basic_node', String(node.locator), 'roles.plan');
					pushDraftField('fss_current_node_identity', nextIdent, 'roles.plan');
					if (own(savedKv, 'fss_node_current_identity')) {
						state.pendingKvPatch.fss_node_current_identity = nextIdent;
						pushDraftField('fss_node_current_identity', nextIdent, 'roles.plan');
					}
				}
				state.pendingRoleMetaPatch['sys|system|both'] = {binding: 'fixed', uid: metaBindingUid};
			} else if (ed.actionId === 'setFallback') {
				state.pendingKvPatch.ss_basic_shunt_default_node = String(node.locator);
				state.pendingKvPatch.ss_basic_shunt_default_node_identity = nextIdent;
				state.pendingRoleMetaPatch['def|fallback|both'] = {binding: 'fixed', uid: metaBindingUid};
				pushDraftField('ss_basic_shunt_default_node', String(node.locator), 'roles.plan');
				pushDraftField('ss_basic_shunt_default_node_identity', nextIdent, 'roles.plan');
			} else if (ed.actionId === 'assignToRule') {
				var curRules = parseShuntRulesFromKv(snap.pendingKv).rules.map(deepClone);
				var ridx = ed.params.ruleIndex;
				if (isObj(curRules[ridx])) {
					if (ed.params.family === '6') {
						curRules[ridx].ipv6_mode = 'node';
						curRules[ridx].ipv6_node_id = String(node.locator);
						curRules[ridx].ipv6_node_identity = nextIdent;
					} else {
						curRules[ridx].target_node_id = String(node.locator);
						curRules[ridx].target_node_identity = nextIdent;
					}
					var encodedRules = encodeShuntRulesToB64(curRules);
					state.pendingKvPatch.ss_basic_shunt_rules = encodedRules;
					state.pendingRoleMetaPatch[ed.params.ruleId + '|service|' + ed.params.family] = {binding: 'fixed', uid: metaBindingUid};
					pushDraftField('ss_basic_shunt_rules', encodedRules, 'shunt.rules');
				}
			} else if (ed.actionId === 'createNewRule') {
				var nextRules = parseShuntRulesFromKv(snap.pendingKv).rules.map(deepClone);
				var newId = 'rule_new_' + String(nextRules.length + 1);
				nextRules.push({
					id: newId,
					name: ed.params.ruleName,
					preset: ed.params.preset,
					enabled: '1',
					target_node_id: String(node.locator),
					target_node_identity: nextIdent,
					ipv6_mode: 'inherit',
					dialer_node_id: ''
				});
				var encodedNew = encodeShuntRulesToB64(nextRules);
				state.pendingKvPatch.ss_basic_shunt_rules = encodedNew;
				state.pendingRoleMetaPatch[newId + '|service|4'] = {binding: 'fixed', uid: metaBindingUid};
				pushDraftField('ss_basic_shunt_rules', encodedNew, 'shunt.rules');
			}

			state.pendingDraftIntents.push(intent);
			state.roleEditor = null;
			state.notice = {
				kind: 'info',
				text: '已将「' + ed.label + '」加入待应用草稿预览（尚未写入持久存储，不影响已加载运行配置）。'
			};
			recordAudit('confirm_role_action_draft', {actionId: ed.actionId, scope: intent.scope, targetUid: node.uid, writes: 0});
			return {ok: true, intent: deepClone(intent), persisted: false, writes: 0};
		}

		// ---- Detail Entrypoints (Edit / Latency / Share+QR / Remove-Precheck) ----

		function openDetailEntry(entryId, uid, entryOpts) {
			entryOpts = isObj(entryOpts) ? entryOpts : {};
			var snap = buildSnapshot();
			var effPrefs = effectivePrefs();
			var targetUid = uid || state.selectedUid;
			if (!targetUid || !own(snap.nodesByUid, targetUid)) return {ok: false, code: 'NODE_NOT_FOUND', writes: 0};
			var node = snap.nodesByUid[targetUid];
			var entries = evaluateDetailEntries(node, effPrefs, state.temporaryHide);
			if (!own(entries, entryId)) return {ok: false, code: 'UNKNOWN_ENTRY', writes: 0};
			var meta = entries[entryId];

			if (entryId === 'edit') {
				if (!meta.enabled) return {ok: false, code: 'EDIT_DISABLED', reason: meta.disabledReason, writes: 0};
				var editTarget = {ok: true, entry: 'edit', issue: '#96', targetHash: '#config?uid=' + encodeURIComponent(node.uid), nodeUid: node.uid, locator: node.locator, writes: 0};
				if (onNavigate) onNavigate(editTarget.targetHash, editTarget);
				recordAudit('detail_entry_edit', {uid: node.uid, locator: node.locator});
				return editTarget;
			}
			if (entryId === 'latencyTest') {
				if (!meta.enabled) return {ok: false, code: 'LATENCY_DISABLED', reason: meta.disabledReason, writes: 0};
				var taskDesc = (Drafts && typeof Drafts.buildIndependentTask === 'function')
					? Drafts.buildIndependentTask({kind: 'latency', params: {uid: node.uid, locator: node.locator}, savedKv: savedKv})
					: {kind: 'independent_task', taskKind: 'latency', scope: 'task.speedtest', draftIncluded: false, carriedDraftCount: 0};
				var latRes = {ok: true, entry: 'latencyTest', issue: '#97', targetHash: '#speed', nodeUid: node.uid, locator: node.locator, task: taskDesc, writes: 0};
				latencyNotice = null;
				if (typeof opts.getLatencyController === 'function') {
					var ctl = opts.getLatencyController();
					var res = ctl && latencyRow(node) && typeof ctl.startSingleTest === 'function'
						? ctl.startSingleTest(node.uid) : null;
					if (!res || !res.ok) {
						latRes.ok = false;
						latRes.code = res && res.code || 'LATENCY_IDENTITY_UNAVAILABLE';
						latencyNotice = {uid: node.uid, message: !res ? '尚未取得与当前节点身份一致的测速资料，请刷新节点库。'
							: (res.code === 'RUNNER_UNAVAILABLE' ? '测速执行器尚未接入，已保留上次结果。'
							: (res.code === 'FEATURE_DISABLED' ? '请先在延迟测试页启用测速。' : '未能发起测速，请在延迟测试页查看状态。'))};
					}
				}
				recordAudit('detail_entry_latency', {uid: node.uid, locator: node.locator});
				return latRes;
			}
			if (entryId === 'removeOrReplace') {
				var precheck = buildRefPrecheckSummary(node, node.usage, computePendingKv(), loadedKv, computePendingMeta(), edition, {
					candidateUid: entryOpts.candidateUid || null,
					anytlsUdp: anytlsUdp,
					metaPresent: metaPresent,
					loadedMetaRaw: loadedMetaRaw,
					loadedEvidence: loadedEvidence,
					loadedKvDigest: loadedKvDigest,
					epoch: epoch
				});
				state.precheckPanel = precheck;
				recordAudit('detail_entry_ref_precheck', {uid: node.uid, allowed: precheck.allowed, blockedByActiveRef: precheck.blockedByActiveRef, loadedUnknown: precheck.loadedUnknown, deleted: false, writes: 0});
				return {ok: true, entry: 'removeOrReplace', precheck: deepClone(precheck), deleted: false, writes: 0};
			}
			if (entryId === 'qrCode' || entryId === 'copyShareUri') {
				return requestShare(node.uid, {mode: entryId === 'qrCode' ? 'qr' : 'copy'});
			}
			return {ok: false, code: 'UNKNOWN_ENTRY', writes: 0};
		}

		function requestShare(uid, shareOpts) {
			shareOpts = isObj(shareOpts) ? shareOpts : {};
			var mode = shareOpts.mode === 'copy' ? 'copy' : 'qr';
			var effPrefs = effectivePrefs();
			state.stats.shareRequests += 1;
			var snap = buildSnapshot();
			var targetUid = uid || state.selectedUid;
			var node = (targetUid && own(snap.nodesByUid, targetUid)) ? snap.nodesByUid[targetUid] : null;
			var elig = checkShareEligibility(node, effPrefs, state.temporaryHide);
			if (!elig.allowed) {
				clearShareState('blocked_' + elig.code);
				state.stats.shareBlocked += 1;
				state.notice = {kind: 'warn', text: elig.reason};
				recordAudit('share_blocked', {uid: targetUid, mode: mode, code: elig.code});
				return {
					ok: false,
					code: elig.code,
					reason: elig.reason,
					uri: null,
					qrData: null,
					maskedPreview: node ? buildMaskedCopyPreview(node, effPrefs, state.temporaryHide) : '',
					writes: 0
				};
			}
			var built = buildStandardShareUri(node);
			if (!built.ok || !built.uri) {
				clearShareState('build_failed_' + built.code);
				state.stats.shareBlocked += 1;
				state.notice = {kind: 'warn', text: built.reason};
				recordAudit('share_unsupported', {uid: node.uid, mode: mode, code: built.code});
				return {
					ok: false,
					code: built.code,
					reason: built.reason,
					uri: null,
					qrData: null,
					maskedPreview: buildMaskedCopyPreview(node, effPrefs, state.temporaryHide),
					writes: 0
				};
			}

			var copied = false;
			if (mode === 'copy' && onCopyClipboard) {
				try { copied = Boolean(onCopyClipboard(built.uri, {uid: node.uid})); } catch (e) { copied = false; }
			}
			activeShare = {uid: node.uid, mode: mode, uri: built.uri, copied: copied};
			recordAudit('share_generated', {uid: node.uid, mode: mode, copied: copied, uriLogged: false});
			return {
				ok: true,
				code: null,
				mode: mode,
				uid: node.uid,
				uri: built.uri,
				qrData: mode === 'qr' ? built.uri : null,
				copied: copied,
				maskedPreview: buildMaskedCopyPreview(node, effPrefs, state.temporaryHide),
				writes: 0
			};
		}

		// ---- Display Preferences & Persistent Order (#prefs) ----

		function setDisplayPrefDraft(key, value) {
			var v = validateDisplayPref(key, value);
			if (!v.ok) {
				state.prefsError = {key: key, code: v.code, reason: v.reason};
				return {ok: false, code: v.code, reason: v.reason, writes: 0};
			}
			state.prefsError = null;
			state.prefsDraft[key] = v.value;
			state.prefsDirty = PREF_KEYS.some(function(k) { return state.prefsDraft[k] !== savedPrefs.values[k]; });
			recordAudit('pref_draft_edit', {key: key, value: v.value, writes: 0});
			return {ok: true, key: key, value: v.value, dirty: state.prefsDirty, writes: 0};
		}

		function cancelDisplayPrefsDraft() {
			state.prefsDraft = deepClone(savedPrefs.values);
			state.pendingPrefsPatch = {};
			state.prefsDirty = false;
			state.prefsError = null;
			state.pendingDraftIntents = state.pendingDraftIntents.filter(function(it) { return it.scope !== 'nodes.displayPrefs'; });
			state.viewMode = savedPrefs.values.ss_basic_node_cards === '0' ? 'table' : 'card';
			recordAudit('pref_draft_cancel', {writes: 0});
			return {ok: true, restored: deepClone(state.prefsDraft), writes: 0};
		}

		function previewDisplayPrefsDraft() {
			var changes = [];
			PREF_KEYS.forEach(function(k) {
				if (state.prefsDraft[k] !== savedPrefs.values[k]) {
					changes.push({
						field: k,
						label: PREF_META[k].label,
						before: savedPrefs.present[k] ? savedPrefs.values[k] : null,
						beforePresent: savedPrefs.present[k],
						after: state.prefsDraft[k]
					});
				}
			});
			return {
				ok: true,
				scope: 'nodes.displayPrefs',
				changes: changes,
				changedCount: changes.length,
				temporaryHideExcluded: true,
				routingWrites: 0,
				exitWrites: 0,
				persisted: false,
				writes: 0
			};
		}

		/* Records display prefs as pending/draft preview WITHOUT mutating savedPrefs! */
		function applyDisplayPrefsInSession() {
			var prev = previewDisplayPrefsDraft();
			var nextPatch = {};
			PREF_KEYS.forEach(function(k) {
				if (state.prefsDraft[k] !== savedPrefs.values[k]) {
					nextPatch[k] = state.prefsDraft[k];
				}
			});
			state.pendingPrefsPatch = nextPatch;
			var eff = effectivePrefs();
			state.viewMode = eff.ss_basic_node_cards === '0' ? 'table' : 'card';
			if (eff.ss_basic_qrcode === '0') clearShareState('qrcode_disabled');
			if (eff.ss_basic_dragable === '0') {
				state.orderDraftUids = null;
				state.orderDirty = false;
			}
			state.pendingDraftIntents = state.pendingDraftIntents.filter(function(it) { return it.scope !== 'nodes.displayPrefs'; });
			if (prev.changedCount > 0) {
				state.pendingDraftIntents.push({
					id: 'nodes:prefs:' + String(state.pendingDraftIntents.length + 1),
					actionId: 'displayPrefs',
					scope: 'nodes.displayPrefs',
					changes: deepClone(prev.changes),
					persisted: false,
					writes: 0
				});
			}
			state.prefsDirty = prev.changedCount > 0;
			recordAudit('pref_draft_confirm_preview', {changedCount: prev.changedCount, writes: 0});
			return extendObj({}, prev, {confirmedInSession: true, savedPrefsUnchanged: true, writes: 0});
		}

		function reorderPersistentOrder(nextUids) {
			if (effectivePrefs().ss_basic_dragable !== '1') {
				state.orderError = {code: 'DRAG_DISABLED', reason: '已关闭节点排序功能（ss_basic_dragable=0），持久化顺序为只读。'};
				return {ok: false, code: 'DRAG_DISABLED', reason: state.orderError.reason, writes: 0};
			}
			var snap = buildSnapshot();
			var base = snap.savedOrderUids;
			if (!Array.isArray(nextUids) || nextUids.length !== base.length) {
				return {ok: false, code: 'INVALID_ORDER', reason: '排序列表必须包含全部节点且长度一致。', writes: 0};
			}
			var seen = {};
			for (var i = 0; i < nextUids.length; i++) {
				if (base.indexOf(nextUids[i]) === -1 || seen[nextUids[i]]) {
					return {ok: false, code: 'INVALID_ORDER', reason: '排序列表中包含未知或重复节点。', writes: 0};
				}
				seen[nextUids[i]] = true;
			}
			state.orderError = null;
			state.orderDraftUids = nextUids.slice();
			state.orderDirty = nextUids.some(function(u, idx) { return u !== base[idx]; });
			var diff = computeNextFailoverCandidateDiff(base, nextUids, failoverOptsFor(snap));
			recordAudit('order_draft_staged', {dirty: state.orderDirty, failoverChanged: diff.changed, writes: 0});
			return {
				ok: true,
				dirty: state.orderDirty,
				draftOrderUids: state.orderDraftUids.slice(),
				nextFailoverCandidateDiff: diff,
				writes: 0
			};
		}

		function movePersistentOrder(uid, direction) {
			if (effectivePrefs().ss_basic_dragable !== '1') {
				state.orderError = {code: 'DRAG_DISABLED', reason: '已关闭节点排序功能（ss_basic_dragable=0），持久化顺序为只读。'};
				return {ok: false, code: 'DRAG_DISABLED', reason: state.orderError.reason, writes: 0};
			}
			var snap = buildSnapshot();
			var cur = state.orderDraftUids ? state.orderDraftUids.slice() : snap.savedOrderUids.slice();
			var idx = cur.indexOf(uid);
			if (idx === -1) return {ok: false, code: 'NODE_NOT_FOUND', writes: 0};
			var targetIdx = direction === 'up' ? (idx - 1) : (direction === 'down' ? (idx + 1) : idx);
			if (targetIdx < 0 || targetIdx >= cur.length || targetIdx === idx) {
				return {ok: true, moved: false, dirty: state.orderDirty, draftOrderUids: cur, writes: 0};
			}
			var tmp = cur[idx];
			cur[idx] = cur[targetIdx];
			cur[targetIdx] = tmp;
			return extendObj({moved: true}, reorderPersistentOrder(cur));
		}

		function cancelOrderDraft() {
			var snap = buildSnapshot();
			state.orderDraftUids = null;
			state.orderDirty = false;
			state.orderError = null;
			recordAudit('order_draft_cancelled', {writes: 0});
			return {ok: true, restoredOrderUids: snap.savedOrderUids.slice(), dirty: false, writes: 0};
		}

		function confirmOrderDraft() {
			if (effectivePrefs().ss_basic_dragable !== '1') {
				return {ok: false, code: 'DRAG_DISABLED', reason: '已关闭节点排序功能（ss_basic_dragable=0），不能确认排序修改。', writes: 0};
			}
			var snap = buildSnapshot();
			var base = snap.savedOrderUids;
			var nextUids = state.orderDraftUids ? state.orderDraftUids.slice() : base.slice();
			var diff = computeNextFailoverCandidateDiff(base, nextUids, failoverOptsFor(snap));
			var beforeLocStr = base.map(function(u) { return snap.nodesByUid[u] ? String(snap.nodesByUid[u].locator) : ''; }).filter(Boolean).join(',');
			var afterLocStr = nextUids.map(function(u) { return snap.nodesByUid[u] ? String(snap.nodesByUid[u].locator) : ''; }).filter(Boolean).join(',');
			if (snap.schema === 2 && afterLocStr !== beforeLocStr) {
				state.pendingKvPatch.fss_node_order = afterLocStr;
				pushDraftField('fss_node_order', afterLocStr, 'nodes.order');
			}
			var intent = {
				id: 'nodes:order:' + String(state.pendingDraftIntents.length + 1),
				scope: 'nodes.order',
				field: 'fss_node_order',
				schema: snap.schema,
				before: beforeLocStr,
				after: afterLocStr,
				beforeOrderUids: base.slice(),
				afterOrderUids: nextUids.slice(),
				nextFailoverCandidateDiff: diff,
				activeRouteUnchanged: true,
				routingWrites: 0,
				exitWrites: 0,
				persisted: false,
				writes: 0
			};
			state.pendingDraftIntents.push(intent);
			state.orderDraftUids = null;
			state.orderDirty = false;
			state.notice = {kind: 'info', text: '已生成持久化排序草稿预览（不改动活动路由与任何出口绑定）。'};
			recordAudit('order_draft_confirmed_preview', {before: beforeLocStr, after: afterLocStr, failoverChanged: diff.changed, writes: 0});
			return {ok: true, intent: deepClone(intent), persisted: false, writes: 0};
		}

		function getAuditLog() { return deepClone(state.auditLog); }
		function getStats() { return deepClone(state.stats); }
		function getPendingIntents() { return deepClone(state.pendingDraftIntents); }
		function hasActiveShare() { return activeShare !== null; }
		function getActiveShareForRender() {
			return activeShare ? {uid: activeShare.uid, mode: activeShare.mode, uri: activeShare.uri, copied: activeShare.copied} : null;
		}
		function getSavedKvSnapshot() { return deepClone(savedKv); }

		return {
			getLibraryViewModel: getLibraryViewModel,
			getDetailViewModel: getDetailViewModel,
			getPrefsViewModel: getPrefsViewModel,
			selectNode: selectNode,
			closeDetail: closeDetail,
			jumpToNode: jumpToNode,
			setViewMode: setViewMode,
			setPageIndex: setPageIndex,
			setFilter: setFilter,
			clearFilters: clearFilters,
			toggleGroup: toggleGroup,
			setTemporaryHide: setTemporaryHide,
			setScrollTop: setScrollTop,
			handleKey: handleKey,
			openRoleAction: openRoleAction,
			updateRoleActionParams: updateRoleActionParams,
			cancelRoleAction: cancelRoleAction,
			confirmRoleAction: confirmRoleAction,
			openDetailEntry: openDetailEntry,
			requestShare: requestShare,
			clearShareState: clearShareState,
			hasActiveShare: hasActiveShare,
			getActiveShareForRender: getActiveShareForRender,
			setDisplayPrefDraft: setDisplayPrefDraft,
			cancelDisplayPrefsDraft: cancelDisplayPrefsDraft,
			previewDisplayPrefsDraft: previewDisplayPrefsDraft,
			applyDisplayPrefsInSession: applyDisplayPrefsInSession,
			reorderPersistentOrder: reorderPersistentOrder,
			movePersistentOrder: movePersistentOrder,
			cancelOrderDraft: cancelOrderDraft,
			confirmOrderDraft: confirmOrderDraft,
			getAuditLog: getAuditLog,
			getStats: getStats,
			getPendingIntents: getPendingIntents,
			getSavedKvSnapshot: getSavedKvSnapshot
		};
	}

	// ---- Pure ES5 DOM Renderer (strict createElement/textContent/addEventListener only) ----

	function clearChildren(el) {
		while (el && el.firstChild) el.removeChild(el.firstChild);
	}

	function mkEl(doc, tag, cls, text) {
		var el = doc.createElement(tag);
		if (cls) el.className = cls;
		if (text !== undefined && text !== null) el.textContent = String(text);
		return el;
	}

	function stopEv(ev) {
		if (ev && typeof ev.stopPropagation === 'function') ev.stopPropagation();
	}

	function preventEv(ev) {
		if (ev && typeof ev.preventDefault === 'function') ev.preventDefault();
	}

	function formatBadgeText(b) {
		var stSuffix = b.status && b.status !== 'active' ? ('·' + b.status) : '';
		return '[' + b.roleLabel + '·' + b.layer + stSuffix + ']';
	}

	function mountNodes(container, opts) {
		opts = opts || {};
		var doc = opts.document || (container && container.ownerDocument) || (typeof document !== 'undefined' ? document : null);
		if (!doc || !container) throw new Error('mountNodes requires container and document');
		var route = opts.route === 'prefs' ? 'prefs' : 'nodes';
		var store = opts.store || createNodeLibraryStore(opts.storeOptions || {});
		var renderQrCode = typeof opts.renderQrCode === 'function' ? opts.renderQrCode : null;
		var uidPrefix = 'fss4n_' + String(++mountSeq) + '_';
		var visible = false;
		var dragUid = null;
		var pendingFocusTarget = null;

		function mkId(suffix) { return uidPrefix + suffix; }

		function captureScroll() {
			if (container && typeof container.scrollTop === 'number' && isFinite(container.scrollTop)) {
				store.setScrollTop(container.scrollTop);
			}
		}

		function applyScroll(y) {
			if (container && typeof y === 'number' && isFinite(y)) {
				container.scrollTop = y;
			}
		}

		function bindDragEvents(el, targetUid, currentOrderUids, enabled) {
			el.setAttribute('draggable', enabled ? 'true' : 'false');
			if (!enabled) return;
			el.addEventListener('dragstart', function(ev) {
				stopEv(ev);
				dragUid = targetUid;
				if (ev && ev.dataTransfer && typeof ev.dataTransfer.setData === 'function') {
					try { ev.dataTransfer.setData('text/plain', targetUid); } catch (e) {}
				}
			});
			el.addEventListener('dragover', function(ev) {
				preventEv(ev);
				if (ev && ev.dataTransfer) {
					try { ev.dataTransfer.dropEffect = 'move'; } catch (e) {}
				}
			});
			el.addEventListener('drop', function(ev) {
				preventEv(ev);
				stopEv(ev);
				var fromUid = dragUid;
				if (ev && ev.dataTransfer && typeof ev.dataTransfer.getData === 'function') {
					try {
						var dt = ev.dataTransfer.getData('text/plain');
						if (dt) fromUid = dt;
					} catch (e) {}
				}
				dragUid = null;
				if (!fromUid || fromUid === targetUid) return;
				var cur = currentOrderUids.slice();
				var fi = cur.indexOf(fromUid), ti = cur.indexOf(targetUid);
				if (fi !== -1 && ti !== -1) {
					cur.splice(fi, 1);
					cur.splice(ti, 0, fromUid);
					store.reorderPersistentOrder(cur);
					render();
				}
			});
		}

		function renderUsageSection(title, list, loadedKnown, sectionTag) {
			var box = mkEl(doc, 'div', 'fss4-nodes-usage-block');
			if (sectionTag) box.setAttribute('data-fss4-nodes-usage-section', sectionTag);
			box.appendChild(mkEl(doc, 'div', 'fss4-nodes-subhead', title));
			if (loadedKnown === false) {
				box.appendChild(mkEl(doc, 'div', 'fss4-nodes-line', '运行态已加载证据未知（未读取已加载快照，不臆造已加载引用）。'));
				return box;
			}
			if (!list || list.length === 0) {
				box.appendChild(mkEl(doc, 'div', 'fss4-nodes-line', '无引用'));
				return box;
			}
			for (var i = 0; i < list.length; i++) {
				var e = list[i];
				var stTag = e.status === 'active' ? '[活动]' : (e.status === 'paused' ? '[已暂停]' : ('[' + e.status + (e.code ? (':' + e.code) : '') + ']'));
				var row = mkEl(doc, 'div', 'fss4-nodes-line', stTag + ' ' + e.roleLabel + ' · ' + e.detail);
				row.setAttribute('data-fss4-nodes-usage-role', e.role);
				row.setAttribute('data-fss4-nodes-usage-layer', e.layer);
				row.setAttribute('data-fss4-nodes-usage-status', e.status);
				box.appendChild(row);
			}
			return box;
		}

		function renderDetailPanel(detail) {
			var panel = mkEl(doc, 'div', 'fss4-nodes-card fss4-nodes-detail');
			panel.setAttribute('data-fss4-nodes-detail-uid', detail.node.uid);
			panel.setAttribute('role', 'region');
			panel.setAttribute('aria-label', '节点统一详情');

			var hdr = mkEl(doc, 'div', 'fss4-nodes-row-actions');
			hdr.appendChild(mkEl(doc, 'strong', 'fss4-nodes-title', '节点详情 · ' + detail.node.displayName));
			var closeBtn = mkEl(doc, 'button', 'fss4-nodes-btn', '关闭详情 (Esc)');
			closeBtn.type = 'button';
			closeBtn.setAttribute('data-fss4-nodes-action', 'close-detail');
			closeBtn.addEventListener('click', function() {
				var res = store.closeDetail();
				pendingFocusTarget = {kind: 'item', uid: res.restoredUid};
				render();
				applyScroll(res.scrollTop);
			});
			hdr.appendChild(closeBtn);
			panel.appendChild(hdr);

			panel.appendChild(mkEl(doc, 'div', 'fss4-nodes-line',
				'定位：#' + nstr(detail.node.locator) + ' · 稳定 UID：' + detail.node.uid + ' · 来源：' + detail.node.sourceLabel + ' · 身份：' + detail.node.identityLabel));
			panel.appendChild(mkEl(doc, 'div', 'fss4-nodes-line',
				'协议：' + detail.node.protocolName + ' · 地址：' + detail.node.displayServer +
				' · 能力：' + (detail.node.capabilities.run ? '可运行' : '不可运行') + ' / ' + (detail.node.capabilities.shunt ? '可分流落地' : '仅单节点或不可分流')));
			var latText = detail.node.latency.status === 'ok'
				? (String(detail.node.latency.ms) + ' ms' + (detail.node.latency.sampledAt ? (' · 采样时间 ' + detail.node.latency.sampledAt) : ''))
				: ((detail.node.latency.errorText || '未测速') + (detail.node.latency.sampledAt ? (' · 采样时间 ' + detail.node.latency.sampledAt) : ''));
			panel.appendChild(mkEl(doc, 'div', 'fss4-nodes-line', '延迟：' + latText + '（测速失败不隐藏用途徽章）'));
			if (detail.latencyNotice) panel.appendChild(mkEl(doc, 'div', 'fss4-nodes-disabled-reason', detail.latencyNotice));
			panel.appendChild(mkEl(doc, 'div', 'fss4-nodes-line', '复制预览：' + detail.node.copyPreview));

			panel.appendChild(renderUsageSection('已加载用途 (loaded)', detail.node.usage.loaded, detail.node.usage.loadedKnown, 'loaded'));
			panel.appendChild(renderUsageSection('待应用新增/变更用途 (pending)', detail.node.usage.pending, true, 'pending'));
			if (detail.node.usage.pendingRemoved && detail.node.usage.pendingRemoved.length > 0) {
				panel.appendChild(renderUsageSection('待应用将移除的用途 (pendingRemoved)', detail.node.usage.pendingRemoved, true, 'pending-removed'));
			}

			var actBox = mkEl(doc, 'div', 'fss4-nodes-row-actions');
			ROLE_ACTIONS.forEach(function(aid) {
				var a = detail.actions[aid];
				var btn = mkEl(doc, 'button', 'fss4-nodes-btn', a.label);
				btn.type = 'button';
				btn.disabled = !a.enabled;
				btn.setAttribute('data-fss4-nodes-role-action', aid);
				if (a.disabledReason) btn.setAttribute('title', a.disabledReason);
				btn.addEventListener('click', function() {
					captureScroll();
					store.openRoleAction(aid, detail.node.uid);
					render();
				});
				actBox.appendChild(btn);
				if (!a.enabled && a.disabledReason) {
					var why = mkEl(doc, 'span', 'fss4-nodes-disabled-reason', a.label + '不可用：' + a.disabledReason);
					why.setAttribute('data-fss4-nodes-disabled-for', aid);
					actBox.appendChild(why);
				}
			});
			panel.appendChild(actBox);

			if (detail.roleEditor && detail.roleEditor.open) {
				var ed = detail.roleEditor;
				var edBox = mkEl(doc, 'div', 'fss4-nodes-card fss4-nodes-editor');
				edBox.setAttribute('data-fss4-nodes-editor', ed.actionId);
				edBox.appendChild(mkEl(doc, 'div', 'fss4-nodes-subhead', '显式角色操作预览 · ' + ed.label));
				if (ed.actionId === 'assignToRule' && detail.shuntRules.length > 0) {
					var selRule = mkEl(doc, 'select', 'fss4-nodes-select');
					selRule.setAttribute('data-fss4-nodes-field', 'assign_rule_id');
					detail.shuntRules.forEach(function(r) {
						var op = mkEl(doc, 'option', '', r.name + ' (' + r.id + ')');
						op.value = r.id;
						if (r.id === ed.params.ruleId) op.selected = true;
						selRule.appendChild(op);
					});
					selRule.addEventListener('change', function() { store.updateRoleActionParams({ruleId: selRule.value}); render(); });
					edBox.appendChild(selRule);
				}
				if (ed.actionId === 'createNewRule') {
					var presetIn = mkEl(doc, 'input', 'fss4-nodes-input');
					presetIn.type = 'text';
					presetIn.value = nstr(ed.params.preset);
					presetIn.setAttribute('data-fss4-nodes-field', 'new_rule_preset');
					presetIn.setAttribute('placeholder', '规则合集标识（如 netflix / custom）');
					presetIn.addEventListener('input', function() {
						pendingFocusTarget = {kind: 'field', field: 'new_rule_preset', selStart: presetIn.selectionStart, selEnd: presetIn.selectionEnd};
						store.updateRoleActionParams({preset: presetIn.value});
						render();
					});
					var nameIn = mkEl(doc, 'input', 'fss4-nodes-input');
					nameIn.type = 'text';
					nameIn.value = nstr(ed.params.ruleName);
					nameIn.setAttribute('data-fss4-nodes-field', 'new_rule_name');
					nameIn.setAttribute('placeholder', '新规则名称');
					nameIn.addEventListener('input', function() {
						pendingFocusTarget = {kind: 'field', field: 'new_rule_name', selStart: nameIn.selectionStart, selEnd: nameIn.selectionEnd};
						store.updateRoleActionParams({ruleName: nameIn.value});
						render();
					});
					edBox.appendChild(presetIn);
					edBox.appendChild(nameIn);
				}
				if (ed.actionId === 'singleNodeSwitch') {
					var selMode = mkEl(doc, 'select', 'fss4-nodes-select');
					selMode.setAttribute('data-fss4-nodes-field', 'single_mode');
					SINGLE_MODES.forEach(function(m) {
						var opm = mkEl(doc, 'option', '', m + ' · ' + SINGLE_MODE_LABELS[m]);
						opm.value = m;
						if (m === ed.params.singleMode) opm.selected = true;
						selMode.appendChild(opm);
					});
					selMode.addEventListener('change', function() { store.updateRoleActionParams({singleMode: selMode.value}); render(); });
					edBox.appendChild(selMode);
				}
				if (ed.blocked) {
					edBox.appendChild(mkEl(doc, 'div', 'fss4-nodes-warn', '[已拦截 · ' + nstr(ed.delegatedTo || '#88') + '] ' + nstr(ed.blockReason)));
				} else {
					edBox.appendChild(mkEl(doc, 'div', 'fss4-nodes-line', '范围：' + ed.preview.scope + '（确认后仅生成草稿预览，不直接写入配置）'));
				}
				if (!ed.blocked && ed.preview.switchPlan) {
					edBox.appendChild(mkEl(doc, 'div', 'fss4-nodes-line', '预计操作 · ' + ed.preview.switchPlan.note));
				}
				var edBtns = mkEl(doc, 'div', 'fss4-nodes-row-actions');
				var cfmBtn = mkEl(doc, 'button', 'fss4-nodes-btn', '确认加入草稿预览');
				cfmBtn.type = 'button';
				cfmBtn.disabled = Boolean(ed.blocked);
				cfmBtn.setAttribute('data-fss4-nodes-action', 'confirm-role');
				cfmBtn.addEventListener('click', function() { store.confirmRoleAction(); render(); });
				var cnlBtn = mkEl(doc, 'button', 'fss4-nodes-btn', '取消（恢复选中/筛选/滚动）');
				cnlBtn.type = 'button';
				cnlBtn.setAttribute('data-fss4-nodes-action', 'cancel-role');
				cnlBtn.addEventListener('click', function() {
					var cr = store.cancelRoleAction();
					render();
					applyScroll(cr.scrollTop);
				});
				edBtns.appendChild(cfmBtn);
				edBtns.appendChild(cnlBtn);
				edBox.appendChild(edBtns);
				panel.appendChild(edBox);
			}

			var entBox = mkEl(doc, 'div', 'fss4-nodes-row-actions');
			DETAIL_ENTRIES.forEach(function(eid) {
				var em = detail.entries[eid];
				var ebtn = mkEl(doc, 'button', 'fss4-nodes-btn', em.label);
				ebtn.type = 'button';
				ebtn.disabled = !em.enabled;
				ebtn.setAttribute('data-fss4-nodes-entry', eid);
				if (em.disabledReason) ebtn.setAttribute('title', em.disabledReason);
				ebtn.addEventListener('click', function() { store.openDetailEntry(eid, detail.node.uid); render(); });
				entBox.appendChild(ebtn);
				if (!em.enabled && em.disabledReason) {
					entBox.appendChild(mkEl(doc, 'span', 'fss4-nodes-disabled-reason', em.label + '说明：' + em.disabledReason));
				}
			});
			panel.appendChild(entBox);

			var activeShareNow = store.getActiveShareForRender();
			if (activeShareNow && activeShareNow.uid === detail.node.uid) {
				var shBox = mkEl(doc, 'div', 'fss4-nodes-card fss4-nodes-share-box');
				shBox.setAttribute('data-fss4-nodes-share-active', '1');
				shBox.setAttribute('data-fss4-nodes-share-mode', activeShareNow.mode);
				shBox.appendChild(mkEl(doc, 'div', 'fss4-nodes-subhead', activeShareNow.mode === 'qr' ? '已按显式请求生成二维码（关闭详情即清空）' : (activeShareNow.copied ? '分享链接已复制到剪贴板（不写入日志/差异/草稿）' : '已按显式请求生成分享链接（不写入日志/差异/草稿）')));
				shBox.appendChild(mkEl(doc, 'div', 'fss4-nodes-line', '安全预览：' + detail.node.copyPreview));
				if (activeShareNow.mode === 'qr') {
					var qrEl = mkEl(doc, 'div', 'fss4-nodes-qr-canvas', renderQrCode ? '' : '[QR 已就绪 · 仅限当前隔离浮层渲染，关闭即销毁]');
					qrEl.setAttribute('data-fss4-nodes-qr-ready', '1');
					shBox.appendChild(qrEl);
					if (renderQrCode) {
						try { renderQrCode(qrEl, activeShareNow.uri); } catch (eQr) { qrEl.textContent = '[二维码渲染暂不可用]'; }
					}
				}
				var clrShareBtn = mkEl(doc, 'button', 'fss4-nodes-btn', '立即清空二维码与分享状态');
				clrShareBtn.type = 'button';
				clrShareBtn.setAttribute('data-fss4-nodes-action', 'clear-share');
				clrShareBtn.addEventListener('click', function() { store.clearShareState('manual'); render(); });
				shBox.appendChild(clrShareBtn);
				panel.appendChild(shBox);
			}

			if (detail.precheckPanel) {
				var pc = detail.precheckPanel;
				var pcBox = mkEl(doc, 'div', 'fss4-nodes-card fss4-nodes-precheck');
				pcBox.setAttribute('data-fss4-nodes-precheck', '1');
				pcBox.appendChild(mkEl(doc, 'div', 'fss4-nodes-subhead', '#89 删除/替换影响预检（仅预检，未直接删除）'));
				pcBox.appendChild(mkEl(doc, 'div', 'fss4-nodes-line', pc.note));
				pcBox.appendChild(mkEl(doc, 'div', 'fss4-nodes-line',
					'允许删除：' + (pc.allowed ? '是（需 #89 确认）' : '否') +
					' · 可选修复路径：' + (pc.repairOptions || []).join(' / ') +
					' · 受影响项数：' + String((pc.impacts || []).length)));
				panel.appendChild(pcBox);
			}

			return panel;
		}

		function renderNodesRoute() {
			var vm = store.getLibraryViewModel();
			var wrap = mkEl(doc, 'div', 'fss4-nodes-view');
			wrap.setAttribute('data-fss4-nodes-view', 'nodes');
			wrap.setAttribute('data-fss4-nodes-view-mode', vm.viewMode);
			wrap.setAttribute('data-fss4-nodes-row-limit', String(vm.pagination.rowLimit));
			wrap.setAttribute('data-fss4-nodes-rendered-count', String(vm.pagination.visibleCount));

			/* Root-level Escape listener so Escape works inside detail, role editor, share box, or list! */
			wrap.addEventListener('keydown', function(ev) {
				if (ev && ev.key === 'Escape') {
					var res = store.handleKey('Escape');
					if (res.handled) {
						preventEv(ev);
						if (res.action === 'close_detail') pendingFocusTarget = {kind: 'item', uid: res.result && res.result.restoredUid};
						render();
						if (res.result && typeof res.result.scrollTop === 'number') applyScroll(res.result.scrollTop);
					}
				}
			});

			var sumCard = mkEl(doc, 'div', 'fss4-nodes-card');
			sumCard.appendChild(mkEl(doc, 'div', 'fss4-nodes-subhead', '节点库总览（只读选中 · 零静默写入）'));
			sumCard.appendChild(mkEl(doc, 'div', 'fss4-nodes-line',
				'节点总数：' + vm.summary.totalCount +
				' · 兼容可用：' + vm.summary.compatibleCount + '（' + (vm.edition === 'lite' ? 'Lite 6 协议' : 'Full 9 协议') + '）' +
				' · 可分流：' + vm.summary.shuntCompatibleCount +
				' · 仅单节点：' + vm.summary.singleNodeOnlyCount +
				' · 已引用：' + vm.summary.referencedCount +
				' · 未引用：' + vm.summary.unreferencedCount +
				' · 单页上限：' + vm.pagination.rowLimit + ' 行'));
			wrap.appendChild(sumCard);

			if (vm.notice) {
				wrap.appendChild(mkEl(doc, 'div', 'fss4-nodes-card fss4-nodes-notice', vm.notice.text));
			}

			/* Render orphaned invalid / dangling / mismatched refs cleanly */
			var allOrphaned = (vm.orphanedInvalidLoaded || []).concat(vm.orphanedInvalidPending || []);
			if (allOrphaned.length > 0) {
				var orphCard = mkEl(doc, 'div', 'fss4-nodes-card fss4-nodes-orphaned');
				orphCard.setAttribute('data-fss4-nodes-orphaned-refs', '1');
				orphCard.appendChild(mkEl(doc, 'div', 'fss4-nodes-subhead', '悬空 / 身份冲突 / 待确认引用提醒（' + allOrphaned.length + '）'));
				allOrphaned.forEach(function(or) {
					var oLine = mkEl(doc, 'div', 'fss4-nodes-warn',
						'[' + or.layer + '·' + or.status + (or.code ? (':' + or.code) : '') + '] ' + or.roleLabel + ' · ' + or.detail);
					oLine.setAttribute('data-fss4-nodes-orphaned-status', or.status);
					orphCard.appendChild(oLine);
				});
				wrap.appendChild(orphCard);
			}

			/* Inline persistent order staging banner when user reorders directly on #nodes */
			if (vm.orderDirty && vm.orderDiff) {
				var ordBanner = mkEl(doc, 'div', 'fss4-nodes-card fss4-nodes-order-banner');
				ordBanner.setAttribute('data-fss4-nodes-order-banner', '1');
				ordBanner.appendChild(mkEl(doc, 'div', 'fss4-nodes-subhead', '持久化排序待确认（fss_node_order）'));
				var bd = mkEl(doc, 'div', 'fss4-nodes-line', vm.orderDiff.summaryText);
				bd.setAttribute('data-fss4-nodes-failover-diff', vm.orderDiff.changed ? 'changed' : 'unchanged');
				ordBanner.appendChild(bd);
				var bActs = mkEl(doc, 'div', 'fss4-nodes-row-actions');
				var bCfm = mkEl(doc, 'button', 'fss4-nodes-btn', '确认持久化排序预览');
				bCfm.type = 'button';
				bCfm.setAttribute('data-fss4-nodes-action', 'confirm-order');
				bCfm.addEventListener('click', function() { store.confirmOrderDraft(); render(); });
				var bCnl = mkEl(doc, 'button', 'fss4-nodes-btn', '取消排序（恢复原顺序）');
				bCnl.type = 'button';
				bCnl.setAttribute('data-fss4-nodes-action', 'cancel-order');
				bCnl.addEventListener('click', function() { store.cancelOrderDraft(); render(); });
				bActs.appendChild(bCfm);
				bActs.appendChild(bCnl);
				ordBanner.appendChild(bActs);
				wrap.appendChild(ordBanner);
			}

			var bar = mkEl(doc, 'div', 'fss4-nodes-card fss4-nodes-toolbar');
			var scopeSel = mkEl(doc, 'select', 'fss4-nodes-select');
			scopeSel.id = mkId('filter_scope');
			scopeSel.setAttribute('data-fss4-nodes-control', 'filter-scope');
			[['all', '全部节点'], ['referenced', '已被引用'], ['unreferenced', '未被引用'], ['single_node_only', '仅单节点协议']].forEach(function(pair) {
				var o = mkEl(doc, 'option', '', pair[1]);
				o.value = pair[0];
				if (vm.filters.scope === pair[0]) o.selected = true;
				scopeSel.appendChild(o);
			});
			scopeSel.addEventListener('change', function() { store.setFilter({scope: scopeSel.value}); render(); });
			bar.appendChild(scopeSel);

			var srcSel = mkEl(doc, 'select', 'fss4-nodes-select');
			srcSel.id = mkId('filter_source');
			srcSel.setAttribute('data-fss4-nodes-control', 'filter-source');
			var optAll = mkEl(doc, 'option', '', '全部来源');
			optAll.value = 'all';
			if (vm.filters.source === 'all') optAll.selected = true;
			srcSel.appendChild(optAll);
			vm.sources.forEach(function(s) {
				var os = mkEl(doc, 'option', '', s.label + ' (' + s.count + ')');
				os.value = s.id;
				if (vm.filters.source === s.id) os.selected = true;
				srcSel.appendChild(os);
			});
			srcSel.addEventListener('change', function() { store.setFilter({source: srcSel.value}); render(); });
			bar.appendChild(srcSel);

			var searchIn = mkEl(doc, 'input', 'fss4-nodes-input');
			searchIn.type = 'text';
			searchIn.id = mkId('search');
			searchIn.value = vm.filters.searchQuery;
			searchIn.setAttribute('placeholder', '搜索名称/来源/协议/UID');
			searchIn.setAttribute('data-fss4-nodes-control', 'search');
			searchIn.addEventListener('input', function() {
				pendingFocusTarget = {kind: 'search', selStart: searchIn.selectionStart, selEnd: searchIn.selectionEnd};
				store.setFilter({searchQuery: searchIn.value});
				render();
			});
			bar.appendChild(searchIn);

			var sortSel = mkEl(doc, 'select', 'fss4-nodes-select');
			sortSel.id = mkId('view_sort');
			sortSel.setAttribute('data-fss4-nodes-control', 'view-sort');
			[['saved_order', '视图排序：已保存顺序'], ['name_asc', '名称 A→Z（仅视图）'], ['latency_asc', '延迟升序（仅视图）'], ['protocol', '按协议（仅视图）'], ['referenced_first', '已引用优先（仅视图）']].forEach(function(sp) {
				var oso = mkEl(doc, 'option', '', sp[1]);
				oso.value = sp[0];
				if (vm.filters.viewSort === sp[0]) oso.selected = true;
				sortSel.appendChild(oso);
			});
			sortSel.addEventListener('change', function() { store.setFilter({viewSort: sortSel.value}); render(); });
			bar.appendChild(sortSel);

			var cardBtn = mkEl(doc, 'button', 'fss4-nodes-btn', '卡片视图');
			cardBtn.type = 'button';
			cardBtn.setAttribute('data-fss4-nodes-action', 'view-card');
			cardBtn.addEventListener('click', function() { store.setViewMode('card'); render(); });
			var tableBtn = mkEl(doc, 'button', 'fss4-nodes-btn', '表格视图');
			tableBtn.type = 'button';
			tableBtn.setAttribute('data-fss4-nodes-action', 'view-table');
			tableBtn.addEventListener('click', function() { store.setViewMode('table'); render(); });
			bar.appendChild(cardBtn);
			bar.appendChild(tableBtn);

			var hideNameBtn = mkEl(doc, 'button', 'fss4-nodes-btn', vm.filters.temporaryHide.hideName ? '取消临时隐藏名称' : '临时隐藏名称');
			hideNameBtn.type = 'button';
			hideNameBtn.setAttribute('data-fss4-nodes-action', 'toggle-hide-name');
			hideNameBtn.addEventListener('click', function() { store.setTemporaryHide({hideName: !vm.filters.temporaryHide.hideName}); render(); });
			var hideSrvBtn = mkEl(doc, 'button', 'fss4-nodes-btn', vm.filters.temporaryHide.hideServer ? '取消临时隐藏地址' : '临时隐藏地址');
			hideSrvBtn.type = 'button';
			hideSrvBtn.setAttribute('data-fss4-nodes-action', 'toggle-hide-server');
			hideSrvBtn.addEventListener('click', function() { store.setTemporaryHide({hideServer: !vm.filters.temporaryHide.hideServer}); render(); });
			bar.appendChild(hideNameBtn);
			bar.appendChild(hideSrvBtn);
			wrap.appendChild(bar);

			var canInlineReorder = vm.dragEnabled && vm.filters.viewSort === 'saved_order';

			function buildReorderControls(item) {
				var box = mkEl(doc, 'span', 'fss4-nodes-reorder-controls');
				box.setAttribute('data-fss4-nodes-reorder-box', item.uid);
				box.addEventListener('click', function(ev) { stopEv(ev); });
				var handle = mkEl(doc, 'span', 'fss4-nodes-drag-handle', vm.dragEnabled ? '⠿ 排序' : '排序只读');
				handle.setAttribute('data-fss4-nodes-drag-handle', item.uid);
				box.appendChild(handle);
				var idxInOrd = vm.orderDraftUids.indexOf(item.uid);
				var upB = mkEl(doc, 'button', 'fss4-nodes-btn', '↑');
				upB.type = 'button';
				upB.disabled = !canInlineReorder || idxInOrd <= 0;
				upB.setAttribute('data-fss4-nodes-inline-move', 'up:' + item.uid);
				upB.addEventListener('click', function(ev) { stopEv(ev); store.movePersistentOrder(item.uid, 'up'); render(); });
				var dnB = mkEl(doc, 'button', 'fss4-nodes-btn', '↓');
				dnB.type = 'button';
				dnB.disabled = !canInlineReorder || idxInOrd === -1 || idxInOrd >= vm.orderDraftUids.length - 1;
				dnB.setAttribute('data-fss4-nodes-inline-move', 'down:' + item.uid);
				dnB.addEventListener('click', function(ev) { stopEv(ev); store.movePersistentOrder(item.uid, 'down'); render(); });
				box.appendChild(upB);
				box.appendChild(dnB);
				return box;
			}

			function isInteractiveChild(ev, rootEl) {
				var t = ev && ev.target;
				if (!t || t === rootEl) return false;
				var cur = t;
				while (cur && cur !== rootEl) {
					var tag = cur.tagName ? String(cur.tagName).toUpperCase() : '';
					if (tag === 'BUTTON' || tag === 'INPUT' || tag === 'SELECT' || tag === 'TEXTAREA' || tag === 'A') return true;
					if (typeof cur.getAttribute === 'function' && cur.getAttribute('data-fss4-nodes-reorder-box') !== null) return true;
					cur = cur.parentNode;
				}
				return false;
			}

			function bindItemKeydown(el, item) {
				el.addEventListener('focus', function() {
					store.handleKey('Focus', {currentUid: item.uid});
				});
				el.addEventListener('keydown', function(ev) {
					if (!ev) return;
					if (isInteractiveChild(ev, el) && ev.key !== 'Escape') return;
					if (ev.key === 'ArrowDown' || ev.key === 'ArrowUp' || ev.key === ' ') {
						preventEv(ev);
					}
					if (ev.key === 'Enter' || ev.key === ' ' || ev.key === 'Escape' || ev.key === 'ArrowDown' || ev.key === 'ArrowUp') {
						if (ev.key === 'Enter' || ev.key === ' ') captureScroll();
						var kr = store.handleKey(ev.key, {currentUid: item.uid});
						if (kr.handled) {
							stopEv(ev);
							if (kr.action === 'focus_move') pendingFocusTarget = {kind: 'item', uid: kr.focusedUid};
							else if (kr.action === 'close_detail') pendingFocusTarget = {kind: 'item', uid: kr.result && kr.result.restoredUid};
							render();
							if (kr.result && typeof kr.result.scrollTop === 'number') applyScroll(kr.result.scrollTop);
						}
					}
				});
			}

			if (vm.pagedGroups.length === 0) {
				wrap.appendChild(mkEl(doc, 'div', 'fss4-nodes-card', '无匹配节点（筛选仅改变视图，未修改任何配置）。'));
			} else {
				vm.pagedGroups.forEach(function(g) {
					var gWrap = mkEl(doc, 'div', 'fss4-nodes-card fss4-nodes-group');
					gWrap.setAttribute('data-fss4-nodes-group', g.source);
					var gToggle = mkEl(doc, 'button', 'fss4-nodes-btn fss4-nodes-group-toggle',
						(g.collapsed ? '▶ ' : '▼ ') + g.label + '（' + g.items.length + '）');
					gToggle.type = 'button';
					gToggle.setAttribute('aria-expanded', g.collapsed ? 'false' : 'true');
					gToggle.addEventListener('click', function() { store.toggleGroup(g.source); render(); });
					gWrap.appendChild(gToggle);

					if (!g.collapsed) {
						if (vm.viewMode === 'table') {
							var tbl = mkEl(doc, 'table', 'fss4-nodes-table');
							tbl.setAttribute('data-fss4-nodes-list', 'table');
							var thead = mkEl(doc, 'thead', '');
							var htr = mkEl(doc, 'tr', '');
							['名称 / 消歧', '协议', '地址', '延迟', '身份', '用途徽章', '排序'].forEach(function(h) {
								htr.appendChild(mkEl(doc, 'th', '', h));
							});
							thead.appendChild(htr);
							tbl.appendChild(thead);
							var tbody = mkEl(doc, 'tbody', '');
							g.items.forEach(function(item) {
								var tr = mkEl(doc, 'tr', 'fss4-nodes-row' + (vm.selectedUid === item.uid ? ' is-selected' : ''));
								tr.setAttribute('data-fss4-nodes-item-uid', item.uid);
								tr.setAttribute('tabindex', '0');
								tr.addEventListener('click', function() { captureScroll(); store.selectNode(item.uid); render(); });
								bindItemKeydown(tr, item);
								bindDragEvents(tr, item.uid, vm.orderDraftUids, canInlineReorder);
								tr.appendChild(mkEl(doc, 'td', '', item.displayName + (item.hasDuplicateName ? (' [' + item.disambiguator + ']') : '')));
								var protoCellText = item.l3Badge ? (item.shortProtocol + ' · ' + item.l3Badge.displayText) : item.shortProtocol;
								var protoTd = mkEl(doc, 'td', '', protoCellText);
								if (item.l3Badge) protoTd.setAttribute('data-fss4-nodes-l3-badge', item.l3Badge.carrierBadge);
								tr.appendChild(protoTd);
								tr.appendChild(mkEl(doc, 'td', '', item.displayServer));
								var lt = item.latency.status === 'ok' ? (String(item.latency.ms) + 'ms') : (item.latency.errorText || '未测');
								tr.appendChild(mkEl(doc, 'td', '', lt + (item.latency.sampledAt ? (' @' + item.latency.sampledAt) : '')));
								tr.appendChild(mkEl(doc, 'td', '', item.identityLabel));
								var bTd = mkEl(doc, 'td', '');
								if (item.usage.badges.length) {
									item.usage.badges.forEach(function(b) {
										var sp = mkEl(doc, 'span', 'fss4-nodes-badge', formatBadgeText(b) + ' ');
										sp.setAttribute('data-fss4-nodes-badge-status', b.status);
										bTd.appendChild(sp);
									});
								} else {
									bTd.textContent = '未引用';
								}
								tr.appendChild(bTd);
								var ordTd = mkEl(doc, 'td', '');
								ordTd.appendChild(buildReorderControls(item));
								tr.appendChild(ordTd);
								tbody.appendChild(tr);
							});
							tbl.appendChild(tbody);
							gWrap.appendChild(tbl);
						} else {
							var grid = mkEl(doc, 'div', 'fss4-nodes-grid');
							grid.setAttribute('data-fss4-nodes-list', 'card');
							g.items.forEach(function(item) {
								var card = mkEl(doc, 'div', 'fss4-nodes-item-card' + (vm.selectedUid === item.uid ? ' is-selected' : ''));
								card.setAttribute('data-fss4-nodes-item-uid', item.uid);
								card.setAttribute('tabindex', '0');
								card.addEventListener('click', function() { captureScroll(); store.selectNode(item.uid); render(); });
								bindItemKeydown(card, item);
								bindDragEvents(card, item.uid, vm.orderDraftUids, canInlineReorder);
								card.appendChild(mkEl(doc, 'div', 'fss4-nodes-item-title', item.displayName));
								var cardProtoLine = mkEl(doc, 'div', 'fss4-nodes-line',
									(item.l3Badge ? (item.shortProtocol + ' [' + item.l3Badge.displayText + ']') : item.shortProtocol) +
									' · ' + item.displayServer + ' · ' + item.identityLabel + (item.hasDuplicateName ? (' · ' + item.disambiguator) : ''));
								if (item.l3Badge) cardProtoLine.setAttribute('data-fss4-nodes-l3-badge', item.l3Badge.carrierBadge);
								card.appendChild(cardProtoLine);
								var lt2 = item.latency.status === 'ok' ? (String(item.latency.ms) + 'ms') : (item.latency.errorText || '未测');
								card.appendChild(mkEl(doc, 'div', 'fss4-nodes-line', '延迟：' + lt2 + (item.latency.sampledAt ? (' · ' + item.latency.sampledAt) : '')));
								var badgeEl = mkEl(doc, 'div', 'fss4-nodes-badges');
								badgeEl.setAttribute('data-fss4-nodes-badges', '1');
								if (item.usage.badges.length) {
									item.usage.badges.forEach(function(b) {
										var sp = mkEl(doc, 'span', 'fss4-nodes-badge', formatBadgeText(b) + ' ');
										sp.setAttribute('data-fss4-nodes-badge-status', b.status);
										badgeEl.appendChild(sp);
									});
								} else {
									badgeEl.textContent = '[未引用]';
								}
								card.appendChild(badgeEl);
								card.appendChild(buildReorderControls(item));
								grid.appendChild(card);
							});
							gWrap.appendChild(grid);
						}
					}
					wrap.appendChild(gWrap);
				});
			}

			/* Pagination bar driven by ss_basic_row (10–27) */
			if (vm.pagination.totalPages > 1) {
				var pgBar = mkEl(doc, 'div', 'fss4-nodes-card fss4-nodes-row-actions');
				pgBar.setAttribute('data-fss4-nodes-pagination', '1');
				pgBar.appendChild(mkEl(doc, 'span', 'fss4-nodes-line',
					'第 ' + (vm.pagination.pageIndex + 1) + ' / ' + vm.pagination.totalPages + ' 页（显示 ' +
					vm.pagination.visibleStart + '–' + vm.pagination.visibleEnd + ' / 共 ' + vm.pagination.totalItems + ' 项，每页上限 ' + vm.pagination.rowLimit + ' 行）'));
				var prevBtn = mkEl(doc, 'button', 'fss4-nodes-btn', '上一页');
				prevBtn.type = 'button';
				prevBtn.disabled = vm.pagination.pageIndex <= 0;
				prevBtn.setAttribute('data-fss4-nodes-action', 'page-prev');
				prevBtn.addEventListener('click', function() { store.setPageIndex(vm.pagination.pageIndex - 1); render(); });
				var nextBtn = mkEl(doc, 'button', 'fss4-nodes-btn', '下一页');
				nextBtn.type = 'button';
				nextBtn.disabled = vm.pagination.pageIndex >= vm.pagination.totalPages - 1;
				nextBtn.setAttribute('data-fss4-nodes-action', 'page-next');
				nextBtn.addEventListener('click', function() { store.setPageIndex(vm.pagination.pageIndex + 1); render(); });
				pgBar.appendChild(prevBtn);
				pgBar.appendChild(nextBtn);
				wrap.appendChild(pgBar);
			}

			if (vm.detailOpen && vm.detail) {
				wrap.appendChild(renderDetailPanel(vm.detail));
			}
			return wrap;
		}

		function renderPrefsRoute() {
			var vm = store.getPrefsViewModel();
			var wrap = mkEl(doc, 'div', 'fss4-nodes-view');
			wrap.setAttribute('data-fss4-nodes-view', 'prefs');

			var pCard = mkEl(doc, 'div', 'fss4-nodes-card');
			pCard.appendChild(mkEl(doc, 'div', 'fss4-nodes-subhead', '显示偏好（保留全部 6 个 3.6.10 原键）'));
			vm.fields.forEach(function(f) {
				var row = mkEl(doc, 'div', 'fss4-nodes-pref-row');
				var lbl = mkEl(doc, 'label', 'fss4-nodes-line', f.label + ' (' + f.key + ')：');
				var ctlId = mkId('pref_' + f.key);
				lbl.setAttribute('for', ctlId);
				row.appendChild(lbl);
				if (f.kind === 'int') {
					var sel = mkEl(doc, 'select', 'fss4-nodes-select');
					sel.id = ctlId;
					sel.setAttribute('data-fss4-nodes-pref', f.key);
					for (var r = f.min; r <= f.max; r++) {
						var opt = mkEl(doc, 'option', '', String(r));
						opt.value = String(r);
						if (String(r) === f.draftValue) opt.selected = true;
						sel.appendChild(opt);
					}
					sel.addEventListener('change', function() { store.setDisplayPrefDraft(f.key, sel.value); render(); });
					row.appendChild(sel);
				} else {
					var cb = mkEl(doc, 'input', 'fss4-nodes-check');
					cb.type = 'checkbox';
					cb.id = ctlId;
					cb.checked = f.draftValue === '1';
					cb.setAttribute('data-fss4-nodes-pref', f.key);
					cb.addEventListener('change', function() { store.setDisplayPrefDraft(f.key, cb.checked ? '1' : '0'); render(); });
					row.appendChild(cb);
				}
				row.appendChild(mkEl(doc, 'div', 'fss4-nodes-note', f.note));
				pCard.appendChild(row);
			});
			if (vm.prefsError) {
				pCard.appendChild(mkEl(doc, 'div', 'fss4-nodes-warn', vm.prefsError.reason));
			}
			var prefBtns = mkEl(doc, 'div', 'fss4-nodes-row-actions');
			var pApply = mkEl(doc, 'button', 'fss4-nodes-btn', '确认显示偏好预览');
			pApply.type = 'button';
			pApply.disabled = !vm.prefsDirty;
			pApply.setAttribute('data-fss4-nodes-action', 'confirm-prefs');
			pApply.addEventListener('click', function() { store.applyDisplayPrefsInSession(); render(); });
			var pCancel = mkEl(doc, 'button', 'fss4-nodes-btn', '取消偏好修改');
			pCancel.type = 'button';
			pCancel.disabled = !vm.prefsDirty;
			pCancel.setAttribute('data-fss4-nodes-action', 'cancel-prefs');
			pCancel.addEventListener('click', function() { store.cancelDisplayPrefsDraft(); render(); });
			prefBtns.appendChild(pApply);
			prefBtns.appendChild(pCancel);
			pCard.appendChild(prefBtns);
			wrap.appendChild(pCard);

			var oCard = mkEl(doc, 'div', 'fss4-nodes-card');
			oCard.setAttribute('data-fss4-nodes-order-card', '1');
			oCard.appendChild(mkEl(doc, 'div', 'fss4-nodes-subhead', '持久化节点顺序（fss_node_order，按来源分组展示）'));
			oCard.appendChild(mkEl(doc, 'div', 'fss4-nodes-line', vm.order.schemaNote));
			if (vm.order.readOnlyReason) {
				oCard.appendChild(mkEl(doc, 'div', 'fss4-nodes-warn', vm.order.readOnlyReason));
			}
			var diffBox = mkEl(doc, 'div', 'fss4-nodes-line fss4-nodes-failover-diff', vm.order.nextFailoverCandidateDiff.summaryText);
			diffBox.setAttribute('data-fss4-nodes-failover-diff', vm.order.nextFailoverCandidateDiff.changed ? 'changed' : 'unchanged');
			oCard.appendChild(diffBox);

			/* Grouped by source group while preserving global order indices and drag-and-drop! */
			vm.order.groups.forEach(function(og) {
				var gBox = mkEl(doc, 'div', 'fss4-nodes-order-group');
				gBox.setAttribute('data-fss4-nodes-order-group', og.source);
				gBox.appendChild(mkEl(doc, 'div', 'fss4-nodes-subhead', og.label + '（' + og.items.length + '）'));
				og.items.forEach(function(it) {
					var row = mkEl(doc, 'div', 'fss4-nodes-order-row');
					row.setAttribute('data-fss4-nodes-order-uid', it.uid);
					bindDragEvents(row, it.uid, vm.order.draftOrderUids, vm.order.dragEnabled);
					row.appendChild(mkEl(doc, 'span', 'fss4-nodes-line', String(it.index + 1) + '. ' + it.displayName + ' (' + it.uid + ') '));
					var upBtn = mkEl(doc, 'button', 'fss4-nodes-btn', '上移');
					upBtn.type = 'button';
					upBtn.disabled = !vm.order.dragEnabled || it.index === 0;
					upBtn.setAttribute('data-fss4-nodes-move', 'up:' + it.uid);
					upBtn.addEventListener('click', function() { store.movePersistentOrder(it.uid, 'up'); render(); });
					var dnBtn = mkEl(doc, 'button', 'fss4-nodes-btn', '下移');
					dnBtn.type = 'button';
					dnBtn.disabled = !vm.order.dragEnabled || it.index === vm.order.items.length - 1;
					dnBtn.setAttribute('data-fss4-nodes-move', 'down:' + it.uid);
					dnBtn.addEventListener('click', function() { store.movePersistentOrder(it.uid, 'down'); render(); });
					row.appendChild(upBtn);
					row.appendChild(dnBtn);
					gBox.appendChild(row);
				});
				oCard.appendChild(gBox);
			});

			var oBtns = mkEl(doc, 'div', 'fss4-nodes-row-actions');
			var oCfm = mkEl(doc, 'button', 'fss4-nodes-btn', '确认持久化排序预览');
			oCfm.type = 'button';
			oCfm.disabled = !vm.order.dragEnabled || !vm.order.dirty;
			oCfm.setAttribute('data-fss4-nodes-action', 'confirm-order');
			oCfm.addEventListener('click', function() { store.confirmOrderDraft(); render(); });
			var oCnl = mkEl(doc, 'button', 'fss4-nodes-btn', '取消排序（恢复原顺序）');
			oCnl.type = 'button';
			oCnl.disabled = !vm.order.dirty;
			oCnl.setAttribute('data-fss4-nodes-action', 'cancel-order');
			oCnl.addEventListener('click', function() { store.cancelOrderDraft(); render(); });
			oBtns.appendChild(oCfm);
			oBtns.appendChild(oCnl);
			oCard.appendChild(oBtns);
			wrap.appendChild(oCard);
			return wrap;
		}

		function findDescendant(rootEl, pred) {
			if (!rootEl) return null;
			if (pred(rootEl)) return rootEl;
			var ch = rootEl.childNodes || [];
			for (var i = 0; i < ch.length; i++) {
				var f = findDescendant(ch[i], pred);
				if (f) return f;
			}
			return null;
		}

		function restoreFocus() {
			if (!pendingFocusTarget) return;
			var target = pendingFocusTarget;
			pendingFocusTarget = null;
			var el = null;
			if (target.kind === 'search') {
				el = findDescendant(container, function(n) { return n.getAttribute && n.getAttribute('data-fss4-nodes-control') === 'search'; });
			} else if (target.kind === 'field') {
				el = findDescendant(container, function(n) { return n.getAttribute && n.getAttribute('data-fss4-nodes-field') === target.field; });
			} else if (target.kind === 'item' && target.uid) {
				el = findDescendant(container, function(n) { return n.getAttribute && n.getAttribute('data-fss4-nodes-item-uid') === target.uid; });
			}
			if (el && typeof el.focus === 'function') {
				try {
					el.focus();
					if (typeof el.setSelectionRange === 'function' && typeof target.selStart === 'number') {
						el.setSelectionRange(target.selStart, typeof target.selEnd === 'number' ? target.selEnd : target.selStart);
					}
				} catch (e) {}
			}
		}

		function render() {
			clearChildren(container);
			container.appendChild(route === 'prefs' ? renderPrefsRoute() : renderNodesRoute());
			restoreFocus();
			return true;
		}

		function show() {
			visible = true;
			if (container.style) container.style.display = 'block';
			render();
			return handle;
		}

		function hide() {
			visible = false;
			store.clearShareState('route_hidden');
			if (container.style) container.style.display = 'none';
			return handle;
		}

		function unmount() {
			visible = false;
			store.clearShareState('unmount');
			clearChildren(container);
			if (container.style) container.style.display = 'none';
			return true;
		}

		var handle = {
			route: route,
			store: store,
			render: render,
			show: show,
			hide: hide,
			unmount: unmount,
			isVisible: function() { return visible; }
		};
		render();
		return handle;
	}

	function mountNodesRoutes(opts) {
		opts = opts || {};
		var doc = opts.document || (typeof document !== 'undefined' ? document : null);
		if (!doc) throw new Error('mountNodesRoutes requires document');
		var store = opts.store || createNodeLibraryStore(opts.storeOptions || {});
		var nodesEl = doc.getElementById(opts.nodesId || 'fss4-nodes-main');
		var prefsEl = doc.getElementById(opts.prefsId || 'fss4-nodes-prefs');
		var nodesHandle = nodesEl ? mountNodes(nodesEl, {document: doc, store: store, route: 'nodes', renderQrCode: opts.renderQrCode}) : null;
		var prefsHandle = prefsEl ? mountNodes(prefsEl, {document: doc, store: store, route: 'prefs', renderQrCode: opts.renderQrCode}) : null;

		function show(route) {
			var r = String(route || '').replace(/^#/, '').split('?')[0] === 'prefs' ? 'prefs' : 'nodes';
			if (r === 'prefs') {
				if (nodesHandle) nodesHandle.hide();
				if (prefsHandle) prefsHandle.show();
				return prefsHandle;
			}
			if (prefsHandle) prefsHandle.hide();
			if (nodesHandle) nodesHandle.show();
			return nodesHandle;
		}

		return {
			store: store,
			nodes: nodesHandle,
			prefs: prefsHandle,
			show: show
		};
	}

	return {
		FULL_TYPES: FULL_TYPES.slice(),
		LITE_TYPES: LITE_TYPES.slice(),
		SINGLE_MODES: SINGLE_MODES.slice(),
		ROW_MIN: ROW_MIN,
		ROW_MAX: ROW_MAX,
		ROW_DEFAULT: ROW_DEFAULT,
		PREF_KEYS: PREF_KEYS.slice(),
		PREF_META: deepClone(PREF_META),
		PROTOCOLS: deepClone(PROTOCOLS),
		FILTER_SCOPES: FILTER_SCOPES.slice(),
		VIEW_SORTS: VIEW_SORTS.slice(),
		ROLE_ACTIONS: ROLE_ACTIONS.slice(),
		DETAIL_ENTRIES: DETAIL_ENTRIES.slice(),
		ROLE_LABELS: deepClone(ROLE_LABELS),
		computeL3NodeBadge: computeL3NodeBadge,
		getProtocolCapability: getProtocolCapability,
		detectStorageSchema: detectStorageSchema,
		parseLibraryNodes: parseLibraryNodes,
		buildLayerUsage: buildLayerUsage,
		normalizeDisplayPrefs: normalizeDisplayPrefs,
		validateDisplayPref: validateDisplayPref,
		resolveLandingPage: resolveLandingPage,
		normalizeHy2PortSpec: normalizeHy2PortSpec,
		buildStandardShareUri: buildStandardShareUri,
		checkShareEligibility: checkShareEligibility,
		maskDisplayName: maskDisplayName,
		maskDisplayServer: maskDisplayServer,
		buildMaskedCopyPreview: buildMaskedCopyPreview,
		validateNodeFrontChain: validateNodeFrontChain,
		computeNextFailoverCandidate: computeNextFailoverCandidate,
		computeNextFailoverCandidateDiff: computeNextFailoverCandidateDiff,
		checkRuleFrontConflict: checkRuleFrontConflict,
		evaluateRoleActions: evaluateRoleActions,
		evaluateDetailEntries: evaluateDetailEntries,
		sanitizeForLog: sanitizeForLog,
		createNodeLibraryStore: createNodeLibraryStore,
		mountNodes: mountNodes,
		mountNodesRoutes: mountNodesRoutes
	};
}));
