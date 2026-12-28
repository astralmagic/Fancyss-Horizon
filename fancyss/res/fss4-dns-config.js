/* Fancyss Horizon 4.0 DNS Plan, ChinaDNS-NG 6-Slot Upstreams & SmartDNS Groups (Issue #102).
 * Pure ES5 UMD module: window.Fss4DnsConfig / module.exports.
 * - Three pages (#dns, #china, #smart) share one unified DNS draft without cross-overwriting inactive plans.
 * - Strict DOM createElement / textContent / addEventListener only: no raw HTML injection, inline handlers,
 *   browser web storage, legacy cgi transport scripts, or legacy DBus writes.
 * - Integrates real #108 Fss4Routes (compile/trace/nodeLookupDecision), #107 save vs apply preview,
 *   and #125 honest 5-layer runtime readback (generation / process / UDP+TCP listeners / query / firewall).
 * - Full secret redaction across all outputs, previews, conflicts, ViewModels, draft handoffs, and DOM
 *   while preserving ordinary non-secret ss_dnsmasq directives and comments.
 */
(function(root, factory) {
	if (typeof module === 'object' && module.exports) {
		var tryReq = function(p) {
			try { return require(p); } catch (e) { return null; }
		};
		module.exports = factory(
			root,
			tryReq('./fss4-routes.js'),
			tryReq('./fss4-acl.js')
		);
	} else {
		root.Fss4DnsConfig = factory(
			root,
			root.Fss4Routes || null,
			root.Fss4Acl || null
		);
	}
}(typeof globalThis !== 'undefined' ? globalThis : this, function(root, Routes, Acl) {
	'use strict';

	var ROUTES = ['dns', 'china', 'smart'];
	var SMARTDNS_GROUP_LIMIT = 16;
	var SMARTDNS_STORAGE_PREFIX = 'j1:';
	var CUSTOM_OPT_VALUE = '99';
	var FULL_ONLY_NODE_TYPES = [6, 7, 9];
	var SMARTDNS_LEGACY_MODE_MAP = {'4': '1', '5': '2', '6': '3'};
	var hasOwn = Object.prototype.hasOwnProperty;
	var mountSeq = 0;

	var DNS_PLANS = [
		{value: '1', id: 'chinadns-ng', resolver: 'china', label: 'ChinaDNS-NG'},
		{value: '2', id: 'smartdns', resolver: 'smart', label: 'SmartDNS'}
	];

	var CHNG_STRATEGIES = [
		['1', '1：【国内优先】'],
		['2', '2：【国外优先】'],
		['3', '3：【智能判断】']
	];

	var SMRT_STRATEGIES = [
		['1', '1：【国内优先】'],
		['2', '2：【国外优先】'],
		['3', '3：【智能判断】']
	];

	/* Built-in fallback mirror of core presets from /res/dns_servers.json.js when global catalog is not loaded. */
	var FALLBACK_CHINA_DNS_DATA = {
		'阿里公共DNS': [
			{addr: '223.5.5.5', net: 'ipv4', type: 3},
			{addr: '223.6.6.6', net: 'ipv4', type: 3},
			{addr: '2400:3200::1', net: 'ipv6', type: 3},
			{addr: '2400:3200:baba::1', net: 'ipv6', type: 3},
			{addr: 'dns.alidns.com@223.5.5.5', net: 'ipv4', type: 4},
			{addr: 'dns.alidns.com@223.6.6.6', net: 'ipv4', type: 4},
			{addr: 'dns.alidns.com@2400:3200::1', net: 'ipv6', type: 4}
		],
		'DNSPod DNS': [
			{addr: '119.29.29.29', net: 'ipv4', type: 1},
			{addr: '119.28.28.28', net: 'ipv4', type: 3},
			{addr: '2402:4e00::', net: 'ipv6', type: 3},
			{addr: 'dot.pub@120.53.53.53', net: 'ipv4', type: 4},
			{addr: 'dot.pub@1.12.12.21', net: 'ipv4', type: 4}
		],
		'114 DNS': [
			{addr: '114.114.114.114', net: 'ipv4', type: 3, description: '纯净版'},
			{addr: '114.114.114.115', net: 'ipv4', type: 3, description: '纯净版'}
		],
		'OneDNS': [
			{addr: '117.50.10.10', net: 'ipv4', type: 3, description: '纯净版'},
			{addr: '117.50.60.30', net: 'ipv4', type: 3, description: '家庭版'},
			{addr: 'dot.onedns.net@106.75.165.71', net: 'ipv4', type: 4, description: '纯净版'}
		],
		'CNNIC DNS': [
			{addr: '1.2.4.8', net: 'ipv4', type: 3}
		],
		'百度DNS': [
			{addr: '180.76.76.76', net: 'ipv4', type: 3}
		],
		'字节跳动DNS': [
			{addr: '180.184.1.1', net: 'ipv4', type: 3},
			{addr: '180.184.2.2', net: 'ipv4', type: 3}
		]
	};

	var FALLBACK_TRUST_DNS_DATA = {
		'Google DNS': [
			{addr: '8.8.8.8', net: 'ipv4', type: 3},
			{addr: '8.8.4.4', net: 'ipv4', type: 3},
			{addr: '2001:4860:4860::8888', net: 'ipv6', type: 3},
			{addr: 'dns.google.com@8.8.8.8', net: 'ipv4', type: 4},
			{addr: 'dns.google.com@8.8.4.4', net: 'ipv4', type: 4}
		],
		'Cloudflare DNS': [
			{addr: '1.1.1.1', net: 'ipv4', type: 3},
			{addr: '1.0.0.1', net: 'ipv4', type: 3},
			{addr: '2606:4700:4700::1111', net: 'ipv6', type: 3},
			{addr: 'one.one.one.one@1.1.1.1', net: 'ipv4', type: 4},
			{addr: 'one.one.one.one@1.0.0.1', net: 'ipv4', type: 4}
		],
		'Quad9': [
			{addr: '9.9.9.9', net: 'ipv4', type: 3},
			{addr: '149.112.112.112', net: 'ipv4', type: 3},
			{addr: 'dns.quad9.net@9.9.9.9', net: 'ipv4', type: 4}
		]
	};

	/* Complete 61-field inventory matching Issue #102 checklist 1:1. */
	function buildFieldInventory() {
		var list = [
			{key: 'ss_basic_node_ipv4_only', route: 'dns', label: '节点域名仅解析 IPv4', kind: 'checkbox', defaultValue: '0', restartScope: 'full_restart'},
			{key: 'ss_basic_dns_plan', route: 'dns', label: '选择DNS主方案', kind: 'select', defaultValue: '1', restartScope: 'dns_reload'},
			{key: 'ss_basic_block_resov', route: 'dns', label: '屏蔽BlockList域名解析', kind: 'checkbox', defaultValue: '0', restartScope: 'dns_reload'},
			{key: 'ss_basic_dns_serverx', route: 'dns', label: '替换dnsmasq(实验特性)', kind: 'checkbox', defaultValue: '0', restartScope: 'full_restart'},
			{key: 'ss_basic_dns_hijack', route: 'dns', label: 'DNS重定向', kind: 'checkbox', defaultValue: '1', restartScope: 'dns_reload'},
			{key: 'ss_dnsmasq', route: 'dns', label: '自定义dnsmasq', kind: 'textarea', defaultValue: '', base64: true, restartScope: 'dns_reload'},
			{key: 'ss_basic_proxy_newb', route: 'dns', label: 'New Bing模式', kind: 'checkbox', defaultValue: '1', restartScope: 'full_restart'},
			{key: 'ss_basic_chng', route: 'china', label: '选择chinadns-ng策略', kind: 'select', defaultValue: '3', restartScope: 'dns_reload'}
		];
		var groups = [
			{
				key: 'china', title: '中国 DNS · 直连',
				defTyp: ['udp', 'tcp', 'dot'],
				defUdpOpt: ['223.5.5.5', '223.5.5.5', '223.5.5.5'],
				defUdpUsr: ['114.114.114.114', '114.114.115.115', '114.114.115.115'],
				defTcpOpt: ['119.28.28.28', '119.28.28.28', '119.28.28.28'],
				defTcpUsr: ['114.114.114.114', '114.114.115.115', '114.114.115.115'],
				defDotOpt: ['dns.alidns.com@223.5.5.5', 'dns.alidns.com@223.5.5.5', 'dns.alidns.com@223.5.5.5'],
				defDotUsr: ['dot.pub@1.12.12.21', 'dot.pub@1.12.12.21', 'dot.pub@1.12.12.21']
			},
			{
				key: 'trust', title: '可信 DNS · 代理',
				defTyp: ['tcp', 'tcp', 'dot'],
				defUdpOpt: ['1.1.1.1', '1.1.1.1', '1.1.1.1'],
				defUdpUsr: ['8.8.8.8:53', '8.8.8.8:53', '8.8.8.8:53'],
				defTcpOpt: ['8.8.8.8', '1.1.1.1', '8.8.8.8'],
				defTcpUsr: ['8.8.8.8:53', '8.8.8.8:53', '8.8.8.8:53'],
				defDotOpt: ['dns.google.com@8.8.4.4', 'dns.google.com@8.8.4.4', 'dns.google.com@8.8.4.4'],
				defDotUsr: ['one.one.one.one@1.1.1.1', 'one.one.one.one@1.1.1.1', 'one.one.one.one@1.1.1.1']
			}
		];
		for (var gi = 0; gi < groups.length; gi++) {
			var grp = groups[gi];
			for (var slot = 1; slot <= 3; slot++) {
				var idx = slot - 1;
				var pfx = 'ss_basic_chng_' + grp.key + '_';
				list.push({key: pfx + 'dns_' + slot + '_chk', route: 'china', group: grp.key, slot: slot, part: 'chk', label: grp.title + ' ' + slot + ' · 启用该上游', kind: 'checkbox', defaultValue: '1', restartScope: 'dns_reload'});
				list.push({key: pfx + 'net_' + slot + '_typ', route: 'china', group: grp.key, slot: slot, part: 'typ', label: grp.title + ' ' + slot + ' · 传输协议', kind: 'select', defaultValue: grp.defTyp[idx], restartScope: 'dns_reload'});
				list.push({key: pfx + 'udp_' + slot + '_opt', route: 'china', group: grp.key, slot: slot, part: 'udp_opt', protocol: 'udp', label: grp.title + ' ' + slot + ' · UDP 服务器', kind: 'select', defaultValue: grp.defUdpOpt[idx], restartScope: 'dns_reload'});
				list.push({key: pfx + 'udp_' + slot + '_usr', route: 'china', group: grp.key, slot: slot, part: 'udp_usr', protocol: 'udp', label: grp.title + ' ' + slot + ' · UDP 自定义地址', kind: 'text', defaultValue: grp.defUdpUsr[idx], restartScope: 'dns_reload'});
				list.push({key: pfx + 'tcp_' + slot + '_opt', route: 'china', group: grp.key, slot: slot, part: 'tcp_opt', protocol: 'tcp', label: grp.title + ' ' + slot + ' · TCP 服务器', kind: 'select', defaultValue: grp.defTcpOpt[idx], restartScope: 'dns_reload'});
				list.push({key: pfx + 'tcp_' + slot + '_usr', route: 'china', group: grp.key, slot: slot, part: 'tcp_usr', protocol: 'tcp', label: grp.title + ' ' + slot + ' · TCP 自定义地址', kind: 'text', defaultValue: grp.defTcpUsr[idx], restartScope: 'dns_reload'});
				list.push({key: pfx + 'dot_' + slot + '_opt', route: 'china', group: grp.key, slot: slot, part: 'dot_opt', protocol: 'dot', label: grp.title + ' ' + slot + ' · DOT 服务器', kind: 'select', defaultValue: grp.defDotOpt[idx], restartScope: 'dns_reload'});
				list.push({key: pfx + 'dot_' + slot + '_usr', route: 'china', group: grp.key, slot: slot, part: 'dot_usr', protocol: 'dot', label: grp.title + ' ' + slot + ' · DOT 自定义地址', kind: 'text', defaultValue: grp.defDotUsr[idx], restartScope: 'dns_reload'});
			}
		}
		list.push({key: 'ss_basic_chng_ipv6_drop_direc', route: 'china', label: '过滤直连 AAAA', kind: 'checkbox', defaultValue: '0', restartScope: 'dns_reload'});
		list.push({key: 'ss_basic_chng_ipv6_drop_proxy', route: 'china', label: '过滤代理 AAAA', kind: 'checkbox', defaultValue: '1', restartScope: 'dns_reload'});
		list.push({key: 'ss_basic_smrt', route: 'smart', label: '选择smartdns策略', kind: 'select', defaultValue: '3', restartScope: 'dns_reload'});
		list.push({key: 'ss_basic_smrt_chn_dns', route: 'smart', group: 'chn', label: 'chn 组 DNS', kind: 'smartdns_group', defaultValue: '', restartScope: 'dns_reload'});
		list.push({key: 'ss_basic_smrt_gfw_dns', route: 'smart', group: 'gfw', label: 'gfw 组 DNS', kind: 'smartdns_group', defaultValue: '', restartScope: 'dns_reload'});
		return list;
	}

	var FIELD_INVENTORY = buildFieldInventory();
	var FIELD_META = {};
	var FIELD_KEYS = [];
	for (var fi = 0; fi < FIELD_INVENTORY.length; fi++) {
		FIELD_META[FIELD_INVENTORY[fi].key] = FIELD_INVENTORY[fi];
		FIELD_KEYS.push(FIELD_INVENTORY[fi].key);
	}

	var SENSITIVE_KEY_RE = /(^fss_node_\d+$|^ss_subprof_|^ss_online_links$|^ss_base64_links$|^ss_basic_.*_json$|^ss_basic_.*_pass$|password|passwd|secret|token|cookie|authorization|uuid|public[_-]?key|private[_-]?key|privkey|preshared|pre[_-]?shared[_-]?key|fm_pass|fmpass|finalmask|shortid|subscribe|sub[_-]?url|naive_pass|anytls_pass|hy2_pass|hy2_obfs_pass|wg_secret_key|wg_preshared_key|wg_fm_pass|masque_pass|masque_warp_privkey|l3_finalmask_json|rss_protocol_param|protocol_param|obfs_param|credential|api[_-]?key|ss_subscribe_profile_payload)/i;
	var XRAY_NODE_TYPES = [0, 3, 4, 5, 8, 10];

	function own(o, k) { return o !== null && o !== undefined && hasOwn.call(o, k); }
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
	function isObj(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }
	function strVal(v, dflt) {
		if (v === null || v === undefined) return dflt === undefined ? '' : dflt;
		return String(v);
	}
	function trimStr(v) { return strVal(v, '').replace(/^\s+|\s+$/g, ''); }
	function lowerStr(v) { return strVal(v, '').toLowerCase(); }
	function indexOfArr(arr, item) {
		if (!Array.isArray(arr)) return -1;
		for (var i = 0; i < arr.length; i++) if (arr[i] === item) return i;
		return -1;
	}
	function deepClone(v) {
		var i, out, keys;
		if (Array.isArray(v)) {
			out = [];
			for (i = 0; i < v.length; i++) out.push(deepClone(v[i]));
			return out;
		}
		if (isObj(v)) {
			out = {};
			keys = Object.keys(v);
			for (i = 0; i < keys.length; i++) out[keys[i]] = deepClone(v[keys[i]]);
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
	function uniqueStrings(arr) {
		var out = [], i, s;
		if (!Array.isArray(arr)) return out;
		for (i = 0; i < arr.length; i++) {
			s = strVal(arr[i], '');
			if (s && indexOfArr(out, s) === -1) out.push(s);
		}
		return out;
	}
	function escapeRegExp(s) {
		return String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
	}

	/* Strict UTF-8 Base64 codec (no silent corruption on invalid Base64 or invalid UTF-8). */
	var B64_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

	function utf8EncodeBytes(str) {
		var s = strVal(str, ''), bytes = [], i, c, c2, cp;
		for (i = 0; i < s.length; i++) {
			c = s.charCodeAt(i);
			if (c < 0x80) {
				bytes.push(c);
			} else if (c < 0x800) {
				bytes.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
			} else if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length) {
				c2 = s.charCodeAt(i + 1);
				if (c2 >= 0xdc00 && c2 <= 0xdfff) {
					cp = 0x10000 + ((c - 0xd800) << 10) + (c2 - 0xdc00);
					bytes.push(
						0xf0 | (cp >> 18),
						0x80 | ((cp >> 12) & 0x3f),
						0x80 | ((cp >> 6) & 0x3f),
						0x80 | (cp & 0x3f)
					);
					i++;
				} else {
					bytes.push(0xef, 0xbf, 0xbd);
				}
			} else {
				bytes.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
			}
		}
		return bytes;
	}

	function utf8DecodeBytesStrict(bytes) {
		var out = '', i = 0, b0, b1, b2, b3, cp;
		while (i < bytes.length) {
			b0 = bytes[i++];
			if (b0 < 0x80) {
				out += String.fromCharCode(b0);
			} else if (b0 >= 0xc2 && b0 <= 0xdf) {
				if (i >= bytes.length) return null;
				b1 = bytes[i++];
				if ((b1 & 0xc0) !== 0x80) return null;
				out += String.fromCharCode(((b0 & 0x1f) << 6) | (b1 & 0x3f));
			} else if (b0 >= 0xe0 && b0 <= 0xef) {
				if (i + 1 >= bytes.length) return null;
				b1 = bytes[i++];
				b2 = bytes[i++];
				if ((b1 & 0xc0) !== 0x80 || (b2 & 0xc0) !== 0x80) return null;
				if (b0 === 0xe0 && b1 < 0xa0) return null;
				if (b0 === 0xed && b1 >= 0xa0) return null;
				out += String.fromCharCode(((b0 & 0x0f) << 12) | ((b1 & 0x3f) << 6) | (b2 & 0x3f));
			} else if (b0 >= 0xf0 && b0 <= 0xf4) {
				if (i + 2 >= bytes.length) return null;
				b1 = bytes[i++];
				b2 = bytes[i++];
				b3 = bytes[i++];
				if ((b1 & 0xc0) !== 0x80 || (b2 & 0xc0) !== 0x80 || (b3 & 0xc0) !== 0x80) return null;
				if (b0 === 0xf0 && b1 < 0x90) return null;
				if (b0 === 0xf4 && b1 >= 0x90) return null;
				cp = ((b0 & 0x07) << 18) | ((b1 & 0x3f) << 12) | ((b2 & 0x3f) << 6) | (b3 & 0x3f);
				cp -= 0x10000;
				out += String.fromCharCode(0xd800 + (cp >> 10), 0xdc00 + (cp & 0x3ff));
			} else {
				return null;
			}
		}
		return out;
	}

	function base64EncodeUtf8(str) {
		var bytes = utf8EncodeBytes(str), out = '', i, b0, b1, b2, has1, has2;
		for (i = 0; i < bytes.length; i += 3) {
			b0 = bytes[i];
			has1 = i + 1 < bytes.length;
			has2 = i + 2 < bytes.length;
			b1 = has1 ? bytes[i + 1] : 0;
			b2 = has2 ? bytes[i + 2] : 0;
			out += B64_CHARS.charAt(b0 >> 2);
			out += B64_CHARS.charAt(((b0 & 3) << 4) | (b1 >> 4));
			out += has1 ? B64_CHARS.charAt(((b1 & 15) << 2) | (b2 >> 6)) : '=';
			out += has2 ? B64_CHARS.charAt(b2 & 63) : '=';
		}
		return out;
	}

	function base64DecodeUtf8Strict(raw) {
		if (typeof raw !== 'string') return {ok: false, text: '', code: 'INVALID_BASE64'};
		var cleaned = raw.replace(/\s+/g, '');
		if (cleaned === '') return {ok: true, text: '', code: null};
		if ((cleaned.length % 4) === 1) return {ok: false, text: '', code: 'INVALID_BASE64'};
		if (!/^[A-Za-z0-9+/]+={0,2}$/.test(cleaned)) return {ok: false, text: '', code: 'INVALID_BASE64'};
		var padPos = cleaned.indexOf('=');
		if (padPos !== -1) {
			var padTail = cleaned.slice(padPos);
			if (padTail !== '=' && padTail !== '==') return {ok: false, text: '', code: 'INVALID_BASE64'};
			if ((cleaned.length % 4) !== 0) return {ok: false, text: '', code: 'INVALID_BASE64'};
		}
		var bytes = [], buf = 0, bits = 0, i, c, v;
		for (i = 0; i < cleaned.length; i++) {
			c = cleaned.charAt(i);
			if (c === '=') break;
			v = B64_CHARS.indexOf(c);
			if (v < 0) return {ok: false, text: '', code: 'INVALID_BASE64'};
			buf = (buf << 6) | v;
			bits += 6;
			if (bits >= 8) {
				bits -= 8;
				bytes.push((buf >> bits) & 0xff);
			}
		}
		/* Reject non-zero trailing pad bits */
		if (bits > 0 && ((buf & ((1 << bits) - 1)) !== 0)) {
			return {ok: false, text: '', code: 'INVALID_BASE64'};
		}
		var text = utf8DecodeBytesStrict(bytes);
		if (text === null) return {ok: false, text: '', code: 'INVALID_UTF8'};
		return {ok: true, text: text, code: null};
	}

	/* Complete secret redaction preserving ordinary non-secret ss_dnsmasq comments and directives. */
	function collectSplitSecretTokens(extraSecrets) {
		var tokens = [];
		if (!Array.isArray(extraSecrets)) return tokens;
		var genericWords = {bearer: 1, basic: 1, token: 1, digest: 1, cookie: 1, authorization: 1, https: 1, http: 1, password: 1, secret: 1};
		for (var i = 0; i < extraSecrets.length; i++) {
			var sec = strVal(extraSecrets[i], '');
			if (sec.length >= 4 && indexOfArr(tokens, sec) === -1) tokens.push(sec);
			if (sec.length >= 8 && /[\s:=@?&]/.test(sec)) {
				var parts = sec.split(/[\s:=@?&;,/"'<>]+/);
				for (var j = 0; j < parts.length; j++) {
					var pt = parts[j];
					if (pt.length >= 6 && !genericWords[lowerStr(pt)] && indexOfArr(tokens, pt) === -1) {
						tokens.push(pt);
					}
				}
			}
		}
		tokens.sort(function(a, b) { return b.length - a.length; });
		return tokens;
	}

	function redactText(input, extraSecrets) {
		var s = strVal(input, '');
		if (!s) return '';
		/* Proxy share URIs */
		s = s.replace(/\b(?:ss|ssr|vmess|vless|trojan|hy2|hysteria2|tuic|anytls|naive\+https|naive\+quic|wg|wireguard|masque|socks5|socks5h):\/\/[^\s"'<>]+/gi, '[REDACTED_URI]');
		/* HTTP(S) URLs with credentials, query tokens, or subscription paths */
		s = s.replace(/https?:\/\/[^@\s"'<>]+@[^\s"'<>]+/gi, '[REDACTED_URL]');
		s = s.replace(/https?:\/\/[^\s"'<>]*(?:subscribe|sub(?![a-z])|token|auth|secret|key|pass|uuid)[^\s"'<>]*/gi, '[REDACTED_URL]');
		/* HTTP Authorization & Cookie headers + standalone Bearer / Basic / Token credentials */
		s = s.replace(/\bauthorization\s*:\s*(?:(?:bearer|basic|token|digest)\s+)?([^\s"',;<>}\]]+)/gi, function(m, val) {
			if (val.slice(0, 9) === '[REDACTED') return m;
			return 'Authorization: [REDACTED]';
		});
		s = s.replace(/(^|[\s"'({\[,;:=])(Bearer|Basic|Token)\s+([A-Za-z0-9._~+\/=-]{6,})/gi, '$1$2 [REDACTED]');
		s = s.replace(/\b((?:Set-)?Cookie)\s*:\s*([^\r\n"'<>}\]]+)/gi, function(m, k, val) {
			if (trimStr(val).slice(0, 9) === '[REDACTED') return m;
			return k + ': [REDACTED]';
		});
		/* Quoted & JSON credential/token key=value or "key":"value" pairs */
		s = s.replace(/(["']?)\b(password|passwd|secret|token|cookie|authorization|api[_-]?key|private[_-]?key|public[_-]?key|uuid|shortid|subscribe[_-]?url|sub[_-]?url|rss_protocol_param|protocol_param|obfs_param|credential)\1\s*([:=])\s*(["'])([^"'\r\n]*)\4/gi, '$1$2$1$3$4[REDACTED]$4');
		/* Unquoted credential / token key=value pairs (preserves ordinary dnsmasq address=/domain/ip & comments) */
		s = s.replace(/\b(password|passwd|secret|token|cookie|authorization|bearer|api[_-]?key|private[_-]?key|public[_-]?key|uuid|shortid|subscribe[_-]?url|sub[_-]?url|rss_protocol_param|protocol_param|obfs_param|credential)\s*([:=])\s*([^\s,;&"'<>}\]]+)/gi, function(m, k, sep, val) {
			if (val.slice(0, 9) === '[REDACTED') return m;
			return k + sep + '[REDACTED]';
		});
		var extraList = collectSplitSecretTokens(extraSecrets);
		for (var i = 0; i < extraList.length; i++) {
			s = s.replace(new RegExp(escapeRegExp(extraList[i]), 'g'), '[REDACTED]');
		}
		return s;
	}

	function redactTree(value, extraSecrets) {
		var i, out, keys, k;
		if (value === null || value === undefined) return value;
		if (typeof value === 'string') return redactText(value, extraSecrets);
		if (typeof value === 'number' || typeof value === 'boolean') return value;
		if (Array.isArray(value)) {
			out = [];
			for (i = 0; i < value.length; i++) out.push(redactTree(value[i], extraSecrets));
			return out;
		}
		if (isObj(value)) {
			out = {};
			keys = Object.keys(value);
			for (i = 0; i < keys.length; i++) {
				k = keys[i];
				if (SENSITIVE_KEY_RE.test(k)) {
					out[k] = '[REDACTED]';
				} else {
					out[k] = redactTree(value[k], extraSecrets);
				}
			}
			return out;
		}
		return value;
	}

	function sanitizeSourceLabel(raw, extraSecrets) {
		var s = trimStr(raw);
		if (!s) return 'local';
		if (/^https?:\/\//i.test(s) || /@/.test(s) || /\?/.test(s)) {
			return 'subscription_source';
		}
		s = redactText(s, extraSecrets);
		if (s.indexOf('[REDACTED') !== -1) return 'subscription_source';
		return s.replace(/[^A-Za-z0-9_.:-\u4e00-\u9fa5]/g, '_').slice(0, 48) || 'local';
	}

	/* Address, port & DNS token validation (aligned with ssconfig.sh::fss_dns_sanitize_token & ss_base_dns.sh). */
	function sanitizeDnsToken(raw) {
		var s = strVal(raw, '');
		if (!s) return null;
		for (var i = 0; i < s.length; i++) {
			var code = s.charCodeAt(i);
			if (code < 32 || code === 127) return null;
		}
		if (/[\s#;"'`$\\<>()|]/.test(s)) return null;
		return s;
	}

	function validPort(portStr) {
		var s = strVal(portStr, '');
		if (!/^[1-9][0-9]{0,4}$/.test(s)) return false;
		var n = Number(s);
		return n >= 1 && n <= 65535;
	}

	function validIpv4(s) {
		if (Acl && typeof Acl.validIpv4Host === 'function') return Acl.validIpv4Host(s);
		if (typeof s !== 'string') return false;
		var parts = s.split('.');
		if (parts.length !== 4) return false;
		for (var i = 0; i < 4; i++) {
			if (!/^(0|[1-9][0-9]{0,2})$/.test(parts[i])) return false;
			if (Number(parts[i]) > 255) return false;
		}
		return true;
	}

	function validIpv6(s) {
		if (Acl && typeof Acl.validIpv6 === 'function') return Acl.validIpv6(s);
		if (typeof s !== 'string' || !s || !/^[0-9A-Fa-f:]+$/.test(s) || s.indexOf(':::') !== -1) return false;
		var d = s.split('::');
		if (d.length > 2) return false;
		var l = d[0] === '' ? [] : d[0].split(':');
		var r = (d.length === 1 || d[1] === '') ? [] : d[1].split(':');
		if (d.length === 1 && l.length !== 8) return false;
		if (d.length === 2 && (l.length + r.length) >= 8) return false;
		var all = l.concat(r);
		for (var i = 0; i < all.length; i++) {
			if (!/^[0-9A-Fa-f]{1,4}$/.test(all[i])) return false;
		}
		return true;
	}

	function validDomain(s) {
		var d = lowerStr(trimStr(s)).replace(/\.$/, '');
		if (!d || d.length > 253 || d.indexOf('..') !== -1) return false;
		if (validIpv4(d) || d.indexOf(':') !== -1) return false;
		return /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/.test(d);
	}

	function isIpv6AddressString(addr) {
		var s = trimStr(addr);
		if (!s) return false;
		if (s.indexOf('@') !== -1) {
			var ipPart = s.slice(s.indexOf('@') + 1);
			return isIpv6AddressString(ipPart);
		}
		if (s.indexOf('tls://') === 0) s = s.slice(6);
		if (s.charAt(0) === '[') {
			var end = s.indexOf(']');
			if (end > 1) return validIpv6(s.slice(1, end));
		}
		if (validIpv6(s)) return true;
		return false;
	}

	function parseIpOptionalPort(raw) {
		var s = trimStr(raw);
		if (!s) return null;
		if (s.charAt(0) === '[') {
			var m6 = /^\[([0-9A-Fa-f:]+)\](?::([0-9]+))?$/.exec(s);
			if (!m6) return null;
			if (!validIpv6(m6[1])) return null;
			if (m6[2] !== undefined && !validPort(m6[2])) return null;
			return {ip: m6[1], port: m6[2] ? Number(m6[2]) : null, net: 'ipv6'};
		}
		if (validIpv4(s)) return {ip: s, port: null, net: 'ipv4'};
		if (validIpv6(s)) return {ip: s, port: null, net: 'ipv6'};
		var m4 = /^([0-9.]+):([0-9]+)$/.exec(s);
		if (m4 && validIpv4(m4[1]) && validPort(m4[2])) {
			return {ip: m4[1], port: Number(m4[2]), net: 'ipv4'};
		}
		return null;
	}

	function validateChinaUpstreamAddress(protocol, rawValue) {
		var proto = lowerStr(trimStr(protocol));
		var trimmed = trimStr(rawValue);
		if (!trimmed) {
			return {ok: false, code: 'EMPTY_CUSTOM_UPSTREAM', message: '自定义 DNS 地址不能为空', normalized: ''};
		}
		if (sanitizeDnsToken(trimmed) === null) {
			return {ok: false, code: 'INVALID_DNS_TOKEN', message: 'DNS 地址包含非法空白、换行或注入字符', normalized: ''};
		}
		if (proto === 'udp' || proto === 'tcp') {
			if (trimmed.indexOf('@') !== -1 || trimmed.indexOf('://') !== -1) {
				return {ok: false, code: 'INVALID_UPSTREAM_ADDRESS', message: proto.toUpperCase() + ' 上游仅接受 IPv4/IPv6 地址及可选端口（如 114.114.114.114 或 8.8.8.8:53 或 [2400:3200::1]:53）', normalized: ''};
			}
			var parsed = parseIpOptionalPort(trimmed);
			if (!parsed) {
				return {ok: false, code: 'INVALID_UPSTREAM_ADDRESS', message: proto.toUpperCase() + ' 自定义地址或端口格式无效', normalized: ''};
			}
			return {ok: true, code: null, message: '', normalized: trimmed, net: parsed.net, ip: parsed.ip, port: parsed.port || 53};
		}
		if (proto === 'dot') {
			var body = trimmed;
			if (body.indexOf('tls://') === 0) body = body.slice(6);
			if (body.indexOf('://') !== -1 || body.indexOf('/') !== -1) {
				return {ok: false, code: 'INVALID_DOT_ADDRESS', message: 'DoT 上游仅接受 host@ip[:port] 或 tls://host[@ip][:port] 格式', normalized: ''};
			}
			var atIdx = body.indexOf('@');
			if (atIdx !== -1) {
				if (body.indexOf('@', atIdx + 1) !== -1) {
					return {ok: false, code: 'INVALID_DOT_ADDRESS', message: 'DoT 地址包含多个 @ 分隔符', normalized: ''};
				}
				var hostPart = body.slice(0, atIdx);
				var ipPart = body.slice(atIdx + 1);
				if (!validDomain(hostPart)) {
					return {ok: false, code: 'INVALID_DOT_ADDRESS', message: 'DoT 主机名无效（需为合法域名）', normalized: ''};
				}
				var parsedIp = parseIpOptionalPort(ipPart);
				if (!parsedIp) {
					return {ok: false, code: 'INVALID_DOT_ADDRESS', message: 'DoT 目标 IP 或端口无效', normalized: ''};
				}
				return {
					ok: true, code: null, message: '', normalized: trimmed,
					host: lowerStr(hostPart), ip: parsedIp.ip, port: parsedIp.port || 853, net: parsedIp.net
				};
			}
			/* Allow tls://hostname[:port] matching ss_base_dns.sh */
			if (trimmed.indexOf('tls://') === 0) {
				var colonIdx = body.lastIndexOf(':');
				var dHost = body;
				var dPort = 853;
				if (colonIdx !== -1) {
					dHost = body.slice(0, colonIdx);
					var pText = body.slice(colonIdx + 1);
					if (!validPort(pText)) {
						return {ok: false, code: 'INVALID_DOT_ADDRESS', message: 'DoT 端口必须在 1-65535 之间', normalized: ''};
					}
					dPort = Number(pText);
				}
				if (!validDomain(dHost)) {
					return {ok: false, code: 'INVALID_DOT_ADDRESS', message: 'DoT 域名格式无效', normalized: ''};
				}
				return {ok: true, code: null, message: '', normalized: trimmed, host: lowerStr(dHost), ip: '', port: dPort, net: 'ipv4'};
			}
			return {ok: false, code: 'INVALID_DOT_ADDRESS', message: 'DoT 自定义地址需使用 host@ip（如 dot.pub@1.12.12.21）或 tls://host@ip 格式', normalized: ''};
		}
		return {ok: false, code: 'INVALID_PROTOCOL', message: '不支持的传输协议', normalized: ''};
	}

	/* Catalog builder from dns_servers.json.js (ChinaDNS-NG + SmartDNS + ISP carrier DNS). */
	function resolveCatalogSource(optData, globalName, fallbackData) {
		if (isObj(optData)) return optData;
		if (root && isObj(root[globalName])) return root[globalName];
		return fallbackData;
	}

	function normalizeSmartdnsItem(item) {
		if (!isObj(item)) return null;
		var proto = lowerStr(trimStr(item.proto || ''));
		if (proto !== 'udp' && proto !== 'tcp' && proto !== 'dot') return null;
		var kind = item.kind === 'isp' ? 'isp' : 'preset';
		var enabled = item.enabled === false || String(item.enabled) === '0' ? false : true;
		var out = {
			id: strVal(item.id, ''),
			proto: proto,
			provider: strVal(item.provider, ''),
			description: strVal(item.description, ''),
			kind: kind,
			isp: item.isp === 1 || String(item.isp) === '1' || kind === 'isp' ? 1 : 0,
			enabled: enabled
		};
		if (kind === 'isp') {
			var slot = strVal(item.slot, '');
			if (slot !== '1' && slot !== '2') return null;
			out.slot = slot;
			out.id = out.id || ('isp_udp_' + slot);
			out.net = strVal(item.net, 'ipv4') === 'ipv6' ? 'ipv6' : 'ipv4';
			if (!out.provider) out.provider = 'ISP DNS ' + slot;
			return out;
		}
		if (proto === 'dot') {
			var host = trimStr(item.host || '');
			var hostIp = trimStr(item.host_ip || item.hostIp || '');
			if (!host && item.addr && String(item.addr).indexOf('@') !== -1) {
				var sp = String(item.addr).split('@');
				host = trimStr(sp[0]);
				hostIp = trimStr(sp.slice(1).join('@'));
			}
			var dotPort = parseInt(item.port || 853, 10) || 853;
			if (!host || !hostIp || sanitizeDnsToken(host) === null || sanitizeDnsToken(hostIp) === null) return null;
			out.host = host;
			out.host_ip = hostIp;
			out.port = dotPort;
			out.net = (strVal(item.net, '') === 'ipv6' || hostIp.indexOf(':') !== -1) ? 'ipv6' : 'ipv4';
			out.id = out.id || ('dot_' + host + '_' + hostIp + '_' + dotPort);
			return out;
		}
		var addr = trimStr(item.addr || item.address || '');
		var port = parseInt(item.port || 53, 10) || 53;
		if (!addr || sanitizeDnsToken(addr) === null) return null;
		out.addr = addr;
		out.port = port;
		out.net = (strVal(item.net, '') === 'ipv6' || addr.indexOf(':') !== -1) ? 'ipv6' : 'ipv4';
		out.id = out.id || (proto + '_' + addr + '_' + port);
		return out;
	}

	function smartdnsItemDedupKey(item) {
		var n = normalizeSmartdnsItem(item);
		if (!n) return '';
		if (n.kind === 'isp') return 'isp:' + n.slot;
		if (n.proto === 'dot') return 'dot:' + lowerStr(n.host) + '@' + lowerStr(n.host_ip) + ':' + n.port;
		return n.proto + ':' + lowerStr(n.addr) + ':' + n.port;
	}

	function stripSmartdnsForStorage(item) {
		var n = normalizeSmartdnsItem(item);
		if (!n) return null;
		var out = {
			id: n.id,
			proto: n.proto,
			provider: n.provider,
			description: n.description,
			kind: n.kind,
			isp: n.isp,
			net: n.net
		};
		if (n.kind === 'isp') {
			out.slot = n.slot;
		} else if (n.proto === 'dot') {
			out.host = n.host;
			out.host_ip = n.host_ip;
			out.port = n.port;
		} else {
			out.addr = n.addr;
			out.port = n.port;
		}
		if (n.enabled === false) out.enabled = false;
		return out;
	}

	function buildCatalog(chinaData, trustData, opts) {
		opts = isObj(opts) ? opts : {};
		var ipv6Available = opts.ipv6Available !== false;
		var ispDns1 = trimStr(opts.ispDns1 || '');
		var ispDns2 = trimStr(opts.ispDns2 || '');
		var cSrc = resolveCatalogSource(chinaData, 'china_dnsData', FALLBACK_CHINA_DNS_DATA);
		var tSrc = resolveCatalogSource(trustData, 'trust_dnsData', FALLBACK_TRUST_DNS_DATA);
		var ipv6HiddenCount = 0;

		function buildChinaNgProtoList(src, proto, includeIsp) {
			var list = [];
			var seen = {};
			if (includeIsp && proto === 'udp') {
				var isps = [
					{addr: ispDns1, desc: '主用DNS', slot: '1'},
					{addr: ispDns2, desc: '备用DNS', slot: '2'}
				];
				for (var ii = 0; ii < isps.length; ii++) {
					var ia = isps[ii].addr;
					if (!ia || sanitizeDnsToken(ia) === null) continue;
					var iNet = ia.indexOf(':') !== -1 ? 'ipv6' : 'ipv4';
					if (!ipv6Available && iNet === 'ipv6') {
						ipv6HiddenCount++;
						continue;
					}
					if (!seen[ia]) {
						seen[ia] = true;
						list.push({
							value: ia,
							addr: ia,
							provider: '运营商DNS',
							description: isps[ii].desc,
							net: iNet,
							protocol: 'udp',
							isIsp: true,
							slot: isps[ii].slot,
							label: ia + ' (' + isps[ii].desc + ')'
						});
					}
				}
			}
			var providers = Object.keys(src || {});
			for (var p = 0; p < providers.length; p++) {
				var prov = providers[p];
				var servers = Array.isArray(src[prov]) ? src[prov] : [];
				for (var j = 0; j < servers.length; j++) {
					var srv = servers[j] || {};
					var addr = trimStr(srv.addr || '');
					if (!addr) continue;
					var hasAt = addr.indexOf('@') !== -1;
					var matchProto = false;
					if (proto === 'udp') matchProto = !hasAt && (srv.type === 1 || srv.type === 3);
					else if (proto === 'tcp') matchProto = !hasAt && (srv.type === 2 || srv.type === 3);
					else if (proto === 'dot') matchProto = (srv.type === 4 || hasAt);
					if (!matchProto) continue;
					var net = (srv.net === 'ipv6' || isIpv6AddressString(addr)) ? 'ipv6' : 'ipv4';
					if (!ipv6Available && net === 'ipv6') {
						ipv6HiddenCount++;
						continue;
					}
					if (seen[addr]) continue;
					seen[addr] = true;
					var desc = strVal(srv.description, '');
					list.push({
						value: addr,
						addr: addr,
						provider: prov,
						description: desc,
						net: net,
						protocol: proto,
						isIsp: false,
						label: desc ? (addr + ' - ' + desc) : addr
					});
				}
			}
			list.push({
				value: CUSTOM_OPT_VALUE,
				addr: '',
				provider: '自定义DNS',
				description: '',
				net: 'all',
				protocol: proto,
				isCustom: true,
				label: '自定义DNS'
			});
			return list;
		}

		function buildSmartList(groupKey, src) {
			var list = [];
			var byId = {};
			var seenKey = {};
			function reg(rawItem) {
				var norm = normalizeSmartdnsItem(rawItem);
				if (!norm) return;
				if (!ipv6Available && norm.net === 'ipv6') {
					ipv6HiddenCount++;
					return;
				}
				var dk = smartdnsItemDedupKey(norm);
				if (seenKey[dk]) return;
				seenKey[dk] = true;
				byId[norm.id] = norm;
				list.push(norm);
			}
			if (groupKey === 'chn') {
				if (ispDns1) {
					reg({
						id: 'isp_udp_1', proto: 'udp', provider: 'ISP DNS 1', description: '主用DNS',
						kind: 'isp', slot: '1', isp: 1, net: ispDns1.indexOf(':') !== -1 ? 'ipv6' : 'ipv4'
					});
				}
				if (ispDns2) {
					reg({
						id: 'isp_udp_2', proto: 'udp', provider: 'ISP DNS 2', description: '备用DNS',
						kind: 'isp', slot: '2', isp: 1, net: ispDns2.indexOf(':') !== -1 ? 'ipv6' : 'ipv4'
					});
				}
			}
			var providers = Object.keys(src || {});
			for (var p = 0; p < providers.length; p++) {
				var prov = providers[p];
				var servers = Array.isArray(src[prov]) ? src[prov] : [];
				for (var j = 0; j < servers.length; j++) {
					var srv = servers[j] || {};
					var addr = trimStr(srv.addr || '');
					if (!addr) continue;
					var hasAt = addr.indexOf('@') !== -1;
					var net = (srv.net === 'ipv6' || isIpv6AddressString(addr)) ? 'ipv6' : 'ipv4';
					var desc = strVal(srv.description, '');
					if (!hasAt && (srv.type === 1 || srv.type === 3)) {
						reg({proto: 'udp', provider: prov, description: desc, kind: 'preset', addr: addr, port: 53, net: net});
					}
					if (!hasAt && (srv.type === 2 || srv.type === 3)) {
						reg({proto: 'tcp', provider: prov, description: desc, kind: 'preset', addr: addr, port: 53, net: net});
					}
					if (srv.type === 4 || hasAt) {
						var sp = addr.split('@');
						if (sp.length >= 2) {
							reg({proto: 'dot', provider: prov, description: desc, kind: 'preset', host: sp[0], host_ip: sp.slice(1).join('@'), port: 853, net: net});
						}
					}
				}
			}
			return {items: list, byId: byId};
		}

		var smChn = buildSmartList('chn', cSrc);
		var smGfw = buildSmartList('gfw', tSrc);
		return {
			ipv6Available: ipv6Available,
			ipv6HiddenCount: ipv6HiddenCount,
			china: {
				udp: buildChinaNgProtoList(cSrc, 'udp', true),
				tcp: buildChinaNgProtoList(cSrc, 'tcp', false),
				dot: buildChinaNgProtoList(cSrc, 'dot', false)
			},
			trust: {
				udp: buildChinaNgProtoList(tSrc, 'udp', false),
				tcp: buildChinaNgProtoList(tSrc, 'tcp', false),
				dot: buildChinaNgProtoList(tSrc, 'dot', false)
			},
			smartdns: {
				chn: smChn.items,
				gfw: smGfw.items,
				byId: {chn: smChn.byId, gfw: smGfw.byId}
			}
		};
	}

	function defaultSmartdnsItems(groupKey, catalog, kv) {
		var useIsp = !isObj(kv) || kv.ss_basic_add_ispdns !== '0';
		var ids;
		if (groupKey === 'chn') {
			ids = [
				(useIsp && catalog.smartdns.byId.chn.isp_udp_1) ? 'isp_udp_1' : 'udp_117.50.10.10_53',
				(useIsp && catalog.smartdns.byId.chn.isp_udp_2) ? 'isp_udp_2' : 'udp_117.50.60.30_53',
				'udp_223.5.5.5_53',
				'udp_119.29.29.29_53',
				'udp_114.114.114.114_53',
				'udp_180.184.1.1_53',
				'udp_1.2.4.8_53',
				'udp_180.76.76.76_53'
			];
		} else {
			ids = ['tcp_8.8.8.8_53', 'tcp_1.1.1.1_53'];
		}
		var out = [];
		var map = catalog.smartdns.byId[groupKey] || {};
		for (var i = 0; i < ids.length; i++) {
			if (map[ids[i]]) out.push(deepClone(map[ids[i]]));
		}
		if (!out.length && catalog.smartdns[groupKey].length) {
			out.push(deepClone(catalog.smartdns[groupKey][0]));
		}
		return out;
	}

	/* Parse SmartDNS j1:<b64> group WITHOUT silently truncating >16 existing items or dropping IPv6 items. */
	function parseSmartdnsGroup(rawStored, groupKey, catalog, opts) {
		opts = isObj(opts) ? opts : {};
		var ipv6Available = opts.ipv6Available !== false;
		var raw = trimStr(rawStored || '');
		if (!raw) {
			var defs = defaultSmartdnsItems(groupKey, catalog, opts.kv || {});
			return {
				ok: true, version: 1, items: defs, corrupt: false, fromDefault: true,
				overLimit: false, preservedIpv6Count: 0, error: null
			};
		}
		var encoded = raw;
		if (encoded.indexOf(SMARTDNS_STORAGE_PREFIX) === 0) {
			encoded = encoded.slice(SMARTDNS_STORAGE_PREFIX.length);
		}
		var dec = base64DecodeUtf8Strict(encoded);
		if (!dec.ok) {
			return {
				ok: false, version: 1, items: [], corrupt: true, fromDefault: false,
				overLimit: false, preservedIpv6Count: 0,
				error: {group: groupKey, field: 'ss_basic_smrt_' + groupKey + '_dns', code: 'INVALID_SMARTDNS_GROUP_ENCODING', message: 'SmartDNS ' + groupKey + ' 组存储编码损坏，请检查并重新选择上游'}
			};
		}
		var parsed = null;
		try {
			parsed = JSON.parse(dec.text);
		} catch (e) {
			return {
				ok: false, version: 1, items: [], corrupt: true, fromDefault: false,
				overLimit: false, preservedIpv6Count: 0,
				error: {group: groupKey, field: 'ss_basic_smrt_' + groupKey + '_dns', code: 'INVALID_SMARTDNS_GROUP_JSON', message: 'SmartDNS ' + groupKey + ' 组 JSON 数据格式无效'}
			};
		}
		if (!isObj(parsed) || !Array.isArray(parsed.items)) {
			return {
				ok: false, version: 1, items: [], corrupt: true, fromDefault: false,
				overLimit: false, preservedIpv6Count: 0,
				error: {group: groupKey, field: 'ss_basic_smrt_' + groupKey + '_dns', code: 'INVALID_SMARTDNS_GROUP_JSON', message: 'SmartDNS ' + groupKey + ' 组缺少 items 数组'}
			};
		}
		var seen = {};
		var items = [];
		var preservedIpv6 = 0;
		for (var i = 0; i < parsed.items.length; i++) {
			var norm = normalizeSmartdnsItem(parsed.items[i]);
			if (!norm) continue;
			var dk = smartdnsItemDedupKey(norm);
			if (seen[dk]) continue;
			seen[dk] = true;
			if (!ipv6Available && norm.net === 'ipv6') preservedIpv6++;
			items.push(norm);
		}
		var overLimit = items.length > SMARTDNS_GROUP_LIMIT;
		return {
			ok: items.length >= 1 && !overLimit,
			version: 1,
			items: items,
			corrupt: false,
			fromDefault: false,
			overLimit: overLimit,
			preservedIpv6Count: preservedIpv6,
			error: items.length === 0
				? {group: groupKey, field: 'ss_basic_smrt_' + groupKey + '_dns', code: 'GROUP_MIN_UPSTREAMS', message: 'SmartDNS ' + groupKey + ' 组至少需要 1 台 DNS 服务器'}
				: (overLimit ? {group: groupKey, field: 'ss_basic_smrt_' + groupKey + '_dns', code: 'SMARTDNS_GROUP_LIMIT_EXCEEDED', message: 'SmartDNS ' + groupKey + ' 组包含 ' + items.length + ' 台服务器（超过上限 16 台），已保留既有组未截断，请先移除多余项'} : null)
		};
	}

	function encodeSmartdnsGroup(items) {
		var clean = [];
		var seen = {};
		var arr = Array.isArray(items) ? items : [];
		for (var i = 0; i < arr.length; i++) {
			var st = stripSmartdnsForStorage(arr[i]);
			if (!st) continue;
			var dk = smartdnsItemDedupKey(st);
			if (seen[dk]) continue;
			seen[dk] = true;
			clean.push(st);
		}
		return SMARTDNS_STORAGE_PREFIX + base64EncodeUtf8(JSON.stringify({version: 1, items: clean}));
	}

	function isXrayPrimaryCore(rawKv, nodes, mode) {
		rawKv = isObj(rawKv) ? rawKv : {};
		if (String(mode) === '7') return true;
		if (strVal(rawKv.ss_basic_v2ray_use_json, '0') === '1' || strVal(rawKv.ss_basic_xray_use_json, '0') === '1') return true;
		var tRaw = rawKv.ss_basic_type;
		if (tRaw === undefined || tRaw === null || String(tRaw) === '') {
			var curId = trimStr(rawKv.ssconf_basic_node || '');
			if (curId && Array.isArray(nodes)) {
				for (var i = 0; i < nodes.length; i++) {
					var nd = nodes[i];
					if (isObj(nd) && (String(nd.locator) === curId || String(nd._id) === curId || String(nd.uid) === curId)) {
						tRaw = nd.type;
						break;
					}
				}
			}
		}
		if (tRaw === undefined || tRaw === null || String(tRaw) === '') return true;
		var tNum = Number(tRaw);
		if (!isFinite(tNum)) return false;
		return indexOfArr(XRAY_NODE_TYPES, tNum) !== -1;
	}

	var SHA256_K = [
		0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
		0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
		0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
		0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
		0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
		0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
		0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
		0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
	];

	function canonicalJson(v) {
		var i, keys, parts;
		if (v === null || v === undefined) return 'null';
		if (Array.isArray(v)) {
			parts = [];
			for (i = 0; i < v.length; i++) parts.push(canonicalJson(v[i]));
			return '[' + parts.join(',') + ']';
		}
		if (isObj(v)) {
			keys = Object.keys(v).sort();
			parts = [];
			for (i = 0; i < keys.length; i++) {
				if (v[keys[i]] === undefined) continue;
				parts.push(JSON.stringify(keys[i]) + ':' + canonicalJson(v[keys[i]]));
			}
			return '{' + parts.join(',') + '}';
		}
		return JSON.stringify(v);
	}

	function sha256Hex(str) {
		var bytes = utf8EncodeBytes(strVal(str, ''));
		var bitLen = bytes.length * 8;
		bytes.push(0x80);
		while ((bytes.length % 64) !== 56) bytes.push(0);
		var hi = Math.floor(bitLen / 4294967296);
		var lo = bitLen >>> 0;
		bytes.push((hi >>> 24) & 0xff, (hi >>> 16) & 0xff, (hi >>> 8) & 0xff, hi & 0xff);
		bytes.push((lo >>> 24) & 0xff, (lo >>> 16) & 0xff, (lo >>> 8) & 0xff, lo & 0xff);
		var h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
		var h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
		var w = new Array(64);
		var off, i, a, b, c, d, e, f, g, h, s0, s1, ch, temp1, temp2, maj;
		for (off = 0; off < bytes.length; off += 64) {
			for (i = 0; i < 16; i++) {
				w[i] = ((bytes[off + i * 4] << 24) | (bytes[off + i * 4 + 1] << 16) |
					(bytes[off + i * 4 + 2] << 8) | bytes[off + i * 4 + 3]) >>> 0;
			}
			for (i = 16; i < 64; i++) {
				s0 = (((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^ ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >>> 3)) >>> 0;
				s1 = (((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^ ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >>> 10)) >>> 0;
				w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
			}
			a = h0; b = h1; c = h2; d = h3; e = h4; f = h5; g = h6; h = h7;
			for (i = 0; i < 64; i++) {
				s1 = (((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7))) >>> 0;
				ch = ((e & f) ^ ((~e) & g)) >>> 0;
				temp1 = (h + s1 + ch + SHA256_K[i] + w[i]) >>> 0;
				s0 = (((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))) >>> 0;
				maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
				temp2 = (s0 + maj) >>> 0;
				h = g; g = f; f = e; e = (d + temp1) >>> 0;
				d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
			}
			h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
			h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
		}
		var hs = [h0, h1, h2, h3, h4, h5, h6, h7];
		var out = '';
		for (i = 0; i < 8; i++) {
			var hx = hs[i].toString(16);
			while (hx.length < 8) hx = '0' + hx;
			out += hx;
		}
		return out;
	}

	function hasRuleIpv6Policy(rules, mode) {
		if (String(mode) !== '7' || !Array.isArray(rules)) return false;
		for (var i = 0; i < rules.length; i++) {
			var r = rules[i];
			if (!isObj(r) || r.enabled === false || String(r.enabled) === '0') continue;
			var m6 = lowerStr(trimStr(r.ipv6_mode || r.ipv6Mode || ''));
			if (m6 === 'node' || m6 === 'reject') return true;
		}
		return false;
	}

	function deriveRejectFwFallback(rawKv, nodes, mode, outbound, rules) {
		rawKv = isObj(rawKv) ? rawKv : {};
		if (lowerStr(trimStr(outbound)) !== 'node') return false;
		if (!isXrayPrimaryCore(rawKv, nodes, mode)) return true;
		var targetId = trimStr(rawKv.ss_basic_proxy_ipv6_node || '');
		if (!targetId) {
			return !hasRuleIpv6Policy(rules, mode);
		}
		if (Array.isArray(nodes) && nodes.length > 0) {
			var found = null;
			for (var i = 0; i < nodes.length; i++) {
				var n = nodes[i];
				if (!isObj(n)) continue;
				if (String(n.locator) === targetId || String(n._id) === targetId || String(n.uid) === targetId) {
					found = n;
					break;
				}
			}
			if (!found) return !hasRuleIpv6Policy(rules, mode);
			var ft = found.type !== undefined && found.type !== '' ? Number(found.type) : 0;
			if (isFinite(ft) && indexOfArr(XRAY_NODE_TYPES, ft) === -1) return !hasRuleIpv6Policy(rules, mode);
		}
		return false;
	}

	/* ChinaDNS-NG AAAA proxy drop lock matching Module_shadowsocks.asp::sync_chinadns_ipv6_drop_proxy_ui,
	 * ssconfig.sh::ipv6_proxy_runtime_mode & tests/test_ipv6_outbound.py. */
	function computeIpv6DropProxyLock(ipv6Ctx) {
		ipv6Ctx = isObj(ipv6Ctx) ? ipv6Ctx : {};
		var enabled = ipv6Ctx.enabled === true || String(ipv6Ctx.enabled) === '1';
		var outbound = lowerStr(trimStr(ipv6Ctx.outbound || 'follow'));
		var mode = strVal(ipv6Ctx.mode, '7');
		var fallbackToRejectFw = ipv6Ctx.rejectFwFallback === true;
		if (!enabled) {
			return {
				locked: false,
				forcedValue: null,
				runtimeMode: 'off',
				allowsProxyAaaa: false,
				reason: ''
			};
		}
		/* Mode 7 runs tproxy_v6 for BOTH override and fallback priorities even when outbound === 'reject'
		 * (matching Module_shadowsocks.asp::ipv6_proxy_is_reject_fw_ui(false) & ssconfig.sh:942-944). */
		var runtimeMode = 'tproxy';
		if (fallbackToRejectFw) {
			runtimeMode = 'reject_fw';
		} else if (outbound === 'reject') {
			runtimeMode = mode === '7' ? 'tproxy_v6' : 'reject_fw';
		} else if (outbound === 'direct') {
			runtimeMode = mode === '7' ? 'tproxy_v6' : 'direct_bypass';
		} else if (outbound === 'node') {
			runtimeMode = 'tproxy_v6';
		}
		if (runtimeMode === 'reject_fw') {
			return {
				locked: true,
				forcedValue: '1',
				runtimeMode: 'reject_fw',
				allowsProxyAaaa: false,
				reason: '当前 IPv6 出口策略为【拦截并回退 IPv4】，自动锁定并启用代理域名 AAAA 过滤；关闭该策略或 IPv6 代理后恢复用户原选择。'
			};
		}
		return {
			locked: true,
			forcedValue: '0',
			runtimeMode: runtimeMode,
			allowsProxyAaaa: true,
			reason: '当前已开启 IPv6 代理且运行模式为 ' + runtimeMode + '（允许代理域名 IPv6 出站/分流判定），自动锁定关闭全局代理 AAAA 过滤（单条规则显式拒绝仅影响对应域名并保留 A）；关闭 IPv6 代理后恢复用户原选择。'
		};
	}

	/* WAN6 delayed / stale callback evaluator aligned with #108 Fss4Routes.wan6Scenario & ss_fss4_dns.sh (S108-08). */
	function evaluateWan6Scenario(input) {
		var x = isObj(input) ? input : {};
		var wEp = Number(x.wanEpoch !== undefined ? x.wanEpoch : 0) || 0;
		var cbEp = Number(x.callback !== undefined ? x.callback : (x.callbackEpoch !== undefined ? x.callbackEpoch : 0)) || 0;
		var rule6 = strVal(x.rule6 || x.config6 || 'node');
		if (Routes && typeof Routes.wan6Scenario === 'function') {
			return Routes.wan6Scenario({wanEpoch: wEp, callback: cbEp, rule6: rule6});
		}
		if (cbEp < wEp) {
			return {discard: true, config6: rule6, runtime6: 'pending', change4: false};
		}
		return {discard: false, config6: rule6, runtime6: 'ready', change4: false};
	}

	/* Cold vs partial resource reload evaluation aligned with #108 S108-20. */
	function evaluateResourceReload(input) {
		var x = isObj(input) ? input : {};
		var prevCount = typeof x.prevCount === 'number' ? x.prevCount : 0;
		var nextCount = typeof x.nextCount === 'number' ? x.nextCount : prevCount;
		var prevDigest = strVal(x.prevDigest || '');
		var nextDigest = strVal(x.nextDigest || '');
		var sameCount = prevCount === nextCount;
		var digestChanged = prevDigest !== nextDigest;
		var tableChanged = Boolean(x.prevTableId && x.nextTableId && x.prevTableId !== x.nextTableId);
		return {
			sameCount: sameCount,
			digestChanged: digestChanged,
			invalidate: digestChanged || tableChanged,
			diffCount: (sameCount && x.rulesChanged !== true) ? 0 : Math.abs(nextCount - prevCount),
			resolver: strVal(x.resolver || 'china')
		};
	}

	/* Node-domain IPv4-only lookup analysis aligned with #108 Fss4Routes.nodeLookupDecision & ss_fss4_dns.sh. */
	function evaluateNodeLookup(input) {
		if (Routes && typeof Routes.nodeLookupDecision === 'function') {
			return Routes.nodeLookupDecision(input || {});
		}
		var x = isObj(input) ? input : {};
		var v4 = x.nodeV4Only === true || String(x.nodeV4Only) === '1';
		var na = Number(x.nodeA !== undefined && x.nodeA !== null ? x.nodeA : (x.landingA !== undefined && x.landingA !== null ? x.landingA : 0)) || 0;
		var na6 = Number(x.nodeAAAA !== undefined && x.nodeAAAA !== null ? x.nodeAAAA : 0) || 0;
		var da = x.dialerA !== undefined && x.dialerA !== null ? Number(x.dialerA) : 1;
		var wan6 = !(x.wan6 === false || String(x.wan6) === '0');
		var biz = [];
		var b6 = Array.isArray(x.business6) ? x.business6 : [];
		for (var i = 0; i < b6.length; i++) biz.push(b6[i] === 'reject' ? 'filter' : 'keep');
		if (v4 && na === 0 && na6 > 0) {
			return {
				code: 'NO_NODE_A', silentDirect: false, dropAllAAAA: false, unavailable: true,
				server: 'unavailable', routeToDirect: false, preferredFamily: 'none', query: 'A',
				reuseAAAA: false, path: 'NO_NODE_A', businessAAAA: biz, businessIPv6Changed: false
			};
		}
		if (v4) {
			var ok4 = na > 0 && (x.dialerA === undefined || x.dialerA === null || da > 0);
			return {
				code: ok4 ? null : 'NO_NODE_A', silentDirect: false, dropAllAAAA: false, unavailable: !ok4,
				server: na > 0 ? 'A' : 'unavailable', routeToDirect: false, preferredFamily: na > 0 ? 'A' : 'none',
				query: 'A', reuseAAAA: false, path: ok4 ? 'ok' : 'NO_NODE_A',
				dialer: {reuseAAAA: false, query: 'A', cacheDropped: x.dialerCache === 'AAAA', ok: x.dialerA === undefined || x.dialerA === null || da > 0},
				businessAAAA: biz, businessIPv6Changed: false
			};
		}
		var okAny = na > 0 || (na6 > 0 && wan6);
		return {
			code: okAny ? null : 'NO_NODE_A', silentDirect: false, dropAllAAAA: false, unavailable: !okAny,
			server: na > 0 ? 'A' : (na6 > 0 ? 'AAAA' : 'unavailable'), routeToDirect: false,
			preferredFamily: na > 0 ? 'A' : (na6 > 0 ? 'AAAA' : 'none'), query: na > 0 ? 'A' : 'AAAA',
			reuseAAAA: true, path: okAny ? 'ok' : 'NO_NODE_A', businessAAAA: biz, businessIPv6Changed: false
		};
	}

	/* Cross-source dedicated-upstream vs ordinary node-domain conflict detector (parity with ss_fss4_dns.sh). */
	function cleanDomainHost(raw) {
		var s = lowerStr(trimStr(raw));
		if (!s) return '';
		if (s.charAt(0) === '[') {
			var end = s.indexOf(']');
			if (end > 1) s = s.slice(1, end);
		} else if (/^[^:]+:[0-9]+$/.test(s)) {
			s = s.slice(0, s.lastIndexOf(':'));
		}
		s = s.replace(/\.$/, '');
		return validDomain(s) ? s : '';
	}

	function canonicalPolicyKey(pol) {
		return [
			strVal(pol.group, 'node'),
			strVal(pol.upstream, 'chn'),
			strVal(pol.aaaa, 'keep')
		].join('|');
	}

	function analyzeDomainConflicts(input) {
		input = isObj(input) ? input : {};
		var nodeV4Only = input.nodeV4Only === true || String(input.nodeV4Only) === '1';
		var edition = input.edition === 'lite' ? 'lite' : 'full';
		var extraSecrets = Array.isArray(input.secrets) ? input.secrets : [];
		var choiceOrder = Array.isArray(input.choiceOrder) ? input.choiceOrder : null;
		var occ = [];
		var nodes = Array.isArray(input.nodes) ? input.nodes : [];
		var byLoc = {};
		var i, n, host, srcLabel, uid, pol, dom;

		for (i = 0; i < nodes.length; i++) {
			n = nodes[i];
			if (!isObj(n)) continue;
			if (n.locator !== undefined && n.locator !== null) byLoc[String(n.locator)] = n;
			var nType = n.type !== undefined && n.type !== '' ? Number(n.type) : 0;
			if (edition === 'lite' && indexOfArr(FULL_ONLY_NODE_TYPES, nType) !== -1) continue;
			host = cleanDomainHost(n.server || n.host || n.hy2_server || n.naive_server || n.anytls_server || '');
			if (!host) continue;
			srcLabel = sanitizeSourceLabel(n.airport || n._airport_identity || n.profileId || n._profile_id || n.source || n._source || 'local', extraSecrets);
			uid = sanitizeSourceLabel(n.uid || n._identity || ('loc_' + strVal(n.locator, i + 1)), extraSecrets);
			occ.push({
				domain: host,
				kind: 'node',
				source: srcLabel,
				sourceId: uid,
				policy: {
					group: 'node',
					upstream: 'chn',
					aaaa: nodeV4Only ? 'filter' : 'keep'
				}
			});
		}

		/* Derived front/dialer node domains (respect Lite FULL_ONLY_NODE_TYPES guard on both owner and front node!) */
		for (i = 0; i < nodes.length; i++) {
			n = nodes[i];
			if (!isObj(n)) continue;
			var ownerType = n.type !== undefined && n.type !== '' ? Number(n.type) : 0;
			if (edition === 'lite' && indexOfArr(FULL_ONLY_NODE_TYPES, ownerType) !== -1) continue;
			var frontRef = trimStr(n.dialer_proxy || n._dialer_proxy || n.frontRef || '');
			if (frontRef && byLoc[frontRef]) {
				var fn = byLoc[frontRef];
				var fnType = fn.type !== undefined && fn.type !== '' ? Number(fn.type) : 0;
				if (edition === 'lite' && indexOfArr(FULL_ONLY_NODE_TYPES, fnType) !== -1) continue;
				host = cleanDomainHost(fn.server || fn.host || fn.hy2_server || fn.naive_server || fn.anytls_server || '');
				if (host) {
					occ.push({
						domain: host,
						kind: 'front',
						source: sanitizeSourceLabel(fn.airport || fn._airport_identity || fn.source || fn._source || 'front', extraSecrets),
						sourceId: sanitizeSourceLabel(fn.uid || fn._identity || ('loc_' + frontRef), extraSecrets),
						policy: {
							group: 'node',
							upstream: 'chn',
							aaaa: nodeV4Only ? 'filter' : 'keep'
						}
					});
				}
			}
		}

		var frontDomains = Array.isArray(input.frontDomains) ? input.frontDomains : [];
		for (i = 0; i < frontDomains.length; i++) {
			var fd = typeof frontDomains[i] === 'string' ? {domain: frontDomains[i]} : frontDomains[i];
			if (!isObj(fd)) continue;
			dom = cleanDomainHost(fd.domain || fd.host || '');
			if (!dom) continue;
			pol = isObj(fd.policy) ? fd.policy : {};
			occ.push({
				domain: dom,
				kind: 'front',
				source: sanitizeSourceLabel(fd.source || fd.sourceLabel || 'front', extraSecrets),
				sourceId: sanitizeSourceLabel(fd.sourceId || fd.uid || 'front', extraSecrets),
				policy: {
					group: strVal(pol.group || fd.group || 'node'),
					upstream: redactText(strVal(pol.upstream || fd.upstream || 'chn'), extraSecrets),
					aaaa: nodeV4Only ? 'filter' : strVal(pol.aaaa || fd.aaaa || 'keep')
				}
			});
		}

		var dedList = [];
		if (Array.isArray(input.dedicatedSources)) dedList = dedList.concat(input.dedicatedSources);
		if (Array.isArray(input.dnsSources)) dedList = dedList.concat(input.dnsSources);
		for (i = 0; i < dedList.length; i++) {
			var ds = dedList[i];
			if (!isObj(ds)) continue;
			if (ds.enabled === false || String(ds.enabled) === '0') continue;
			dom = cleanDomainHost(ds.domain || ds.host || '');
			if (!dom) continue;
			var dKind = lowerStr(strVal(ds.kind || ds.role || 'node'));
			if (dKind !== 'front' && dKind !== 'business' && dKind !== 'bootstrap') dKind = 'node';
			pol = isObj(ds.policy) ? ds.policy : {};
			var dGroup = strVal(pol.group || ds.group || (dKind === 'business' ? 'business' : 'dedicated'));
			var dUp = redactText(strVal(pol.upstream || ds.upstream || 'dedicated'), extraSecrets);
			var dAaaa = strVal(pol.aaaa || ds.aaaa || ((dKind === 'node' || dKind === 'front') && nodeV4Only ? 'filter' : 'keep'));
			occ.push({
				domain: dom,
				kind: dKind,
				source: sanitizeSourceLabel(ds.source || ds.sourceLabel || ds.origin || ds.sourceId || 'dedicated', extraSecrets),
				sourceId: sanitizeSourceLabel(ds.sourceId || ds.uid || ds.id || '', extraSecrets),
				policy: {group: dGroup, upstream: dUp, aaaa: dAaaa}
			});
		}

		var domainsMap = {};
		var domainOrder = [];
		for (i = 0; i < occ.length; i++) {
			dom = occ[i].domain;
			if (!domainsMap[dom]) {
				domainsMap[dom] = [];
				domainOrder.push(dom);
			}
			domainsMap[dom].push(occ[i]);
		}
		domainOrder.sort();

		var domainRecords = [];
		var conflicts = [];
		var deduplicated = [];

		for (i = 0; i < domainOrder.length; i++) {
			dom = domainOrder[i];
			var rows = domainsMap[dom];
			var polSeen = {};
			var pols = [];
			var srcSeen = {};
			var sources = [];
			var srcNames = [];
			var roles = [];
			for (var r = 0; r < rows.length; r++) {
				var row = rows[r];
				if (indexOfArr(roles, row.kind) === -1) roles.push(row.kind);
				var pk = canonicalPolicyKey(row.policy);
				if (!polSeen[pk]) {
					polSeen[pk] = true;
					pols.push(deepClone(row.policy));
				}
				var sk = row.source + '|' + row.sourceId + '|' + row.kind;
				if (!srcSeen[sk]) {
					srcSeen[sk] = true;
					sources.push({source: row.source, sourceId: row.sourceId, kind: row.kind, policy: deepClone(row.policy)});
				}
				if (indexOfArr(srcNames, row.source) === -1) srcNames.push(row.source);
			}
			srcNames.sort();
			roles.sort();

			var activePolicy = pols[0];
			var chosenBy = pols.length <= 1 ? 'single' : 'input_order';
			if (pols.length > 1 && choiceOrder) {
				var matchedChoice = null;
				for (var ci = 0; ci < choiceOrder.length && !matchedChoice; ci++) {
					var co = choiceOrder[ci];
					for (var pi = 0; pi < pols.length; pi++) {
						if (isObj(co)) {
							if (canonicalPolicyKey(pols[pi]) === canonicalPolicyKey(co) || (co.group && pols[pi].group === co.group)) {
								matchedChoice = pols[pi];
								break;
							}
						} else if (pols[pi].group === String(co) || pols[pi].upstream === String(co)) {
							matchedChoice = pols[pi];
							break;
						}
					}
				}
				if (matchedChoice) {
					activePolicy = matchedChoice;
					chosenBy = 'choice_order';
				}
			}

			var hasConflict = pols.length > 1;
			var isDedup = !hasConflict && sources.length > 1;
			var rec = {
				domain: dom,
				roles: roles,
				sources: sources,
				affectedSources: srcNames,
				policies: pols,
				policyConflict: hasConflict,
				deduplicated: isDedup,
				activeChoice: deepClone(activePolicy),
				chosenBy: chosenBy,
				aaaa: ((indexOfArr(roles, 'node') !== -1 || indexOfArr(roles, 'front') !== -1) && nodeV4Only) ? 'filter' : activePolicy.aaaa
			};
			domainRecords.push(rec);
			if (hasConflict) {
				conflicts.push({
					code: 'DNS_POLICY_CONFLICT',
					domain: dom,
					affectedSources: srcNames.slice(),
					sources: deepClone(sources),
					candidatePolicies: deepClone(pols),
					activeChoice: deepClone(activePolicy),
					chosenBy: chosenBy
				});
			} else if (isDedup) {
				deduplicated.push({
					domain: dom,
					affectedSources: srcNames.slice(),
					policy: deepClone(activePolicy)
				});
			}
		}

		return redactTree({
			totalDomains: domainRecords.length,
			domains: domainRecords,
			conflicts: conflicts,
			deduplicated: deduplicated
		}, extraSecrets);
	}

	/* Honest #125 5-layer runtime evidence normalization (generation / process / listeners / query / firewall). */
	function normalizeRuntimeEvidence(raw, extraSecrets) {
		var r = isObj(raw) ? raw : null;
		if (!r) {
			return {
				available: false,
				state: 'unknown',
				savedRevision: null,
				loadedRevision: null,
				oldLoadedRevision: null,
				loadedVerified: false,
				globalReady: false,
				dnsOnlyScope: true,
				proxyScopeExpanded: false,
				releaseGuard: false,
				generation: {status: 'unknown', detail: '尚未获取配置生成回读证据'},
				process: {status: 'unknown', owner: '', detail: '尚未获取解析进程回读证据'},
				listeners: {udpReady: false, tcpReady: false, dualProtocolReady: false, owner: '', detail: '未验证 UDP/TCP 双协议监听'},
				query: {queryReady: false, aReady: false, aaaaReady: false, perDomain: [], detail: '尚未执行本地实际查询回读'},
				firewall: {status: 'unknown', ready: false, detail: '防火墙就绪状态尚未独立核验'},
				guardState: 'unknown',
				rollback: 'unavailable',
				nextAction: 'reconcile',
				failure: null,
				requestId: null,
				resourceDigest: '',
				runningGroups: []
			};
		}

		/* Support wrapping a #107 Fss4Txn envelope or direct #125 readback object */
		var receipt = isObj(r.receipt) ? r.receipt : (r.kind === 'response' && isObj(r.data) ? r.data : r);
		var comps = isObj(receipt.components) ? receipt.components : (isObj(r.components) ? r.components : {});
		var verify = isObj(r.verify) ? r.verify : (isObj(r.dnsVerify) ? r.dnsVerify : {});
		var readyObj = isObj(r.ready) ? r.ready : null;
		var state = strVal(receipt.state || r.state || 'unknown');
		var savedRev = typeof receipt.savedRevision === 'number' ? receipt.savedRevision : (typeof r.savedRevision === 'number' ? r.savedRevision : null);
		var loadedRev = receipt.loadedRevision === null ? null : (typeof receipt.loadedRevision === 'number' ? receipt.loadedRevision : (typeof r.loadedRevision === 'number' ? r.loadedRevision : null));
		var oldLoadedRev = typeof r.oldLoadedRevision === 'number' ? r.oldLoadedRevision : (state === 'old_running' ? loadedRev : null);

		/* NEVER fabricate 'verified' for omitted generation/process/firewall readback! */
		var genStatus = strVal(
			(isObj(r.generation) ? r.generation.status : r.generation) ||
			comps.config || comps.generation || 'unknown'
		);
		var procStatus = strVal(
			(isObj(r.process) ? r.process.status : r.process) ||
			comps.dns || comps.process || 'unknown'
		);
		var procOwner = strVal((isObj(r.process) ? r.process.owner : '') || verify.owner || (isObj(r.listeners) ? r.listeners.owner : '') || r.resolver || r.planName || '');

		var udpRaw = verify.udpReady === true || verify.udp === true ||
			(isObj(r.listeners) && (r.listeners.udpReady === true || r.listeners.udp === true)) ||
			(readyObj && readyObj.udp === true) || r.udpReady === true || r.udp === true;
		var tcpRaw = verify.tcpReady === true || verify.tcp === true ||
			(isObj(r.listeners) && (r.listeners.tcpReady === true || r.listeners.tcp === true)) ||
			(readyObj && readyObj.tcp === true) || r.tcpReady === true || r.tcp === true;
		var udpReady = udpRaw && verify.udpQueriesOk !== false;
		var tcpReady = tcpRaw && verify.tcpQueriesOk !== false;
		var dualReady = udpReady && tcpReady;

		var aReady = verify.aReady === true || (isObj(r.query) && r.query.aReady === true) || r.aReady === true;
		var aaaaReady = verify.aaaaReady === true || (isObj(r.query) && r.query.aaaaReady === true) || r.aaaaReady === true;
		var queryReady = (verify.queryReady === true || (isObj(r.query) && r.query.queryReady === true) || (readyObj && readyObj.query === true) || r.queryReady === true) &&
			verify.udpQueriesOk !== false && verify.tcpQueriesOk !== false &&
			(aReady || verify.aReady === undefined) && (aaaaReady || verify.aaaaReady === undefined);

		var fwRaw = (isObj(r.firewall) ? r.firewall.status : r.firewall) ||
			comps.firewall || verify.firewallReady || (readyObj && readyObj.firewall) || 'unknown';
		var fwStatus = strVal(fwRaw || 'unknown');
		var fwReady = fwStatus === 'verified' || fwStatus === 'unchanged' || fwStatus === 'ok' || fwStatus === 'ready';

		var oldDnsState = lowerStr(strVal(r.oldDns || verify.oldDns || receipt.rollback || r.rollback || ''));
		var rollbackState = strVal(receipt.rollback || r.rollback || (oldDnsState === 'unverified' ? 'unverified' : 'unavailable'));
		var guardState = strVal(receipt.guardState || r.guardState || 'unknown');
		var effectiveState = state;
		/* S107-07: single-protocol failure + unverified old DNS rollback MUST fail closed to protected! */
		if (!dualReady && (oldDnsState === 'unverified' || state === 'protected' || rollbackState === 'unverified')) {
			effectiveState = 'protected';
			guardState = 'active';
		}

		var rawFail = receipt.failure || r.failure || null;
		var failure = null;
		if (isObj(rawFail) && rawFail.code) {
			failure = {
				code: strVal(rawFail.code),
				path: redactText(strVal(rawFail.path || ''), extraSecrets),
				reason: redactText(strVal(rawFail.reason || rawFail.message || ''), extraSecrets)
			};
		} else if (!dualReady && (udpReady || tcpReady)) {
			failure = {
				code: udpReady ? 'TCP_LISTENER_MISSING' : 'UDP_LISTENER_MISSING',
				path: udpReady ? 'tcp' : 'udp',
				reason: udpReady ? '仅检测到 UDP 监听，TCP 监听未就绪，不能认定 DNS 已加载' : '仅检测到 TCP 监听，UDP 监听未就绪，不能认定 DNS 已加载'
			};
		}

		/* Strict loaded verification: NEVER infer loadedVerified from checkboxes, saved_only,
		 * omitted generation/process/firewall readback, savedRevision !== loadedRevision,
		 * single-protocol listener, or unverified/failed firewall! */
		var revAligned = savedRev !== null && loadedRev !== null && savedRev === loadedRev;
		var loadedVerified = effectiveState === 'loaded' && revAligned &&
			(genStatus === 'verified' || genStatus === 'unchanged') &&
			(procStatus === 'verified' || procStatus === 'unchanged') &&
			dualReady && queryReady && fwReady;

		var dnsOnlyScope = verify.dnsOnly !== undefined ? (verify.dnsOnly !== false) : (r.dnsOnly !== false);
		/* DNS-only refresh must NEVER claim global readiness or expand proxy scope! */
		var hostReady = r.hostReady === true || r.ready === true || (readyObj !== null && readyObj.host === true);
		var globalReady = !dnsOnlyScope && loadedVerified && fwReady && hostReady;
		var releaseGuard = effectiveState === 'protected' || guardState === 'active'
			? false
			: (loadedVerified || (effectiveState === 'old_running' && rollbackState === 'restored'));

		var listenerDetail = dualReady
			? 'UDP 与 TCP 双协议监听均已验证'
			: (udpReady && !tcpReady ? '仅 UDP 就绪，TCP 缺失（未通过双协议验证）'
				: (!udpReady && tcpReady ? '仅 TCP 就绪，UDP 缺失（未通过双协议验证）' : 'UDP/TCP 双协议监听未就绪'));

		var perDomain = Array.isArray(verify.perDomain) ? redactTree(verify.perDomain, extraSecrets)
			: (isObj(r.query) && Array.isArray(r.query.perDomain) ? redactTree(r.query.perDomain, extraSecrets) : []);
		var runningGroups = Array.isArray(r.runningGroups) ? redactTree(r.runningGroups, extraSecrets) : [];

		return redactTree({
			available: true,
			state: effectiveState,
			savedRevision: savedRev,
			loadedRevision: loadedVerified ? loadedRev : (effectiveState === 'old_running' ? (oldLoadedRev !== null ? oldLoadedRev : loadedRev) : null),
			oldLoadedRevision: oldLoadedRev,
			loadedVerified: loadedVerified,
			globalReady: globalReady,
			dnsOnlyScope: dnsOnlyScope,
			proxyScopeExpanded: false,
			releaseGuard: releaseGuard,
			generation: {
				status: genStatus,
				detail: genStatus === 'verified' ? '配置生成与预检已验证' : (genStatus === 'failed' ? '配置生成或上游引导失败' : ('生成状态：' + genStatus))
			},
			process: {
				status: procStatus,
				owner: redactText(procOwner, extraSecrets),
				detail: procStatus === 'verified' ? ('解析进程运行正常' + (procOwner ? '（' + procOwner + '）' : '')) : (procStatus === 'restored' ? '已恢复旧版解析进程' : ('进程状态：' + procStatus))
			},
			listeners: {
				udpReady: udpReady,
				tcpReady: tcpReady,
				dualProtocolReady: dualReady,
				owner: redactText(procOwner, extraSecrets),
				detail: listenerDetail
			},
			query: {
				queryReady: queryReady,
				aReady: aReady,
				aaaaReady: aaaaReady,
				perDomain: perDomain,
				detail: queryReady ? '实际本地查询（A / AAAA）校验通过' : '实际本地查询未通过或未执行'
			},
			firewall: {
				status: fwStatus,
				ready: fwReady,
				detail: fwStatus === 'verified' ? '防火墙规则就绪已核验' : (fwStatus === 'unchanged' ? '防火墙规则保持既有状态' : (fwStatus === 'failed' ? '防火墙规则校验失败' : '防火墙就绪状态未独立核验（DNS 变更不误报全局就绪）'))
			},
			guardState: guardState,
			rollback: rollbackState,
			nextAction: strVal(receipt.nextAction || r.nextAction || (loadedVerified ? 'none' : 'reconcile')),
			failure: failure,
			requestId: receipt.requestId ? redactText(strVal(receipt.requestId), extraSecrets) : null,
			resourceDigest: redactText(strVal(r.resourceDigest || ''), extraSecrets),
			runningGroups: runningGroups
		}, extraSecrets);
	}

	/* Hydrate initial 61-field normalized state from raw DBus KV (zero side effects, zero silent truncation). */
	function hydrateDnsState(kv, catalog, opts) {
		opts = isObj(opts) ? opts : {};
		kv = isObj(kv) ? kv : {};
		var ipv6Available = opts.ipv6Available !== false;
		var values = {};
		var i, def;

		for (i = 0; i < FIELD_INVENTORY.length; i++) {
			def = FIELD_INVENTORY[i];
			if (own(kv, def.key) && kv[def.key] !== null && kv[def.key] !== undefined && String(kv[def.key]) !== '') {
				values[def.key] = String(kv[def.key]);
			} else {
				values[def.key] = def.defaultValue;
			}
		}

		/* Normalize active plan ('1' or '2') */
		var rawPlan = lowerStr(trimStr(values.ss_basic_dns_plan));
		if (rawPlan === '2' || rawPlan === 'smartdns' || rawPlan === 'smart') values.ss_basic_dns_plan = '2';
		else values.ss_basic_dns_plan = '1';

		/* Normalize binary checkbox flags */
		var boolKeys = [
			'ss_basic_node_ipv4_only', 'ss_basic_block_resov', 'ss_basic_dns_serverx',
			'ss_basic_dns_hijack', 'ss_basic_proxy_newb',
			'ss_basic_chng_ipv6_drop_direc', 'ss_basic_chng_ipv6_drop_proxy',
			'ss_basic_chng_china_dns_1_chk', 'ss_basic_chng_china_dns_2_chk', 'ss_basic_chng_china_dns_3_chk',
			'ss_basic_chng_trust_dns_1_chk', 'ss_basic_chng_trust_dns_2_chk', 'ss_basic_chng_trust_dns_3_chk'
		];
		for (i = 0; i < boolKeys.length; i++) {
			var bk = boolKeys[i];
			if (own(kv, bk) && kv[bk] !== null && kv[bk] !== undefined && String(kv[bk]) !== '') {
				values[bk] = (String(kv[bk]) === '1' || kv[bk] === true) ? '1' : '0';
			} else {
				values[bk] = FIELD_META[bk].defaultValue;
			}
		}

		/* Normalize ChinaDNS-NG strategy & slot protocol case */
		if (values.ss_basic_chng !== '1' && values.ss_basic_chng !== '2' && values.ss_basic_chng !== '3') {
			values.ss_basic_chng = '3';
		}
		var slotGroups = ['china', 'trust'];
		for (var gi = 0; gi < slotGroups.length; gi++) {
			for (var slot = 1; slot <= 3; slot++) {
				var tk = 'ss_basic_chng_' + slotGroups[gi] + '_net_' + slot + '_typ';
				var tv = lowerStr(trimStr(values[tk]));
				if (tv !== 'udp' && tv !== 'tcp' && tv !== 'dot') tv = FIELD_META[tk].defaultValue;
				values[tk] = tv;
			}
		}

		/* ISP DNS default for China UDP slot 1 ONLY when key absent in DBus */
		if (!own(kv, 'ss_basic_chng_china_udp_1_opt') && opts.ispDns1 && sanitizeDnsToken(opts.ispDns1) !== null) {
			if (ipv6Available || !isIpv6AddressString(opts.ispDns1)) {
				values.ss_basic_chng_china_udp_1_opt = trimStr(opts.ispDns1);
			}
		}

		/* Normalize SmartDNS strategy (4->1, 5->2, 6->3 legacy map) */
		var smrtRaw = trimStr(values.ss_basic_smrt);
		if (SMARTDNS_LEGACY_MODE_MAP[smrtRaw]) smrtRaw = SMARTDNS_LEGACY_MODE_MAP[smrtRaw];
		if (smrtRaw !== '1' && smrtRaw !== '2' && smrtRaw !== '3') smrtRaw = '3';
		values.ss_basic_smrt = smrtRaw;

		/* Strict Base64 decode of ss_dnsmasq */
		var dnsmasqRaw = own(kv, 'ss_dnsmasq') ? strVal(kv.ss_dnsmasq, '') : '';
		var dnsmasqText = '';
		var dnsmasqDecodeError = null;
		if (dnsmasqRaw !== '') {
			if (opts.dnsmasqPlainText === true) {
				dnsmasqText = dnsmasqRaw;
			} else {
				var decDm = base64DecodeUtf8Strict(dnsmasqRaw);
				if (decDm.ok) {
					dnsmasqText = decDm.text;
				} else {
					dnsmasqDecodeError = {
						field: 'ss_dnsmasq',
						code: decDm.code,
						message: '已保存的 ss_dnsmasq Base64 编码损坏，已拒绝静默覆盖；请重新输入或恢复备份'
					};
				}
			}
		}

		/* Parse SmartDNS chn / gfw groups without truncating existing >16 or dropping IPv6 entries */
		var chnParsed = parseSmartdnsGroup(own(kv, 'ss_basic_smrt_chn_dns') ? kv.ss_basic_smrt_chn_dns : '', 'chn', catalog, {ipv6Available: ipv6Available, kv: kv});
		var gfwParsed = parseSmartdnsGroup(own(kv, 'ss_basic_smrt_gfw_dns') ? kv.ss_basic_smrt_gfw_dns : '', 'gfw', catalog, {ipv6Available: ipv6Available, kv: kv});
		if (!chnParsed.corrupt) values.ss_basic_smrt_chn_dns = encodeSmartdnsGroup(chnParsed.items);
		if (!gfwParsed.corrupt) values.ss_basic_smrt_gfw_dns = encodeSmartdnsGroup(gfwParsed.items);

		return {
			values: values,
			dnsmasqText: dnsmasqText,
			dnsmasqRawStored: dnsmasqRaw,
			dnsmasqDecodeError: dnsmasqDecodeError,
			smartGroups: {
				chn: chnParsed,
				gfw: gfwParsed
			}
		};
	}

	/* =========================================================================
	 * Unified Shared DNS Config Store (#dns + #china + #smart)
	 * ========================================================================= */
	function createDnsConfigStore(options) {
		options = isObj(options) ? options : {};
		var edition = lowerStr(options.edition || options.pkgType || 'full') === 'lite' ? 'lite' : 'full';
		var rawKv = isObj(options.kv) ? deepClone(options.kv) : {};
		var schema = options.schema !== undefined ? (Number(options.schema) === 1 ? 1 : 2)
			: (strVal(rawKv.fss_data_schema, '') === '2' ? 2 : 1);
		var extraSecrets = Array.isArray(options.secrets) ? options.secrets.slice() : [];
		var fullOnlyFields = Array.isArray(options.fullOnlyFields) ? uniqueStrings(options.fullOnlyFields) : [];
		var ipv6Available = options.ipv6Available !== false;
		var ispDns1 = trimStr(options.ispDns1 || '');
		var ispDns2 = trimStr(options.ispDns2 || '');
		var chinaDnsData = options.chinaDnsData || null;
		var trustDnsData = options.trustDnsData || null;
		var onNavigate = typeof options.onNavigate === 'function' ? options.onNavigate : null;
		var draftSession = isObj(options.draftSession) ? options.draftSession : null;
		var unrelatedDrafts = isObj(options.unrelatedDrafts) ? deepClone(options.unrelatedDrafts) : {};

		var catalog = buildCatalog(chinaDnsData, trustDnsData, {
			ipv6Available: ipv6Available,
			ispDns1: ispDns1,
			ispDns2: ispDns2
		});

		var savedHydrated = hydrateDnsState(rawKv, catalog, {
			ipv6Available: ipv6Available,
			ispDns1: ispDns1,
			ispDns2: ispDns2,
			dnsmasqPlainText: options.dnsmasqPlainText === true
		});

		/* Preserved hidden Full-only values in Lite (never overwritten by Lite edits) */
		var preservedHiddenValues = {};
		if (edition === 'lite') {
			for (var hi = 0; hi < fullOnlyFields.length; hi++) {
				var hf = fullOnlyFields[hi];
				if (own(rawKv, hf)) preservedHiddenValues[hf] = strVal(rawKv[hf], '');
			}
		}

		/* Deep-clone initial baseline so cancelDraft() restores cleanly */
		var baseline = {
			values: deepClone(savedHydrated.values),
			dnsmasqText: savedHydrated.dnsmasqText,
			dnsmasqRawStored: savedHydrated.dnsmasqRawStored,
			dnsmasqDecodeError: deepClone(savedHydrated.dnsmasqDecodeError),
			smartGroups: {
				chn: deepClone(savedHydrated.smartGroups.chn),
				gfw: deepClone(savedHydrated.smartGroups.gfw)
			}
		};

		var draft = {
			values: deepClone(baseline.values),
			dnsmasqText: baseline.dnsmasqText,
			dnsmasqDecodeError: deepClone(baseline.dnsmasqDecodeError),
			smartGroups: {
				chn: deepClone(baseline.smartGroups.chn),
				gfw: deepClone(baseline.smartGroups.gfw)
			}
		};

		/* Transient SmartDNS selector pickers & preserved rejected input (strictly separate from saved groups!) */
		var smartSelectors = {
			chn: catalog.smartdns.chn.length ? catalog.smartdns.chn[0].id : '',
			gfw: catalog.smartdns.gfw.length ? catalog.smartdns.gfw[0].id : ''
		};
		var pendingSmartInput = {chn: null, gfw: null};

		/* IPv6 context & user original AAAA proxy drop preference (derive rejectFwFallback from rawKv + nodes!) */
		var initNodes = Array.isArray(options.nodes) ? deepClone(options.nodes) : [];
		var initRules = Array.isArray(options.rules) ? deepClone(options.rules) : [];
		var initMode = strVal(options.mainMode || rawKv.ss_basic_mode || '7');
		var initOutbound = lowerStr(trimStr(options.ipv6Outbound || rawKv.ss_basic_proxy_ipv6_outbound || 'follow'));
		var initRejectFwFallback = options.rejectFwFallback !== undefined
			? (options.rejectFwFallback === true)
			: deriveRejectFwFallback(rawKv, initNodes, initMode, initOutbound, initRules);
		var ipv6Context = {
			enabled: options.ipv6ProxyEnabled !== undefined ? Boolean(options.ipv6ProxyEnabled) : (strVal(rawKv.ss_basic_proxy_ipv6, '0') === '1'),
			outbound: initOutbound,
			mode: initMode,
			priority: lowerStr(trimStr(options.ipv6Priority || rawKv.ss_basic_proxy_ipv6_priority || 'override')),
			rejectFwFallback: initRejectFwFallback
		};
		var userDropProxyPref = baseline.values.ss_basic_chng_ipv6_drop_proxy === '1' ? '1' : '0';
		var stagedDraftFields = [];
		var previewSeq = 0;

		/* Topology / conflict / #108 routing context */
		var topology = {
			nodes: initNodes,
			frontDomains: Array.isArray(options.frontDomains) ? deepClone(options.frontDomains) : [],
			dedicatedSources: Array.isArray(options.dedicatedSources) ? deepClone(options.dedicatedSources) : [],
			dnsSources: Array.isArray(options.dnsSources) ? deepClone(options.dnsSources) : [],
			choiceOrder: Array.isArray(options.choiceOrder) ? deepClone(options.choiceOrder) : null,
			rules: initRules,
			refs: Array.isArray(options.refs) ? deepClone(options.refs) : [],
			acl: isObj(options.acl) ? deepClone(options.acl) : {rows: [], mainMode: Number(ipv6Context.mode) || 7, dnsHijack: true},
			lists: Array.isArray(options.lists) ? deepClone(options.lists) : [],
			global6: isObj(options.global6) ? deepClone(options.global6) : {mode: ipv6Context.outbound || 'follow'},
			fallback: options.fallback !== undefined ? deepClone(options.fallback) : null,
			systemRef: options.systemRef !== undefined ? deepClone(options.systemRef) : null,
			dnsRecords: isObj(options.dnsRecords) ? deepClone(options.dnsRecords) : {},
			cache: isObj(options.cache) ? deepClone(options.cache) : {},
			wan6: options.wan6 !== undefined ? deepClone(options.wan6) : (ipv6Available ? true : false),
			capabilities: isObj(options.capabilities) ? deepClone(options.capabilities) : {udp: true, ext: true, mangle: true, entry6: ipv6Available, dnsQuery: true, aaaaFilter: true}
		};

		/* Epoch & loaded runtime evidence (#107 / #125) */
		var epoch = isObj(options.epoch) ? deepClone(options.epoch) : {
			bootId: 'B1',
			wanEpoch: 1,
			runEpoch: 1,
			savedRevision: 1,
			loadedRevision: null,
			resourceDigest: 'rules1',
			capabilityDigest: 'cap1'
		};
		var loadedKv = isObj(options.loadedKv) ? deepClone(options.loadedKv) : null;
		var runtimeEvidence = normalizeRuntimeEvidence(options.runtimeEvidence || options.loadedEvidence || null, extraSecrets);
		var dnsExecOverride = own(options, 'dnsExec') ? options.dnsExec : undefined;
		var dnsExecRuntime = isObj(options.dnsExecRuntime) ? deepClone(options.dnsExecRuntime) : (isObj(options.dnsRuntime) ? deepClone(options.dnsRuntime) : null);
		var dnsExecReceipt = isObj(options.dnsExecReceipt) ? deepClone(options.dnsExecReceipt) : (isObj(options.dnsReceipt) ? deepClone(options.dnsReceipt) : null);
		var dnsExecPublish = isObj(options.dnsExecPublish) ? deepClone(options.dnsExecPublish) : (isObj(options.dnsPublish) ? deepClone(options.dnsPublish) : null);
		var dnsExecBackoff = isObj(options.dnsExecBackoff) ? deepClone(options.dnsExecBackoff) : null;
		var dnsExecLastFailure = isObj(options.dnsExecLastFailure) ? deepClone(options.dnsExecLastFailure) : null;
		var dnsExecIdleConnection = isObj(options.dnsExecIdleConnection) ? deepClone(options.dnsExecIdleConnection) : null;
		var dnsExecScopeState = isObj(options.dnsExecScopeState) ? deepClone(options.dnsExecScopeState) : null;
		var lastNotice = null;
		var lastPreview = null;
		var lastLoadedAction = null;

		function isFieldHiddenInLite(key) {
			return edition === 'lite' && indexOfArr(fullOnlyFields, key) !== -1;
		}

		function currentAaaaLock() {
			return computeIpv6DropProxyLock(ipv6Context);
		}

		function effectiveDropProxyValue() {
			var lk = currentAaaaLock();
			return lk.locked ? lk.forcedValue : draft.values.ss_basic_chng_ipv6_drop_proxy;
		}

		function rebuildCatalog() {
			catalog = buildCatalog(chinaDnsData, trustDnsData, {
				ipv6Available: ipv6Available,
				ispDns1: ispDns1,
				ispDns2: ispDns2
			});
			if (smartSelectors.chn && !catalog.smartdns.byId.chn[smartSelectors.chn]) {
				smartSelectors.chn = catalog.smartdns.chn.length ? catalog.smartdns.chn[0].id : '';
			}
			if (smartSelectors.gfw && !catalog.smartdns.byId.gfw[smartSelectors.gfw]) {
				smartSelectors.gfw = catalog.smartdns.gfw.length ? catalog.smartdns.gfw[0].id : '';
			}
		}

		function syncSmartdnsEncoded(groupKey) {
			var g = draft.smartGroups[groupKey];
			if (!g.corrupt) {
				draft.values['ss_basic_smrt_' + groupKey + '_dns'] = encodeSmartdnsGroup(g.items);
			}
		}

		function getChinaSlot(groupKey, slot) {
			var pfx = 'ss_basic_chng_' + groupKey + '_';
			var enabled = draft.values[pfx + 'dns_' + slot + '_chk'] === '1';
			var protocol = draft.values[pfx + 'net_' + slot + '_typ'] || 'udp';
			var optKey = pfx + protocol + '_' + slot + '_opt';
			var usrKey = pfx + protocol + '_' + slot + '_usr';
			var optVal = strVal(draft.values[optKey], '');
			var usrVal = strVal(draft.values[usrKey], '');
			var isCustom = optVal === CUSTOM_OPT_VALUE;
			var activeAddr = isCustom ? usrVal : optVal;
			var candidates = (catalog[groupKey] && catalog[groupKey][protocol]) ? catalog[groupKey][protocol] : [];
			var inCatalog = false;
			for (var i = 0; i < candidates.length; i++) {
				if (candidates[i].value === optVal) { inCatalog = true; break; }
			}
			var savedIpv6Preserved = !ipv6Available && !isCustom && optVal !== '' && !inCatalog && isIpv6AddressString(optVal);
			var customIpv6Preserved = !ipv6Available && isCustom && isIpv6AddressString(usrVal);
			var validation = {ok: true, code: null, message: ''};
			if (enabled) {
				if (isCustom) {
					validation = validateChinaUpstreamAddress(protocol, usrVal);
				} else if (!optVal) {
					validation = {ok: false, code: 'EMPTY_PRESET_UPSTREAM', message: '请选择有效的预设 DNS 或切换为自定义 DNS'};
				} else if (sanitizeDnsToken(optVal) === null) {
					validation = {ok: false, code: 'INVALID_DNS_TOKEN', message: '预设 DNS 值包含非法字符'};
				}
			}
			return {
				group: groupKey,
				slot: slot,
				enabled: enabled,
				protocol: protocol,
				optKey: optKey,
				usrKey: usrKey,
				chkKey: pfx + 'dns_' + slot + '_chk',
				typKey: pfx + 'net_' + slot + '_typ',
				selectedOpt: redactText(optVal, extraSecrets),
				customValue: redactText(usrVal, extraSecrets),
				isCustom: isCustom,
				activeAddress: redactText(activeAddr, extraSecrets),
				validWhenEnabled: validation.ok,
				validationError: validation.ok ? null : {
					group: groupKey,
					slot: slot,
					protocol: protocol,
					field: isCustom ? usrKey : optKey,
					code: validation.code,
					message: validation.message
				},
				preservedIpv6: savedIpv6Preserved || customIpv6Preserved,
				ipv6HiddenNotice: (savedIpv6Preserved || customIpv6Preserved)
					? '当前固件未开启 IPv6 服务，已隐藏不可用 IPv6 候选并保留原保存值（' + redactText(activeAddr, extraSecrets) + '）'
					: '',
				protocols: {
					udp: {opt: redactText(draft.values[pfx + 'udp_' + slot + '_opt'], extraSecrets), usr: redactText(draft.values[pfx + 'udp_' + slot + '_usr'], extraSecrets)},
					tcp: {opt: redactText(draft.values[pfx + 'tcp_' + slot + '_opt'], extraSecrets), usr: redactText(draft.values[pfx + 'tcp_' + slot + '_usr'], extraSecrets)},
					dot: {opt: redactText(draft.values[pfx + 'dot_' + slot + '_opt'], extraSecrets), usr: redactText(draft.values[pfx + 'dot_' + slot + '_usr'], extraSecrets)}
				},
				candidates: deepClone(candidates)
			};
		}

		function countValidEnabledChinaSlots(groupKey, overrideSlot, overrideEnabled) {
			var cnt = 0;
			for (var slot = 1; slot <= 3; slot++) {
				var st = getChinaSlot(groupKey, slot);
				var en = (overrideSlot === slot && overrideEnabled !== undefined) ? overrideEnabled : st.enabled;
				if (!en) continue;
				if (st.isCustom) {
					if (validateChinaUpstreamAddress(st.protocol, st.customValue).ok) cnt++;
				} else if (st.selectedOpt && sanitizeDnsToken(st.selectedOpt) !== null) {
					cnt++;
				}
			}
			return cnt;
		}

		function countEnabledSmartServers(groupKey) {
			var g = draft.smartGroups[groupKey];
			var cnt = 0;
			for (var i = 0; i < g.items.length; i++) {
				if (g.items[i].enabled !== false) cnt++;
			}
			return cnt;
		}

		function validateAll() {
			var planErrors = [];
			var chinaErrors = [];
			var smartErrors = [];
			var nodeLookupErrors = [];
			var warnings = [];

			if (draft.dnsmasqDecodeError) {
				planErrors.push(deepClone(draft.dnsmasqDecodeError));
			}

			/* Validate ChinaDNS-NG 6 slots (disabled rows keep config and do NOT count toward active validation) */
			var groups = ['china', 'trust'];
			for (var gi = 0; gi < groups.length; gi++) {
				var gk = groups[gi];
				var validCount = 0;
				for (var slot = 1; slot <= 3; slot++) {
					var info = getChinaSlot(gk, slot);
					if (info.preservedIpv6) {
						warnings.push({
							code: 'IPV6_CANDIDATE_HIDDEN_PRESERVED',
							group: gk,
							slot: slot,
							protocol: info.protocol,
							field: info.isCustom ? info.usrKey : info.optKey,
							message: info.ipv6HiddenNotice
						});
					}
					if (!info.enabled) continue;
					if (info.validationError) {
						chinaErrors.push(info.validationError);
					} else {
						validCount++;
					}
				}
				if (validCount < 1) {
					chinaErrors.push({
						group: gk,
						slot: null,
						protocol: null,
						field: 'ss_basic_chng_' + gk + '_dns_1_chk',
						code: 'GROUP_MIN_UPSTREAMS',
						message: (gk === 'china' ? '中国直连组' : '可信代理组') + '至少需要保留 1 条启用的有效上游 DNS'
					});
				}
			}

			/* Validate SmartDNS chn / gfw groups (1-16 after dedup) */
			var smGroups = ['chn', 'gfw'];
			for (var si = 0; si < smGroups.length; si++) {
				var sk = smGroups[si];
				var sg = draft.smartGroups[sk];
				if (sg.corrupt && sg.error) {
					smartErrors.push(deepClone(sg.error));
					continue;
				}
				var enCount = countEnabledSmartServers(sk);
				if (sg.items.length < 1 || enCount < 1) {
					smartErrors.push({
						group: sk,
						field: 'ss_basic_smrt_' + sk + '_dns',
						code: 'GROUP_MIN_UPSTREAMS',
						message: 'SmartDNS ' + sk + ' 组至少需要 1 台启用的 DNS 服务器（当前 ' + enCount + ' 台）'
					});
				} else if (sg.items.length > SMARTDNS_GROUP_LIMIT) {
					smartErrors.push({
						group: sk,
						field: 'ss_basic_smrt_' + sk + '_dns',
						code: 'SMARTDNS_GROUP_LIMIT_EXCEEDED',
						message: 'SmartDNS ' + sk + ' 组包含 ' + sg.items.length + ' 台服务器（超过上限 16 台），请移除多余项后再提交'
					});
				}
				if (!ipv6Available) {
					var v6cnt = 0;
					for (var k = 0; k < sg.items.length; k++) {
						if (sg.items[k].net === 'ipv6') v6cnt++;
					}
					if (v6cnt > 0) {
						warnings.push({
							code: 'IPV6_ENTRIES_PRESERVED',
							group: sk,
							field: 'ss_basic_smrt_' + sk + '_dns',
							message: '固件未启用 IPv6 服务，SmartDNS ' + sk + ' 组中既有 ' + v6cnt + ' 条 IPv6 上游已保留未删除'
						});
					}
				}
			}

			/* Validate nodeV4Only against pure-AAAA active/front nodes (all protocol server fields + host:port + frontDomains; skipping dormant Full-only nodes in Lite) */
			var nodeV4Only = draft.values.ss_basic_node_ipv4_only === '1';
			if (nodeV4Only) {
				var seenNoNodeA = {};
				var checkPureAaaaHost = function(rawSrv, uidRaw, explicitA, explicitAAAA, aArrIn, aaaaArrIn) {
					var trimmed = trimStr(rawSrv);
					if (!trimmed) return;
					/* Skip bare IP literals (including [ipv6]:port or ipv4:port) */
					var bare = trimmed;
					if (bare.charAt(0) === '[') {
						var rb = bare.indexOf(']');
						if (rb > 1) bare = bare.slice(1, rb);
					} else if (/^[^:]+:[0-9]+$/.test(bare)) {
						bare = bare.slice(0, bare.lastIndexOf(':'));
					}
					if (validIpv4(bare) || validIpv6(bare)) return;
					var srv = cleanDomainHost(trimmed);
					if (!srv) return;
					var rec = isObj(topology.dnsRecords[srv]) ? topology.dnsRecords[srv]
						: (isObj(topology.dnsRecords[trimmed]) ? topology.dnsRecords[trimmed] : null);
					var aArr = Array.isArray(aArrIn) ? aArrIn : (rec && Array.isArray(rec.a || rec.A) ? (rec.a || rec.A) : null);
					var aaaaArr = Array.isArray(aaaaArrIn) ? aaaaArrIn : (rec && Array.isArray(rec.aaaa || rec.AAAA) ? (rec.aaaa || rec.AAAA) : null);
					var aCount = typeof explicitA === 'number' ? explicitA : (aArr ? aArr.length : null);
					var aaaaCount = typeof explicitAAAA === 'number' ? explicitAAAA : (aaaaArr ? aaaaArr.length : null);
					if (aCount === 0 && (aaaaCount === null || aaaaCount > 0)) {
						var nl = evaluateNodeLookup({nodeV4Only: true, nodeA: 0, nodeAAAA: aaaaCount || 1, wan6: ipv6Available});
						if (nl.code === 'NO_NODE_A') {
							var safeUid = sanitizeSourceLabel(uidRaw, extraSecrets);
							var dedKey = safeUid + '|' + srv;
							if (!seenNoNodeA[dedKey]) {
								seenNoNodeA[dedKey] = true;
								nodeLookupErrors.push({
									field: 'ss_basic_node_ipv4_only',
									code: 'NO_NODE_A',
									nodeUid: safeUid,
									domain: redactText(srv, extraSecrets),
									message: '节点/前置域名 ' + redactText(srv, extraSecrets) + ' 仅含 AAAA 记录，开启“节点域名仅解析 IPv4”将返回 NO_NODE_A（不影响业务域名 AAAA）'
								});
							}
						}
					}
				};
				for (var ni = 0; ni < topology.nodes.length; ni++) {
					var nd = topology.nodes[ni];
					if (!isObj(nd)) continue;
					var nt = nd.type !== undefined && nd.type !== '' ? Number(nd.type) : 0;
					if (edition === 'lite' && indexOfArr(FULL_ONLY_NODE_TYPES, nt) !== -1) continue;
					var rawNodeSrv = nd.server || nd.host || nd.hy2_server || nd.naive_server || nd.anytls_server || '';
					checkPureAaaaHost(rawNodeSrv, nd.uid || nd._identity || ('loc_' + strVal(nd.locator, ni + 1)), nd.nodeA, nd.nodeAAAA, nd.a, nd.aaaa);
				}
				for (var fdi = 0; fdi < topology.frontDomains.length; fdi++) {
					var fItem = topology.frontDomains[fdi];
					if (typeof fItem === 'string') {
						checkPureAaaaHost(fItem, 'front_' + (fdi + 1), null, null, null, null);
					} else if (isObj(fItem)) {
						var ft = fItem.type !== undefined && fItem.type !== '' ? Number(fItem.type) : 0;
						if (edition === 'lite' && indexOfArr(FULL_ONLY_NODE_TYPES, ft) !== -1) continue;
						checkPureAaaaHost(
							fItem.domain || fItem.host || fItem.server || '',
							fItem.uid || fItem.sourceId || fItem.source || ('front_' + (fdi + 1)),
							fItem.nodeA !== undefined ? fItem.nodeA : fItem.dialerA,
							fItem.nodeAAAA !== undefined ? fItem.nodeAAAA : fItem.dialerAAAA,
							fItem.a,
							fItem.aaaa
						);
					}
				}
			}

			var activePlan = draft.values.ss_basic_dns_plan;
			var activePlanErrors = planErrors.concat(activePlan === '2' ? smartErrors : chinaErrors, nodeLookupErrors);
			return redactTree({
				ok: activePlanErrors.length === 0,
				blocked: activePlanErrors.length > 0,
				activePlan: activePlan,
				errors: activePlanErrors,
				allErrors: planErrors.concat(chinaErrors, smartErrors, nodeLookupErrors),
				planErrors: planErrors,
				chinaErrors: chinaErrors,
				smartErrors: smartErrors,
				nodeLookupErrors: nodeLookupErrors,
				warnings: warnings
			}, extraSecrets);
		}

		function exportDraftKv() {
			var out = {};
			var i, k;
			for (i = 0; i < FIELD_KEYS.length; i++) {
				k = FIELD_KEYS[i];
				if (isFieldHiddenInLite(k)) {
					if (own(preservedHiddenValues, k)) out[k] = preservedHiddenValues[k];
					continue;
				}
				if (k === 'ss_dnsmasq') {
					out[k] = draft.dnsmasqDecodeError ? baseline.dnsmasqRawStored : (draft.dnsmasqText ? base64EncodeUtf8(draft.dnsmasqText) : '');
				} else {
					/* Preserve user's persisted ss_basic_chng_ipv6_drop_proxy preference while locked so read-only open
					 * never reports false-dirty and unrelated DNS edits never clobber the saved preference. */
					out[k] = strVal(draft.values[k], '');
				}
			}
			return out;
		}

		function exportBaselineKv() {
			var out = {};
			var i, k;
			for (i = 0; i < FIELD_KEYS.length; i++) {
				k = FIELD_KEYS[i];
				if (isFieldHiddenInLite(k)) {
					if (own(preservedHiddenValues, k)) out[k] = preservedHiddenValues[k];
					continue;
				}
				if (k === 'ss_dnsmasq') {
					out[k] = baseline.dnsmasqDecodeError ? baseline.dnsmasqRawStored : (baseline.dnsmasqText ? base64EncodeUtf8(baseline.dnsmasqText) : '');
				} else {
					out[k] = strVal(baseline.values[k], '');
				}
			}
			return out;
		}

		function getChangedFields() {
			var cur = exportDraftKv();
			var base = exportBaselineKv();
			var changed = [];
			for (var i = 0; i < FIELD_KEYS.length; i++) {
				var k = FIELD_KEYS[i];
				if (isFieldHiddenInLite(k)) continue;
				if (strVal(cur[k], '') !== strVal(base[k], '')) {
					var meta = FIELD_META[k];
					var beforeDisp = k === 'ss_dnsmasq' ? redactText(baseline.dnsmasqText, extraSecrets) : sanitizeEncodedFieldValue(k, base[k]);
					var afterDisp = k === 'ss_dnsmasq' ? redactText(draft.dnsmasqText, extraSecrets) : sanitizeEncodedFieldValue(k, cur[k]);
					changed.push({
						field: k,
						label: meta.label,
						route: meta.route,
						restartScope: meta.restartScope,
						before: beforeDisp,
						after: afterDisp
					});
				}
			}
			return redactTree(changed, extraSecrets);
		}

		function computeDraftFingerprint(op) {
			var cur = exportDraftKv();
			var changed = getChangedFields();
			var impact = computeRestartImpact(changed);
			return 'sha256:' + sha256Hex(canonicalJson({op: op || 'apply', scope: impact.scope, kv: cur}));
		}

		function isDirty() {
			return getChangedFields().length > 0;
		}

		function computeRestartImpact(changed) {
			var reasons = [];
			var fullRestart = false;
			var dnsReload = false;
			var iptablesCheck = false;
			var dnsmasqNote = false;
			var i, c;
			for (i = 0; i < changed.length; i++) {
				c = changed[i];
				if (c.field === 'ss_basic_node_ipv4_only') {
					fullRestart = true;
					reasons.push('节点域名仅解析 IPv4 变更需要完整重启插件以重建节点/前置解析与绕行集合');
				} else if (c.field === 'ss_basic_dns_serverx') {
					fullRestart = true;
					reasons.push('替换 dnsmasq（端口 53 切换）变更需要完整重启插件');
				} else if (c.field === 'ss_basic_proxy_newb') {
					fullRestart = true;
					reasons.push('New Bing 模式变更需要完整重启插件');
				} else if (c.field === 'ss_basic_dns_hijack') {
					dnsReload = true;
					iptablesCheck = true;
					reasons.push('DNS 重定向变更需要同步检查防火墙重定向规则');
				} else if (c.field === 'ss_dnsmasq') {
					if (draft.values.ss_basic_dns_serverx === '1') {
						dnsmasqNote = true;
						reasons.push('自定义 dnsmasq 已保存保留，因已启用替换 dnsmasq 当前不生效');
					} else {
						dnsReload = true;
						dnsmasqNote = true;
						reasons.push('自定义 dnsmasq 变更需要重载 dnsmasq/DNS');
					}
				} else {
					dnsReload = true;
				}
			}
			var savedDiffLoaded = !runtimeEvidence.loadedVerified || (loadedKv !== null && strVal(loadedKv.ss_basic_dns_plan, '') !== '' && strVal(loadedKv.ss_basic_dns_plan, '') !== draft.values.ss_basic_dns_plan);
			if (!fullRestart && !dnsReload && savedDiffLoaded) {
				dnsReload = true;
				reasons.push('已保存配置尚未验证加载，应用将执行 DNS 重载并回读双协议与实际查询');
			}
			var scope = fullRestart ? 'full_restart' : (dnsReload ? 'dns_reload' : 'none');
			if (scope === 'dns_reload' && !reasons.length) {
				reasons.push('仅重载 DNS 服务并验证 UDP/TCP 监听、实际查询与防火墙就绪状态（不扩大代理范围）');
			}
			return {
				scope: scope,
				label: scope === 'full_restart' ? '完整重启插件' : (scope === 'dns_reload' ? 'DNS 局部重载' : '无运行动作'),
				reasons: reasons,
				requiresFullRestart: fullRestart,
				requiresIptablesCheck: iptablesCheck || fullRestart || dnsReload,
				dnsmasqInactive: draft.values.ss_basic_dns_serverx === '1',
				dnsmasqTouched: dnsmasqNote
			};
		}

		function analyzeConflicts() {
			return analyzeDomainConflicts({
				nodeV4Only: draft.values.ss_basic_node_ipv4_only === '1',
				edition: edition,
				nodes: topology.nodes,
				frontDomains: topology.frontDomains,
				dedicatedSources: topology.dedicatedSources,
				dnsSources: topology.dnsSources,
				choiceOrder: topology.choiceOrder,
				secrets: extraSecrets
			});
		}

		function buildRoutesSnapshot(viewName) {
			var kvSnap = mergeObj(rawKv, exportDraftKv());
			/* Scrub secrets from snapshot KV before passing to #108 compiler */
			var safeKv = {};
			var keys = Object.keys(kvSnap);
			for (var i = 0; i < keys.length; i++) {
				var k = keys[i];
				if (SENSITIVE_KEY_RE.test(k)) continue;
				safeKv[k] = redactText(strVal(kvSnap[k], ''), extraSecrets);
			}
			var refs = deepClone(topology.refs);
			if (topology.systemRef) {
				var hasSys = false;
				for (var ri = 0; ri < refs.length; ri++) if (refs[ri] && refs[ri].role === 'system') hasSys = true;
				if (!hasSys) refs.push(deepClone(topology.systemRef));
			}
			return {
				snapshotId: options.snapshotId || 'DNS_DRAFT',
				epoch: deepClone(epoch),
				schema: schema,
				edition: edition,
				view: viewName || 'draft',
				nodes: deepClone(topology.nodes),
				refs: refs,
				rules: deepClone(topology.rules),
				global6: deepClone(topology.global6),
				fallback: topology.fallback !== null ? deepClone(topology.fallback) : undefined,
				acl: deepClone(topology.acl),
				lists: deepClone(topology.lists),
				dnsSources: deepClone(topology.dedicatedSources.concat(topology.dnsSources)),
				choiceOrder: topology.choiceOrder ? deepClone(topology.choiceOrder) : null,
				dnsRecords: deepClone(topology.dnsRecords),
				cache: deepClone(topology.cache),
				wan6: topology.wan6,
				capabilities: deepClone(topology.capabilities),
				kv: safeKv
			};
		}

		/* Real #108 Fss4Routes dual-resolver evaluation (ChinaDNS-NG + SmartDNS) with strict fail-closed dependency check. */
		function evaluateDnsRouting(evalOpts) {
			evalOpts = isObj(evalOpts) ? evalOpts : {};
			if (!Routes || typeof Routes.computeRoutesCompileDetailed !== 'function' || typeof Routes.computeRoutesTraceDetailed !== 'function') {
				return {
					ok: false,
					available: false,
					code: 'DEPENDENCY_MISSING',
					message: '缺少 #108 路由判定引擎 (Fss4Routes)，无法生成预测路由/DNS 判定结果'
				};
			}
			var snap = isObj(evalOpts.snapshot) ? deepClone(evalOpts.snapshot) : buildRoutesSnapshot(evalOpts.view || 'draft');
			var entry6 = evalOpts.entry6 !== undefined ? Boolean(evalOpts.entry6) : (ipv6Context.enabled && ipv6Available);
			var policy6 = evalOpts.policy6 || (ipv6Context.priority === 'override' ? 'override' : 'fallback');
			var nodeV4Only = evalOpts.nodeV4Only !== undefined ? Boolean(evalOpts.nodeV4Only) : (draft.values.ss_basic_node_ipv4_only === '1');
			var samples = Array.isArray(evalOpts.samples) ? evalOpts.samples : [];
			var resolvers = Array.isArray(evalOpts.resolvers) ? evalOpts.resolvers : ['china', 'smart'];
			var byResolver = {};

			for (var ri = 0; ri < resolvers.length; ri++) {
				var resName = resolvers[ri] === 'smart' ? 'smart' : 'china';
				var cReq = Routes.makeCompileData({
					snapshotId: snap.snapshotId || 'DNS_DRAFT',
					epoch: deepClone(snap.epoch || epoch),
					view: evalOpts.view || 'draft',
					resolver: resName,
					nodeV4Only: nodeV4Only,
					entry6: entry6,
					policy6: policy6
				});
				var det = Routes.computeRoutesCompileDetailed(cReq, snap);
				var traces = [];
				if (det.table && det.env.kind === 'response' && det.env.data && det.env.data.tableId) {
					for (var si = 0; si < samples.length; si++) {
						var smp = samples[si] || {};
						var dev = Routes.makeDevice({
							entry: smp.entry || 'lan',
							source4: smp.source4 !== undefined ? smp.source4 : '192.0.2.26',
							mac: smp.mac !== undefined ? smp.mac : '02:00:00:00:00:26',
							family: smp.family === '6' ? '6' : '4',
							transport: smp.transport === 'udp' ? 'udp' : 'tcp',
							port: typeof smp.port === 'number' ? smp.port : 443,
							domain: smp.domain !== undefined ? smp.domain : null,
							address: smp.address !== undefined ? smp.address : null,
							dnsSource: smp.dnsSource || (resName === 'smart' ? 'smartdns' : 'chinadns-ng')
						});
						var tr = Routes.computeRoutesTraceDetailed(
							Routes.makeTraceData({tableId: det.table.tableId, epoch: deepClone(cReq.epoch), device: dev}),
							{table: det.table},
							evalOpts.ctx || {}
						);
						traces.push({
							label: strVal(smp.label || smp.domain || smp.address || ('sample_' + si)),
							family: dev.family,
							domain: dev.domain,
							address: dev.address,
							ok: tr.env.kind === 'response',
							trace: tr.trace ? redactTree(tr.trace, extraSecrets) : null,
							detail: tr.detail ? redactTree(tr.detail, extraSecrets) : null,
							error: tr.env.kind === 'error' ? redactTree(tr.env.data, extraSecrets) : null
						});
					}
				}
				/* Derive plan-specific AAAA & config directives summary (ChinaDNS-NG no-ipv6 tags vs SmartDNS address rules) */
				var planDirectives = resName === 'china' ? buildChinaNgDirectivesSummary(nodeV4Only) : buildSmartDnsDirectivesSummary(nodeV4Only);
				byResolver[resName] = {
					resolver: resName,
					planName: resName === 'smart' ? 'smartdns' : 'chinadns-ng',
					compileEnv: redactTree(det.env, extraSecrets),
					canApply: Boolean(det.env.kind === 'response' && det.env.data && det.env.data.tableId !== null),
					tableId: det.env.kind === 'response' && det.env.data ? det.env.data.tableId : null,
					dns4: det.env.kind === 'response' && det.env.data ? det.env.data.dns4 : [],
					dns6: det.env.kind === 'response' && det.env.data ? det.env.data.dns6 : [],
					order4: det.env.kind === 'response' && det.env.data ? det.env.data.order4 : [],
					order6: det.env.kind === 'response' && det.env.data ? det.env.data.order6 : [],
					issues: det.env.kind === 'response' && det.env.data ? redactTree(det.env.data.issues, extraSecrets) : [],
					meta: det.detail ? redactTree(det.detail, extraSecrets) : null,
					directives: planDirectives,
					traces: traces
				};
			}

			return redactTree({
				ok: true,
				available: true,
				nodeV4Only: nodeV4Only,
				entry6: entry6,
				policy6: policy6,
				activeResolver: draft.values.ss_basic_dns_plan === '2' ? 'smart' : 'china',
				byResolver: byResolver
			}, extraSecrets);
		}

		function buildChinaNgDirectivesSummary(nodeV4Only) {
			var tags = [];
			if (draft.values.ss_basic_chng_ipv6_drop_direc === '1') {
				tags.push('tag:chn', 'tag:white', 'tag:none@ip:china');
			}
			if (effectiveDropProxyValue() === '1') {
				tags.push('tag:gfw', 'tag:router', 'tag:black', 'tag:none@ip:non_china');
			}
			if (nodeV4Only) {
				tags.push('tag:node');
			}
			return {
				noIpv6Tags: tags,
				noIpv6Line: tags.length ? ('no-ipv6 ' + tags.join(',')) : '',
				nodeIpset: nodeV4Only ? 'ignlist' : 'ignlist,ignlist6',
				businessAaaaUntouchedByNodeV4Only: true
			};
		}

		function buildSmartDnsDirectivesSummary(nodeV4Only) {
			var lk = currentAaaaLock();
			var ipv6Rules = [
				'address /domain-set:node_direct/' + (nodeV4Only ? '#6' : '-6'),
				'address /domain-set:chnlist_noipset/-6'
			];
			if (!lk.allowsProxyAaaa && ipv6Context.enabled) {
				ipv6Rules.push('address /domain-set:gfwlist/#6', 'address /domain-set:shunt_proxy/#6');
			}
			return {
				ipv6Rules: ipv6Rules,
				nodeIpset: nodeV4Only ? '#4:ignlist,#6:-' : '#4:ignlist,#6:ignlist6',
				antiInheritEnabled: true,
				businessAaaaUntouchedByNodeV4Only: true
			};
		}

		function getActiveUpstreamsSummary() {
			if (draft.values.ss_basic_dns_plan === '2') {
				return redactTree({
					plan: 'smartdns',
					chn: draft.smartGroups.chn.items.filter(function(x) { return x.enabled !== false; }).map(function(x) {
						return {id: x.id, provider: x.provider, proto: x.proto, address: x.kind === 'isp' ? ('ISP_' + x.slot) : (x.proto === 'dot' ? (x.host + '@' + x.host_ip) : x.addr), net: x.net};
					}),
					gfw: draft.smartGroups.gfw.items.filter(function(x) { return x.enabled !== false; }).map(function(x) {
						return {id: x.id, provider: x.provider, proto: x.proto, address: x.proto === 'dot' ? (x.host + '@' + x.host_ip) : x.addr, net: x.net};
					})
				}, extraSecrets);
			}
			var chinaList = [], trustList = [], s, info;
			for (s = 1; s <= 3; s++) {
				info = getChinaSlot('china', s);
				if (info.enabled) chinaList.push({slot: s, protocol: info.protocol, address: redactText(info.activeAddress, extraSecrets), isCustom: info.isCustom});
				info = getChinaSlot('trust', s);
				if (info.enabled) trustList.push({slot: s, protocol: info.protocol, address: redactText(info.activeAddress, extraSecrets), isCustom: info.isCustom});
			}
			return redactTree({plan: 'chinadns-ng', china: chinaList, trust: trustList}, extraSecrets);
		}

		/* #107 strict save_only vs apply preview */
		function previewSave() {
			var v = validateAll();
			var changed = getChangedFields();
			previewSeq += 1;
			var res = redactTree({
				ok: v.ok,
				blocked: v.blocked,
				op: 'save',
				planId: 'dns_plan_' + previewSeq,
				fingerprint: computeDraftFingerprint('save'),
				action: 'save_only',
				reload: false,
				restartScope: 'none',
				restartLabel: '仅保存配置（不重载 DNS，不重启服务）',
				writes: 0,
				activePlan: draft.values.ss_basic_dns_plan === '2' ? 'smartdns' : 'chinadns-ng',
				inactivePlanPreserved: true,
				changes: changed,
				errors: v.errors,
				warnings: v.warnings,
				preservedHiddenFields: Object.keys(preservedHiddenValues).sort(),
				note: '仅保存配置变更，不会执行 DNS 重载或服务重启；取消操作不会触发任何重启。'
			}, extraSecrets);
			lastPreview = res;
			return res;
		}

		function previewApply(evalOpts) {
			var v = validateAll();
			var changed = getChangedFields();
			var impact = computeRestartImpact(changed);
			var conflicts = analyzeConflicts();
			var routing = Routes ? evaluateDnsRouting(evalOpts || {}) : null;
			var ruleDomains = [];
			for (var i = 0; i < topology.rules.length; i++) {
				var r = topology.rules[i];
				if (isObj(r) && Array.isArray(r.domains)) {
					for (var di = 0; di < r.domains.length; di++) {
						var dm = redactText(strVal(r.domains[di], ''), extraSecrets);
						if (dm && indexOfArr(ruleDomains, dm) === -1) ruleDomains.push(dm);
					}
				}
			}
			var lk = currentAaaaLock();
			previewSeq += 1;
			var res = redactTree({
				ok: v.ok,
				blocked: v.blocked,
				op: 'apply',
				planId: 'dns_plan_' + previewSeq,
				fingerprint: computeDraftFingerprint('apply'),
				action: impact.scope === 'full_restart' ? 'full_restart' : (impact.scope === 'dns_reload' ? 'reload_dns' : 'none'),
				reload: impact.scope !== 'none',
				restartScope: impact.scope,
				restartLabel: impact.label,
				restartReasons: impact.reasons,
				writes: 0,
				activePlan: draft.values.ss_basic_dns_plan === '2' ? 'smartdns' : 'chinadns-ng',
				inactivePlanPreserved: true,
				upstreams: getActiveUpstreamsSummary(),
				aaaaFilters: {
					directDrop: draft.values.ss_basic_chng_ipv6_drop_direc === '1',
					proxyDrop: effectiveDropProxyValue() === '1',
					persistedProxyDrop: draft.values.ss_basic_chng_ipv6_drop_proxy === '1',
					proxyLocked: lk.locked,
					proxyLockReason: lk.reason,
					nodeIpv4Only: draft.values.ss_basic_node_ipv4_only === '1',
					nodeIpv4OnlyScope: '仅限制节点与前置域名解析，不改变业务域名 AAAA、IPv6 出口与字面量 IP'
				},
				ruleDomains: ruleDomains,
				conflicts: conflicts.conflicts,
				deduplicatedSources: conflicts.deduplicated,
				changes: changed,
				effects: impact.scope === 'full_restart'
					? ['save_config', 'full_restart', 'verify_udp_tcp', 'verify_query', 'verify_firewall']
					: (impact.scope === 'dns_reload'
						? ['save_config', 'reload_dns', 'verify_udp_tcp', 'verify_query', 'verify_firewall']
						: []),
				untouched: impact.scope === 'full_restart'
					? ['nodes', 'fallback', 'profiles', 'businessIPv6']
					: ['nodes', 'fallback', 'profiles', 'businessIPv6', 'proxyScope'],
				firewallCheckRequired: impact.requiresIptablesCheck,
				proxyScopeExpanded: false,
				routingSummary: routing && routing.ok ? {
					chinaTableId: routing.byResolver.china ? routing.byResolver.china.tableId : null,
					smartTableId: routing.byResolver.smart ? routing.byResolver.smart.tableId : null,
					chinaDns4: routing.byResolver.china ? routing.byResolver.china.dns4 : [],
					chinaDns6: routing.byResolver.china ? routing.byResolver.china.dns6 : [],
					smartDns4: routing.byResolver.smart ? routing.byResolver.smart.dns4 : [],
					smartDns6: routing.byResolver.smart ? routing.byResolver.smart.dns6 : []
				} : null,
				errors: v.errors,
				warnings: v.warnings
			}, extraSecrets);
			lastPreview = res;
			return res;
		}

		function isPreviewCurrent(pv) {
			var target = isObj(pv) ? pv : lastPreview;
			if (!isObj(target) || !target.fingerprint) return false;
			return target.fingerprint === computeDraftFingerprint(target.op || 'apply');
		}

		/* S107-11: mutating draft after preview invalidates plan -> REPLAN with reusePlan: false */
		function validatePlanForConfirm(pv) {
			var target = isObj(pv) ? pv : lastPreview;
			var curImpact = computeRestartImpact(getChangedFields());
			if (!isObj(target) || !isPreviewCurrent(target)) {
				return {
					ok: false,
					code: 'REPLAN',
					reusePlan: false,
					writes: 0,
					restartScope: curImpact.scope,
					message: '配置在预览后发生变更（例如切换节点域名仅解析 IPv4），不能复用旧计划，请重新预览确认。'
				};
			}
			var v = validateAll();
			if (!v.ok) {
				return {
					ok: false,
					code: v.errors[0] ? v.errors[0].code : 'VALIDATION_FAILED',
					reusePlan: false,
					writes: 0,
					errors: v.errors
				};
			}
			return {
				ok: true,
				code: null,
				reusePlan: true,
				writes: 0,
				planId: target.planId,
				op: target.op,
				restartScope: target.restartScope
			};
		}

		function stageToDraft(opts) {
			opts = isObj(opts) ? opts : {};
			var op = opts.op === 'apply' ? 'apply' : 'save';
			var pv = op === 'apply' ? previewApply() : previewSave();
			if (!pv.ok) {
				return redactTree({ok: false, blocked: true, code: pv.errors[0] ? pv.errors[0].code : 'VALIDATION_FAILED', preview: pv, stagedCount: 0}, extraSecrets);
			}
			var staged = [];
			if (draftSession && typeof draftSession.setIntent === 'function') {
				for (var i = 0; i < pv.changes.length; i++) {
					var ch = pv.changes[i];
					var pageHash = ch.route === 'china' ? '#china' : (ch.route === 'smart' ? '#smart' : '#dns');
					draftSession.setIntent({
						field: ch.field,
						before: ch.before,
						after: ch.after,
						page: pageHash,
						actionSave: 'save_only',
						actionApply: ch.restartScope === 'full_restart' ? 'full_restart' : 'reload_dns'
					});
					staged.push(ch.field);
					if (indexOfArr(stagedDraftFields, ch.field) === -1) stagedDraftFields.push(ch.field);
				}
			}
			return redactTree({ok: true, blocked: false, op: op, preview: pv, stagedFields: staged, stagedCount: staged.length}, extraSecrets);
		}

		/* Mutations */
		function setDnsPlan(planVal) {
			var p = lowerStr(trimStr(planVal));
			var next = (p === '2' || p === 'smartdns' || p === 'smart') ? '2' : '1';
			draft.values.ss_basic_dns_plan = next;
			lastNotice = {
				kind: 'info',
				message: '已在草稿中切换主方案为 ' + (next === '2' ? 'SmartDNS' : 'ChinaDNS-NG') + '，另一套方案的参数完整保留。'
			};
			return {ok: true, activePlan: next, inactivePlanPreserved: true};
		}

		function setPlanField(field, value) {
			if (!own(FIELD_META, field) || FIELD_META[field].route !== 'dns') {
				return {ok: false, code: 'UNKNOWN_FIELD', field: field};
			}
			if (isFieldHiddenInLite(field)) {
				return {ok: false, code: 'FULL_ONLY_IN_LITE', field: field, message: 'Lite 安装包隐藏该 Full 专属项，既有值保持不变'};
			}
			if (field === 'ss_basic_dns_plan') return setDnsPlan(value);
			if (field === 'ss_dnsmasq') return setDnsmasqText(value);
			var norm = (value === true || String(value) === '1') ? '1' : '0';
			draft.values[field] = norm;
			if (field === 'ss_basic_node_ipv4_only') {
				lastNotice = {
					kind: 'info',
					message: norm === '1'
						? '已开启“节点域名仅解析 IPv4”（仅影响节点与前置域名，不影响业务域名 AAAA；应用按完整重启预览）。'
						: '已关闭“节点域名仅解析 IPv4”（变更按完整重启预览）。'
				};
			} else if (field === 'ss_basic_dns_serverx') {
				lastNotice = {
					kind: 'info',
					message: norm === '1'
						? '已开启替换 dnsmasq（实验特性）：原有自定义 dnsmasq 文本已保留且当前不生效，关闭后即可恢复生效。'
						: '已关闭替换 dnsmasq：保留的自定义 dnsmasq 文本已恢复生效状态。'
				};
			}
			return {ok: true, field: field, value: norm};
		}

		function setDnsmasqText(text) {
			if (isFieldHiddenInLite('ss_dnsmasq')) {
				return {ok: false, code: 'FULL_ONLY_IN_LITE', field: 'ss_dnsmasq'};
			}
			draft.dnsmasqText = strVal(text, '').replace(/\r\n/g, '\n');
			draft.dnsmasqDecodeError = null;
			return {ok: true, field: 'ss_dnsmasq', inactive: draft.values.ss_basic_dns_serverx === '1'};
		}

		function setChinaStrategy(val) {
			var s = trimStr(val);
			if (s !== '1' && s !== '2' && s !== '3') {
				return {ok: false, code: 'INVALID_STRATEGY', field: 'ss_basic_chng'};
			}
			draft.values.ss_basic_chng = s;
			return {ok: true, value: s};
		}

		function setChinaSlotEnabled(groupKey, slot, enabled) {
			if ((groupKey !== 'china' && groupKey !== 'trust') || (slot !== 1 && slot !== 2 && slot !== 3)) {
				return {ok: false, code: 'INVALID_SLOT'};
			}
			var next = (enabled === true || String(enabled) === '1');
			var chkKey = 'ss_basic_chng_' + groupKey + '_dns_' + slot + '_chk';
			if (!next) {
				var remainingValid = countValidEnabledChinaSlots(groupKey, slot, false);
				if (remainingValid < 1) {
					var msg = (groupKey === 'china' ? '中国直连组' : '可信代理组') + '至少保留 1 条可用上游，已阻断禁用最后一条有效上游。';
					lastNotice = {kind: 'error', code: 'LAST_UPSTREAM_PROTECTED', message: msg};
					return {ok: false, code: 'LAST_UPSTREAM_PROTECTED', group: groupKey, slot: slot, field: chkKey, message: msg};
				}
			}
			draft.values[chkKey] = next ? '1' : '0';
			return {ok: true, group: groupKey, slot: slot, enabled: next};
		}

		function setChinaSlotProtocol(groupKey, slot, proto) {
			if ((groupKey !== 'china' && groupKey !== 'trust') || (slot !== 1 && slot !== 2 && slot !== 3)) {
				return {ok: false, code: 'INVALID_SLOT'};
			}
			var p = lowerStr(trimStr(proto));
			if (p !== 'udp' && p !== 'tcp' && p !== 'dot') {
				return {ok: false, code: 'INVALID_PROTOCOL', group: groupKey, slot: slot};
			}
			/* Only switches protocol selector; all 3 protocols' _opt and _usr fields stay untouched! */
			draft.values['ss_basic_chng_' + groupKey + '_net_' + slot + '_typ'] = p;
			return {ok: true, group: groupKey, slot: slot, protocol: p};
		}

		function setChinaSlotPreset(groupKey, slot, proto, optVal) {
			if ((groupKey !== 'china' && groupKey !== 'trust') || (slot !== 1 && slot !== 2 && slot !== 3)) {
				return {ok: false, code: 'INVALID_SLOT'};
			}
			var p = lowerStr(trimStr(proto || draft.values['ss_basic_chng_' + groupKey + '_net_' + slot + '_typ']));
			if (p !== 'udp' && p !== 'tcp' && p !== 'dot') return {ok: false, code: 'INVALID_PROTOCOL'};
			var optKey = 'ss_basic_chng_' + groupKey + '_' + p + '_' + slot + '_opt';
			draft.values[optKey] = trimStr(optVal);
			return redactTree({ok: true, group: groupKey, slot: slot, protocol: p, field: optKey, value: draft.values[optKey]}, extraSecrets);
		}

		function setChinaSlotCustom(groupKey, slot, proto, usrVal) {
			if ((groupKey !== 'china' && groupKey !== 'trust') || (slot !== 1 && slot !== 2 && slot !== 3)) {
				return {ok: false, code: 'INVALID_SLOT'};
			}
			var p = lowerStr(trimStr(proto || draft.values['ss_basic_chng_' + groupKey + '_net_' + slot + '_typ']));
			if (p !== 'udp' && p !== 'tcp' && p !== 'dot') return {ok: false, code: 'INVALID_PROTOCOL'};
			var usrKey = 'ss_basic_chng_' + groupKey + '_' + p + '_' + slot + '_usr';
			draft.values[usrKey] = strVal(usrVal, '');
			var check = validateChinaUpstreamAddress(p, draft.values[usrKey]);
			return {
				ok: check.ok,
				group: groupKey,
				slot: slot,
				protocol: p,
				field: usrKey,
				code: check.code,
				message: check.message
			};
		}

		function setAaaaDropDirect(enabled) {
			var next = (enabled === true || String(enabled) === '1') ? '1' : '0';
			draft.values.ss_basic_chng_ipv6_drop_direc = next;
			return {ok: true, field: 'ss_basic_chng_ipv6_drop_direc', value: next};
		}

		function setAaaaDropProxy(enabled) {
			var lk = currentAaaaLock();
			if (lk.locked) {
				lastNotice = {kind: 'warn', code: 'AAAA_PROXY_LOCKED', message: lk.reason};
				return {ok: false, code: 'AAAA_PROXY_LOCKED', field: 'ss_basic_chng_ipv6_drop_proxy', locked: true, forcedValue: lk.forcedValue, message: lk.reason};
			}
			var next = (enabled === true || String(enabled) === '1') ? '1' : '0';
			userDropProxyPref = next;
			draft.values.ss_basic_chng_ipv6_drop_proxy = next;
			return {ok: true, field: 'ss_basic_chng_ipv6_drop_proxy', value: next, locked: false};
		}

		function setIpv6Context(nextCtx) {
			nextCtx = isObj(nextCtx) ? nextCtx : {};
			var prevLock = currentAaaaLock();
			if (own(nextCtx, 'enabled')) ipv6Context.enabled = nextCtx.enabled === true || String(nextCtx.enabled) === '1';
			if (own(nextCtx, 'outbound')) ipv6Context.outbound = lowerStr(trimStr(nextCtx.outbound || 'follow'));
			if (own(nextCtx, 'mode')) ipv6Context.mode = strVal(nextCtx.mode, ipv6Context.mode);
			if (own(nextCtx, 'priority')) ipv6Context.priority = lowerStr(trimStr(nextCtx.priority || 'override'));
			if (own(nextCtx, 'rejectFwFallback')) {
				ipv6Context.rejectFwFallback = nextCtx.rejectFwFallback === true;
			} else if (own(nextCtx, 'outbound') || own(nextCtx, 'mode') || own(nextCtx, 'primaryType') || own(nextCtx, 'ipv6Node')) {
				var probeKv = mergeObj(rawKv, {});
				if (own(nextCtx, 'primaryType')) probeKv.ss_basic_type = String(nextCtx.primaryType);
				if (own(nextCtx, 'ipv6Node')) probeKv.ss_basic_proxy_ipv6_node = String(nextCtx.ipv6Node);
				ipv6Context.rejectFwFallback = deriveRejectFwFallback(probeKv, topology.nodes, ipv6Context.mode, ipv6Context.outbound, topology.rules);
			}
			if (own(nextCtx, 'ipv6Available')) {
				ipv6Available = nextCtx.ipv6Available !== false;
				rebuildCatalog();
			}
			var nowLock = currentAaaaLock();
			if (prevLock.locked && !nowLock.locked) {
				/* Restore user's original preference when locking condition turns off! */
				draft.values.ss_basic_chng_ipv6_drop_proxy = userDropProxyPref;
			}
			return {
				ok: true,
				ipv6Context: deepClone(ipv6Context),
				aaaaProxyLock: nowLock,
				effectiveDropProxy: effectiveDropProxyValue(),
				restoredUserPreference: prevLock.locked && !nowLock.locked ? userDropProxyPref : null
			};
		}

		function setSmartStrategy(val) {
			var s = trimStr(val);
			if (SMARTDNS_LEGACY_MODE_MAP[s]) s = SMARTDNS_LEGACY_MODE_MAP[s];
			if (s !== '1' && s !== '2' && s !== '3') return {ok: false, code: 'INVALID_STRATEGY', field: 'ss_basic_smrt'};
			draft.values.ss_basic_smrt = s;
			return {ok: true, value: s};
		}

		function setSmartSelector(groupKey, itemId) {
			if (groupKey !== 'chn' && groupKey !== 'gfw') return {ok: false, code: 'INVALID_GROUP'};
			smartSelectors[groupKey] = strVal(itemId, '');
			return {ok: true, group: groupKey, selectedId: smartSelectors[groupKey]};
		}

		function addSmartdnsServer(groupKey, itemOrId) {
			if (groupKey !== 'chn' && groupKey !== 'gfw') return {ok: false, code: 'INVALID_GROUP'};
			var rawTarget = itemOrId !== undefined && itemOrId !== null ? itemOrId : smartSelectors[groupKey];
			var item = null;
			if (typeof rawTarget === 'string') {
				item = catalog.smartdns.byId[groupKey][rawTarget] || null;
				if (item) item = deepClone(item);
			} else if (isObj(rawTarget)) {
				item = normalizeSmartdnsItem(rawTarget);
			}
			if (!item) {
				return {ok: false, code: 'INVALID_SERVER', group: groupKey, message: '请选择或提供有效的 SmartDNS 上游服务器'};
			}
			var g = draft.smartGroups[groupKey];
			var dk = smartdnsItemDedupKey(item);
			for (var i = 0; i < g.items.length; i++) {
				if (smartdnsItemDedupKey(g.items[i]) === dk || g.items[i].id === item.id) {
					var dupMsg = '该 DNS 服务器已存在于 ' + groupKey + ' 组中，重复添加不会增加数量';
					lastNotice = {kind: 'info', code: 'DUPLICATE_SERVER', message: dupMsg};
					return {ok: false, duplicate: true, code: 'DUPLICATE_SERVER', group: groupKey, count: g.items.length, message: dupMsg};
				}
			}
			if (g.items.length >= SMARTDNS_GROUP_LIMIT) {
				/* Reject >16 while preserving user input and NEVER truncating existing saved group! */
				pendingSmartInput[groupKey] = deepClone(item);
				var limMsg = 'SmartDNS ' + groupKey + ' 组上限为 ' + SMARTDNS_GROUP_LIMIT + ' 台（排除重复后），已拒绝第 ' + (g.items.length + 1) + ' 台并保留当前输入与既有组。';
				lastNotice = {kind: 'error', code: 'SMARTDNS_GROUP_LIMIT_EXCEEDED', message: limMsg};
				return redactTree({
					ok: false,
					code: 'SMARTDNS_GROUP_LIMIT_EXCEEDED',
					group: groupKey,
					limit: SMARTDNS_GROUP_LIMIT,
					count: g.items.length,
					attemptedCount: g.items.length + 1,
					preservedInput: deepClone(item),
					message: limMsg
				}, extraSecrets);
			}
			g.items.push(item);
			g.corrupt = false;
			g.overLimit = g.items.length > SMARTDNS_GROUP_LIMIT;
			g.error = null;
			pendingSmartInput[groupKey] = null;
			syncSmartdnsEncoded(groupKey);
			return redactTree({ok: true, group: groupKey, count: g.items.length, item: deepClone(item)}, extraSecrets);
		}

		function setSmartdnsGroup(groupKey, rawItems) {
			if (groupKey !== 'chn' && groupKey !== 'gfw') return {ok: false, code: 'INVALID_GROUP'};
			if (!Array.isArray(rawItems)) return {ok: false, code: 'INVALID_INPUT', group: groupKey};
			var deduped = [];
			var seen = {};
			var dupCount = 0;
			for (var i = 0; i < rawItems.length; i++) {
				var norm = normalizeSmartdnsItem(rawItems[i]);
				if (!norm) {
					return {ok: false, code: 'INVALID_SERVER', group: groupKey, index: i, message: '包含无效的 SmartDNS 上游配置'};
				}
				var dk = smartdnsItemDedupKey(norm);
				if (seen[dk]) { dupCount++; continue; }
				seen[dk] = true;
				deduped.push(norm);
			}
			if (deduped.length < 1) {
				pendingSmartInput[groupKey] = [];
				var minMsg = 'SmartDNS ' + groupKey + ' 组不能为空（至少保留 1 台服务器），已保留既有组。';
				lastNotice = {kind: 'error', code: 'GROUP_MIN_UPSTREAMS', message: minMsg};
				return redactTree({ok: false, code: 'GROUP_MIN_UPSTREAMS', group: groupKey, count: draft.smartGroups[groupKey].items.length, attemptedCount: 0, message: minMsg}, extraSecrets);
			}
			if (deduped.length > SMARTDNS_GROUP_LIMIT) {
				pendingSmartInput[groupKey] = deepClone(deduped);
				var maxMsg = 'SmartDNS ' + groupKey + ' 组去重后共 ' + deduped.length + ' 台，超过上限 ' + SMARTDNS_GROUP_LIMIT + ' 台，已拒绝并保留输入与既有组。';
				lastNotice = {kind: 'error', code: 'SMARTDNS_GROUP_LIMIT_EXCEEDED', message: maxMsg};
				return redactTree({
					ok: false,
					code: 'SMARTDNS_GROUP_LIMIT_EXCEEDED',
					group: groupKey,
					limit: SMARTDNS_GROUP_LIMIT,
					count: draft.smartGroups[groupKey].items.length,
					attemptedCount: deduped.length,
					duplicatesRemoved: dupCount,
					preservedInput: deepClone(deduped),
					message: maxMsg
				}, extraSecrets);
			}
			draft.smartGroups[groupKey] = {
				ok: true, version: 1, items: deduped, corrupt: false, fromDefault: false,
				overLimit: false, preservedIpv6Count: 0, error: null
			};
			pendingSmartInput[groupKey] = null;
			syncSmartdnsEncoded(groupKey);
			return {ok: true, group: groupKey, count: deduped.length, duplicatesRemoved: dupCount};
		}

		function removeSmartdnsServer(groupKey, itemId) {
			if (groupKey !== 'chn' && groupKey !== 'gfw') return {ok: false, code: 'INVALID_GROUP'};
			var g = draft.smartGroups[groupKey];
			var targetIdx = -1;
			for (var i = 0; i < g.items.length; i++) {
				if (g.items[i].id === itemId) { targetIdx = i; break; }
			}
			if (targetIdx === -1) return {ok: false, code: 'NOT_FOUND', group: groupKey, itemId: itemId};
			var remainingEnabled = 0;
			for (var j = 0; j < g.items.length; j++) {
				if (j === targetIdx) continue;
				if (g.items[j].enabled !== false) remainingEnabled++;
			}
			if (g.items.length <= 1 || remainingEnabled < 1) {
				var msg = 'SmartDNS ' + groupKey + ' 组至少保留 1 台可用 DNS 服务器，最后一个可用上游不可移除。';
				lastNotice = {kind: 'error', code: 'LAST_UPSTREAM_PROTECTED', message: msg};
				return {ok: false, code: 'LAST_UPSTREAM_PROTECTED', group: groupKey, itemId: itemId, count: g.items.length, message: msg};
			}
			g.items.splice(targetIdx, 1);
			g.overLimit = g.items.length > SMARTDNS_GROUP_LIMIT;
			if (!g.overLimit && g.items.length >= 1) { g.ok = true; g.error = null; }
			syncSmartdnsEncoded(groupKey);
			return {ok: true, group: groupKey, count: g.items.length};
		}

		function toggleSmartdnsServer(groupKey, itemId, enabled) {
			if (groupKey !== 'chn' && groupKey !== 'gfw') return {ok: false, code: 'INVALID_GROUP'};
			var g = draft.smartGroups[groupKey];
			var target = null;
			var i;
			for (i = 0; i < g.items.length; i++) {
				if (g.items[i].id === itemId) { target = g.items[i]; break; }
			}
			if (!target) return {ok: false, code: 'NOT_FOUND', group: groupKey, itemId: itemId};
			var next = enabled === true || String(enabled) === '1';
			if (!next) {
				var otherEnabled = 0;
				for (i = 0; i < g.items.length; i++) {
					if (g.items[i].id !== itemId && g.items[i].enabled !== false) otherEnabled++;
				}
				if (otherEnabled < 1) {
					var msg = 'SmartDNS ' + groupKey + ' 组至少保留 1 台启用的上游，已阻断禁用最后一台。';
					lastNotice = {kind: 'error', code: 'LAST_UPSTREAM_PROTECTED', message: msg};
					return {ok: false, code: 'LAST_UPSTREAM_PROTECTED', group: groupKey, itemId: itemId, message: msg};
				}
			}
			target.enabled = next;
			syncSmartdnsEncoded(groupKey);
			return {ok: true, group: groupKey, itemId: itemId, enabled: next};
		}

		function cancelDraft() {
			draft = {
				values: deepClone(baseline.values),
				dnsmasqText: baseline.dnsmasqText,
				dnsmasqDecodeError: deepClone(baseline.dnsmasqDecodeError),
				smartGroups: {
					chn: deepClone(baseline.smartGroups.chn),
					gfw: deepClone(baseline.smartGroups.gfw)
				}
			};
			userDropProxyPref = baseline.values.ss_basic_chng_ipv6_drop_proxy === '1' ? '1' : '0';
			pendingSmartInput = {chn: null, gfw: null};
			lastPreview = null;
			var revertedSessionFields = [];
			if (draftSession) {
				var revertFn = typeof draftSession.revertDraft === 'function' ? draftSession.revertDraft
					: (typeof draftSession.revert === 'function' ? draftSession.revert : null);
				if (revertFn) {
					var toRevert = stagedDraftFields.slice();
					for (var fi2 = 0; fi2 < FIELD_KEYS.length; fi2++) {
						if (indexOfArr(toRevert, FIELD_KEYS[fi2]) === -1) toRevert.push(FIELD_KEYS[fi2]);
					}
					for (var ri2 = 0; ri2 < toRevert.length; ri2++) {
						var rf = toRevert[ri2];
						try {
							var rv = revertFn.call(draftSession, rf);
							if (rv && rv.ok) revertedSessionFields.push(rf);
						} catch (eRev) {}
					}
				}
			}
			stagedDraftFields = [];
			lastNotice = {kind: 'info', message: '已取消本轮 DNS 草稿修改，未触发 DNS 重载或服务重启；其他页面草稿保持不变。'};
			return {
				ok: true,
				restarted: false,
				reloaded: false,
				dirty: false,
				revertedSessionFields: revertedSessionFields,
				unrelatedDraftsPreserved: true
			};
		}

		function applyRuntimeReadback(raw) {
			runtimeEvidence = normalizeRuntimeEvidence(raw, extraSecrets);
			if (isObj(raw) && isObj(raw.loadedKv)) {
				loadedKv = deepClone(raw.loadedKv);
			}
			return deepClone(runtimeEvidence);
		}

		function buildLoadedActionIntent(kind, params) {
			params = isObj(params) ? params : {};
			var actionKind = kind === 'restart_dnsmasq' ? 'restart_dnsmasq' : 'dns_test';
			var loadedPlan = runtimeEvidence.loadedVerified
				? (loadedKv && loadedKv.ss_basic_dns_plan === '2' ? 'smartdns' : (loadedKv && loadedKv.ss_basic_dns_plan === '1' ? 'chinadns-ng' : (baseline.values.ss_basic_dns_plan === '2' ? 'smartdns' : 'chinadns-ng')))
				: 'unknown';
			var intent = {
				ok: true,
				kind: actionKind,
				targetVersion: 'loaded',
				loadedVerified: runtimeEvidence.loadedVerified,
				loadedRevision: runtimeEvidence.loadedRevision,
				loadedPlan: loadedPlan,
				draftIncluded: false,
				pendingDraftIgnored: isDirty(),
				writes: 0,
				executed: false,
				routeTarget: actionKind === 'dns_test' ? '#dig?source=dns' : null,
				params: redactTree(params, extraSecrets),
				explanation: actionKind === 'dns_test'
					? 'DNS 解析测试仅针对路由器当前【已加载版本】执行，不会应用或保存草稿中的未提交变更。'
					: '独立重启 dnsmasq 仅作用于当前【已加载版本】的 dnsmasq 配置，不会提交或应用草稿中的 DNS 方案/上游修改。'
			};
			lastLoadedAction = intent;
			return intent;
		}

		function sanitizeEncodedFieldValue(key, rawVal) {
			var s = strVal(rawVal, '');
			if (!s) return '';
			if (key === 'ss_dnsmasq') {
				if (draft.dnsmasqDecodeError && s === baseline.dnsmasqRawStored) return '[INVALID_BASE64]';
				var decDm = base64DecodeUtf8Strict(s);
				if (!decDm.ok) return '[INVALID_BASE64]';
				var safeDm = redactText(decDm.text, extraSecrets);
				return safeDm ? base64EncodeUtf8(safeDm) : '';
			}
			if (key === 'ss_basic_smrt_chn_dns' || key === 'ss_basic_smrt_gfw_dns' || s.slice(0, SMARTDNS_STORAGE_PREFIX.length) === SMARTDNS_STORAGE_PREFIX) {
				if (s.slice(0, SMARTDNS_STORAGE_PREFIX.length) === SMARTDNS_STORAGE_PREFIX) {
					var decSm = base64DecodeUtf8Strict(s.slice(SMARTDNS_STORAGE_PREFIX.length));
					if (!decSm.ok || !decSm.text) return '[INVALID_SMARTDNS_GROUP]';
					try {
						var parsedSm = JSON.parse(decSm.text);
						var cleanSm = redactTree(parsedSm, extraSecrets);
						return SMARTDNS_STORAGE_PREFIX + base64EncodeUtf8(JSON.stringify(cleanSm));
					} catch (eSm) {
						return '[INVALID_SMARTDNS_GROUP]';
					}
				}
				return '[INVALID_SMARTDNS_GROUP]';
			}
			var trimmed = trimStr(s);
			if (trimmed.charAt(0) === '{' || trimmed.charAt(0) === '[') {
				try {
					var parsedRaw = JSON.parse(trimmed);
					return JSON.stringify(redactTree(parsedRaw, extraSecrets));
				} catch (eJson) {}
			}
			var dec = base64DecodeUtf8Strict(s);
			if (dec.ok && dec.text) {
				try {
					var parsed = JSON.parse(dec.text);
					if (isObj(parsed) || Array.isArray(parsed)) {
						var redJson = JSON.stringify(redactTree(parsed, extraSecrets));
						if (redJson !== JSON.stringify(parsed)) {
							return base64EncodeUtf8(redJson);
						}
					} else if (typeof parsed === 'string') {
						var redPrim = redactText(parsed, extraSecrets);
						if (redPrim !== parsed) {
							return base64EncodeUtf8(JSON.stringify(redPrim));
						}
					}
				} catch (e) {
					var redTxt = redactText(dec.text, extraSecrets);
					if (redTxt !== dec.text) return base64EncodeUtf8(redTxt);
				}
			}
			return redactText(s, extraSecrets);
		}

		function getSanitizedKv() {
			var merged = mergeObj(rawKv, exportDraftKv());
			var out = {};
			var keys = Object.keys(merged);
			for (var i = 0; i < keys.length; i++) {
				var k = keys[i];
				if (SENSITIVE_KEY_RE.test(k)) {
					out[k] = '[REDACTED]';
				} else {
					out[k] = sanitizeEncodedFieldValue(k, merged[k]);
				}
			}
			return out;
		}

		function getHandlingSources() {
			var activePlan = draft.values.ss_basic_dns_plan;
			var upstreams = getActiveUpstreamsSummary();
			var lk = currentAaaaLock();
			var directList = activePlan === '2'
				? upstreams.chn.map(function(x) { return x.proto + ':' + x.address; })
				: upstreams.china.map(function(x) { return x.protocol + ':' + x.address; });
			var proxyList = activePlan === '2'
				? upstreams.gfw.map(function(x) { return x.proto + ':' + x.address; })
				: upstreams.trust.map(function(x) { return x.protocol + ':' + x.address; });
			return {
				activePlan: activePlan === '2' ? 'smartdns' : 'chinadns-ng',
				directDns: {
					plan: activePlan === '2' ? 'SmartDNS (chn 组)' : 'ChinaDNS-NG (中国直连 1-3)',
					upstreams: directList,
					strategy: activePlan === '2' ? draft.values.ss_basic_smrt : draft.values.ss_basic_chng
				},
				proxyDns: {
					plan: activePlan === '2' ? 'SmartDNS (gfw 组)' : 'ChinaDNS-NG (可信代理 1-3)',
					upstreams: proxyList,
					strategy: activePlan === '2' ? draft.values.ss_basic_smrt : draft.values.ss_basic_chng
				},
				aaaaHandling: {
					directDrop: draft.values.ss_basic_chng_ipv6_drop_direc === '1',
					proxyDrop: effectiveDropProxyValue() === '1',
					proxyLocked: lk.locked,
					proxyLockReason: lk.reason,
					nodeIpv4Only: draft.values.ss_basic_node_ipv4_only === '1',
					nodeIpv4OnlyDetail: '仅限制节点及前置域名仅查 A 记录；业务域名 AAAA、IPv6 出口与字面量 IP 保持独立判定。',
					explicitRuleRejectDetail: '单条分流规则显式拒绝仅过滤对应匹配域名的 AAAA 并保留 A 记录，与全局 AAAA 过滤独立。'
				}
			};
		}

		function getDnsExecObservation(route) {
			var de = resolveDnsExec(dnsExecOverride);
			var resDigest = strVal(epoch.resourceDigest, '');
			if (!de) {
				return {
					available: false,
					ok: false,
					page: route || 'dns',
					pageId: '#102',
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
					lastFailure: runtimeEvidence.failure ? deepClone(runtimeEvidence.failure) : null,
					nextRetryAt: {scheduled: false, attempts: 0, maxAttempts: 3, delaySec: 0, nextAtSec: 0, exhausted: false},
					evidenceLevel: 'unknown',
					externalProbesSent: 0,
					defaultExternalProbe: false
				};
			}
			var mergedKv = mergeObj(rawKv, exportDraftKv());
			var plan = typeof de.compileDnsExecPlan === 'function' ? de.compileDnsExecPlan({
				store: {kv: mergedKv, epoch: epoch},
				nodes: topology.nodes,
				frontDomains: topology.frontDomains,
				sources: topology.dnsSources,
				dedicatedSources: topology.dedicatedSources,
				choiceOrder: topology.choiceOrder,
				scopeState: dnsExecScopeState || {},
				edition: edition,
				resourceDigest: resDigest,
				secrets: extraSecrets
			}) : null;
			var hasRuntimeEv = runtimeEvidence && runtimeEvidence.available === true;
			var evListeners = null;
			if (hasRuntimeEv && isObj(runtimeEvidence.listeners) && (runtimeEvidence.listeners.udpReady !== null || runtimeEvidence.listeners.tcpReady !== null)) {
				evListeners = {
					udp: runtimeEvidence.listeners.udpReady,
					tcp: runtimeEvidence.listeners.tcpReady
				};
			}
			var evVerify = null;
			if (hasRuntimeEv && isObj(runtimeEvidence.query) && runtimeEvidence.query.queryReady !== null && runtimeEvidence.query.queryReady !== undefined) {
				evVerify = {
					udpReady: isObj(runtimeEvidence.listeners) ? runtimeEvidence.listeners.udpReady : null,
					tcpReady: isObj(runtimeEvidence.listeners) ? runtimeEvidence.listeners.tcpReady : null,
					queryReady: runtimeEvidence.query.queryReady
				};
				if (runtimeEvidence.query.aReady !== undefined && runtimeEvidence.query.aReady !== null) {
					evVerify.aReady = runtimeEvidence.query.aReady;
				}
				if (runtimeEvidence.query.aaaaReady !== undefined && runtimeEvidence.query.aaaaReady !== null) {
					evVerify.aaaaReady = runtimeEvidence.query.aaaaReady;
				}
			}
			var recIn = dnsExecReceipt;
			if (!recIn && hasRuntimeEv && runtimeEvidence.state !== 'unknown') {
				var recGuard = runtimeEvidence.guardState !== 'unknown'
					? runtimeEvidence.guardState
					: (runtimeEvidence.loadedVerified === true ? 'unchanged' : 'unknown');
				var recRollback = runtimeEvidence.rollback !== 'unavailable'
					? runtimeEvidence.rollback
					: (runtimeEvidence.loadedVerified === true ? 'not_required' : 'unavailable');
				recIn = {
					requestId: runtimeEvidence.requestId || 'R_DNS_CFG',
					state: runtimeEvidence.state,
					savedRevision: runtimeEvidence.savedRevision !== null ? runtimeEvidence.savedRevision : epoch.savedRevision,
					loadedRevision: runtimeEvidence.loadedRevision,
					bootId: epoch.bootId,
					wanEpoch: epoch.wanEpoch,
					runEpoch: epoch.runEpoch,
					components: {
						dns: runtimeEvidence.loadedVerified ? 'verified' : (runtimeEvidence.process && runtimeEvidence.process.status === 'verified' ? 'verified' : 'unknown'),
						config: (runtimeEvidence.generation && runtimeEvidence.generation.status) || 'unknown'
					},
					guardState: recGuard,
					rollback: recRollback,
					nextAction: runtimeEvidence.nextAction,
					failure: runtimeEvidence.failure
				};
			}
			var obs = de.buildPageObservation({
				page: '#102',
				plan: plan,
				publishResult: dnsExecPublish,
				receipt: recIn,
				runtime: dnsExecRuntime,
				listeners: evListeners,
				verify: evVerify,
				backoff: dnsExecBackoff,
				lastFailure: dnsExecLastFailure || runtimeEvidence.failure,
				idleConnection: dnsExecIdleConnection,
				resourceDigest: resDigest,
				secrets: extraSecrets
			});
			return mergeObj(obs, {available: true});
		}

		function getViewModel(route) {
			var r = route === 'china' || route === 'smart' ? route : 'dns';
			var activePlan = draft.values.ss_basic_dns_plan;
			var savedPlan = baseline.values.ss_basic_dns_plan;
			var loadedPlan = runtimeEvidence.loadedVerified
				? (loadedKv && loadedKv.ss_basic_dns_plan ? loadedKv.ss_basic_dns_plan : savedPlan)
				: null;
			var validation = validateAll();
			var changed = getChangedFields();
			var impact = computeRestartImpact(changed);
			var conflicts = analyzeConflicts();
			var lk = currentAaaaLock();

			var inactiveBanner = {visible: false, label: '', detail: '', activateActionLabel: '', targetPlan: null};
			if (r === 'china' && activePlan !== '1') {
				inactiveBanner = {
					visible: true,
					label: '设置保留',
					detail: '当前生效主方案为 SmartDNS；本页 ChinaDNS-NG 六路上游与过滤参数已完整保留，查看不会自动切换主方案。',
					activateActionLabel: '选用此方案',
					targetPlan: '1'
				};
			} else if (r === 'smart' && activePlan !== '2') {
				inactiveBanner = {
					visible: true,
					label: '设置保留',
					detail: '当前生效主方案为 ChinaDNS-NG；本页 SmartDNS 策略与 chn/gfw 分组已完整保留，查看不会自动切换主方案。',
					activateActionLabel: '选用此方案',
					targetPlan: '2'
				};
			}

			var chinaSlots = {china: [], trust: []};
			for (var s = 1; s <= 3; s++) {
				chinaSlots.china.push(getChinaSlot('china', s));
				chinaSlots.trust.push(getChinaSlot('trust', s));
			}

			function buildSmartGroupVm(gk) {
				var g = draft.smartGroups[gk];
				var items = [];
				var preservedIpv6Count = 0;
				for (var i = 0; i < g.items.length; i++) {
					var it = g.items[i];
					var ipv6Warn = !ipv6Available && it.net === 'ipv6';
					if (ipv6Warn) preservedIpv6Count++;
					items.push({
						id: it.id,
						provider: it.provider || (it.kind === 'isp' ? ('ISP DNS ' + it.slot) : 'DNS'),
						description: it.description || '',
						proto: it.proto,
						kind: it.kind,
						slot: it.slot || '',
						address: it.kind === 'isp'
							? ((it.slot === '2' ? ispDns2 : ispDns1) || ('ISP DNS ' + it.slot))
							: (it.proto === 'dot' ? (it.host + '@' + it.host_ip) : it.addr),
						port: it.port || (it.proto === 'dot' ? 853 : 53),
						net: it.net,
						enabled: it.enabled !== false,
						ipv6UnavailablePreserved: ipv6Warn,
						ipv6StatusLabel: it.net === 'ipv6' ? (ipv6Available ? 'IPv6 可用' : 'IPv6 已保留（固件无 IPv6 服务）') : 'IPv4'
					});
				}
				return redactTree({
					group: gk,
					storageKey: 'ss_basic_smrt_' + gk + '_dns',
					selectorId: 'smartdns_' + gk + '_selector',
					selectedCandidateId: smartSelectors[gk],
					candidates: deepClone(catalog.smartdns[gk]),
					items: items,
					count: items.length,
					enabledCount: countEnabledSmartServers(gk),
					limit: SMARTDNS_GROUP_LIMIT,
					overLimit: items.length > SMARTDNS_GROUP_LIMIT,
					corrupt: g.corrupt === true,
					preservedIpv6Count: preservedIpv6Count,
					pendingRejectedInput: pendingSmartInput[gk] ? deepClone(pendingSmartInput[gk]) : null,
					canAddMore: items.length < SMARTDNS_GROUP_LIMIT
				}, extraSecrets);
			}

			var visiblePlanFields = {
				ss_basic_dns_plan: !isFieldHiddenInLite('ss_basic_dns_plan'),
				ss_basic_node_ipv4_only: !isFieldHiddenInLite('ss_basic_node_ipv4_only'),
				ss_basic_block_resov: !isFieldHiddenInLite('ss_basic_block_resov'),
				ss_basic_dns_serverx: !isFieldHiddenInLite('ss_basic_dns_serverx'),
				ss_basic_dns_hijack: !isFieldHiddenInLite('ss_basic_dns_hijack'),
				ss_basic_proxy_newb: !isFieldHiddenInLite('ss_basic_proxy_newb'),
				ss_dnsmasq: !isFieldHiddenInLite('ss_dnsmasq')
			};

			return {
				route: r,
				edition: edition,
				schema: schema,
				ipv6Available: ipv6Available,
				ipv6HiddenCandidateCount: catalog.ipv6HiddenCount,
				activePlan: activePlan,
				activePlanName: activePlan === '2' ? 'smartdns' : 'chinadns-ng',
				savedPlan: savedPlan,
				savedPlanName: savedPlan === '2' ? 'smartdns' : 'chinadns-ng',
				loadedPlan: loadedPlan,
				loadedPlanName: loadedPlan === '2' ? 'smartdns' : (loadedPlan === '1' ? 'chinadns-ng' : '未知（未验证）'),
				planPendingApply: (activePlan !== savedPlan) || !runtimeEvidence.loadedVerified || (loadedPlan !== null && loadedPlan !== activePlan),
				dirty: changed.length > 0,
				changedCount: changed.length,
				changedFields: changed,
				restartImpact: impact,
				inactivePlanBanner: inactiveBanner,
				handlingSources: getHandlingSources(),
				visiblePlanFields: visiblePlanFields,
				preservedHiddenValues: redactTree(preservedHiddenValues, extraSecrets),
				planFields: {
					ss_basic_dns_plan: activePlan,
					ss_basic_node_ipv4_only: draft.values.ss_basic_node_ipv4_only === '1',
					ss_basic_block_resov: draft.values.ss_basic_block_resov === '1',
					ss_basic_dns_serverx: draft.values.ss_basic_dns_serverx === '1',
					ss_basic_dns_hijack: draft.values.ss_basic_dns_hijack === '1',
					ss_basic_proxy_newb: draft.values.ss_basic_proxy_newb === '1',
					ss_dnsmasq: redactText(draft.dnsmasqText, extraSecrets),
					dnsmasqRawLength: draft.dnsmasqText.length,
					dnsmasqInactive: draft.values.ss_basic_dns_serverx === '1',
					dnsmasqInactiveNotice: draft.values.ss_basic_dns_serverx === '1'
						? '已启用替换 dnsmasq（实验特性）：自定义 dnsmasq 文本已保留且当前不生效，关闭后自动恢复生效。'
						: '',
					dnsmasqDecodeError: draft.dnsmasqDecodeError ? deepClone(draft.dnsmasqDecodeError) : null,
					nodeIpv4OnlyCrossHash: '#dual?source=dns&field=ss_basic_node_ipv4_only'
				},
				china: {
					strategy: draft.values.ss_basic_chng,
					slots: chinaSlots,
					aaaa: {
						dropDirect: draft.values.ss_basic_chng_ipv6_drop_direc === '1',
						dropProxy: effectiveDropProxyValue() === '1',
						persistedDropProxy: draft.values.ss_basic_chng_ipv6_drop_proxy === '1',
						userDropProxyPref: userDropProxyPref === '1',
						proxyLocked: lk.locked,
						proxyLockReason: lk.reason,
						ipv6Context: deepClone(ipv6Context)
					}
				},
				smart: {
					strategy: draft.values.ss_basic_smrt,
					chn: buildSmartGroupVm('chn'),
					gfw: buildSmartGroupVm('gfw')
				},
				conflicts: conflicts,
				validation: validation,
				runtimeEvidence: deepClone(runtimeEvidence),
				dnsExecObservation: getDnsExecObservation(r),
				lastNotice: lastNotice ? redactTree(lastNotice, extraSecrets) : null,
				lastPreview: lastPreview ? redactTree(lastPreview, extraSecrets) : null,
				lastLoadedAction: lastLoadedAction ? redactTree(lastLoadedAction, extraSecrets) : null,
				unrelatedDraftKeys: Object.keys(unrelatedDrafts).sort(),
				links: {
					dns: '#dns?source=' + r,
					china: '#china?source=' + r,
					smart: '#smart?source=' + r,
					dual: '#dual?source=dns&field=ss_basic_node_ipv4_only',
					dig: '#dig?source=' + r,
					diag: '#diag?source=' + r
				}
			};
		}

		return {
			getActivePlan: function() { return draft.values.ss_basic_dns_plan; },
			getEdition: function() { return edition; },
			getSchema: function() { return schema; },
			getCatalog: function() { return deepClone(catalog); },
			getDnsExecObservation: getDnsExecObservation,
			getUnrelatedDrafts: function() { return redactTree(deepClone(unrelatedDrafts), extraSecrets); },
			getSanitizedKv: getSanitizedKv,
			exportDraftKv: exportDraftKv,
			exportBaselineKv: exportBaselineKv,
			getChangedFields: getChangedFields,
			isDirty: isDirty,
			setDnsPlan: setDnsPlan,
			activatePlan: setDnsPlan,
			setPlanField: setPlanField,
			setDnsmasqText: setDnsmasqText,
			setChinaStrategy: setChinaStrategy,
			setChinaSlotEnabled: setChinaSlotEnabled,
			setChinaSlotProtocol: setChinaSlotProtocol,
			setChinaSlotPreset: setChinaSlotPreset,
			setChinaSlotCustom: setChinaSlotCustom,
			setAaaaDropDirect: setAaaaDropDirect,
			setAaaaDropProxy: setAaaaDropProxy,
			setIpv6Context: setIpv6Context,
			setSmartStrategy: setSmartStrategy,
			setSmartSelector: setSmartSelector,
			addSmartdnsServer: addSmartdnsServer,
			setSmartdnsGroup: setSmartdnsGroup,
			removeSmartdnsServer: removeSmartdnsServer,
			toggleSmartdnsServer: toggleSmartdnsServer,
			setDedicatedSources: function(list) {
				topology.dedicatedSources = Array.isArray(list) ? deepClone(list) : [];
				return analyzeConflicts();
			},
			setNodes: function(list) {
				topology.nodes = Array.isArray(list) ? deepClone(list) : [];
				return analyzeConflicts();
			},
			setChoiceOrder: function(list) {
				topology.choiceOrder = Array.isArray(list) ? deepClone(list) : null;
				return analyzeConflicts();
			},
			analyzeConflicts: analyzeConflicts,
			evaluateDnsRouting: evaluateDnsRouting,
			validate: validateAll,
			previewSave: previewSave,
			previewApply: previewApply,
			isPreviewCurrent: isPreviewCurrent,
			validatePlanForConfirm: validatePlanForConfirm,
			stageToDraft: stageToDraft,
			cancelDraft: cancelDraft,
			applyRuntimeReadback: applyRuntimeReadback,
			buildLoadedActionIntent: buildLoadedActionIntent,
			getViewModel: getViewModel,
			navigate: function(hash) {
				if (onNavigate) return onNavigate(hash);
				return false;
			}
		};
	}

	/* =========================================================================
	 * Strict DOM Renderer (createElement/textContent only, Zero Inline Handlers, Unique IDs,
	 * Focus / Caret / IME Continuity)
	 * ========================================================================= */
	function clearChildren(el) {
		while (el && el.firstChild) el.removeChild(el.firstChild);
	}

	function mkEl(doc, tag, className, text) {
		var el = doc.createElement(tag);
		if (className) el.className = className;
		if (text !== undefined && text !== null) el.textContent = String(text);
		return el;
	}

	function mountDnsConfig(container, opts) {
		opts = isObj(opts) ? opts : {};
		var doc = opts.document || (container && container.ownerDocument) || (root && root.document);
		if (!container || !doc) throw new Error('mountDnsConfig requires container and document');
		var route = opts.route === 'china' || opts.route === 'smart' ? opts.route : 'dns';
		var store = opts.store || createDnsConfigStore(opts.storeOptions || {});
		var onNavigate = typeof opts.onNavigate === 'function' ? opts.onNavigate : function(h) { return store.navigate(h); };
		var onSyncAll = typeof opts.onSyncAll === 'function' ? opts.onSyncAll : null;
		mountSeq += 1;
		var idPrefix = 'fss4-dns-m' + mountSeq + '-';
		var mounted = true;
		var composingField = null;
		var pendingFocus = null;
		var lastRoutingEval = null;

		function notifyRenderAll() {
			if (onSyncAll) onSyncAll();
			else render();
		}

		function captureFocus(el, key) {
			pendingFocus = {
				key: key,
				start: typeof el.selectionStart === 'number' ? el.selectionStart : null,
				end: typeof el.selectionEnd === 'number' ? el.selectionEnd : null
			};
		}

		function restoreFocus() {
			if (!pendingFocus) return;
			var targetKey = pendingFocus.key;
			var selStart = pendingFocus.start;
			var selEnd = pendingFocus.end;
			pendingFocus = null;
			function findByFocusKey(node) {
				if (!node) return null;
				if (node.getAttribute && node.getAttribute('data-fss4-dns-focus-key') === targetKey) return node;
				var kids = node.childNodes || [];
				for (var i = 0; i < kids.length; i++) {
					var hit = findByFocusKey(kids[i]);
					if (hit) return hit;
				}
				return null;
			}
			var found = findByFocusKey(container);
			if (found && typeof found.focus === 'function') {
				found.focus();
				if (selStart !== null && typeof found.setSelectionRange === 'function') {
					try { found.setSelectionRange(selStart, selEnd !== null ? selEnd : selStart); } catch (e) {}
				}
			}
		}

		function mkBtn(label, action, extraAttrs, handler) {
			var b = mkEl(doc, 'button', 'fss4-dns-btn', label);
			b.type = 'button';
			b.setAttribute('data-fss4-dns-action', action);
			if (isObj(extraAttrs)) {
				var ks = Object.keys(extraAttrs);
				for (var i = 0; i < ks.length; i++) b.setAttribute(ks[i], String(extraAttrs[ks[i]]));
			}
			b.addEventListener('click', function(ev) {
				if (ev && typeof ev.preventDefault === 'function') ev.preventDefault();
				if (typeof handler === 'function') handler(ev);
			}, false);
			return b;
		}

		function renderStatusHeader(parent, vm) {
			var card = mkEl(doc, 'div', 'fss4-dns-card');
			var titleMap = {dns: 'DNS 方案总览与基础开关 (#dns)', china: 'ChinaDNS-NG 策略、六路上游与 AAAA 过滤 (#china)', smart: 'SmartDNS 策略与 chn / gfw 分组 (#smart)'};
			card.appendChild(mkEl(doc, 'div', 'fss4-dns-title', titleMap[route]));

			var meta = mkEl(doc, 'div', 'fss4-dns-line',
				'已加载方案：' + vm.loadedPlanName +
				' ｜ 已保存方案：' + vm.savedPlanName +
				' ｜ 草稿主方案：' + vm.activePlanName +
				(vm.dirty ? (' ｜ 未保存变更 ' + vm.changedCount + ' 项（' + vm.restartImpact.label + '）') : ' ｜ 当前无未保存差异'));
			meta.setAttribute('data-fss4-dns-status-bar', '1');
			card.appendChild(meta);

			var src = vm.handlingSources;
			card.appendChild(mkEl(doc, 'div', 'fss4-dns-line',
				'直连 DNS 来源：' + src.directDns.plan + '（' + (src.directDns.upstreams.join(', ') || '无') + '）'));
			card.appendChild(mkEl(doc, 'div', 'fss4-dns-line',
				'代理 DNS 来源：' + src.proxyDns.plan + '（' + (src.proxyDns.upstreams.join(', ') || '无') + '）'));
			card.appendChild(mkEl(doc, 'div', 'fss4-dns-line',
				'AAAA 处理来源：直连过滤=' + (src.aaaaHandling.directDrop ? '开' : '关') +
				'，代理过滤=' + (src.aaaaHandling.proxyDrop ? '开' : '关') +
				(src.aaaaHandling.proxyLocked ? '（已锁定）' : '') +
				'，节点域名仅 IPv4=' + (src.aaaaHandling.nodeIpv4Only ? '开' : '关')));

			/* Navigation strip across the 3 unified DNS pages + IPv6 / DNS Test */
			var navBar = mkEl(doc, 'div', 'fss4-dns-actions');
			navBar.appendChild(mkBtn('DNS 方案 (#dns)', 'nav-dns', {'data-fss4-dns-target': vm.links.dns}, function() { onNavigate(vm.links.dns); }));
			navBar.appendChild(mkBtn('ChinaDNS (#china)', 'nav-china', {'data-fss4-dns-target': vm.links.china}, function() { onNavigate(vm.links.china); }));
			navBar.appendChild(mkBtn('SmartDNS (#smart)', 'nav-smart', {'data-fss4-dns-target': vm.links.smart}, function() { onNavigate(vm.links.smart); }));
			navBar.appendChild(mkBtn('IPv6 联动 (#dual)', 'nav-dual', {'data-fss4-dns-target': vm.links.dual}, function() { onNavigate(vm.links.dual); }));
			navBar.appendChild(mkBtn('DNS 测试 (#dig · 仅已加载版)', 'loaded-dns-test', {'data-fss4-dns-target': vm.links.dig}, function() {
				store.buildLoadedActionIntent('dns_test', {from: route});
				onNavigate(vm.links.dig);
				notifyRenderAll();
			}));
			card.appendChild(navBar);

			if (vm.inactivePlanBanner.visible) {
				var banner = mkEl(doc, 'div', 'fss4-dns-notice');
				banner.setAttribute('data-fss4-dns-inactive-banner', '1');
				banner.appendChild(mkEl(doc, 'div', 'fss4-dns-line', '【' + vm.inactivePlanBanner.label + '】' + vm.inactivePlanBanner.detail));
				banner.appendChild(mkBtn(vm.inactivePlanBanner.activateActionLabel, 'activate-plan', {'data-fss4-dns-target-plan': vm.inactivePlanBanner.targetPlan}, function() {
					store.activatePlan(vm.inactivePlanBanner.targetPlan);
					notifyRenderAll();
				}));
				card.appendChild(banner);
			}

			if (vm.lastNotice) {
				var nBox = mkEl(doc, 'div', 'fss4-dns-notice', vm.lastNotice.message);
				nBox.setAttribute('data-fss4-dns-notice', vm.lastNotice.code || vm.lastNotice.kind || 'info');
				card.appendChild(nBox);
			}
			parent.appendChild(card);
		}

		function renderDnsPlanPage(parent, vm) {
			var card = mkEl(doc, 'div', 'fss4-dns-card');
			card.appendChild(mkEl(doc, 'div', 'fss4-dns-title', '主方案与基础 DNS 设置（7 项）'));

			if (vm.visiblePlanFields.ss_basic_dns_plan) {
				var rowPlan = mkEl(doc, 'div', 'fss4-dns-row');
				rowPlan.appendChild(mkEl(doc, 'label', 'fss4-dns-label', '选择DNS主方案'));
				var selPlan = doc.createElement('select');
				selPlan.id = idPrefix + 'dns-plan';
				selPlan.className = 'fss4-dns-select';
				selPlan.setAttribute('data-fss4-dns-field', 'ss_basic_dns_plan');
				for (var pi = 0; pi < DNS_PLANS.length; pi++) {
					var op = doc.createElement('option');
					op.value = DNS_PLANS[pi].value;
					op.textContent = DNS_PLANS[pi].label;
					op.selected = vm.activePlan === DNS_PLANS[pi].value;
					selPlan.appendChild(op);
				}
				selPlan.value = vm.activePlan;
				selPlan.addEventListener('change', function() {
					store.setDnsPlan(selPlan.value);
					notifyRenderAll();
				}, false);
				rowPlan.appendChild(selPlan);
				card.appendChild(rowPlan);
			}

			var boolDefs = [
				{key: 'ss_basic_node_ipv4_only', label: '节点域名仅解析 IPv4（默认关；仅影响节点与前置域名，变更按完整重启预览）'},
				{key: 'ss_basic_block_resov', label: '屏蔽 BlockList 域名解析'},
				{key: 'ss_basic_dns_serverx', label: '替换 dnsmasq（实验特性；开启时保留下方自定义文本并标为不生效）'},
				{key: 'ss_basic_dns_hijack', label: 'DNS 重定向'},
				{key: 'ss_basic_proxy_newb', label: 'New Bing 模式'}
			];
			for (var bi = 0; bi < boolDefs.length; bi++) {
				(function(bd) {
					if (!vm.visiblePlanFields[bd.key]) return;
					var row = mkEl(doc, 'div', 'fss4-dns-row');
					var cb = doc.createElement('input');
					cb.type = 'checkbox';
					cb.id = idPrefix + bd.key;
					cb.checked = vm.planFields[bd.key] === true;
					cb.setAttribute('data-fss4-dns-field', bd.key);
					cb.addEventListener('change', function() {
						store.setPlanField(bd.key, cb.checked);
						notifyRenderAll();
					}, false);
					var lbl = mkEl(doc, 'label', 'fss4-dns-label', bd.label);
					lbl.setAttribute('for', cb.id);
					row.appendChild(cb);
					row.appendChild(lbl);
					card.appendChild(row);
				}(boolDefs[bi]));
			}

			if (vm.visiblePlanFields.ss_dnsmasq) {
				var dmWrap = mkEl(doc, 'div', 'fss4-dns-row-col');
				dmWrap.appendChild(mkEl(doc, 'div', 'fss4-dns-label', '自定义 dnsmasq（多行原样保留）'));
				if (vm.planFields.dnsmasqInactive) {
					var inact = mkEl(doc, 'div', 'fss4-dns-notice', vm.planFields.dnsmasqInactiveNotice);
					inact.setAttribute('data-fss4-dns-dnsmasq-inactive', '1');
					dmWrap.appendChild(inact);
				}
				if (vm.planFields.dnsmasqDecodeError) {
					var derr = mkEl(doc, 'div', 'fss4-dns-error', vm.planFields.dnsmasqDecodeError.message);
					derr.setAttribute('data-fss4-dns-error-code', vm.planFields.dnsmasqDecodeError.code);
					dmWrap.appendChild(derr);
				}
				var ta = doc.createElement('textarea');
				ta.id = idPrefix + 'ss-dnsmasq';
				ta.className = 'fss4-dns-textarea';
				ta.rows = 6;
				ta.value = vm.planFields.ss_dnsmasq;
				ta.setAttribute('data-fss4-dns-field', 'ss_dnsmasq');
				ta.setAttribute('data-fss4-dns-focus-key', 'ss_dnsmasq');
				ta.addEventListener('compositionstart', function() { composingField = 'ss_dnsmasq'; }, false);
				ta.addEventListener('compositionend', function() {
					composingField = null;
					captureFocus(ta, 'ss_dnsmasq');
					store.setDnsmasqText(ta.value);
					notifyRenderAll();
				}, false);
				ta.addEventListener('input', function() {
					if (composingField === 'ss_dnsmasq') return;
					captureFocus(ta, 'ss_dnsmasq');
					store.setDnsmasqText(ta.value);
					notifyRenderAll();
				}, false);
				dmWrap.appendChild(ta);
				card.appendChild(dmWrap);
			}

			/* Loaded-version standalone actions */
			var actRow = mkEl(doc, 'div', 'fss4-dns-actions');
			actRow.appendChild(mkBtn('独立重启 dnsmasq（仅已加载版）', 'loaded-restart-dnsmasq', {}, function() {
				store.buildLoadedActionIntent('restart_dnsmasq', {});
				notifyRenderAll();
			}));
			actRow.appendChild(mkBtn('预览 #108 双方案路由/DNS 判定', 'eval-routes', {}, function() {
				lastRoutingEval = store.evaluateDnsRouting({});
				notifyRenderAll();
			}));
			card.appendChild(actRow);
			if (vm.lastLoadedAction) {
				var la = mkEl(doc, 'div', 'fss4-dns-notice', vm.lastLoadedAction.explanation);
				la.setAttribute('data-fss4-dns-loaded-action', vm.lastLoadedAction.kind);
				card.appendChild(la);
			}

			parent.appendChild(card);

			/* Cross-source conflicts panel */
			var confCard = mkEl(doc, 'div', 'fss4-dns-card');
			confCard.setAttribute('data-fss4-dns-conflicts-panel', '1');
			confCard.appendChild(mkEl(doc, 'div', 'fss4-dns-title', '跨来源专属上游与节点域名冲突（' + vm.conflicts.conflicts.length + ' 项冲突 / ' + vm.conflicts.deduplicated.length + ' 项同策略去重）'));
			if (vm.conflicts.conflicts.length === 0) {
				confCard.appendChild(mkEl(doc, 'div', 'fss4-dns-line', '当前无跨来源域名策略冲突。'));
			} else {
				for (var ci = 0; ci < vm.conflicts.conflicts.length; ci++) {
					var cf = vm.conflicts.conflicts[ci];
					var crow = mkEl(doc, 'div', 'fss4-dns-error',
						'域名 ' + cf.domain + '：受影响来源 [' + cf.affectedSources.join(', ') + '] 策略不一致；现行选择 group=' + cf.activeChoice.group + ', upstream=' + cf.activeChoice.upstream + ', aaaa=' + cf.activeChoice.aaaa);
					crow.setAttribute('data-fss4-dns-conflict-domain', cf.domain);
					confCard.appendChild(crow);
				}
			}
			parent.appendChild(confCard);
		}

		function renderChinaPage(parent, vm) {
			var card = mkEl(doc, 'div', 'fss4-dns-card');
			card.appendChild(mkEl(doc, 'div', 'fss4-dns-title', 'ChinaDNS-NG 策略与六路上游'));

			var sRow = mkEl(doc, 'div', 'fss4-dns-row');
			sRow.appendChild(mkEl(doc, 'label', 'fss4-dns-label', '选择 chinadns-ng 策略'));
			var sSel = doc.createElement('select');
			sSel.id = idPrefix + 'chng-strategy';
			sSel.className = 'fss4-dns-select';
			sSel.setAttribute('data-fss4-dns-field', 'ss_basic_chng');
			for (var si = 0; si < CHNG_STRATEGIES.length; si++) {
				var sop = doc.createElement('option');
				sop.value = CHNG_STRATEGIES[si][0];
				sop.textContent = CHNG_STRATEGIES[si][1];
				sop.selected = vm.china.strategy === CHNG_STRATEGIES[si][0];
				sSel.appendChild(sop);
			}
			sSel.value = vm.china.strategy;
			sSel.addEventListener('change', function() {
				store.setChinaStrategy(sSel.value);
				notifyRenderAll();
			}, false);
			sRow.appendChild(sSel);
			card.appendChild(sRow);

			var groups = [
				{key: 'china', label: '中国直连 DNS 1-3'},
				{key: 'trust', label: '可信代理 DNS 1-3'}
			];
			for (var gi = 0; gi < groups.length; gi++) {
				var grp = groups[gi];
				var gBox = mkEl(doc, 'div', 'fss4-dns-group');
				gBox.setAttribute('data-fss4-dns-china-group', grp.key);
				gBox.appendChild(mkEl(doc, 'div', 'fss4-dns-subtitle', grp.label));
				var slots = vm.china.slots[grp.key];
				for (var idx = 0; idx < slots.length; idx++) {
					(function(st) {
						var row = mkEl(doc, 'div', 'fss4-dns-slot-row');
						row.setAttribute('data-fss4-dns-slot', st.group + ':' + st.slot);

						var chk = doc.createElement('input');
						chk.type = 'checkbox';
						chk.id = idPrefix + st.chkKey;
						chk.checked = st.enabled;
						chk.setAttribute('data-fss4-dns-field', st.chkKey);
						chk.addEventListener('change', function() {
							store.setChinaSlotEnabled(st.group, st.slot, chk.checked);
							notifyRenderAll();
						}, false);
						row.appendChild(chk);
						row.appendChild(mkEl(doc, 'span', 'fss4-dns-slot-name', (st.group === 'china' ? '直连 ' : '代理 ') + st.slot));

						var typ = doc.createElement('select');
						typ.id = idPrefix + st.typKey;
						typ.className = 'fss4-dns-select';
						typ.setAttribute('data-fss4-dns-field', st.typKey);
						var protos = ['udp', 'tcp', 'dot'];
						for (var pi = 0; pi < protos.length; pi++) {
							var pop = doc.createElement('option');
							pop.value = protos[pi];
							pop.textContent = protos[pi].toUpperCase();
							pop.selected = st.protocol === protos[pi];
							typ.appendChild(pop);
						}
						typ.value = st.protocol;
						typ.addEventListener('change', function() {
							store.setChinaSlotProtocol(st.group, st.slot, typ.value);
							notifyRenderAll();
						}, false);
						row.appendChild(typ);

						var optSel = doc.createElement('select');
						optSel.id = idPrefix + st.optKey;
						optSel.className = 'fss4-dns-select';
						optSel.setAttribute('data-fss4-dns-field', st.optKey);
						if (st.preservedIpv6 && st.selectedOpt && !st.isCustom) {
							var presOp = doc.createElement('option');
							presOp.value = st.selectedOpt;
							presOp.textContent = st.selectedOpt + '（IPv6 已保留）';
							presOp.selected = true;
							optSel.appendChild(presOp);
						}
						for (var ci = 0; ci < st.candidates.length; ci++) {
							var cand = st.candidates[ci];
							var cop = doc.createElement('option');
							cop.value = cand.value;
							cop.textContent = cand.isCustom
								? cand.label
								: (cand.provider + ' · ' + cand.label + (cand.net === 'ipv6' ? ' [IPv6]' : ' [IPv4]'));
							cop.selected = st.selectedOpt === cand.value;
							optSel.appendChild(cop);
						}
						optSel.value = st.selectedOpt;
						optSel.addEventListener('change', function() {
							store.setChinaSlotPreset(st.group, st.slot, st.protocol, optSel.value);
							notifyRenderAll();
						}, false);
						row.appendChild(optSel);

						if (st.isCustom) {
							var usrIn = doc.createElement('input');
							usrIn.type = 'text';
							usrIn.id = idPrefix + st.usrKey;
							usrIn.className = 'fss4-dns-input';
							usrIn.value = st.customValue;
							usrIn.setAttribute('data-fss4-dns-field', st.usrKey);
							usrIn.setAttribute('data-fss4-dns-focus-key', st.usrKey);
							usrIn.addEventListener('compositionstart', function() { composingField = st.usrKey; }, false);
							usrIn.addEventListener('compositionend', function() {
								composingField = null;
								captureFocus(usrIn, st.usrKey);
								store.setChinaSlotCustom(st.group, st.slot, st.protocol, usrIn.value);
								notifyRenderAll();
							}, false);
							usrIn.addEventListener('input', function() {
								if (composingField === st.usrKey) return;
								captureFocus(usrIn, st.usrKey);
								store.setChinaSlotCustom(st.group, st.slot, st.protocol, usrIn.value);
								notifyRenderAll();
							}, false);
							row.appendChild(usrIn);
						}

						if (st.ipv6HiddenNotice) {
							var v6n = mkEl(doc, 'div', 'fss4-dns-notice', st.ipv6HiddenNotice);
							v6n.setAttribute('data-fss4-dns-ipv6-notice', st.group + ':' + st.slot);
							row.appendChild(v6n);
						}
						if (st.validationError) {
							var errEl = mkEl(doc, 'div', 'fss4-dns-error',
								'[' + st.validationError.group + ' #' + st.validationError.slot + ' ' + st.validationError.protocol.toUpperCase() + '] ' + st.validationError.message);
							errEl.setAttribute('data-fss4-dns-error-for', st.validationError.field);
							errEl.setAttribute('data-fss4-dns-error-code', st.validationError.code);
							row.appendChild(errEl);
						}
						gBox.appendChild(row);
					}(slots[idx]));
				}
				card.appendChild(gBox);
			}

			/* AAAA filtering section */
			var aaaaBox = mkEl(doc, 'div', 'fss4-dns-group');
			aaaaBox.appendChild(mkEl(doc, 'div', 'fss4-dns-subtitle', 'AAAA 记录过滤（直连与代理分开）'));

			var dRow = mkEl(doc, 'div', 'fss4-dns-row');
			var dCb = doc.createElement('input');
			dCb.type = 'checkbox';
			dCb.id = idPrefix + 'drop-direct';
			dCb.checked = vm.china.aaaa.dropDirect;
			dCb.setAttribute('data-fss4-dns-field', 'ss_basic_chng_ipv6_drop_direc');
			dCb.addEventListener('change', function() {
				store.setAaaaDropDirect(dCb.checked);
				notifyRenderAll();
			}, false);
			dRow.appendChild(dCb);
			dRow.appendChild(mkEl(doc, 'label', 'fss4-dns-label', '过滤直连 AAAA（ss_basic_chng_ipv6_drop_direc）'));
			aaaaBox.appendChild(dRow);

			var pRow = mkEl(doc, 'div', 'fss4-dns-row');
			var pCb = doc.createElement('input');
			pCb.type = 'checkbox';
			pCb.id = idPrefix + 'drop-proxy';
			pCb.checked = vm.china.aaaa.dropProxy;
			pCb.disabled = vm.china.aaaa.proxyLocked;
			pCb.setAttribute('data-fss4-dns-field', 'ss_basic_chng_ipv6_drop_proxy');
			pCb.addEventListener('change', function() {
				store.setAaaaDropProxy(pCb.checked);
				notifyRenderAll();
			}, false);
			pRow.appendChild(pCb);
			pRow.appendChild(mkEl(doc, 'label', 'fss4-dns-label', '过滤代理 AAAA（ss_basic_chng_ipv6_drop_proxy）'));
			aaaaBox.appendChild(pRow);

			if (vm.china.aaaa.proxyLocked) {
				var lNote = mkEl(doc, 'div', 'fss4-dns-notice', vm.china.aaaa.proxyLockReason);
				lNote.setAttribute('data-fss4-dns-aaaa-locked', '1');
				aaaaBox.appendChild(lNote);
			}
			card.appendChild(aaaaBox);
			parent.appendChild(card);
		}

		function renderSmartPage(parent, vm) {
			var card = mkEl(doc, 'div', 'fss4-dns-card');
			card.appendChild(mkEl(doc, 'div', 'fss4-dns-title', 'SmartDNS 策略与 chn / gfw 分组（每组 1-16 台）'));

			var sRow = mkEl(doc, 'div', 'fss4-dns-row');
			sRow.appendChild(mkEl(doc, 'label', 'fss4-dns-label', '选择 smartdns 策略'));
			var sSel = doc.createElement('select');
			sSel.id = idPrefix + 'smrt-strategy';
			sSel.className = 'fss4-dns-select';
			sSel.setAttribute('data-fss4-dns-field', 'ss_basic_smrt');
			for (var si = 0; si < SMRT_STRATEGIES.length; si++) {
				var op = doc.createElement('option');
				op.value = SMRT_STRATEGIES[si][0];
				op.textContent = SMRT_STRATEGIES[si][1];
				op.selected = vm.smart.strategy === SMRT_STRATEGIES[si][0];
				sSel.appendChild(op);
			}
			sSel.value = vm.smart.strategy;
			sSel.addEventListener('change', function() {
				store.setSmartStrategy(sSel.value);
				notifyRenderAll();
			}, false);
			sRow.appendChild(sSel);
			card.appendChild(sRow);

			var gKeys = ['chn', 'gfw'];
			for (var gi = 0; gi < gKeys.length; gi++) {
				(function(gk) {
					var gv = vm.smart[gk];
					var gBox = mkEl(doc, 'div', 'fss4-dns-group');
					gBox.setAttribute('data-fss4-dns-smart-group', gk);
					gBox.appendChild(mkEl(doc, 'div', 'fss4-dns-subtitle',
						(gk === 'chn' ? 'chn 国内分组' : 'gfw 可信分组') + '（' + gv.count + ' / ' + gv.limit + ' 台，已启用 ' + gv.enabledCount + ' 台）'));

					var pickRow = mkEl(doc, 'div', 'fss4-dns-row');
					var sel = doc.createElement('select');
					sel.id = idPrefix + 'smrt-picker-' + gk;
					sel.className = 'fss4-dns-select';
					sel.setAttribute('data-fss4-dns-smart-selector', gk);
					for (var ci = 0; ci < gv.candidates.length; ci++) {
						var c = gv.candidates[ci];
						var cop = doc.createElement('option');
						cop.value = c.id;
						cop.textContent = '[' + c.proto.toUpperCase() + '] ' + (c.kind === 'isp' ? c.provider : (c.proto === 'dot' ? (c.host + '@' + c.host_ip) : c.addr)) + ' - ' + c.provider;
						cop.selected = gv.selectedCandidateId === c.id;
						sel.appendChild(cop);
					}
					sel.value = gv.selectedCandidateId;
					sel.addEventListener('change', function() {
						store.setSmartSelector(gk, sel.value);
					}, false);
					pickRow.appendChild(sel);
					pickRow.appendChild(mkBtn('添加到 ' + gk + ' 组', 'smart-add', {'data-fss4-dns-group': gk}, function() {
						store.addSmartdnsServer(gk, sel.value);
						notifyRenderAll();
					}));
					gBox.appendChild(pickRow);

					if (gv.preservedIpv6Count > 0) {
						var v6n = mkEl(doc, 'div', 'fss4-dns-notice', '固件未启用 IPv6 服务，已隐藏 IPv6 候选并保留本组既有 ' + gv.preservedIpv6Count + ' 条 IPv6 服务器。');
						v6n.setAttribute('data-fss4-dns-smart-ipv6-preserved', gk);
						gBox.appendChild(v6n);
					}

					if (gv.pendingRejectedInput) {
						var pendList = Array.isArray(gv.pendingRejectedInput) ? gv.pendingRejectedInput : [gv.pendingRejectedInput];
						var pendLabels = [];
						for (var pi2 = 0; pi2 < pendList.length; pi2++) {
							var pit = pendList[pi2];
							if (isObj(pit)) {
								pendLabels.push(strVal(pit.provider || 'DNS') + ' (' + strVal(pit.proto || 'udp').toUpperCase() + ': ' + strVal(pit.proto === 'dot' ? (pit.host + '@' + pit.host_ip) : (pit.addr || pit.id)) + ')');
							}
						}
						var pBox2 = mkEl(doc, 'div', 'fss4-dns-error',
							'超限已拒绝（保留用户输入且未截断既有组）：' + (pendLabels.length ? pendLabels.join('，') : '空列表'));
						pBox2.setAttribute('data-fss4-dns-smart-pending-input', gk);
						gBox.appendChild(pBox2);
					}

					for (var ii = 0; ii < gv.items.length; ii++) {
						(function(item) {
							var iRow = mkEl(doc, 'div', 'fss4-dns-slot-row');
							iRow.setAttribute('data-fss4-dns-smart-item', gk + ':' + item.id);
							iRow.appendChild(mkEl(doc, 'span', 'fss4-dns-line',
								item.provider + ' ｜ ' + item.proto.toUpperCase() + ' ｜ ' + item.address + ' ｜ ' + item.ipv6StatusLabel + (item.enabled ? '' : '（已禁用）')));
							iRow.appendChild(mkBtn(item.enabled ? '禁用' : '恢复启用', 'smart-toggle', {'data-fss4-dns-group': gk, 'data-fss4-dns-item-id': item.id}, function() {
								store.toggleSmartdnsServer(gk, item.id, !item.enabled);
								notifyRenderAll();
							}));
							iRow.appendChild(mkBtn('移除', 'smart-remove', {'data-fss4-dns-group': gk, 'data-fss4-dns-item-id': item.id}, function() {
								store.removeSmartdnsServer(gk, item.id);
								notifyRenderAll();
							}));
							gBox.appendChild(iRow);
						}(gv.items[ii]));
					}
					card.appendChild(gBox);
				}(gKeys[gi]));
			}
			parent.appendChild(card);
		}

		function renderActionAndEvidenceFooter(parent, vm) {
			var card = mkEl(doc, 'div', 'fss4-dns-card');
			card.appendChild(mkEl(doc, 'div', 'fss4-dns-title', '#107 保存/应用预览与 #125 运行态分层证据'));

			var bar = mkEl(doc, 'div', 'fss4-dns-actions');
			bar.appendChild(mkBtn('预览仅保存（不 reload）', 'preview-save', {}, function() {
				store.previewSave();
				notifyRenderAll();
			}));
			bar.appendChild(mkBtn('预览应用（' + vm.restartImpact.label + '）', 'preview-apply', {}, function() {
				store.previewApply();
				notifyRenderAll();
			}));
			bar.appendChild(mkBtn('取消草稿（不重启）', 'cancel-draft', {}, function() {
				store.cancelDraft();
				notifyRenderAll();
			}));
			card.appendChild(bar);

			if (vm.validation.errors.length > 0) {
				for (var ei = 0; ei < vm.validation.errors.length; ei++) {
					var er = vm.validation.errors[ei];
					var ee = mkEl(doc, 'div', 'fss4-dns-error', '[' + er.code + '] ' + er.message);
					ee.setAttribute('data-fss4-dns-validation-error', er.code);
					card.appendChild(ee);
				}
			}

			if (vm.lastPreview) {
				var pv = vm.lastPreview;
				var pBox = mkEl(doc, 'div', 'fss4-dns-pre');
				pBox.setAttribute('data-fss4-dns-preview-op', pv.op);
				pBox.textContent = '操作：' + pv.op + ' ｜ 动作：' + pv.action + ' ｜ 重启影响：' + pv.restartLabel +
					' ｜ 生效方案：' + pv.activePlan + ' ｜ 变更数：' + pv.changes.length +
					(pv.blocked ? (' ｜ 已阻断：' + pv.errors.map(function(e) { return e.code; }).join(',')) : ' ｜ 校验通过（0 写入预览）');
				card.appendChild(pBox);
			}

			if (lastRoutingEval) {
				var rBox = mkEl(doc, 'div', 'fss4-dns-pre');
				rBox.setAttribute('data-fss4-dns-routes-eval', lastRoutingEval.ok ? 'ok' : 'error');
				if (!lastRoutingEval.ok) {
					rBox.textContent = '路由/DNS 判定不可用：' + lastRoutingEval.code + ' - ' + lastRoutingEval.message;
				} else {
					var cInfo = lastRoutingEval.byResolver.china;
					var sInfo = lastRoutingEval.byResolver.smart;
					rBox.textContent = 'ChinaDNS-NG tableId=' + (cInfo ? cInfo.tableId : 'null') +
						' ｜ SmartDNS tableId=' + (sInfo ? sInfo.tableId : 'null');
				}
				card.appendChild(rBox);
			}

			var ev = vm.runtimeEvidence;
			var evBox = mkEl(doc, 'div', 'fss4-dns-group');
			evBox.setAttribute('data-fss4-dns-evidence', '1');
			evBox.appendChild(mkEl(doc, 'div', 'fss4-dns-line', '运行状态：' + ev.state + ' ｜ 已验证加载：' + (ev.loadedVerified ? '是' : '否') + ' ｜ 保存版=' + String(ev.savedRevision) + ' / 已加载版=' + String(ev.loadedRevision)));
			evBox.appendChild(mkEl(doc, 'div', 'fss4-dns-line', '1. 生成：' + ev.generation.detail));
			evBox.appendChild(mkEl(doc, 'div', 'fss4-dns-line', '2. 进程：' + ev.process.detail));
			evBox.appendChild(mkEl(doc, 'div', 'fss4-dns-line', '3. 监听：' + ev.listeners.detail));
			evBox.appendChild(mkEl(doc, 'div', 'fss4-dns-line', '4. 查询：' + ev.query.detail));
			evBox.appendChild(mkEl(doc, 'div', 'fss4-dns-line', '5. 防火墙：' + ev.firewall.detail));
			if (ev.failure) {
				evBox.appendChild(mkEl(doc, 'div', 'fss4-dns-error', '失败原因：[' + ev.failure.code + '] ' + (ev.failure.reason || ev.failure.path)));
			}
			if (vm.dnsExecObservation) {
				var dObs = vm.dnsExecObservation;
				var dBox = mkEl(doc, 'div', 'fss4-dns-group');
				dBox.setAttribute('data-fss4-dns-exec-observation', '1');
				if (!dObs.available) {
					dBox.appendChild(mkEl(doc, 'div', 'fss4-dns-line',
						'#125 节点 DNS 执行观测：未加载 Fss4DnsExec，当前保持只读降级（unknown，零外部探测）。'));
				} else {
					dBox.appendChild(mkEl(doc, 'div', 'fss4-dns-line',
						'#125 期望方案=' + strVal(dObs.expected && dObs.expected.planName, 'unknown') +
						' ｜ 已运行方案=' + strVal(dObs.running && dObs.running.planName, '未核验') +
						' ｜ 状态=' + strVal(dObs.running && dObs.running.state, 'unknown') +
						' ｜ 证据=' + strVal(dObs.evidenceLevel, 'unknown')));
					dBox.appendChild(mkEl(doc, 'div', 'fss4-dns-line',
						'#125 监听：UDP=' + strVal(dObs.listeners && dObs.listeners.udp && dObs.listeners.udp.status, 'unknown') +
						' / TCP=' + strVal(dObs.listeners && dObs.listeners.tcp && dObs.listeners.tcp.status, 'unknown') +
						' ｜ 资源摘要=' + strVal(dObs.resourceDigest && dObs.resourceDigest.expected, '-') +
						'（运行=' + strVal(dObs.resourceDigest && dObs.resourceDigest.running, '未核验') + '）'));
					dBox.appendChild(mkEl(doc, 'div', 'fss4-dns-line',
						'#125 来源冲突=' + String((dObs.sourceConflicts || []).length) +
						((dObs.sourceConflicts && dObs.sourceConflicts.length > 0)
							? ('（' + dObs.sourceConflicts.map(function(c) { return c.domain + '[' + (c.sources || []).join(',') + ']'; }).join('；') + '）')
							: '') +
						' ｜ 上次失败=' + (dObs.lastFailure ? (dObs.lastFailure.code + '@' + dObs.lastFailure.path) : '无') +
						' ｜ 下次重试=' + (dObs.nextRetryAt && dObs.nextRetryAt.scheduled ? (String(dObs.nextRetryAt.delaySec) + 's') : (dObs.nextRetryAt && dObs.nextRetryAt.exhausted ? '已达上限' : '无'))));
				}
				evBox.appendChild(dBox);
			}
			card.appendChild(evBox);
			parent.appendChild(card);
		}

		function render() {
			if (!mounted) return;
			if (composingField !== null) return;
			clearChildren(container);
			var vm = store.getViewModel(route);
			var wrap = mkEl(doc, 'div', 'fss4-dns-view');
			wrap.setAttribute('data-fss4-dns-view', route);
			renderStatusHeader(wrap, vm);
			if (route === 'dns') renderDnsPlanPage(wrap, vm);
			else if (route === 'china') renderChinaPage(wrap, vm);
			else renderSmartPage(wrap, vm);
			renderActionAndEvidenceFooter(wrap, vm);
			container.appendChild(wrap);
			restoreFocus();
		}

		render();

		return {
			route: route,
			store: store,
			render: render,
			show: function() {
				if (container.style) container.style.display = 'block';
				render();
			},
			hide: function() {
				if (container.style) container.style.display = 'none';
			},
			unmount: function() {
				mounted = false;
				clearChildren(container);
			}
		};
	}

	function mountDnsConfigRoutes(opts) {
		opts = isObj(opts) ? opts : {};
		var doc = opts.document || (root && root.document);
		var store = opts.store || createDnsConfigStore(opts.storeOptions || {});
		var onNavigate = typeof opts.onNavigate === 'function' ? opts.onNavigate : null;
		var handles = {};

		function syncAll() {
			for (var i = 0; i < ROUTES.length; i++) {
				if (handles[ROUTES[i]]) handles[ROUTES[i]].render();
			}
		}

		var map = [
			['dns', 'fss4-dns-plan-main'],
			['china', 'fss4-dns-china-main'],
			['smart', 'fss4-dns-smart-main']
		];
		for (var i = 0; i < map.length; i++) {
			var r = map[i][0];
			var el = doc ? doc.getElementById(map[i][1]) : null;
			if (el) {
				handles[r] = mountDnsConfig(el, {
					document: doc,
					route: r,
					store: store,
					onNavigate: onNavigate,
					onSyncAll: syncAll
				});
			}
		}

		return {
			store: store,
			dns: handles.dns || null,
			china: handles.china || null,
			smart: handles.smart || null,
			syncAll: syncAll,
			show: function(targetRoute) {
				var tr = targetRoute === 'china' || targetRoute === 'smart' ? targetRoute : 'dns';
				for (var j = 0; j < ROUTES.length; j++) {
					var rk = ROUTES[j];
					if (!handles[rk]) continue;
					if (rk === tr) handles[rk].show();
					else handles[rk].hide();
				}
				return handles[tr] || null;
			},
			unmount: function() {
				for (var j = 0; j < ROUTES.length; j++) {
					if (handles[ROUTES[j]]) handles[ROUTES[j]].unmount();
				}
			}
		};
	}

	return {
		ROUTES: ROUTES.slice(),
		DNS_PLANS: deepClone(DNS_PLANS),
		CHNG_STRATEGIES: deepClone(CHNG_STRATEGIES),
		SMRT_STRATEGIES: deepClone(SMRT_STRATEGIES),
		SMARTDNS_GROUP_LIMIT: SMARTDNS_GROUP_LIMIT,
		SMARTDNS_STORAGE_PREFIX: SMARTDNS_STORAGE_PREFIX,
		CUSTOM_OPT_VALUE: CUSTOM_OPT_VALUE,
		FIELD_INVENTORY: deepClone(FIELD_INVENTORY),
		FIELD_KEYS: FIELD_KEYS.slice(),
		FIELD_META: deepClone(FIELD_META),
		base64EncodeUtf8: base64EncodeUtf8,
		base64DecodeUtf8Strict: base64DecodeUtf8Strict,
		redactText: redactText,
		redactTree: redactTree,
		sanitizeDnsToken: sanitizeDnsToken,
		validIpv4: validIpv4,
		validIpv6: validIpv6,
		validDomain: validDomain,
		validPort: validPort,
		validateChinaUpstreamAddress: validateChinaUpstreamAddress,
		buildCatalog: buildCatalog,
		normalizeSmartdnsItem: normalizeSmartdnsItem,
		smartdnsItemDedupKey: smartdnsItemDedupKey,
		parseSmartdnsGroup: parseSmartdnsGroup,
		encodeSmartdnsGroup: encodeSmartdnsGroup,
		computeIpv6DropProxyLock: computeIpv6DropProxyLock,
		deriveRejectFwFallback: deriveRejectFwFallback,
		evaluateNodeLookup: evaluateNodeLookup,
		evaluateWan6Scenario: evaluateWan6Scenario,
		evaluateResourceReload: evaluateResourceReload,
		analyzeDomainConflicts: analyzeDomainConflicts,
		normalizeRuntimeEvidence: normalizeRuntimeEvidence,
		createDnsConfigStore: createDnsConfigStore,
		mountDnsConfig: mountDnsConfig,
		mountDnsConfigRoutes: mountDnsConfigRoutes
	};
}));
