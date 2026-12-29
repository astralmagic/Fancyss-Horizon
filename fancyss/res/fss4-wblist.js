/* Fancyss Horizon 4.0 Direct/Forced-Proxy Whitelist & Blacklist module (#wan, Issue #101).
 * Pure ES5 UMD: window.Fss4Wblist / module.exports.
 *
 * Core invariants:
 * - Unified 4 lists on #wan:
 *     Direct Priority (legacy whitelist): ss_wan_white_ip, ss_wan_white_domain
 *     Forced Proxy (legacy blacklist):    ss_wan_black_ip, ss_wan_black_domain
 * - Preserves exact raw text, comments (# ...), blank lines, whitespace separators, and line numbers.
 *   NEVER silently deletes invalid or conflicting entries!
 * - #94 equivalent IPv4/IPv6/CIDR validation (IPv4 /1-/32, IPv6 /1-/128) with identical error shape
 *   across live typing, pre-preview, and submit validation.
 * - Domain list parser follows ssconfig.sh is_domain / ChinaDNS / SmartDNS list semantics, explicitly
 *   distinguished from #87 custom-preset syntax (domain:/full:/keyword:/ip-cidr:).
 * - Cross-list exact conflicts (LIST_CONFLICT) pin BOTH sides (listKey + lineNumber + rawToken) and
 *   are strictly separated from format errors; broad subnet & parent-domain overlaps surface as
 *   potential_overlap advisories with mode-aware precedence, #108 routes.compile metadata, and honest
 *   loaded/predicted/unknown evidence (NEVER fabricates verified: true).
 * - Models 3 distinct set owners: static (*_static*), DNS-learned dynamic (*_list*), and shunt-derived
 *   (fss_shunt_*), with digest-based idempotency (same-count different-digest detection), targeted
 *   single-family swap, reverse rollback, Fail-Closed protection, unknown-state publish blocking,
 *   and concurrent WAN6 recovery safety (zero temp-set leaks, zero unauthorized direct exits).
 * - DOM createElement / textContent / setAttribute / addEventListener only (no raw HTML injection,
 *   no inline handlers, no web storage, no DBus or legacy script writes, complete redaction, and
 *   focus/caret/IME preservation while typing).
 */
(function(root, factory) {
	if (typeof module === 'object' && module.exports) {
		var routesMod = null;
		try { routesMod = require('./fss4-routes.js'); } catch (e1) {}
		module.exports = factory(root, routesMod);
	} else {
		root.Fss4Wblist = factory(
			root,
			root.Fss4Routes || null
		);
	}
}(typeof globalThis !== 'undefined' ? globalThis : this, function(root, DefaultRoutes) {
	'use strict';

	var LIST_KEYS = [
		'ss_wan_white_ip',
		'ss_wan_white_domain',
		'ss_wan_black_ip',
		'ss_wan_black_domain'
	];

	var IP_LIST_KEYS = ['ss_wan_white_ip', 'ss_wan_black_ip'];
	var DOMAIN_LIST_KEYS = ['ss_wan_white_domain', 'ss_wan_black_domain'];

	var LIST_META = {
		ss_wan_white_ip: {
			key: 'ss_wan_white_ip',
			group: 'direct',
			groupTitle: '优先直连（旧：白名单）',
			kind: 'ip',
			title: '直连 IP / CIDR（旧：IP/CIDR白名单）',
			legacyLabel: 'IP/CIDR白名单',
			description: '不走代理的外网 IPv4 / IPv6 或 CIDR，支持空格/换行分隔与 # 注释。',
			placeholder: '# 例：直连 IPv4 / IPv6 / CIDR\n192.0.2.10\n2001:db8::/64',
			staticSets: ['white_static', 'white_static6']
		},
		ss_wan_white_domain: {
			key: 'ss_wan_white_domain',
			group: 'direct',
			groupTitle: '优先直连（旧：白名单）',
			kind: 'domain',
			title: '直连域名（旧：域名白名单）',
			legacyLabel: '域名白名单',
			description: '不走代理的纯域名（自动匹配子域），支持 # 注释；不含 #87 定制合集前缀。',
			placeholder: '# 例：纯域名，一行一个\nexample.invalid\ndirect.test',
			dynamicSets: ['white_list', 'white_list6'],
			domainFile: '/tmp/white_list.txt'
		},
		ss_wan_black_ip: {
			key: 'ss_wan_black_ip',
			group: 'proxy',
			groupTitle: '强制代理（旧：黑名单）',
			kind: 'ip',
			title: '强制代理 IP / CIDR（旧：IP/CIDR黑名单）',
			legacyLabel: 'IP/CIDR黑名单',
			description: '强制走代理的外网 IPv4 / IPv6 或 CIDR，支持空格/换行分隔与 # 注释。',
			placeholder: '# 例：强制代理 IPv4 / IPv6 / CIDR\n198.51.100.20\n2001:db8:2::/48',
			staticSets: ['black_static', 'black_static6']
		},
		ss_wan_black_domain: {
			key: 'ss_wan_black_domain',
			group: 'proxy',
			groupTitle: '强制代理（旧：黑名单）',
			kind: 'domain',
			title: '强制代理域名（旧：域名黑名单）',
			legacyLabel: '域名黑名单',
			description: '强制走代理的纯域名（自动匹配子域），支持 # 注释；不含 #87 定制合集前缀。',
			placeholder: '# 例：纯域名，一行一个\nproxy.invalid\napp.example.invalid',
			dynamicSets: ['black_list', 'black_list6'],
			domainFile: '/tmp/black_list.txt'
		}
	};

	var TELEGRAM_DEFAULT_BLACK_V4 = [
		'149.154.0.0/16',
		'91.108.4.0/22',
		'91.108.56.0/24',
		'109.239.140.0/24',
		'67.198.55.0/24'
	];

	var BUILTIN_WHITE_DOMAINS = [
		'apple.com',
		'microsoft.com',
		'dns.msftncsi.com',
		'worldtimeapi.org'
	];

	var BUILTIN_BLACK_DOMAINS = [
		'ip.sb',
		'api.skk.moe',
		'ip.skk.moe',
		'ipinfo.io',
		'ip-api.com',
		'us.ip111.cn'
	];

	var SET_OWNERSHIP_CATALOG = {
		white_static: {
			name: 'white_static',
			family: '4',
			classId: 'static',
			owner: 'wblist_static',
			ownerIssue: '#101',
			ownerLabel: '静态直连 IPv4 集合（#101）',
			updateMode: 'atomic_swap',
			updateModeLabel: '临时集合 + ipset swap 原子交换',
			clearedByStaticEdit: false,
			touchedByWblist: true,
			sourceKey: 'ss_wan_white_ip'
		},
		white_static6: {
			name: 'white_static6',
			family: '6',
			classId: 'static',
			owner: 'wblist_static',
			ownerIssue: '#101',
			ownerLabel: '静态直连 IPv6 集合（#101）',
			updateMode: 'atomic_swap',
			updateModeLabel: '临时集合 + ipset swap 原子交换',
			clearedByStaticEdit: false,
			touchedByWblist: true,
			sourceKey: 'ss_wan_white_ip'
		},
		black_static: {
			name: 'black_static',
			family: '4',
			classId: 'static',
			owner: 'wblist_static',
			ownerIssue: '#101',
			ownerLabel: '静态强制代理 IPv4 集合（#101）',
			updateMode: 'atomic_swap',
			updateModeLabel: '临时集合 + ipset swap 原子交换',
			clearedByStaticEdit: false,
			touchedByWblist: true,
			sourceKey: 'ss_wan_black_ip'
		},
		black_static6: {
			name: 'black_static6',
			family: '6',
			classId: 'static',
			owner: 'wblist_static',
			ownerIssue: '#101',
			ownerLabel: '静态强制代理 IPv6 集合（#101）',
			updateMode: 'atomic_swap',
			updateModeLabel: '临时集合 + ipset swap 原子交换',
			clearedByStaticEdit: false,
			touchedByWblist: true,
			sourceKey: 'ss_wan_black_ip'
		},
		white_list: {
			name: 'white_list',
			family: '4',
			classId: 'dns_dynamic',
			owner: 'dns_resolver_dynamic',
			ownerIssue: '#102',
			ownerLabel: 'DNS 动态学习直连 IPv4 集合（ChinaDNS-NG / SmartDNS）',
			updateMode: 'resolver_learned',
			updateModeLabel: 'DNS 解析实时写入（静态 IP 编辑不清空；仅白名单域名签名变化时 Fail-Closed 重置）',
			clearedByStaticEdit: false,
			touchedByWblist: false,
			sourceKey: 'ss_wan_white_domain'
		},
		white_list6: {
			name: 'white_list6',
			family: '6',
			classId: 'dns_dynamic',
			owner: 'dns_resolver_dynamic',
			ownerIssue: '#102',
			ownerLabel: 'DNS 动态学习直连 IPv6 集合（ChinaDNS-NG / SmartDNS）',
			updateMode: 'resolver_learned',
			updateModeLabel: 'DNS 解析实时写入（静态 IP 编辑不清空；仅白名单域名签名变化时 Fail-Closed 重置）',
			clearedByStaticEdit: false,
			touchedByWblist: false,
			sourceKey: 'ss_wan_white_domain'
		},
		black_list: {
			name: 'black_list',
			family: '4',
			classId: 'dns_dynamic',
			owner: 'dns_resolver_dynamic',
			ownerIssue: '#102',
			ownerLabel: 'DNS 动态学习代理 IPv4 集合（ChinaDNS-NG / SmartDNS）',
			updateMode: 'resolver_learned',
			updateModeLabel: 'DNS 解析实时写入（静态 IP 编辑绝不清空）',
			clearedByStaticEdit: false,
			touchedByWblist: false,
			sourceKey: 'ss_wan_black_domain'
		},
		black_list6: {
			name: 'black_list6',
			family: '6',
			classId: 'dns_dynamic',
			owner: 'dns_resolver_dynamic',
			ownerIssue: '#102',
			ownerLabel: 'DNS 动态学习代理 IPv6 集合（ChinaDNS-NG / SmartDNS）',
			updateMode: 'resolver_learned',
			updateModeLabel: 'DNS 解析实时写入（静态 IP 编辑绝不清空）',
			clearedByStaticEdit: false,
			touchedByWblist: false,
			sourceKey: 'ss_wan_black_domain'
		},
		fss_shunt_rule6: {
			name: 'fss_shunt_rule6',
			family: '6',
			classId: 'shunt_derived',
			owner: 'shunt_compiler',
			ownerIssue: '#87/#88',
			ownerLabel: '分流规则派生 IPv6 集合（#87/#88）',
			updateMode: 'shunt_compiled',
			updateModeLabel: '分流编译器独立维护（黑白名单编辑不触碰）',
			clearedByStaticEdit: false,
			touchedByWblist: false,
			sourceKey: 'ss_basic_shunt_rules'
		},
		fss_shunt_dns6: {
			name: 'fss_shunt_dns6',
			family: '6',
			classId: 'shunt_derived',
			owner: 'shunt_compiler',
			ownerIssue: '#87/#88',
			ownerLabel: '分流域名派生 DNS IPv6 集合（#87/#88）',
			updateMode: 'shunt_compiled',
			updateModeLabel: '分流编译器独立维护（黑白名单编辑不触碰）',
			clearedByStaticEdit: false,
			touchedByWblist: false,
			sourceKey: 'ss_basic_shunt_rules'
		},
		fss_shunt_dns_net6: {
			name: 'fss_shunt_dns_net6',
			family: '6',
			classId: 'shunt_derived',
			owner: 'shunt_compiler',
			ownerIssue: '#87/#88',
			ownerLabel: '分流 DNS 派生网段 IPv6 集合（#87/#88）',
			updateMode: 'shunt_compiled',
			updateModeLabel: '分流编译器独立维护（黑白名单编辑不触碰）',
			clearedByStaticEdit: false,
			touchedByWblist: false,
			sourceKey: 'ss_basic_shunt_rules'
		}
	};

	var STATIC_SET_NAMES = ['black_static', 'black_static6', 'white_static', 'white_static6'];
	var DYNAMIC_SET_NAMES = ['black_list', 'black_list6', 'white_list', 'white_list6'];
	var SHUNT_SET_NAMES = ['fss_shunt_rule6', 'fss_shunt_dns6', 'fss_shunt_dns_net6'];

	var DOMAIN_SYNTAX_GUIDE = {
		wblistDomainRules: '黑白名单域名框沿用名单解析器（纯域名，如 example.invalid，按行或空白分隔，支持 # 注释，自动匹配其子域名，写入 /tmp/white_list.txt 或 /tmp/black_list.txt 供 ChinaDNS-NG / SmartDNS 学习动态地址）。',
		shuntCustomRules: '#87 定制规则合集（#custom）使用 Xray 规则语法，支持 domain:、full:、keyword:、regexp:、DOMAIN-SUFFIX,、ip-cidr:、geoip: 等前缀；这些前缀不适用于黑白名单域名框。'
	};

	var MODE_LABELS = {
		'0': '不代理（模式 0）',
		'1': 'GFWList 模式（模式 1）',
		'2': '大陆白名单模式（模式 2）',
		'3': '游戏模式（模式 3）',
		'5': '全局模式（模式 5）',
		'6': '回国模式（模式 6）',
		'7': 'Xray 分流模式（模式 7）'
	};

	var DNS_PLAN_LABELS = {
		'1': 'ChinaDNS-NG',
		'2': 'SmartDNS'
	};

	var DEFAULT_EPOCH = {
		bootId: 'B1',
		wanEpoch: 1,
		runEpoch: 1,
		savedRevision: 1,
		loadedRevision: null,
		resourceDigest: 'rules1',
		capabilityDigest: 'cap1'
	};

	var SAFE_KV_EXACT = {
		fss_data_schema: 1,
		fss_node_current: 1,
		fss_node_current_identity: 1,
		fss_current_node_identity: 1,
		fss_node_order: 1,
		ssconf_basic_node: 1,
		ss_basic_enable: 1,
		ss_basic_mode: 1,
		ss_basic_pkg_type: 1,
		ss_basic_pkg_arch: 1,
		ss_basic_dns_plan: 1,
		ss_basic_proxy_ipv6: 1,
		ss_basic_proxy_ipv6_outbound: 1,
		ss_basic_proxy_ipv6_node: 1,
		ss_basic_proxy_ipv6_node_identity: 1,
		ss_basic_proxy_ipv6_priority: 1,
		ss_basic_node_ipv4_only: 1,
		ss_basic_proxy_newb: 1,
		ss_basic_shunt_ingress_mode: 1,
		ss_basic_shunt_default_node: 1,
		ss_basic_shunt_default_node_identity: 1,
		ss_basic_shunt_default_dialer_node: 1,
		ss_basic_shunt_default_dialer_node_identity: 1,
		ss_basic_shunt_rules: 1,
		ss_basic_shunt_custom_presets: 1,
		ss_wan_white_ip: 1,
		ss_wan_white_domain: 1,
		ss_wan_black_ip: 1,
		ss_wan_black_domain: 1,
		ss_acl_default_mode: 1,
		ss_acl_default_mode_format: 1,
		ss_acl_default_ports: 1,
		ss_acl_default_udp: 1,
		ss_acl_default_quic: 1,
		ss_acl_match: 1
	};

	var SAFE_ACL_ROW_RE = /^ss_acl_(match|ip|mac|name|mode|port|udp|quic)_\d+$/;
	var FULL_ONLY_HIDDEN_KEY_RE = /^ss_(?:basic|node_table)_(?:naive_|tuic_|anytls_)/;
	var SENSITIVE_KEY_RE = /(^fss_node_\d+$|^ss_subprof_|^ss_online_links$|^ss_base64_links$|^ss_basic_.*_json$|^ss_basic_.*_pass$|^ssconf_basic_(password|server|v2ray_uuid|xray_uuid|trojan_uuid|naive_pass|hy2_pass|hy2_obfs_pass|anytls_pass|v2ray_json|xray_json|tuic_json|wg_secret_key|wg_preshared_key|wg_fm_pass|masque_pass|masque_warp_privkey|l3_finalmask_json)_|password|passwd|secret|(?:auth|access|refresh|api|bearer|csrf|session|sub|login)[_-]?token|cookie|authorization|uuid|publickey|privatekey|presharedkey|privkey|wg_secret_key|wg_preshared_key|wg_fm_pass|masque_pass|masque_warp_privkey|l3_finalmask_json|shortid|subscribe|sub[_-]?url|naive_pass|anytls_pass|hy2_pass|hy2_obfs_pass|credential|api[_-]?key|(^|[_.-])(pass|auth|private|pwd|pw)($|[_.-]))/i;
	var SECRET_SCAN_KEY_RE = /(^fss_node_\d+$|^ss_subprof_|^ss_online_links$|^ss_base64_links$|^ss_basic_.*_json$|^ss_basic_.*_pass$|password|passwd|secret|token|cookie|authorization|uuid|publickey|privatekey|presharedkey|privkey|wg_secret_key|wg_preshared_key|wg_fm_pass|masque_pass|masque_warp_privkey|l3_finalmask_json|shortid|subscribe|sub[_-]?url|naive_pass|anytls_pass|hy2_pass|hy2_obfs_pass|credential|api[_-]?key|(^|[_.-])(pass|auth|private|pwd|pw)($|[_.-]))/i;
	var AUTH_HEADER_RE = /(Authorization\s*:\s*(?:Bearer|Basic|Token)\s+)[^\s"',;}\]]+/gi;
	var STANDALONE_BEARER_RE = /(\b(?:Bearer|Token)\s+)(?!\[REDACTED\])[A-Za-z0-9._~+\/=-]{6,}/gi;
	var PROXY_SCHEME_URI_RE = /(^|[^A-Za-z0-9+.-])(?:ss|ssr|vmess|vless|trojan|hy2|hysteria2|tuic|anytls|naive\+https|naive\+quic|socks5?|wg|wireguard|masque):\/\/[^\s"'<>}\]]+/gi;
	var CRED_HTTP_URI_RE = /(^|[^A-Za-z0-9+.-])https?:\/\/[^\/\s"'<>@]+:[^\/\s"'<>@]+@[^\s"'<>}\]]+/gi;
	var SENSITIVE_QUERY_HTTP_URI_RE = /(^|[^A-Za-z0-9+.-])https?:\/\/[^\s"'<>}\]]*[?&](?:token|key|api[_-]?key|pass|password|passwd|secret|auth|uuid|sub|access_token|bearer|privkey|psk|presharedkey|fmpass|fm_pass|finalmask)=[^\s"'<>}\]]+/gi;
	var USERINFO_RE = /\b([A-Za-z0-9._%+-]{1,64}):([^@\s"'<>\/]{2,128})@([A-Za-z0-9.-]+\.[A-Za-z]{2,})/g;
	var JSON_SECRET_PAIR_RE = /("(?:password|passwd|secret|secretKey|preSharedKey|privateKey|token|api[_-]?key|uuid|private[_-]?key|wg_secret_key|wg_preshared_key|wg_fm_pass|masque_pass|masque_warp_privkey|l3_finalmask_json|finalmask|fmpass|fm_pass|naive_pass|anytls_pass|hy2_pass|hy2_obfs_pass|authorization|cookie|sub[_-]?url|subscribe_url|credential)"\s*:\s*")([^"\\]*(?:\\.[^"\\]*)*)(")/gi;
	var KV_SECRET_PAIR_RE = /(\b(?:password|passwd|secret|secretKey|preSharedKey|privateKey|privkey|psk|wg_secret_key|wg_preshared_key|wg_fm_pass|masque_pass|masque_warp_privkey|l3_finalmask_json|finalmask|fmpass|fm_pass|token|api[_-]?key|naive_pass|anytls_pass|hy2_pass|authorization)\s*[=:]\s*)(?!\[REDACTED\])[^\s&"',;}\]]+/gi;
	var SHUNT_PREFIX_RE = /^(?:domain:|full:|keyword:|regexp:|ip-cidr:|ip-cidr6:|geoip:|geosite:|domain-suffix,|domain-keyword,|domain,|ip-cidr,|ip-cidr6,|geoip,)/i;
	var DOMAIN_LABEL_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/;
	var B64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

	var SHA_K = [
		0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
		0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
		0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
		0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
		0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
		0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
		0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
		0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
	];

	var hasOwn = Object.prototype.hasOwnProperty;
	var mountSeq = 0;

	function own(obj, key) {
		return obj !== null && obj !== undefined && hasOwn.call(obj, key);
	}

	function isObj(v) {
		return v !== null && typeof v === 'object' && !Array.isArray(v);
	}

	function strVal(v, dflt) {
		if (v === null || v === undefined) return dflt === undefined ? '' : dflt;
		return String(v);
	}

	function trimStr(v) {
		return strVal(v, '').replace(/^\s+|\s+$/g, '');
	}

	function lowerStr(v) {
		return strVal(v, '').toLowerCase();
	}

	function escapeRegExp(s) {
		return String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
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

	function uniqueSorted(arr) {
		var seen = Object.create(null);
		var out = [];
		var list = Array.isArray(arr) ? arr : [];
		for (var i = 0; i < list.length; i++) {
			var v = strVal(list[i], '');
			if (v && !seen[v]) {
				seen[v] = true;
				out.push(v);
			}
		}
		out.sort();
		return out;
	}

	function utf8ToBytes(str) {
		var s = strVal(str, '');
		var out = [];
		for (var i = 0; i < s.length; i++) {
			var c = s.charCodeAt(i);
			if (c < 0x80) {
				out.push(c);
			} else if (c < 0x800) {
				out.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
			} else if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length) {
				var c2 = s.charCodeAt(i + 1);
				if (c2 >= 0xdc00 && c2 <= 0xdfff) {
					i++;
					var cp = 0x10000 + ((c - 0xd800) << 10) + (c2 - 0xdc00);
					out.push(
						0xf0 | (cp >> 18),
						0x80 | ((cp >> 12) & 0x3f),
						0x80 | ((cp >> 6) & 0x3f),
						0x80 | (cp & 0x3f)
					);
				} else {
					out.push(0xef, 0xbf, 0xbd);
				}
			} else {
				out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
			}
		}
		return out;
	}

	function base64EncodeUtf8(str) {
		var s = strVal(str, '');
		if (typeof Buffer === 'function' && typeof Buffer.from === 'function') {
			return Buffer.from(s, 'utf8').toString('base64');
		}
		var bytes = utf8ToBytes(s);
		var out = '';
		for (var i = 0; i < bytes.length; i += 3) {
			var b0 = bytes[i];
			var has1 = i + 1 < bytes.length;
			var has2 = i + 2 < bytes.length;
			var b1 = has1 ? bytes[i + 1] : 0;
			var b2 = has2 ? bytes[i + 2] : 0;
			var tri = (b0 << 16) | (b1 << 8) | b2;
			out += B64_ALPHABET.charAt((tri >> 18) & 63);
			out += B64_ALPHABET.charAt((tri >> 12) & 63);
			out += has1 ? B64_ALPHABET.charAt((tri >> 6) & 63) : '=';
			out += has2 ? B64_ALPHABET.charAt(tri & 63) : '=';
		}
		return out;
	}

	function bytesToUtf8Strict(bytes) {
		var out = '';
		var i = 0;
		while (i < bytes.length) {
			var b0 = bytes[i++];
			if (b0 < 0x80) {
				out += String.fromCharCode(b0);
			} else if (b0 >= 0xc2 && b0 < 0xe0) {
				if (i >= bytes.length) return null;
				var b1 = bytes[i++];
				if ((b1 & 0xc0) !== 0x80) return null;
				out += String.fromCharCode(((b0 & 0x1f) << 6) | (b1 & 0x3f));
			} else if (b0 >= 0xe0 && b0 < 0xf0) {
				if (i + 1 >= bytes.length) return null;
				var c1 = bytes[i++];
				var c2 = bytes[i++];
				if ((c1 & 0xc0) !== 0x80 || (c2 & 0xc0) !== 0x80) return null;
				var cp3 = ((b0 & 0x0f) << 12) | ((c1 & 0x3f) << 6) | (c2 & 0x3f);
				if (cp3 < 0x800 || (cp3 >= 0xd800 && cp3 <= 0xdfff)) return null;
				out += String.fromCharCode(cp3);
			} else if (b0 >= 0xf0 && b0 <= 0xf4) {
				if (i + 2 >= bytes.length) return null;
				var d1 = bytes[i++];
				var d2 = bytes[i++];
				var d3 = bytes[i++];
				if ((d1 & 0xc0) !== 0x80 || (d2 & 0xc0) !== 0x80 || (d3 & 0xc0) !== 0x80) return null;
				var cp = ((b0 & 0x07) << 18) | ((d1 & 0x3f) << 12) | ((d2 & 0x3f) << 6) | (d3 & 0x3f);
				if (cp < 0x10000 || cp > 0x10ffff) return null;
				cp -= 0x10000;
				out += String.fromCharCode(0xd800 + (cp >> 10), 0xdc00 + (cp & 0x3ff));
			} else {
				return null;
			}
		}
		return out;
	}

	function base64DecodeStrict(b64) {
		if (typeof b64 !== 'string') return {ok: false, code: 'INVALID_BASE64_PAYLOAD', text: null};
		if (b64 === '') return {ok: true, code: null, text: ''};
		var cleaned = b64.replace(/\s+/g, '');
		if (cleaned === '') return {ok: true, code: null, text: ''};
		if ((cleaned.length % 4) !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(cleaned)) {
			return {ok: false, code: 'INVALID_BASE64_PAYLOAD', text: null};
		}
		var padLen = cleaned.charAt(cleaned.length - 1) === '='
			? (cleaned.charAt(cleaned.length - 2) === '=' ? 2 : 1)
			: 0;
		var bytes = [];
		var buf = 0;
		var bits = 0;
		for (var i = 0; i < cleaned.length; i++) {
			var ch = cleaned.charAt(i);
			if (ch === '=') break;
			var v = B64_ALPHABET.indexOf(ch);
			if (v < 0) return {ok: false, code: 'INVALID_BASE64_PAYLOAD', text: null};
			buf = (buf << 6) | v;
			bits += 6;
			if (bits >= 8) {
				bits -= 8;
				bytes.push((buf >> bits) & 255);
			}
		}
		/* Reject non-canonical non-zero padding bits */
		if (padLen > 0 && (buf & ((1 << bits) - 1)) !== 0) {
			return {ok: false, code: 'INVALID_BASE64_PAYLOAD', text: null};
		}
		var text = bytesToUtf8Strict(bytes);
		if (text === null) {
			return {ok: false, code: 'INVALID_BASE64_PAYLOAD', text: null};
		}
		return {ok: true, code: null, text: text};
	}

	function base64DecodeUtf8(b64) {
		if (typeof b64 !== 'string') return null;
		if (b64 === '') return '';
		var res = base64DecodeStrict(b64);
		return res.ok ? res.text : null;
	}

	function decodeMaybeBase64(val) {
		if (typeof val !== 'string' || !val) return '';
		/* Base64 alphabet includes '/', so NEVER treat '/' as plain-text; only exclude chars outside Base64. */
		if (/[\n\r\t #.:]/.test(val)) return val;
		var cleaned = val.replace(/\s+/g, '');
		if (cleaned.length >= 4 && (cleaned.length % 4) === 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(cleaned)) {
			var dec = base64DecodeStrict(cleaned);
			if (dec.ok && dec.text !== null && base64EncodeUtf8(dec.text) === cleaned && !/[\x00-\x08\x0b\x0c\x0e-\x1f]/.test(dec.text)) {
				return dec.text;
			}
		}
		return val;
	}

	function canonicalJson(val) {
		if (val === null || val === undefined) return 'null';
		if (typeof val === 'boolean') return val ? 'true' : 'false';
		if (typeof val === 'number') return isFinite(val) ? JSON.stringify(val) : 'null';
		if (typeof val === 'string') return JSON.stringify(val);
		if (Array.isArray(val)) {
			var arr = [];
			for (var i = 0; i < val.length; i++) arr.push(canonicalJson(val[i]));
			return '[' + arr.join(',') + ']';
		}
		var keys = Object.keys(val).sort();
		var parts = [];
		for (var j = 0; j < keys.length; j++) {
			var k = keys[j];
			if (val[k] === undefined) continue;
			parts.push(JSON.stringify(k) + ':' + canonicalJson(val[k]));
		}
		return '{' + parts.join(',') + '}';
	}

	function sha256Hex(str) {
		var bytes = utf8ToBytes(strVal(str, ''));
		var bitLen = bytes.length * 8;
		bytes.push(0x80);
		while ((bytes.length % 64) !== 56) bytes.push(0);
		var hi = Math.floor(bitLen / 4294967296);
		var lo = bitLen >>> 0;
		bytes.push(
			(hi >>> 24) & 255, (hi >>> 16) & 255, (hi >>> 8) & 255, hi & 255,
			(lo >>> 24) & 255, (lo >>> 16) & 255, (lo >>> 8) & 255, lo & 255
		);
		var h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
		var h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
		var w = new Array(64);
		var i, t, a, b, c, d, e, f, g, h, s0, s1, ch, maj, t1, t2;
		for (i = 0; i < bytes.length; i += 64) {
			for (t = 0; t < 16; t++) {
				w[t] = ((bytes[i + t * 4] << 24) | (bytes[i + t * 4 + 1] << 16) |
					(bytes[i + t * 4 + 2] << 8) | bytes[i + t * 4 + 3]) >>> 0;
			}
			for (t = 16; t < 64; t++) {
				s0 = (((w[t - 15] >>> 7) | (w[t - 15] << 25)) ^ ((w[t - 15] >>> 18) | (w[t - 15] << 14)) ^ (w[t - 15] >>> 3)) >>> 0;
				s1 = (((w[t - 2] >>> 17) | (w[t - 2] << 15)) ^ ((w[t - 2] >>> 19) | (w[t - 2] << 13)) ^ (w[t - 2] >>> 10)) >>> 0;
				w[t] = (w[t - 16] + s0 + w[t - 7] + s1) >>> 0;
			}
			a = h0; b = h1; c = h2; d = h3; e = h4; f = h5; g = h6; h = h7;
			for (t = 0; t < 64; t++) {
				s1 = (((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7))) >>> 0;
				ch = ((e & f) ^ ((~e) & g)) >>> 0;
				t1 = (h + s1 + ch + SHA_K[t] + w[t]) >>> 0;
				s0 = (((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))) >>> 0;
				maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
				t2 = (s0 + maj) >>> 0;
				h = g; g = f; f = e; e = (d + t1) >>> 0;
				d = c; c = b; b = a; a = (t1 + t2) >>> 0;
			}
			h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
			h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
		}
		var words = [h0, h1, h2, h3, h4, h5, h6, h7];
		var hex = '';
		for (t = 0; t < words.length; t++) {
			var s = words[t].toString(16);
			while (s.length < 8) s = '0' + s;
			hex += s;
		}
		return hex;
	}

	function parseJsonOrB64(raw) {
		if (Array.isArray(raw) || isObj(raw)) return deepClone(raw);
		if (typeof raw !== 'string') return null;
		var t = trimStr(raw);
		if (!t) return null;
		try { return JSON.parse(t); } catch (e1) {}
		var dec = base64DecodeUtf8(t);
		if (dec) {
			try { return JSON.parse(dec); } catch (e2) {}
		}
		return null;
	}

	function collectSecretsFromKv(kv, extraSecrets) {
		var out = [];
		var seen = Object.create(null);
		function addSecret(v) {
			if (typeof v !== 'string') return;
			var s = trimStr(v);
			if (!s || s.length < 3 || own(seen, s)) return;
			seen[s] = true;
			out.push(s);
		}
		function scanObj(obj, depth) {
			if (!isObj(obj) || depth > 8) return;
			var keys = Object.keys(obj);
			for (var i = 0; i < keys.length; i++) {
				var k = keys[i];
				var val = obj[k];
				if (typeof val === 'string') {
					if (/^fss_node_\d+$/.test(k) || /^ss_subprof_/.test(k)) {
						var parsed = parseJsonOrB64(val);
						if (isObj(parsed)) scanObj(parsed, depth + 1);
						else addSecret(val);
					} else if (SECRET_SCAN_KEY_RE.test(k)) {
						addSecret(val);
						var nested = parseJsonOrB64(val);
						if (isObj(nested)) scanObj(nested, depth + 1);
					} else if (val.charAt(0) === '{' && val.charAt(val.length - 1) === '}') {
						var js = parseJsonOrB64(val);
						if (isObj(js)) scanObj(js, depth + 1);
					}
				} else if (isObj(val)) {
					scanObj(val, depth + 1);
				} else if (Array.isArray(val)) {
					for (var j = 0; j < val.length; j++) {
						if (isObj(val[j])) scanObj(val[j], depth + 1);
					}
				}
			}
		}
		scanObj(kv || {}, 0);
		if (Array.isArray(extraSecrets)) {
			for (var e = 0; e < extraSecrets.length; e++) addSecret(extraSecrets[e]);
		}
		return out;
	}

	function redactText(input, secrets) {
		var s = strVal(input, '');
		if (!s) return s;
		var list = Array.isArray(secrets) ? secrets.filter(function(x) {
			return typeof x === 'string' && x.length >= 3;
		}) : [];
		if (list.length > 0) {
			list.sort(function(a, b) { return b.length - a.length; });
			var pat = list.map(escapeRegExp).join('|');
			s = s.replace(new RegExp(pat, 'g'), '[REDACTED]');
		}
		s = s.replace(AUTH_HEADER_RE, '$1[REDACTED]');
		s = s.replace(STANDALONE_BEARER_RE, '$1[REDACTED]');
		s = s.replace(PROXY_SCHEME_URI_RE, '$1[REDACTED-URI]');
		s = s.replace(CRED_HTTP_URI_RE, '$1[REDACTED-URI]');
		s = s.replace(SENSITIVE_QUERY_HTTP_URI_RE, '$1[REDACTED-URI]');
		s = s.replace(USERINFO_RE, '$1:[REDACTED]@$3');
		s = s.replace(JSON_SECRET_PAIR_RE, '$1[REDACTED]$3');
		s = s.replace(KV_SECRET_PAIR_RE, '$1[REDACTED]');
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
			for (var j = 0; j < keys.length; j++) {
				var k = keys[j];
				var v = val[k];
				if (SENSITIVE_KEY_RE.test(k) && typeof v === 'string' && v !== '') {
					out[k] = '[REDACTED]';
				} else {
					out[k] = redactTree(v, secrets);
				}
			}
			return out;
		}
		return val;
	}

	function sanitizeKvForWblist(rawKv, extraSecrets) {
		var out = {};
		if (!isObj(rawKv)) return out;
		var secrets = collectSecretsFromKv(rawKv, extraSecrets);
		var keys = Object.keys(rawKv);
		for (var i = 0; i < keys.length; i++) {
			var k = keys[i];
			if (SENSITIVE_KEY_RE.test(k)) continue;
			if (!own(SAFE_KV_EXACT, k) && !SAFE_ACL_ROW_RE.test(k)) continue;
			var val = rawKv[k];
			if (val === undefined || val === null) continue;
			var sv = typeof val === 'string' ? val : String(val);
			if (k === 'ss_basic_shunt_rules' || k === 'ss_basic_shunt_custom_presets') {
				var trimmedShunt = trimStr(sv);
				if (trimmedShunt) {
					var isPlainJson = trimmedShunt.charAt(0) === '[' || trimmedShunt.charAt(0) === '{';
					var parsedShunt = parseJsonOrB64(trimmedShunt);
					if (parsedShunt !== null) {
						var scrubbedShunt = redactTree(parsedShunt, secrets);
						if (Array.isArray(scrubbedShunt)) {
							for (var si = 0; si < scrubbedShunt.length; si++) {
								if (!isObj(scrubbedShunt[si])) continue;
								var b64Fields = ['domain_b64', 'ip_b64', 'custom_b64'];
								for (var bf = 0; bf < b64Fields.length; bf++) {
									var bfk = b64Fields[bf];
									if (typeof scrubbedShunt[si][bfk] === 'string' && scrubbedShunt[si][bfk]) {
										var dSub = base64DecodeStrict(scrubbedShunt[si][bfk]);
										if (dSub.ok) scrubbedShunt[si][bfk] = base64EncodeUtf8(redactText(dSub.text, secrets));
										else scrubbedShunt[si][bfk] = redactText(scrubbedShunt[si][bfk], secrets);
									}
								}
							}
						}
						var redJson = JSON.stringify(scrubbedShunt);
						sv = isPlainJson ? redJson : base64EncodeUtf8(redJson);
					} else {
						var decShunt = base64DecodeStrict(trimmedShunt);
						sv = decShunt.ok
							? base64EncodeUtf8(redactText(decShunt.text, secrets))
							: redactText(sv, secrets);
					}
				}
			} else if (own(LIST_META, k)) {
				var decList = base64DecodeStrict(sv);
				if (sv && decList.ok && base64EncodeUtf8(decList.text) === sv.replace(/\s+/g, '') && !/[\n\r\t #.:]/.test(sv)) {
					sv = base64EncodeUtf8(redactText(decList.text, secrets));
				} else {
					sv = redactText(sv, secrets);
				}
			} else {
				sv = redactText(sv, secrets);
			}
			out[k] = sv;
		}
		return out;
	}

	function extractHiddenPreservedKeys(rawKv) {
		var hidden = {};
		if (!isObj(rawKv)) return hidden;
		var keys = Object.keys(rawKv);
		for (var i = 0; i < keys.length; i++) {
			var k = keys[i];
			if (FULL_ONLY_HIDDEN_KEY_RE.test(k)) {
				hidden[k] = {
					present: true,
					redacted: SENSITIVE_KEY_RE.test(k),
					preserved: true,
					digest: sha256Hex(strVal(rawKv[k], ''))
				};
			}
		}
		return hidden;
	}

	/* ========== #94 Equivalent IPv4 / IPv6 / CIDR Validator & Subnet Math ========== */

	function isValidStaticIpv4Addr(addr) {
		if (typeof addr !== 'string' || !addr) return false;
		var parts = addr.split('.');
		if (parts.length !== 4) return false;
		for (var i = 0; i < 4; i++) {
			var p = parts[i];
			if (!/^\d{1,3}$/.test(p)) return false;
			if (p.length > 1 && p.charAt(0) === '0') return false;
			var v = parseInt(p, 10);
			if (v < 0 || v > 255) return false;
		}
		return true;
	}

	function isValidStaticIpv6Addr(addr) {
		if (typeof addr !== 'string' || !addr || addr.indexOf(':') === -1) return false;
		if (addr.indexOf('%') !== -1 || addr.indexOf(':::') !== -1) return false;
		var dbl = addr.indexOf('::');
		var hexRe = /^[0-9a-fA-F]{1,4}$/;
		var i, groups, hasV4 = false;
		if (dbl !== -1) {
			var left = addr.slice(0, dbl);
			var right = addr.slice(dbl + 2);
			if (right.indexOf('::') !== -1) return false;
			if (left && left.charAt(0) === ':') return false;
			if (right && right.charAt(right.length - 1) === ':') return false;
			var lp = left ? left.split(':') : [];
			var rp = right ? right.split(':') : [];
			for (i = 0; i < lp.length; i++) {
				if (!hexRe.test(lp[i])) return false;
			}
			for (i = 0; i < rp.length; i++) {
				if (i === rp.length - 1 && rp[i].indexOf('.') !== -1) {
					if (!isValidStaticIpv4Addr(rp[i])) return false;
					hasV4 = true;
				} else if (!hexRe.test(rp[i])) {
					return false;
				}
			}
			groups = lp.length + rp.length + (hasV4 ? 1 : 0);
			return groups < 8;
		}
		if (addr.charAt(0) === ':' || addr.charAt(addr.length - 1) === ':') return false;
		var parts = addr.split(':');
		for (i = 0; i < parts.length; i++) {
			if (i === parts.length - 1 && parts[i].indexOf('.') !== -1) {
				if (!isValidStaticIpv4Addr(parts[i])) return false;
				hasV4 = true;
			} else if (!hexRe.test(parts[i])) {
				return false;
			}
		}
		groups = parts.length + (hasV4 ? 1 : 0);
		return groups === 8;
	}

	function classifyIpCidrToken(token) {
		if (typeof token !== 'string' || !token || /\s/.test(token)) {
			return {ok: false, code: 'INVALID_IP_CIDR', family: null};
		}
		var slash = token.indexOf('/');
		if (slash !== -1) {
			var addr = token.slice(0, slash);
			var mask = token.slice(slash + 1);
			var isV6Cand = addr.indexOf(':') !== -1;
			var addrOk = isV6Cand ? isValidStaticIpv6Addr(addr) : isValidStaticIpv4Addr(addr);
			if (!addrOk) {
				return {ok: false, code: 'INVALID_IP_CIDR', family: isV6Cand ? '6' : '4'};
			}
			if (mask.indexOf('/') !== -1 || !/^\d{1,3}$/.test(mask) || (mask.length > 1 && mask.charAt(0) === '0')) {
				return {ok: false, code: isV6Cand ? 'INVALID_IPV6_PREFIX' : 'INVALID_IPV4_PREFIX', family: isV6Cand ? '6' : '4'};
			}
			var mv = parseInt(mask, 10);
			if (isV6Cand) {
				if (mv < 1 || mv > 128) return {ok: false, code: 'INVALID_IPV6_PREFIX', family: '6'};
				return {ok: true, code: null, family: '6', addr: addr, prefix: mv, hasSlash: true};
			}
			if (mv < 1 || mv > 32) return {ok: false, code: 'INVALID_IPV4_PREFIX', family: '4'};
			return {ok: true, code: null, family: '4', addr: addr, prefix: mv, hasSlash: true};
		}
		if (token.indexOf(':') !== -1) {
			if (!isValidStaticIpv6Addr(token)) return {ok: false, code: 'INVALID_IP_CIDR', family: '6'};
			return {ok: true, code: null, family: '6', addr: token, prefix: 128, hasSlash: false};
		}
		if (!isValidStaticIpv4Addr(token)) return {ok: false, code: 'INVALID_IP_CIDR', family: '4'};
		return {ok: true, code: null, family: '4', addr: token, prefix: 32, hasSlash: false};
	}

	function isValidStaticIpCidr(token) {
		return classifyIpCidrToken(token).ok;
	}

	function ipv4ToUint32(addr) {
		var p = addr.split('.');
		return (((parseInt(p[0], 10) * 16777216) +
			(parseInt(p[1], 10) * 65536) +
			(parseInt(p[2], 10) * 256) +
			parseInt(p[3], 10)) >>> 0);
	}

	function uint32ToIpv4(n) {
		return ((n >>> 24) & 255) + '.' + ((n >>> 16) & 255) + '.' + ((n >>> 8) & 255) + '.' + (n & 255);
	}

	function maskIpv4(u32, prefix) {
		if (prefix <= 0) return 0;
		if (prefix >= 32) return u32 >>> 0;
		var mask = (0xffffffff << (32 - prefix)) >>> 0;
		return (u32 & mask) >>> 0;
	}

	function ipv6ToGroups(addr) {
		if (!isValidStaticIpv6Addr(addr)) return null;
		var low = addr.toLowerCase();
		function parseSegs(segList) {
			var res = [];
			for (var i = 0; i < segList.length; i++) {
				var seg = segList[i];
				if (seg.indexOf('.') !== -1) {
					var p = seg.split('.');
					res.push(((parseInt(p[0], 10) << 8) | parseInt(p[1], 10)) & 0xffff);
					res.push(((parseInt(p[2], 10) << 8) | parseInt(p[3], 10)) & 0xffff);
				} else {
					res.push(parseInt(seg, 16) & 0xffff);
				}
			}
			return res;
		}
		var dbl = low.indexOf('::');
		if (dbl === -1) {
			return parseSegs(low.split(':'));
		}
		var left = low.slice(0, dbl);
		var right = low.slice(dbl + 2);
		var lg = left ? parseSegs(left.split(':')) : [];
		var rg = right ? parseSegs(right.split(':')) : [];
		var fill = 8 - (lg.length + rg.length);
		var out = lg.slice();
		for (var k = 0; k < fill; k++) out.push(0);
		for (var r = 0; r < rg.length; r++) out.push(rg[r]);
		return out;
	}

	function maskIpv6Groups(groups, prefix) {
		var out = [];
		for (var i = 0; i < 8; i++) {
			var rem = prefix - i * 16;
			if (rem <= 0) {
				out.push(0);
			} else if (rem >= 16) {
				out.push(groups[i] & 0xffff);
			} else {
				var m = ((0xffff << (16 - rem)) & 0xffff);
				out.push(groups[i] & m);
			}
		}
		return out;
	}

	function ipv6GroupsHexKey(groups) {
		var parts = [];
		for (var i = 0; i < 8; i++) {
			var h = groups[i].toString(16);
			while (h.length < 4) h = '0' + h;
			parts.push(h);
		}
		return parts.join(':');
	}

	function canonicalizeIpCidr(token) {
		var cls = classifyIpCidrToken(token);
		if (!cls.ok) return null;
		var normalized = cls.family === '6' ? token.toLowerCase() : token;
		if (cls.family === '4') {
			var u = ipv4ToUint32(cls.addr);
			var net = maskIpv4(u, cls.prefix);
			return {
				family: '4',
				raw: token,
				normalized: normalized,
				addr: cls.addr,
				prefix: cls.prefix,
				hasSlash: cls.hasSlash,
				isHost: cls.prefix === 32,
				u32: u,
				net32: net,
				networkKey: '4:' + uint32ToIpv4(net) + '/' + cls.prefix
			};
		}
		var gr = ipv6ToGroups(cls.addr);
		var ngr = maskIpv6Groups(gr, cls.prefix);
		return {
			family: '6',
			raw: token,
			normalized: normalized,
			addr: cls.addr.toLowerCase(),
			prefix: cls.prefix,
			hasSlash: cls.hasSlash,
			isHost: cls.prefix === 128,
			groups: gr,
			netGroups: ngr,
			networkKey: '6:' + ipv6GroupsHexKey(ngr) + '/' + cls.prefix
		};
	}

	function cidrStrictlyContains(broad, narrow) {
		if (!broad || !narrow || broad.family !== narrow.family) return false;
		if (broad.prefix >= narrow.prefix) return false;
		if (broad.family === '4') {
			return maskIpv4(narrow.u32, broad.prefix) === broad.net32;
		}
		var masked = maskIpv6Groups(narrow.groups, broad.prefix);
		for (var i = 0; i < 8; i++) {
			if (masked[i] !== broad.netGroups[i]) return false;
		}
		return true;
	}

	function computeLineOffsets(rawText, lineNumber) {
		var text = strVal(rawText, '');
		var targetLine = Number(lineNumber);
		if (!isFinite(targetLine) || targetLine < 1) targetLine = 1;
		var curLine = 1;
		var pos = 0;
		var len = text.length;
		while (curLine < targetLine && pos < len) {
			var ch = text.charAt(pos);
			if (ch === '\r') {
				pos += (pos + 1 < len && text.charAt(pos + 1) === '\n') ? 2 : 1;
				curLine += 1;
			} else if (ch === '\n') {
				pos += 1;
				curLine += 1;
			} else {
				pos += 1;
			}
		}
		var start = pos;
		var end = start;
		while (end < len && text.charAt(end) !== '\n' && text.charAt(end) !== '\r') {
			end += 1;
		}
		return {lineNumber: targetLine, start: start, end: end};
	}

	function tokenizeLineWithColumns(rawLine) {
		var hashIdx = rawLine.indexOf('#');
		var codePart = hashIdx !== -1 ? rawLine.slice(0, hashIdx) : rawLine;
		var hasComment = hashIdx !== -1;
		var normalized = codePart.replace(/[\u3000\u00a0]/g, ' ');
		var tokens = [];
		var i = 0;
		var n = normalized.length;
		while (i < n) {
			while (i < n && (normalized.charAt(i) === ' ' || normalized.charAt(i) === '\t')) i++;
			if (i >= n) break;
			var start = i;
			while (i < n && normalized.charAt(i) !== ' ' && normalized.charAt(i) !== '\t') i++;
			tokens.push({
				token: normalized.slice(start, i),
				columnStart: start,
				columnEnd: i
			});
		}
		var asciiTrimmed = rawLine.replace(/[\u3000\u00a0]/g, ' ').replace(/^[ \t]+|[ \t]+$/g, '');
		return {
			tokens: tokens,
			hasComment: hasComment,
			isBlank: asciiTrimmed === '',
			isCommentOnly: asciiTrimmed !== '' && tokens.length === 0 && hasComment
		};
	}

	function parseIpCidrList(rawText, listKey, opts) {
		opts = isObj(opts) ? opts : {};
		var key = own(LIST_META, listKey) ? listKey : 'ss_wan_black_ip';
		var meta = LIST_META[key];
		var label = opts.label || meta.legacyLabel;
		var stage = opts.stage || 'live';
		var secrets = Array.isArray(opts.secrets) ? opts.secrets : [];
		var raw = strVal(rawText, '');
		var text = raw.replace(/\r\n?/g, '\n');
		var lines = text === '' ? [] : text.split('\n');

		var blankLines = 0;
		var commentLines = 0;
		var inlineCommentLines = 0;
		var validEntries = [];
		var uniqueEntries = [];
		var duplicates = [];
		var errors = [];
		var seenNet = Object.create(null);
		var ipv4Members = [];
		var ipv6Members = [];

		for (var i = 0; i < lines.length; i++) {
			var lineNumber = i + 1;
			var rawLine = lines[i];
			var parsedLine = tokenizeLineWithColumns(rawLine);
			if (parsedLine.isBlank) {
				blankLines += 1;
				continue;
			}
			if (parsedLine.isCommentOnly) {
				commentLines += 1;
				continue;
			}
			if (parsedLine.hasComment && parsedLine.tokens.length > 0) {
				inlineCommentLines += 1;
			}
			for (var j = 0; j < parsedLine.tokens.length; j++) {
				var tk = parsedLine.tokens[j];
				var cls = classifyIpCidrToken(tk.token);
				if (!cls.ok) {
					var safeRawLine = redactText(rawLine, secrets);
					var safeTok = redactText(tk.token, secrets);
					if (safeRawLine.indexOf(safeTok) === -1) {
						safeTok = '[REDACTED]';
					}
					var msg = label + ' 第 ' + lineNumber + ' 行包含非法条目「' + safeTok + '」，请输入合法的 IPv4/IPv6 或 CIDR（IPv4 掩码 1-32，IPv6 掩码 1-128），支持 # 注释。';
					errors.push({
						listKey: key,
						field: key,
						label: label,
						lineNumber: lineNumber,
						line: lineNumber,
						columnStart: tk.columnStart,
						columnEnd: tk.columnEnd,
						rawLine: safeRawLine,
						token: safeTok,
						code: cls.code,
						category: 'format_error',
						severity: 'error',
						blocking: true,
						stage: stage,
						message: msg
					});
					continue;
				}
				var canon = canonicalizeIpCidr(tk.token);
				var entry = {
					listKey: key,
					lineNumber: lineNumber,
					columnStart: tk.columnStart,
					columnEnd: tk.columnEnd,
					rawToken: tk.token,
					rawLine: redactText(rawLine, secrets),
					normalized: canon.normalized,
					networkKey: canon.networkKey,
					family: canon.family,
					prefix: canon.prefix,
					isHost: canon.isHost,
					canon: canon
				};
				validEntries.push(entry);
				if (own(seenNet, canon.networkKey)) {
					duplicates.push({
						listKey: key,
						lineNumber: lineNumber,
						firstLineNumber: seenNet[canon.networkKey].lineNumber,
						rawToken: tk.token,
						normalized: canon.normalized,
						networkKey: canon.networkKey,
						family: canon.family
					});
				} else {
					seenNet[canon.networkKey] = entry;
					uniqueEntries.push(entry);
					if (canon.family === '6') ipv6Members.push(canon.normalized);
					else ipv4Members.push(canon.normalized);
				}
			}
		}

		ipv4Members.sort();
		ipv6Members.sort();
		var allMembers = ipv4Members.concat(ipv6Members);
		return {
			listKey: key,
			kind: 'ip',
			label: label,
			stage: stage,
			ok: errors.length === 0,
			rawText: redactText(raw, secrets),
			rawLineCount: lines.length,
			counts: {
				totalLines: lines.length,
				blankLines: blankLines,
				commentLines: commentLines,
				inlineCommentLines: inlineCommentLines,
				validTokens: validEntries.length,
				uniqueEntries: uniqueEntries.length,
				duplicateEntries: duplicates.length,
				invalidEntries: errors.length,
				ipv4Count: ipv4Members.length,
				ipv6Count: ipv6Members.length
			},
			entries: validEntries,
			uniqueEntries: uniqueEntries,
			duplicates: duplicates,
			errors: errors,
			firstError: errors.length ? errors[0] : null,
			ipv4Members: ipv4Members,
			ipv6Members: ipv6Members,
			ipv4Digest: sha256Hex(ipv4Members.join('\n')),
			ipv6Digest: sha256Hex(ipv6Members.join('\n')),
			digest: sha256Hex(allMembers.join('\n')),
			rawDigest: sha256Hex(raw)
		};
	}

	function classifyDomainToken(token) {
		if (typeof token !== 'string' || !token) {
			return {ok: false, code: 'INVALID_DOMAIN', reason: '域名不能为空。'};
		}
		if (SHUNT_PREFIX_RE.test(token)) {
			return {
				ok: false,
				code: 'SHUNT_SYNTAX_NOT_ALLOWED_IN_WBLIST',
				reason: '黑白名单域名框不支持 #87 定制合集前缀（domain:/full:/keyword:/ip-cidr: 等），请直接填写纯域名，或前往“定制规则（#custom）”维护。'
			};
		}
		if (isValidStaticIpCidr(token)) {
			return {
				ok: false,
				code: 'IP_IN_DOMAIN_LIST',
				reason: '检测到 IP/CIDR 条目，请改填到对应的 IP/CIDR 名单框。'
			};
		}
		if (/^[a-z][a-z0-9+.-]*:\/\//i.test(token) || token.indexOf('/') !== -1 || token.indexOf('@') !== -1) {
			return {
				ok: false,
				code: 'INVALID_DOMAIN_URI',
				reason: '请填写纯域名（如 example.invalid），不要包含协议、路径、端口或凭据。'
			};
		}
		if (token.indexOf(':') !== -1) {
			return {
				ok: false,
				code: 'INVALID_DOMAIN_URI',
				reason: '域名框不支持带端口或 IPv6 地址，请填写纯域名。'
			};
		}
		if (token.indexOf('*') !== -1 || token.charAt(0) === '.') {
			return {
				ok: false,
				code: 'INVALID_DOMAIN_WILDCARD',
				reason: '域名名单会自动匹配子域，请直接填写根域名（如 example.invalid），不要带 *. 或前导点。'
			};
		}
		if (token.length > 253 || token.charAt(token.length - 1) === '.' || token.indexOf('..') !== -1) {
			return {ok: false, code: 'INVALID_DOMAIN', reason: '域名格式不合法或长度超过 253 字符。'};
		}
		var labels = token.split('.');
		if (labels.length < 2) {
			return {ok: false, code: 'INVALID_DOMAIN', reason: '请输入包含至少两级标签的完整域名（如 example.invalid）。'};
		}
		for (var i = 0; i < labels.length; i++) {
			if (!DOMAIN_LABEL_RE.test(labels[i])) {
				return {ok: false, code: 'INVALID_DOMAIN', reason: '域名标签仅允许字母、数字与非首尾连字符（长度 1-63）。'};
			}
		}
		var tld = labels[labels.length - 1];
		if (/^\d+$/.test(tld)) {
			return {ok: false, code: 'INVALID_DOMAIN', reason: '顶级域名不能为纯数字。'};
		}
		return {ok: true, code: null, canonical: token.toLowerCase()};
	}

	function parseDomainList(rawText, listKey, opts) {
		opts = isObj(opts) ? opts : {};
		var key = own(LIST_META, listKey) ? listKey : 'ss_wan_black_domain';
		var meta = LIST_META[key];
		var label = opts.label || meta.legacyLabel;
		var stage = opts.stage || 'live';
		var secrets = Array.isArray(opts.secrets) ? opts.secrets : [];
		var raw = strVal(rawText, '');
		var text = raw.replace(/\r\n?/g, '\n');
		var lines = text === '' ? [] : text.split('\n');

		var blankLines = 0;
		var commentLines = 0;
		var inlineCommentLines = 0;
		var validEntries = [];
		var uniqueEntries = [];
		var duplicates = [];
		var errors = [];
		var seenDom = Object.create(null);
		var domainMembers = [];

		for (var i = 0; i < lines.length; i++) {
			var lineNumber = i + 1;
			var rawLine = lines[i];
			var parsedLine = tokenizeLineWithColumns(rawLine);
			if (parsedLine.isBlank) {
				blankLines += 1;
				continue;
			}
			if (parsedLine.isCommentOnly) {
				commentLines += 1;
				continue;
			}
			if (parsedLine.hasComment && parsedLine.tokens.length > 0) {
				inlineCommentLines += 1;
			}
			for (var j = 0; j < parsedLine.tokens.length; j++) {
				var tk = parsedLine.tokens[j];
				var cls = classifyDomainToken(tk.token);
				if (!cls.ok) {
					var safeRawLine = redactText(rawLine, secrets);
					var safeTok = redactText(tk.token, secrets);
					if (safeRawLine.indexOf(safeTok) === -1) {
						safeTok = '[REDACTED]';
					}
					var msg = label + ' 第 ' + lineNumber + ' 行包含非法域名条目「' + safeTok + '」：' + cls.reason;
					errors.push({
						listKey: key,
						field: key,
						label: label,
						lineNumber: lineNumber,
						line: lineNumber,
						columnStart: tk.columnStart,
						columnEnd: tk.columnEnd,
						rawLine: safeRawLine,
						token: safeTok,
						code: cls.code,
						category: 'format_error',
						severity: 'error',
						blocking: true,
						stage: stage,
						message: msg
					});
					continue;
				}
				var entry = {
					listKey: key,
					lineNumber: lineNumber,
					columnStart: tk.columnStart,
					columnEnd: tk.columnEnd,
					rawToken: tk.token,
					rawLine: redactText(rawLine, secrets),
					canonical: cls.canonical
				};
				validEntries.push(entry);
				if (own(seenDom, cls.canonical)) {
					duplicates.push({
						listKey: key,
						lineNumber: lineNumber,
						firstLineNumber: seenDom[cls.canonical].lineNumber,
						rawToken: tk.token,
						canonical: cls.canonical
					});
				} else {
					seenDom[cls.canonical] = entry;
					uniqueEntries.push(entry);
					domainMembers.push(cls.canonical);
				}
			}
		}

		domainMembers.sort();
		return {
			listKey: key,
			kind: 'domain',
			label: label,
			stage: stage,
			ok: errors.length === 0,
			rawText: redactText(raw, secrets),
			rawLineCount: lines.length,
			counts: {
				totalLines: lines.length,
				blankLines: blankLines,
				commentLines: commentLines,
				inlineCommentLines: inlineCommentLines,
				validTokens: validEntries.length,
				uniqueEntries: uniqueEntries.length,
				duplicateEntries: duplicates.length,
				invalidEntries: errors.length
			},
			entries: validEntries,
			uniqueEntries: uniqueEntries,
			duplicates: duplicates,
			errors: errors,
			firstError: errors.length ? errors[0] : null,
			members: domainMembers,
			digest: sha256Hex(domainMembers.join('\n')),
			rawDigest: sha256Hex(raw)
		};
	}

	function normalizeRawListsDetailed(input, opts) {
		opts = isObj(opts) ? opts : {};
		var src = isObj(input) ? input : {};
		var out = {};
		var decodeErrors = {};
		for (var i = 0; i < LIST_KEYS.length; i++) {
			var k = LIST_KEYS[i];
			var raw = own(src, k) ? strVal(src[k], '') : '';
			if (opts.encoded === true) {
				var dec = base64DecodeStrict(raw);
				if (!dec.ok) {
					decodeErrors[k] = {code: dec.code, rawInput: raw};
					out[k] = '';
				} else {
					out[k] = dec.text;
				}
			} else if (opts.autoDecodeBase64 === true) {
				out[k] = decodeMaybeBase64(raw);
			} else {
				out[k] = raw;
			}
		}
		return {lists: out, decodeErrors: decodeErrors};
	}

	function validateLists(listsObj, opts) {
		opts = isObj(opts) ? opts : {};
		var stage = opts.stage || 'live';
		var secrets = Array.isArray(opts.secrets) ? opts.secrets : [];
		var norm = normalizeRawListsDetailed(listsObj, opts);
		var lists = norm.lists;
		var decodeErrors = mergeObj(norm.decodeErrors, isObj(opts.decodeErrors) ? opts.decodeErrors : {});
		var byList = {};
		var allErrors = [];

		for (var i = 0; i < LIST_KEYS.length; i++) {
			var k = LIST_KEYS[i];
			var meta = LIST_META[k];
			var parsed = meta.kind === 'ip'
				? parseIpCidrList(lists[k], k, {stage: stage, secrets: secrets})
				: parseDomainList(lists[k], k, {stage: stage, secrets: secrets});
			if (own(decodeErrors, k)) {
				var dErr = decodeErrors[k];
				var safeRaw = redactText(strVal(dErr.rawInput, ''), secrets);
				var errObj = {
					listKey: k,
					field: k,
					label: meta.legacyLabel,
					lineNumber: 1,
					line: 1,
					columnStart: 0,
					columnEnd: safeRaw.length,
					rawLine: safeRaw,
					token: safeRaw,
					code: 'INVALID_BASE64_PAYLOAD',
					category: 'format_error',
					severity: 'error',
					blocking: true,
					stage: stage,
					message: meta.legacyLabel + ' 第 1 行 Base64 载荷损坏，无法解码，已阻止应用。'
				};
				parsed.ok = false;
				parsed.errors.unshift(errObj);
				parsed.firstError = parsed.errors[0];
				parsed.counts.invalidEntries = parsed.errors.length;
			}
			byList[k] = parsed;
			for (var e = 0; e < parsed.errors.length; e++) {
				allErrors.push(parsed.errors[e]);
			}
		}

		var stopBypass = opts.allowStopBypass === true && String(opts.enable) === '0';
		var ok = allErrors.length === 0;
		return redactTree({
			ok: ok,
			canApply: ok || stopBypass,
			stopBypassed: !ok && stopBypass,
			stage: stage,
			errorCount: allErrors.length,
			errors: allErrors,
			firstError: allErrors.length ? allErrors[0] : null,
			byList: byList
		}, secrets);
	}

	/* Submit-side equivalent validator (accepts raw or base64 DBus fields and returns identical error locations). */
	function validateSubmitPayload(payload, opts) {
		opts = isObj(opts) ? opts : {};
		var p = isObj(payload) ? payload : {};
		var useEncoded = opts.encoded === true;
		var enable = own(p, 'ss_basic_enable') ? String(p.ss_basic_enable) : (opts.enable !== undefined ? String(opts.enable) : '1');
		return validateLists(p, {
			stage: 'submit',
			encoded: useEncoded,
			autoDecodeBase64: !useEncoded && opts.autoDecodeBase64 === true,
			decodeErrors: opts.decodeErrors,
			allowStopBypass: opts.allowStopBypass === true,
			enable: enable,
			secrets: opts.secrets
		});
	}

	/* ========== Mode-Aware Precedence, Cross-List Conflicts & Broad Coverage ========== */

	function resolveEffectivePrecedence(opts) {
		opts = isObj(opts) ? opts : {};
		var mode = strVal(opts.mode !== undefined ? opts.mode : '2', '2');
		var ingressMode = strVal(opts.ingressMode !== undefined ? opts.ingressMode : '2', '2') === '5' ? '5' : '2';
		var dnsPlan = strVal(opts.dnsPlan !== undefined ? opts.dnsPlan : '1', '1') === '2' ? '2' : '1';
		var compileInfo = isObj(opts.compileInfo) ? opts.compileInfo : null;
		var loadedEv = isObj(opts.loadedEvidence) ? opts.loadedEvidence : null;

		var winner = 'proxy';
		var chain = 'SHADOWSOCKS_CHN';
		var explanation = '';

		if (mode === '0') {
			winner = 'none';
			chain = 'DIRECT_BYPASS';
			explanation = '当前主模式为不代理（0），流量不进入代理转发链，两份名单均不生效。';
		} else if (mode === '1') {
			winner = 'direct';
			chain = 'SHADOWSOCKS_GFW';
			explanation = 'GFWList 模式（1）在 iptables 链中先匹配 white_static / white_list（直连 RETURN），再匹配 black_static / black_list（代理），优先直连胜出。';
		} else if (mode === '5') {
			winner = 'direct';
			chain = 'SHADOWSOCKS_GLO';
			explanation = '全局模式（5）仅检查 white_static / white_list 直连放行，其余流量统一代理，优先直连胜出。';
		} else if (mode === '7' && ingressMode === '5') {
			winner = 'direct';
			chain = 'SHADOWSOCKS_SHU (ingress=5)';
			explanation = 'Xray 分流模式（7）全量引流（入口 5）先检查 white_static / white_list 直连 RETURN，其余进入 Xray 按有序分流规则判定。';
		} else if (mode === '7') {
			winner = 'proxy';
			chain = 'SHADOWSOCKS_SHU (ingress=2)';
			explanation = 'Xray 分流模式（7）大陆白名单引流（入口 2）先检查 black_static / black_list 进入 Xray，再检查 chnlist/chnroute/white_static/white_list 直连，入口阶段强制代理优先；进入 Xray 后按 #108 有序规则继续裁决。';
		} else if (mode === '3') {
			winner = 'proxy';
			chain = 'SHADOWSOCKS_GAM';
			explanation = '游戏模式（3）先匹配 black_static / black_list 代理，再匹配 white_static / white_list 直连，强制代理优先。';
		} else if (mode === '6') {
			winner = 'proxy';
			chain = 'SHADOWSOCKS_HOM';
			explanation = '回国模式（6）先匹配 black_static / black_list 代理，再匹配 gfwlist 与 white_static / white_list 直连，强制代理优先。';
		} else {
			winner = 'proxy';
			chain = 'SHADOWSOCKS_CHN';
			explanation = '大陆白名单模式（2）先匹配 black_static / black_list 强制代理，再匹配 chnlist / chnroute 与 white_static / white_list 直连，强制代理优先。';
		}

		var evidenceLevel = 'predicted';
		var loadedVerified = false;
		var evidenceNote = '仅有配置或静态编译表，当前优先级按预测结果展示（未见已加载运行回读证据）。';
		if (loadedEv && loadedEv.state === 'unknown') {
			evidenceLevel = 'unknown';
			loadedVerified = false;
			evidenceNote = '运行态回读未知，需先完成对账后才能确认实际生效优先级。';
		} else if (loadedEv && loadedEv.verified === true && loadedEv.loadedRevision !== null && loadedEv.loadedRevision !== undefined) {
			evidenceLevel = loadedEv.probeVerified === true ? 'probe' : 'loaded';
			loadedVerified = true;
			evidenceNote = loadedEv.probeVerified === true
				? '已附带运行加载回读与真实探测证据（已加载版 ' + loadedEv.loadedRevision + '）。'
				: '已附带运行加载回读证据（已加载版 ' + loadedEv.loadedRevision + '）。';
		}

		return {
			mode: mode,
			modeLabel: MODE_LABELS[mode] || ('模式 ' + mode),
			ingressMode: mode === '7' ? ingressMode : null,
			dnsPlan: dnsPlan,
			dnsPlanLabel: DNS_PLAN_LABELS[dnsPlan] || ('DNS 方案 ' + dnsPlan),
			winner: winner,
			winnerLabel: winner === 'direct' ? '优先直连（白名单）优先' : (winner === 'proxy' ? '强制代理（黑名单）优先' : '未进入代理链'),
			chain: chain,
			explanation: explanation,
			tableId: compileInfo && compileInfo.tableId !== undefined ? compileInfo.tableId : null,
			compileSource: compileInfo ? (compileInfo.source || 'routes.compile') : 'unavailable',
			resourceDigest: compileInfo && compileInfo.resourceDigest ? compileInfo.resourceDigest : null,
			evidenceLevel: evidenceLevel,
			loadedVerified: loadedVerified,
			evidenceNote: evidenceNote
		};
	}

	function buildNavigationTarget(target, ctx) {
		ctx = isObj(ctx) ? ctx : {};
		var pageMap = {
			devices: 'devices',
			dig: 'dig',
			diag: 'diag',
			acl: 'acl',
			dns: 'dns'
		};
		var hashBase = pageMap[target] || 'devices';
		var params = [];
		var field = trimStr(ctx.field || '');
		var focus = trimStr(ctx.focus || '');
		if (field) params.push('field=' + encodeURIComponent(field));
		if (focus) params.push('focus=' + encodeURIComponent(focus));
		params.push('source=wan');
		params.sort();
		return '#' + hashBase + '?' + params.join('&');
	}

	function analyzeConflictsAndBroadCoverage(validation, opts) {
		opts = isObj(opts) ? opts : {};
		var v = validation || validateLists({}, opts);
		var precedence = resolveEffectivePrecedence(opts);
		var conflicts = [];
		var broadOverlaps = [];

		var whiteIp = v.byList.ss_wan_white_ip;
		var blackIp = v.byList.ss_wan_black_ip;
		var whiteDom = v.byList.ss_wan_white_domain;
		var blackDom = v.byList.ss_wan_black_domain;

		/* Group entries by canonical key so ALL line numbers on both sides are preserved. */
		function groupByKey(entries, keyFn) {
			var map = Object.create(null);
			var order = [];
			for (var i = 0; i < entries.length; i++) {
				var e = entries[i];
				var k = keyFn(e);
				if (!own(map, k)) {
					map[k] = {first: e, lines: [e.lineNumber], entries: [e]};
					order.push(k);
				} else {
					map[k].lines.push(e.lineNumber);
					map[k].entries.push(e);
				}
			}
			return {map: map, order: order};
		}

		var wIpGrp = groupByKey(whiteIp.entries, function(e) { return e.networkKey; });
		var bIpGrp = groupByKey(blackIp.entries, function(e) { return e.networkKey; });

		var wi, bi, k;
		for (wi = 0; wi < wIpGrp.order.length; wi++) {
			k = wIpGrp.order[wi];
			if (own(bIpGrp.map, k)) {
				var wg = wIpGrp.map[k];
				var bg = bIpGrp.map[k];
				conflicts.push({
					id: 'conflict:ip:' + k,
					code: 'LIST_CONFLICT',
					category: 'list_conflict',
					kind: 'exact_ip',
					isFormatError: false,
					family: wg.first.family,
					canonical: wg.first.normalized,
					networkKey: k,
					direct: {
						listKey: 'ss_wan_white_ip',
						label: LIST_META.ss_wan_white_ip.legacyLabel,
						lineNumber: wg.first.lineNumber,
						lineNumbers: wg.lines.slice(),
						rawToken: wg.first.rawToken,
						rawLine: wg.first.rawLine
					},
					proxy: {
						listKey: 'ss_wan_black_ip',
						label: LIST_META.ss_wan_black_ip.legacyLabel,
						lineNumber: bg.first.lineNumber,
						lineNumbers: bg.lines.slice(),
						rawToken: bg.first.rawToken,
						rawLine: bg.first.rawLine
					},
					precedence: deepClone(precedence),
					links: {
						devices: buildNavigationTarget('devices', {field: 'ss_wan_black_ip', focus: wg.first.normalized}),
						dig: buildNavigationTarget('dig', {field: 'ss_wan_black_ip', focus: wg.first.normalized}),
						diag: buildNavigationTarget('diag', {field: 'ss_wan_black_ip', focus: wg.first.normalized})
					},
					message: '精确跨名单冲突：' + wg.first.normalized + ' 同时出现在优先直连（第 ' + wg.first.lineNumber + ' 行）与强制代理（第 ' + bg.first.lineNumber + ' 行）；当前模式实际按「' + precedence.winnerLabel + '」解释。'
				});
			}
		}

		/* Cross-list broad subnet containment (advisory potential_overlap, NEVER format error). */
		for (wi = 0; wi < whiteIp.uniqueEntries.length; wi++) {
			var we = whiteIp.uniqueEntries[wi];
			for (bi = 0; bi < blackIp.uniqueEntries.length; bi++) {
				var be = blackIp.uniqueEntries[bi];
				if (we.family !== be.family || we.networkKey === be.networkKey) continue;
				if (cidrStrictlyContains(we.canon, be.canon)) {
					broadOverlaps.push({
						id: 'broad:ip:' + we.networkKey + '>' + be.networkKey,
						code: 'BROAD_COVERAGE',
						status: 'potential_overlap',
						category: 'broad_coverage',
						kind: 'broad_subnet',
						advisory: true,
						isFormatError: false,
						family: we.family,
						broaderSide: 'direct',
						broad: {
							listKey: 'ss_wan_white_ip',
							label: LIST_META.ss_wan_white_ip.legacyLabel,
							lineNumber: we.lineNumber,
							rawToken: we.rawToken,
							normalized: we.normalized
						},
						narrow: {
							listKey: 'ss_wan_black_ip',
							label: LIST_META.ss_wan_black_ip.legacyLabel,
							lineNumber: be.lineNumber,
							rawToken: be.rawToken,
							normalized: be.normalized
						},
						precedence: deepClone(precedence),
						links: {
							devices: buildNavigationTarget('devices', {field: 'ss_wan_white_ip', focus: be.normalized}),
							diag: buildNavigationTarget('diag', {field: 'ss_wan_black_ip', focus: be.normalized})
						},
						message: '宽网段潜在覆盖提示：直连网段 ' + we.normalized + '（第 ' + we.lineNumber + ' 行）覆盖强制代理条目 ' + be.normalized + '（第 ' + be.lineNumber + ' 行）；实际优先级按当前模式与加载证据（' + precedence.winnerLabel + ' / ' + precedence.evidenceLevel + '）生效。'
					});
				} else if (cidrStrictlyContains(be.canon, we.canon)) {
					broadOverlaps.push({
						id: 'broad:ip:' + be.networkKey + '>' + we.networkKey,
						code: 'BROAD_COVERAGE',
						status: 'potential_overlap',
						category: 'broad_coverage',
						kind: 'broad_subnet',
						advisory: true,
						isFormatError: false,
						family: be.family,
						broaderSide: 'proxy',
						broad: {
							listKey: 'ss_wan_black_ip',
							label: LIST_META.ss_wan_black_ip.legacyLabel,
							lineNumber: be.lineNumber,
							rawToken: be.rawToken,
							normalized: be.normalized
						},
						narrow: {
							listKey: 'ss_wan_white_ip',
							label: LIST_META.ss_wan_white_ip.legacyLabel,
							lineNumber: we.lineNumber,
							rawToken: we.rawToken,
							normalized: we.normalized
						},
						precedence: deepClone(precedence),
						links: {
							devices: buildNavigationTarget('devices', {field: 'ss_wan_black_ip', focus: we.normalized}),
							diag: buildNavigationTarget('diag', {field: 'ss_wan_white_ip', focus: we.normalized})
						},
						message: '宽网段潜在覆盖提示：强制代理网段 ' + be.normalized + '（第 ' + be.lineNumber + ' 行）覆盖直连条目 ' + we.normalized + '（第 ' + we.lineNumber + ' 行）；实际优先级按当前模式与加载证据（' + precedence.winnerLabel + ' / ' + precedence.evidenceLevel + '）生效。'
					});
				}
			}
		}

		/* Exact domain cross-list conflicts */
		var wDomGrp = groupByKey(whiteDom.entries, function(e) { return e.canonical; });
		var bDomGrp = groupByKey(blackDom.entries, function(e) { return e.canonical; });
		for (wi = 0; wi < wDomGrp.order.length; wi++) {
			k = wDomGrp.order[wi];
			if (own(bDomGrp.map, k)) {
				var wdg = wDomGrp.map[k];
				var bdg = bDomGrp.map[k];
				conflicts.push({
					id: 'conflict:domain:' + k,
					code: 'LIST_CONFLICT',
					category: 'list_conflict',
					kind: 'exact_domain',
					isFormatError: false,
					family: 'domain',
					canonical: k,
					direct: {
						listKey: 'ss_wan_white_domain',
						label: LIST_META.ss_wan_white_domain.legacyLabel,
						lineNumber: wdg.first.lineNumber,
						lineNumbers: wdg.lines.slice(),
						rawToken: wdg.first.rawToken,
						rawLine: wdg.first.rawLine
					},
					proxy: {
						listKey: 'ss_wan_black_domain',
						label: LIST_META.ss_wan_black_domain.legacyLabel,
						lineNumber: bdg.first.lineNumber,
						lineNumbers: bdg.lines.slice(),
						rawToken: bdg.first.rawToken,
						rawLine: bdg.first.rawLine
					},
					precedence: deepClone(precedence),
					links: {
						devices: buildNavigationTarget('devices', {field: 'ss_wan_black_domain', focus: k}),
						dig: buildNavigationTarget('dig', {field: 'ss_wan_black_domain', focus: k}),
						diag: buildNavigationTarget('diag', {field: 'ss_wan_black_domain', focus: k})
					},
					message: '精确跨名单冲突：域名 ' + k + ' 同时出现在优先直连（第 ' + wdg.first.lineNumber + ' 行）与强制代理（第 ' + bdg.first.lineNumber + ' 行）；当前模式实际按「' + precedence.winnerLabel + '」解释。'
				});
			}
		}

		/* Parent-domain broad coverage across direct and forced-proxy domain lists */
		function isSubdomainOf(child, parent) {
			if (!child || !parent || child.length <= parent.length) return false;
			var suffix = '.' + parent;
			return child.slice(child.length - suffix.length) === suffix;
		}
		for (wi = 0; wi < whiteDom.uniqueEntries.length; wi++) {
			var wd = whiteDom.uniqueEntries[wi];
			for (bi = 0; bi < blackDom.uniqueEntries.length; bi++) {
				var bd = blackDom.uniqueEntries[bi];
				if (wd.canonical === bd.canonical) continue;
				if (isSubdomainOf(bd.canonical, wd.canonical)) {
					broadOverlaps.push({
						id: 'broad:domain:' + wd.canonical + '>' + bd.canonical,
						code: 'BROAD_COVERAGE',
						status: 'potential_overlap',
						category: 'broad_coverage',
						kind: 'parent_domain',
						advisory: true,
						isFormatError: false,
						family: 'domain',
						broaderSide: 'direct',
						broad: {
							listKey: 'ss_wan_white_domain',
							label: LIST_META.ss_wan_white_domain.legacyLabel,
							lineNumber: wd.lineNumber,
							rawToken: wd.rawToken,
							canonical: wd.canonical
						},
						narrow: {
							listKey: 'ss_wan_black_domain',
							label: LIST_META.ss_wan_black_domain.legacyLabel,
							lineNumber: bd.lineNumber,
							rawToken: bd.rawToken,
							canonical: bd.canonical
						},
						precedence: deepClone(precedence),
						links: {
							dig: buildNavigationTarget('dig', {field: 'ss_wan_black_domain', focus: bd.canonical}),
							diag: buildNavigationTarget('diag', {field: 'ss_wan_black_domain', focus: bd.canonical})
						},
						message: '父域名潜在覆盖提示：直连父域 ' + wd.canonical + '（第 ' + wd.lineNumber + ' 行）覆盖强制代理子域 ' + bd.canonical + '（第 ' + bd.lineNumber + ' 行）；实际优先级按当前模式与加载证据（' + precedence.winnerLabel + ' / ' + precedence.evidenceLevel + '）生效。'
					});
				} else if (isSubdomainOf(wd.canonical, bd.canonical)) {
					broadOverlaps.push({
						id: 'broad:domain:' + bd.canonical + '>' + wd.canonical,
						code: 'BROAD_COVERAGE',
						status: 'potential_overlap',
						category: 'broad_coverage',
						kind: 'parent_domain',
						advisory: true,
						isFormatError: false,
						family: 'domain',
						broaderSide: 'proxy',
						broad: {
							listKey: 'ss_wan_black_domain',
							label: LIST_META.ss_wan_black_domain.legacyLabel,
							lineNumber: bd.lineNumber,
							rawToken: bd.rawToken,
							canonical: bd.canonical
						},
						narrow: {
							listKey: 'ss_wan_white_domain',
							label: LIST_META.ss_wan_white_domain.legacyLabel,
							lineNumber: wd.lineNumber,
							rawToken: wd.rawToken,
							canonical: wd.canonical
						},
						precedence: deepClone(precedence),
						links: {
							dig: buildNavigationTarget('dig', {field: 'ss_wan_white_domain', focus: wd.canonical}),
							diag: buildNavigationTarget('diag', {field: 'ss_wan_white_domain', focus: wd.canonical})
						},
						message: '父域名潜在覆盖提示：强制代理父域 ' + bd.canonical + '（第 ' + bd.lineNumber + ' 行）覆盖直连子域 ' + wd.canonical + '（第 ' + wd.lineNumber + ' 行）；实际优先级按当前模式与加载证据（' + precedence.winnerLabel + ' / ' + precedence.evidenceLevel + '）生效。'
					});
				}
			}
		}

		return {
			exactCount: conflicts.length,
			broadCount: broadOverlaps.length,
			conflicts: conflicts,
			broadOverlaps: broadOverlaps,
			precedence: precedence
		};
	}

	/* ========== Set Ownership, Target Set Compilation & Digest-Based Diffs ========== */

	function computeTargetSets(validation, opts) {
		opts = isObj(opts) ? opts : {};
		var mode = strVal(opts.mode !== undefined ? opts.mode : '2', '2');
		var includeSystemEntries = opts.includeSystemEntries === true;
		var extraWhiteV4 = Array.isArray(opts.systemWhiteV4) ? opts.systemWhiteV4 : [];
		var extraWhiteV6 = Array.isArray(opts.systemWhiteV6) ? opts.systemWhiteV6 : [];
		var proxyNewb = String(opts.proxyNewb || '0') === '1';

		var b4 = validation.byList.ss_wan_black_ip.ipv4Members.slice();
		var b6 = validation.byList.ss_wan_black_ip.ipv6Members.slice();
		var w4 = validation.byList.ss_wan_white_ip.ipv4Members.slice();
		var w6 = validation.byList.ss_wan_white_ip.ipv6Members.slice();

		if (includeSystemEntries) {
			if (mode !== '6') b4 = b4.concat(TELEGRAM_DEFAULT_BLACK_V4);
			w4 = w4.concat(extraWhiteV4);
			w6 = w6.concat(extraWhiteV6);
		}

		b4 = uniqueSorted(b4);
		b6 = uniqueSorted(b6);
		w4 = uniqueSorted(w4);
		w6 = uniqueSorted(w6);

		var whiteDomains = validation.byList.ss_wan_white_domain.members.slice();
		var blackDomains = validation.byList.ss_wan_black_domain.members.slice();
		if (includeSystemEntries) {
			whiteDomains = whiteDomains.concat(BUILTIN_WHITE_DOMAINS);
			blackDomains = blackDomains.concat(BUILTIN_BLACK_DOMAINS);
			if (proxyNewb) blackDomains.push('bing.com');
		}
		whiteDomains = uniqueSorted(whiteDomains);
		blackDomains = uniqueSorted(blackDomains);

		var staticSets = {
			black_static: {members: b4, count: b4.length, digest: sha256Hex(b4.join('\n'))},
			black_static6: {members: b6, count: b6.length, digest: sha256Hex(b6.join('\n'))},
			white_static: {members: w4, count: w4.length, digest: sha256Hex(w4.join('\n'))},
			white_static6: {members: w6, count: w6.length, digest: sha256Hex(w6.join('\n'))}
		};
		var domainFiles = {
			'/tmp/white_list.txt': {
				members: whiteDomains,
				count: whiteDomains.length,
				digest: whiteDomains.length ? sha256Hex(whiteDomains.join('\n')) : sha256Hex('empty')
			},
			'/tmp/black_list.txt': {
				members: blackDomains,
				count: blackDomains.length,
				digest: blackDomains.length ? sha256Hex(blackDomains.join('\n')) : sha256Hex('empty')
			}
		};
		var resourceDigest = sha256Hex(canonicalJson({
			black_static: staticSets.black_static.digest,
			black_static6: staticSets.black_static6.digest,
			white_static: staticSets.white_static.digest,
			white_static6: staticSets.white_static6.digest,
			white_domains: domainFiles['/tmp/white_list.txt'].digest,
			black_domains: domainFiles['/tmp/black_list.txt'].digest
		}));

		return {
			staticSets: staticSets,
			domainFiles: domainFiles,
			resourceDigest: resourceDigest
		};
	}

	function diffSortedArrays(beforeArr, afterArr) {
		var bSet = Object.create(null);
		var aSet = Object.create(null);
		var added = [];
		var removed = [];
		var unchanged = 0;
		var i;
		for (i = 0; i < beforeArr.length; i++) bSet[beforeArr[i]] = true;
		for (i = 0; i < afterArr.length; i++) aSet[afterArr[i]] = true;
		for (i = 0; i < afterArr.length; i++) {
			if (!bSet[afterArr[i]]) added.push(afterArr[i]);
			else unchanged += 1;
		}
		for (i = 0; i < beforeArr.length; i++) {
			if (!aSet[beforeArr[i]]) removed.push(beforeArr[i]);
		}
		return {added: added, removed: removed, unchangedCount: unchanged};
	}

	function computeListDiffs(savedVal, draftVal) {
		var byList = {};
		var changedLists = [];
		var totalAdded = 0;
		var totalRemoved = 0;
		var anyRawChanged = false;
		var anyCanonicalChanged = false;

		for (var i = 0; i < LIST_KEYS.length; i++) {
			var k = LIST_KEYS[i];
			var sv = savedVal.byList[k];
			var dv = draftVal.byList[k];
			var beforeMembers = sv.kind === 'ip' ? sv.ipv4Members.concat(sv.ipv6Members) : sv.members;
			var afterMembers = dv.kind === 'ip' ? dv.ipv4Members.concat(dv.ipv6Members) : dv.members;
			var delta = diffSortedArrays(beforeMembers, afterMembers);
			var rawChanged = sv.rawText !== dv.rawText;
			var digestChanged = sv.digest !== dv.digest;
			var sameCountDifferentDigest = beforeMembers.length === afterMembers.length && digestChanged;
			if (rawChanged) anyRawChanged = true;
			if (digestChanged) anyCanonicalChanged = true;
			if (rawChanged || digestChanged) changedLists.push(k);
			totalAdded += delta.added.length;
			totalRemoved += delta.removed.length;
			byList[k] = {
				listKey: k,
				label: LIST_META[k].legacyLabel,
				kind: sv.kind,
				rawChanged: rawChanged,
				digestChanged: digestChanged,
				sameCountDifferentDigest: sameCountDifferentDigest,
				beforeCount: beforeMembers.length,
				afterCount: afterMembers.length,
				beforeDigest: sv.digest,
				afterDigest: dv.digest,
				added: delta.added,
				removed: delta.removed,
				unchangedCount: delta.unchangedCount
			};
		}

		return {
			dirty: anyRawChanged,
			canonicalChanged: anyCanonicalChanged,
			changedLists: changedLists,
			totalAdded: totalAdded,
			totalRemoved: totalRemoved,
			byList: byList
		};
	}

	function buildSetOwnershipReport(runtimeSets, targetPlan, savedRevision, loadedRevision) {
		var rows = [];
		var dirtyStaticSets = [];
		var i, name, meta, cur, curMembers, curDigest, tgt, dirty, sameCountDiff;

		for (i = 0; i < STATIC_SET_NAMES.length; i++) {
			name = STATIC_SET_NAMES[i];
			meta = SET_OWNERSHIP_CATALOG[name];
			cur = runtimeSets && runtimeSets[name] ? runtimeSets[name] : {members: [], version: loadedRevision};
			curMembers = uniqueSorted(cur.members || []);
			curDigest = sha256Hex(curMembers.join('\n'));
			tgt = targetPlan.staticSets[name];
			dirty = curDigest !== tgt.digest;
			sameCountDiff = curMembers.length === tgt.count && dirty;
			if (dirty) dirtyStaticSets.push(name);
			var delta = diffSortedArrays(curMembers, tgt.members);
			rows.push({
				name: name,
				family: meta.family,
				classId: meta.classId,
				owner: meta.owner,
				ownerIssue: meta.ownerIssue,
				ownerLabel: meta.ownerLabel,
				updateMode: meta.updateMode,
				updateModeLabel: meta.updateModeLabel,
				version: cur.version !== undefined ? cur.version : loadedRevision,
				targetVersion: savedRevision,
				currentCount: curMembers.length,
				targetCount: tgt.count,
				currentDigest: curDigest,
				targetDigest: tgt.digest,
				dirty: dirty,
				sameCountDifferentDigest: sameCountDiff,
				added: delta.added,
				removed: delta.removed,
				preservedOnStaticEdit: !dirty,
				touchedByWblist: Boolean(meta.touchedByWblist),
				touchedByThisChange: dirty
			});
		}

		var whiteDomDirty = runtimeSets && runtimeSets._whiteDomainDigest !== undefined &&
			runtimeSets._whiteDomainDigest !== targetPlan.domainFiles['/tmp/white_list.txt'].digest;
		var blackDomDirty = runtimeSets && runtimeSets._blackDomainDigest !== undefined &&
			runtimeSets._blackDomainDigest !== targetPlan.domainFiles['/tmp/black_list.txt'].digest;

		for (i = 0; i < DYNAMIC_SET_NAMES.length; i++) {
			name = DYNAMIC_SET_NAMES[i];
			meta = SET_OWNERSHIP_CATALOG[name];
			cur = runtimeSets && runtimeSets[name] ? runtimeSets[name] : {members: [], version: loadedRevision};
			curMembers = uniqueSorted(cur.members || []);
			curDigest = sha256Hex(curMembers.join('\n'));
			var isDynamicWhite = name === 'white_list' || name === 'white_list6';
			var domChangedForSet = isDynamicWhite ? Boolean(whiteDomDirty) : Boolean(blackDomDirty);
			rows.push({
				name: name,
				family: meta.family,
				classId: meta.classId,
				owner: meta.owner,
				ownerIssue: meta.ownerIssue,
				ownerLabel: meta.ownerLabel,
				updateMode: meta.updateMode,
				updateModeLabel: meta.updateModeLabel,
				version: cur.version !== undefined ? cur.version : loadedRevision,
				targetVersion: cur.version !== undefined ? cur.version : loadedRevision,
				currentCount: curMembers.length,
				targetCount: curMembers.length,
				currentDigest: curDigest,
				targetDigest: curDigest,
				dirty: false,
				sameCountDifferentDigest: false,
				added: [],
				removed: [],
				preservedOnStaticEdit: true,
				touchedByWblist: Boolean(meta.touchedByWblist),
				touchedByThisChange: isDynamicWhite && Boolean(whiteDomDirty),
				domainFileChanged: domChangedForSet,
				failClosedResetOnWhiteDomainChange: isDynamicWhite && Boolean(whiteDomDirty)
			});
		}

		for (i = 0; i < SHUNT_SET_NAMES.length; i++) {
			name = SHUNT_SET_NAMES[i];
			meta = SET_OWNERSHIP_CATALOG[name];
			cur = runtimeSets && runtimeSets[name] ? runtimeSets[name] : {members: [], version: loadedRevision};
			curMembers = uniqueSorted(cur.members || []);
			curDigest = sha256Hex(curMembers.join('\n'));
			rows.push({
				name: name,
				family: meta.family,
				classId: meta.classId,
				owner: meta.owner,
				ownerIssue: meta.ownerIssue,
				ownerLabel: meta.ownerLabel,
				updateMode: meta.updateMode,
				updateModeLabel: meta.updateModeLabel,
				version: cur.version !== undefined ? cur.version : loadedRevision,
				targetVersion: cur.version !== undefined ? cur.version : loadedRevision,
				currentCount: curMembers.length,
				targetCount: curMembers.length,
				currentDigest: curDigest,
				targetDigest: curDigest,
				dirty: false,
				sameCountDifferentDigest: false,
				added: [],
				removed: [],
				preservedOnStaticEdit: true,
				touchedByWblist: Boolean(meta.touchedByWblist),
				touchedByThisChange: false
			});
		}

		return {
			rows: rows,
			dirtyStaticSets: dirtyStaticSets,
			staticOnlyChange: dirtyStaticSets.length > 0 && !whiteDomDirty && !blackDomDirty,
			whiteDomainDigestChanged: Boolean(whiteDomDirty),
			blackDomainDigestChanged: Boolean(blackDomDirty),
			dnsLearnedSetsUntouched: !whiteDomDirty && !blackDomDirty,
			shuntDerivedSetsUntouched: true
		};
	}

	/* ========== #108 routes.compile / routes.trace Integration ========== */

	function buildRoutesListsArray(validation, targetPlan) {
		var listItems = [];
		var i, e;
		var seenDirectIp = Object.create(null);
		var seenProxyIp = Object.create(null);
		var seenDirectDom = Object.create(null);
		var seenProxyDom = Object.create(null);

		if (validation && validation.byList) {
			var wip = validation.byList.ss_wan_white_ip ? validation.byList.ss_wan_white_ip.entries : [];
			for (i = 0; i < wip.length; i++) {
				e = wip[i];
				seenDirectIp[e.normalized] = true;
				listItems.push({side: 'direct', line: e.lineNumber, id: 'ss_wan_white_ip:' + e.lineNumber, domains: [], ips: [e.normalized]});
			}
			var wdom = validation.byList.ss_wan_white_domain ? validation.byList.ss_wan_white_domain.entries : [];
			for (i = 0; i < wdom.length; i++) {
				e = wdom[i];
				seenDirectDom[e.canonical] = true;
				listItems.push({side: 'direct', line: e.lineNumber, id: 'ss_wan_white_domain:' + e.lineNumber, domains: [e.canonical], ips: []});
			}
			var bip = validation.byList.ss_wan_black_ip ? validation.byList.ss_wan_black_ip.entries : [];
			for (i = 0; i < bip.length; i++) {
				e = bip[i];
				seenProxyIp[e.normalized] = true;
				listItems.push({side: 'proxy', line: e.lineNumber, id: 'ss_wan_black_ip:' + e.lineNumber, domains: [], ips: [e.normalized]});
			}
			var bdom = validation.byList.ss_wan_black_domain ? validation.byList.ss_wan_black_domain.entries : [];
			for (i = 0; i < bdom.length; i++) {
				e = bdom[i];
				seenProxyDom[e.canonical] = true;
				listItems.push({side: 'proxy', line: e.lineNumber, id: 'ss_wan_black_domain:' + e.lineNumber, domains: [e.canonical], ips: []});
			}
		}

		if (targetPlan && targetPlan.staticSets) {
			var sysDirectIps = targetPlan.staticSets.white_static.members.concat(targetPlan.staticSets.white_static6.members)
				.filter(function(ip) { return !seenDirectIp[ip]; });
			if (sysDirectIps.length) listItems.push({side: 'direct', line: 0, id: 'system_white_ip', domains: [], ips: sysDirectIps});
			var sysProxyIps = targetPlan.staticSets.black_static.members.concat(targetPlan.staticSets.black_static6.members)
				.filter(function(ip) { return !seenProxyIp[ip]; });
			if (sysProxyIps.length) listItems.push({side: 'proxy', line: 0, id: 'system_black_ip', domains: [], ips: sysProxyIps});
		}
		if (targetPlan && targetPlan.domainFiles) {
			var sysDirectDoms = targetPlan.domainFiles['/tmp/white_list.txt'].members
				.filter(function(d) { return !seenDirectDom[d]; });
			if (sysDirectDoms.length) listItems.push({side: 'direct', line: 0, id: 'system_white_domain', domains: sysDirectDoms, ips: []});
			var sysProxyDoms = targetPlan.domainFiles['/tmp/black_list.txt'].members
				.filter(function(d) { return !seenProxyDom[d]; });
			if (sysProxyDoms.length) listItems.push({side: 'proxy', line: 0, id: 'system_black_domain', domains: sysProxyDoms, ips: []});
		}
		return listItems;
	}

	function buildRoutesSnapshotForWblist(state, targetPlan, validation, opts) {
		opts = isObj(opts) ? opts : {};
		var kv = sanitizeKvForWblist(state.kv || {}, state.secrets);
		var listsObj = opts.view === 'saved' ? state.savedLists : state.draftLists;
		for (var i = 0; i < LIST_KEYS.length; i++) {
			kv[LIST_KEYS[i]] = base64EncodeUtf8(redactText(listsObj[LIST_KEYS[i]] || '', state.secrets));
		}
		kv.ss_basic_mode = state.mode;
		kv.ss_basic_dns_plan = state.dnsPlan;
		kv.ss_basic_proxy_ipv6 = state.entry6 ? '1' : '0';
		kv.ss_basic_proxy_ipv6_priority = state.policy6;
		kv.ss_basic_node_ipv4_only = state.nodeV4Only ? '1' : '0';
		kv.ss_basic_shunt_ingress_mode = state.ingressMode;

		var epoch = mergeObj(DEFAULT_EPOCH, state.epoch || {});
		if (targetPlan && targetPlan.resourceDigest) {
			epoch.resourceDigest = targetPlan.resourceDigest;
		}
		var snap = {
			snapshotId: state.snapshotId || 'R_WBLIST',
			schema: state.schema === 1 ? 1 : 2,
			edition: state.edition === 'lite' ? 'lite' : 'full',
			kv: kv,
			nodes: redactTree(deepClone(state.nodes || []), state.secrets),
			rules: redactTree(deepClone(state.rules || []), state.secrets),
			refs: redactTree(deepClone(state.refs || []), state.secrets),
			acl: isObj(state.acl) ? redactTree(deepClone(state.acl), state.secrets) : {rows: [], mainMode: Number(state.mode) || 2, dnsHijack: true},
			lists: buildRoutesListsArray(validation, targetPlan)
		};
		return {
			snapshot: snap,
			requestData: {
				snapshotId: snap.snapshotId,
				epoch: epoch,
				view: opts.view || 'draft',
				resolver: state.dnsPlan === '2' ? 'smart' : 'china',
				nodeV4Only: Boolean(state.nodeV4Only),
				entry6: Boolean(state.entry6),
				policy6: state.policy6 === 'override' ? 'override' : 'fallback'
			}
		};
	}

	function runRoutesCompile(routesMod, state, targetPlan, validation, opts) {
		var built = buildRoutesSnapshotForWblist(state, targetPlan, validation, opts);
		if (!routesMod || typeof routesMod.computeRoutesCompileDetailed !== 'function') {
			return {
				available: false,
				source: 'dependency_missing',
				tableId: null,
				resourceDigest: built.requestData.epoch.resourceDigest,
				epoch: built.requestData.epoch,
				order4: [],
				order6: [],
				dns4: [],
				dns6: [],
				acl4: [],
				acl6: [],
				issues: [{code: 'DEPENDENCY_MISSING', path: 'Fss4Routes', retry: 'preview', writes: 0}],
				table: null,
				env: null
			};
		}
		var detailed = routesMod.computeRoutesCompileDetailed(built.requestData, built.snapshot);
		var env = detailed && detailed.env ? detailed.env : null;
		var data = env && env.kind === 'response' ? env.data : null;
		return {
			available: true,
			source: 'routes.compile',
			tableId: data ? data.tableId : null,
			resourceDigest: built.requestData.epoch.resourceDigest,
			epoch: built.requestData.epoch,
			order4: data && Array.isArray(data.order4) ? data.order4.slice() : [],
			order6: data && Array.isArray(data.order6) ? data.order6.slice() : [],
			dns4: data && Array.isArray(data.dns4) ? data.dns4.slice() : [],
			dns6: data && Array.isArray(data.dns6) ? data.dns6.slice() : [],
			acl4: data && Array.isArray(data.acl4) ? data.acl4.slice() : [],
			acl6: data && Array.isArray(data.acl6) ? data.acl6.slice() : [],
			issues: data && Array.isArray(data.issues) ? deepClone(data.issues) : (env && env.kind === 'error' ? [deepClone(env.data)] : []),
			table: detailed ? detailed.table : null,
			env: env
		};
	}

	/* ========== Stateful Manager & Atomic Swap Failure-Recovery Engine ========== */

	function initRuntimeSets(initialTargetPlan, opts) {
		opts = isObj(opts) ? opts : {};
		var sets = {};
		var initRev = opts.loadedRevision !== undefined ? opts.loadedRevision : 1;
		var seedRuntime = isObj(opts.runtimeSets) ? opts.runtimeSets : {};
		var i, name;

		for (i = 0; i < STATIC_SET_NAMES.length; i++) {
			name = STATIC_SET_NAMES[i];
			var sMembers = Array.isArray(seedRuntime[name])
				? uniqueSorted(seedRuntime[name])
				: (isObj(seedRuntime[name]) && Array.isArray(seedRuntime[name].members)
					? uniqueSorted(seedRuntime[name].members)
					: initialTargetPlan.staticSets[name].members.slice());
			sets[name] = {
				members: sMembers,
				version: initRev,
				digest: sha256Hex(sMembers.join('\n'))
			};
		}
		for (i = 0; i < DYNAMIC_SET_NAMES.length; i++) {
			name = DYNAMIC_SET_NAMES[i];
			var dMembers = Array.isArray(seedRuntime[name])
				? uniqueSorted(seedRuntime[name])
				: (isObj(seedRuntime[name]) && Array.isArray(seedRuntime[name].members)
					? uniqueSorted(seedRuntime[name].members)
					: []);
			sets[name] = {
				members: dMembers,
				version: initRev,
				digest: sha256Hex(dMembers.join('\n'))
			};
		}
		for (i = 0; i < SHUNT_SET_NAMES.length; i++) {
			name = SHUNT_SET_NAMES[i];
			var shMembers = Array.isArray(seedRuntime[name])
				? uniqueSorted(seedRuntime[name])
				: (isObj(seedRuntime[name]) && Array.isArray(seedRuntime[name].members)
					? uniqueSorted(seedRuntime[name].members)
					: []);
			sets[name] = {
				members: shMembers,
				version: initRev,
				digest: sha256Hex(shMembers.join('\n'))
			};
		}
		sets._whiteDomainDigest = initialTargetPlan.domainFiles['/tmp/white_list.txt'].digest;
		sets._blackDomainDigest = initialTargetPlan.domainFiles['/tmp/black_list.txt'].digest;
		sets._tempSets = {};
		sets._backupSets = {};
		return sets;
	}

	function createWblistManager(options) {
		options = isObj(options) ? options : {};
		var routesMod = options.routesModule !== undefined ? options.routesModule : DefaultRoutes;
		var rawKv = isObj(options.kv) ? deepClone(options.kv) : {};
		var secrets = collectSecretsFromKv(rawKv, options.secrets);
		var hiddenPreservedKv = extractHiddenPreservedKeys(rawKv);

		/* Extract initial 4 lists without mutating or dropping invalid/conflicting lines! */
		var initialListsInput = {};
		var savedDecodeErrors = {};
		for (var li = 0; li < LIST_KEYS.length; li++) {
			var lk = LIST_KEYS[li];
			if (isObj(options.lists) && own(options.lists, lk)) {
				initialListsInput[lk] = strVal(options.lists[lk], '');
			} else if (own(rawKv, lk)) {
				var rawListVal = strVal(rawKv[lk], '');
				if (options.rawKvBase64 === true) {
					var decInit = base64DecodeStrict(rawListVal);
					if (!decInit.ok) {
						savedDecodeErrors[lk] = {code: decInit.code, rawInput: rawListVal};
						initialListsInput[lk] = '';
					} else {
						initialListsInput[lk] = decInit.text;
					}
				} else {
					initialListsInput[lk] = decodeMaybeBase64(rawListVal);
				}
			} else {
				initialListsInput[lk] = '';
			}
		}

		var savedLists = deepClone(initialListsInput);
		var draftLists = deepClone(initialListsInput);
		var draftDecodeErrors = deepClone(savedDecodeErrors);

		var modeVal = strVal(options.mode !== undefined ? options.mode : (rawKv.ss_basic_mode || '2'), '2');
		var ingressVal = strVal(options.ingressMode !== undefined ? options.ingressMode : (rawKv.ss_basic_shunt_ingress_mode || '2'), '2') === '5' ? '5' : '2';
		var dnsPlanVal = strVal(options.dnsPlan !== undefined ? options.dnsPlan : (rawKv.ss_basic_dns_plan || '1'), '1') === '2' ? '2' : '1';
		var entry6Val = options.entry6 !== undefined ? Boolean(options.entry6) : (String(rawKv.ss_basic_proxy_ipv6 || '0') === '1');
		var policy6Val = (options.policy6 || rawKv.ss_basic_proxy_ipv6_priority || 'fallback') === 'override' ? 'override' : 'fallback';
		var nodeV4OnlyVal = options.nodeV4Only !== undefined ? Boolean(options.nodeV4Only) : (String(rawKv.ss_basic_node_ipv4_only || '0') === '1');
		var schemaVal = options.schema !== undefined ? Number(options.schema) : (String(rawKv.fss_data_schema || '') === '2' ? 2 : 1);
		var editionVal = lowerStr(options.edition || options.pkgType || rawKv.ss_basic_pkg_type || 'full') === 'lite' ? 'lite' : 'full';

		var epoch = mergeObj(DEFAULT_EPOCH, options.epoch || {});
		var initialSavedVal = validateLists(savedLists, {stage: 'live', secrets: secrets, decodeErrors: savedDecodeErrors});
		var initialPlan = computeTargetSets(initialSavedVal, {
			mode: modeVal,
			includeSystemEntries: options.includeSystemEntries === true,
			systemWhiteV4: options.systemWhiteV4,
			systemWhiteV6: options.systemWhiteV6,
			proxyNewb: rawKv.ss_basic_proxy_newb
		});
		if (!options.epoch || !options.epoch.resourceDigest) {
			epoch.resourceDigest = initialPlan.resourceDigest;
		}

		var runtimeSets = initRuntimeSets(initialPlan, {
			loadedRevision: epoch.loadedRevision,
			runtimeSets: options.runtimeSets
		});

		/* Snapshot baseline static digests for split-brain reconciliation detection */
		var baselineStaticDigests = {};
		for (var bi0 = 0; bi0 < STATIC_SET_NAMES.length; bi0++) {
			baselineStaticDigests[STATIC_SET_NAMES[bi0]] = runtimeSets[STATIC_SET_NAMES[bi0]].digest;
		}

		/* Explicit loadedEvidence — defaults to unverified predicted unless verified runtime readback passed! */
		var loadedEvidence = isObj(options.loadedEvidence)
			? mergeObj({verified: false, probeVerified: false, loadedRevision: epoch.loadedRevision, state: 'predicted'}, options.loadedEvidence)
			: {verified: false, probeVerified: false, loadedRevision: epoch.loadedRevision, state: 'predicted'};

		var state = {
			snapshotId: options.snapshotId || 'R_WBLIST',
			schema: schemaVal === 2 ? 2 : 1,
			edition: editionVal,
			mode: modeVal,
			ingressMode: ingressVal,
			dnsPlan: dnsPlanVal,
			entry6: entry6Val,
			policy6: policy6Val,
			nodeV4Only: nodeV4OnlyVal,
			includeSystemEntries: options.includeSystemEntries === true,
			systemWhiteV4: Array.isArray(options.systemWhiteV4) ? options.systemWhiteV4.slice() : [],
			systemWhiteV6: Array.isArray(options.systemWhiteV6) ? options.systemWhiteV6.slice() : [],
			proxyNewb: rawKv.ss_basic_proxy_newb || '0',
			kv: rawKv,
			nodes: Array.isArray(options.nodes) ? deepClone(options.nodes) : [],
			rules: Array.isArray(options.rules) ? deepClone(options.rules) : [],
			refs: Array.isArray(options.refs) ? deepClone(options.refs) : [],
			acl: isObj(options.acl) ? deepClone(options.acl) : null,
			secrets: secrets,
			hiddenPreservedKv: hiddenPreservedKv,
			savedLists: savedLists,
			draftLists: draftLists,
			savedDecodeErrors: savedDecodeErrors,
			draftDecodeErrors: draftDecodeErrors,
			unrelatedDrafts: isObj(options.unrelatedDrafts) ? deepClone(options.unrelatedDrafts) : {},
			draftSession: options.draftSession || null,
			epoch: epoch,
			runtimeSets: runtimeSets,
			baselineStaticDigests: baselineStaticDigests,
			runtimeState: loadedEvidence.verified === true ? 'loaded' : 'saved_only',
			guardState: 'none',
			lastRollback: 'not_needed',
			loadedEvidence: loadedEvidence,
			lastNotice: '',
			lastPreview: null,
			lastApplyResult: null,
			highlightedTarget: null,
			stats: {
				edits: 0,
				clears: 0,
				cancels: 0,
				previews: 0,
				simulatedApplies: 0,
				swapsExecuted: 0,
				rollbacksExecuted: 0,
				reconciles: 0,
				staleWan6CallbacksDiscarded: 0,
				unauthorizedDirectExits: 0,
				dbusWrites: 0
			},
			auditLog: []
		};

		function pushAudit(action, detail) {
			state.auditLog.push(redactTree({
				seq: state.auditLog.length + 1,
				action: action,
				savedRevision: state.epoch.savedRevision,
				loadedRevision: state.epoch.loadedRevision,
				wanEpoch: state.epoch.wanEpoch,
				runtimeState: state.runtimeState,
				detail: detail || {}
			}, state.secrets));
		}

		function syncDraftSessionField(listKey) {
			if (!state.draftSession) return;
			var savedVal = state.savedLists[listKey];
			var draftVal = state.draftLists[listKey];
			var safeSaved = redactText(savedVal, state.secrets);
			var safeDraft = redactText(draftVal, state.secrets);
			var draftId = 'wblist:' + listKey;
			if (savedVal === draftVal) {
				if (typeof state.draftSession.revertDraft === 'function') {
					state.draftSession.revertDraft(draftId);
				} else if (typeof state.draftSession.discardKey === 'function') {
					state.draftSession.discardKey(draftId);
				}
				return;
			}
			var metaOpts = {
				key: draftId,
				id: draftId,
				before: safeSaved,
				page: '#wan',
				label: LIST_META[listKey].title,
				object: LIST_META[listKey].groupTitle,
				role: 'wblist',
				family: LIST_META[listKey].kind === 'ip' ? 'both' : 'domain',
				scope: 'wblist.plan',
				actionSave: 'save_only',
				actionApply: 'reload_wblist',
				affected: LIST_META[listKey].staticSets || LIST_META[listKey].dynamicSets || [listKey],
				unchanged: ['nodes', 'fallback', 'businessIPv6', 'dns_learned_dynamic_sets', 'shunt_derived_sets']
			};
			if (typeof state.draftSession.setFieldDraft === 'function') {
				state.draftSession.setFieldDraft(listKey, safeDraft, metaOpts);
			} else if (typeof state.draftSession.setField === 'function') {
				state.draftSession.setField(listKey, safeSaved, safeDraft, metaOpts);
			}
		}

		function getTargetPlan(validation) {
			return computeTargetSets(validation, {
				mode: state.mode,
				includeSystemEntries: state.includeSystemEntries,
				systemWhiteV4: state.systemWhiteV4,
				systemWhiteV6: state.systemWhiteV6,
				proxyNewb: state.proxyNewb
			});
		}

		function validate(stage, opts) {
			opts = isObj(opts) ? opts : {};
			var useSaved = opts.view === 'saved';
			var targetLists = useSaved ? state.savedLists : state.draftLists;
			var decErrs = useSaved ? state.savedDecodeErrors : state.draftDecodeErrors;
			return validateLists(targetLists, {
				stage: stage || 'live',
				secrets: state.secrets,
				decodeErrors: decErrs,
				allowStopBypass: opts.allowStopBypass === true,
				enable: opts.enable
			});
		}

		function compileRoutes(opts) {
			opts = isObj(opts) ? opts : {};
			var val = validate('preview', {view: opts.view || 'draft'});
			var plan = getTargetPlan(val);
			return redactTree(runRoutesCompile(routesMod, state, plan, val, {view: opts.view || 'draft'}), state.secrets);
		}

		function traceRoute(device, opts) {
			opts = isObj(opts) ? opts : {};
			var compiled = compileRoutes(opts);
			if (!compiled.available || !compiled.table || !routesMod || typeof routesMod.computeRoutesTraceDetailed !== 'function') {
				return redactTree({
					available: false,
					code: compiled.available ? 'COMPILE_BLOCKED' : 'DEPENDENCY_MISSING',
					tableId: compiled.tableId,
					trace: null,
					env: null
				}, state.secrets);
			}
			var dev = isObj(device) ? device : {};
			var traceReq = {
				tableId: compiled.tableId,
				epoch: deepClone(compiled.epoch),
				device: {
					entry: dev.entry || 'lan',
					source4: dev.source4 || '',
					mac: dev.mac || '',
					family: dev.family === '6' ? '6' : '4',
					transport: dev.transport === 'udp' ? 'udp' : 'tcp',
					port: typeof dev.port === 'number' ? dev.port : 443,
					domain: dev.domain !== undefined ? dev.domain : null,
					address: dev.address !== undefined ? dev.address : null,
					dnsSource: dev.dnsSource || 'trusted'
				}
			};
			var tr = routesMod.computeRoutesTraceDetailed(traceReq, compiled.table);
			return redactTree({
				available: true,
				tableId: compiled.tableId,
				trace: tr ? tr.trace : null,
				env: tr ? tr.env : null
			}, state.secrets);
		}

		function precheck(opts) {
			opts = isObj(opts) ? opts : {};
			var stage = opts.stage || 'preview';
			var savedVal = validate('live', {view: 'saved'});
			var draftVal = validate(stage, {view: 'draft', allowStopBypass: opts.allowStopBypass === true, enable: opts.enable});
			var targetPlan = getTargetPlan(draftVal);
			var compiled = runRoutesCompile(routesMod, state, targetPlan, draftVal, {view: 'draft'});
			var conflictAnalysis = analyzeConflictsAndBroadCoverage(draftVal, {
				mode: state.mode,
				ingressMode: state.ingressMode,
				dnsPlan: state.dnsPlan,
				compileInfo: compiled,
				loadedEvidence: state.loadedEvidence
			});
			var listDiffs = computeListDiffs(savedVal, draftVal);
			var setOwnership = buildSetOwnershipReport(state.runtimeSets, targetPlan, state.epoch.savedRevision, state.epoch.loadedRevision);

			var blockingIssues = [];
			for (var i = 0; i < draftVal.errors.length; i++) {
				blockingIssues.push(draftVal.errors[i]);
			}
			if (state.runtimeState === 'unknown') {
				blockingIssues.push({
					code: 'UNKNOWN_RECONCILE_REQUIRED',
					category: 'runtime_guard',
					severity: 'error',
					blocking: true,
					path: 'runtimeState',
					retry: 'reconcile',
					message: '上次运行加载结果未知，已阻止继续发布；请先执行对账（reconcile）后再预览与重试。'
				});
			}

			var tempCount = Object.keys(state.runtimeSets._tempSets || {}).length;
			var result = {
				ok: blockingIssues.length === 0,
				canApply: blockingIssues.length === 0 && draftVal.canApply,
				stage: stage,
				validation: draftVal,
				conflicts: conflictAnalysis.conflicts,
				broadOverlaps: conflictAnalysis.broadOverlaps,
				precedence: conflictAnalysis.precedence,
				listDiffs: listDiffs,
				setOwnership: setOwnership,
				targetPlan: {
					resourceDigest: targetPlan.resourceDigest,
					staticSets: {
						black_static: {count: targetPlan.staticSets.black_static.count, digest: targetPlan.staticSets.black_static.digest},
						black_static6: {count: targetPlan.staticSets.black_static6.count, digest: targetPlan.staticSets.black_static6.digest},
						white_static: {count: targetPlan.staticSets.white_static.count, digest: targetPlan.staticSets.white_static.digest},
						white_static6: {count: targetPlan.staticSets.white_static6.count, digest: targetPlan.staticSets.white_static6.digest}
					},
					domainFiles: {
						'/tmp/white_list.txt': {count: targetPlan.domainFiles['/tmp/white_list.txt'].count, digest: targetPlan.domainFiles['/tmp/white_list.txt'].digest},
						'/tmp/black_list.txt': {count: targetPlan.domainFiles['/tmp/black_list.txt'].count, digest: targetPlan.domainFiles['/tmp/black_list.txt'].digest}
					}
				},
				routesCompile: {
					available: compiled.available,
					source: compiled.source,
					tableId: compiled.tableId,
					resourceDigest: compiled.resourceDigest,
					order4: compiled.order4,
					order6: compiled.order6,
					dns4: compiled.dns4,
					dns6: compiled.dns6,
					acl4: compiled.acl4,
					acl6: compiled.acl6,
					issues: compiled.issues
				},
				runtime: {
					state: state.runtimeState,
					guardState: state.guardState,
					lastRollback: state.lastRollback,
					savedRevision: state.epoch.savedRevision,
					loadedRevision: state.epoch.loadedRevision,
					wanEpoch: state.epoch.wanEpoch,
					tempSetsRemaining: tempCount,
					unauthorizedDirectExits: state.stats.unauthorizedDirectExits,
					loadedVerified: state.loadedEvidence.verified === true
				},
				blockingIssues: blockingIssues,
				writes: 0
			};
			return redactTree(result, state.secrets);
		}

		function setListText(listKey, rawText) {
			if (!own(LIST_META, listKey)) {
				return redactTree({ok: false, code: 'UNKNOWN_LIST_KEY', listKey: listKey}, state.secrets);
			}
			state.draftLists[listKey] = strVal(rawText, '');
			delete state.draftDecodeErrors[listKey];
			state.stats.edits += 1;
			state.lastNotice = '';
			syncDraftSessionField(listKey);
			pushAudit('edit_list', {listKey: listKey});
			return redactTree({
				ok: true,
				listKey: listKey,
				validation: validate('live'),
				writes: 0
			}, state.secrets);
		}

		function clearList(listKey) {
			if (!own(LIST_META, listKey)) {
				return redactTree({ok: false, code: 'UNKNOWN_LIST_KEY', listKey: listKey}, state.secrets);
			}
			state.draftLists[listKey] = '';
			delete state.draftDecodeErrors[listKey];
			state.stats.clears += 1;
			state.lastNotice = '已清空「' + LIST_META[listKey].legacyLabel + '」草稿，其余 3 份清单与跨页草稿保持不变（未写入 DBus）。';
			syncDraftSessionField(listKey);
			pushAudit('clear_list', {listKey: listKey});
			return {
				ok: true,
				listKey: listKey,
				clearedOnly: listKey,
				writes: 0
			};
		}

		function cancelList(listKey) {
			if (!own(LIST_META, listKey)) {
				return redactTree({ok: false, code: 'UNKNOWN_LIST_KEY', listKey: listKey}, state.secrets);
			}
			state.draftLists[listKey] = state.savedLists[listKey];
			if (own(state.savedDecodeErrors, listKey)) state.draftDecodeErrors[listKey] = deepClone(state.savedDecodeErrors[listKey]);
			else delete state.draftDecodeErrors[listKey];
			state.stats.cancels += 1;
			state.lastNotice = '已还原「' + LIST_META[listKey].legacyLabel + '」为上次保存原文（保留注释与行号，零写入）。';
			syncDraftSessionField(listKey);
			pushAudit('cancel_list', {listKey: listKey});
			return {
				ok: true,
				listKey: listKey,
				writes: 0
			};
		}

		function cancelDraft() {
			for (var i = 0; i < LIST_KEYS.length; i++) {
				var k = LIST_KEYS[i];
				state.draftLists[k] = state.savedLists[k];
				syncDraftSessionField(k);
			}
			state.draftDecodeErrors = deepClone(state.savedDecodeErrors);
			state.stats.cancels += 1;
			state.highlightedTarget = null;
			state.lastNotice = '已取消本次黑白名单修改，四份清单已恢复精确原文（其他页草稿不受影响，零写入）。';
			pushAudit('cancel_all', {});
			return {
				ok: true,
				restoredLists: LIST_KEYS.slice(),
				unrelatedDraftsPreserved: true,
				writes: 0
			};
		}

		function setModeContext(patch) {
			patch = isObj(patch) ? patch : {};
			if (patch.mode !== undefined) state.mode = strVal(patch.mode, state.mode);
			if (patch.ingressMode !== undefined) state.ingressMode = strVal(patch.ingressMode, '2') === '5' ? '5' : '2';
			if (patch.dnsPlan !== undefined) state.dnsPlan = strVal(patch.dnsPlan, '1') === '2' ? '2' : '1';
			if (patch.entry6 !== undefined) state.entry6 = Boolean(patch.entry6);
			if (patch.policy6 !== undefined) state.policy6 = patch.policy6 === 'override' ? 'override' : 'fallback';
			return {
				mode: state.mode,
				ingressMode: state.ingressMode,
				dnsPlan: state.dnsPlan,
				entry6: state.entry6,
				policy6: state.policy6
			};
		}

		function previewChanges(opts) {
			opts = isObj(opts) ? opts : {};
			state.stats.previews += 1;
			var pc = precheck({stage: 'preview', allowStopBypass: opts.allowStopBypass === true, enable: opts.enable});
			var preview = {
				kind: 'wblist_preview',
				ok: pc.ok,
				canApply: pc.canApply,
				baseSavedRevision: state.epoch.savedRevision,
				baseLoadedRevision: state.epoch.loadedRevision,
				baseResourceDigest: state.epoch.resourceDigest,
				targetResourceDigest: pc.targetPlan.resourceDigest,
				tableId: pc.routesCompile.tableId,
				compileSource: pc.routesCompile.source,
				listDiffs: pc.listDiffs,
				setOwnership: pc.setOwnership,
				errors: pc.validation.errors,
				conflicts: pc.conflicts,
				broadOverlaps: pc.broadOverlaps,
				precedence: pc.precedence,
				blockingIssues: pc.blockingIssues,
				writes: 0,
				businessWrites: 0
			};
			state.lastPreview = redactTree(preview, state.secrets);
			pushAudit('preview', {canApply: pc.canApply, dirtyStaticSets: pc.setOwnership.dirtyStaticSets});
			return deepClone(state.lastPreview);
		}

		/* Two-phase atomic static swap simulation + failure/rollback/WAN6 recovery contract (#110-#112). */
		function applySimulated(opts) {
			opts = isObj(opts) ? opts : {};
			var fault = opts.fault || null;
			var failTarget = opts.failTarget || (fault === 'swap_fail_v6' ? 'black_static6' : null);

			/* Gate 1: Block further publish when runtime state is unknown until reconciled! */
			if (state.runtimeState === 'unknown') {
				var blkUnknown = redactTree({
					ok: false,
					code: 'UNKNOWN_RECONCILE_REQUIRED',
					state: 'unknown',
					retry: 'reconcile',
					writes: 0,
					swapsExecuted: 0,
					tempSetsRemaining: Object.keys(state.runtimeSets._tempSets || {}).length,
					unauthorizedDirectExits: state.stats.unauthorizedDirectExits,
					dnsLearnedPreserved: true,
					shuntSetsPreserved: true,
					draftKept: true,
					message: '运行结果未知，已阻止继续发布；必须先执行对账（reconcileRuntime）。'
				}, state.secrets);
				state.lastApplyResult = blkUnknown;
				pushAudit('apply_blocked_unknown', {code: 'UNKNOWN_RECONCILE_REQUIRED'});
				return blkUnknown;
			}

			/* Gate 2: Re-compare savedRevision & resourceDigest before apply/retry! */
			if (opts.expectedSavedRevision !== undefined && opts.expectedSavedRevision !== state.epoch.savedRevision) {
				var revFault = redactTree({
					ok: false,
					code: 'REVISION_MISMATCH',
					path: 'savedRevision',
					retry: 'preview',
					expected: state.epoch.savedRevision,
					observed: opts.expectedSavedRevision,
					writes: 0,
					swapsExecuted: 0,
					tempSetsRemaining: Object.keys(state.runtimeSets._tempSets || {}).length,
					unauthorizedDirectExits: state.stats.unauthorizedDirectExits,
					draftKept: true
				}, state.secrets);
				state.lastApplyResult = revFault;
				pushAudit('apply_revision_mismatch', {expected: state.epoch.savedRevision, observed: opts.expectedSavedRevision});
				return revFault;
			}
			if (opts.expectedResourceDigest !== undefined && opts.expectedResourceDigest !== state.epoch.resourceDigest) {
				var digFault = redactTree({
					ok: false,
					code: 'REVISION_MISMATCH',
					path: 'resourceDigest',
					retry: 'preview',
					expected: state.epoch.resourceDigest,
					observed: opts.expectedResourceDigest,
					writes: 0,
					swapsExecuted: 0,
					tempSetsRemaining: Object.keys(state.runtimeSets._tempSets || {}).length,
					unauthorizedDirectExits: state.stats.unauthorizedDirectExits,
					draftKept: true
				}, state.secrets);
				state.lastApplyResult = digFault;
				pushAudit('apply_digest_mismatch', {});
				return digFault;
			}

			/* Gate 3: Submit-side equivalent validation! */
			var submitVal = validate('submit', {view: 'draft', allowStopBypass: opts.allowStopBypass === true, enable: opts.enable});
			if (!submitVal.ok && !submitVal.stopBypassed) {
				var valFail = redactTree({
					ok: false,
					code: 'VALIDATION_FAILED',
					state: state.runtimeState,
					errors: submitVal.errors,
					firstError: submitVal.firstError,
					writes: 0,
					swapsExecuted: 0,
					tempSetsRemaining: Object.keys(state.runtimeSets._tempSets || {}).length,
					unauthorizedDirectExits: state.stats.unauthorizedDirectExits,
					dnsLearnedPreserved: true,
					shuntSetsPreserved: true,
					draftKept: true
				}, state.secrets);
				state.lastApplyResult = valFail;
				pushAudit('apply_validation_failed', {errorCount: submitVal.errorCount});
				return valFail;
			}

			var targetPlan = getTargetPlan(submitVal);
			var ownership = buildSetOwnershipReport(state.runtimeSets, targetPlan, state.epoch.savedRevision, state.epoch.loadedRevision);
			var dirtyStatic = ownership.dirtyStaticSets.slice();
			var whiteDomChanged = state.runtimeSets._whiteDomainDigest !== targetPlan.domainFiles['/tmp/white_list.txt'].digest;
			var blackDomChanged = state.runtimeSets._blackDomainDigest !== targetPlan.domainFiles['/tmp/black_list.txt'].digest;
			var rawChanged = false;
			for (var rk = 0; rk < LIST_KEYS.length; rk++) {
				if (state.draftLists[LIST_KEYS[rk]] !== state.savedLists[LIST_KEYS[rk]]) {
					rawChanged = true;
					break;
				}
			}

			/* Snapshot DNS-learned & shunt-derived digests BEFORE apply so we prove invariance! */
			var dynamicBefore = {};
			var shuntBefore = {};
			var i, nm;
			for (i = 0; i < DYNAMIC_SET_NAMES.length; i++) {
				nm = DYNAMIC_SET_NAMES[i];
				dynamicBefore[nm] = state.runtimeSets[nm].digest;
			}
			for (i = 0; i < SHUNT_SET_NAMES.length; i++) {
				nm = SHUNT_SET_NAMES[i];
				shuntBefore[nm] = state.runtimeSets[nm].digest;
			}

			/* Idempotent no-op when all target digests match active runtime AND not recovering from protected/old_running! */
			if (dirtyStatic.length === 0 && !whiteDomChanged && !blackDomChanged && !rawChanged &&
				state.runtimeState === 'loaded' && state.epoch.loadedRevision === state.epoch.savedRevision &&
				Object.keys(state.runtimeSets._backupSets || {}).length === 0) {
				var noopRes = redactTree({
					ok: true,
					idempotent: true,
					noOp: true,
					state: 'loaded',
					savedRevision: state.epoch.savedRevision,
					loadedRevision: state.epoch.loadedRevision,
					resourceDigest: targetPlan.resourceDigest,
					swappedSets: [],
					swapsExecuted: 0,
					writes: 0,
					tempSetsRemaining: 0,
					unauthorizedDirectExits: state.stats.unauthorizedDirectExits,
					dnsLearnedPreserved: true,
					shuntSetsPreserved: true
				}, state.secrets);
				state.lastApplyResult = noopRes;
				pushAudit('apply_idempotent_noop', {});
				return noopRes;
			}

			state.stats.simulatedApplies += 1;
			var priorLoadedVerified = state.loadedEvidence.verified === true && state.epoch.loadedRevision !== null;

			/* Snapshot baseline static digests prior to swap for split-brain reconciliation checks */
			var preApplyStaticDigests = {};
			for (i = 0; i < STATIC_SET_NAMES.length; i++) {
				preApplyStaticDigests[STATIC_SET_NAMES[i]] = state.runtimeSets[STATIC_SET_NAMES[i]].digest;
			}
			state.baselineStaticDigests = preApplyStaticDigests;

			/* Concurrent WAN6 recovery callback arriving during apply (e.g. stale epoch vs current epoch) */
			var wan6EventResult = null;
			if (isObj(opts.concurrentWan6)) {
				wan6EventResult = handleWan6RecoveryCallback(opts.concurrentWan6);
			}

			/* Phase 1: Stage temp sets ONLY for dirty static sets (never touch live sets or dynamic *_list*!). */
			var stagedPairs = [];
			for (i = 0; i < dirtyStatic.length; i++) {
				nm = dirtyStatic[i];
				var tmpName = nm + '_tmp';
				state.runtimeSets._tempSets[tmpName] = {
					members: targetPlan.staticSets[nm].members.slice(),
					digest: targetPlan.staticSets[nm].digest
				};
				stagedPairs.push({live: nm, stage: tmpName});
			}

			if (fault === 'prepare_fail' || fault === 'generate_fail' || fault === 'restore_fail') {
				/* Destroy all temp sets cleanly; live sets completely untouched; NEVER fabricate verified: true! */
				state.runtimeSets._tempSets = {};
				state.runtimeState = state.epoch.loadedRevision !== null ? 'old_running' : 'protected';
				state.guardState = state.runtimeState === 'protected' ? 'active' : 'restored';
				state.lastRollback = 'not_needed';
				state.loadedEvidence = {
					verified: priorLoadedVerified && state.runtimeState === 'old_running',
					probeVerified: false,
					loadedRevision: state.epoch.loadedRevision,
					state: state.runtimeState
				};
				var prepFail = redactTree({
					ok: false,
					code: fault === 'generate_fail' ? 'LIST_GENERATE_FAILED' : 'IPSET_STAGE_FAILED',
					state: state.runtimeState,
					guardState: state.guardState,
					rollback: 'not_needed',
					oldPathPreserved: true,
					savedRevision: state.epoch.savedRevision,
					loadedRevision: state.epoch.loadedRevision,
					loadedVerified: state.loadedEvidence.verified === true,
					swappedSets: [],
					swapsExecuted: 0,
					writes: 0,
					tempSetsRemaining: 0,
					unauthorizedDirectExits: state.stats.unauthorizedDirectExits,
					dnsLearnedPreserved: true,
					shuntSetsPreserved: true,
					wan6Event: wan6EventResult,
					draftKept: true
				}, state.secrets);
				state.lastApplyResult = prepFail;
				pushAudit('apply_prepare_failed', {code: prepFail.code});
				return prepFail;
			}

			/* Phase 2: Swap staged static sets sequentially; reverse-rollback on mid-flight failure! */
			var swapped = [];
			var swapError = null;
			for (i = 0; i < stagedPairs.length; i++) {
				var pair = stagedPairs[i];
				if (fault === 'unknown_outcome' || fault === 'disconnect_mid_swap') {
					/* Outcome genuinely unconfirmed — MUST NOT fabricate loaded; block future publish until reconciled! */
					state.runtimeSets._tempSets = {};
					state.runtimeState = 'unknown';
					state.guardState = 'active';
					state.lastRollback = 'unknown';
					state.epoch.loadedRevision = null;
					state.loadedEvidence = {verified: false, probeVerified: false, loadedRevision: null, state: 'unknown'};
					var unkRes = redactTree({
						ok: false,
						code: 'RUNTIME_OUTCOME_UNKNOWN',
						state: 'unknown',
						guardState: 'active',
						rollback: 'unknown',
						requiresReconcile: true,
						publishBlocked: true,
						savedRevision: state.epoch.savedRevision,
						loadedRevision: null,
						loadedVerified: false,
						swappedSets: swapped.map(function(p) { return p.live; }),
						swapsExecuted: swapped.length,
						tempSetsRemaining: 0,
						unauthorizedDirectExits: state.stats.unauthorizedDirectExits,
						dnsLearnedPreserved: true,
						shuntSetsPreserved: true,
						wan6Event: wan6EventResult,
						draftKept: true
					}, state.secrets);
					state.lastApplyResult = unkRes;
					pushAudit('apply_unknown_outcome', {});
					return unkRes;
				}
				if (failTarget && pair.live === failTarget) {
					swapError = {code: 'IPSET_SWAP_FAILED', failedSet: pair.live};
					break;
				}
				if (fault === 'swap_fail_second' && i >= 1) {
					swapError = {code: 'IPSET_SWAP_FAILED', failedSet: pair.live};
					break;
				}
				var oldSet = state.runtimeSets[pair.live];
				var newSet = state.runtimeSets._tempSets[pair.stage];
				state.runtimeSets[pair.live] = {
					members: newSet.members.slice(),
					version: state.epoch.savedRevision + 1,
					digest: newSet.digest
				};
				state.runtimeSets._tempSets[pair.stage] = {
					members: oldSet.members.slice(),
					version: oldSet.version,
					digest: oldSet.digest
				};
				swapped.push(pair);
				state.stats.swapsExecuted += 1;
			}

			if (swapError) {
				var rollbackFailedSets = [];
				for (var rb = swapped.length - 1; rb >= 0; rb--) {
					var rpair = swapped[rb];
					if (fault === 'rollback_fail' || (opts.failRollbackTarget && opts.failRollbackTarget === rpair.live)) {
						/* Fail-Closed: preserve old copy safely in _backupSets (outside _tempSets) and activate guard! */
						state.runtimeSets._backupSets[rpair.stage + '_bak1'] = deepClone(state.runtimeSets._tempSets[rpair.stage]);
						rollbackFailedSets.push(rpair.live);
					} else {
						var prevCopy = state.runtimeSets._tempSets[rpair.stage];
						state.runtimeSets[rpair.live] = {
							members: prevCopy.members.slice(),
							version: prevCopy.version,
							digest: prevCopy.digest
						};
						state.stats.rollbacksExecuted += 1;
					}
				}
				/* Destroy all temporary sets after rollback/backup! */
				state.runtimeSets._tempSets = {};

				var rbOk = rollbackFailedSets.length === 0;
				if (rbOk) {
					state.runtimeState = 'old_running';
					state.guardState = 'restored';
					state.lastRollback = 'restored';
					state.loadedEvidence = {
						verified: priorLoadedVerified && state.epoch.loadedRevision !== null,
						probeVerified: false,
						loadedRevision: state.epoch.loadedRevision,
						state: 'old_running'
					};
				} else {
					state.runtimeState = 'protected';
					state.guardState = 'active';
					state.lastRollback = 'failed';
					state.epoch.loadedRevision = null;
					state.loadedEvidence = {
						verified: false,
						probeVerified: false,
						loadedRevision: null,
						state: 'protected'
					};
				}
				var swapFailRes = redactTree({
					ok: false,
					code: swapError.code,
					failedSet: swapError.failedSet,
					state: state.runtimeState,
					guardState: state.guardState,
					rollback: state.lastRollback,
					rollbackFailedSets: rollbackFailedSets,
					oldPathPreserved: rbOk,
					savedRevision: state.epoch.savedRevision,
					loadedRevision: state.epoch.loadedRevision,
					loadedVerified: state.loadedEvidence.verified === true,
					swappedBeforeFailure: swapped.map(function(p) { return p.live; }),
					tempSetsRemaining: Object.keys(state.runtimeSets._tempSets).length,
					backupSetsRetained: Object.keys(state.runtimeSets._backupSets),
					unauthorizedDirectExits: state.stats.unauthorizedDirectExits,
					dnsLearnedPreserved: verifyDigestsUnchanged(state.runtimeSets, dynamicBefore, DYNAMIC_SET_NAMES),
					shuntSetsPreserved: verifyDigestsUnchanged(state.runtimeSets, shuntBefore, SHUNT_SET_NAMES),
					wan6Event: wan6EventResult,
					draftKept: true
				}, state.secrets);
				state.lastApplyResult = swapFailRes;
				pushAudit('apply_swap_failed', {failedSet: swapError.failedSet, state: state.runtimeState});
				return swapFailRes;
			}

			/* All static swaps succeeded — destroy all temp sets and owned backups! */
			state.runtimeSets._tempSets = {};
			state.runtimeSets._backupSets = {};

			/* Only reset dynamic white_list* under Fail-Closed if white domain file digest changed (NEVER on static IP edit!). */
			var dynamicWhiteReset = false;
			if (whiteDomChanged && opts.failClosedResetWhiteOnDomainChange !== false) {
				state.runtimeSets.white_list = {members: [], version: state.epoch.savedRevision + 1, digest: sha256Hex('')};
				state.runtimeSets.white_list6 = {members: [], version: state.epoch.savedRevision + 1, digest: sha256Hex('')};
				dynamicWhiteReset = true;
			}
			state.runtimeSets._whiteDomainDigest = targetPlan.domainFiles['/tmp/white_list.txt'].digest;
			state.runtimeSets._blackDomainDigest = targetPlan.domainFiles['/tmp/black_list.txt'].digest;

			/* Commit savedLists & advance revision */
			for (i = 0; i < LIST_KEYS.length; i++) {
				state.savedLists[LIST_KEYS[i]] = state.draftLists[LIST_KEYS[i]];
				syncDraftSessionField(LIST_KEYS[i]);
			}
			state.savedDecodeErrors = {};
			state.draftDecodeErrors = {};
			for (i = 0; i < STATIC_SET_NAMES.length; i++) {
				state.baselineStaticDigests[STATIC_SET_NAMES[i]] = state.runtimeSets[STATIC_SET_NAMES[i]].digest;
			}
			state.epoch.savedRevision += 1;
			state.epoch.runEpoch += 1;
			state.epoch.resourceDigest = targetPlan.resourceDigest;

			var dnsReadbackVerified = opts.verifyRuntime !== false;
			if (dnsReadbackVerified) {
				state.epoch.loadedRevision = state.epoch.savedRevision;
				state.runtimeState = 'loaded';
				state.guardState = 'none';
				state.lastRollback = 'not_needed';
				state.loadedEvidence = {
					verified: true,
					probeVerified: opts.probeVerified === true,
					loadedRevision: state.epoch.loadedRevision,
					resourceDigest: targetPlan.resourceDigest,
					dnsPlan: state.dnsPlan,
					state: 'loaded'
				};
			} else {
				state.runtimeState = 'saved_only';
				state.guardState = 'none';
				state.loadedEvidence = {
					verified: false,
					probeVerified: false,
					loadedRevision: state.epoch.loadedRevision,
					state: 'saved_only'
				};
			}

			var dnsDynamicBlackPreserved =
				state.runtimeSets.black_list.digest === dynamicBefore.black_list &&
				state.runtimeSets.black_list6.digest === dynamicBefore.black_list6;
			var dnsDynamicAllPreserved = dynamicWhiteReset
				? dnsDynamicBlackPreserved
				: verifyDigestsUnchanged(state.runtimeSets, dynamicBefore, DYNAMIC_SET_NAMES);

			var okRes = redactTree({
				ok: true,
				idempotent: false,
				noOp: false,
				state: state.runtimeState,
				guardState: state.guardState,
				savedRevision: state.epoch.savedRevision,
				loadedRevision: state.epoch.loadedRevision,
				loadedVerified: state.loadedEvidence.verified === true,
				resourceDigest: targetPlan.resourceDigest,
				swappedSets: swapped.map(function(p) { return p.live; }),
				swapsExecuted: swapped.length,
				dynamicWhiteReset: dynamicWhiteReset,
				tempSetsRemaining: Object.keys(state.runtimeSets._tempSets).length,
				backupSetsRetained: Object.keys(state.runtimeSets._backupSets),
				unauthorizedDirectExits: state.stats.unauthorizedDirectExits,
				dnsLearnedPreserved: dnsDynamicAllPreserved,
				blackList6Preserved: state.runtimeSets.black_list6.digest === dynamicBefore.black_list6,
				shuntSetsPreserved: verifyDigestsUnchanged(state.runtimeSets, shuntBefore, SHUNT_SET_NAMES),
				wan6Event: wan6EventResult,
				dnsVerification: verifyDnsResolutionPath({
					dnsPlan: state.dnsPlan,
					probeVerified: opts.probeVerified === true
				})
			}, state.secrets);
			state.lastApplyResult = okRes;
			pushAudit('apply_completed', {swappedSets: okRes.swappedSets, state: state.runtimeState});
			return okRes;
		}

		function verifyDigestsUnchanged(rsets, beforeMap, names) {
			for (var i = 0; i < names.length; i++) {
				var nm = names[i];
				if (rsets[nm].digest !== beforeMap[nm]) return false;
			}
			return true;
		}

		function handleWan6RecoveryCallback(cbOpts) {
			cbOpts = isObj(cbOpts) ? cbOpts : {};
			var cbEpoch = typeof cbOpts.callbackWanEpoch === 'number' ? cbOpts.callbackWanEpoch : state.epoch.wanEpoch;
			var currentWanEpoch = typeof cbOpts.currentWanEpoch === 'number' ? cbOpts.currentWanEpoch : state.epoch.wanEpoch;
			if (currentWanEpoch > state.epoch.wanEpoch) {
				state.epoch.wanEpoch = currentWanEpoch;
			}
			if (cbEpoch < state.epoch.wanEpoch) {
				state.stats.staleWan6CallbacksDiscarded += 1;
				pushAudit('wan6_stale_callback_discarded', {callbackWanEpoch: cbEpoch, currentWanEpoch: state.epoch.wanEpoch});
				return {
					ok: true,
					discarded: true,
					reason: 'STALE_WAN_EPOCH',
					callbackWanEpoch: cbEpoch,
					currentWanEpoch: state.epoch.wanEpoch,
					tempSetsRemaining: Object.keys(state.runtimeSets._tempSets || {}).length,
					unauthorizedDirectExits: state.stats.unauthorizedDirectExits,
					ipv4Touched: false,
					dnsLearnedPreserved: true
				};
			}
			if (cbEpoch > state.epoch.wanEpoch) {
				state.epoch.wanEpoch = cbEpoch;
			}
			pushAudit('wan6_recovery_observed', {wanEpoch: state.epoch.wanEpoch, ready: cbOpts.ready !== false});
			return {
				ok: true,
				discarded: false,
				wanEpoch: state.epoch.wanEpoch,
				wan6Ready: cbOpts.ready !== false,
				tempSetsRemaining: Object.keys(state.runtimeSets._tempSets || {}).length,
				unauthorizedDirectExits: state.stats.unauthorizedDirectExits,
				ipv4Touched: false,
				dnsLearnedPreserved: true
			};
		}

		function reconcileRuntime(observed) {
			state.stats.reconciles += 1;
			var obsSets = isObj(observed)
				? (isObj(observed.staticSets) ? observed.staticSets : (isObj(observed.sets) ? observed.sets : null))
				: null;
			var i, nm;
			var hasCompleteObserved = isObj(obsSets);
			if (hasCompleteObserved) {
				for (i = 0; i < STATIC_SET_NAMES.length; i++) {
					if (!Array.isArray(obsSets[STATIC_SET_NAMES[i]])) {
						hasCompleteObserved = false;
						break;
					}
				}
			}

			/* Fail closed when observed kernel set evidence is missing or incomplete! */
			if (!hasCompleteObserved) {
				state.loadedEvidence = {
					verified: false,
					probeVerified: false,
					loadedRevision: null,
					state: state.runtimeState
				};
				pushAudit('reconcile_missing_evidence', {state: state.runtimeState});
				return redactTree({
					ok: false,
					reconciled: false,
					code: 'OBSERVED_SETS_REQUIRED',
					state: state.runtimeState,
					guardState: state.guardState,
					savedRevision: state.epoch.savedRevision,
					loadedRevision: null,
					loadedVerified: false,
					tempSetsRemaining: Object.keys(state.runtimeSets._tempSets || {}).length,
					backupSetsRetained: Object.keys(state.runtimeSets._backupSets || {}),
					publishUnblocked: false
				}, state.secrets);
			}

			for (i = 0; i < STATIC_SET_NAMES.length; i++) {
				nm = STATIC_SET_NAMES[i];
				var mems = uniqueSorted(obsSets[nm]);
				state.runtimeSets[nm] = {
					members: mems,
					version: observed.loadedRevision !== undefined ? observed.loadedRevision : state.epoch.savedRevision,
					digest: sha256Hex(mems.join('\n'))
				};
			}

			var savedVal = validate('live', {view: 'saved'});
			var savedPlan = getTargetPlan(savedVal);
			var allMatchSaved = true;
			var allMatchOld = true;
			for (i = 0; i < STATIC_SET_NAMES.length; i++) {
				nm = STATIC_SET_NAMES[i];
				if (state.runtimeSets[nm].digest !== savedPlan.staticSets[nm].digest) {
					allMatchSaved = false;
				}
				if (!state.baselineStaticDigests || state.runtimeSets[nm].digest !== state.baselineStaticDigests[nm]) {
					allMatchOld = false;
				}
			}

			/* Split-brain / half-new state (e.g. rollback_fail left mixed static sets) -> stay Fail-Closed protected! */
			if (!allMatchSaved && !allMatchOld) {
				state.runtimeState = 'protected';
				state.guardState = 'protected';
				state.lastRollback = 'failed';
				state.epoch.loadedRevision = null;
				state.loadedEvidence = {
					verified: false,
					probeVerified: false,
					loadedRevision: null,
					state: 'protected'
				};
				pushAudit('reconcile_split_brain', {backupCount: Object.keys(state.runtimeSets._backupSets || {}).length});
				return redactTree({
					ok: false,
					reconciled: false,
					code: 'RECONCILE_SPLIT_BRAIN',
					splitBrain: true,
					allMatchSaved: false,
					allMatchOld: false,
					state: 'protected',
					guardState: 'protected',
					savedRevision: state.epoch.savedRevision,
					loadedRevision: null,
					loadedVerified: false,
					tempSetsRemaining: Object.keys(state.runtimeSets._tempSets || {}).length,
					backupSetsRetained: Object.keys(state.runtimeSets._backupSets || {}),
					publishUnblocked: false
				}, state.secrets);
			}

			state.runtimeSets._tempSets = {};
			state.runtimeSets._backupSets = {};
			for (i = 0; i < STATIC_SET_NAMES.length; i++) {
				state.baselineStaticDigests[STATIC_SET_NAMES[i]] = state.runtimeSets[STATIC_SET_NAMES[i]].digest;
			}
			var nextLoadedRev = observed.loadedRevision !== undefined
				? observed.loadedRevision
				: (allMatchSaved ? state.epoch.savedRevision : Math.max(0, state.epoch.savedRevision - 1));
			state.epoch.loadedRevision = nextLoadedRev;
			state.runtimeState = allMatchSaved ? 'loaded' : 'old_running';
			state.guardState = 'none';
			state.lastRollback = allMatchSaved ? 'not_needed' : 'restored';
			state.loadedEvidence = {
				verified: true,
				probeVerified: observed.probeVerified === true,
				loadedRevision: nextLoadedRev,
				state: state.runtimeState
			};
			pushAudit('reconcile_runtime', {allMatchSaved: allMatchSaved, allMatchOld: allMatchOld, loadedRevision: nextLoadedRev});
			return redactTree({
				ok: true,
				reconciled: true,
				allMatchSaved: allMatchSaved,
				allMatchOld: allMatchOld,
				state: state.runtimeState,
				guardState: state.guardState,
				savedRevision: state.epoch.savedRevision,
				loadedRevision: state.epoch.loadedRevision,
				loadedVerified: true,
				tempSetsRemaining: 0,
				backupSetsRetained: [],
				publishUnblocked: true
			}, state.secrets);
		}

		function domainMatchesList(domain, members) {
			if (!domain || !Array.isArray(members)) return false;
			for (var i = 0; i < members.length; i++) {
				var entry = members[i];
				if (domain === entry) return true;
				if (domain.length > entry.length && domain.slice(-(entry.length + 1)) === '.' + entry) return true;
			}
			return false;
		}

		function verifyDnsResolutionPath(domainOrOpts, maybeOpts) {
			var opts;
			if (typeof domainOrOpts === 'string') {
				opts = mergeObj(isObj(maybeOpts) ? maybeOpts : {}, {domain: domainOrOpts});
			} else {
				opts = isObj(domainOrOpts) ? domainOrOpts : {};
			}
			var plan = strVal(opts.dnsPlan || state.dnsPlan, '1') === '2' ? '2' : '1';
			var val = validate('preview', {view: 'draft'});
			var precedence = resolveEffectivePrecedence({
				mode: state.mode,
				ingressMode: state.ingressMode,
				dnsPlan: plan,
				loadedEvidence: state.loadedEvidence
			});
			var domain = lowerStr(trimStr(opts.domain || ''));
			var inWhite = domainMatchesList(domain, val.byList.ss_wan_white_domain.members);
			var inBlack = domainMatchesList(domain, val.byList.ss_wan_black_domain.members);
			var runtimeVerified = state.runtimeState !== 'unknown' && state.loadedEvidence.verified === true;
			var evidence;
			if (state.runtimeState === 'unknown') {
				evidence = 'unknown';
			} else if (runtimeVerified) {
				evidence = opts.probeVerified === true ? 'probe' : 'loaded';
			} else {
				evidence = 'predicted';
			}
			var resolverChain = plan === '2'
				? 'SmartDNS domain-set (white_list -> china / black_list -> overseas)'
				: 'ChinaDNS-NG group-dnl (/tmp/white_list.txt -> white_list* / /tmp/black_list.txt -> black_list*)';
			var forwardingAction = 'default';
			if (inWhite && inBlack) {
				forwardingAction = precedence.winner === 'direct' ? 'direct' : 'proxy';
			} else if (inBlack) {
				forwardingAction = 'proxy';
			} else if (inWhite) {
				forwardingAction = 'direct';
			}
			return redactTree({
				dnsPlan: plan,
				dnsPlanLabel: DNS_PLAN_LABELS[plan],
				resolverChain: resolverChain,
				domain: domain || null,
				matchedDirectDomain: inWhite,
				matchedProxyDomain: inBlack,
				forwardingAction: forwardingAction,
				evidence: evidence,
				loadedVerified: evidence === 'loaded' || evidence === 'probe',
				unauthorizedDirectExits: state.stats.unauthorizedDirectExits
			}, state.secrets);
		}

		function getRuntimeSetsSnapshot() {
			var out = {staticSets: {}, dynamicSets: {}, shuntSets: {}, tempSets: {}, backupSets: {}};
			var i, nm;
			for (i = 0; i < STATIC_SET_NAMES.length; i++) {
				nm = STATIC_SET_NAMES[i];
				out.staticSets[nm] = deepClone(state.runtimeSets[nm]);
			}
			for (i = 0; i < DYNAMIC_SET_NAMES.length; i++) {
				nm = DYNAMIC_SET_NAMES[i];
				out.dynamicSets[nm] = deepClone(state.runtimeSets[nm]);
			}
			for (i = 0; i < SHUNT_SET_NAMES.length; i++) {
				nm = SHUNT_SET_NAMES[i];
				out.shuntSets[nm] = deepClone(state.runtimeSets[nm]);
			}
			out.tempSets = deepClone(state.runtimeSets._tempSets || {});
			out.backupSets = deepClone(state.runtimeSets._backupSets || {});
			out.tempSetsRemaining = Object.keys(out.tempSets).length;
			return out;
		}

		function getViewModel() {
			var pc = precheck({stage: 'live'});
			var listsVm = {};
			var conflictsByList = {
				ss_wan_white_ip: 0,
				ss_wan_white_domain: 0,
				ss_wan_black_ip: 0,
				ss_wan_black_domain: 0
			};
			for (var ci = 0; ci < pc.conflicts.length; ci++) {
				var cf = pc.conflicts[ci];
				conflictsByList[cf.direct.listKey] += 1;
				conflictsByList[cf.proxy.listKey] += 1;
			}
			for (var i = 0; i < LIST_KEYS.length; i++) {
				var k = LIST_KEYS[i];
				var meta = LIST_META[k];
				var lv = pc.validation.byList[k];
				var df = pc.listDiffs.byList[k];
				listsVm[k] = {
					key: k,
					group: meta.group,
					groupTitle: meta.groupTitle,
					kind: meta.kind,
					title: meta.title,
					legacyLabel: meta.legacyLabel,
					description: meta.description,
					placeholder: meta.placeholder,
					rawText: state.draftLists[k],
					savedRawText: state.savedLists[k],
					dirty: state.draftLists[k] !== state.savedLists[k],
					counts: deepClone(lv.counts),
					conflictCount: conflictsByList[k],
					ok: lv.ok,
					errors: deepClone(lv.errors),
					duplicates: deepClone(lv.duplicates),
					diff: deepClone(df)
				};
			}

			var vm = {
				route: 'wan',
				pageId: 'wblist',
				edition: state.edition,
				schema: state.schema,
				mode: state.mode,
				modeLabel: MODE_LABELS[state.mode] || ('模式 ' + state.mode),
				ingressMode: state.ingressMode,
				dnsPlan: state.dnsPlan,
				dnsPlanLabel: DNS_PLAN_LABELS[state.dnsPlan],
				syntaxGuide: deepClone(DOMAIN_SYNTAX_GUIDE),
				lists: listsVm,
				precheck: pc,
				navigationLinks: {
					devices: buildNavigationTarget('devices', {field: 'ss_wan_black_ip', focus: 'ingress'}),
					dig: buildNavigationTarget('dig', {field: 'ss_wan_black_domain', focus: 'dns'}),
					diag: buildNavigationTarget('diag', {field: 'ss_wan_black_ip', focus: 'path'})
				},
				highlightedTarget: deepClone(state.highlightedTarget),
				notice: state.lastNotice,
				lastPreview: deepClone(state.lastPreview),
				lastApplyResult: deepClone(state.lastApplyResult),
				hiddenPreservedCount: Object.keys(state.hiddenPreservedKv).length,
				unrelatedDraftCount: Object.keys(state.unrelatedDrafts).length,
				stats: deepClone(state.stats)
			};
			return redactTree(vm, state.secrets);
		}

		return {
			getLists: function() { return redactTree(deepClone(state.draftLists), state.secrets); },
			getSavedLists: function() { return redactTree(deepClone(state.savedLists), state.secrets); },
			getUnrelatedDrafts: function() { return redactTree(deepClone(state.unrelatedDrafts), state.secrets); },
			getHiddenPreservedKv: function() { return deepClone(state.hiddenPreservedKv); },
			getSanitizedKv: function() { return sanitizeKvForWblist(state.kv, state.secrets); },
			getEpoch: function() { return deepClone(state.epoch); },
			getRuntimeSetsSnapshot: getRuntimeSetsSnapshot,
			getStats: function() { return deepClone(state.stats); },
			getAuditLog: function() { return deepClone(state.auditLog); },
			setListText: setListText,
			clearList: clearList,
			cancelList: cancelList,
			cancelDraft: cancelDraft,
			setModeContext: setModeContext,
			setHighlightedTarget: function(t) {
				state.highlightedTarget = t ? redactTree(deepClone(t), state.secrets) : null;
				return deepClone(state.highlightedTarget);
			},
			validate: validate,
			validateSubmit: function(payload, opts) {
				var o = isObj(opts) ? opts : {};
				var p = payload !== undefined ? payload : (o.view === 'saved' ? state.savedLists : state.draftLists);
				var baseOpts = {secrets: state.secrets};
				if (payload === undefined) {
					baseOpts.decodeErrors = o.view === 'saved' ? state.savedDecodeErrors : state.draftDecodeErrors;
				}
				return redactTree(validateSubmitPayload(p, mergeObj(baseOpts, o)), state.secrets);
			},
			compileRoutes: compileRoutes,
			traceRoute: traceRoute,
			precheck: precheck,
			previewChanges: previewChanges,
			applySimulated: applySimulated,
			handleWan6RecoveryCallback: handleWan6RecoveryCallback,
			reconcileRuntime: reconcileRuntime,
			verifyDnsResolutionPath: verifyDnsResolutionPath,
			getViewModel: getViewModel
		};
	}

	/* ========== Pure DOM Mounting (Zero innerHTML, Persistent Textareas for Focus/Caret/IME) ========== */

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
		var btn = mkEl(doc, 'button', className || 'fss4-wb-btn', label);
		btn.type = 'button';
		if (isObj(attrs)) {
			var ks = Object.keys(attrs);
			for (var i = 0; i < ks.length; i++) btn.setAttribute(ks[i], String(attrs[ks[i]]));
		}
		if (typeof onClick === 'function') {
			btn.addEventListener('click', onClick, false);
			btn.addEventListener('keydown', function(ev) {
				var key = ev && (ev.key || ev.code);
				if (key === 'Enter' || key === ' ' || key === 'Spacebar') {
					if (typeof ev.preventDefault === 'function') ev.preventDefault();
					onClick(ev);
				}
			}, false);
		}
		return btn;
	}

	function mountWblist(container, opts) {
		opts = isObj(opts) ? opts : {};
		var doc = opts.document || (container && container.ownerDocument) || (typeof document !== 'undefined' ? document : null);
		if (!container || !doc) throw new Error('mountWblist requires container and document');
		var manager = opts.manager || createWblistManager(opts.managerOptions || {});
		var onNavigate = typeof opts.onNavigate === 'function' ? opts.onNavigate : null;
		mountSeq += 1;
		var prefix = 'fss4-wb-m' + mountSeq + '-';

		var textareas = {};
		var cardEls = {};
		var countPills = {};
		var listErrSlots = {};
		var composingMap = {};
		var summaryHeaderEl = null;
		var noticeEl = null;
		var errorPanelEl = null;
		var conflictPanelEl = null;
		var broadPanelEl = null;
		var ownershipPanelEl = null;
		var previewPanelEl = null;
		var rootViewEl = null;

		function jumpToLine(listKey, lineNumber) {
			var ta = textareas[listKey];
			if (!ta) return false;
			var off = computeLineOffsets(ta.value, lineNumber);
			if (typeof ta.focus === 'function') ta.focus();
			if (typeof ta.setSelectionRange === 'function') {
				ta.setSelectionRange(off.start, off.end);
			}
			ta.selectionStart = off.start;
			ta.selectionEnd = off.end;
			manager.setHighlightedTarget({listKey: listKey, lineNumber: off.lineNumber, start: off.start, end: off.end});
			for (var i = 0; i < LIST_KEYS.length; i++) {
				var k = LIST_KEYS[i];
				if (cardEls[k]) {
					cardEls[k].className = k === listKey ? 'fss4-wb-card is-error-focus' : 'fss4-wb-card';
				}
			}
			return true;
		}

		function updateLivePanels(syncTextareaValues) {
			var vm = manager.getViewModel();
			var pc = vm.precheck;
			var i, k, lv, ov;

			if (syncTextareaValues) {
				for (i = 0; i < LIST_KEYS.length; i++) {
					k = LIST_KEYS[i];
					if (textareas[k] && !composingMap[k] && textareas[k].value !== vm.lists[k].rawText) {
						textareas[k].value = vm.lists[k].rawText;
					}
				}
			}

			/* Header / Mode / #108 Compile Summary */
			if (summaryHeaderEl) {
				clearChildren(summaryHeaderEl);
				summaryHeaderEl.appendChild(mkEl(doc, 'span', 'fss4-wb-pill', '模式：' + vm.modeLabel));
				summaryHeaderEl.appendChild(mkEl(doc, 'span', 'fss4-wb-pill', 'DNS：' + vm.dnsPlanLabel));
				summaryHeaderEl.appendChild(mkEl(doc, 'span', 'fss4-wb-pill', '优先级：' + pc.precedence.winnerLabel));
				summaryHeaderEl.appendChild(mkEl(doc, 'span', 'fss4-wb-pill', '证据：' + pc.precedence.evidenceLevel + (pc.precedence.loadedVerified ? '（已核实）' : '（未加载核实）')));
				summaryHeaderEl.appendChild(mkEl(doc, 'span', 'fss4-wb-pill', '表号：' + (pc.routesCompile.tableId || '未编译') + ' · 来源：' + pc.routesCompile.source));
				summaryHeaderEl.appendChild(mkEl(doc, 'span', 'fss4-wb-pill', '摘要：' + String(pc.targetPlan.resourceDigest || '').slice(0, 12)));
				summaryHeaderEl.appendChild(mkEl(doc, 'span', 'fss4-wb-pill', '保存版 ' + pc.runtime.savedRevision + ' / 已加载版 ' + (pc.runtime.loadedRevision === null ? '未知' : pc.runtime.loadedRevision)));
			}

			if (noticeEl) {
				if (vm.notice) {
					noticeEl.textContent = vm.notice;
					noticeEl.style.display = 'block';
				} else {
					noticeEl.textContent = '';
					noticeEl.style.display = 'none';
				}
			}

			/* Per-list counts & inline errors (NEVER touches textarea node!) */
			for (i = 0; i < LIST_KEYS.length; i++) {
				k = LIST_KEYS[i];
				lv = vm.lists[k];
				var c = lv.counts;
				if (countPills[k]) {
					clearChildren(countPills[k]);
					var validText = lv.kind === 'ip'
						? ('有效 ' + c.uniqueEntries + '（IPv4:' + c.ipv4Count + ' / IPv6:' + c.ipv6Count + '）')
						: ('有效 ' + c.uniqueEntries);
					countPills[k].appendChild(mkEl(doc, 'span', 'fss4-wb-pill', '行数 ' + c.totalLines));
					countPills[k].appendChild(mkEl(doc, 'span', 'fss4-wb-pill', validText));
					countPills[k].appendChild(mkEl(doc, 'span', 'fss4-wb-pill', '空行 ' + c.blankLines));
					countPills[k].appendChild(mkEl(doc, 'span', 'fss4-wb-pill', '注释 ' + c.commentLines));
					countPills[k].appendChild(mkEl(doc, 'span', 'fss4-wb-pill', '重复 ' + c.duplicateEntries));
					countPills[k].appendChild(mkEl(doc, 'span', c.invalidEntries > 0 ? 'fss4-wb-pill fss4-wb-pill-err' : 'fss4-wb-pill', '非法 ' + c.invalidEntries));
					countPills[k].appendChild(mkEl(doc, 'span', lv.conflictCount > 0 ? 'fss4-wb-pill fss4-wb-pill-warn' : 'fss4-wb-pill', '跨名单冲突 ' + lv.conflictCount));
				}
				if (listErrSlots[k]) {
					clearChildren(listErrSlots[k]);
					for (var ei = 0; ei < lv.errors.length; ei++) {
						(function(errItem) {
							var row = mkEl(doc, 'div', 'fss4-wb-err-item');
							row.setAttribute('data-fss4-wb-error-code', errItem.code);
							row.appendChild(mkEl(doc, 'span', 'fss4-wb-err-text', errItem.message));
							row.appendChild(mkBtn(doc, '键盘返回第 ' + errItem.lineNumber + ' 行', 'fss4-wb-btn fss4-wb-btn-sm', function() {
								jumpToLine(errItem.listKey, errItem.lineNumber);
							}, {
								'data-fss4-wb-action': 'jump-line',
								'data-fss4-wb-list': errItem.listKey,
								'data-fss4-wb-line': String(errItem.lineNumber)
							}));
							listErrSlots[k].appendChild(row);
						}(lv.errors[ei]));
					}
				}
			}

			/* Global format errors summary panel */
			if (errorPanelEl) {
				clearChildren(errorPanelEl);
				if (pc.validation.errorCount > 0) {
					errorPanelEl.style.display = 'block';
					errorPanelEl.appendChild(mkEl(doc, 'div', 'fss4-wb-alert-title',
						'格式校验未通过（共 ' + pc.validation.errorCount + ' 处非法输入，已禁止应用；原文与其余清单完整保留）'));
					var firstErr = pc.validation.firstError;
					if (firstErr) {
						errorPanelEl.appendChild(mkBtn(doc, '定位首个错误行（' + firstErr.label + ' 第 ' + firstErr.lineNumber + ' 行）', 'fss4-wb-btn fss4-wb-btn-primary', function() {
							jumpToLine(firstErr.listKey, firstErr.lineNumber);
						}, {
							'data-fss4-wb-action': 'jump-first-error',
							'data-fss4-wb-list': firstErr.listKey,
							'data-fss4-wb-line': String(firstErr.lineNumber)
						}));
					}
				} else if (pc.runtime.state === 'unknown') {
					errorPanelEl.style.display = 'block';
					errorPanelEl.appendChild(mkEl(doc, 'div', 'fss4-wb-alert-title',
						'运行状态未知（UNKNOWN_RECONCILE_REQUIRED）：已阻止继续发布，请先对账后再预览或重试。'));
				} else {
					errorPanelEl.style.display = 'none';
				}
			}

			/* Exact Cross-List Conflicts Panel (STRICTLY separate from format errors!) */
			if (conflictPanelEl) {
				clearChildren(conflictPanelEl);
				conflictPanelEl.appendChild(mkEl(doc, 'h4', 'fss4-wb-subtitle',
					'跨名单精确冲突定位（LIST_CONFLICT · 与格式错误分离，共 ' + pc.conflicts.length + ' 项）'));
				if (pc.conflicts.length === 0) {
					conflictPanelEl.appendChild(mkEl(doc, 'div', 'fss4-wb-muted', '当前直连与强制代理名单之间无精确重复条目。'));
				} else {
					for (i = 0; i < pc.conflicts.length; i++) {
						(function(item) {
							var box = mkEl(doc, 'div', 'fss4-wb-conflict-item');
							box.setAttribute('data-fss4-wb-conflict-id', item.id);
							box.appendChild(mkEl(doc, 'div', 'fss4-wb-line', item.message));
							var actions = mkEl(doc, 'div', 'fss4-wb-actions');
							actions.appendChild(mkBtn(doc, '定位优先直连 第 ' + item.direct.lineNumber + ' 行', 'fss4-wb-btn fss4-wb-btn-sm', function() {
								jumpToLine(item.direct.listKey, item.direct.lineNumber);
							}, {
								'data-fss4-wb-action': 'jump-conflict-direct',
								'data-fss4-wb-list': item.direct.listKey,
								'data-fss4-wb-line': String(item.direct.lineNumber)
							}));
							actions.appendChild(mkBtn(doc, '定位强制代理 第 ' + item.proxy.lineNumber + ' 行', 'fss4-wb-btn fss4-wb-btn-sm', function() {
								jumpToLine(item.proxy.listKey, item.proxy.lineNumber);
							}, {
								'data-fss4-wb-action': 'jump-conflict-proxy',
								'data-fss4-wb-list': item.proxy.listKey,
								'data-fss4-wb-line': String(item.proxy.lineNumber)
							}));
							box.appendChild(actions);
							conflictPanelEl.appendChild(box);
						}(pc.conflicts[i]));
					}
				}
			}

			/* Broad Coverage / Potential Overlap Panel */
			if (broadPanelEl) {
				clearChildren(broadPanelEl);
				broadPanelEl.appendChild(mkEl(doc, 'h4', 'fss4-wb-subtitle',
					'宽网段 / 父域名潜在覆盖提示（potential_overlap · 非格式错误，共 ' + pc.broadOverlaps.length + ' 项）'));
				broadPanelEl.appendChild(mkEl(doc, 'div', 'fss4-wb-muted',
					pc.precedence.explanation + ' ' + pc.precedence.evidenceNote));
				if (pc.broadOverlaps.length === 0) {
					broadPanelEl.appendChild(mkEl(doc, 'div', 'fss4-wb-muted', '当前未发现跨名单宽网段或父域名覆盖。'));
				} else {
					for (i = 0; i < pc.broadOverlaps.length; i++) {
						ov = pc.broadOverlaps[i];
						var oBox = mkEl(doc, 'div', 'fss4-wb-overlap-item');
						oBox.setAttribute('data-fss4-wb-overlap-id', ov.id);
						oBox.appendChild(mkEl(doc, 'div', 'fss4-wb-line', ov.message));
						broadPanelEl.appendChild(oBox);
					}
				}
			}

			/* Set Ownership & Digest Diff Panel */
			if (ownershipPanelEl) {
				clearChildren(ownershipPanelEl);
				ownershipPanelEl.appendChild(mkEl(doc, 'h4', 'fss4-wb-subtitle',
					'集合所有者、摘要与更新方式（静态 / DNS 动态学习 / 分流派生分离）'));
				ownershipPanelEl.appendChild(mkEl(doc, 'div', 'fss4-wb-muted',
					'仅列本次清单增删（+' + pc.listDiffs.totalAdded + ' / -' + pc.listDiffs.totalRemoved + '）。静态集合修改绝不清空 DNS 动态学习集合（black_list* / white_list*）或分流派生集合。'));
				for (i = 0; i < pc.setOwnership.rows.length; i++) {
					var sr = pc.setOwnership.rows[i];
					var sRow = mkEl(doc, 'div', sr.dirty ? 'fss4-wb-set-row is-dirty' : 'fss4-wb-set-row');
					sRow.setAttribute('data-fss4-wb-set', sr.name);
					sRow.setAttribute('data-fss4-wb-owner', sr.owner);
					sRow.textContent = sr.name + ' [' + sr.ownerLabel + '] · 方式：' + sr.updateMode +
						' · 条数：' + sr.currentCount + ' -> ' + sr.targetCount +
						' · 摘要：' + sr.currentDigest.slice(0, 8) + ' -> ' + sr.targetDigest.slice(0, 8) +
						(sr.sameCountDifferentDigest ? '（同条数异摘要，需原子交换）' : (sr.dirty ? '（待原子交换）' : '（保持不变）'));
					ownershipPanelEl.appendChild(sRow);
				}
			}

			/* Preview Diff Panel */
			if (previewPanelEl) {
				clearChildren(previewPanelEl);
				if (vm.lastPreview) {
					previewPanelEl.style.display = 'block';
					previewPanelEl.appendChild(mkEl(doc, 'h4', 'fss4-wb-subtitle',
						'本次预览结果（零 DBus 写入 · ' + (vm.lastPreview.canApply ? '可进入统一确认' : '已阻断') + '）'));
					previewPanelEl.appendChild(mkEl(doc, 'div', 'fss4-wb-muted',
						'目标摘要：' + String(vm.lastPreview.targetResourceDigest || '').slice(0, 12) +
						' · 变更清单：' + (vm.lastPreview.listDiffs.changedLists.length ? vm.lastPreview.listDiffs.changedLists.join(', ') : '无')));
				} else {
					previewPanelEl.style.display = 'none';
				}
			}
		}

		function renderShell() {
			clearChildren(container);
			var vm = manager.getViewModel();
			rootViewEl = mkEl(doc, 'div', 'fss4-wb-view');
			rootViewEl.setAttribute('data-fss4-wb-view', 'wan');

			rootViewEl.appendChild(mkEl(doc, 'h3', 'fss4-wb-title', '黑白名单 · 优先直连与强制代理（#wan · 只读/草稿预检）'));

			summaryHeaderEl = mkEl(doc, 'div', 'fss4-wb-summary-bar');
			summaryHeaderEl.setAttribute('data-fss4-wb-section', 'summary');
			rootViewEl.appendChild(summaryHeaderEl);

			/* Cross-page Navigation Shortcuts to #devices (#90), #dig (#103), #diag (#91) */
			var navRow = mkEl(doc, 'div', 'fss4-wb-actions');
			navRow.setAttribute('data-fss4-wb-section', 'nav-shortcuts');
			var navSpecs = [
				{target: 'devices', label: '返回入口概览（#devices）'},
				{target: 'dig', label: '前往 DNS 测试（#dig）'},
				{target: 'diag', label: '前往路径诊断（#diag）'}
			];
			for (var ni = 0; ni < navSpecs.length; ni++) {
				(function(ns) {
					navRow.appendChild(mkBtn(doc, ns.label, 'fss4-wb-btn', function() {
						var curVm = manager.getViewModel();
						var targetHash = curVm.navigationLinks[ns.target];
						if (onNavigate) onNavigate(targetHash, ns.target);
					}, {'data-fss4-wb-nav': ns.target}));
				}(navSpecs[ni]));
			}
			rootViewEl.appendChild(navRow);

			/* Explicit Domain Syntax Guide vs #87 Custom Presets */
			var guideBox = mkEl(doc, 'div', 'fss4-wb-guide');
			guideBox.setAttribute('data-fss4-wb-section', 'syntax-guide');
			guideBox.appendChild(mkEl(doc, 'div', 'fss4-wb-line', '校验与语法说明：地址支持 IPv4/IPv6/CIDR、空白分隔和 # 注释（IPv4 掩码 1–32，IPv6 掩码 1–128）。'));
			guideBox.appendChild(mkEl(doc, 'div', 'fss4-wb-muted', DOMAIN_SYNTAX_GUIDE.wblistDomainRules));
			guideBox.appendChild(mkEl(doc, 'div', 'fss4-wb-muted', DOMAIN_SYNTAX_GUIDE.shuntCustomRules));
			rootViewEl.appendChild(guideBox);

			noticeEl = mkEl(doc, 'div', 'fss4-wb-notice');
			noticeEl.style.display = 'none';
			rootViewEl.appendChild(noticeEl);

			errorPanelEl = mkEl(doc, 'div', 'fss4-wb-alert');
			errorPanelEl.setAttribute('data-fss4-wb-section', 'errors');
			errorPanelEl.style.display = 'none';
			rootViewEl.appendChild(errorPanelEl);

			/* 2 Groups x 2 Lists = 4 Persistent Textareas (NEVER recreated on input -> focus/caret/IME preserved!) */
			var groups = [
				{id: 'direct', title: '优先直连（旧：白名单 · 不走代理）', keys: ['ss_wan_white_ip', 'ss_wan_white_domain']},
				{id: 'proxy', title: '强制代理（旧：黑名单 · 强制走代理）', keys: ['ss_wan_black_ip', 'ss_wan_black_domain']}
			];
			var gridWrap = mkEl(doc, 'div', 'fss4-wb-groups');
			for (var gi = 0; gi < groups.length; gi++) {
				var grp = groups[gi];
				var gSec = mkEl(doc, 'div', 'fss4-wb-group');
				gSec.setAttribute('data-fss4-wb-group', grp.id);
				gSec.appendChild(mkEl(doc, 'h4', 'fss4-wb-subtitle', grp.title));
				for (var ki = 0; ki < grp.keys.length; ki++) {
					(function(listKey) {
						var meta = LIST_META[listKey];
						var card = mkEl(doc, 'div', 'fss4-wb-card');
						card.setAttribute('data-fss4-wb-card', listKey);
						cardEls[listKey] = card;

						var head = mkEl(doc, 'div', 'fss4-wb-card-head');
						var lbl = mkEl(doc, 'label', 'fss4-wb-label', meta.title);
						lbl.setAttribute('for', prefix + listKey);
						head.appendChild(lbl);

						var cardBtns = mkEl(doc, 'div', 'fss4-wb-actions');
						cardBtns.appendChild(mkBtn(doc, '清空本框', 'fss4-wb-btn fss4-wb-btn-sm', function() {
							manager.clearList(listKey);
							if (textareas[listKey]) textareas[listKey].value = '';
							updateLivePanels(false);
						}, {'data-fss4-wb-action': 'clear-list', 'data-fss4-wb-list': listKey}));
						cardBtns.appendChild(mkBtn(doc, '还原本框', 'fss4-wb-btn fss4-wb-btn-sm', function() {
							manager.cancelList(listKey);
							if (textareas[listKey]) textareas[listKey].value = manager.getViewModel().lists[listKey].rawText;
							updateLivePanels(false);
						}, {'data-fss4-wb-action': 'reset-list', 'data-fss4-wb-list': listKey}));
						head.appendChild(cardBtns);
						card.appendChild(head);

						card.appendChild(mkEl(doc, 'div', 'fss4-wb-muted', meta.description));

						var pills = mkEl(doc, 'div', 'fss4-wb-pills');
						pills.setAttribute('data-fss4-wb-counts', listKey);
						countPills[listKey] = pills;
						card.appendChild(pills);

						var ta = mkEl(doc, 'textarea', 'fss4-wb-textarea');
						ta.setAttribute('id', prefix + listKey);
						ta.setAttribute('rows', '6');
						ta.setAttribute('spellcheck', 'false');
						ta.setAttribute('aria-label', meta.title);
						ta.setAttribute('placeholder', meta.placeholder);
						ta.setAttribute('data-fss4-wb-field', listKey);
						ta.value = vm.lists[listKey].rawText;

						ta.addEventListener('compositionstart', function() {
							composingMap[listKey] = true;
						}, false);
						ta.addEventListener('compositionend', function() {
							composingMap[listKey] = false;
							manager.setListText(listKey, ta.value);
							updateLivePanels(false);
						}, false);
						ta.addEventListener('input', function() {
							if (composingMap[listKey]) return;
							manager.setListText(listKey, ta.value);
							updateLivePanels(false);
						}, false);
						ta.addEventListener('keydown', function(ev) {
							if (ev && ev.altKey && (ev.key === 'e' || ev.key === 'E')) {
								var curErr = manager.validate('live').firstError;
								if (curErr) {
									if (typeof ev.preventDefault === 'function') ev.preventDefault();
									jumpToLine(curErr.listKey, curErr.lineNumber);
								}
							}
						}, false);

						textareas[listKey] = ta;
						card.appendChild(ta);

						var errSlot = mkEl(doc, 'div', 'fss4-wb-err-list');
						errSlot.setAttribute('data-fss4-wb-errors-for', listKey);
						listErrSlots[listKey] = errSlot;
						card.appendChild(errSlot);

						gSec.appendChild(card);
					}(grp.keys[ki]));
				}
				gridWrap.appendChild(gSec);
			}
			rootViewEl.appendChild(gridWrap);

			/* Separate Conflict & Broad Coverage Sections */
			conflictPanelEl = mkEl(doc, 'div', 'fss4-wb-section');
			conflictPanelEl.setAttribute('data-fss4-wb-section', 'conflicts');
			rootViewEl.appendChild(conflictPanelEl);

			broadPanelEl = mkEl(doc, 'div', 'fss4-wb-section');
			broadPanelEl.setAttribute('data-fss4-wb-section', 'broad-coverage');
			rootViewEl.appendChild(broadPanelEl);

			/* Set Ownership & Digest Diff Section */
			ownershipPanelEl = mkEl(doc, 'div', 'fss4-wb-section');
			ownershipPanelEl.setAttribute('data-fss4-wb-section', 'set-ownership');
			rootViewEl.appendChild(ownershipPanelEl);

			/* Preview Output Section */
			previewPanelEl = mkEl(doc, 'div', 'fss4-wb-section');
			previewPanelEl.setAttribute('data-fss4-wb-section', 'preview');
			previewPanelEl.style.display = 'none';
			rootViewEl.appendChild(previewPanelEl);

			/* Footer Action Bar */
			var footer = mkEl(doc, 'div', 'fss4-wb-actions fss4-wb-footer');
			footer.appendChild(mkBtn(doc, '预检并预览清单差异（零写入）', 'fss4-wb-btn fss4-wb-btn-primary', function() {
				var pv = manager.previewChanges();
				updateLivePanels(false);
				if (!pv.ok && pv.errors && pv.errors.length) {
					jumpToLine(pv.errors[0].listKey, pv.errors[0].lineNumber);
				}
			}, {'data-fss4-wb-action': 'preview-changes'}));
			footer.appendChild(mkBtn(doc, '取消全部修改（恢复原文）', 'fss4-wb-btn', function() {
				manager.cancelDraft();
				updateLivePanels(true);
			}, {'data-fss4-wb-action': 'cancel-all'}));
			rootViewEl.appendChild(footer);

			container.appendChild(rootViewEl);
			updateLivePanels(false);
			return rootViewEl;
		}

		function render() {
			if (!rootViewEl || rootViewEl.parentNode !== container) {
				return renderShell();
			}
			updateLivePanels(true);
			return rootViewEl;
		}

		function show() {
			container.style.display = 'block';
			return render();
		}

		function hide() {
			container.style.display = 'none';
		}

		function unmount() {
			clearChildren(container);
			rootViewEl = null;
			textareas = {};
			cardEls = {};
			countPills = {};
			listErrSlots = {};
			composingMap = {};
			hide();
		}

		renderShell();

		return {
			route: 'wan',
			manager: manager,
			render: render,
			updateLivePanels: updateLivePanels,
			jumpToLine: jumpToLine,
			show: show,
			hide: hide,
			unmount: unmount
		};
	}

	function mountWblistRoute(opts) {
		opts = isObj(opts) ? opts : {};
		var doc = opts.document || (typeof document !== 'undefined' ? document : null);
		if (!doc) throw new Error('mountWblistRoute requires document');
		var manager = opts.manager || createWblistManager(opts.managerOptions || {});
		var mountEl = opts.container || doc.getElementById('fss4-wb-wan');
		var handle = mountEl ? mountWblist(mountEl, {
			document: doc,
			manager: manager,
			onNavigate: opts.onNavigate
		}) : null;
		return {
			manager: manager,
			wan: handle,
			syncAll: function() { if (handle) handle.render(); },
			show: function() { if (handle) return handle.show(); return null; },
			hide: function() { if (handle) handle.hide(); },
			unmount: function() { if (handle) handle.unmount(); }
		};
	}

	return {
		LIST_KEYS: LIST_KEYS.slice(),
		IP_LIST_KEYS: IP_LIST_KEYS.slice(),
		DOMAIN_LIST_KEYS: DOMAIN_LIST_KEYS.slice(),
		LIST_META: deepClone(LIST_META),
		SET_OWNERSHIP_CATALOG: deepClone(SET_OWNERSHIP_CATALOG),
		STATIC_SET_NAMES: STATIC_SET_NAMES.slice(),
		DYNAMIC_SET_NAMES: DYNAMIC_SET_NAMES.slice(),
		SHUNT_SET_NAMES: SHUNT_SET_NAMES.slice(),
		DOMAIN_SYNTAX_GUIDE: deepClone(DOMAIN_SYNTAX_GUIDE),
		TELEGRAM_DEFAULT_BLACK_V4: TELEGRAM_DEFAULT_BLACK_V4.slice(),
		base64EncodeUtf8: base64EncodeUtf8,
		base64DecodeUtf8: base64DecodeUtf8,
		base64DecodeStrict: base64DecodeStrict,
		decodeMaybeBase64: decodeMaybeBase64,
		canonicalJson: canonicalJson,
		sha256Hex: sha256Hex,
		collectSecretsFromKv: collectSecretsFromKv,
		redactText: redactText,
		redactTree: redactTree,
		sanitizeKvForWblist: sanitizeKvForWblist,
		isValidStaticIpv4Addr: isValidStaticIpv4Addr,
		isValidStaticIpv6Addr: isValidStaticIpv6Addr,
		isValidStaticIpCidr: isValidStaticIpCidr,
		classifyIpCidrToken: classifyIpCidrToken,
		canonicalizeIpCidr: canonicalizeIpCidr,
		cidrStrictlyContains: cidrStrictlyContains,
		computeLineOffsets: computeLineOffsets,
		parseIpCidrList: parseIpCidrList,
		classifyDomainToken: classifyDomainToken,
		parseDomainList: parseDomainList,
		validateLists: validateLists,
		validateSubmitPayload: validateSubmitPayload,
		resolveEffectivePrecedence: resolveEffectivePrecedence,
		buildNavigationTarget: buildNavigationTarget,
		analyzeConflictsAndBroadCoverage: analyzeConflictsAndBroadCoverage,
		computeTargetSets: computeTargetSets,
		computeListDiffs: computeListDiffs,
		buildSetOwnershipReport: buildSetOwnershipReport,
		createWblistManager: createWblistManager,
		mountWblist: mountWblist,
		mountWblistRoute: mountWblistRoute
	};
}));
