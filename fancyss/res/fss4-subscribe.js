/* Fancyss Horizon 4.0 subscription profiles, legacy defaults, schedules & sync preview (Issue #98).
 *
 * Pure ES5 UMD module (window.Fss4Subscribe / module.exports):
 * - Separates #profiles (per-source profiles) from #defaults (legacy global defaults), preserving all 49 3.6.10 controls/actions.
 * - Explicit provenance tracking (profile vs legacy_default vs current_edit) and explicit empty/disabled/inherit separation.
 * - Zero downloads and zero writes on reading legacy config, previewing, cancelling, or save-only operations.
 * - Real #106 (Fss4Refs refs.plan) and #107 (Fss4Drafts / Fss4Txn receipt projection) integration with strict scope isolation.
 * - Strict DOM safety: createElement/textContent/addEventListener only (zero innerHTML, zero inline handlers, zero web storage).
 * - Full recursive secret/URL redaction across previews, diffs, logs, ViewModels, and DOM.
 */
(function(root, factory) {
	if (typeof module === 'object' && module.exports) {
		var refsMod = null, draftsMod = null, txnMod = null;
		try { refsMod = require('./fss4-refs.js'); } catch (e1) {}
		try { draftsMod = require('./fss4-drafts.js'); } catch (e2) {}
		try { txnMod = require('./fss4-txn.js'); } catch (e3) {}
		module.exports = factory(root, refsMod, draftsMod, txnMod);
	} else {
		root.Fss4Subscribe = factory(
			root,
			root.Fss4Refs || null,
			root.Fss4Drafts || null,
			root.Fss4Txn || null
		);
	}
}(typeof globalThis !== 'undefined' ? globalThis : this, function(root, Refs, Drafts, Txn) {
	'use strict';

	var ROUTES = ['profiles', 'defaults'];
	var PARSER_VERSION_DEFAULT = 'v4.0-parser-1';

	var SUBSCRIBE_MODES = [
		['1', 'gfw黑名单模式'],
		['2', '大陆白名单模式'],
		['3', '游戏模式'],
		['5', '全局代理模式']
	];
	var DOWNLOAD_POLICIES = [
		['auto', '自动判断'],
		['proxy', '走代理'],
		['direct', '不走代理']
	];
	var LEGACY_DOWNLOAD_POLICIES = [
		['0', '自动判断'],
		['1', '走代理'],
		['2', '不走代理']
	];
	var UA_MODES = [
		['fixed', '固定预设'],
		['custom', '自定义字符串']
	];
	var UA_PRESETS = [
		['default', 'fancyss 默认（≥3.3.9）'],
		['curl', 'curl/wget（≤3.3.8）'],
		['v2rayn', 'V2rayN'],
		['v2rayng', 'V2rayNG'],
		['shadowrocket', 'Shadowrocket']
	];
	var LEGACY_UA_OPTIONS = [
		['0', 'fancyss默认（≥3.3.9）'],
		['1', 'curl/wget（≤3.3.8）'],
		['2', 'V2rayN'],
		['3', 'V2rayNG'],
		['4', 'Shadowrocket']
	];
	var HY2_TFO_OPTIONS = [
		['0', '强制关闭'],
		['1', '强制开启'],
		['2', '根据订阅']
	];
	var HY2_CG_OPTIONS = [
		['reno', 'reno'],
		['bbr', 'bbr'],
		['brutal', 'brutal'],
		['force-brutal', 'force-brutal']
	];
	var SCHEDULE_TYPES = [
		['1', '每天'],
		['2', '每周'],
		['3', '每月'],
		['4', '每隔'],
		['5', '自定义']
	];
	var SCHEDULE_WEEKS = [
		['1', '一'],
		['2', '二'],
		['3', '三'],
		['4', '四'],
		['5', '五'],
		['6', '六'],
		['7', '日']
	];
	var SCHEDULE_INTERVAL_UNITS = [
		['1', '分钟'],
		['2', '小时'],
		['3', '天']
	];
	var LEGACY_UPDATE_DAYS = [
		['0', '每天'],
		['1', '周一'],
		['2', '周二'],
		['3', '周三'],
		['4', '周四'],
		['5', '周五'],
		['6', '周六'],
		['7', '周日']
	];

	var LEGACY_ONLY_DEFAULT_KEYS = ['ss_basic_sub_node_log', 'ss_basic_sub_keep_info_node'];

	var INHERITABLE_SELECT_FIELDS = [
		'subscribe_mode', 'download_policy', 'ua_mode', 'ua_preset', 'hy2_tfo_switch', 'hy2_cg_opt'
	];
	var INHERITABLE_PROFILE_FIELDS = [
		'subscribe_mode', 'download_policy', 'ua_mode', 'ua_preset',
		'exclude', 'include', 'allow_insecure',
		'hy2_up', 'hy2_dl', 'hy2_tfo_switch', 'hy2_cg_opt'
	];

	/* Authoritative 3.6.10 49-item parity catalog (#defaults 19 + #profiles 30 = 49). */
	var LEGACY_DEFAULTS_19 = [
		{id: 'ss_online_links', page: 'defaults', kind: 'control', group: '下载与过滤', label: '订阅地址', sensitive: true},
		{id: 'ssr_subscribe_mode', page: 'defaults', kind: 'control', group: '下载与过滤', label: '订阅节点模式设定'},
		{id: 'ss_basic_hy2_up_speed', page: 'defaults', kind: 'control', group: 'Hy2 参数', label: 'Hy2 上行（Mbps）'},
		{id: 'ss_basic_hy2_dl_speed', page: 'defaults', kind: 'control', group: 'Hy2 参数', label: 'Hy2 下行（Mbps）'},
		{id: 'ss_basic_hy2_tfo_switch', page: 'defaults', kind: 'control', group: 'Hy2 参数', label: 'Hy2 TCP Fast Open'},
		{id: 'ss_basic_hy2_cg_opt', page: 'defaults', kind: 'control', group: 'Hy2 参数', label: 'Hy2 拥塞控制'},
		{id: 'ss_basic_sub_ai', page: 'defaults', kind: 'control', group: '下载与过滤', label: '订阅节点允许不安全'},
		{id: 'ss_basic_sub_node_log', page: 'defaults', kind: 'control', group: '下载与过滤', label: '订阅逐节点日志', legacyOnly: true},
		{id: 'ss_basic_sub_keep_info_node', page: 'defaults', kind: 'control', group: '下载与过滤', label: '保留订阅信息节点', legacyOnly: true},
		{id: 'ss_basic_online_links_proxy', page: 'defaults', kind: 'control', group: '下载与过滤', label: '下载订阅时走代理网络'},
		{id: 'ss_basic_online_ua', page: 'defaults', kind: 'control', group: '下载与过滤', label: '自定义UserAgent'},
		{id: 'ss_basic_node_update', page: 'defaults', kind: 'control', group: '定时更新', label: '订阅计划任务'},
		{id: 'ss_basic_node_update_day', page: 'defaults', kind: 'control', group: '定时更新', label: '更新日期'},
		{id: 'ss_basic_node_update_hr', page: 'defaults', kind: 'control', group: '定时更新', label: '更新时间'},
		{id: 'ss_basic_exclude', page: 'defaults', kind: 'control', group: '下载与过滤', label: '[排除]关键词'},
		{id: 'ss_basic_include', page: 'defaults', kind: 'control', group: '下载与过滤', label: '[包括]关键词'},
		{id: 'ss_adv_sub', page: 'defaults', kind: 'control', group: '显示选项', label: '高级订阅设置'},
		{id: 'get_online_nodes(2)', page: 'defaults', kind: 'action', group: '操作', label: '仅保存订阅设置'},
		{id: 'get_online_nodes(3)', page: 'defaults', kind: 'action', group: '操作', label: '保存并订阅'}
	];

	var LEGACY_PROFILES_30 = [
		{id: 'submgr_profile_name', page: 'profiles', kind: 'control', group: '基本资料', label: '订阅别名'},
		{id: 'submgr_profile_url', page: 'profiles', kind: 'control', group: '基本资料', label: '订阅链接', sensitive: true},
		{id: 'submgr_profile_enabled', page: 'profiles', kind: 'control', group: '基本资料', label: '启用订阅'},
		{id: 'submgr_profile_subscribe_mode', page: 'profiles', kind: 'control', group: '基本资料', label: '节点模式'},
		{id: 'submgr_profile_download_policy', page: 'profiles', kind: 'control', group: '基本资料', label: '下载策略'},
		{id: 'submgr_profile_ua_mode', page: 'profiles', kind: 'control', group: '请求与过滤', label: 'UA 模式'},
		{id: 'submgr_profile_ua_preset', page: 'profiles', kind: 'control', group: '请求与过滤', label: 'UA 预设'},
		{id: 'submgr_profile_ua_custom', page: 'profiles', kind: 'control', group: '请求与过滤', label: 'UA 自定义'},
		{id: 'submgr_profile_exclude', page: 'profiles', kind: 'control', group: '请求与过滤', label: '排除关键词'},
		{id: 'submgr_profile_include', page: 'profiles', kind: 'control', group: '请求与过滤', label: '包含关键词'},
		{id: 'submgr_profile_allow_insecure', page: 'profiles', kind: 'control', group: '请求与过滤', label: '允许不安全'},
		{id: 'submgr_profile_hy2_up', page: 'profiles', kind: 'control', group: 'Hy2 默认值', label: '上行 Mbps'},
		{id: 'submgr_profile_hy2_dl', page: 'profiles', kind: 'control', group: 'Hy2 默认值', label: '下行 Mbps'},
		{id: 'submgr_profile_hy2_tfo_switch', page: 'profiles', kind: 'control', group: 'Hy2 默认值', label: 'TCP Fast Open'},
		{id: 'submgr_profile_hy2_cg_opt', page: 'profiles', kind: 'control', group: 'Hy2 默认值', label: '拥塞控制'},
		{id: 'submgr_profile_schedule_enabled', page: 'profiles', kind: 'control', group: '定时更新', label: '启用定时更新'},
		{id: 'submgr_profile_schedule_type', page: 'profiles', kind: 'control', group: '定时更新', label: '更新频率'},
		{id: 'submgr_profile_schedule_week', page: 'profiles', kind: 'control', group: '定时更新', label: '星期'},
		{id: 'submgr_profile_schedule_day', page: 'profiles', kind: 'control', group: '定时更新', label: '每月日期'},
		{id: 'submgr_profile_schedule_interval_value', page: 'profiles', kind: 'control', group: '定时更新', label: '间隔数量'},
		{id: 'submgr_profile_schedule_interval_unit', page: 'profiles', kind: 'control', group: '定时更新', label: '间隔单位'},
		{id: 'submgr_profile_schedule_custom_hours', page: 'profiles', kind: 'control', group: '定时更新', label: '指定小时'},
		{id: 'submgr_profile_schedule_hour', page: 'profiles', kind: 'control', group: '定时更新', label: '小时'},
		{id: 'submgr_profile_schedule_minute', page: 'profiles', kind: 'control', group: '定时更新', label: '分钟'},
		{id: 'sync_subscription_profiles', page: 'profiles', kind: 'action', group: '操作', label: '全部同步'},
		{id: 'open_subscription_manager', page: 'profiles', kind: 'action', group: '操作', label: '订阅管理'},
		{id: 'open_subscription_profile_editor', page: 'profiles', kind: 'action', group: '操作', label: '新增与编辑订阅'},
		{id: 'delete_subscription_profile', page: 'profiles', kind: 'action', group: '操作', label: '删除订阅'},
		{id: 'sync_subscription_profile', page: 'profiles', kind: 'action', group: '操作', label: '单独同步与变更预览'},
		{id: 'open_subscription_log_layer', page: 'profiles', kind: 'action', group: '操作', label: '订阅实时输出'}
	];

	var LEGACY_CONTROLS_49 = LEGACY_DEFAULTS_19.concat(LEGACY_PROFILES_30);

	/* Mapping from profile field -> corresponding #defaults key for inheritance resolution. */
	var PROFILE_TO_DEFAULT_MAP = {
		subscribe_mode: 'ssr_subscribe_mode',
		download_policy: 'ss_basic_online_links_proxy',
		ua_preset: 'ss_basic_online_ua',
		exclude: 'ss_basic_exclude',
		include: 'ss_basic_include',
		allow_insecure: 'ss_basic_sub_ai',
		hy2_up: 'ss_basic_hy2_up_speed',
		hy2_dl: 'ss_basic_hy2_dl_speed',
		hy2_tfo_switch: 'ss_basic_hy2_tfo_switch',
		hy2_cg_opt: 'ss_basic_hy2_cg_opt'
	};

	var PROFILE_CONTROL_MAP = {
		name: 'submgr_profile_name',
		url: 'submgr_profile_url',
		enabled: 'submgr_profile_enabled',
		subscribe_mode: 'submgr_profile_subscribe_mode',
		download_policy: 'submgr_profile_download_policy',
		ua_mode: 'submgr_profile_ua_mode',
		ua_preset: 'submgr_profile_ua_preset',
		ua_custom: 'submgr_profile_ua_custom',
		exclude: 'submgr_profile_exclude',
		include: 'submgr_profile_include',
		allow_insecure: 'submgr_profile_allow_insecure',
		hy2_up: 'submgr_profile_hy2_up',
		hy2_dl: 'submgr_profile_hy2_dl',
		hy2_tfo_switch: 'submgr_profile_hy2_tfo_switch',
		hy2_cg_opt: 'submgr_profile_hy2_cg_opt',
		schedule_enabled: 'submgr_profile_schedule_enabled',
		schedule_type: 'submgr_profile_schedule_type',
		schedule_week: 'submgr_profile_schedule_week',
		schedule_day: 'submgr_profile_schedule_day',
		schedule_interval_value: 'submgr_profile_schedule_interval_value',
		schedule_interval_unit: 'submgr_profile_schedule_interval_unit',
		schedule_custom_hours: 'submgr_profile_schedule_custom_hours',
		schedule_hour: 'submgr_profile_schedule_hour',
		schedule_minute: 'submgr_profile_schedule_minute'
	};

	var PROFILE_FIELD_LABELS = {
		name: '订阅别名',
		url: '订阅链接',
		enabled: '启用订阅',
		subscribe_mode: '节点模式',
		download_policy: '下载策略',
		ua_mode: 'UA 模式',
		ua_preset: 'UA 预设',
		ua_custom: 'UA 自定义',
		exclude: '排除关键词',
		include: '包含关键词',
		allow_insecure: '允许不安全',
		hy2_up: 'Hy2 上行（Mbps）',
		hy2_dl: 'Hy2 下行（Mbps）',
		hy2_tfo_switch: 'Hy2 TCP Fast Open',
		hy2_cg_opt: 'Hy2 拥塞控制',
		schedule_enabled: '启用定时更新',
		schedule_type: '更新频率',
		schedule_week: '星期',
		schedule_day: '每月日期',
		schedule_interval_value: '间隔数量',
		schedule_interval_unit: '间隔单位',
		schedule_custom_hours: '指定小时',
		schedule_hour: '小时',
		schedule_minute: '分钟'
	};

	var DEFAULTS_BASELINE = {
		ss_online_links: '',
		ssr_subscribe_mode: '2',
		ss_basic_hy2_up_speed: '',
		ss_basic_hy2_dl_speed: '',
		ss_basic_hy2_tfo_switch: '2',
		ss_basic_hy2_cg_opt: 'bbr',
		ss_basic_sub_ai: '0',
		ss_basic_sub_node_log: '0',
		ss_basic_sub_keep_info_node: '0',
		ss_basic_online_links_proxy: '0',
		ss_basic_online_ua: '0',
		ss_basic_node_update: '0',
		ss_basic_node_update_day: '6',
		ss_basic_node_update_hr: '3',
		ss_basic_exclude: '',
		ss_basic_include: '',
		ss_adv_sub: '0'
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
		'10': 'L3 隧道'
	};

	var NODE_DEFINING_SCHEMA1_FIELDS = [
		'type', 'name', 'server', 'hy2_server', 'naive_server', 'anytls_server', '_identity', 'identity'
	];

	var SENSITIVE_KEY_RE = /(^fss_node_\d+$|^ss_subprof_(?!ids$)|^ss_online_links$|^ss_base64_links$|^ss_basic_.*_json$|^ssconf_basic_.*_json_\d+$|^ss_basic_.*_pass$|ss_subscribe_profile_payload|password|passwd|passphrase|secret|token|cookie|authorization|uuid|publickey|privatekey|privkey|preshared|pre[_-]?shared[_-]?key|shortid|api[_-]?key|subscribe[_-]?url|sub[_-]?url|naive_pass|anytls_pass|hy2_pass|hy2_obfs_pass|wg_secret_key|wg_preshared_key|wg_fm_pass|masque_pass|masque_warp_privkey|l3_finalmask_json|finalmask|trojan_uuid|xray_uuid|v2ray_uuid|input[_-]?handle|grant[_-]?id|credential|(^|[_.-])(pass|auth|private|privkey|secret|psk|fm_pass|fmpass|rss|link|links|rawUrl|raw_url|url|pbk|sid|pwd|pw)($|[_.-]))/i;
	var AUTH_HEADER_RE = /\b(Authorization\s*[:=]\s*)(?:Bearer|Basic|Token|Digest)\s+[^\s"',;]+/gi;
	var BEARER_BARE_RE = /\b(Bearer|Basic|Token)\s+[A-Za-z0-9._~+/=-]{6,}/gi;
	var CRED_URL_RE = /\b((?:https?|vless|vmess|trojan|ss|ssr|hy2|hysteria2|tuic|anytls|naive\+https|naive\+quic|wg|wireguard|masque):\/\/)([^@\s/]+)@/gi;
	var FULL_URI_RE = /\b(?:https?|vless|vmess|trojan|ss|ssr|hy2|hysteria2|tuic|anytls|naive\+https|naive\+quic|wg|wireguard|masque):\/\/[^\s"'<>]+/gi;
	var MASKED_HTTP_URI_RE = /^https?:\/\/[^/\s:?#@]+(?::\d+)?\/\[redacted\]$/i;
	var QUERY_SECRET_RE = /([?&](?:token|access_token|auth|key|api_key|apikey|pass|password|passwd|secret|sig|signature|uuid|pwd|sub|psk|presharedkey|privkey|privatekey|secretkey|fmpass|fm_pass)=)([^&#\s"'<>]+)/gi;
	var INLINE_SECRET_RE = /(["']?(?:password|passwd|pass|hy2_pass|hy2_obfs_pass|naive_pass|anytls_pass|wg_secret_key|wg_preshared_key|wg_fm_pass|masque_pass|masque_warp_privkey|l3_finalmask_json|secretKey|preSharedKey|privkey|fmpass|fm_pass|secret|token|uuid|xray_uuid|v2ray_uuid|trojan_uuid|authorization|auth|cookie|publickey|shortid|private_key|api_key|pbk|sid|psk|pwd|pw|rawUrl|raw_url)["']?\s*[:=]\s*)("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^,&;\s}"']+)/gi;
	var UUID_RE = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi;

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

	/* ---------------- Pure ES5 Helpers ---------------- */

	function own(o, k) {
		return o !== null && o !== undefined && hasOwn.call(o, k);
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
	function toBool(v, fallback) {
		if (typeof v === 'boolean') return v;
		if (typeof v === 'number') return v !== 0;
		if (typeof v === 'string') {
			var s = trimStr(v).toLowerCase();
			if (s === '1' || s === 'true' || s === 'yes' || s === 'on') return true;
			if (s === '0' || s === 'false' || s === 'no' || s === 'off') return false;
		}
		return fallback === undefined ? false : Boolean(fallback);
	}
	function includes(arr, v) {
		return Array.isArray(arr) && arr.indexOf(v) !== -1;
	}
	function pad2(n) {
		var s = String(Math.floor(Number(n) || 0));
		return s.length < 2 ? ('0' + s) : s;
	}
	function canonicalJson(v) {
		if (v === null || v === undefined) return 'null';
		if (typeof v === 'boolean') return v ? 'true' : 'false';
		if (typeof v === 'number') return isFinite(v) ? JSON.stringify(v) : 'null';
		if (typeof v === 'string') return JSON.stringify(v);
		if (Array.isArray(v)) {
			var a = [];
			for (var i = 0; i < v.length; i++) a.push(canonicalJson(v[i]));
			return '[' + a.join(',') + ']';
		}
		if (isObj(v)) {
			var ks = Object.keys(v).sort();
			var parts = [];
			for (var j = 0; j < ks.length; j++) {
				if (v[ks[j]] === undefined) continue;
				parts.push(JSON.stringify(ks[j]) + ':' + canonicalJson(v[ks[j]]));
			}
			return '{' + parts.join(',') + '}';
		}
		return 'null';
	}
	function hex8(n) {
		var h = '', x = n >>> 0;
		for (var i = 7; i >= 0; i--) {
			h += '0123456789abcdef'.charAt(Math.floor(x / Math.pow(2, i * 4)) % 16);
		}
		return h;
	}
	function hashLane(seed, mul, str) {
		var h = seed;
		for (var i = 0; i < str.length; i++) {
			h = (h * mul + str.charCodeAt(i)) % 4294967296;
		}
		return h;
	}
	function shortDigest(v) {
		var s = typeof v === 'string' ? v : canonicalJson(v);
		return hex8(hashLane(2166136261, 65599, s)) + hex8(hashLane(2246822519, 65521, s));
	}
	function longDigest(v) {
		var s = typeof v === 'string' ? v : canonicalJson(v);
		return hex8(hashLane(2166136261, 65599, s)) +
			hex8(hashLane(2246822519, 65521, s)) +
			hex8(hashLane(3266489917, 65593, s)) +
			hex8(hashLane(668265263, 65537, s));
	}

	/* ---------------- Base64 UTF-8 Decoding ---------------- */

	function decodeBase64Utf8(raw) {
		if (typeof raw !== 'string') return '';
		var cleaned = raw.replace(/\s+/g, '');
		if (!cleaned || (cleaned.length % 4) === 1 || !/^[A-Za-z0-9+/=_-]+$/.test(cleaned)) return '';
		var std = cleaned.replace(/-/g, '+').replace(/_/g, '/');
		while ((std.length % 4) !== 0) std += '=';
		if (typeof Buffer === 'function' && typeof Buffer.from === 'function') {
			try { return Buffer.from(std, 'base64').toString('utf8'); } catch (e1) { return ''; }
		}
		var chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
		var bytes = [], buf = 0, bits = 0, i;
		for (i = 0; i < std.length; i++) {
			var c = std.charAt(i);
			if (c === '=') break;
			var idx = chars.indexOf(c);
			if (idx < 0) return '';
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
			if (b0 < 224 && p < bytes.length) {
				out += String.fromCharCode(((b0 & 31) << 6) | (bytes[p++] & 63));
				continue;
			}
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
			return '';
		}
		return out;
	}

	function parseJsonOrBase64(raw) {
		if (Array.isArray(raw) || isObj(raw)) return deepClone(raw);
		if (typeof raw !== 'string') return null;
		var t = trimStr(raw);
		if (!t) return null;
		if (t.charAt(0) === '{' || t.charAt(0) === '[') {
			try { return JSON.parse(t); } catch (e1) {}
		}
		var dec = decodeBase64Utf8(t);
		if (dec) {
			var dt = trimStr(dec);
			if (dt.charAt(0) === '{' || dt.charAt(0) === '[') {
				try { return JSON.parse(dt); } catch (e2) {}
			}
		}
		return null;
	}

	/* ---------------- Secret Collection & Recursive Redaction ---------------- */

	function maskUrlForDisplay(rawUrl, secrets) {
		var s = trimStr(rawUrl);
		if (!s) return '（本地/无链接）';
		var m = /^(https?):\/\/(?:[^@\s/]+@)?([^/\s:?#]+)(?::(\d+))?/i.exec(s);
		if (!m) return '[redacted-url]';
		var scheme = m[1].toLowerCase();
		var host = m[2];
		var port = m[3] ? (':' + m[3]) : '';
		var masked = scheme + '://' + host + port + '/[redacted]';
		if (Array.isArray(secrets)) {
			for (var i = 0; i < secrets.length; i++) {
				var sec = secrets[i];
				if (typeof sec === 'string' && sec.length >= 3 && host.indexOf(sec) !== -1) {
					return scheme + '://[redacted-host]/[redacted]';
				}
			}
		}
		return masked;
	}

	function addSecretsFromUrlText(text, addSecret) {
		if (typeof text !== 'string') return;
		var lines = text.split(/\r?\n/);
		for (var i = 0; i < lines.length; i++) {
			var ln = trimStr(lines[i]);
			if (!ln) continue;
			if (/^[a-z][a-z0-9+.-]*:\/\//i.test(ln)) {
				addSecret(ln);
				var cm = /:\/\/([^@\s/]+)@/.exec(ln);
				if (cm && cm[1]) {
					addSecret(cm[1]);
					var parts = cm[1].split(':');
					if (parts.length > 1 && parts[1]) addSecret(parts[1]);
				}
				var qm = /[?&](?:token|access_token|auth|key|api_key|apikey|pass|password|passwd|secret|sig|signature|uuid|pwd|sub)=([^&#\s]+)/gi;
				var match;
				while ((match = qm.exec(ln)) !== null) {
					if (match[1]) addSecret(match[1]);
				}
				var pm = /^[a-z][a-z0-9+.-]*:\/\/[^/\s?#]+(\/[^?#\s]*)/i.exec(ln);
				if (pm && pm[1]) {
					var segs = pm[1].split('/');
					for (var si = 0; si < segs.length; si++) {
						var seg = segs[si];
						if (seg.length >= 12 && /[0-9]/.test(seg) && /[A-Za-z]/.test(seg)) {
							addSecret(seg);
						}
					}
				}
			}
		}
	}

	function walkSecretsObj(obj, depth, inSubprof, addSecret) {
		if (depth > 6 || !obj) return;
		if (Array.isArray(obj)) {
			for (var i = 0; i < obj.length; i++) walkSecretsObj(obj[i], depth + 1, inSubprof, addSecret);
			return;
		}
		if (!isObj(obj)) return;
		var ks = Object.keys(obj);
		for (var j = 0; j < ks.length; j++) {
			var k = ks[j], v = obj[k];
			if (typeof v === 'string' && v.length > 0) {
				var vt = trimStr(v);
				var isJsonField = /^(tuic_json|v2ray_json|xray_json|naive_json|.*_json)$/i.test(k);
				if (isJsonField || vt.charAt(0) === '{' || vt.charAt(0) === '[') {
					var parsed = parseJsonOrBase64(v);
					if (parsed) walkSecretsObj(parsed, depth + 1, inSubprof, addSecret);
				}
				if (!isJsonField && (SENSITIVE_KEY_RE.test(k) || (inSubprof && /^url$/i.test(k)))) {
					addSecret(v);
					addSecretsFromUrlText(v, addSecret);
				}
			} else if (isObj(v) || Array.isArray(v)) {
				walkSecretsObj(v, depth + 1, inSubprof, addSecret);
			}
		}
	}

	function collectSecretsFromKv(kv, extraSecrets) {
		var out = [], seen = Object.create(null);
		function addSecret(v) {
			if (typeof v !== 'string') return;
			var s = trimStr(v);
			if (!s || s.length < 3 || own(seen, s)) return;
			seen[s] = true;
			out.push(s);
		}
		if (isObj(kv)) {
			var keys = Object.keys(kv);
			for (var i = 0; i < keys.length; i++) {
				var k = keys[i], v = kv[k];
				var isSubprof = k.indexOf('ss_subprof_') === 0 && k !== 'ss_subprof_ids';
				var isContainer = /^fss_node_\d+$/.test(k) || isSubprof || /^ss_subscribe_profile_payload$/.test(k) || /_json(?:_\d+)?$/i.test(k);
				if (typeof v === 'string' && v.length > 0) {
					if (k === 'ss_online_links' || k === 'ss_base64_links') {
						addSecretsFromUrlText(v, addSecret);
						var decLinks = decodeBase64Utf8(v);
						if (decLinks) addSecretsFromUrlText(decLinks, addSecret);
						addSecret(v);
					} else if (isContainer) {
						var parsed = parseJsonOrBase64(v);
						if (parsed) walkSecretsObj(parsed, 0, isSubprof, addSecret);
						else addSecret(v);
					} else if (SENSITIVE_KEY_RE.test(k)) {
						addSecret(v);
						addSecretsFromUrlText(v, addSecret);
					}
				} else if (isObj(v) || Array.isArray(v)) {
					walkSecretsObj(v, 0, isSubprof, addSecret);
				}
			}
		}
		if (Array.isArray(extraSecrets)) {
			for (var ei = 0; ei < extraSecrets.length; ei++) {
				addSecret(extraSecrets[ei]);
				addSecretsFromUrlText(extraSecrets[ei], addSecret);
			}
		}
		return out;
	}

	function redactText(text, secrets) {
		var s = strVal(text, '');
		if (!s) return '';
		s = s.replace(AUTH_HEADER_RE, '$1[redacted]');
		s = s.replace(BEARER_BARE_RE, '$1 [redacted]');
		s = s.replace(CRED_URL_RE, '$1[redacted]@');
		s = s.replace(QUERY_SECRET_RE, '$1[redacted]');
		s = s.replace(INLINE_SECRET_RE, '$1[redacted]');
		s = s.replace(UUID_RE, '[redacted-uuid]');
		if (Array.isArray(secrets) && secrets.length > 0) {
			var list = [];
			for (var i = 0; i < secrets.length; i++) {
				if (typeof secrets[i] === 'string' && secrets[i].length >= 3) list.push(secrets[i]);
			}
			list.sort(function(a, b) { return b.length - a.length; });
			for (var j = 0; j < list.length; j++) {
				if (s.indexOf(list[j]) !== -1) s = s.split(list[j]).join('[redacted]');
			}
		}
		s = s.replace(FULL_URI_RE, function(uri) {
			if (MASKED_HTTP_URI_RE.test(uri)) {
				return uri;
			}
			return '[redacted-url]';
		});
		return s;
	}

	var SAFE_DISPLAY_KEYS = [
		'urlMasked', 'maskedUrls', 'urlDigest', 'hasUrl',
		'ss_basic_online_links_proxy', 'ss_subprof_ids',
		'ss_online_links_summary', 'ss_online_links_count', 'ss_online_links_masked', 'legacyUrlsMasked'
	];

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
				if (!includes(SAFE_DISPLAY_KEYS, k) && SENSITIVE_KEY_RE.test(k)) {
					out[k] = '[redacted]';
				} else {
					out[k] = redactTree(val[k], secrets);
				}
			}
			return out;
		}
		return val;
	}

	/* ---------------- Storage Schema & Hydration (Zero Downloads, Zero Writes) ---------------- */

	function detectStorageSchema(kv, explicitSchema) {
		if (explicitSchema === 1 || explicitSchema === 2) return explicitSchema;
		if (kv && String(kv.fss_data_schema || '') === '2') return 2;
		if (kv && String(kv.fss_data_schema || '') === '1') return 1;
		return 1;
	}

	function mapLegacyPolicyToProfile(val) {
		var s = trimStr(val);
		if (s === '1' || s === 'proxy') return 'proxy';
		if (s === '2' || s === 'direct') return 'direct';
		return 'auto';
	}

	function mapLegacyUaToPreset(val) {
		var s = trimStr(val);
		if (s === '1' || s === 'curl') return 'curl';
		if (s === '2' || s === 'v2rayn') return 'v2rayn';
		if (s === '3' || s === 'v2rayng') return 'v2rayng';
		if (s === '4' || s === 'shadowrocket') return 'shadowrocket';
		return 'default';
	}

	function extractOnlineLinksRaw(rawVal) {
		var s = strVal(rawVal, '');
		if (!trimStr(s)) return '';
		if (/^https?:\/\//im.test(s) || /\r?\n/.test(s)) return s;
		var dec = decodeBase64Utf8(s);
		if (dec && (/https?:\/\//i.test(dec) || /\r?\n/.test(dec) || /^[\x20-\x7e\r\n\t\u0080-\uffff]+$/.test(dec))) {
			return dec;
		}
		return s;
	}

	function parseOnlineLinkUrls(rawText) {
		var urls = [];
		var lines = strVal(rawText, '').split(/\r?\n/);
		for (var i = 0; i < lines.length; i++) {
			var ln = trimStr(lines[i]);
			if (!ln) continue;
			if (/^https?:\/\//i.test(ln)) urls.push(ln);
		}
		return urls;
	}

	function extractLegacyDefaultsFromKv(kv, opts) {
		opts = opts || {};
		kv = isObj(kv) ? kv : {};
		var secrets = Array.isArray(opts.secrets) ? opts.secrets : collectSecretsFromKv(kv);
		var values = {};
		var present = {};
		var missingDefaulted = [];
		var keys = Object.keys(DEFAULTS_BASELINE);
		for (var i = 0; i < keys.length; i++) {
			var k = keys[i];
			if (own(kv, k) && kv[k] !== undefined && kv[k] !== null) {
				present[k] = true;
				values[k] = k === 'ss_online_links' ? extractOnlineLinksRaw(kv[k]) : String(kv[k]);
			} else {
				present[k] = false;
				values[k] = DEFAULTS_BASELINE[k];
				missingDefaulted.push(k);
			}
		}
		/* Normalize boolean checkboxes strictly preserving existing saved values; 4.0 new install defaults ss_basic_sub_ai to '0'. */
		values.ss_basic_sub_ai = toBool(values.ss_basic_sub_ai, false) ? '1' : '0';
		values.ss_basic_sub_node_log = toBool(values.ss_basic_sub_node_log, false) ? '1' : '0';
		values.ss_basic_sub_keep_info_node = toBool(values.ss_basic_sub_keep_info_node, false) ? '1' : '0';
		values.ss_adv_sub = toBool(values.ss_adv_sub, false) ? '1' : '0';
		values.ss_basic_node_update = toBool(values.ss_basic_node_update, false) ? '1' : '0';

		var urls = parseOnlineLinkUrls(values.ss_online_links);
		var maskedUrls = [];
		for (var u = 0; u < urls.length; u++) maskedUrls.push(maskUrlForDisplay(urls[u], secrets));
		return {
			values: values,
			present: present,
			missingDefaulted: missingDefaulted,
			legacyUrlCount: urls.length,
			legacyUrlsRaw: urls,
			legacyUrlsMasked: maskedUrls
		};
	}

	function buildConnectionDigest(node) {
		if (isObj(node) && trimStr(node.connectionDigest)) return trimStr(node.connectionDigest);
		var n = isObj(node) ? node : {};
		var base = {
			type: strVal(n.type, ''),
			server: strVal(n.hy2_server || n.naive_server || n.anytls_server || n.server, ''),
			port: strVal(n.hy2_port || n.naive_port || n.anytls_port || n.port, ''),
			hy2_mport: strVal(n.hy2_mport, ''),
			hy2_obfs: strVal(n.hy2_obfs, ''),
			hy2_obfs_pass: strVal(n.hy2_obfs_pass, ''),
			hy2_pass: strVal(n.hy2_pass, ''),
			password: strVal(n.password, ''),
			xray_uuid: strVal(n.xray_uuid, ''),
			v2ray_uuid: strVal(n.v2ray_uuid, ''),
			trojan_uuid: strVal(n.trojan_uuid, ''),
			naive_pass: strVal(n.naive_pass, ''),
			anytls_pass: strVal(n.anytls_pass, ''),
			xray_network: strVal(n.xray_network, ''),
			xray_xhttp_mode: strVal(n.xray_xhttp_mode, ''),
			xray_xhttp_extra: strVal(n.xray_xhttp_extra, ''),
			xray_xhttp_downlink: strVal(n.xray_xhttp_downlink, ''),
			ss_obfs: strVal(n.ss_obfs || n.ssObfs, ''),
			l3_proto: strVal(n.l3_proto, ''),
			l3_domain_strategy: strVal(n.l3_domain_strategy, ''),
			l3_remote_dns: strVal(n.l3_remote_dns, ''),
			l3_finalmask_json: strVal(n.l3_finalmask_json, ''),
			wg_secret_key: strVal(n.wg_secret_key, ''),
			wg_public_key: strVal(n.wg_public_key, ''),
			wg_preshared_key: strVal(n.wg_preshared_key, ''),
			wg_local_addr: strVal(n.wg_local_addr, ''),
			wg_reserved: strVal(n.wg_reserved, ''),
			wg_mtu: strVal(n.wg_mtu, ''),
			wg_keepalive: strVal(n.wg_keepalive, ''),
			wg_no_kernel_tun: strVal(n.wg_no_kernel_tun, ''),
			wg_fm_mode: strVal(n.wg_fm_mode, ''),
			wg_fm_pass: strVal(n.wg_fm_pass, ''),
			masque_mode: strVal(n.masque_mode, ''),
			masque_alpn: strVal(n.masque_alpn, ''),
			masque_sni: strVal(n.masque_sni, ''),
			masque_fingerprint: strVal(n.masque_fingerprint, ''),
			masque_pcs: strVal(n.masque_pcs, ''),
			masque_vcn: strVal(n.masque_vcn, ''),
			masque_host: strVal(n.masque_host, ''),
			masque_path: strVal(n.masque_path, ''),
			masque_user: strVal(n.masque_user, ''),
			masque_pass: strVal(n.masque_pass, ''),
			masque_warp_privkey: strVal(n.masque_warp_privkey, ''),
			masque_warp_pubkey: strVal(n.masque_warp_pubkey, ''),
			masque_local_addr: strVal(n.masque_local_addr, ''),
			masque_ip_stack: strVal(n.masque_ip_stack, '')
		};
		return 'conn:' + shortDigest(base);
	}

	function buildCredentialDigest(node) {
		var n = isObj(node) ? node : {};
		var creds = [
			strVal(n.password, ''),
			strVal(n.hy2_pass, ''),
			strVal(n.hy2_obfs_pass, ''),
			strVal(n.xray_uuid, ''),
			strVal(n.v2ray_uuid, ''),
			strVal(n.trojan_uuid, ''),
			strVal(n.naive_user, ''),
			strVal(n.naive_pass, ''),
			strVal(n.anytls_pass, ''),
			strVal(n.wg_secret_key, ''),
			strVal(n.wg_preshared_key, ''),
			strVal(n.wg_fm_pass, ''),
			strVal(n.masque_user, ''),
			strVal(n.masque_pass, ''),
			strVal(n.masque_warp_privkey, ''),
			strVal(n.l3_finalmask_json, '')
		];
		var joined = creds.join('|');
		var hasSpecial = false;
		for (var i = 0; i < creds.length; i++) {
			if (creds[i] && /[^A-Za-z0-9._-]/.test(creds[i])) {
				hasSpecial = true;
				break;
			}
		}
		return {
			digest: 'cred:' + shortDigest(joined),
			hasCredentials: joined.replace(/\|/g, '').length > 0,
			specialCharsDetected: hasSpecial
		};
	}

	function normalizeNodeRecord(raw, locFallback, secrets) {
		var r = isObj(raw) ? raw : {};
		var loc = null;
		if (r.locator !== undefined && r.locator !== null && /^[1-9]\d*$/.test(String(r.locator))) {
			loc = parseInt(String(r.locator), 10);
		} else if (r._id !== undefined && r._id !== null && /^[1-9]\d*$/.test(String(r._id))) {
			loc = parseInt(String(r._id), 10);
		} else if (typeof locFallback === 'number' && isFinite(locFallback) && locFallback >= 1) {
			loc = Math.floor(locFallback);
		}
		/* Never coerce missing/invalid type to 0 (SS); mark type:null + state:'invalid' instead. */
		var typeNum = (r.type !== undefined && r.type !== null && /^[0-9]{1,3}$/.test(String(r.type)))
			? parseInt(String(r.type), 10)
			: null;
		var src = trimStr(r.source || r._profile_id || (r._source === 'subscribe' ? 'legacy' : (r._source === 'manual' ? 'local' : r._source))) || 'local';
		var ident = trimStr(r.identity !== undefined && r.identity !== null ? r.identity : (r._identity || ''));
		var uid = trimStr(r.uid) || (ident ? (src + ':' + ident) : (loc !== null ? (src + ':loc' + String(loc)) : (src + ':new_' + shortDigest(r))));
		var credInfo = buildCredentialDigest(r);
		var stateVal = trimStr(r.state) || (typeNum === null ? 'invalid' : 'ready');
		return {
			locator: loc,
			uid: uid,
			source: src,
			identity: ident || null,
			name: redactText(strVal(r.name, loc !== null ? ('节点 #' + String(loc)) : '新节点'), secrets),
			localAliasOverride: Boolean(r.localAliasOverride),
			type: typeNum,
			protocolName: typeNum === null ? '未知/缺失协议' : (PROTOCOL_NAMES[String(typeNum)] || ('协议 #' + String(typeNum))),
			state: stateVal,
			ssObfs: strVal(r.ssObfs !== undefined ? r.ssObfs : r.ss_obfs, '0'),
			server: redactText(strVal(r.hy2_server || r.naive_server || r.anytls_server || r.server, ''), secrets),
			port: strVal(r.hy2_port || r.naive_port || r.anytls_port || r.port, ''),
			hy2_mport: strVal(r.hy2_mport, ''),
			hy2_obfs: strVal(r.hy2_obfs, ''),
			hy2_up: strVal(r.hy2_up, ''),
			hy2_dl: strVal(r.hy2_dl, ''),
			hy2_tfo_switch: strVal(r.hy2_tfo_switch, ''),
			hy2_cg_opt: strVal(r.hy2_cg_opt, ''),
			hy2_sni: strVal(r.hy2_sni, ''),
			xray_network: strVal(r.xray_network, ''),
			xray_xhttp_mode: strVal(r.xray_xhttp_mode, ''),
			xray_xhttp_extra: redactText(strVal(r.xray_xhttp_extra, ''), secrets),
			xray_xhttp_downlink: strVal(r.xray_xhttp_downlink, ''),
			allow_insecure: toBool(r.allow_insecure !== undefined ? r.allow_insecure : (r.hy2_ai || r.xray_allow_insecure || r.anytls_ai), false),
			dialerRaw: strVal(r.dialerRaw !== undefined ? r.dialerRaw : r._dialer_proxy, ''),
			dialerIdent: strVal(r.dialerIdent !== undefined ? r.dialerIdent : r._dialer_proxy_identity, ''),
			connectionDigest: buildConnectionDigest(r),
			credentialDigest: credInfo.digest,
			specialCharsCredential: credInfo.specialCharsDetected
		};
	}

	function hasSchema1NodeDefiningField(doc1) {
		for (var i = 0; i < NODE_DEFINING_SCHEMA1_FIELDS.length; i++) {
			var f = NODE_DEFINING_SCHEMA1_FIELDS[i];
			if (own(doc1, f) && trimStr(doc1[f]) !== '') return true;
		}
		return false;
	}

	function extractNodesFromKv(kv, opts) {
		opts = opts || {};
		var secrets = Array.isArray(opts.secrets) ? opts.secrets : collectSecretsFromKv(kv);
		var out = [];
		var i, k, m;
		if (Array.isArray(opts.nodes)) {
			for (i = 0; i < opts.nodes.length; i++) {
				if (!isObj(opts.nodes[i])) continue;
				out.push(normalizeNodeRecord(opts.nodes[i], i + 1, secrets));
			}
			return out;
		}
		kv = isObj(kv) ? kv : {};
		var schema = detectStorageSchema(kv, opts.schema);
		if (schema === 2) {
			var order = [];
			if (typeof kv.fss_node_order === 'string' && trimStr(kv.fss_node_order)) {
				var parts = kv.fss_node_order.split(',');
				for (i = 0; i < parts.length; i++) {
					var p = trimStr(parts[i]);
					if (/^[1-9]\d*$/.test(p) && order.indexOf(p) === -1) order.push(p);
				}
			}
			var allKeys = Object.keys(kv).sort();
			for (k = 0; k < allKeys.length; k++) {
				m = /^fss_node_([1-9]\d*)$/.exec(allKeys[k]);
				if (m && order.indexOf(m[1]) === -1) order.push(m[1]);
			}
			for (i = 0; i < order.length; i++) {
				var nid = order[i];
				var parsed = parseJsonOrBase64(kv['fss_node_' + nid]);
				if (!isObj(parsed)) continue;
				parsed.locator = parseInt(nid, 10);
				out.push(normalizeNodeRecord(parsed, parseInt(nid, 10), secrets));
			}
			return out;
		}

		/* Canonical Schema 1 extraction: require at least one node-defining field (type/name/server/__identity). */
		var byId = Object.create(null);
		var idList = [];
		var ks = Object.keys(kv).sort();
		for (k = 0; k < ks.length; k++) {
			var key = ks[k];
			if (key === 'ssconf_basic_node' || key.indexOf('ssconf_basic_') !== 0) continue;
			var rest = key.slice('ssconf_basic_'.length);
			m = /^(.+)_([1-9]\d*)$/.exec(rest);
			if (!m) continue;
			var fieldName = m[1];
			var idStr = m[2];
			if (!own(byId, idStr)) {
				byId[idStr] = {locator: parseInt(idStr, 10)};
				idList.push(parseInt(idStr, 10));
			}
			byId[idStr][fieldName] = kv[key];
		}
		idList.sort(function(a, b) { return a - b; });
		for (i = 0; i < idList.length; i++) {
			var doc1 = byId[String(idList[i])];
			if (!hasSchema1NodeDefiningField(doc1)) continue;
			if (!doc1._identity && doc1.identity) doc1._identity = doc1.identity;
			if (!doc1._dialer_proxy && doc1.dialer_proxy) doc1._dialer_proxy = doc1.dialer_proxy;
			if (!doc1._dialer_proxy_identity && doc1.dialer_proxy_identity) doc1._dialer_proxy_identity = doc1.dialer_proxy_identity;
			if (!doc1._profile_id && doc1.profile_id) doc1._profile_id = doc1.profile_id;
			if (!doc1._source && doc1.source) doc1._source = doc1.source;
			out.push(normalizeNodeRecord(doc1, idList[i], secrets));
		}
		return out;
	}

	/* Live DBus refs hydration (system, backup, fallback, shunt rules v4/v6, ipv6, webrtc) for real #106 Fss4Refs! */
	function resolveNodeUidByLocOrIdent(nodes, locRaw, identRaw) {
		var i;
		var idt = trimStr(identRaw);
		var locNum = /^[1-9]\d*$/.test(trimStr(locRaw)) ? parseInt(trimStr(locRaw), 10) : null;
		if (idt) {
			// A bare identity can occur in several subscriptions. A locator is not proof of ownership.
			var exact = [], matches = [];
			for (i = 0; i < nodes.length; i++) {
				if (nodes[i].uid === idt) exact.push(nodes[i]);
				if (nodes[i].identity === idt) matches.push(nodes[i]);
			}
			if (exact.length) matches = exact;
			if (matches.length === 1) return {uid: matches[0].uid, locator: matches[0].locator};
			if (matches.length > 1) {
				var unresolved = 'ambiguous:' + idt;
				while (nodes.some(function(node) { return node.uid === unresolved; })) unresolved += '_';
				return {uid: unresolved, locator: locNum};
			}
			return {uid: idt.indexOf(':') !== -1 ? idt : ('expected:' + idt), locator: locNum};
		}
		if (locNum !== null) {
			for (i = 0; i < nodes.length; i++) {
				if (nodes[i].locator === locNum) return {uid: nodes[i].uid, locator: nodes[i].locator};
			}
			return {uid: null, locator: locNum};
		}
		return {uid: null, locator: null};
	}

	function parseFrontSpec(nodes, dialerRaw, dialerIdent) {
		var d = trimStr(dialerRaw);
		var dl = d.toLowerCase();
		if (!d || dl === 'inherit') return {front: 'inherit', frontUid: null};
		if (dl === 'none' || dl === '0' || dl === 'direct') return {front: 'none', frontUid: null};
		var r = resolveNodeUidByLocOrIdent(nodes, d, dialerIdent);
		return {front: 'fixed', frontUid: r.uid || (r.locator !== null ? ('loc:' + String(r.locator)) : null)};
	}

	function extractRefsFromKv(kv, nodes, opts) {
		opts = opts || {};
		kv = isObj(kv) ? kv : {};
		nodes = Array.isArray(nodes) ? nodes : [];
		var schema = detectStorageSchema(kv, opts.schema);
		var out = [];

		/* 1. System node */
		var sysLocRaw = schema === 2 ? strVal(kv.fss_node_current || kv.ssconf_basic_node, '') : strVal(kv.ssconf_basic_node, '');
		var sysIdentRaw = strVal(kv.fss_node_current_identity || kv.fss_current_node_identity, '');
		if (trimStr(sysLocRaw) || trimStr(sysIdentRaw)) {
			var sysR = resolveNodeUidByLocOrIdent(nodes, sysLocRaw, sysIdentRaw);
			if (sysR.locator !== null) {
				out.push({owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: sysR.uid, locator: sysR.locator, front: 'inherit', frontUid: null});
			}
		}

		/* 2. Failover backup */
		var bkLocRaw = schema === 2 ? strVal(kv.fss_node_failover_backup || kv.ss_failover_s4_3, '') : strVal(kv.ss_failover_s4_3, '');
		var bkIdentRaw = strVal(kv.fss_node_failover_identity || kv.fss_failover_node_identity, '');
		if (trimStr(bkLocRaw) || trimStr(bkIdentRaw)) {
			var bkR = resolveNodeUidByLocOrIdent(nodes, bkLocRaw, bkIdentRaw);
			if (bkR.locator !== null) {
				out.push({owner: 'bk', role: 'backup', family: 'both', active: true, binding: 'fixed', uid: bkR.uid, locator: bkR.locator, front: 'inherit', frontUid: null});
			}
		}

		/* 3. Shunt default fallback */
		if (own(kv, 'ss_basic_shunt_default_node') || strVal(kv.ss_basic_mode, '') === '7') {
			var defRaw = trimStr(kv.ss_basic_shunt_default_node);
			var defUpper = defRaw.toUpperCase();
			var defFront = parseFrontSpec(nodes, kv.ss_basic_shunt_default_dialer_node, kv.ss_basic_shunt_default_dialer_node_identity);
			if (/^[1-9]\d*$/.test(defRaw)) {
				var defR = resolveNodeUidByLocOrIdent(nodes, defRaw, kv.ss_basic_shunt_default_node_identity);
				out.push({owner: 'def', role: 'fallback', family: 'both', active: true, binding: 'fixed', uid: defR.uid, locator: defR.locator, front: defFront.front, frontUid: defFront.frontUid});
			} else if (defUpper === 'DIRECT') {
				out.push({owner: 'def', role: 'fallback', family: 'both', active: true, binding: 'direct', uid: null, locator: null, front: 'none', frontUid: null});
			} else if (defUpper === 'REJECT' || defUpper === 'BLOCK') {
				out.push({owner: 'def', role: 'fallback', family: 'both', active: true, binding: 'reject', uid: null, locator: null, front: 'none', frontUid: null});
			} else if (out.length > 0) {
				out.push({owner: 'def', role: 'fallback', family: 'both', active: true, binding: 'follow', uid: null, locator: null, front: defFront.front, frontUid: defFront.frontUid});
			}
		}

		/* 4. Shunt rules (IPv4 & IPv6 service branches) */
		if (kv.ss_basic_shunt_rules) {
			var rules = parseJsonOrBase64(kv.ss_basic_shunt_rules);
			if (Array.isArray(rules)) {
				for (var ri = 0; ri < rules.length; ri++) {
					var rule = rules[ri];
					if (!isObj(rule)) continue;
					var owner = trimStr(rule.id || rule.ruleId || ('rule_' + String(ri + 1))).replace(/[^A-Za-z0-9._:-]/g, '_') || ('rule_' + String(ri + 1));
					var active = rule.enabled === undefined ? true : String(rule.enabled) !== '0' && rule.enabled !== false;
					var tRaw = trimStr(rule.target_node_id || rule.target);
					var tUpper = tRaw.toUpperCase();
					var f4 = parseFrontSpec(nodes, rule.dialer_node_id, rule.dialer_node_identity);
					if (/^[1-9]\d*$/.test(tRaw)) {
						var r4 = resolveNodeUidByLocOrIdent(nodes, tRaw, rule.target_node_identity);
						out.push({owner: owner, role: 'service', family: '4', active: active, binding: 'fixed', uid: r4.uid, locator: r4.locator, front: f4.front, frontUid: f4.frontUid});
					} else if (tUpper === 'DIRECT') {
						out.push({owner: owner, role: 'service', family: '4', active: active, binding: 'direct', uid: null, locator: null, front: 'none', frontUid: null});
					} else if (tUpper === 'REJECT' || tUpper === 'BLOCK') {
						out.push({owner: owner, role: 'service', family: '4', active: active, binding: 'reject', uid: null, locator: null, front: 'none', frontUid: null});
					}
					var v6Mode = trimStr(rule.ipv6_mode).toLowerCase();
					var t6Raw = trimStr(rule.ipv6_node_id);
					var f6 = parseFrontSpec(nodes, rule.ipv6_dialer_node_id, rule.ipv6_dialer_node_identity);
					if (v6Mode === 'node' && /^[1-9]\d*$/.test(t6Raw)) {
						var r6 = resolveNodeUidByLocOrIdent(nodes, t6Raw, rule.ipv6_node_identity);
						out.push({owner: owner, role: 'service', family: '6', active: active, binding: 'fixed', uid: r6.uid, locator: r6.locator, front: f6.front, frontUid: f6.frontUid});
					} else if (v6Mode === 'reject') {
						out.push({owner: owner, role: 'service', family: '6', active: active, binding: 'reject', uid: null, locator: null, front: 'none', frontUid: null});
					}
				}
			}
		}

		/* 5. Global IPv6 outbound fixed node */
		if (String(kv.ss_basic_proxy_ipv6 || '0') === '1' && trimStr(kv.ss_basic_proxy_ipv6_outbound) === 'node' && /^[1-9]\d*$/.test(trimStr(kv.ss_basic_proxy_ipv6_node))) {
			var v6R = resolveNodeUidByLocOrIdent(nodes, kv.ss_basic_proxy_ipv6_node, kv.ss_basic_proxy_ipv6_node_identity);
			if (v6R.locator !== null) {
				out.push({owner: 'v6', role: 'ipv6', family: '6', active: true, binding: 'fixed', uid: v6R.uid, locator: v6R.locator, front: 'inherit', frontUid: null});
			}
		}

		/* 6. WebRTC proxy forward ref */
		if (String(kv.ss_basic_block_webrtc || '0') === '1' && trimStr(kv.ss_basic_block_webrtc_action).toLowerCase() === 'proxy') {
			var wNodeRaw = trimStr(kv.ss_basic_block_webrtc_node);
			if (!wNodeRaw) {
				out.push({owner: 'rtc', role: 'webrtc', family: '4', active: true, binding: 'follow', uid: null, locator: null, front: 'inherit', frontUid: null});
			} else {
				var wR = resolveNodeUidByLocOrIdent(nodes, wNodeRaw, kv.ss_basic_block_webrtc_node_identity);
				if (wR.locator !== null) {
					out.push({owner: 'rtc', role: 'webrtc', family: '4', active: true, binding: 'fixed', uid: wR.uid, locator: wR.locator, front: 'inherit', frontUid: null});
				}
			}
		}

		return out;
	}

	function parseProfileRawRecord(id, rawObj, stateObj, secrets) {
		var p = isObj(rawObj) ? rawObj : {};
		var st = isObj(stateObj) ? stateObj : {};
		var dl = isObj(p.download) ? p.download : {};
		var ua = isObj(p.ua) ? p.ua : {};
		var flt = isObj(p.filter) ? p.filter : {};
		var flg = isObj(p.flags) ? p.flags : {};
		var hy2 = isObj(p.hy2) ? p.hy2 : {};
		var sch = isObj(p.schedule) ? p.schedule : {};

		var explicitFields = Object.create(null);
		function readField(nestedObj, nestedKey, flatKey) {
			if (nestedObj && own(nestedObj, nestedKey) && nestedObj[nestedKey] !== undefined && nestedObj[nestedKey] !== null) {
				return {present: true, value: nestedObj[nestedKey]};
			}
			if (flatKey && own(p, flatKey) && p[flatKey] !== undefined && p[flatKey] !== null) {
				return {present: true, value: p[flatKey]};
			}
			return {present: false, value: undefined};
		}

		var rName = readField(null, null, 'name');
		var rUrl = readField(null, null, 'url');
		var rEnabled = readField(null, null, 'enabled');
		var rSubMode = readField(null, null, 'subscribe_mode');
		var rPolicy = readField(dl, 'policy', 'download_policy');
		var rUaMode = readField(ua, 'mode', 'ua_mode');
		var rUaPreset = readField(ua, 'preset', 'ua_preset');
		var rUaCustom = readField(ua, 'custom', 'ua_custom');
		var rExclude = readField(flt, 'exclude', 'exclude');
		var rInclude = readField(flt, 'include', 'include');
		var rAllowIns = readField(flg, 'allow_insecure', 'allow_insecure');
		var rHy2Up = readField(hy2, 'up', 'hy2_up');
		var rHy2Dl = readField(hy2, 'dl', 'hy2_dl');
		var rHy2Tfo = readField(hy2, 'tfo_switch', 'hy2_tfo_switch');
		var rHy2Cg = readField(hy2, 'cg_opt', 'hy2_cg_opt');
		var rSchEn = readField(sch, 'enabled', 'schedule_enabled');
		var rSchType = readField(sch, 'type', 'schedule_type');
		var rSchWeek = readField(sch, 'week', 'schedule_week');
		var rSchDay = readField(sch, 'day', 'schedule_day');
		var rSchHour = readField(sch, 'hour', 'schedule_hour');
		var rSchMin = readField(sch, 'minute', 'schedule_minute');
		var rSchIv = readField(sch, 'interval_value', 'schedule_interval_value');
		var rSchIu = readField(sch, 'interval_unit', 'schedule_interval_unit');
		var rSchCh = readField(sch, 'custom_hours', 'schedule_custom_hours');

		if (rName.present) explicitFields.name = true;
		if (rUrl.present) explicitFields.url = true;
		if (rEnabled.present) explicitFields.enabled = true;
		if (rSubMode.present && rSubMode.value !== 'inherit') explicitFields.subscribe_mode = true;
		if (rPolicy.present && rPolicy.value !== 'inherit') explicitFields.download_policy = true;
		if (rUaMode.present && rUaMode.value !== 'inherit') explicitFields.ua_mode = true;
		if (rUaPreset.present && rUaPreset.value !== 'inherit') explicitFields.ua_preset = true;
		if (rUaCustom.present) explicitFields.ua_custom = true;
		if (rExclude.present && rExclude.value !== 'inherit') explicitFields.exclude = true;
		if (rInclude.present && rInclude.value !== 'inherit') explicitFields.include = true;
		if (rAllowIns.present && rAllowIns.value !== 'inherit') explicitFields.allow_insecure = true;
		if (rHy2Up.present && rHy2Up.value !== 'inherit') explicitFields.hy2_up = true;
		if (rHy2Dl.present && rHy2Dl.value !== 'inherit') explicitFields.hy2_dl = true;
		if (rHy2Tfo.present && rHy2Tfo.value !== 'inherit') explicitFields.hy2_tfo_switch = true;
		if (rHy2Cg.present && rHy2Cg.value !== 'inherit') explicitFields.hy2_cg_opt = true;
		if (rSchEn.present) explicitFields.schedule_enabled = true;
		if (rSchType.present) explicitFields.schedule_type = true;
		if (rSchWeek.present) explicitFields.schedule_week = true;
		if (rSchDay.present) explicitFields.schedule_day = true;
		if (rSchHour.present) explicitFields.schedule_hour = true;
		if (rSchMin.present) explicitFields.schedule_minute = true;
		if (rSchIv.present) explicitFields.schedule_interval_value = true;
		if (rSchIu.present) explicitFields.schedule_interval_unit = true;
		if (rSchCh.present) explicitFields.schedule_custom_hours = true;

		var rawUrl = rUrl.present ? strVal(rUrl.value, '') : '';
		var pid = trimStr(p.id || id);
		var rawSchType = rSchType.present ? String(rSchType.value) : '1';
		if (rawSchType === '0' || rawSchType === '') rawSchType = '1';

		/* Preserve raw interval value WITHOUT silent truncation (24-30 hours stays 24-30 until user explicitly fixes!). */
		var rec = {
			id: pid,
			name: rName.present ? strVal(rName.value, '') : ('订阅 ' + pid),
			_rawUrl: rawUrl,
			urlDigest: rawUrl ? ('url:' + shortDigest(rawUrl)) : 'url:none',
			urlMasked: maskUrlForDisplay(rawUrl, secrets),
			isLocalImport: !trimStr(rawUrl),
			enabled: rEnabled.present ? toBool(rEnabled.value, true) : true,
			subscribe_mode: explicitFields.subscribe_mode ? String(rSubMode.value) : 'inherit',
			download_policy: explicitFields.download_policy ? String(rPolicy.value).toLowerCase() : 'inherit',
			ua_mode: explicitFields.ua_mode ? String(rUaMode.value).toLowerCase() : 'inherit',
			ua_preset: explicitFields.ua_preset ? String(rUaPreset.value).toLowerCase() : 'inherit',
			ua_custom: rUaCustom.present ? String(rUaCustom.value) : '',
			exclude: explicitFields.exclude ? String(rExclude.value) : undefined,
			include: explicitFields.include ? String(rInclude.value) : undefined,
			allow_insecure: explicitFields.allow_insecure ? toBool(rAllowIns.value, false) : undefined,
			hy2_up: explicitFields.hy2_up ? String(rHy2Up.value) : undefined,
			hy2_dl: explicitFields.hy2_dl ? String(rHy2Dl.value) : undefined,
			hy2_tfo_switch: explicitFields.hy2_tfo_switch ? String(rHy2Tfo.value) : 'inherit',
			hy2_cg_opt: explicitFields.hy2_cg_opt ? String(rHy2Cg.value).toLowerCase() : 'inherit',
			schedule_enabled: rSchEn.present ? toBool(rSchEn.value, false) : false,
			schedule_type: rawSchType,
			schedule_week: rSchWeek.present ? String(rSchWeek.value) : '1',
			schedule_day: rSchDay.present ? String(rSchDay.value) : '7',
			schedule_hour: rSchHour.present ? String(rSchHour.value) : '3',
			schedule_minute: rSchMin.present ? String(rSchMin.value) : '5',
			schedule_interval_value: rSchIv.present ? String(rSchIv.value) : '1',
			schedule_interval_unit: rSchIu.present ? String(rSchIu.value) : '2',
			schedule_custom_hours: rSchCh.present ? String(rSchCh.value) : '',
			xhttp_downlink_policy: strVal(p.xhttp_downlink_policy, 'auto'),
			explicitFields: explicitFields,
			last_ok_ts: Number(st.last_ok_ts !== undefined ? st.last_ok_ts : (p.last_ok_ts || 0)) || 0,
			last_error_ts: Number(st.last_error_ts !== undefined ? st.last_error_ts : (p.last_error_ts || 0)) || 0,
			last_error: redactText(strVal(st.last_error !== undefined ? st.last_error : (p.last_error || ''), ''), secrets),
			last_group: redactText(strVal(st.last_group !== undefined ? st.last_group : (p.last_group || ''), ''), secrets),
			last_parser_version: strVal(st.last_parser_version || p.last_parser_version || '', ''),
			last_input_fingerprint: strVal(st.last_input_fingerprint || p.last_input_fingerprint || '', ''),
			last_filter_digest: strVal(st.last_filter_digest || p.last_filter_digest || '', ''),
			last_policy_digest: strVal(st.last_policy_digest || p.last_policy_digest || '', ''),
			last_content_digest: strVal(st.last_content_digest || p.last_content_digest || '', ''),
			scheduleStatus: strVal(st.schedule_status || p.scheduleStatus || '', ''),
			scheduleFailureReason: redactText(strVal(st.schedule_failure_reason || p.scheduleFailureReason || '', ''), secrets),
			activeSchedule: isObj(p.activeSchedule) ? deepClone(p.activeSchedule) : null
		};
		return rec;
	}

	function extractProfilesFromKv(kv, opts) {
		opts = opts || {};
		var secrets = Array.isArray(opts.secrets) ? opts.secrets : collectSecretsFromKv(kv);
		var list = [];
		var seen = Object.create(null);
		var i;
		if (Array.isArray(opts.profiles)) {
			for (i = 0; i < opts.profiles.length; i++) {
				var rawP = opts.profiles[i];
				if (!isObj(rawP)) continue;
				var id = trimStr(rawP.id || ('prof_' + String(i + 1)));
				if (own(seen, id)) continue;
				seen[id] = true;
				list.push(parseProfileRawRecord(id, rawP, rawP.state || null, secrets));
			}
			return list;
		}
		kv = isObj(kv) ? kv : {};
		var idOrder = [];
		if (typeof kv.ss_subprof_ids === 'string' && trimStr(kv.ss_subprof_ids)) {
			var parts = kv.ss_subprof_ids.split(',');
			for (i = 0; i < parts.length; i++) {
				var pid = trimStr(parts[i]);
				if (pid && idOrder.indexOf(pid) === -1) idOrder.push(pid);
			}
		}
		var ks = Object.keys(kv).sort();
		for (i = 0; i < ks.length; i++) {
			var m = /^ss_subprof_([A-Za-z0-9._-]+)$/.exec(ks[i]);
			if (!m) continue;
			var cand = m[1];
			if (cand === 'ids' || /_state$/.test(cand)) continue;
			if (idOrder.indexOf(cand) === -1) idOrder.push(cand);
		}
		for (i = 0; i < idOrder.length; i++) {
			var idKey = idOrder[i];
			var recParsed = parseJsonOrBase64(kv['ss_subprof_' + idKey]);
			if (!isObj(recParsed)) continue;
			var stParsed = parseJsonOrBase64(kv['ss_subprof_' + idKey + '_state']);
			if (own(seen, idKey)) continue;
			seen[idKey] = true;
			list.push(parseProfileRawRecord(idKey, recParsed, stParsed, secrets));
		}
		return list;
	}

	/* ---------------- Provenance Model (profile vs legacy_default vs current_edit) ---------------- */

	function defaultValueForProfileField(field, defaultsValues) {
		var d = isObj(defaultsValues) ? defaultsValues : DEFAULTS_BASELINE;
		if (field === 'subscribe_mode') return strVal(d.ssr_subscribe_mode, '2') || '2';
		if (field === 'download_policy') return mapLegacyPolicyToProfile(d.ss_basic_online_links_proxy);
		if (field === 'ua_mode') return 'fixed';
		if (field === 'ua_preset') return mapLegacyUaToPreset(d.ss_basic_online_ua);
		if (field === 'ua_custom') return '';
		if (field === 'exclude') return strVal(d.ss_basic_exclude, '');
		if (field === 'include') return strVal(d.ss_basic_include, '');
		if (field === 'allow_insecure') return toBool(d.ss_basic_sub_ai, false);
		if (field === 'hy2_up') return strVal(d.ss_basic_hy2_up_speed, '');
		if (field === 'hy2_dl') return strVal(d.ss_basic_hy2_dl_speed, '');
		if (field === 'hy2_tfo_switch') return strVal(d.ss_basic_hy2_tfo_switch, '2') || '2';
		if (field === 'hy2_cg_opt') return strVal(d.ss_basic_hy2_cg_opt, 'bbr') || 'bbr';
		return '';
	}

	function resolveProfileEffectiveFields(profile, defaultsValues, editDraft, secrets) {
		var p = isObj(profile) ? profile : {};
		var exp = isObj(p.explicitFields) ? p.explicitFields : {};
		var ed = isObj(editDraft) ? editDraft : null;
		var out = {};
		var fields = [
			'name', 'url', 'enabled', 'subscribe_mode', 'download_policy',
			'ua_mode', 'ua_preset', 'ua_custom', 'exclude', 'include', 'allow_insecure',
			'hy2_up', 'hy2_dl', 'hy2_tfo_switch', 'hy2_cg_opt',
			'schedule_enabled', 'schedule_type', 'schedule_week', 'schedule_day',
			'schedule_interval_value', 'schedule_interval_unit', 'schedule_custom_hours',
			'schedule_hour', 'schedule_minute'
		];
		for (var i = 0; i < fields.length; i++) {
			var f = fields[i];
			var isInhField = includes(INHERITABLE_PROFILE_FIELDS, f);
			var hasExplicit = Boolean(exp[f]);
			var baseVal;
			var baseProv;
			var valueState;
			if (f === 'url') {
				var rawU = strVal(p._rawUrl, '');
				baseVal = maskUrlForDisplay(rawU, secrets);
				baseProv = 'profile';
				valueState = rawU ? 'explicit_value' : 'explicit_empty';
			} else if (hasExplicit && p[f] !== 'inherit' && p[f] !== undefined) {
				baseVal = p[f];
				baseProv = 'profile';
				if (baseVal === '') valueState = 'explicit_empty';
				else if (baseVal === false) valueState = 'explicit_disabled';
				else valueState = 'explicit_value';
			} else if (isInhField) {
				baseVal = defaultValueForProfileField(f, defaultsValues);
				baseProv = 'legacy_default';
				valueState = p[f] === 'inherit' ? 'explicit_inherit' : 'inherited';
			} else {
				baseVal = p[f] !== undefined ? p[f] : '';
				baseProv = 'profile';
				if (baseVal === '') valueState = 'explicit_empty';
				else if (baseVal === false) valueState = 'explicit_disabled';
				else valueState = 'explicit_value';
			}

			var effVal = baseVal;
			var prov = baseProv;
			var touched = Boolean(ed && ed._touched && ed._touched[f]);
			if (ed && own(ed, f) && ed[f] !== undefined) {
				if (f === 'url') {
					var edUrl = trimStr(ed.url);
					if (edUrl && edUrl !== strVal(p._rawUrl, '')) {
						effVal = maskUrlForDisplay(edUrl, secrets);
						prov = 'current_edit';
						valueState = 'explicit_value';
					}
				} else if (ed[f] === 'inherit' && isInhField) {
					var inhVal = defaultValueForProfileField(f, defaultsValues);
					if (baseProv === 'profile' && touched) {
						prov = 'current_edit';
						valueState = 'explicit_inherit';
					} else {
						prov = 'legacy_default';
						valueState = touched ? 'explicit_inherit' : valueState;
					}
					effVal = inhVal;
				} else if (touched || (!isInhField && ed[f] !== baseVal)) {
					effVal = ed[f];
					if (baseProv === 'legacy_default' || ed[f] !== baseVal) {
						prov = 'current_edit';
					}
					if (effVal === '') valueState = 'explicit_empty';
					else if (effVal === false) valueState = 'explicit_disabled';
					else valueState = 'explicit_value';
				}
			}

			out[f] = {
				field: f,
				controlId: PROFILE_CONTROL_MAP[f] || f,
				label: PROFILE_FIELD_LABELS[f] || f,
				value: effVal,
				displayValue: typeof effVal === 'boolean' ? (effVal ? '开启' : '关闭') : (effVal === '' ? '（显式空值）' : redactText(String(effVal), secrets)),
				provenance: prov,
				provenanceLabel: prov === 'current_edit' ? '本次编辑' : (prov === 'legacy_default' ? '旧版默认值' : '档案显式值'),
				valueState: valueState,
				isInherited: prov === 'legacy_default' || valueState === 'explicit_inherit',
				legacyKey: PROFILE_TO_DEFAULT_MAP[f] || null
			};
		}
		return out;
	}

	/* ---------------- Schedule Engine (5 Profile Modes + Legacy Weekly) ---------------- */

	function daysInMonthUtc(year, month1to12) {
		return new Date(Date.UTC(year, month1to12, 0)).getUTCDate();
	}

	function parseCustomHoursList(raw) {
		var s = trimStr(raw);
		if (!s) return {ok: false, code: 'EMPTY_CUSTOM_HOURS', message: '自定义更新小时不能为空，请填写 0–23 并用英文逗号分隔。', hours: []};
		if (!/^[0-9,]+$/.test(s) || s.indexOf(',,') !== -1 || s.charAt(0) === ',' || s.charAt(s.length - 1) === ',') {
			return {ok: false, code: 'INVALID_CUSTOM_HOURS', message: '自定义小时格式非法：仅允许 0–23 的整数并用英文逗号分隔。', hours: []};
		}
		var parts = s.split(',');
		var seen = Object.create(null);
		var hours = [];
		for (var i = 0; i < parts.length; i++) {
			if (!/^[0-9]+$/.test(parts[i])) {
				return {ok: false, code: 'INVALID_CUSTOM_HOURS', message: '自定义小时包含非数字项：' + parts[i], hours: []};
			}
			var n = parseInt(parts[i], 10);
			if (!isFinite(n) || n < 0 || n > 23) {
				return {ok: false, code: 'INVALID_CUSTOM_HOURS', message: '自定义小时超出 0–23 范围：' + String(n), hours: []};
			}
			if (!own(seen, String(n))) {
				seen[String(n)] = true;
				hours.push(n);
			}
		}
		hours.sort(function(a, b) { return a - b; });
		return {ok: true, code: null, message: '', hours: hours};
	}

	function validateSchedule(sch) {
		var s = isObj(sch) ? sch : {};
		var enabled = toBool(s.enabled !== undefined ? s.enabled : s.schedule_enabled, false);
		var type = trimStr(s.type !== undefined ? s.type : s.schedule_type) || '1';
		var week = trimStr(s.week !== undefined ? s.week : s.schedule_week) || '1';
		var day = trimStr(s.day !== undefined ? s.day : s.schedule_day) || '7';
		var hour = trimStr(s.hour !== undefined ? s.hour : s.schedule_hour) || '3';
		var minute = trimStr(s.minute !== undefined ? s.minute : s.schedule_minute) || '5';
		var ivRaw = trimStr(s.interval_value !== undefined ? s.interval_value : s.schedule_interval_value) || '1';
		var iu = trimStr(s.interval_unit !== undefined ? s.interval_unit : s.schedule_interval_unit) || '2';
		var customHoursRaw = trimStr(s.custom_hours !== undefined ? s.custom_hours : s.schedule_custom_hours);

		var errors = [];
		var warnings = [];
		var legacyOverflowHours = false;
		var legacyEffectiveHours = null;
		var shortMonthBehavior = null;
		var shortMonthExplanation = '';
		var isShortMonthDay = false;
		var cronExpr = '';
		var summary = '';

		var hourNum = /^[0-9]+$/.test(hour) ? parseInt(hour, 10) : -1;
		var minNum = /^[0-9]+$/.test(minute) ? parseInt(minute, 10) : -1;
		var dayNum = /^[0-9]+$/.test(day) ? parseInt(day, 10) : -1;
		var weekNum = /^[0-9]+$/.test(week) ? parseInt(week, 10) : -1;
		var ivNum = /^[0-9]+$/.test(ivRaw) ? parseInt(ivRaw, 10) : -1;

		/* Always detect legacy 24-30 hours overflow, preserving raw value without silent truncation! */
		if (type === '4' && iu === '2' && ivNum >= 24 && ivNum <= 30) {
			legacyOverflowHours = true;
			legacyEffectiveHours = 23;
			warnings.push({
				code: 'LEGACY_INTERVAL_HOURS_OVERFLOW',
				field: 'submgr_profile_schedule_interval_value',
				rawValue: ivNum,
				legacyEffectiveValue: 23,
				message: '旧配置每隔 ' + String(ivNum) + ' 小时超出合法范围（1–23），旧调度器历史有效值为 23 小时；' +
					(enabled ? '请显式修正为 1–23 小时或改用天/每天后再保存（不静默截断）。' : '当前计划已停用可保存，重新启用前须修正为 1–23 小时（不静默截断）。')
			});
		}

		if (type === '3' && dayNum >= 29 && dayNum <= 31) {
			isShortMonthDay = true;
			shortMonthBehavior = 'skip_missing_day';
			if (dayNum === 31) {
				shortMonthExplanation = '每月 31 日：遇到没有 31 日的短月（2/4/6/9/11 月）时，cron 调度器将跳过该月并顺延至下一个含 31 日的月份（不会自动提前到月末）。';
			} else if (dayNum === 30) {
				shortMonthExplanation = '每月 30 日：遇到 2 月（28/29 天）无 30 日时，cron 调度器将跳过 2 月并顺延至 3 月 30 日（不会自动提前到 2 月末）。';
			} else {
				shortMonthExplanation = '每月 29 日：平年 2 月无 29 日时，cron 调度器将跳过 2 月并顺延至 3 月 29 日。';
			}
		}

		/* Disabled schedule must NEVER deadlock saving even if legacy 24-30h value is stored (keep advisory warning only). */
		if (!enabled) {
			return {
				ok: true,
				enabled: false,
				type: type,
				cronExpr: '',
				summary: legacyOverflowHours ? ('定时更新已关闭（旧值 ' + String(ivNum) + ' 小时，重启用前须修正为 1–23）') : '定时更新已关闭',
				legacyOverflowHours: legacyOverflowHours,
				legacyEffectiveHours: legacyEffectiveHours,
				requiresExplicitFix: legacyOverflowHours,
				isShortMonthDay: isShortMonthDay,
				shortMonthBehavior: shortMonthBehavior,
				shortMonthExplanation: shortMonthExplanation,
				errors: [],
				warnings: warnings
			};
		}

		if (!includes(['1', '2', '3', '4', '5'], type)) {
			errors.push({code: 'INVALID_SCHEDULE_TYPE', field: 'submgr_profile_schedule_type', message: '不支持的更新频率类型：' + type});
		}

		if (type === '1') {
			if (hourNum < 0 || hourNum > 23) errors.push({code: 'INVALID_SCHEDULE_HOUR', field: 'submgr_profile_schedule_hour', message: '小时必须在 0–23 之间。'});
			if (minNum < 0 || minNum > 59) errors.push({code: 'INVALID_SCHEDULE_MINUTE', field: 'submgr_profile_schedule_minute', message: '分钟必须在 0–59 之间。'});
			if (!errors.length) {
				cronExpr = String(minNum) + ' ' + String(hourNum) + ' * * *';
				summary = '每天 ' + pad2(hourNum) + ':' + pad2(minNum);
			}
		} else if (type === '2') {
			if (weekNum < 1 || weekNum > 7) errors.push({code: 'INVALID_SCHEDULE_WEEK', field: 'submgr_profile_schedule_week', message: '星期必须在 1–7（周一至周日）之间。'});
			if (hourNum < 0 || hourNum > 23) errors.push({code: 'INVALID_SCHEDULE_HOUR', field: 'submgr_profile_schedule_hour', message: '小时必须在 0–23 之间。'});
			if (minNum < 0 || minNum > 59) errors.push({code: 'INVALID_SCHEDULE_MINUTE', field: 'submgr_profile_schedule_minute', message: '分钟必须在 0–59 之间。'});
			if (!errors.length) {
				var cronWeek = weekNum === 7 ? '0' : String(weekNum);
				var wkLabel = SCHEDULE_WEEKS[weekNum - 1] ? ('周' + SCHEDULE_WEEKS[weekNum - 1][1]) : ('周' + week);
				cronExpr = String(minNum) + ' ' + String(hourNum) + ' * * ' + cronWeek;
				summary = '每' + wkLabel + ' ' + pad2(hourNum) + ':' + pad2(minNum);
			}
		} else if (type === '3') {
			if (dayNum < 1 || dayNum > 31) errors.push({code: 'INVALID_SCHEDULE_DAY', field: 'submgr_profile_schedule_day', message: '每月日期必须在 1–31 之间。'});
			if (hourNum < 0 || hourNum > 23) errors.push({code: 'INVALID_SCHEDULE_HOUR', field: 'submgr_profile_schedule_hour', message: '小时必须在 0–23 之间。'});
			if (minNum < 0 || minNum > 59) errors.push({code: 'INVALID_SCHEDULE_MINUTE', field: 'submgr_profile_schedule_minute', message: '分钟必须在 0–59 之间。'});
			if (!errors.length) {
				cronExpr = String(minNum) + ' ' + String(hourNum) + ' ' + String(dayNum) + ' * *';
				summary = '每月 ' + String(dayNum) + ' 日 ' + pad2(hourNum) + ':' + pad2(minNum);
			}
		} else if (type === '4') {
			if (!includes(['1', '2', '3'], iu)) {
				errors.push({code: 'INVALID_INTERVAL_UNIT', field: 'submgr_profile_schedule_interval_unit', message: '间隔单位必须为分钟、小时或天。'});
			} else if (iu === '1') {
				if (ivNum < 1 || ivNum > 30) {
					errors.push({code: 'INVALID_INTERVAL_MINUTES', field: 'submgr_profile_schedule_interval_value', message: '每隔分钟必须在 1–30 之间。'});
				} else {
					cronExpr = '*/' + String(ivNum) + ' * * * *';
					summary = '每隔 ' + String(ivNum) + ' 分钟';
				}
			} else if (iu === '2') {
				if (legacyOverflowHours) {
					errors.push({
						code: 'LEGACY_INTERVAL_HOURS_OVERFLOW',
						field: 'submgr_profile_schedule_interval_value',
						message: warnings[0].message,
						rawValue: ivNum,
						legacyEffectiveValue: 23
					});
				} else if (ivNum < 1 || ivNum > 23) {
					errors.push({code: 'INVALID_INTERVAL_HOURS', field: 'submgr_profile_schedule_interval_value', message: '每隔小时必须在 1–23 之间。'});
				}
				if (minNum < 0 || minNum > 59) errors.push({code: 'INVALID_SCHEDULE_MINUTE', field: 'submgr_profile_schedule_minute', message: '分钟必须在 0–59 之间。'});
				if (!errors.length) {
					cronExpr = String(minNum) + ' */' + String(ivNum) + ' * * *';
					summary = '每隔 ' + String(ivNum) + ' 小时（第 ' + pad2(minNum) + ' 分）';
				}
			} else if (iu === '3') {
				if (ivNum < 1 || ivNum > 30) errors.push({code: 'INVALID_INTERVAL_DAYS', field: 'submgr_profile_schedule_interval_value', message: '每隔天数必须在 1–30 之间。'});
				if (hourNum < 0 || hourNum > 23) errors.push({code: 'INVALID_SCHEDULE_HOUR', field: 'submgr_profile_schedule_hour', message: '小时必须在 0–23 之间。'});
				if (minNum < 0 || minNum > 59) errors.push({code: 'INVALID_SCHEDULE_MINUTE', field: 'submgr_profile_schedule_minute', message: '分钟必须在 0–59 之间。'});
				if (!errors.length) {
					cronExpr = String(minNum) + ' ' + String(hourNum) + ' */' + String(ivNum) + ' * *';
					summary = '每隔 ' + String(ivNum) + ' 天 ' + pad2(hourNum) + ':' + pad2(minNum);
				}
			}
		} else if (type === '5') {
			var parsedH = parseCustomHoursList(customHoursRaw);
			if (!parsedH.ok) {
				errors.push({code: parsedH.code, field: 'submgr_profile_schedule_custom_hours', message: parsedH.message});
			}
			if (minNum < 0 || minNum > 59) {
				errors.push({code: 'INVALID_SCHEDULE_MINUTE', field: 'submgr_profile_schedule_minute', message: '分钟必须在 0–59 之间。'});
			}
			if (!errors.length) {
				cronExpr = String(minNum) + ' ' + parsedH.hours.join(',') + ' * * *';
				summary = '每天 ' + parsedH.hours.join(',') + ' 时 ' + pad2(minNum) + ' 分';
			}
		}

		return {
			ok: errors.length === 0,
			enabled: true,
			type: type,
			cronExpr: cronExpr,
			summary: summary || (legacyOverflowHours ? ('旧配置每隔 ' + String(ivNum) + ' 小时（历史有效 23，待修正）') : '计划参数无效'),
			legacyOverflowHours: legacyOverflowHours,
			legacyEffectiveHours: legacyEffectiveHours,
			requiresExplicitFix: legacyOverflowHours,
			isShortMonthDay: isShortMonthDay,
			shortMonthBehavior: shortMonthBehavior,
			shortMonthExplanation: shortMonthExplanation,
			errors: errors,
			warnings: warnings
		};
	}

	function formatUtcDateIso(d) {
		return String(d.getUTCFullYear()) + '-' + pad2(d.getUTCMonth() + 1) + '-' + pad2(d.getUTCDate()) +
			'T' + pad2(d.getUTCHours()) + ':' + pad2(d.getUTCMinutes()) + ':00Z';
	}

	function computeNextRun(sch, nowInput) {
		var val = validateSchedule(sch);
		var baseMs = typeof nowInput === 'number' ? nowInput : (nowInput instanceof Date ? nowInput.getTime() : Date.now());
		var now = new Date(baseMs);
		if (!val.enabled) {
			return {
				scheduled: false,
				nextRunAt: null,
				cronExpr: '',
				summary: val.summary,
				shortMonthSkipped: false,
				shortMonthBehavior: val.shortMonthBehavior,
				shortMonthExplanation: val.shortMonthExplanation,
				legacyOverflowHours: val.legacyOverflowHours,
				legacyEffectiveHours: val.legacyEffectiveHours
			};
		}
		if (!val.ok) {
			return {
				scheduled: false,
				nextRunAt: null,
				cronExpr: val.legacyOverflowHours ? (strVal(sch.minute !== undefined ? sch.minute : sch.schedule_minute, '5') + ' */23 * * *') : '',
				summary: val.summary,
				shortMonthSkipped: false,
				shortMonthBehavior: val.shortMonthBehavior,
				shortMonthExplanation: val.shortMonthExplanation,
				legacyOverflowHours: val.legacyOverflowHours,
				legacyEffectiveHours: val.legacyEffectiveHours,
				error: val.errors[0] || null
			};
		}

		var s = isObj(sch) ? sch : {};
		var type = val.type;
		var weekNum = parseInt(trimStr(s.week !== undefined ? s.week : s.schedule_week) || '1', 10);
		var dayNum = parseInt(trimStr(s.day !== undefined ? s.day : s.schedule_day) || '7', 10);
		var hourNum = parseInt(trimStr(s.hour !== undefined ? s.hour : s.schedule_hour) || '3', 10);
		var minNum = parseInt(trimStr(s.minute !== undefined ? s.minute : s.schedule_minute) || '5', 10);
		var ivNum = parseInt(trimStr(s.interval_value !== undefined ? s.interval_value : s.schedule_interval_value) || '1', 10);
		var iu = trimStr(s.interval_unit !== undefined ? s.interval_unit : s.schedule_interval_unit) || '2';
		var customHoursRaw = trimStr(s.custom_hours !== undefined ? s.custom_hours : s.schedule_custom_hours);

		/* Advance to next whole minute strictly after now. */
		var start = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate(), now.getUTCHours(), now.getUTCMinutes() + 1, 0, 0));
		var nextDate = null;
		var shortMonthSkipped = false;
		var skippedMonths = [];
		var y, m, dim, cand, i;

		if (type === '1') {
			cand = new Date(Date.UTC(start.getUTCFullYear(), start.getUTCMonth(), start.getUTCDate(), hourNum, minNum, 0, 0));
			if (cand.getTime() < start.getTime()) cand.setUTCDate(cand.getUTCDate() + 1);
			nextDate = cand;
		} else if (type === '2') {
			var targetDow = weekNum === 7 ? 0 : weekNum;
			for (i = 0; i < 8; i++) {
				cand = new Date(Date.UTC(start.getUTCFullYear(), start.getUTCMonth(), start.getUTCDate() + i, hourNum, minNum, 0, 0));
				if (cand.getUTCDay() === targetDow && cand.getTime() >= start.getTime()) {
					nextDate = cand;
					break;
				}
			}
		} else if (type === '3') {
			y = start.getUTCFullYear();
			m = start.getUTCMonth() + 1;
			for (i = 0; i < 48; i++) {
				dim = daysInMonthUtc(y, m);
				if (dayNum <= dim) {
					cand = new Date(Date.UTC(y, m - 1, dayNum, hourNum, minNum, 0, 0));
					if (cand.getTime() >= start.getTime()) {
						nextDate = cand;
						break;
					}
				} else {
					shortMonthSkipped = true;
					skippedMonths.push(String(y) + '-' + pad2(m));
				}
				m += 1;
				if (m > 12) { m = 1; y += 1; }
			}
		} else if (type === '4') {
			if (iu === '1') {
				for (i = 0; i <= 60; i++) {
					cand = new Date(start.getTime() + i * 60000);
					if ((cand.getUTCMinutes() % ivNum) === 0) {
						nextDate = cand;
						break;
					}
				}
			} else if (iu === '2') {
				for (i = 0; i <= 48; i++) {
					cand = new Date(Date.UTC(start.getUTCFullYear(), start.getUTCMonth(), start.getUTCDate(), start.getUTCHours() + i, minNum, 0, 0));
					if (cand.getTime() >= start.getTime() && (cand.getUTCHours() % ivNum) === 0) {
						nextDate = cand;
						break;
					}
				}
			} else if (iu === '3') {
				for (i = 0; i <= 65; i++) {
					cand = new Date(Date.UTC(start.getUTCFullYear(), start.getUTCMonth(), start.getUTCDate() + i, hourNum, minNum, 0, 0));
					if (cand.getTime() >= start.getTime() && (((cand.getUTCDate() - 1) % ivNum) === 0)) {
						nextDate = cand;
						break;
					}
				}
			}
		} else if (type === '5') {
			var ch = parseCustomHoursList(customHoursRaw).hours;
			for (i = 0; i < 2; i++) {
				for (var hi = 0; hi < ch.length; hi++) {
					cand = new Date(Date.UTC(start.getUTCFullYear(), start.getUTCMonth(), start.getUTCDate() + i, ch[hi], minNum, 0, 0));
					if (cand.getTime() >= start.getTime()) {
						nextDate = cand;
						break;
					}
				}
				if (nextDate) break;
			}
		}

		return {
			scheduled: Boolean(nextDate),
			nextRunAt: nextDate ? formatUtcDateIso(nextDate) : null,
			nextRunMs: nextDate ? nextDate.getTime() : null,
			cronExpr: val.cronExpr,
			summary: val.summary,
			shortMonthSkipped: shortMonthSkipped,
			skippedMonths: skippedMonths,
			shortMonthBehavior: val.shortMonthBehavior,
			shortMonthExplanation: val.shortMonthExplanation,
			legacyOverflowHours: false,
			legacyEffectiveHours: null
		};
	}

	function computeLegacyScheduleInfo(defaultsValues, nowInput) {
		var d = isObj(defaultsValues) ? defaultsValues : DEFAULTS_BASELINE;
		var enabled = toBool(d.ss_basic_node_update, false);
		var dayStr = trimStr(d.ss_basic_node_update_day);
		var hrStr = trimStr(d.ss_basic_node_update_hr);
		var dayNum = /^[0-9]+$/.test(dayStr) ? parseInt(dayStr, 10) : -1;
		var hrNum = /^[0-9]+$/.test(hrStr) ? parseInt(hrStr, 10) : -1;
		var errors = [];
		if (enabled) {
			if (dayNum < 0 || dayNum > 7) errors.push({code: 'INVALID_LEGACY_UPDATE_DAY', field: 'ss_basic_node_update_day', message: '旧版定时更新日期必须为 0（每天）或 1–7（周一至周日）。'});
			if (hrNum < 0 || hrNum > 23) errors.push({code: 'INVALID_LEGACY_UPDATE_HOUR', field: 'ss_basic_node_update_hr', message: '旧版定时更新时间必须在 0–23 点之间。'});
		}
		if (!enabled) {
			return {ok: true, enabled: false, cronExpr: '', summary: '旧版定时任务已禁用', nextRunAt: null, errors: []};
		}
		if (errors.length) {
			return {ok: false, enabled: true, cronExpr: '', summary: '旧版定时参数非法', nextRunAt: null, errors: errors};
		}
		var mapped = dayNum === 0
			? {enabled: true, type: '1', hour: String(hrNum), minute: '0'}
			: {enabled: true, type: '2', week: String(dayNum), hour: String(hrNum), minute: '0'};
		var next = computeNextRun(mapped, nowInput);
		return {
			ok: true,
			enabled: true,
			cronExpr: next.cronExpr,
			summary: dayNum === 0 ? ('每天 ' + pad2(hrNum) + ':00（旧来源）') : ('每' + (LEGACY_UPDATE_DAYS[dayNum] ? LEGACY_UPDATE_DAYS[dayNum][1] : ('周' + dayStr)) + ' ' + pad2(hrNum) + ':00（旧来源）'),
			nextRunAt: next.nextRunAt,
			errors: []
		};
	}

	/* ---------------- Profile & Defaults Validation ---------------- */

	function isPositiveNumberOrEmpty(raw) {
		var s = trimStr(raw);
		if (!s) return true;
		if (!/^[0-9]+(?:\.[0-9]+)?$/.test(s)) return false;
		return parseFloat(s) > 0;
	}

	function resolveEffectiveUrlForDraft(draft, orig) {
		var typed = draft && draft.url !== undefined && draft.url !== null ? trimStr(draft.url) : '';
		if (typed) return typed;
		/* Blank URL on an existing profile means keep existing saved URL! */
		if (orig && orig._rawUrl) return trimStr(orig._rawUrl);
		return '';
	}

	function validateProfileDraft(draft, opts) {
		opts = opts || {};
		var d = isObj(draft) ? draft : {};
		var orig = isObj(opts.originalProfile) ? opts.originalProfile : null;
		var errors = [];
		var warnings = [];

		var name = trimStr(d.name);
		if (!name) {
			errors.push({code: 'INVALID_PROFILE_NAME', field: 'submgr_profile_name', message: '请填写订阅别名。'});
		}

		var rawUrl = resolveEffectiveUrlForDraft(d, orig);
		var isPreservedLocal = Boolean(orig && orig.isLocalImport && !rawUrl);
		if (!isPreservedLocal) {
			if (!rawUrl || !/^https?:\/\/[^/\s]+/i.test(rawUrl)) {
				errors.push({code: 'INVALID_URL', field: 'submgr_profile_url', message: '请填写合法的 http:// 或 https:// 订阅链接。'});
			}
		}

		var uaMode = trimStr(d.ua_mode === undefined ? 'inherit' : d.ua_mode).toLowerCase() || 'inherit';
		if (uaMode === 'custom') {
			if (!trimStr(d.ua_custom)) {
				errors.push({code: 'EMPTY_CUSTOM_UA', field: 'submgr_profile_ua_custom', message: '选择自定义 UA 时，自定义 User-Agent 不能为空。'});
			}
		} else if (uaMode !== 'fixed' && uaMode !== 'inherit') {
			errors.push({code: 'INVALID_UA_MODE', field: 'submgr_profile_ua_mode', message: '不支持的 UA 模式：' + uaMode});
		}

		if (d.hy2_up !== undefined && d.hy2_up !== 'inherit' && !isPositiveNumberOrEmpty(d.hy2_up)) {
			errors.push({code: 'INVALID_HY2_SPEED', field: 'submgr_profile_hy2_up', message: 'Hy2 上行速率必须为正数（Mbps）或留空。'});
		}
		if (d.hy2_dl !== undefined && d.hy2_dl !== 'inherit' && !isPositiveNumberOrEmpty(d.hy2_dl)) {
			errors.push({code: 'INVALID_HY2_SPEED', field: 'submgr_profile_hy2_dl', message: 'Hy2 下行速率必须为正数（Mbps）或留空。'});
		}

		var cg = trimStr(d.hy2_cg_opt === undefined ? 'inherit' : d.hy2_cg_opt).toLowerCase();
		if (cg && cg !== 'inherit' && !includes(['reno', 'bbr', 'brutal', 'force-brutal'], cg)) {
			errors.push({code: 'INVALID_HY2_CG', field: 'submgr_profile_hy2_cg_opt', message: 'Hy2 拥塞控制仅支持 reno、bbr、brutal 或 force-brutal。'});
		}

		var schCheck = validateSchedule({
			enabled: d.schedule_enabled,
			type: d.schedule_type,
			week: d.schedule_week,
			day: d.schedule_day,
			hour: d.schedule_hour,
			minute: d.schedule_minute,
			interval_value: d.schedule_interval_value,
			interval_unit: d.schedule_interval_unit,
			custom_hours: d.schedule_custom_hours
		});
		for (var i = 0; i < schCheck.errors.length; i++) errors.push(schCheck.errors[i]);
		for (var j = 0; j < schCheck.warnings.length; j++) warnings.push(schCheck.warnings[j]);

		return {
			ok: errors.length === 0,
			errors: errors,
			warnings: warnings,
			scheduleCheck: schCheck,
			legacyOverflowHours: schCheck.legacyOverflowHours,
			legacyEffectiveHours: schCheck.legacyEffectiveHours
		};
	}

	function validateLegacyDefaults(draftDefaults) {
		var d = isObj(draftDefaults) ? draftDefaults : {};
		var errors = [];
		if (!isPositiveNumberOrEmpty(d.ss_basic_hy2_up_speed)) {
			errors.push({code: 'INVALID_HY2_SPEED', field: 'ss_basic_hy2_up_speed', message: 'Hy2 上行速率必须为正数（Mbps）或留空。'});
		}
		if (!isPositiveNumberOrEmpty(d.ss_basic_hy2_dl_speed)) {
			errors.push({code: 'INVALID_HY2_SPEED', field: 'ss_basic_hy2_dl_speed', message: 'Hy2 下行速率必须为正数（Mbps）或留空。'});
		}
		var cg = trimStr(d.ss_basic_hy2_cg_opt || 'bbr').toLowerCase();
		if (cg && !includes(['reno', 'bbr', 'brutal', 'force-brutal'], cg)) {
			errors.push({code: 'INVALID_HY2_CG', field: 'ss_basic_hy2_cg_opt', message: 'Hy2 拥塞控制仅支持 reno、bbr、brutal 或 force-brutal。'});
		}
		var schInfo = computeLegacyScheduleInfo(d);
		for (var i = 0; i < schInfo.errors.length; i++) errors.push(schInfo.errors[i]);
		return {ok: errors.length === 0, errors: errors, scheduleInfo: schInfo};
	}

	/* ---------------- Input Fingerprint & Protocol Diff Engine ---------------- */

	function normalizeCsvKeywords(raw) {
		var parts = strVal(raw, '').split(',');
		var out = [];
		for (var i = 0; i < parts.length; i++) {
			var t = trimStr(parts[i]);
			if (t && out.indexOf(t) === -1) out.push(t);
		}
		return out;
	}

	function computeSourceInputFingerprint(profile, defaultsValues, opts) {
		opts = opts || {};
		var eff = resolveProfileEffectiveFields(profile, defaultsValues, opts.editDraft || null, opts.secrets || []);
		var rawUrl = opts.rawUrl !== undefined ? strVal(opts.rawUrl, '') : resolveEffectiveUrlForDraft(opts.editDraft || {}, profile);
		var urlDigest = rawUrl ? ('url:' + shortDigest(rawUrl)) : 'url:none';
		var parserVersion = trimStr(opts.parserVersion || profile.parserVersion || PARSER_VERSION_DEFAULT) || PARSER_VERSION_DEFAULT;
		var filterObj = {
			include: normalizeCsvKeywords(eff.include.value),
			exclude: normalizeCsvKeywords(eff.exclude.value)
		};
		var parsePolicy = {
			subscribe_mode: strVal(eff.subscribe_mode.value, '2'),
			allow_insecure: Boolean(eff.allow_insecure.value),
			hy2_up: strVal(eff.hy2_up.value, ''),
			hy2_dl: strVal(eff.hy2_dl.value, ''),
			hy2_tfo_switch: strVal(eff.hy2_tfo_switch.value, '2'),
			hy2_cg_opt: strVal(eff.hy2_cg_opt.value, 'bbr'),
			xhttp_downlink_policy: strVal(opts.xhttp_downlink_policy || profile.xhttp_downlink_policy || 'auto', 'auto'),
			ua_mode: strVal(eff.ua_mode.value, 'fixed'),
			ua_preset: strVal(eff.ua_preset.value, 'default'),
			ua_custom_digest: trimStr(eff.ua_custom.value) ? ('ua:' + shortDigest(eff.ua_custom.value)) : ''
		};
		var payload = {
			urlDigest: urlDigest,
			parserVersion: parserVersion,
			filter: filterObj,
			parsePolicy: parsePolicy
		};
		return {
			fingerprint: 'fp:' + longDigest(payload),
			urlDigest: urlDigest,
			parserVersion: parserVersion,
			filterDigest: 'flt:' + shortDigest(filterObj),
			parsePolicyDigest: 'pol:' + shortDigest(parsePolicy),
			components: {
				urlDigest: urlDigest,
				parserVersion: parserVersion,
				filter: filterObj,
				parsePolicy: parsePolicy
			}
		};
	}

	function diffNodeFields(oldNode, newNode, secrets) {
		var diffs = [];
		var checkFields = [
			{key: 'type', label: '协议类型', category: 'protocol'},
			{key: 'name', label: '节点别名', category: 'meta'},
			{key: 'server', label: '服务器', category: 'endpoint'},
			{key: 'port', label: '端口', category: 'endpoint'},
			{key: 'ssObfs', label: 'SS 混淆', category: 'protocol'},
			{key: 'hy2_mport', label: 'HY2 端口跳跃', category: 'hy2'},
			{key: 'hy2_obfs', label: 'HY2 混淆', category: 'hy2'},
			{key: 'hy2_up', label: 'HY2 上行', category: 'hy2'},
			{key: 'hy2_dl', label: 'HY2 下行', category: 'hy2'},
			{key: 'hy2_tfo_switch', label: 'HY2 TFO', category: 'hy2'},
			{key: 'hy2_cg_opt', label: 'HY2 拥塞控制', category: 'hy2'},
			{key: 'hy2_sni', label: 'HY2 SNI', category: 'hy2'},
			{key: 'xray_network', label: 'Xray 传输协议', category: 'xhttp'},
			{key: 'xray_xhttp_mode', label: 'XHTTP 模式', category: 'xhttp'},
			{key: 'xray_xhttp_downlink', label: 'XHTTP 下行', category: 'xhttp'},
			{key: 'xray_xhttp_extra', label: 'XHTTP 扩展参数', category: 'xhttp'},
			{key: 'allow_insecure', label: '允许不安全', category: 'tls'},
			{key: 'l3_proto', label: 'L3 载体协议', category: 'l3'},
			{key: 'wg_local_addr', label: 'WG 本地地址', category: 'l3'},
			{key: 'wg_mtu', label: 'WG MTU', category: 'l3'},
			{key: 'wg_fm_mode', label: 'WG FinalMask 模式', category: 'l3'},
			{key: 'masque_mode', label: 'MASQUE 模式', category: 'l3'},
			{key: 'masque_alpn', label: 'MASQUE ALPN', category: 'l3'},
			{key: 'masque_ip_stack', label: 'MASQUE 协议栈', category: 'l3'},
			{key: 'masque_local_addr', label: 'MASQUE 本地地址', category: 'l3'},
			{key: 'masque_sni', label: 'MASQUE SNI', category: 'l3'},
			{key: 'l3_domain_strategy', label: 'L3 域名策略', category: 'l3'},
			{key: 'l3_remote_dns', label: 'L3 远端 DNS', category: 'l3'}
		];
		for (var i = 0; i < checkFields.length; i++) {
			var cf = checkFields[i];
			var bv = oldNode[cf.key];
			var av = newNode[cf.key];
			if (String(bv === undefined || bv === null ? '' : bv) !== String(av === undefined || av === null ? '' : av)) {
				diffs.push({
					field: cf.key,
					label: cf.label,
					category: cf.category,
					before: redactText(String(bv === undefined || bv === null ? '' : bv), secrets),
					after: redactText(String(av === undefined || av === null ? '' : av), secrets)
				});
			}
		}
		if (oldNode.credentialDigest !== newNode.credentialDigest) {
			diffs.push({
				field: 'credential',
				label: '认证凭据（已脱敏）',
				category: 'credential',
				before: '[redacted]',
				after: '[redacted]',
				beforeDigest: oldNode.credentialDigest,
				afterDigest: newNode.credentialDigest,
				specialCharsDetected: Boolean(oldNode.specialCharsCredential || newNode.specialCharsCredential)
			});
		}
		return diffs;
	}

	/* ---------------- #106 Fss4Refs & #107 Fss4Txn Bridges ---------------- */

	function buildRefsView(nodes, refs, kv) {
		var extras = {};
		var outNodes = [];
		for (var i = 0; i < nodes.length; i++) {
			var n = nodes[i];
			if (n.locator === null || n.locator === undefined) continue;
			outNodes.push({
				uid: n.uid,
				source: n.source,
				identity: n.identity,
				locator: n.locator,
				type: n.type,
				state: n.state || 'ready',
				connectionDigest: n.connectionDigest
			});
			extras[String(n.locator)] = {
				ssObfs: strVal(n.ssObfs, '0'),
				dialerRaw: strVal(n.dialerRaw, ''),
				dialerIdent: strVal(n.dialerIdent, '')
			};
		}
		return {
			state: 'ready',
			nodes: outNodes,
			refs: deepClone(refs || []),
			extras: extras,
			fronts: {},
			kvFlags: {mode: strVal(kv && kv.ss_basic_mode, '7')},
			issues: []
		};
	}

	function runRealRefsPlan(state, reqFields, sim, refsApi) {
		var api = refsApi || Refs;
		if (!api || typeof api.computeRefsPlanEnvelope !== 'function' || typeof api.makeRefsData !== 'function') {
			return {
				v: 1,
				method: 'refs.plan',
				kind: 'error',
				data: {
					code: 'DEPENDENCY_MISSING',
					path: 'Fss4Refs',
					retry: 'preview',
					writes: 0,
					requestId: null,
					expected: 'Fss4Refs',
					observed: 'missing'
				}
			};
		}
		var savedView = buildRefsView(state.nodes, state.refs, state.kv);
		var loadedNodes = Array.isArray(state.loadedNodes) ? state.loadedNodes : null;
		var loadedRefs = Array.isArray(state.loadedRefs) ? state.loadedRefs : null;
		var loadedView = loadedNodes ? buildRefsView(loadedNodes, loadedRefs || state.refs, state.loadedKv || state.kv) : null;
		var loadedKvDigest = state.loadedKvDigest || (state.loadedEvidence && state.loadedEvidence.kvDigest) || null;
		var req = api.makeRefsData({
			snapshotId: state.snapshotId || 'R_SUB',
			epoch: state.epoch,
			op: reqFields.op,
			subjects: reqFields.subjects || [],
			candidateId: reqFields.candidateId !== undefined ? reqFields.candidateId : null,
			nextEdition: reqFields.nextEdition !== undefined ? reqFields.nextEdition : null,
			draftRefs: reqFields.draftRefs || []
		});
		return api.computeRefsPlanEnvelope({
			req: req,
			saved: savedView,
			loaded: {
				kvProvided: Boolean(loadedView),
				view: loadedView,
				evidence: state.loadedEvidence || null,
				kvDigest: loadedKvDigest
			},
			edition: state.edition || 'full',
			anytlsUdp: state.anytlsUdp || '0',
			roleBindings: state.roleBindings || {},
			metaUidMap: state.metaUidMap || [],
			sim: sim || {}
		});
	}

	function projectTxnReceiptView(txnApi, ep, info) {
		if (!txnApi || typeof txnApi.receiptViewModel !== 'function') return null;
		var rid = trimStr(info.requestId || 'U_SUB_LOCAL');
		var txnState = info.txnState || 'saved_only';
		var comp = isObj(info.components) ? deepClone(info.components) : {subscribe: 'verified'};
		var env = {
			v: 1,
			method: txnApi.CONFIRM_METHOD || 'change.confirm',
			kind: 'response',
			data: {
				requestId: rid,
				state: txnState,
				savedRevision: ep.savedRevision,
				loadedRevision: info.loadedRevision !== undefined ? info.loadedRevision : ep.loadedRevision,
				bootId: ep.bootId || 'B1',
				wanEpoch: ep.wanEpoch || 1,
				runEpoch: ep.runEpoch || 1,
				components: comp,
				guardState: info.guardState || 'unchanged',
				rollback: info.rollback || 'not_required',
				nextAction: info.txnNextAction || 'apply',
				failure: info.failure || null
			}
		};
		return txnApi.receiptViewModel(env);
	}

	/* ---------------- Sample Fixtures (Explicit Opt-In Only!) ---------------- */

	function createSampleFixtures(edition) {
		var ed = trimStr(edition).toLowerCase() === 'lite' ? 'lite' : 'full';
		var ep = {
			bootId: 'B1',
			wanEpoch: 4,
			runEpoch: 7,
			savedRevision: 12,
			loadedRevision: 12,
			resourceDigest: 'rules1',
			capabilityDigest: 'cap1'
		};
		var nodes = [
			{
				locator: 2, uid: 'profA:tokyo_1', source: 'profA', identity: 'tokyo_1',
				name: '东京-VLESS-01', type: 4, state: 'ready',
				server: 'tokyo1.example.invalid', port: '443', xray_network: 'xhttp', xray_xhttp_mode: 'auto',
				xray_xhttp_downlink: 'none', xray_uuid: '11111111-2222-3333-4444-555555555555'
			},
			{
				locator: 8, uid: 'profB:hk_1', source: 'profB', identity: 'hk_1',
				name: '香港-HY2-08', type: 8, state: 'ready',
				hy2_server: 'hk8.example.invalid', hy2_port: '443', hy2_mport: '20000-20500', hy2_obfs: 'salamander',
				hy2_pass: 'sample-pass-8', hy2_obfs_pass: 'sample-obfs-8'
			},
			{
				locator: 41, uid: 'local:manual_41', source: 'local', identity: 'manual_41',
				name: '手工-新加坡前置-41', type: 4, state: 'ready',
				server: 'sg41.example.invalid', port: '443', xray_uuid: 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'
			}
		];
		var refs = [
			{owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: 'profA:tokyo_1', locator: 2, front: 'inherit', frontUid: null},
			{owner: 'netflix', role: 'service', family: '4', active: true, binding: 'fixed', uid: 'profA:tokyo_1', locator: 2, front: 'inherit', frontUid: null},
			{owner: 'def', role: 'fallback', family: 'both', active: true, binding: 'follow', uid: null, locator: null, front: 'inherit', frontUid: null}
		];
		var profiles = [
			{
				id: 'profA', name: '主力订阅', url: 'https://sub-a.example.invalid/api/sub?token=sample-token-a',
				enabled: true, subscribe_mode: '2', download_policy: 'proxy',
				ua_mode: 'fixed', ua_preset: 'v2rayn', ua_custom: '',
				exclude: '测试,过期', include: '东京,香港', allow_insecure: false,
				hy2_up: '50', hy2_dl: '200', hy2_tfo_switch: '2', hy2_cg_opt: 'bbr',
				schedule_enabled: true, schedule_type: '1', schedule_hour: '3', schedule_minute: '15',
				last_ok_ts: 1766700000
			},
			{
				id: 'profB', name: '备用订阅', url: 'https://sub-b.example.invalid/api/sub?token=sample-token-b',
				enabled: false, subscribe_mode: '2', download_policy: 'direct',
				ua_mode: 'custom', ua_preset: 'default', ua_custom: 'CustomAgent/1.0',
				exclude: '', include: '', allow_insecure: false,
				hy2_up: '', hy2_dl: '', hy2_tfo_switch: '0', hy2_cg_opt: 'reno',
				schedule_enabled: true, schedule_type: '4', schedule_interval_value: '24', schedule_interval_unit: '2', schedule_minute: '10',
				last_ok_ts: 1766690000
			}
		];
		return {
			snapshotId: 'R12',
			edition: ed,
			schema: 2,
			epoch: ep,
			kv: {
				fss_data_schema: '2',
				ss_basic_mode: '7',
				fss_node_current: '2',
				ssr_subscribe_mode: '2',
				ss_basic_online_links_proxy: '0',
				ss_basic_online_ua: '0',
				ss_basic_sub_ai: '0',
				ss_basic_sub_node_log: '1',
				ss_basic_sub_keep_info_node: '1',
				ss_basic_hy2_up_speed: '20',
				ss_basic_hy2_dl_speed: '100',
				ss_basic_hy2_tfo_switch: '2',
				ss_basic_hy2_cg_opt: 'bbr',
				ss_basic_node_update: '1',
				ss_basic_node_update_day: '6',
				ss_basic_node_update_hr: '4',
				ss_basic_exclude: '到期,剩余',
				ss_basic_include: '',
				ss_adv_sub: '0',
				ss_online_links: 'https://legacy.example.invalid/sub?token=legacy-sample-token'
			},
			nodes: nodes,
			refs: refs,
			loadedNodes: deepClone(nodes),
			loadedRefs: deepClone(refs),
			loadedEvidence: {verified: true, loadedRevision: 12, runEpoch: 7, bootId: 'B1', wanEpoch: 4, kvDigest: 'kv12'},
			loadedKvDigest: 'kv12',
			profiles: profiles
		};
	}

	/* ---------------- Main Controller: createSubscribeCenter ---------------- */

	function createSubscribeCenter(opts) {
		opts = isObj(opts) ? opts : {};
		var refsApi = opts.refsApi || Refs || null;
		var txnApi = opts.txnApi || Txn || null;
		var draftSession = opts.draftSession || null;
		var onNavigate = typeof opts.onNavigate === 'function' ? opts.onNavigate : null;
		var onDraftConflictRecompare = typeof opts.onDraftConflictRecompare === 'function' ? opts.onDraftConflictRecompare : null;
		var scheduleRegistrar = typeof opts.scheduleRegistrar === 'function' ? opts.scheduleRegistrar : null;
		var writeExecutor = typeof opts.writeExecutor === 'function' ? opts.writeExecutor : null;
		var nowFn = typeof opts.nowMs === 'function' ? opts.nowMs : function() { return Date.now(); };

		var baseKv = isObj(opts.kv) ? deepClone(opts.kv) : {};
		var schema = detectStorageSchema(baseKv, opts.schema);
		var edition = trimStr(opts.edition || opts.pkgType || (baseKv.ss_basic_pkg_type) || 'full').toLowerCase() === 'lite' ? 'lite' : 'full';
		var parserVersion = trimStr(opts.parserVersion || PARSER_VERSION_DEFAULT) || PARSER_VERSION_DEFAULT;
		var snapshotId = trimStr(opts.snapshotId || 'R_SUB');
		var epoch = mergeObj(DEFAULT_EPOCH, opts.epoch || {});
		if (opts.savedRevision !== undefined) epoch.savedRevision = Number(opts.savedRevision);
		if (opts.loadedRevision !== undefined) epoch.loadedRevision = opts.loadedRevision;

		var explicitSecrets = Array.isArray(opts.secrets) ? opts.secrets.slice() : [];
		var initialRawNodeSecrets = [];
		(function collectRawOptsNodeSecrets() {
			var seen = Object.create(null);
			function addS(v) {
				if (typeof v !== 'string') return;
				var s = trimStr(v);
				if (!s || s.length < 3 || own(seen, s)) return;
				seen[s] = true;
				initialRawNodeSecrets.push(s);
			}
			if (Array.isArray(opts.nodes)) walkSecretsObj(opts.nodes, 0, false, addS);
			if (Array.isArray(opts.loadedNodes)) walkSecretsObj(opts.loadedNodes, 0, false, addS);
			if (Array.isArray(opts.profiles)) walkSecretsObj(opts.profiles, 0, true, addS);
		})();

		function activeSecrets() {
			var list = [];
			var seen = Object.create(null);
			function addS(v) {
				if (typeof v !== 'string') return;
				var s = trimStr(v);
				if (!s || s.length < 3 || own(seen, s)) return;
				seen[s] = true;
				list.push(s);
			}
			var kvSecs = collectSecretsFromKv(baseKv, explicitSecrets.concat(initialRawNodeSecrets));
			for (var ki = 0; ki < kvSecs.length; ki++) addS(kvSecs[ki]);
			for (var i = 0; i < profiles.length; i++) {
				if (profiles[i]._rawUrl) addSecretsFromUrlText(profiles[i]._rawUrl, addS);
			}
			if (editorState && editorState.draft && editorState.draft.url) {
				addSecretsFromUrlText(String(editorState.draft.url), addS);
			}
			if (editorState && editorState.urlInputRaw) {
				addSecretsFromUrlText(String(editorState.urlInputRaw), addS);
			}
			if (defaultsState && defaultsState.values && defaultsState.values.ss_online_links) {
				addSecretsFromUrlText(defaultsState.values.ss_online_links, addS);
			}
			if (defaultsDraft && defaultsDraft.ss_online_links) {
				addSecretsFromUrlText(defaultsDraft.ss_online_links, addS);
			}
			if (defaultsUrlInputRaw) {
				addSecretsFromUrlText(defaultsUrlInputRaw, addS);
			}
			return list;
		}

		var initSecrets = collectSecretsFromKv(baseKv, explicitSecrets.concat(initialRawNodeSecrets));
		var defaultsState = extractLegacyDefaultsFromKv(baseKv, {secrets: initSecrets});
		var profiles = extractProfilesFromKv(baseKv, {profiles: opts.profiles, secrets: initSecrets});
		var nodes = extractNodesFromKv(baseKv, {nodes: opts.nodes, schema: schema, secrets: initSecrets});
		var refs = Array.isArray(opts.refs) ? deepClone(opts.refs) : extractRefsFromKv(baseKv, nodes, {schema: schema});
		var loadedNodes = Array.isArray(opts.loadedNodes) ? extractNodesFromKv(baseKv, {nodes: opts.loadedNodes, schema: schema, secrets: initSecrets}) : null;
		var loadedRefs = Array.isArray(opts.loadedRefs) ? deepClone(opts.loadedRefs) : null;
		var loadedEvidence = isObj(opts.loadedEvidence) ? deepClone(opts.loadedEvidence) : null;
		var loadedKvDigest = opts.loadedKvDigest || (loadedEvidence && loadedEvidence.kvDigest) || null;
		var roleBindings = isObj(opts.roleBindings) ? deepClone(opts.roleBindings) : {};
		var metaUidMap = Array.isArray(opts.metaUidMap) ? deepClone(opts.metaUidMap) : [];
		var anytlsUdp = opts.anytlsUdp !== undefined ? String(opts.anytlsUdp) : strVal(baseKv.ss_basic_anytls_udp, '0');

		/* Initialize active schedule snapshots and input fingerprints for loaded profiles (zero downloads/writes!). */
		for (var pi = 0; pi < profiles.length; pi++) {
			var pr = profiles[pi];
			var sVal = validateSchedule(pr);
			if (!pr.activeSchedule) {
				pr.activeSchedule = {
					enabled: pr.schedule_enabled,
					cronExpr: sVal.ok ? sVal.cronExpr : (sVal.legacyOverflowHours ? (pr.schedule_minute + ' */23 * * *') : ''),
					summary: sVal.summary
				};
			}
			if (!pr.scheduleStatus) {
				pr.scheduleStatus = pr.schedule_enabled ? (sVal.ok ? 'scheduled' : 'needs_fix') : 'disabled';
			}
			if (!pr.last_input_fingerprint) {
				var fp0 = computeSourceInputFingerprint(pr, defaultsState.values, {
					parserVersion: pr.last_parser_version || parserVersion,
					secrets: initSecrets
				});
				pr.last_input_fingerprint = fp0.fingerprint;
				pr.last_parser_version = fp0.parserVersion;
				pr.last_filter_digest = fp0.filterDigest;
				pr.last_policy_digest = fp0.parsePolicyDigest;
			}
		}

		/* Editor / Draft / Preview / Log / Error / Idempotency state */
		var editorState = {open: false, profileId: null, isNew: false, draft: null, validation: null, urlInputRaw: ''};
		var defaultsDraft = mergeObj(defaultsState.values, {});
		var defaultsUrlInputRaw = '';
		var defaultsDirty = false;
		var pendingPreview = null;
		var lastSyncAll = null;
		var lastBatchDeletePreview = null;
		var lastConflictHandoff = null;
		var lastScheduledSync = null;
		var lastActionError = null;
		var liveLogOpen = false;
		var liveLogTaskId = null;
		var logHistory = [];
		var listeners = [];
		var planSeq = 0;
		var taskSeq = 0;
		var plansById = Object.create(null);
		var consumedPlans = Object.create(null);
		var receiptsByRequestId = Object.create(null);

		function setActionError(errObj) {
			if (!errObj) { lastActionError = null; return; }
			var code = strVal(errObj.code, 'ACTION_ERROR');
			var msgMap = {
				CONFLICT: '检测到配置版本冲突（可能被后台或其他窗口修改），已保留当前编辑草稿，请重新预览对比后再提交。',
				IN_USE: '目标节点仍存在活动引用（#106/#89 阻断），请先替换或暂停相关分流引用。',
				PLAN_USED: '该预览计划已被使用，请重新生成预览后再确认。',
				ID_REUSED: '任务号已用于不同变更意图，已拒绝重复提交。',
				REPARSE_INPUT_REQUIRED: '订阅解析策略或过滤条件已变化，需先重新拉取并解析远端节点后再提交。',
				LOADED_EVIDENCE_MISSING: '缺少已核验运行态证据（loaded unknown），拒绝在未对账状态下执行破坏性变更。',
				PROFILE_DISABLED: '当前档案处于停用状态，不支持直接同步（可继续编辑配置）。',
				CAPABILITY_LOSS: '目标节点协议能力下降，无法继续支撑当前活动分流引用。',
				AMBIGUOUS: '检测到重复或歧义身份节点，须人工确认修复。',
				IDENTITY_MISMATCH: '检测到同号异源身份冲突，禁止静默重绑。'
			};
			lastActionError = {
				code: code,
				message: redactText(strVal(errObj.message || msgMap[code] || ('操作未完成：' + code)), activeSecrets()),
				retry: strVal(errObj.retry, 'preview'),
				requestId: errObj.requestId || null
			};
		}

		function clearActionError() {
			lastActionError = null;
			notify();
		}

		function storePlan(plan) {
			lastActionError = null;
			if (plan && plan.planId) {
				if (includes(['sync_profile', 'save_and_sync_profile', 'sync_all', 'retry_failed_sync',
					'delete_profile', 'save_and_subscribe_legacy'], plan.actionKind)) {
					plan._draftRefs = canonicalJson(readConcurrentDrafts().draftRefs);
				}
				plansById[plan.planId] = plan;
			}
			pendingPreview = plan;
			return plan;
		}

		function resolvePlanForConfirm(planOrId, allowedKinds) {
			var cand = null;
			if (!planOrId) {
				cand = pendingPreview;
			} else if (typeof planOrId === 'string') {
				cand = (pendingPreview && pendingPreview.planId === planOrId) ? pendingPreview : (own(plansById, planOrId) ? plansById[planOrId] : null);
			} else if (isObj(planOrId) && planOrId.planId) {
				var pid = planOrId.planId;
				cand = (pendingPreview && pendingPreview.planId === pid) ? pendingPreview : (own(plansById, pid) ? plansById[pid] : null);
			}
			if (!cand) return null;
			if (Array.isArray(allowedKinds) && allowedKinds.indexOf(cand.actionKind) === -1) return null;
			return cand;
		}

		var accounting = {
			downloads: 0,
			profileSaves: 0,
			defaultsSaves: 0,
			singleSyncs: 0,
			syncAllRuns: 0,
			scheduledSyncRuns: 0,
			scheduleRegistrations: 0,
			scheduleFailures: 0,
			autoScheduleRetries: 0,
			unrelatedDraftWrites: 0,
			cachePublishes: 0,
			deleteProfileRuns: 0,
			writes: 0
		};

		function notify() {
			for (var i = 0; i < listeners.length; i++) {
				try { listeners[i](); } catch (e) {}
			}
		}

		function appendLog(taskId, scope, level, message) {
			var secs = activeSecrets();
			var cleanMsg = redactText(message, secs);
			var rec = null;
			for (var i = 0; i < logHistory.length; i++) {
				if (logHistory[i].taskId === taskId) { rec = logHistory[i]; break; }
			}
			if (!rec) {
				rec = {
					taskId: taskId,
					scope: redactText(scope, secs),
					startedAt: formatUtcDateIso(new Date(nowFn())),
					entries: []
				};
				logHistory.push(rec);
			}
			rec.entries.push({
				ts: formatUtcDateIso(new Date(nowFn())),
				level: level || 'info',
				message: cleanMsg
			});
			return rec;
		}

		function findProfile(profileId) {
			for (var i = 0; i < profiles.length; i++) {
				if (profiles[i].id === profileId) return profiles[i];
			}
			return null;
		}

		function countNodesForProfile(profileId) {
			var c = 0;
			for (var i = 0; i < nodes.length; i++) {
				if (nodes[i].source === profileId) c += 1;
			}
			return c;
		}

		function getSystemProxySummary() {
			var sysLoc = strVal(baseKv.fss_node_current || baseKv.ssconf_basic_node, '');
			var found = null;
			for (var i = 0; i < nodes.length; i++) {
				if (String(nodes[i].locator) === sysLoc) { found = nodes[i]; break; }
			}
			if (!found) {
				for (var j = 0; j < refs.length; j++) {
					if (refs[j].role === 'system' && refs[j].uid) {
						for (var k = 0; k < nodes.length; k++) {
							if (nodes[k].uid === refs[j].uid) { found = nodes[k]; break; }
						}
					}
				}
			}
			if (!found) return {configured: false, label: '未选择系统代理节点', locator: null, uid: null};
			return {
				configured: true,
				label: found.name + ' (#' + String(found.locator) + ' · ' + found.protocolName + ')',
				locator: found.locator,
				uid: found.uid,
				protocolName: found.protocolName
			};
		}

		/* Passively read concurrent drafts from existing REAL Fss4Drafts session via getDiffModel() (NEVER creates an unsolicited session!). */
		function deriveDraftRefsFromItems(items) {
			var draftRefs = [];
			var seenSlot = Object.create(null);
			function pushSlot(r) {
				var sk = r.owner + '|' + r.role + '|' + r.family;
				if (own(seenSlot, sk)) return;
				seenSlot[sk] = true;
				draftRefs.push(r);
			}
			for (var i = 0; i < items.length; i++) {
				var it = items[i];
				var field = strVal(it.field, '');
				var val = trimStr(it.modifiedValue !== undefined && it.modifiedValue !== null ? it.modifiedValue : '');
				if (field === 'ss_basic_proxy_ipv6_node' && /^[1-9]\d*$/.test(val)) {
					var v6R = resolveNodeUidByLocOrIdent(nodes, val, '');
					pushSlot({owner: 'v6', role: 'ipv6', family: '6', active: true, binding: 'fixed', uid: v6R.uid, locator: v6R.locator, front: 'inherit', frontUid: null});
				} else if ((field === 'ssconf_basic_node' || field === 'fss_node_current') && /^[1-9]\d*$/.test(val)) {
					var sR = resolveNodeUidByLocOrIdent(nodes, val, '');
					pushSlot({owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: sR.uid, locator: sR.locator, front: 'inherit', frontUid: null});
				} else if (field === 'ss_basic_shunt_default_node') {
					var u = val.toUpperCase();
					if (/^[1-9]\d*$/.test(val)) {
						var dR = resolveNodeUidByLocOrIdent(nodes, val, '');
						pushSlot({owner: 'def', role: 'fallback', family: 'both', active: true, binding: 'fixed', uid: dR.uid, locator: dR.locator, front: 'inherit', frontUid: null});
					} else if (u === 'DIRECT') {
						pushSlot({owner: 'def', role: 'fallback', family: 'both', active: true, binding: 'direct', uid: null, locator: null, front: 'none', frontUid: null});
					} else if (u === 'REJECT' || u === 'BLOCK') {
						pushSlot({owner: 'def', role: 'fallback', family: 'both', active: true, binding: 'reject', uid: null, locator: null, front: 'none', frontUid: null});
					} else {
						pushSlot({owner: 'def', role: 'fallback', family: 'both', active: true, binding: 'follow', uid: null, locator: null, front: 'inherit', frontUid: null});
					}
				} else if (field === 'ss_basic_block_webrtc_node') {
					if (/^[1-9]\d*$/.test(val)) {
						var wR = resolveNodeUidByLocOrIdent(nodes, val, '');
						pushSlot({owner: 'rtc', role: 'webrtc', family: '4', active: true, binding: 'fixed', uid: wR.uid, locator: wR.locator, front: 'inherit', frontUid: null});
					} else {
						pushSlot({owner: 'rtc', role: 'webrtc', family: '4', active: true, binding: 'follow', uid: null, locator: null, front: 'inherit', frontUid: null});
					}
				} else if (field === 'ss_basic_shunt_rules' && val) {
					var parsedRules = parseJsonOrBase64(val);
					if (Array.isArray(parsedRules)) {
						var ruleRefs = extractRefsFromKv({ss_basic_shunt_rules: parsedRules}, nodes, {schema: schema});
						for (var rj = 0; rj < ruleRefs.length; rj++) {
							if (ruleRefs[rj].role === 'service') pushSlot(ruleRefs[rj]);
						}
					}
				}
			}
			return draftRefs;
		}

		function includeDraftRefs(current, extra) {
			if (!Array.isArray(extra)) return current;
			// Keep conflicting slots so refs.plan can reject the ambiguity.
			return current.concat(extra.filter(function(ref) {
				return !current.some(function(item) { return canonicalJson(item) === canonicalJson(ref); });
			}));
		}

		function readConcurrentDrafts() {
			if (!draftSession || typeof draftSession.getDiffModel !== 'function') {
				return {hasUnsaved: false, count: 0, items: [], draftRefs: []};
			}
			var dm = draftSession.getDiffModel();
			var items = (dm && Array.isArray(dm.items)) ? dm.items : [];
			var outItems = [];
			var secs = activeSecrets();
			for (var i = 0; i < items.length; i++) {
				var it = items[i];
				outItems.push({
					id: it.id,
					field: it.field,
					page: it.page,
					label: redactText(it.label || it.field, secs),
					scope: it.scope,
					valueLabel: it.sensitive ? '已修改（敏感值已隐藏）' : redactText(it.valueLabel || '', secs)
				});
			}
			return {
				hasUnsaved: outItems.length > 0,
				count: outItems.length,
				items: outItems,
				draftRefs: deriveDraftRefsFromItems(items)
			};
		}

		function nextPlanId(prefix) {
			planSeq += 1;
			return 'P_' + prefix + '_' + String(epoch.savedRevision) + '_' + String(planSeq);
		}
		function nextTaskId(prefix) {
			taskSeq += 1;
			return 'T_' + prefix + '_' + String(taskSeq);
		}

		/* Idempotency & Revision Conflict Gate (#107 S107-01/02/04/12). */
		function checkConfirmGate(plan, optsConfirm) {
			optsConfirm = isObj(optsConfirm) ? optsConfirm : {};
			var reqId = trimStr(optsConfirm.requestId || (plan ? ('U_' + plan.planId) : ''));
			var digest = trimStr(optsConfirm.inputDigest || (plan ? plan.inputDigest : ''));
			if (!plan || !plan.planId) {
				return {ok: false, code: 'PLAN_MISSING', retry: 'preview', writes: 0, downloads: 0, draftKept: true};
			}
			if (reqId && own(receiptsByRequestId, reqId)) {
				var prev = receiptsByRequestId[reqId];
				if (prev.planId === plan.planId && prev.inputDigest === digest) {
					return {ok: true, idempotentReplay: true, receipt: deepClone(prev.receipt)};
				}
				return {
					ok: false,
					code: 'ID_REUSED',
					path: 'requestId',
					retry: 'repair',
					writes: 0,
					downloads: 0,
					requestId: reqId,
					draftKept: true
				};
			}
			if (own(consumedPlans, plan.planId)) {
				return {
					ok: false,
					code: 'PLAN_USED',
					path: 'planId',
					retry: 'preview',
					writes: 0,
					downloads: 0,
					requestId: reqId,
					draftKept: true
				};
			}
			if (plan.baseRevision !== epoch.savedRevision) {
				return {
					ok: false,
					code: 'CONFLICT',
					path: 'baseRevision',
					retry: 'preview',
					writes: 0,
					downloads: 0,
					requestId: reqId,
					expected: epoch.savedRevision,
					observed: plan.baseRevision,
					draftKept: true,
					object: plan.scope && plan.scope[0] ? plan.scope[0] : 'subscribe'
				};
			}
			// A new reference can appear without changing savedRevision. Never invalidate a completed replay.
			if (own(plan, '_draftRefs') && plan._draftRefs !== canonicalJson(readConcurrentDrafts().draftRefs)) {
				return {ok: false, code: 'CONFLICT', path: 'draftRefs', retry: 'preview', writes: 0,
					downloads: 0, requestId: reqId, draftKept: true};
			}
			if (digest && digest !== plan.inputDigest) {
				return {
					ok: false,
					code: 'INPUT_CHANGED',
					path: 'inputDigest',
					retry: 'preview',
					writes: 0,
					downloads: 0,
					requestId: reqId,
					draftKept: true
				};
			}
			return {ok: true, idempotentReplay: false, requestId: reqId};
		}

		function recordReceipt(planId, requestId, inputDigest, receipt) {
			consumedPlans[planId] = requestId;
			receiptsByRequestId[requestId] = {
				planId: planId,
				inputDigest: inputDigest,
				receipt: deepClone(receipt)
			};
		}

		/* ---------------- Profile Editor & Isolated Save (Action 1) ---------------- */

		function buildBaseDraftFromProfile(orig) {
			if (orig) {
				var exp = isObj(orig.explicitFields) ? orig.explicitFields : {};
				return {
					id: orig.id,
					name: orig.name,
					url: '', /* Blank means keep orig._rawUrl until user enters a replacement URL! */
					enabled: orig.enabled,
					subscribe_mode: exp.subscribe_mode ? orig.subscribe_mode : 'inherit',
					download_policy: exp.download_policy ? orig.download_policy : 'inherit',
					ua_mode: exp.ua_mode ? orig.ua_mode : 'inherit',
					ua_preset: exp.ua_preset ? orig.ua_preset : 'inherit',
					ua_custom: orig.ua_custom,
					exclude: exp.exclude ? orig.exclude : 'inherit',
					include: exp.include ? orig.include : 'inherit',
					allow_insecure: exp.allow_insecure ? orig.allow_insecure : 'inherit',
					hy2_up: exp.hy2_up ? orig.hy2_up : 'inherit',
					hy2_dl: exp.hy2_dl ? orig.hy2_dl : 'inherit',
					hy2_tfo_switch: exp.hy2_tfo_switch ? orig.hy2_tfo_switch : 'inherit',
					hy2_cg_opt: exp.hy2_cg_opt ? orig.hy2_cg_opt : 'inherit',
					schedule_enabled: orig.schedule_enabled,
					schedule_type: orig.schedule_type,
					schedule_week: orig.schedule_week,
					schedule_day: orig.schedule_day,
					schedule_hour: orig.schedule_hour,
					schedule_minute: orig.schedule_minute,
					schedule_interval_value: orig.schedule_interval_value,
					schedule_interval_unit: orig.schedule_interval_unit,
					schedule_custom_hours: orig.schedule_custom_hours,
					_touched: {}
				};
			}
			/* New profile: inheritable fields start as 'inherit', while allow_insecure defaults explicitly to false! */
			return {
				id: '',
				name: '',
				url: '',
				enabled: true,
				subscribe_mode: 'inherit',
				download_policy: 'inherit',
				ua_mode: 'inherit',
				ua_preset: 'inherit',
				ua_custom: '',
				exclude: 'inherit',
				include: 'inherit',
				allow_insecure: false,
				hy2_up: 'inherit',
				hy2_dl: 'inherit',
				hy2_tfo_switch: 'inherit',
				hy2_cg_opt: 'inherit',
				schedule_enabled: false,
				schedule_type: '1',
				schedule_week: '1',
				schedule_day: '7',
				schedule_hour: '3',
				schedule_minute: '5',
				schedule_interval_value: '1',
				schedule_interval_unit: '2',
				schedule_custom_hours: '',
				_touched: {allow_insecure: true}
			};
		}

		function openProfileEditor(profileId) {
			var p = profileId ? findProfile(profileId) : null;
			var draft = buildBaseDraftFromProfile(p);
			lastActionError = null;
			editorState = {
				open: true,
				profileId: p ? p.id : null,
				isNew: !p,
				draft: draft,
				validation: validateProfileDraft(draft, {originalProfile: p}),
				urlInputRaw: ''
			};
			notify();
			return redactTree(deepClone(editorState), activeSecrets());
		}

		function setProfileEditorField(field, value, fieldOpts) {
			fieldOpts = isObj(fieldOpts) ? fieldOpts : {};
			if (!editorState.open || !editorState.draft) {
				openProfileEditor(fieldOpts.profileId || null);
			}
			var orig = editorState.profileId ? findProfile(editorState.profileId) : null;
			if (!editorState.draft._touched) editorState.draft._touched = {};
			if (field === 'url') {
				var rawStr = strVal(value, '');
				editorState.urlInputRaw = rawStr;
				editorState.draft.url = rawStr;
				if (trimStr(rawStr) !== '') editorState.draft._touched.url = true;
				else delete editorState.draft._touched.url;
			} else {
				editorState.draft[field] = value;
				editorState.draft._touched[field] = true;
			}
			editorState.validation = validateProfileDraft(editorState.draft, {originalProfile: orig});
			if (!fieldOpts.silent) notify();
			return {
				ok: editorState.validation.ok,
				validation: redactTree(deepClone(editorState.validation), activeSecrets()),
				writes: 0,
				downloads: 0
			};
		}

		function cancelProfileEditor() {
			editorState = {open: false, profileId: null, isNew: false, draft: null, validation: null, urlInputRaw: ''};
			if (pendingPreview && (pendingPreview.actionKind === 'save_profile' || pendingPreview.actionKind === 'save_and_sync_profile')) {
				delete plansById[pendingPreview.planId];
				pendingPreview = null;
			}
			lastActionError = null;
			notify();
			return {cancelled: true, writes: 0, downloads: 0};
		}

		function normalizedDraftFieldForDiff(orig, draft, field) {
			var isInh = includes(INHERITABLE_PROFILE_FIELDS, field);
			var origVal;
			if (!orig) origVal = isInh ? 'inherit' : undefined;
			else if (isInh) origVal = (orig.explicitFields && orig.explicitFields[field] && orig[field] !== 'inherit' && orig[field] !== undefined) ? orig[field] : 'inherit';
			else origVal = orig[field];

			var draftVal = draft[field];
			if (isInh && (draftVal === undefined || draftVal === 'inherit')) draftVal = 'inherit';
			return {before: origVal, after: draftVal, isInh: isInh};
		}

		function buildProfileDiffChanges(orig, draft, secs) {
			var changes = [];
			var fields = [
				'name', 'url', 'enabled', 'subscribe_mode', 'download_policy',
				'ua_mode', 'ua_preset', 'ua_custom', 'exclude', 'include', 'allow_insecure',
				'hy2_up', 'hy2_dl', 'hy2_tfo_switch', 'hy2_cg_opt',
				'schedule_enabled', 'schedule_type', 'schedule_week', 'schedule_day',
				'schedule_interval_value', 'schedule_interval_unit', 'schedule_custom_hours',
				'schedule_hour', 'schedule_minute'
			];
			for (var i = 0; i < fields.length; i++) {
				var f = fields[i];
				if (f === 'url') {
					var bu = orig ? strVal(orig._rawUrl, '') : '';
					var au = resolveEffectiveUrlForDraft(draft, orig);
					if (bu !== au) {
						changes.push({
							field: 'submgr_profile_url',
							label: '订阅链接（已脱敏）',
							before: maskUrlForDisplay(bu, secs),
							after: maskUrlForDisplay(au, secs),
							sensitive: true
						});
					}
					continue;
				}
				var pair = normalizedDraftFieldForDiff(orig, draft, f);
				var bVal = pair.before;
				var aVal = pair.after;
				if (String(bVal === undefined ? '' : bVal) !== String(aVal === undefined ? '' : aVal)) {
					changes.push({
						field: PROFILE_CONTROL_MAP[f] || f,
						label: PROFILE_FIELD_LABELS[f] || f,
						before: bVal === 'inherit' ? '跟随旧版默认值' : redactText(String(bVal === undefined ? '' : bVal), secs),
						after: aVal === 'inherit' ? '跟随旧版默认值' : redactText(String(aVal === undefined ? '' : aVal), secs),
						sensitive: false
					});
				}
			}
			return changes;
		}

		function buildDraftWithOverride(orig, draftOverride) {
			var base = buildBaseDraftFromProfile(orig);
			if (!isObj(draftOverride)) return base;
			var ks = Object.keys(draftOverride);
			for (var i = 0; i < ks.length; i++) {
				var k = ks[i];
				if (k === '_touched') continue;
				base[k] = draftOverride[k];
				base._touched[k] = true;
			}
			return base;
		}

		function previewSaveProfile(profileId, draftOverride) {
			var pid = profileId || (editorState.open ? editorState.profileId : null);
			var orig = pid ? findProfile(pid) : null;
			var draft = isObj(draftOverride)
				? buildDraftWithOverride(orig, draftOverride)
				: (editorState.open && editorState.draft ? deepClone(editorState.draft) : null);

			if (!draft) {
				var errNoDraft = {ok: false, code: 'NO_PROFILE_DRAFT', writes: 0, downloads: 0};
				setActionError(errNoDraft);
				notify();
				return errNoDraft;
			}
			var val = validateProfileDraft(draft, {originalProfile: orig});
			if (!val.ok) {
				if (editorState.open) editorState.validation = val;
				setActionError(val.errors[0]);
				notify();
				return {
					ok: false,
					code: val.errors[0].code,
					field: val.errors[0].field,
					errors: redactTree(val.errors, activeSecrets()),
					warnings: redactTree(val.warnings, activeSecrets()),
					legacyOverflowHours: val.legacyOverflowHours,
					legacyEffectiveHours: val.legacyEffectiveHours,
					writes: 0,
					downloads: 0
				};
			}

			var targetId = orig ? orig.id : (trimStr(draft.id) || ('prof_' + shortDigest(draft.name + '|' + String(profiles.length + 1) + '|' + String(planSeq + 1)).slice(0, 8)));
			draft.id = targetId;
			var effUrl = resolveEffectiveUrlForDraft(draft, orig);
			var secs = activeSecrets();
			if (effUrl) addSecretsFromUrlText(effUrl, function(s) { if (secs.indexOf(s) === -1) secs.push(s); });
			var changes = buildProfileDiffChanges(orig, draft, secs);
			var nextRun = computeNextRun({
				enabled: draft.schedule_enabled,
				type: draft.schedule_type,
				week: draft.schedule_week,
				day: draft.schedule_day,
				hour: draft.schedule_hour,
				minute: draft.schedule_minute,
				interval_value: draft.schedule_interval_value,
				interval_unit: draft.schedule_interval_unit,
				custom_hours: draft.schedule_custom_hours
			}, nowFn());
			var concurrent = readConcurrentDrafts();
			var planId = nextPlanId('SAVE_PROF');
			var digestInput = {
				action: 'save_profile',
				profileId: targetId,
				baseRevision: epoch.savedRevision,
				changes: changes,
				urlDigest: effUrl ? ('url:' + shortDigest(effUrl)) : 'url:none',
				cronExpr: nextRun.cronExpr
			};
			var plan = {
				ok: true,
				actionKind: 'save_profile',
				planId: planId,
				inputDigest: 'd_' + shortDigest(digestInput),
				confirmToken: planId + ':' + shortDigest(digestInput),
				baseRevision: epoch.savedRevision,
				scope: ['profile:' + targetId],
				profileId: targetId,
				isNew: !orig,
				changes: changes,
				schedulePreview: nextRun,
				warnings: redactTree(val.warnings, secs),
				untouched: ['otherProfiles', 'manualNodes', 'legacyDefaults', 'businessIPv6', 'routeDrafts'],
				concurrentDraftsKept: concurrent.items,
				downloads: 0,
				writes: 0,
				cachePublished: false,
				_draftPayload: deepClone(draft)
			};
			storePlan(plan);
			notify();
			return sanitizePlanForCaller(plan);
		}

		function sanitizePlanForCaller(plan) {
			if (!isObj(plan)) return null;
			var copy = deepClone(plan);
			delete copy._draftRefs;
			delete copy._draftPayload;
			delete copy._incomingNormalized;
			delete copy._incomingByProfile;
			delete copy._defaultsPayload;
			delete copy._legacyIncomingNormalized;
			return redactTree(copy, activeSecrets());
		}

		function buildNextProfileRecord(draft, orig) {
			var effUrl = resolveEffectiveUrlForDraft(draft, orig);
			var secs = activeSecrets();
			if (effUrl) addSecretsFromUrlText(effUrl, function(s) { if (secs.indexOf(s) === -1) secs.push(s); });
			var exp = orig ? mergeObj(orig.explicitFields, {}) : {};
			var touched = isObj(draft._touched) ? draft._touched : {};
			var allKeys = Object.keys(PROFILE_CONTROL_MAP);
			for (var i = 0; i < allKeys.length; i++) {
				var k = allKeys[i];
				var isInh = includes(INHERITABLE_PROFILE_FIELDS, k);
				if (isInh) {
					if (draft[k] === 'inherit' || draft[k] === undefined) {
						delete exp[k];
					} else if (own(touched, k) || (orig && orig.explicitFields && orig.explicitFields[k]) || (!orig && k === 'allow_insecure')) {
						exp[k] = true;
					} else {
						delete exp[k];
					}
				} else {
					if (!orig || own(touched, k) || draft[k] !== undefined) exp[k] = true;
				}
			}
			var nextRec = {
				id: draft.id,
				name: trimStr(draft.name),
				_rawUrl: effUrl,
				urlDigest: effUrl ? ('url:' + shortDigest(effUrl)) : 'url:none',
				urlMasked: maskUrlForDisplay(effUrl, secs),
				isLocalImport: !effUrl,
				enabled: Boolean(draft.enabled),
				subscribe_mode: exp.subscribe_mode ? strVal(draft.subscribe_mode, '2') : 'inherit',
				download_policy: exp.download_policy ? strVal(draft.download_policy, 'auto') : 'inherit',
				ua_mode: exp.ua_mode ? strVal(draft.ua_mode, 'fixed') : 'inherit',
				ua_preset: exp.ua_preset ? strVal(draft.ua_preset, 'default') : 'inherit',
				ua_custom: trimStr(draft.ua_custom),
				exclude: exp.exclude ? strVal(draft.exclude, '') : undefined,
				include: exp.include ? strVal(draft.include, '') : undefined,
				allow_insecure: exp.allow_insecure ? Boolean(draft.allow_insecure) : undefined,
				hy2_up: exp.hy2_up ? strVal(draft.hy2_up, '') : undefined,
				hy2_dl: exp.hy2_dl ? strVal(draft.hy2_dl, '') : undefined,
				hy2_tfo_switch: exp.hy2_tfo_switch ? strVal(draft.hy2_tfo_switch, '2') : 'inherit',
				hy2_cg_opt: exp.hy2_cg_opt ? strVal(draft.hy2_cg_opt, 'bbr') : 'inherit',
				schedule_enabled: Boolean(draft.schedule_enabled),
				schedule_type: strVal(draft.schedule_type, '1'),
				schedule_week: strVal(draft.schedule_week, '1'),
				schedule_day: strVal(draft.schedule_day, '7'),
				schedule_hour: strVal(draft.schedule_hour, '3'),
				schedule_minute: strVal(draft.schedule_minute, '5'),
				schedule_interval_value: strVal(draft.schedule_interval_value, '1'),
				schedule_interval_unit: strVal(draft.schedule_interval_unit, '2'),
				schedule_custom_hours: trimStr(draft.schedule_custom_hours),
				xhttp_downlink_policy: orig ? orig.xhttp_downlink_policy : 'auto',
				explicitFields: exp,
				last_ok_ts: orig ? orig.last_ok_ts : 0,
				last_error_ts: orig ? orig.last_error_ts : 0,
				last_error: orig ? orig.last_error : '',
				last_group: orig ? orig.last_group : '',
				last_parser_version: orig ? orig.last_parser_version : parserVersion,
				last_input_fingerprint: orig ? orig.last_input_fingerprint : '',
				last_filter_digest: orig ? orig.last_filter_digest : '',
				last_policy_digest: orig ? orig.last_policy_digest : '',
				last_content_digest: orig ? orig.last_content_digest : '',
				scheduleStatus: orig ? orig.scheduleStatus : 'disabled',
				scheduleFailureReason: orig ? orig.scheduleFailureReason : '',
				activeSchedule: orig && orig.activeSchedule ? deepClone(orig.activeSchedule) : {enabled: false, cronExpr: '', summary: '定时更新已关闭'}
			};
			return nextRec;
		}

		function applySavedProfileRecord(draft) {
			var orig = findProfile(draft.id);
			var nextRec = buildNextProfileRecord(draft, orig);
			if (orig) {
				for (var idx = 0; idx < profiles.length; idx++) {
					if (profiles[idx].id === orig.id) { profiles[idx] = nextRec; break; }
				}
			} else {
				profiles.push(nextRec);
			}
			return nextRec;
		}

		function registerProfileSchedule(prof, isRetry) {
			var nextRun = computeNextRun(prof, nowFn());
			if (!prof.enabled || !prof.schedule_enabled) {
				prof.activeSchedule = {enabled: false, cronExpr: '', summary: '定时更新已关闭'};
				prof.scheduleStatus = 'disabled';
				prof.scheduleFailureReason = '';
				return {ok: true, registered: false, status: 'disabled', preservedOldSchedule: false};
			}
			accounting.scheduleRegistrations += 1;
			var regRes = {ok: true};
			if (scheduleRegistrar) {
				try {
					regRes = scheduleRegistrar({
						profileId: prof.id,
						cronExpr: nextRun.cronExpr,
						schedule: deepClone(nextRun),
						isRetry: Boolean(isRetry)
					}) || {ok: true};
				} catch (e) {
					regRes = {ok: false, code: 'SCHEDULE_REGISTER_ERROR', reason: e && e.message ? e.message : '计划注册异常'};
				}
			}
			if (!regRes.ok) {
				accounting.scheduleFailures += 1;
				prof.scheduleStatus = 'saved_unscheduled';
				prof.scheduleFailureReason = redactText(strVal(regRes.reason || regRes.code || '定时任务注册失败'), activeSecrets());
				return {
					ok: false,
					registered: false,
					status: 'saved_unscheduled',
					code: strVal(regRes.code, 'SCHEDULE_REGISTER_FAILED'),
					reason: prof.scheduleFailureReason,
					preservedOldSchedule: true,
					activeSchedule: deepClone(prof.activeSchedule),
					nextAction: 'retry_schedule'
				};
			}
			prof.activeSchedule = {
				enabled: true,
				cronExpr: nextRun.cronExpr,
				summary: nextRun.summary,
				nextRunAt: nextRun.nextRunAt
			};
			prof.scheduleStatus = 'scheduled';
			prof.scheduleFailureReason = '';
			return {
				ok: true,
				registered: true,
				status: 'scheduled',
				cronExpr: nextRun.cronExpr,
				nextRunAt: nextRun.nextRunAt,
				preservedOldSchedule: false
			};
		}

		function confirmSaveProfile(planOrId, confirmOpts) {
			confirmOpts = isObj(confirmOpts) ? confirmOpts : {};
			var plan = resolvePlanForConfirm(planOrId, ['save_profile']);
			var gate = checkConfirmGate(plan, confirmOpts);
			if (!gate.ok) {
				setActionError(gate);
				notify();
				return redactTree(gate, activeSecrets());
			}
			if (gate.idempotentReplay) {
				return redactTree(mergeObj(gate.receipt, {idempotentReplay: true}), activeSecrets());
			}

			var taskId = nextTaskId('SAVE_PROF');
			var savedProf = applySavedProfileRecord(plan._draftPayload);
			epoch.savedRevision += 1;
			accounting.profileSaves += 1;
			accounting.writes += 1;
			var schRes = registerProfileSchedule(savedProf, false);
			var receipt = {
				ok: true,
				taskId: taskId,
				requestId: gate.requestId,
				planId: plan.planId,
				scope: plan.scope.slice(),
				profileId: savedProf.id,
				state: schRes.ok ? 'saved_only' : 'saved_unscheduled',
				scheduleStatus: schRes.status,
				preservedOldSchedule: schRes.preservedOldSchedule,
				activeSchedule: deepClone(savedProf.activeSchedule),
				scheduleFailureReason: savedProf.scheduleFailureReason,
				nextAction: schRes.ok ? 'none' : 'retry_schedule',
				savedRevision: epoch.savedRevision,
				loadedRevision: epoch.loadedRevision,
				downloads: 0,
				unrelatedDraftWrites: 0,
				otherProfilesScheduled: 0,
				cachePublished: false,
				txnReceiptView: projectTxnReceiptView(txnApi, epoch, {
					requestId: gate.requestId,
					txnState: 'saved_only',
					components: {subscribe: 'verified', schedule: schRes.ok ? 'verified' : 'failed'},
					txnNextAction: schRes.ok ? 'apply' : 'repair'
				})
			};
			recordReceipt(plan.planId, gate.requestId, plan.inputDigest, receipt);
			appendLog(taskId, 'profile:' + savedProf.id, schRes.ok ? 'info' : 'warn',
				'仅保存订阅档案 ' + savedProf.name + '（0次下载，计划状态：' + schRes.status + (schRes.reason ? ('，原因：' + schRes.reason) : '') + '）');
			pendingPreview = null;
			lastActionError = null;
			editorState = {open: false, profileId: null, isNew: false, draft: null, validation: null, urlInputRaw: ''};
			notify();
			return redactTree(receipt, activeSecrets());
		}

		function retryProfileSchedule(profileId) {
			var prof = findProfile(profileId);
			if (!prof) return {ok: false, code: 'PROFILE_NOT_FOUND', writes: 0, downloads: 0};
			var taskId = nextTaskId('RETRY_SCH');
			var schRes = registerProfileSchedule(prof, true);
			appendLog(taskId, 'profile:' + prof.id, schRes.ok ? 'info' : 'warn',
				'手动重试订阅计划注册（' + prof.name + '）：' + schRes.status);
			if (!schRes.ok) setActionError({code: schRes.code, message: schRes.reason});
			else lastActionError = null;
			notify();
			return redactTree(mergeObj({ok: schRes.ok, taskId: taskId, profileId: prof.id, downloads: 0}, schRes), activeSecrets());
		}

		function reenter() {
			notify();
			return {
				reentered: true,
				downloads: 0,
				autoScheduleRetries: accounting.autoScheduleRetries,
				writes: 0
			};
		}

		/* ---------------- Sync Preview & Atomic Isolated Confirm (Actions 2 & 3) ---------------- */

		function evaluateSingleSourcePreview(prof, incomingSpec, syncOpts) {
			syncOpts = isObj(syncOpts) ? syncOpts : {};
			var secs = activeSecrets();
			var editDraft = syncOpts.editDraft || null;
			var effParserVer = trimStr(syncOpts.parserVersion || parserVersion);
			var curFp = computeSourceInputFingerprint(prof, defaultsState.values, {
				editDraft: editDraft,
				parserVersion: effParserVer,
				xhttp_downlink_policy: syncOpts.xhttp_downlink_policy || prof.xhttp_downlink_policy,
				secrets: secs
			});
			var reparseReasons = [];
			if (prof.last_input_fingerprint && prof.last_input_fingerprint !== curFp.fingerprint) {
				if (prof.urlDigest === curFp.urlDigest) {
					if (prof.last_parser_version && prof.last_parser_version !== curFp.parserVersion) reparseReasons.push('parser_version_changed');
					if (prof.last_filter_digest && prof.last_filter_digest !== curFp.filterDigest) reparseReasons.push('filter_changed');
					if (prof.last_policy_digest && prof.last_policy_digest !== curFp.parsePolicyDigest) reparseReasons.push('parse_policy_changed');
					if (!reparseReasons.length) reparseReasons.push('parse_policy_changed');
				}
			}
			var reparseRequired = reparseReasons.length > 0;

			var incObj = isObj(incomingSpec) ? incomingSpec : {status: 'unchanged', nodes: []};
			var status = strVal(incObj.status, Array.isArray(incObj.nodes) ? 'ok' : 'unchanged');
			var rawIncNodes = Array.isArray(incObj.nodes) ? incObj.nodes : [];
			/* If URL unchanged + reparseRequired, and caller did NOT provide reparsed nodes (status:'unchanged', nodes:[]),
			 * do NOT diff against [] (which would falsely mark every existing node missing / SUBSCRIPTION_EMPTY_RESULT)! */
			var reparseInputPending = Boolean(status === 'unchanged' && reparseRequired && rawIncNodes.length === 0);
			var reparseNotice = reparseRequired
				? (reparseInputPending
					? ('订阅地址未变，但解析器版本/过滤条件/解析策略已变化（' + reparseReasons.join(', ') + '）；需先重新拉取并重新解析远端内容后再预览节点差异（已保留现有节点不误标消失）。')
					: ('订阅地址未变，但解析器版本/过滤条件/解析策略已变化（' + reparseReasons.join(', ') + '）；命中旧缓存仍须重新解析并核对差异。'))
				: '';

			var incNodes = [];
			var i, j;
			for (i = 0; i < rawIncNodes.length; i++) {
				var rn = deepClone(rawIncNodes[i]);
				if (!rn.source && !rn._profile_id) rn.source = prof.id;
				walkSecretsObj(rn, 0, false, function(sv) { if (secs.indexOf(sv) === -1) secs.push(sv); });
				/* No magic locator>=1000 sentinel: pass null fallback so unsaved incoming nodes have locator:null! */
				incNodes.push(normalizeNodeRecord(rn, null, secs));
			}

			/* Separate existing nodes belonging to THIS source vs other sources. */
			var existingMine = [];
			var existingOtherByLoc = Object.create(null);
			for (i = 0; i < nodes.length; i++) {
				if (nodes[i].source === prof.id) existingMine.push(nodes[i]);
				else if (nodes[i].locator !== null) existingOtherByLoc[String(nodes[i].locator)] = nodes[i];
			}

			var added = [];
			var updated = [];
			var unchanged = [];
			var missing = [];
			var pendingRepair = [];
			var matchedIncomingIdx = Object.create(null);

			var incByIdent = Object.create(null);
			for (i = 0; i < incNodes.length; i++) {
				var iid = incNodes[i].identity;
				if (iid) {
					if (!incByIdent[iid]) incByIdent[iid] = [];
					incByIdent[iid].push(i);
				}
			}
			var existByIdent = Object.create(null);
			for (i = 0; i < existingMine.length; i++) {
				var eid = existingMine[i].identity;
				if (eid) {
					if (!existByIdent[eid]) existByIdent[eid] = [];
					existByIdent[eid].push(existingMine[i]);
				}
			}

			if (status === 'failed' || status === 'empty') {
				for (i = 0; i < existingMine.length; i++) {
					unchanged.push({
						uid: existingMine[i].uid,
						locator: existingMine[i].locator,
						name: existingMine[i].name,
						reason: status === 'empty' ? 'EMPTY_RESULT_KEEP_OLD' : 'KEEP_OLD_ON_SYNC_FAIL'
					});
				}
			} else if (reparseInputPending) {
				for (i = 0; i < existingMine.length; i++) {
					unchanged.push({
						uid: existingMine[i].uid,
						locator: existingMine[i].locator,
						name: existingMine[i].name,
						reason: 'REPARSE_INPUT_PENDING'
					});
				}
			} else if (status === 'unchanged' && !reparseRequired) {
				for (i = 0; i < existingMine.length; i++) {
					unchanged.push({
						uid: existingMine[i].uid,
						locator: existingMine[i].locator,
						name: existingMine[i].name,
						reason: 'IDENTICAL_CONTENT'
					});
				}
			} else {
				/* Classify existing nodes of this source strictly by stable uid / unique (source, identity). NEVER match by name! */
				for (i = 0; i < existingMine.length; i++) {
					var ex = existingMine[i];
					var exIdent = ex.identity;
					if (!exIdent || (existByIdent[exIdent] && existByIdent[exIdent].length > 1)) {
						pendingRepair.push({
							uid: ex.uid,
							locator: ex.locator,
							name: ex.name,
							code: 'AMBIGUOUS',
							reason: '同一来源存在重复或缺失稳定身份，须人工确认'
						});
						continue;
					}
					var matches = [];
					for (j = 0; j < incNodes.length; j++) {
						var cand = incNodes[j];
						if (cand.identity === exIdent && cand.source === ex.source) {
							matches.push({idx: j, node: cand});
						}
					}
					if (matches.length > 1) {
						pendingRepair.push({
							uid: ex.uid,
							locator: ex.locator,
							name: ex.name,
							code: 'AMBIGUOUS',
							reason: '远端返回多条相同身份节点，须人工确认'
						});
						continue;
					}
					if (matches.length === 0) {
						var sameNameIncoming = false;
						for (j = 0; j < incNodes.length; j++) {
							if (incNodes[j].name === ex.name) { sameNameIncoming = true; break; }
						}
						missing.push({
							uid: ex.uid,
							locator: ex.locator,
							identity: ex.identity,
							name: ex.name,
							sameNamePresentNotBound: sameNameIncoming,
							reason: sameNameIncoming ? 'REMOTE_MISSING_NO_NAME_FALLBACK' : 'REMOTE_MISSING'
						});
						continue;
					}

					var mIdx = matches[0].idx;
					var mNode = matches[0].node;
					matchedIncomingIdx[String(mIdx)] = true;

					/* S106-06: Preserve local alias override on unique identity match when only renamed/reordered! */
					var effectiveIncoming = mergeObj(mNode, {
						uid: ex.uid,
						locator: mNode.locator !== null ? mNode.locator : ex.locator,
						name: ex.localAliasOverride ? ex.name : mNode.name,
						localAliasOverride: ex.localAliasOverride
					});
					var fieldDiffs = diffNodeFields(ex, effectiveIncoming, secs);
					var reordered = effectiveIncoming.locator !== ex.locator;
					if (fieldDiffs.length === 0 && !reordered) {
						unchanged.push({
							uid: ex.uid,
							locator: ex.locator,
							name: ex.name,
							reason: 'NO_FIELD_CHANGE'
						});
					} else {
						updated.push({
							uid: ex.uid,
							locatorBefore: ex.locator,
							locatorAfter: effectiveIncoming.locator,
							identity: ex.identity,
							name: effectiveIncoming.name,
							aliasKept: Boolean(ex.localAliasOverride && effectiveIncoming.name === ex.name),
							reordered: reordered,
							diffs: fieldDiffs,
							_nextNode: effectiveIncoming
						});
					}
				}

				/* Check unmatched incoming nodes for cross-source same-locator conflict (S106-05), duplicate identity, or genuine additions. */
				for (j = 0; j < incNodes.length; j++) {
					if (matchedIncomingIdx[String(j)]) continue;
					var inc = incNodes[j];
					var occOther = (inc.locator !== null && own(existingOtherByLoc, String(inc.locator))) ? existingOtherByLoc[String(inc.locator)] : null;
					if (occOther) {
						pendingRepair.push({
							uid: inc.uid,
							locator: inc.locator,
							name: inc.name,
							code: 'IDENTITY_MISMATCH',
							expected: occOther.uid,
							observed: inc.uid,
							reason: '同号异源冲突：位置 #' + String(inc.locator) + ' 已被 ' + occOther.uid + ' 占用，禁止静默重绑'
						});
						continue;
					}
					if (inc.identity && incByIdent[inc.identity] && incByIdent[inc.identity].length > 1) {
						pendingRepair.push({
							uid: inc.uid,
							locator: inc.locator,
							name: inc.name,
							code: 'AMBIGUOUS',
							reason: '远端返回重复身份节点，须人工确认'
						});
						continue;
					}
					added.push({
						uid: inc.uid,
						locator: inc.locator,
						identity: inc.identity,
						name: inc.name,
						type: inc.type,
						protocolName: inc.protocolName,
						_nextNode: inc
					});
				}
			}

			/* Call REAL #106 Fss4Refs refs.plan with op:'subscription.refresh' + concurrent draftRefs! */
			var concurrent = readConcurrentDrafts();
			var extraDraftRefs = includeDraftRefs(concurrent.draftRefs, syncOpts.draftRefs);
			var refreshSimNodes = [];
			for (i = 0; i < incNodes.length; i++) {
				refreshSimNodes.push({
					locator: incNodes[i].locator,
					uid: incNodes[i].uid,
					identity: incNodes[i].identity,
					source: incNodes[i].source,
					type: incNodes[i].type,
					ssObfs: incNodes[i].ssObfs
				});
			}
			var refsRefreshStatus = reparseInputPending ? 'unchanged' : ((status === 'unchanged' && reparseRequired) ? 'ok' : status);
			var refsEnv = runRealRefsPlan({
				snapshotId: snapshotId,
				epoch: epoch,
				nodes: nodes,
				refs: refs,
				kv: baseKv,
				loadedNodes: loadedNodes,
				loadedRefs: loadedRefs,
				loadedEvidence: loadedEvidence,
				loadedKvDigest: loadedKvDigest,
				edition: edition,
				anytlsUdp: anytlsUdp,
				roleBindings: roleBindings,
				metaUidMap: metaUidMap
			}, {
				op: 'subscription.refresh',
				subjects: [prof.id],
				draftRefs: extraDraftRefs
			}, {
				refreshResult: {
					profile: prof.id,
					status: refsRefreshStatus,
					nodes: refreshSimNodes
				}
			}, refsApi);

			var refsData = (refsEnv && refsEnv.kind === 'response') ? refsEnv.data : null;
			if (refsData && Array.isArray(refsData.losses) && refsData.losses.length > 0) {
				for (i = 0; i < refsData.losses.length; i++) {
					var loss = refsData.losses[i];
					pendingRepair.push({
						uid: loss.path && loss.path[0] ? loss.path[0] : prof.id,
						owner: loss.owner,
						role: loss.role,
						family: loss.family,
						code: loss.reason,
						reason: '协议能力下降或不再支持当前活动引用（' + loss.reason + '）'
					});
				}
			}

			var totalWritesEst = added.length + updated.length + missing.length;
			return {
				profileId: prof.id,
				profileName: prof.name,
				urlMasked: prof.urlMasked,
				status: status,
				reparseRequired: reparseRequired,
				reparseInputPending: reparseInputPending,
				reparseReasons: reparseReasons,
				reparseNotice: reparseNotice,
				inputFingerprint: curFp,
				summary: {
					added: added.length,
					updated: updated.length,
					unchanged: unchanged.length,
					missing: missing.length,
					pendingRepair: pendingRepair.length,
					totalWritesEstimated: (status === 'failed' || status === 'empty' || reparseInputPending) ? 0 : totalWritesEst
				},
				items: {
					added: added,
					updated: updated,
					unchanged: unchanged,
					missing: missing,
					pendingRepair: pendingRepair
				},
				scheduleImpact: {
					changed: false,
					activeSchedule: deepClone(prof.activeSchedule),
					note: '同步操作不修改已有定时计划'
				},
				refsPlanEnvelope: refsEnv,
				refsPlan: refsData,
				cachePublished: false
			};
		}

		function previewSyncProfile(profileId, incomingSpec, syncOpts) {
			syncOpts = isObj(syncOpts) ? syncOpts : {};
			var orig = profileId ? findProfile(profileId) : null;
			var editDraft = null;
			if (syncOpts.saveAndSync && editorState.open && editorState.draft) {
				editDraft = deepClone(editorState.draft);
			} else if (isObj(syncOpts.editDraft)) {
				editDraft = buildDraftWithOverride(orig, syncOpts.editDraft);
			}

			/* Allow saveAndSync for brand-new profiles (profileId=null) as well as existing profiles! */
			if (!orig && !editDraft) {
				var errNotFound = {ok: false, code: 'PROFILE_NOT_FOUND', writes: 0, downloads: 0, cachePublished: false};
				setActionError(errNotFound);
				notify();
				return errNotFound;
			}
			if (editDraft) {
				var val = validateProfileDraft(editDraft, {originalProfile: orig});
				if (!val.ok) {
					if (editorState.open) editorState.validation = val;
					setActionError(val.errors[0]);
					notify();
					return {ok: false, code: val.errors[0].code, field: val.errors[0].field, errors: redactTree(val.errors, activeSecrets()), writes: 0, downloads: 0, cachePublished: false};
				}
				if (!editDraft.id) {
					editDraft.id = orig ? orig.id : ('prof_' + shortDigest(editDraft.name + '|' + String(profiles.length + 1) + '|' + String(planSeq + 1)).slice(0, 8));
				}
			}

			var targetProf = orig || buildNextProfileRecord(editDraft, null);
			var effEnabled = editDraft ? Boolean(editDraft.enabled) : Boolean(targetProf.enabled);
			if (!effEnabled && syncOpts.allowDisabled !== true) {
				var errDis = {ok: false, code: 'PROFILE_DISABLED', profileId: targetProf.id, writes: 0, downloads: 0, cachePublished: false};
				setActionError(errDis);
				notify();
				return errDis;
			}

			var secs = activeSecrets();
			var profileChanges = editDraft ? buildProfileDiffChanges(orig, editDraft, secs) : [];
			var schedulePreview = editDraft ? computeNextRun({
				enabled: editDraft.schedule_enabled,
				type: editDraft.schedule_type,
				week: editDraft.schedule_week,
				day: editDraft.schedule_day,
				hour: editDraft.schedule_hour,
				minute: editDraft.schedule_minute,
				interval_value: editDraft.schedule_interval_value,
				interval_unit: editDraft.schedule_interval_unit,
				custom_hours: editDraft.schedule_custom_hours
			}, nowFn()) : null;

			var sourcePrev = evaluateSingleSourcePreview(targetProf, incomingSpec, mergeObj(syncOpts, {editDraft: editDraft}));
			if (schedulePreview) {
				sourcePrev.scheduleImpact = {
					changed: true,
					activeSchedule: deepClone(targetProf.activeSchedule),
					nextSchedule: schedulePreview,
					note: '保存并同步将同时应用本次档案设置与计划变更：' + schedulePreview.summary
				};
			}

			var planId = nextPlanId('SYNC_ONE');
			var digestObj = {
				action: editDraft ? 'save_and_sync_profile' : 'sync_profile',
				profileId: targetProf.id,
				baseRevision: epoch.savedRevision,
				profileChanges: profileChanges,
				fingerprint: sourcePrev.inputFingerprint.fingerprint,
				summary: sourcePrev.summary
			};
			var plan = {
				ok: true,
				actionKind: editDraft ? 'save_and_sync_profile' : 'sync_profile',
				planId: planId,
				inputDigest: 'd_' + shortDigest(digestObj),
				confirmToken: planId + ':' + shortDigest(digestObj),
				baseRevision: epoch.savedRevision,
				scope: ['profile:' + targetProf.id],
				profileId: targetProf.id,
				isNew: !orig,
				saveAndSync: Boolean(editDraft),
				profileChanges: profileChanges,
				schedulePreview: schedulePreview,
				sourcePreview: sourcePrev,
				concurrentDraftsKept: readConcurrentDrafts().items,
				untouched: ['otherProfiles', 'manualNodes', 'businessIPv6', 'routeDrafts'],
				downloads: 0,
				writes: 0,
				cachePublished: false,
				_draftPayload: editDraft,
				_incomingNormalized: sourcePrev
			};
			storePlan(plan);
			notify();
			return sanitizePlanForCaller(plan);
		}

		function applySingleSourceSyncCommit(prof, sourcePrev, execOpts) {
			execOpts = isObj(execOpts) ? execOpts : {};
			var engine = trimStr(execOpts.engine || 'native');
			var prevNodesSnapshot = deepClone(nodes);
			var persistedProf = findProfile(prof.id);
			var prevProfSnapshot = persistedProf ? deepClone(persistedProf) : null;
			var prevCachePublished = accounting.cachePublishes;

			/* Check hard blockers BEFORE touching any nodes or profile state! */
			if (sourcePrev.status === 'failed' || sourcePrev.status === 'empty') {
				if (!execOpts.atomicDraftCheck) {
					prof.last_error_ts = Math.floor(nowFn() / 1000);
					prof.last_error = sourcePrev.status === 'empty' ? '远端订阅返回空节点，保留原节点与缓存' : '远端订阅下载或解析失败，保留原节点与缓存';
				}
				return {
					ok: false,
					profileId: prof.id,
					code: sourcePrev.status === 'empty' ? 'SUBSCRIPTION_EMPTY_RESULT' : 'SUBSCRIPTION_SYNC_FAILED',
					preservedOldNodes: true,
					preservedOldCache: true,
					preservedOldSchedule: true,
					cachePublished: false,
					writes: 0
				};
			}

			if (sourcePrev.reparseInputPending) {
				return {
					ok: false,
					profileId: prof.id,
					code: 'REPARSE_INPUT_REQUIRED',
					reparseRequired: true,
					reparseInputPending: true,
					preservedOldNodes: true,
					preservedOldCache: true,
					preservedOldSchedule: true,
					cachePublished: false,
					writes: 0
				};
			}

			if (sourcePrev.summary && sourcePrev.summary.pendingRepair > 0) {
				var firstPend = (sourcePrev.items && sourcePrev.items.pendingRepair && sourcePrev.items.pendingRepair[0]) || {code: 'PENDING_REPAIR'};
				return {
					ok: false,
					profileId: prof.id,
					code: strVal(firstPend.code, 'PENDING_REPAIR'),
					blockedByPendingRepair: true,
					pendingRepairCount: sourcePrev.summary.pendingRepair,
					preservedOldNodes: true,
					preservedOldCache: true,
					preservedOldSchedule: true,
					cachePublished: false,
					writes: 0
				};
			}

			var refsData = sourcePrev.refsPlan;
			var refsEnv = sourcePrev.refsPlanEnvelope;
			if (!refsData || refsData.allowed !== true) {
				var errCode = (refsData && refsData.issues && refsData.issues[0])
					? refsData.issues[0].code
					: ((refsEnv && refsEnv.kind === 'error' && refsEnv.data && refsEnv.data.code) ? refsEnv.data.code : 'REFS_BLOCKED');
				return {
					ok: false,
					profileId: prof.id,
					code: errCode,
					blockedByRefs: true,
					refsPlan: refsData,
					refsPlanEnvelope: refsEnv || null,
					preservedOldNodes: true,
					preservedOldCache: true,
					preservedOldSchedule: true,
					cachePublished: false,
					writes: 0
				};
			}

			/* Identical content with zero changes -> 0 node writes! */
			if (sourcePrev.summary.added === 0 && sourcePrev.summary.updated === 0 && sourcePrev.summary.missing === 0) {
				prof.last_ok_ts = Math.floor(nowFn() / 1000);
				prof.last_error = '';
				prof.last_input_fingerprint = sourcePrev.inputFingerprint.fingerprint;
				prof.last_parser_version = sourcePrev.inputFingerprint.parserVersion;
				prof.last_filter_digest = sourcePrev.inputFingerprint.filterDigest;
				prof.last_policy_digest = sourcePrev.inputFingerprint.parsePolicyDigest;
				return {
					ok: true,
					profileId: prof.id,
					added: 0,
					updated: 0,
					missing: 0,
					unchanged: sourcePrev.summary.unchanged,
					writes: 0,
					cachePublished: false,
					noOp: true
				};
			}

			/* Optional writeExecutor hook for S106-20 write fault injection (native vs shell, schema 1 vs 2). */
			if (writeExecutor) {
				var execRes;
				try {
					execRes = writeExecutor({
						profileId: prof.id,
						schema: schema,
						engine: engine,
						summary: sourcePrev.summary
					});
				} catch (e) {
					execRes = {ok: false, code: 'WRITE_FAULT', reason: e && e.message ? e.message : 'write fault'};
				}
				if (execRes && execRes.ok === false) {
					nodes = prevNodesSnapshot;
					if (!execOpts.atomicDraftCheck && prevProfSnapshot) {
						for (var pi = 0; pi < profiles.length; pi++) {
							if (profiles[pi].id === prof.id) { profiles[pi] = prevProfSnapshot; break; }
						}
					}
					accounting.cachePublishes = prevCachePublished;
					return {
						ok: false,
						profileId: prof.id,
						code: strVal(execRes.code, 'WRITE_FAULT'),
						onWriteFault: 'restore_or_protect',
						state: execRes.undoVerified === false ? 'protected' : 'old_running',
						engine: engine,
						schema: schema,
						preservedOldNodes: true,
						preservedOldCache: true,
						preservedOldSchedule: true,
						cachePublished: false,
						writes: 0
					};
				}
			}

			/* Apply strictly to THIS profile's nodes (other sources & manual nodes untouched!). */
			var maxLoc = 0;
			var i;
			for (i = 0; i < nodes.length; i++) {
				if (nodes[i].locator !== null && nodes[i].locator > maxLoc) maxLoc = nodes[i].locator;
			}

			var missingSet = Object.create(null);
			for (i = 0; i < sourcePrev.items.missing.length; i++) missingSet[sourcePrev.items.missing[i].uid] = true;
			var updatedByUid = Object.create(null);
			for (i = 0; i < sourcePrev.items.updated.length; i++) updatedByUid[sourcePrev.items.updated[i].uid] = sourcePrev.items.updated[i]._nextNode;

			var nextNodes = [];
			for (i = 0; i < nodes.length; i++) {
				var cur = nodes[i];
				if (cur.source !== prof.id) {
					nextNodes.push(cur);
					continue;
				}
				if (own(missingSet, cur.uid)) continue;
				if (own(updatedByUid, cur.uid)) {
					nextNodes.push(deepClone(updatedByUid[cur.uid]));
				} else {
					nextNodes.push(cur);
				}
			}
			for (i = 0; i < sourcePrev.items.added.length; i++) {
				var addNode = deepClone(sourcePrev.items.added[i]._nextNode);
				if (addNode.locator === null || addNode.locator === undefined) {
					maxLoc += 1;
					addNode.locator = maxLoc;
				}
				addNode.source = prof.id;
				nextNodes.push(addNode);
			}

			nodes = nextNodes;
			prof.last_ok_ts = Math.floor(nowFn() / 1000);
			prof.last_error = '';
			prof.last_input_fingerprint = sourcePrev.inputFingerprint.fingerprint;
			prof.last_parser_version = sourcePrev.inputFingerprint.parserVersion;
			prof.last_filter_digest = sourcePrev.inputFingerprint.filterDigest;
			prof.last_policy_digest = sourcePrev.inputFingerprint.parsePolicyDigest;
			var nodeWrites = sourcePrev.summary.added + sourcePrev.summary.updated + sourcePrev.summary.missing;
			accounting.writes += nodeWrites;
			accounting.cachePublishes += 1;
			return {
				ok: true,
				profileId: prof.id,
				added: sourcePrev.summary.added,
				updated: sourcePrev.summary.updated,
				missing: sourcePrev.summary.missing,
				unchanged: sourcePrev.summary.unchanged,
				writes: nodeWrites,
				cachePublished: true
			};
		}

		function confirmSyncProfile(planOrId, confirmOpts) {
			confirmOpts = isObj(confirmOpts) ? confirmOpts : {};
			var plan = resolvePlanForConfirm(planOrId, ['sync_profile', 'save_and_sync_profile']);
			var gate = checkConfirmGate(plan, confirmOpts);
			if (!gate.ok) {
				setActionError(gate);
				notify();
				return redactTree(gate, activeSecrets());
			}
			if (gate.idempotentReplay) {
				return redactTree(mergeObj(gate.receipt, {idempotentReplay: true}), activeSecrets());
			}

			var taskId = nextTaskId('SYNC_ONE');
			var existingProf = findProfile(plan.profileId);
			/* ATOMIC: evaluate & commit sync on a staged profile copy BEFORE mutating saved profile/schedule/revision/editor! */
			var stagedProf = plan._draftPayload
				? buildNextProfileRecord(plan._draftPayload, existingProf)
				: (existingProf ? deepClone(existingProf) : null);
			if (!stagedProf) {
				var nf = {ok: false, code: 'PROFILE_NOT_FOUND', writes: 0, downloads: 0};
				setActionError(nf);
				notify();
				return nf;
			}

			accounting.downloads += 1;
			accounting.singleSyncs += 1;
			var commitRes = applySingleSourceSyncCommit(stagedProf, plan._incomingNormalized, mergeObj(confirmOpts, {atomicDraftCheck: Boolean(plan._draftPayload)}));

			var schRes = null;
			if (commitRes.ok) {
				if (plan._draftPayload) {
					var savedProf = applySavedProfileRecord(plan._draftPayload);
					savedProf.last_ok_ts = stagedProf.last_ok_ts;
					savedProf.last_error = stagedProf.last_error;
					savedProf.last_input_fingerprint = stagedProf.last_input_fingerprint;
					savedProf.last_parser_version = stagedProf.last_parser_version;
					savedProf.last_filter_digest = stagedProf.last_filter_digest;
					savedProf.last_policy_digest = stagedProf.last_policy_digest;
					accounting.profileSaves += 1;
					schRes = registerProfileSchedule(savedProf, false);
					epoch.savedRevision += 1;
					editorState = {open: false, profileId: null, isNew: false, draft: null, validation: null, urlInputRaw: ''};
				} else {
					if (existingProf) {
						existingProf.last_ok_ts = stagedProf.last_ok_ts;
						existingProf.last_error = stagedProf.last_error;
						existingProf.last_input_fingerprint = stagedProf.last_input_fingerprint;
						existingProf.last_parser_version = stagedProf.last_parser_version;
						existingProf.last_filter_digest = stagedProf.last_filter_digest;
						existingProf.last_policy_digest = stagedProf.last_policy_digest;
					}
					if (commitRes.writes > 0) epoch.savedRevision += 1;
				}
				lastActionError = null;
			} else {
				/* On sync failure: saved profile, schedule, savedRevision, and open editor stay untouched! */
				if (!plan._draftPayload && existingProf && stagedProf.last_error) {
					existingProf.last_error_ts = stagedProf.last_error_ts;
					existingProf.last_error = stagedProf.last_error;
				}
				setActionError(commitRes);
			}

			var finalState = !commitRes.ok
				? (commitRes.state || 'old_running')
				: (schRes && !schRes.ok ? 'saved_unscheduled' : 'saved_only');
			var receipt = mergeObj({
				taskId: taskId,
				requestId: gate.requestId,
				planId: plan.planId,
				scope: plan.scope.slice(),
				syncJobs: 1,
				downloads: 1,
				savedRevision: epoch.savedRevision,
				loadedRevision: epoch.loadedRevision,
				unrelatedDraftWrites: 0,
				otherProfilesScheduled: 0,
				scheduleStatus: schRes ? schRes.status : (existingProf ? existingProf.scheduleStatus : 'disabled'),
				preservedOldSchedule: schRes ? schRes.preservedOldSchedule : true,
				scheduleFailureReason: schRes && !schRes.ok ? schRes.reason : '',
				nextAction: schRes && !schRes.ok ? 'retry_schedule' : (commitRes.ok ? 'none' : 'preview'),
				state: finalState,
				txnReceiptView: projectTxnReceiptView(txnApi, epoch, {
					requestId: gate.requestId,
					txnState: finalState === 'protected' ? 'protected' : (commitRes.ok ? 'saved_only' : 'old_running'),
					loadedRevision: finalState === 'protected' ? null : epoch.loadedRevision,
					guardState: finalState === 'protected' ? 'active' : 'unchanged',
					rollback: commitRes.onWriteFault ? (finalState === 'protected' ? 'failed' : 'restored') : 'not_required',
					components: {subscribe: commitRes.ok ? 'verified' : 'failed', schedule: schRes ? (schRes.ok ? 'verified' : 'failed') : 'unchanged'},
					txnNextAction: finalState === 'protected' ? 'reconcile' : (schRes && !schRes.ok ? 'repair' : (commitRes.ok ? 'apply' : 'preview')),
					failure: commitRes.ok ? null : {code: strVal(commitRes.code, 'SYNC_FAILED'), path: 'profile:' + stagedProf.id}
				})
			}, commitRes);
			if (schRes && !schRes.ok) {
				receipt.state = 'saved_unscheduled';
				receipt.nextAction = 'retry_schedule';
			}

			recordReceipt(plan.planId, gate.requestId, plan.inputDigest, receipt);
			appendLog(taskId, 'profile:' + stagedProf.id, commitRes.ok ? (schRes && !schRes.ok ? 'warn' : 'info') : 'error',
				'单份同步 ' + stagedProf.name + '：' + (commitRes.ok
					? ('新增 ' + String(commitRes.added) + ' / 更新 ' + String(commitRes.updated) + ' / 未改 ' + String(commitRes.unchanged) + ' / 消失 ' + String(commitRes.missing) +
						(schRes && !schRes.ok ? ('；计划注册失败（saved_unscheduled）：' + schRes.reason) : ''))
					: ('未发布缓存（' + strVal(commitRes.code, 'FAILED') + '），已保留旧档案、旧节点与旧计划')));
			pendingPreview = null;
			notify();
			return redactTree(receipt, activeSecrets());
		}

		/* Non-blocking scheduled sync runner (always uses saved revision, ZERO blocking modal, hands off draft conflicts cleanly). */
		function runScheduledSync(profileId, incomingSpec, syncOpts) {
			syncOpts = isObj(syncOpts) ? syncOpts : {};
			var prof = findProfile(profileId);
			if (!prof) return {ok: false, code: 'PROFILE_NOT_FOUND', blockingModal: false, writes: 0, downloads: 0};
			if (!prof.enabled || !prof.schedule_enabled) {
				return {ok: false, code: 'SCHEDULE_INACTIVE', profileId: prof.id, blockingModal: false, writes: 0, downloads: 0};
			}

			var taskId = nextTaskId('CRON_SYNC');
			accounting.scheduledSyncRuns += 1;
			accounting.downloads += 1;

			/* Evaluate strictly against SAVED profile (ignores unsaved editorState.draft!), overlaying concurrent Fss4Drafts! */
			var concurrent = readConcurrentDrafts();
			var sourcePrev = evaluateSingleSourcePreview(prof, incomingSpec, mergeObj(syncOpts, {editDraft: null}));
			var refsBlocked = Boolean(!sourcePrev.refsPlan || sourcePrev.refsPlan.allowed !== true);
			var hasDraftConflict = Boolean(concurrent.hasUnsaved && (refsBlocked || sourcePrev.summary.missing > 0 || sourcePrev.summary.pendingRepair > 0));

			if (refsBlocked || sourcePrev.summary.pendingRepair > 0 || sourcePrev.status === 'failed' || sourcePrev.status === 'empty' || sourcePrev.reparseInputPending) {
				var firstDraftPage = (concurrent.items[0] && concurrent.items[0].page) ? concurrent.items[0].page : '#rules';
				var firstDraftField = (concurrent.items[0] && concurrent.items[0].field) ? concurrent.items[0].field : '';
				var refsErrCode = (sourcePrev.refsPlanEnvelope && sourcePrev.refsPlanEnvelope.kind === 'error' && sourcePrev.refsPlanEnvelope.data && sourcePrev.refsPlanEnvelope.data.code)
					? sourcePrev.refsPlanEnvelope.data.code
					: null;
				var blockCode = sourcePrev.status === 'failed'
					? 'SUBSCRIPTION_SYNC_FAILED'
					: (sourcePrev.status === 'empty'
						? 'SUBSCRIPTION_EMPTY_RESULT'
						: (sourcePrev.reparseInputPending
							? 'REPARSE_INPUT_REQUIRED'
							: (refsErrCode
								? refsErrCode
								: ((sourcePrev.refsPlan && sourcePrev.refsPlan.issues && sourcePrev.refsPlan.issues[0])
									? sourcePrev.refsPlan.issues[0].code
									: (sourcePrev.summary.pendingRepair > 0 ? sourcePrev.items.pendingRepair[0].code : 'REFS_BLOCKED')))));
				var resBlocked = {
					ok: false,
					taskId: taskId,
					profileId: prof.id,
					versionSource: 'saved',
					blockingModal: false,
					editorPreserved: Boolean(editorState.open),
					code: blockCode,
					conflictWithDrafts: hasDraftConflict,
					concurrentDrafts: concurrent.items,
					sourcePreview: sourcePrev,
					handoffTarget: {
						hash: firstDraftPage,
						params: {source: 'profiles', notice: 'scheduled_sync_conflict', field: firstDraftField}
					},
					preservedOldNodes: true,
					preservedOldCache: true,
					preservedOldSchedule: true,
					cachePublished: false,
					writes: 0,
					downloads: 1
				};
				lastScheduledSync = deepClone(resBlocked);
				appendLog(taskId, 'cron:' + prof.id, 'warn',
					'定时同步 ' + prof.name + '（按已保存版运行，无阻塞弹窗）：受引用或草稿冲突阻断（' + resBlocked.code + '），已保留旧节点与旧缓存');
				notify();
				return redactTree(resBlocked, activeSecrets());
			}

			var commitRes = applySingleSourceSyncCommit(prof, sourcePrev, syncOpts);
			if (commitRes.ok && commitRes.writes > 0) epoch.savedRevision += 1;
			var resOk = mergeObj({
				taskId: taskId,
				versionSource: 'saved',
				blockingModal: false,
				editorPreserved: Boolean(editorState.open),
				conflictWithDrafts: false,
				unrelatedDraftWrites: 0,
				downloads: 1,
				savedRevision: epoch.savedRevision,
				loadedRevision: epoch.loadedRevision
			}, commitRes);
			lastScheduledSync = deepClone(resOk);
			appendLog(taskId, 'cron:' + prof.id, commitRes.ok ? 'info' : 'error',
				'定时同步 ' + prof.name + '（按已保存版运行，无阻塞弹窗）：新增 ' + String(commitRes.added || 0) + ' / 更新 ' + String(commitRes.updated || 0) + ' / 消失 ' + String(commitRes.missing || 0));
			notify();
			return redactTree(resOk, activeSecrets());
		}

		function previewSyncAll(incomingByProfileId, syncOpts) {
			syncOpts = isObj(syncOpts) ? syncOpts : {};
			incomingByProfileId = isObj(incomingByProfileId) ? incomingByProfileId : {};
			var onlyIds = Array.isArray(syncOpts.onlyProfileIds) ? syncOpts.onlyProfileIds : null;
			var enabledPreviews = [];
			var skippedDisabled = [];
			for (var i = 0; i < profiles.length; i++) {
				var p = profiles[i];
				if (onlyIds && onlyIds.indexOf(p.id) === -1) continue;
				if (!p.enabled) {
					skippedDisabled.push({profileId: p.id, profileName: p.name, reason: 'PROFILE_DISABLED_SKIPPED'});
					continue;
				}
				var inc = own(incomingByProfileId, p.id) ? incomingByProfileId[p.id] : {status: 'unchanged', nodes: []};
				enabledPreviews.push(evaluateSingleSourcePreview(p, inc, syncOpts));
			}
			var planId = nextPlanId(onlyIds ? 'RETRY_FAILED' : 'SYNC_ALL');
			var digestObj = {
				action: onlyIds ? 'retry_failed_sync' : 'sync_all',
				baseRevision: epoch.savedRevision,
				profileIds: enabledPreviews.map(function(x) { return x.profileId; }),
				summaries: enabledPreviews.map(function(x) { return x.summary; })
			};
			var plan = {
				ok: true,
				actionKind: onlyIds ? 'retry_failed_sync' : 'sync_all',
				planId: planId,
				inputDigest: 'd_' + shortDigest(digestObj),
				confirmToken: planId + ':' + shortDigest(digestObj),
				baseRevision: epoch.savedRevision,
				scope: [onlyIds ? 'subscribe.retry_failed' : 'subscribe.sync_all'],
				dispatchCount: enabledPreviews.length,
				enabledProfileIds: enabledPreviews.map(function(x) { return x.profileId; }),
				skippedDisabled: skippedDisabled,
				sourcePreviews: enabledPreviews,
				isolatedFromLegacyDefaults: true,
				concurrentDraftsKept: readConcurrentDrafts().items,
				downloads: 0,
				writes: 0,
				cachePublished: false,
				_incomingByProfile: enabledPreviews
			};
			storePlan(plan);
			notify();
			return sanitizePlanForCaller(plan);
		}

		function confirmSyncAll(planOrId, confirmOpts) {
			confirmOpts = isObj(confirmOpts) ? confirmOpts : {};
			var plan = resolvePlanForConfirm(planOrId, ['sync_all', 'retry_failed_sync']);
			var gate = checkConfirmGate(plan, confirmOpts);
			if (!gate.ok) {
				setActionError(gate);
				notify();
				return redactTree(gate, activeSecrets());
			}
			if (gate.idempotentReplay) {
				return redactTree(mergeObj(gate.receipt, {idempotentReplay: true}), activeSecrets());
			}

			var taskId = nextTaskId(plan.actionKind === 'retry_failed_sync' ? 'RETRY_FAIL' : 'SYNC_ALL');
			accounting.syncAllRuns += 1;
			var resultsByProfile = [];
			var failedProfileIds = [];
			var succeededProfileIds = [];
			var totalWrites = 0;
			var dispatched = 0;

			for (var i = 0; i < plan._incomingByProfile.length; i++) {
				var sp = plan._incomingByProfile[i];
				var prof = findProfile(sp.profileId);
				if (!prof || !prof.enabled) continue;
				dispatched += 1;
				accounting.downloads += 1;
				var res = applySingleSourceSyncCommit(prof, sp, confirmOpts);
				resultsByProfile.push(res);
				if (res.ok) {
					succeededProfileIds.push(prof.id);
					totalWrites += (res.writes || 0);
				} else {
					failedProfileIds.push(prof.id);
				}
				appendLog(taskId, 'profile:' + prof.id, res.ok ? 'info' : 'error',
					'批量同步 [' + prof.name + ']：' + (res.ok ? ('成功（写入 ' + String(res.writes) + '）') : ('失败（' + strVal(res.code, 'FAILED') + '），原节点与缓存已保留')));
			}
			if (totalWrites > 0) epoch.savedRevision += 1;

			var receipt = {
				ok: failedProfileIds.length === 0,
				partialSuccess: succeededProfileIds.length > 0 && failedProfileIds.length > 0,
				taskId: taskId,
				requestId: gate.requestId,
				planId: plan.planId,
				scope: plan.scope.slice(),
				dispatchedCount: dispatched,
				skippedDisabledCount: plan.skippedDisabled.length,
				succeededProfileIds: succeededProfileIds,
				failedProfileIds: failedProfileIds,
				canRetryFailedOnly: failedProfileIds.length > 0,
				resultsByProfile: resultsByProfile,
				writes: totalWrites,
				downloads: dispatched,
				savedRevision: epoch.savedRevision,
				loadedRevision: epoch.loadedRevision,
				unrelatedDraftWrites: 0,
				txnReceiptView: projectTxnReceiptView(txnApi, epoch, {
					requestId: gate.requestId,
					txnState: failedProfileIds.length === 0 ? 'saved_only' : 'old_running',
					components: {subscribe: failedProfileIds.length === 0 ? 'verified' : 'failed'},
					txnNextAction: failedProfileIds.length === 0 ? 'apply' : 'preview'
				})
			};
			if (failedProfileIds.length > 0) {
				setActionError({code: 'PARTIAL_SYNC_FAILED', message: '部分来源同步失败（' + failedProfileIds.join(', ') + '），失败来源已保留原节点与缓存，可点击“仅重试失败来源”。'});
			} else {
				lastActionError = null;
			}
			lastSyncAll = deepClone(receipt);
			recordReceipt(plan.planId, gate.requestId, plan.inputDigest, receipt);
			pendingPreview = null;
			notify();
			return redactTree(receipt, activeSecrets());
		}

		function previewRetryFailedOnly(incomingByProfileId, syncOpts) {
			if (!lastSyncAll || !Array.isArray(lastSyncAll.failedProfileIds) || lastSyncAll.failedProfileIds.length === 0) {
				return {ok: false, code: 'NO_FAILED_SOURCES', writes: 0, downloads: 0};
			}
			return previewSyncAll(incomingByProfileId, mergeObj(syncOpts || {}, {onlyProfileIds: lastSyncAll.failedProfileIds.slice()}));
		}

		function confirmRetryFailedOnly(planOrId, confirmOpts) {
			return confirmSyncAll(planOrId, confirmOpts);
		}

		/* ---------------- Delete Profile (Default Unbind to Local vs #89 Cleanup, Strictly Fail-Closed) ---------------- */

		function previewDeleteProfile(profileId, delOpts) {
			delOpts = isObj(delOpts) ? delOpts : {};
			var prof = findProfile(profileId);
			if (!prof) return {ok: false, code: 'PROFILE_NOT_FOUND', writes: 0, downloads: 0};
			var cleanupNodes = Boolean(delOpts.cleanupNodes);
			var op = cleanupNodes ? 'profile.purge' : 'profile.remove';
			var boundCount = countNodesForProfile(prof.id);
			var refsEnv = runRealRefsPlan({
				snapshotId: snapshotId,
				epoch: epoch,
				nodes: nodes,
				refs: refs,
				kv: baseKv,
				loadedNodes: loadedNodes,
				loadedRefs: loadedRefs,
				loadedEvidence: loadedEvidence,
				loadedKvDigest: loadedKvDigest,
				edition: edition,
				anytlsUdp: anytlsUdp,
				roleBindings: roleBindings,
				metaUidMap: metaUidMap
			}, {
				op: op,
				subjects: [prof.id],
				candidateId: delOpts.candidateId !== undefined ? delOpts.candidateId : null,
				draftRefs: includeDraftRefs(readConcurrentDrafts().draftRefs, delOpts.draftRefs)
			}, {}, refsApi);

			var refsData = (refsEnv && refsEnv.kind === 'response') ? refsEnv.data : null;
			/* Note: if profile currently owns 0 nodes, profile.remove has no node refs to block unbinding,
			 * while any error envelope (refsData===null) or >=1-node profile MUST fail closed! */
			var zeroBoundAllowed = Boolean(
				!cleanupNodes && boundCount === 0 && refsData &&
				(refsData.issues || []).every(function(iss) { return iss.code === 'SUBJECT_NOT_FOUND' || iss.code === 'LOADED_EVIDENCE_MISSING'; })
			);
			var allowed = Boolean((refsData && refsData.allowed === true) || zeroBoundAllowed);
			var planId = nextPlanId(cleanupNodes ? 'PURGE_PROF' : 'DEL_PROF');
			var digestObj = {
				action: cleanupNodes ? 'delete_profile_purge' : 'delete_profile_unbind',
				profileId: prof.id,
				cleanupNodes: cleanupNodes,
				baseRevision: epoch.savedRevision
			};
			var plan = {
				ok: true,
				actionKind: 'delete_profile',
				planId: planId,
				inputDigest: 'd_' + shortDigest(digestObj),
				confirmToken: planId + ':' + shortDigest(digestObj),
				baseRevision: epoch.savedRevision,
				scope: ['profile:' + prof.id],
				profileId: prof.id,
				profileName: prof.name,
				cleanupNodes: cleanupNodes,
				boundNodeCount: boundCount,
				retainedUid: !cleanupNodes,
				scheduleWillBeCancelled: true,
				nodeOwnershipNote: cleanupNodes
					? ('主动清理节点模式：将通过 #89 引用预检核对全部 ' + String(boundCount) + ' 个节点的直接与间接用途，存在活动引用或缺少运行证据时阻断删除。')
					: ('默认安全删除模式：删除档案 ' + prof.name + ' 并取消其定时计划，所属 ' + String(boundCount) + ' 个节点转为本地手工节点并保留稳定 uid（不中断现有分流引用）；如需清理节点请另行经 #89 预检。'),
				refsPlanEnvelope: refsEnv,
				refsPlan: refsData,
				allowed: allowed,
				delegatedTo89: cleanupNodes,
				downloads: 0,
				writes: 0,
				cachePublished: false
			};
			storePlan(plan);
			notify();
			return sanitizePlanForCaller(plan);
		}

		function confirmDeleteProfile(planOrId, confirmOpts) {
			confirmOpts = isObj(confirmOpts) ? confirmOpts : {};
			var plan = resolvePlanForConfirm(planOrId, ['delete_profile']);
			var gate = checkConfirmGate(plan, confirmOpts);
			if (!gate.ok) {
				setActionError(gate);
				notify();
				return redactTree(gate, activeSecrets());
			}
			if (gate.idempotentReplay) return redactTree(mergeObj(gate.receipt, {idempotentReplay: true}), activeSecrets());

			var prof = findProfile(plan.profileId);
			if (!prof) return {ok: false, code: 'PROFILE_NOT_FOUND', writes: 0, downloads: 0};

			/* Strictly respect Fss4Refs fail-closed allowed decision for BOTH cleanupNodes:true AND cleanupNodes:false! */
			if (plan.allowed !== true) {
				var errCode = (plan.refsPlan && plan.refsPlan.issues && plan.refsPlan.issues[0])
					? plan.refsPlan.issues[0].code
					: (plan.refsPlanEnvelope && plan.refsPlanEnvelope.kind === 'error' ? plan.refsPlanEnvelope.data.code : 'REFS_BLOCKED');
				var failRes = {
					ok: false,
					code: errCode,
					profileId: prof.id,
					delegatedTo89: plan.cleanupNodes,
					refsPlan: plan.refsPlan,
					writes: 0,
					downloads: 0,
					preservedProfile: true
				};
				setActionError(failRes);
				notify();
				return redactTree(failRes, activeSecrets());
			}

			var taskId = nextTaskId('DEL_PROF');
			var convertedUids = [];
			var purgedUids = [];
			var nextNodes = [];
			for (var i = 0; i < nodes.length; i++) {
				var n = nodes[i];
				if (n.source === prof.id) {
					if (plan.cleanupNodes) {
						purgedUids.push(n.uid);
						continue;
					}
					var localCopy = deepClone(n);
					localCopy.source = 'local';
					convertedUids.push(localCopy.uid);
					nextNodes.push(localCopy);
				} else {
					nextNodes.push(n);
				}
			}
			nodes = nextNodes;

			var nextProfiles = [];
			for (var pIdx = 0; pIdx < profiles.length; pIdx++) {
				if (profiles[pIdx].id !== prof.id) nextProfiles.push(profiles[pIdx]);
			}
			profiles = nextProfiles;
			epoch.savedRevision += 1;
			accounting.deleteProfileRuns += 1;
			accounting.writes += 1;

			var receipt = {
				ok: true,
				taskId: taskId,
				requestId: gate.requestId,
				planId: plan.planId,
				scope: plan.scope.slice(),
				profileId: prof.id,
				cleanupNodes: plan.cleanupNodes,
				retainedUid: !plan.cleanupNodes,
				convertedToLocalUids: convertedUids,
				purgedUids: purgedUids,
				scheduleCancelled: true,
				savedRevision: epoch.savedRevision,
				loadedRevision: epoch.loadedRevision,
				downloads: 0,
				unrelatedDraftWrites: 0,
				txnReceiptView: projectTxnReceiptView(txnApi, epoch, {
					requestId: gate.requestId,
					txnState: 'saved_only',
					components: {subscribe: 'verified', schedule: 'verified'},
					txnNextAction: 'apply'
				})
			};
			recordReceipt(plan.planId, gate.requestId, plan.inputDigest, receipt);
			appendLog(taskId, 'profile:' + prof.id, 'info',
				plan.cleanupNodes
					? ('已通过 #89 预检删除档案 ' + prof.name + ' 并清理 ' + String(purgedUids.length) + ' 个节点，计划已取消')
					: ('已删除档案 ' + prof.name + ' 并取消来源计划，保留 ' + String(convertedUids.length) + ' 个本地节点（稳定 uid 不变）'));
			pendingPreview = null;
			lastActionError = null;
			notify();
			return redactTree(receipt, activeSecrets());
		}

		/* ---------------- Legacy Defaults (#defaults — Action 4 & Batch Delete #89) ---------------- */

		function setDefaultsField(field, value, fieldOpts) {
			fieldOpts = isObj(fieldOpts) ? fieldOpts : {};
			if (!own(DEFAULTS_BASELINE, field)) return {ok: false, code: 'UNKNOWN_DEFAULTS_FIELD', writes: 0, downloads: 0};
			var valStr = String(value === undefined || value === null ? '' : value);
			if (field === 'ss_online_links') {
				defaultsUrlInputRaw = valStr;
				if (trimStr(valStr) !== '' || fieldOpts.allowClear === true) {
					defaultsDraft.ss_online_links = valStr;
				} else {
					defaultsDraft.ss_online_links = defaultsState.values.ss_online_links;
				}
			} else {
				defaultsDraft[field] = valStr;
			}
			defaultsDirty = true;
			if (!fieldOpts.silent) notify();
			return {ok: true, field: field, writes: 0, downloads: 0};
		}

		function resetDefaultsDraft() {
			defaultsDraft = mergeObj(defaultsState.values, {});
			defaultsUrlInputRaw = '';
			defaultsDirty = false;
			if (pendingPreview && (pendingPreview.actionKind === 'save_defaults' || pendingPreview.actionKind === 'save_and_subscribe_legacy')) {
				delete plansById[pendingPreview.planId];
				pendingPreview = null;
			}
			lastActionError = null;
			notify();
			return {reset: true, writes: 0, downloads: 0};
		}

		function computeAffectedSourcesForDefaults(changedKeys) {
			var legacyUrls = parseOnlineLinkUrls(defaultsDraft.ss_online_links);
			var secs = activeSecrets();
			var affected = [];
			var unaffectedExplicit = [];
			if (legacyUrls.length > 0) {
				affected.push({
					sourceType: 'legacy_links',
					id: 'legacy_online_links',
					name: '旧版多行订阅地址（' + String(legacyUrls.length) + ' 条）',
					maskedUrls: legacyUrls.map(function(u) { return maskUrlForDisplay(u, secs); }),
					affectedFields: changedKeys.slice()
				});
			}
			for (var i = 0; i < profiles.length; i++) {
				var p = profiles[i];
				var inheritedHits = [];
				var explicitProtected = [];
				var pfKeys = Object.keys(PROFILE_TO_DEFAULT_MAP);
				for (var j = 0; j < pfKeys.length; j++) {
					var pf = pfKeys[j];
					var dk = PROFILE_TO_DEFAULT_MAP[pf];
					if (changedKeys.indexOf(dk) === -1) continue;
					if (p.explicitFields && p.explicitFields[pf] && p[pf] !== 'inherit') {
						explicitProtected.push(dk);
					} else {
						inheritedHits.push(dk);
					}
				}
				if (inheritedHits.length > 0) {
					affected.push({
						sourceType: 'inheriting_profile',
						id: p.id,
						name: p.name,
						affectedFields: inheritedHits
					});
				}
				if (explicitProtected.length > 0) {
					unaffectedExplicit.push({
						id: p.id,
						name: p.name,
						protectedFields: explicitProtected
					});
				}
			}
			return {affectedSources: affected, unaffectedExplicitProfiles: unaffectedExplicit};
		}

		function previewSaveDefaults(saveOpts) {
			saveOpts = isObj(saveOpts) ? saveOpts : {};
			var mode = saveOpts.mode === 'save_and_subscribe' ? 'save_and_subscribe' : 'save_only';
			var draft = isObj(saveOpts.draftOverride) ? mergeObj(defaultsDraft, saveOpts.draftOverride) : mergeObj(defaultsDraft, {});
			var val = validateLegacyDefaults(draft);
			if (!val.ok) {
				setActionError(val.errors[0]);
				notify();
				return {ok: false, code: val.errors[0].code, field: val.errors[0].field, errors: val.errors, writes: 0, downloads: 0};
			}
			var secs = activeSecrets();
			var changedKeys = [];
			var changes = [];
			var keys = Object.keys(DEFAULTS_BASELINE);
			for (var i = 0; i < keys.length; i++) {
				var k = keys[i];
				var bv = strVal(defaultsState.values[k], '');
				var av = strVal(draft[k], '');
				if (bv !== av) {
					changedKeys.push(k);
					var isSens = k === 'ss_online_links';
					changes.push({
						field: k,
						legacyOnly: includes(LEGACY_ONLY_DEFAULT_KEYS, k),
						before: isSens ? ('（旧链接 ' + String(parseOnlineLinkUrls(bv).length) + ' 条，已脱敏）') : redactText(bv, secs),
						after: isSens ? ('（新链接 ' + String(parseOnlineLinkUrls(av).length) + ' 条，已脱敏）') : redactText(av, secs),
						sensitive: isSens
					});
				}
			}
			var impact = computeAffectedSourcesForDefaults(changedKeys);

			/* For save_and_subscribe (get_online_nodes(3)), also compute legacy-source node diff & real #106 refs.plan preview! */
			var legacySyncPreview = null;
			if (mode === 'save_and_subscribe') {
				var legacyUrls = parseOnlineLinkUrls(draft.ss_online_links);
				var synthLegacyProf = {
					id: 'legacy',
					name: '旧版订阅来源（ss_online_links）',
					_rawUrl: legacyUrls.join('\n'),
					urlDigest: 'url:' + shortDigest(legacyUrls.join('\n')),
					urlMasked: legacyUrls.length ? maskUrlForDisplay(legacyUrls[0], secs) : '（未配置旧链接）',
					explicitFields: {},
					activeSchedule: {enabled: val.scheduleInfo.enabled, cronExpr: val.scheduleInfo.cronExpr, summary: val.scheduleInfo.summary}
				};
				legacySyncPreview = evaluateSingleSourcePreview(
					synthLegacyProf,
					saveOpts.incomingLegacySpec || {status: 'unchanged', nodes: []},
					saveOpts
				);
			}

			var planId = nextPlanId(mode === 'save_and_subscribe' ? 'DEF_SUB' : 'DEF_SAVE');
			var digestObj = {
				action: mode === 'save_and_subscribe' ? 'save_and_subscribe_legacy' : 'save_defaults',
				baseRevision: epoch.savedRevision,
				changedKeys: changedKeys,
				linksDigest: shortDigest(draft.ss_online_links || ''),
				legacySummary: legacySyncPreview ? legacySyncPreview.summary : null
			};
			var plan = {
				ok: true,
				actionKind: mode === 'save_and_subscribe' ? 'save_and_subscribe_legacy' : 'save_defaults',
				legacyActionAnchor: mode === 'save_and_subscribe' ? 'get_online_nodes(3)' : 'get_online_nodes(2)',
				planId: planId,
				inputDigest: 'd_' + shortDigest(digestObj),
				confirmToken: planId + ':' + shortDigest(digestObj),
				baseRevision: epoch.savedRevision,
				scope: [mode === 'save_and_subscribe' ? 'subscribe.legacy_sync' : 'subscribe.defaults'],
				changes: changes,
				affectedSources: impact.affectedSources,
				unaffectedExplicitProfiles: impact.unaffectedExplicitProfiles,
				legacyOnlyKeys: LEGACY_ONLY_DEFAULT_KEYS.slice(),
				legacyOnlyNotice: 'ss_basic_sub_node_log（逐节点日志）与 ss_basic_sub_keep_info_node（保留订阅信息节点）仅作用于旧来源，绝不覆盖独立订阅档案。',
				cannotHijackSyncAll: true,
				overwritesExplicitProfiles: false,
				scheduleInfo: val.scheduleInfo,
				legacySyncPreview: legacySyncPreview,
				downloads: 0,
				writes: 0,
				cachePublished: false,
				_defaultsPayload: draft,
				_legacyIncomingNormalized: legacySyncPreview
			};
			storePlan(plan);
			notify();
			return sanitizePlanForCaller(plan);
		}

		function confirmSaveDefaults(planOrId, confirmOpts) {
			confirmOpts = isObj(confirmOpts) ? confirmOpts : {};
			var plan = resolvePlanForConfirm(planOrId, ['save_defaults', 'save_and_subscribe_legacy']);
			var gate = checkConfirmGate(plan, confirmOpts);
			if (!gate.ok) {
				setActionError(gate);
				notify();
				return redactTree(gate, activeSecrets());
			}
			if (gate.idempotentReplay) return redactTree(mergeObj(gate.receipt, {idempotentReplay: true}), activeSecrets());

			/* For save_and_subscribe_legacy, verify legacy refs.plan / sync blockers BEFORE mutating defaults! */
			var legacyCommit = null;
			if (plan.actionKind === 'save_and_subscribe_legacy' && plan._legacyIncomingNormalized) {
				var synthLegacy = {id: 'legacy', name: '旧版订阅来源', explicitFields: {}};
				legacyCommit = applySingleSourceSyncCommit(synthLegacy, plan._legacyIncomingNormalized, mergeObj(confirmOpts, {atomicDraftCheck: true}));
				if (!legacyCommit.ok) {
					setActionError(legacyCommit);
					notify();
					return redactTree(mergeObj({
						planId: plan.planId,
						requestId: gate.requestId,
						scope: plan.scope.slice(),
						legacyActionAnchor: plan.legacyActionAnchor,
						cannotHijackSyncAll: true,
						profileSyncAllTriggered: false,
						explicitProfilesOverwritten: 0,
						downloads: 0
					}, legacyCommit), activeSecrets());
				}
			}

			var taskId = nextTaskId(plan.actionKind === 'save_and_subscribe_legacy' ? 'DEF_SUB' : 'DEF_SAVE');
			var nextVals = mergeObj(plan._defaultsPayload, {});
			defaultsState.values = nextVals;
			defaultsState.legacyUrlsRaw = parseOnlineLinkUrls(nextVals.ss_online_links);
			defaultsState.legacyUrlCount = defaultsState.legacyUrlsRaw.length;
			defaultsState.legacyUrlsMasked = defaultsState.legacyUrlsRaw.map(function(u) { return maskUrlForDisplay(u, activeSecrets()); });
			defaultsDraft = mergeObj(nextVals, {});
			defaultsUrlInputRaw = '';
			defaultsDirty = false;

			epoch.savedRevision += 1;
			accounting.defaultsSaves += 1;
			accounting.writes += 1;
			var dlCount = plan.actionKind === 'save_and_subscribe_legacy' ? defaultsState.legacyUrlCount : 0;
			accounting.downloads += dlCount;

			var receipt = {
				ok: true,
				taskId: taskId,
				requestId: gate.requestId,
				planId: plan.planId,
				scope: plan.scope.slice(),
				legacyActionAnchor: plan.legacyActionAnchor,
				state: plan.actionKind === 'save_and_subscribe_legacy' ? 'legacy_synced' : 'saved_only',
				cannotHijackSyncAll: true,
				profileSyncAllTriggered: false,
				explicitProfilesOverwritten: 0,
				legacySyncResult: legacyCommit,
				downloads: dlCount,
				writes: 1 + (legacyCommit ? (legacyCommit.writes || 0) : 0),
				savedRevision: epoch.savedRevision,
				loadedRevision: epoch.loadedRevision,
				unrelatedDraftWrites: 0,
				txnReceiptView: projectTxnReceiptView(txnApi, epoch, {
					requestId: gate.requestId,
					txnState: 'saved_only',
					components: {subscribe_defaults: 'verified'},
					txnNextAction: 'apply'
				})
			};
			recordReceipt(plan.planId, gate.requestId, plan.inputDigest, receipt);
			appendLog(taskId, plan.scope[0], 'info',
				plan.actionKind === 'save_and_subscribe_legacy'
					? ('旧版默认值保存并订阅旧来源（下载 ' + String(dlCount) + ' 条旧链接，未借用档案全部同步，独立档案显式值未受覆盖）')
					: ('仅保存旧版订阅默认值（0次下载，未借用档案全部同步，独立档案显式值未受覆盖）'));
			pendingPreview = null;
			lastActionError = null;
			notify();
			return redactTree(receipt, activeSecrets());
		}

		function previewBatchDelete(kind) {
			var k = kind === 'all' ? 'all' : 'subscribe';
			var legacyAnchor = k === 'all' ? 'get_online_nodes(0)' : 'get_online_nodes(1)';
			var subjects = [];
			for (var i = 0; i < nodes.length; i++) {
				if (k === 'all' || nodes[i].source !== 'local') subjects.push(nodes[i].uid);
			}
			var refsEnv = subjects.length > 0 ? runRealRefsPlan({
				snapshotId: snapshotId,
				epoch: epoch,
				nodes: nodes,
				refs: refs,
				kv: baseKv,
				loadedNodes: loadedNodes,
				loadedRefs: loadedRefs,
				loadedEvidence: loadedEvidence,
				loadedKvDigest: loadedKvDigest,
				edition: edition,
				anytlsUdp: anytlsUdp,
				roleBindings: roleBindings,
				metaUidMap: metaUidMap
			}, {
				op: 'batch.delete',
				subjects: subjects,
				draftRefs: readConcurrentDrafts().draftRefs
			}, {}, refsApi) : {v: 1, method: 'refs.plan', kind: 'response', data: {allowed: true, impacts: [], losses: [], issues: [], requiresConfirm: false}};

			/* Use ONLY Fss4Nav allowedKeys (source, notice) so params survive resolveRoute! */
			var res = {
				kind: k,
				legacyAnchor: legacyAnchor,
				delegatedTo89: true,
				targetCount: subjects.length,
				subjects: subjects,
				refsPlanEnvelope: refsEnv,
				refsPlan: refsEnv && refsEnv.kind === 'response' ? refsEnv.data : null,
				handoff: {hash: '#nodes', params: {source: 'defaults', notice: k === 'all' ? 'batch_delete_all' : 'batch_delete_subscribe'}},
				writes: 0,
				downloads: 0
			};
			lastBatchDeletePreview = res;
			notify();
			return redactTree(deepClone(res), activeSecrets());
		}

		/* ---------------- Live Log Viewer & History Retrieval After Close ---------------- */

		function openLogViewer(taskId) {
			liveLogOpen = true;
			if (taskId) liveLogTaskId = taskId;
			else if (logHistory.length > 0) liveLogTaskId = logHistory[logHistory.length - 1].taskId;
			notify();
			return {open: true, taskId: liveLogTaskId, historyCount: logHistory.length};
		}

		function closeLogViewer() {
			liveLogOpen = false;
			notify();
			return {open: false, historyRetained: logHistory.length};
		}

		function getLogHistory(filter) {
			filter = isObj(filter) ? filter : {};
			var out = [];
			for (var i = 0; i < logHistory.length; i++) {
				var rec = logHistory[i];
				if (filter.taskId && rec.taskId !== filter.taskId) continue;
				if (filter.scope && rec.scope !== filter.scope) continue;
				out.push(deepClone(rec));
			}
			return redactTree(out, activeSecrets());
		}

		function reopenLogFromHistory(taskId) {
			var found = null;
			for (var i = 0; i < logHistory.length; i++) {
				if (logHistory[i].taskId === taskId) { found = logHistory[i]; break; }
			}
			if (!found) return {ok: false, code: 'LOG_NOT_FOUND'};
			liveLogOpen = true;
			liveLogTaskId = found.taskId;
			notify();
			return {ok: true, open: true, record: redactTree(deepClone(found), activeSecrets())};
		}

		function cancelPreview() {
			var had = Boolean(pendingPreview);
			if (pendingPreview) delete plansById[pendingPreview.planId];
			pendingPreview = null;
			lastActionError = null;
			notify();
			return {cancelled: had, cachePublished: false, writes: 0, downloads: 0};
		}

		function simulateExternalRevisionBump(nextRev, reason) {
			epoch.savedRevision = typeof nextRev === 'number' ? nextRev : (epoch.savedRevision + 1);
			appendLog(nextTaskId('EXT_CHG'), 'background', 'warn', '外部或后台更改已推进版本至 R' + String(epoch.savedRevision) + (reason ? ('（' + reason + '）') : ''));
			notify();
			return {savedRevision: epoch.savedRevision};
		}

		function handoffConflictToDrafts(conflictInfo) {
			var concurrent = readConcurrentDrafts();
			var firstItem = concurrent.items.length > 0 ? concurrent.items[0] : null;
			var targetHash = (firstItem && firstItem.page) ? firstItem.page : '#rules';
			var params = {source: 'profiles', notice: 'draft_conflict'};
			if (firstItem && firstItem.field) params.field = firstItem.field;
			lastConflictHandoff = {
				targetIssue: '#82',
				targetHash: targetHash,
				params: params,
				concurrentDraftCount: concurrent.count,
				conflict: redactTree(conflictInfo || null, activeSecrets())
			};
			if (onDraftConflictRecompare) {
				try { onDraftConflictRecompare(deepClone(lastConflictHandoff)); } catch (e0) {}
			}
			if (onNavigate) onNavigate(targetHash, params);
			notify();
			return deepClone(lastConflictHandoff);
		}

		function triggerLocate(targetHash, params) {
			if (onNavigate) onNavigate(targetHash, params || {});
			return {hash: targetHash, params: params || {}};
		}

		/* ---------------- Redacted ViewModel ---------------- */

		function getProfileRowView(p, secs) {
			var eff = resolveProfileEffectiveFields(p, defaultsState.values, null, secs);
			var schVal = validateSchedule(p);
			var nextRun = computeNextRun(p, nowFn());
			return {
				id: p.id,
				name: redactText(p.name, secs),
				urlMasked: maskUrlForDisplay(p._rawUrl, secs),
				urlDigest: p.urlDigest,
				isLocalImport: p.isLocalImport,
				enabled: p.enabled,
				editableWhenDisabled: true,
				skippedInSyncAll: !p.enabled,
				nodeCount: countNodesForProfile(p.id),
				subscribeMode: eff.subscribe_mode.value,
				downloadPolicy: eff.download_policy.value,
				usesSystemProxy: eff.download_policy.value === 'proxy',
				uaMode: eff.ua_mode.value,
				uaPreset: eff.ua_preset.value,
				allowInsecure: Boolean(eff.allow_insecure.value),
				provenance: eff,
				scheduleEnabled: p.schedule_enabled,
				scheduleStatus: p.scheduleStatus,
				scheduleFailureReason: redactText(p.scheduleFailureReason, secs),
				activeSchedule: deepClone(p.activeSchedule),
				scheduleSummary: schVal.summary,
				nextRunAt: nextRun.nextRunAt,
				shortMonthBehavior: nextRun.shortMonthBehavior,
				shortMonthExplanation: nextRun.shortMonthExplanation,
				legacyOverflowHours: schVal.legacyOverflowHours,
				legacyEffectiveHours: schVal.legacyEffectiveHours,
				lastOkTs: p.last_ok_ts,
				lastErrorTs: p.last_error_ts,
				lastError: redactText(p.last_error, secs)
			};
		}

		function getViewModel(route) {
			var r = route === 'defaults' ? 'defaults' : 'profiles';
			var secs = activeSecrets();
			var profRows = [];
			for (var i = 0; i < profiles.length; i++) profRows.push(getProfileRowView(profiles[i], secs));

			var edView = null;
			if (editorState.open && editorState.draft) {
				var orig = editorState.profileId ? findProfile(editorState.profileId) : null;
				var effEd = resolveProfileEffectiveFields(orig || {id: '', explicitFields: {}}, defaultsState.values, editorState.draft, secs);
				var edSch = validateSchedule(editorState.draft);
				var edNext = computeNextRun(editorState.draft, nowFn());
				var effUrlForMask = resolveEffectiveUrlForDraft(editorState.draft, orig);
				edView = {
					open: true,
					isNew: editorState.isNew,
					profileId: editorState.profileId,
					draftDisplay: {
						id: editorState.draft.id,
						name: redactText(editorState.draft.name, secs),
						urlMasked: maskUrlForDisplay(effUrlForMask, secs),
						hasUrl: Boolean(effUrlForMask),
						enabled: Boolean(editorState.draft.enabled),
						subscribe_mode: editorState.draft.subscribe_mode,
						download_policy: editorState.draft.download_policy,
						effectiveDownloadPolicy: effEd.download_policy.value,
						ua_mode: editorState.draft.ua_mode,
						effectiveUaMode: effEd.ua_mode.value,
						ua_preset: editorState.draft.ua_preset,
						ua_custom: redactText(editorState.draft.ua_custom, secs),
						exclude: editorState.draft.exclude === 'inherit' ? '' : redactText(editorState.draft.exclude, secs),
						excludeIsInherit: editorState.draft.exclude === 'inherit' || editorState.draft.exclude === undefined,
						include: editorState.draft.include === 'inherit' ? '' : redactText(editorState.draft.include, secs),
						includeIsInherit: editorState.draft.include === 'inherit' || editorState.draft.include === undefined,
						allow_insecure: effEd.allow_insecure.value,
						allowInsecureIsInherit: editorState.draft.allow_insecure === 'inherit' || editorState.draft.allow_insecure === undefined,
						hy2_up: editorState.draft.hy2_up === 'inherit' ? '' : editorState.draft.hy2_up,
						hy2UpIsInherit: editorState.draft.hy2_up === 'inherit' || editorState.draft.hy2_up === undefined,
						hy2_dl: editorState.draft.hy2_dl === 'inherit' ? '' : editorState.draft.hy2_dl,
						hy2DlIsInherit: editorState.draft.hy2_dl === 'inherit' || editorState.draft.hy2_dl === undefined,
						hy2_tfo_switch: editorState.draft.hy2_tfo_switch,
						hy2_cg_opt: editorState.draft.hy2_cg_opt,
						schedule_enabled: Boolean(editorState.draft.schedule_enabled),
						schedule_type: editorState.draft.schedule_type,
						schedule_week: editorState.draft.schedule_week,
						schedule_day: editorState.draft.schedule_day,
						schedule_hour: editorState.draft.schedule_hour,
						schedule_minute: editorState.draft.schedule_minute,
						schedule_interval_value: editorState.draft.schedule_interval_value,
						schedule_interval_unit: editorState.draft.schedule_interval_unit,
						schedule_custom_hours: editorState.draft.schedule_custom_hours
					},
					provenance: effEd,
					validation: editorState.validation,
					scheduleValidation: edSch,
					nextRun: edNext
				};
			}

			var defLinks = parseOnlineLinkUrls(defaultsDraft.ss_online_links);
			var defMaskedLinks = defLinks.map(function(u) { return maskUrlForDisplay(u, secs); });
			var defSchInfo = computeLegacyScheduleInfo(defaultsDraft, nowFn());
			var defChangedKeys = [];
			var dks = Object.keys(DEFAULTS_BASELINE);
			for (var di = 0; di < dks.length; di++) {
				if (strVal(defaultsDraft[dks[di]], '') !== strVal(defaultsState.values[dks[di]], '')) defChangedKeys.push(dks[di]);
			}
			var defImpact = computeAffectedSourcesForDefaults(defChangedKeys);

			var activeLogRec = null;
			if (liveLogTaskId) {
				for (var li = 0; li < logHistory.length; li++) {
					if (logHistory[li].taskId === liveLogTaskId) { activeLogRec = logHistory[li]; break; }
				}
			}

			var vm = {
				page: r,
				route: r,
				storageSchema: schema,
				edition: edition,
				parserVersion: parserVersion,
				savedRevision: epoch.savedRevision,
				loadedRevision: epoch.loadedRevision,
				systemProxy: getSystemProxySummary(),
				concurrentDrafts: readConcurrentDrafts(),
				profiles: profRows,
				enabledProfileCount: profRows.filter(function(x) { return x.enabled; }).length,
				disabledProfileCount: profRows.filter(function(x) { return !x.enabled; }).length,
				editor: edView,
				defaults: {
					valuesDisplay: {
						ss_online_links_summary: defLinks.length > 0 ? ('已配置 ' + String(defLinks.length) + ' 条旧版链接（已脱敏）') : '未配置旧版链接',
						ss_online_links_count: defLinks.length,
						ss_online_links_masked: defMaskedLinks,
						ssr_subscribe_mode: defaultsDraft.ssr_subscribe_mode,
						ss_basic_hy2_up_speed: defaultsDraft.ss_basic_hy2_up_speed,
						ss_basic_hy2_dl_speed: defaultsDraft.ss_basic_hy2_dl_speed,
						ss_basic_hy2_tfo_switch: defaultsDraft.ss_basic_hy2_tfo_switch,
						ss_basic_hy2_cg_opt: defaultsDraft.ss_basic_hy2_cg_opt,
						ss_basic_sub_ai: defaultsDraft.ss_basic_sub_ai,
						ss_basic_sub_node_log: defaultsDraft.ss_basic_sub_node_log,
						ss_basic_sub_keep_info_node: defaultsDraft.ss_basic_sub_keep_info_node,
						ss_basic_online_links_proxy: defaultsDraft.ss_basic_online_links_proxy,
						ss_basic_online_ua: defaultsDraft.ss_basic_online_ua,
						ss_basic_node_update: defaultsDraft.ss_basic_node_update,
						ss_basic_node_update_day: defaultsDraft.ss_basic_node_update_day,
						ss_basic_node_update_hr: defaultsDraft.ss_basic_node_update_hr,
						ss_basic_exclude: defaultsDraft.ss_basic_exclude,
						ss_basic_include: defaultsDraft.ss_basic_include,
						ss_adv_sub: defaultsDraft.ss_adv_sub
					},
					advancedVisible: defaultsDraft.ss_adv_sub === '1',
					dirty: defChangedKeys.length > 0,
					changedKeys: defChangedKeys,
					affectedSources: defImpact.affectedSources,
					unaffectedExplicitProfiles: defImpact.unaffectedExplicitProfiles,
					legacyOnlyKeys: LEGACY_ONLY_DEFAULT_KEYS.slice(),
					scheduleInfo: defSchInfo,
					missingDefaulted: defaultsState.missingDefaulted.slice()
				},
				pendingPreview: sanitizePlanForCaller(pendingPreview),
				lastActionError: lastActionError ? deepClone(lastActionError) : null,
				lastSyncAll: lastSyncAll ? deepClone(lastSyncAll) : null,
				lastScheduledSync: lastScheduledSync ? deepClone(lastScheduledSync) : null,
				lastBatchDeletePreview: lastBatchDeletePreview ? deepClone(lastBatchDeletePreview) : null,
				lastConflictHandoff: lastConflictHandoff ? deepClone(lastConflictHandoff) : null,
				liveLog: {
					open: liveLogOpen,
					activeTaskId: liveLogTaskId,
					activeRecord: activeLogRec ? deepClone(activeLogRec) : null,
					historyCount: logHistory.length,
					historyIndex: logHistory.map(function(h) { return {taskId: h.taskId, scope: h.scope, startedAt: h.startedAt, entryCount: h.entries.length}; })
				},
				accounting: deepClone(accounting),
				controlsParityCount: LEGACY_CONTROLS_49.length
			};
			return redactTree(vm, secs);
		}

		return {
			getViewModel: getViewModel,
			getProfileProvenance: function(profileId) {
				var p = findProfile(profileId);
				if (!p) return null;
				return redactTree(resolveProfileEffectiveFields(p, defaultsState.values, null, activeSecrets()), activeSecrets());
			},
			getRawProfileForTest: function(profileId) {
				var p = findProfile(profileId);
				return p ? redactTree(deepClone(p), activeSecrets()) : null;
			},
			getNodes: function() { return redactTree(deepClone(nodes), activeSecrets()); },
			getRefs: function() { return redactTree(deepClone(refs), activeSecrets()); },
			getAccounting: function() { return deepClone(accounting); },
			isDirty: function() {
				return Boolean(editorState.open || defaultsDirty || pendingPreview);
			},
			_getEditorUrlInputValue: function() { return editorState.urlInputRaw; },
			_getDefaultsLinksInputValue: function() { return defaultsUrlInputRaw; },
			clearActionError: clearActionError,
			openProfileEditor: openProfileEditor,
			setProfileEditorField: setProfileEditorField,
			cancelProfileEditor: cancelProfileEditor,
			previewSaveProfile: previewSaveProfile,
			confirmSaveProfile: confirmSaveProfile,
			retryProfileSchedule: retryProfileSchedule,
			reenter: reenter,
			previewSyncProfile: previewSyncProfile,
			confirmSyncProfile: confirmSyncProfile,
			runScheduledSync: runScheduledSync,
			previewSyncAll: previewSyncAll,
			confirmSyncAll: confirmSyncAll,
			previewRetryFailedOnly: previewRetryFailedOnly,
			confirmRetryFailedOnly: confirmRetryFailedOnly,
			previewDeleteProfile: previewDeleteProfile,
			confirmDeleteProfile: confirmDeleteProfile,
			setDefaultsField: setDefaultsField,
			resetDefaultsDraft: resetDefaultsDraft,
			previewSaveDefaults: previewSaveDefaults,
			confirmSaveDefaults: confirmSaveDefaults,
			previewBatchDelete: previewBatchDelete,
			cancelPreview: cancelPreview,
			openLogViewer: openLogViewer,
			closeLogViewer: closeLogViewer,
			getLogHistory: getLogHistory,
			reopenLogFromHistory: reopenLogFromHistory,
			simulateExternalRevisionBump: simulateExternalRevisionBump,
			handoffConflictToDrafts: handoffConflictToDrafts,
			triggerLocate: triggerLocate,
			subscribe: function(fn) {
				if (typeof fn === 'function') listeners.push(fn);
				return function() {
					var ix = listeners.indexOf(fn);
					if (ix !== -1) listeners.splice(ix, 1);
				};
			}
		};
	}

	/* ---------------- Safe DOM Renderer (Zero innerHTML, Focus/Caret/IME Preserved) ---------------- */

	function clearChildren(el) {
		while (el && el.firstChild) el.removeChild(el.firstChild);
	}
	function mkEl(doc, tag, cls, text) {
		var el = doc.createElement(tag);
		if (cls) el.className = cls;
		if (text !== undefined && text !== null) el.textContent = String(text);
		return el;
	}
	function mkBtn(doc, label, cls, clickHandler, attrs) {
		var b = mkEl(doc, 'button', cls || 'fss4-sub-btn', label);
		b.type = 'button';
		if (isObj(attrs)) {
			var ks = Object.keys(attrs);
			for (var i = 0; i < ks.length; i++) b.setAttribute(ks[i], String(attrs[ks[i]]));
		}
		if (typeof clickHandler === 'function') b.addEventListener('click', clickHandler, false);
		return b;
	}
	function mkSelect(doc, id, fieldAttr, options, selectedVal, onChange) {
		var sel = doc.createElement('select');
		sel.setAttribute('id', id);
		sel.setAttribute('data-fss4-sub-field', fieldAttr);
		sel.setAttribute('data-fss4-sub-focus-key', fieldAttr);
		sel.className = 'fss4-sub-select';
		var found = false;
		for (var i = 0; i < options.length; i++) {
			var pair = options[i];
			var val = Array.isArray(pair) ? String(pair[0]) : String(pair);
			var lbl = Array.isArray(pair) ? String(pair[1]) : String(pair);
			var o = doc.createElement('option');
			o.value = val;
			o.textContent = lbl;
			if (val === String(selectedVal)) { o.selected = true; found = true; }
			sel.appendChild(o);
		}
		if (!found && selectedVal !== undefined && selectedVal !== null && String(selectedVal) !== '') {
			var extra = doc.createElement('option');
			extra.value = String(selectedVal);
			extra.textContent = String(selectedVal) + '（历史值）';
			extra.selected = true;
			sel.appendChild(extra);
		}
		sel.value = String(selectedVal === undefined || selectedVal === null ? '' : selectedVal);
		if (typeof onChange === 'function') {
			sel.addEventListener('change', function() { onChange(sel.value); }, false);
		}
		return sel;
	}

	function attachFocusSafeTextInput(inputEl, onDraftUpdate, statusNodeRef) {
		var composing = false;
		inputEl.addEventListener('compositionstart', function() { composing = true; }, false);
		inputEl.addEventListener('compositionend', function() {
			composing = false;
			var res = onDraftUpdate(inputEl.value, true);
			if (statusNodeRef && statusNodeRef.el && res && res.validation) {
				statusNodeRef.el.textContent = res.validation.ok ? '校验通过' : (res.validation.errors[0] ? res.validation.errors[0].message : '');
			}
		}, false);
		inputEl.addEventListener('input', function(ev) {
			if (composing || (ev && ev.isComposing)) return;
			var res = onDraftUpdate(inputEl.value, true);
			if (statusNodeRef && statusNodeRef.el && res && res.validation) {
				statusNodeRef.el.textContent = res.validation.ok ? '校验通过' : (res.validation.errors[0] ? res.validation.errors[0].message : '');
			}
		}, false);
	}

	function isDescendant(rootEl, targetEl) {
		if (!rootEl || !targetEl) return false;
		if (typeof rootEl.contains === 'function') {
			try { return Boolean(rootEl.contains(targetEl)); } catch (e0) {}
		}
		var cur = targetEl;
		while (cur) {
			if (cur === rootEl) return true;
			cur = cur.parentNode || null;
		}
		return false;
	}

	function findByFocusKey(rootEl, key) {
		if (!rootEl || !key) return null;
		if (rootEl.getAttribute && rootEl.getAttribute('data-fss4-sub-focus-key') === key) return rootEl;
		var kids = rootEl.childNodes || [];
		for (var i = 0; i < kids.length; i++) {
			var hit = findByFocusKey(kids[i], key);
			if (hit) return hit;
		}
		return null;
	}

	function numOptions(start, end, suffix) {
		var out = [];
		for (var i = start; i <= end; i++) out.push([String(i), String(i) + (suffix || '')]);
		return out;
	}

	function withInheritOption(options, effVal) {
		var labelVal = strVal(effVal, '');
		for (var i = 0; i < options.length; i++) {
			if (String(options[i][0]) === labelVal) { labelVal = String(options[i][1]); break; }
		}
		return [['inherit', '跟随旧版默认值（当前：' + labelVal + '）']].concat(options);
	}

	function renderActionErrorBanner(doc, center, err) {
		if (!err) return null;
		var box = mkEl(doc, 'div', 'fss4-sub-card fss4-sub-warn');
		box.setAttribute('data-fss4-sub-notice', 'action-error');
		box.setAttribute('data-fss4-sub-error-code', err.code);
		box.appendChild(mkEl(doc, 'div', 'fss4-sub-line', '操作未完成 [' + err.code + ']：' + err.message));
		box.appendChild(mkBtn(doc, '关闭提示', 'fss4-sub-btn', function() {
			center.clearActionError();
		}, {'data-fss4-sub-action': 'dismiss-error'}));
		return box;
	}

	function renderPreviewPanel(doc, center, preview) {
		var box = mkEl(doc, 'div', 'fss4-sub-card fss4-sub-preview');
		box.setAttribute('data-fss4-sub-preview', preview.actionKind);
		box.appendChild(mkEl(doc, 'h4', 'fss4-sub-subheading',
			'变更预览与确认（计划 ' + preview.planId + ' ｜ 作用域：' + (preview.scope || []).join(', ') + ' ｜ 摘要：' + preview.inputDigest + '）'));

		if (preview.actionKind === 'save_profile') {
			box.appendChild(mkEl(doc, 'div', 'fss4-sub-line', '仅保存本档配置（0 次下载，不影响其他档案、手工节点或未提交草稿）。'));
			if (preview.changes && preview.changes.length) {
				for (var ci = 0; ci < preview.changes.length; ci++) {
					var ch = preview.changes[ci];
					box.appendChild(mkEl(doc, 'div', 'fss4-sub-line', ch.label + '：' + ch.before + ' → ' + ch.after));
				}
			} else {
				box.appendChild(mkEl(doc, 'div', 'fss4-sub-line', '当前无字段变更（可确认保存以刷新状态）。'));
			}
			if (preview.schedulePreview) {
				box.appendChild(mkEl(doc, 'div', 'fss4-sub-line', '定时计划：' + preview.schedulePreview.summary + (preview.schedulePreview.nextRunAt ? (' ｜ 下次执行：' + preview.schedulePreview.nextRunAt) : '')));
				if (preview.schedulePreview.shortMonthExplanation) {
					box.appendChild(mkEl(doc, 'div', 'fss4-sub-line fss4-sub-warn', preview.schedulePreview.shortMonthExplanation));
				}
			}
		} else if (preview.actionKind === 'sync_profile' || preview.actionKind === 'save_and_sync_profile') {
			if (preview.saveAndSync && Array.isArray(preview.profileChanges) && preview.profileChanges.length) {
				box.appendChild(mkEl(doc, 'div', 'fss4-sub-line', '本次待保存档案设置变更：' +
					preview.profileChanges.map(function(pc) { return pc.label + '(' + pc.before + '→' + pc.after + ')'; }).join('；')));
			}
			var sp = preview.sourcePreview;
			if (sp.reparseRequired) {
				box.appendChild(mkEl(doc, 'div', 'fss4-sub-line fss4-sub-warn', sp.reparseNotice));
			}
			box.appendChild(mkEl(doc, 'div', 'fss4-sub-line',
				'来源 ' + sp.profileName + '（' + sp.urlMasked + '）— 新增 ' + String(sp.summary.added) +
				' ｜ 更新 ' + String(sp.summary.updated) + ' ｜ 未改 ' + String(sp.summary.unchanged) +
				' ｜ 消失 ' + String(sp.summary.missing) + ' ｜ 待修 ' + String(sp.summary.pendingRepair) +
				' ｜ 预计写入 ' + String(sp.summary.totalWritesEstimated) + ' ｜ 缓存已发布：否'));
			box.appendChild(mkEl(doc, 'div', 'fss4-sub-line', sp.scheduleImpact.note));
			for (var mi = 0; mi < sp.items.missing.length; mi++) {
				var ms = sp.items.missing[mi];
				box.appendChild(mkEl(doc, 'div', 'fss4-sub-line fss4-sub-warn',
					'消失节点：' + ms.name + ' (' + ms.uid + ') — ' + (ms.sameNamePresentNotBound ? '远端存在同名节点但身份不同，严禁按同名替换' : '远端已移除')));
			}
			for (var ui = 0; ui < sp.items.updated.length; ui++) {
				var up = sp.items.updated[ui];
				var dText = up.diffs.map(function(df) { return df.label + '(' + df.before + '→' + df.after + ')'; }).join('；');
				box.appendChild(mkEl(doc, 'div', 'fss4-sub-line', '更新节点：' + up.name + ' (' + up.uid + ') — ' + dText));
			}
			if (sp.refsPlan && Array.isArray(sp.refsPlan.impacts) && sp.refsPlan.impacts.length) {
				box.appendChild(mkEl(doc, 'div', 'fss4-sub-line fss4-sub-warn',
					'引用影响（#106 refs.plan，' + String(sp.refsPlan.impacts.length) + ' 条）：' +
					sp.refsPlan.impacts.map(function(im) { return im.view + ':' + im.owner + '.' + im.role + '(' + im.status + '/' + im.reason + ')'; }).join('；')));
			}
		} else if (preview.actionKind === 'sync_all' || preview.actionKind === 'retry_failed_sync') {
			box.appendChild(mkEl(doc, 'div', 'fss4-sub-line',
				'待派发启用档案：' + String(preview.dispatchCount) + ' 份 ｜ 已跳过停用档案：' + String(preview.skippedDisabled.length) + ' 份（独立于旧版默认值）'));
			for (var si = 0; si < preview.sourcePreviews.length; si++) {
				var ssp = preview.sourcePreviews[si];
				box.appendChild(mkEl(doc, 'div', 'fss4-sub-line',
					ssp.profileName + '：新增 ' + String(ssp.summary.added) + ' / 更新 ' + String(ssp.summary.updated) +
					' / 未改 ' + String(ssp.summary.unchanged) + ' / 消失 ' + String(ssp.summary.missing) + ' / 待修 ' + String(ssp.summary.pendingRepair)));
			}
		} else if (preview.actionKind === 'delete_profile') {
			box.appendChild(mkEl(doc, 'div', 'fss4-sub-line fss4-sub-warn', preview.nodeOwnershipNote));
			if (preview.refsPlan && Array.isArray(preview.refsPlan.impacts) && preview.refsPlan.impacts.length) {
				box.appendChild(mkEl(doc, 'div', 'fss4-sub-line',
					'引用核对结果（allowed=' + String(preview.allowed) + '）：' +
					preview.refsPlan.impacts.map(function(im) { return im.view + ':' + im.owner + '(' + im.reason + ')'; }).join('；')));
			}
		} else if (preview.actionKind === 'save_defaults' || preview.actionKind === 'save_and_subscribe_legacy') {
			box.appendChild(mkEl(doc, 'div', 'fss4-sub-line', preview.legacyOnlyNotice));
			box.appendChild(mkEl(doc, 'div', 'fss4-sub-line',
				'受影响来源（' + String(preview.affectedSources.length) + '）：' +
				(preview.affectedSources.length ? preview.affectedSources.map(function(a) { return a.name; }).join('、') : '无')));
			box.appendChild(mkEl(doc, 'div', 'fss4-sub-line',
				'不受覆盖的独立档案（' + String(preview.unaffectedExplicitProfiles.length) + '）：' +
				(preview.unaffectedExplicitProfiles.length ? preview.unaffectedExplicitProfiles.map(function(u) { return u.name; }).join('、') : '无')));
			if (preview.legacySyncPreview) {
				var lsp = preview.legacySyncPreview;
				box.appendChild(mkEl(doc, 'div', 'fss4-sub-line',
					'旧来源同步预览 — 新增 ' + String(lsp.summary.added) + ' ｜ 更新 ' + String(lsp.summary.updated) +
					' ｜ 未改 ' + String(lsp.summary.unchanged) + ' ｜ 消失 ' + String(lsp.summary.missing) +
					' ｜ 待修 ' + String(lsp.summary.pendingRepair)));
				if (lsp.refsPlan && Array.isArray(lsp.refsPlan.impacts) && lsp.refsPlan.impacts.length) {
					box.appendChild(mkEl(doc, 'div', 'fss4-sub-line fss4-sub-warn',
						'旧来源引用影响（#106 refs.plan）：' +
						lsp.refsPlan.impacts.map(function(im) { return im.view + ':' + im.owner + '(' + im.status + '/' + im.reason + ')'; }).join('；')));
				}
			}
		}

		var actRow = mkEl(doc, 'div', 'fss4-sub-actions');
		actRow.appendChild(mkBtn(doc, '确认执行', 'fss4-sub-btn fss4-sub-btn-primary', function() {
			if (preview.actionKind === 'save_profile') center.confirmSaveProfile(preview.planId);
			else if (preview.actionKind === 'sync_profile' || preview.actionKind === 'save_and_sync_profile') center.confirmSyncProfile(preview.planId);
			else if (preview.actionKind === 'sync_all' || preview.actionKind === 'retry_failed_sync') center.confirmSyncAll(preview.planId);
			else if (preview.actionKind === 'delete_profile') center.confirmDeleteProfile(preview.planId);
			else if (preview.actionKind === 'save_defaults' || preview.actionKind === 'save_and_subscribe_legacy') center.confirmSaveDefaults(preview.planId);
		}, {'data-fss4-sub-action': 'confirm-preview'}));
		actRow.appendChild(mkBtn(doc, '取消（不发布缓存）', 'fss4-sub-btn', function() {
			center.cancelPreview();
		}, {'data-fss4-sub-action': 'cancel-preview'}));
		box.appendChild(actRow);
		return box;
	}

	function renderProfilesView(doc, host, center, prefix) {
		var vm = center.getViewModel('profiles');
		var wrap = mkEl(doc, 'div', 'fss4-sub-view fss4-sub-profiles-view');
		wrap.setAttribute('data-fss4-sub-view', 'profiles');

		var errBox = renderActionErrorBanner(doc, center, vm.lastActionError);
		if (errBox) wrap.appendChild(errBox);

		/* 1. Overview & Action Bar */
		var headCard = mkEl(doc, 'div', 'fss4-sub-card');
		headCard.appendChild(mkEl(doc, 'h3', 'fss4-sub-heading', '订阅档案管理（#profiles）'));
		headCard.appendChild(mkEl(doc, 'div', 'fss4-sub-line',
			'已建档案：' + String(vm.profiles.length) + ' 份（启用 ' + String(vm.enabledProfileCount) + ' / 停用 ' + String(vm.disabledProfileCount) +
			'） ｜ 存储：Schema ' + String(vm.storageSchema) + ' ｜ 安装包：' + vm.edition +
			' ｜ 3.6.10 映射项：' + String(vm.controlsParityCount) + ' 项 ｜ 下载次数：' + String(vm.accounting.downloads)));
		headCard.appendChild(mkEl(doc, 'div', 'fss4-sub-line',
			'当前系统代理：' + vm.systemProxy.label + '（下载策略选择“走代理”时使用此节点；读取配置不触发下载）'));
		if (vm.concurrentDrafts.hasUnsaved) {
			var cdBox = mkEl(doc, 'div', 'fss4-sub-line fss4-sub-warn');
			cdBox.textContent = '检测到其他页未提交草稿（' + String(vm.concurrentDrafts.count) + ' 项，如 ' +
				vm.concurrentDrafts.items.map(function(x) { return x.label; }).join('、') + '）；保存或同步订阅档案不会提交无关草稿。';
			cdBox.appendChild(mkBtn(doc, '交 #82 重新比较草稿', 'fss4-sub-btn', function() {
				center.handoffConflictToDrafts({source: 'profiles'});
			}, {'data-fss4-sub-action': 'handoff-drafts-82'}));
			headCard.appendChild(cdBox);
		}
		var topBar = mkEl(doc, 'div', 'fss4-sub-actions');
		topBar.appendChild(mkBtn(doc, '新增订阅档案', 'fss4-sub-btn fss4-sub-btn-primary', function() {
			center.openProfileEditor(null);
		}, {'data-fss4-sub-action': 'add-profile'}));
		topBar.appendChild(mkBtn(doc, '全部同步（预览）', 'fss4-sub-btn', function() {
			center.previewSyncAll({});
		}, {'data-fss4-sub-action': 'sync-all'}));
		if (vm.lastSyncAll && vm.lastSyncAll.canRetryFailedOnly) {
			topBar.appendChild(mkBtn(doc, '仅重试失败来源（' + String(vm.lastSyncAll.failedProfileIds.length) + '）', 'fss4-sub-btn', function() {
				center.previewRetryFailedOnly({});
			}, {'data-fss4-sub-action': 'retry-failed'}));
		}
		topBar.appendChild(mkBtn(doc, vm.liveLog.open ? '关闭实时输出' : '订阅实时输出（历史 ' + String(vm.liveLog.historyCount) + '）', 'fss4-sub-btn', function() {
			if (vm.liveLog.open) center.closeLogViewer();
			else center.openLogViewer();
		}, {'data-fss4-sub-action': 'toggle-log'}));
		topBar.appendChild(mkBtn(doc, '订阅默认值（#defaults）', 'fss4-sub-btn', function() {
			center.triggerLocate('#defaults', {source: 'profiles'});
		}, {'data-fss4-sub-action': 'goto-defaults'}));
		headCard.appendChild(topBar);
		wrap.appendChild(headCard);

		/* 2. Profiles List */
		var listCard = mkEl(doc, 'div', 'fss4-sub-card');
		listCard.setAttribute('data-fss4-sub-section', 'profile-list');
		listCard.appendChild(mkEl(doc, 'h4', 'fss4-sub-subheading', '订阅档案列表（停用来源可编辑，全部同步时自动跳过）'));
		if (!vm.profiles.length) {
			listCard.appendChild(mkEl(doc, 'div', 'fss4-sub-line', '暂无订阅档案。打开页面不自动迁移旧链接、不触发下载。'));
		}
		for (var i = 0; i < vm.profiles.length; i++) {
			(function(row) {
				var item = mkEl(doc, 'div', 'fss4-sub-row');
				item.setAttribute('data-fss4-sub-profile', row.id);
				item.appendChild(mkEl(doc, 'div', 'fss4-sub-line',
					row.name + ' [' + row.id + '] ｜ 来源：' + row.urlMasked + ' ｜ 状态：' + (row.enabled ? '启用' : '停用（可编辑，跳过全部同步）') +
					' ｜ 节点数：' + String(row.nodeCount)));
				item.appendChild(mkEl(doc, 'div', 'fss4-sub-line',
					'计划：' + row.scheduleSummary + '（状态：' + row.scheduleStatus +
					(row.nextRunAt ? ('，下次：' + row.nextRunAt) : '') + '）' +
					(row.scheduleFailureReason ? (' ｜ 注册失败：' + row.scheduleFailureReason) : '') +
					(row.lastError ? (' ｜ 最近同步异常：' + row.lastError) : '')));
				if (row.legacyOverflowHours) {
					item.appendChild(mkEl(doc, 'div', 'fss4-sub-line fss4-sub-warn',
						'旧配置间隔小时超界（历史有效 ' + String(row.legacyEffectiveHours) + ' 小时），请进入编辑显式修正后再保存。'));
				}
				if (row.shortMonthExplanation) {
					item.appendChild(mkEl(doc, 'div', 'fss4-sub-line', row.shortMonthExplanation));
				}
				var rowActs = mkEl(doc, 'div', 'fss4-sub-actions');
				rowActs.appendChild(mkBtn(doc, '编辑', 'fss4-sub-btn', function() {
					center.openProfileEditor(row.id);
				}, {'data-fss4-sub-action': 'edit-profile', 'data-fss4-sub-target': row.id}));
				rowActs.appendChild(mkBtn(doc, '单独同步（预览）', 'fss4-sub-btn', function() {
					center.previewSyncProfile(row.id, {status: 'unchanged', nodes: []});
				}, {'data-fss4-sub-action': 'sync-one', 'data-fss4-sub-target': row.id, 'data-disabled-hint': row.enabled ? '0' : '1'}));
				if (row.scheduleStatus === 'saved_unscheduled') {
					rowActs.appendChild(mkBtn(doc, '手动重试计划注册', 'fss4-sub-btn', function() {
						center.retryProfileSchedule(row.id);
					}, {'data-fss4-sub-action': 'retry-schedule', 'data-fss4-sub-target': row.id}));
				}
				rowActs.appendChild(mkBtn(doc, '删除（默认转本地）', 'fss4-sub-btn', function() {
					center.previewDeleteProfile(row.id, {cleanupNodes: false});
				}, {'data-fss4-sub-action': 'delete-profile', 'data-fss4-sub-target': row.id}));
				rowActs.appendChild(mkBtn(doc, '删除并清理节点（#89）', 'fss4-sub-btn', function() {
					center.previewDeleteProfile(row.id, {cleanupNodes: true});
				}, {'data-fss4-sub-action': 'purge-profile', 'data-fss4-sub-target': row.id}));
				item.appendChild(rowActs);
				listCard.appendChild(item);
			})(vm.profiles[i]);
		}
		wrap.appendChild(listCard);

		/* 3. Inline Profile Editor (All 24 profile controls + explicit inherit choices + preserved URL input!) */
		if (vm.editor && vm.editor.open) {
			var ed = vm.editor;
			var dd = ed.draftDisplay;
			var prov = ed.provenance;
			var edCard = mkEl(doc, 'div', 'fss4-sub-card fss4-sub-editor');
			edCard.setAttribute('data-fss4-sub-section', 'profile-editor');
			edCard.appendChild(mkEl(doc, 'h4', 'fss4-sub-subheading', ed.isNew ? '新增订阅档案' : ('编辑订阅档案：' + dd.name)));

			var statusRef = {el: mkEl(doc, 'div', 'fss4-sub-line fss4-sub-warn',
				(ed.validation && !ed.validation.ok && ed.validation.errors[0]) ? ('校验提示 [' + ed.validation.errors[0].field + ']：' + ed.validation.errors[0].message) : '')};
			statusRef.el.setAttribute('data-fss4-sub-validation', 'profile');
			edCard.appendChild(statusRef.el);

			function addTextField(fieldKey, label, currentVal, placeholder, isUrl, allowInheritBtn) {
				var r = mkEl(doc, 'div', 'fss4-sub-field-row');
				var pInfo = prov[fieldKey];
				var pTag = pInfo ? (' [' + pInfo.provenanceLabel + ']') : '';
				r.appendChild(mkEl(doc, 'label', 'fss4-sub-label', label + pTag + '：'));
				var inp = doc.createElement('input');
				inp.type = 'text';
				inp.className = 'fss4-sub-input';
				inp.setAttribute('id', prefix + '-' + PROFILE_CONTROL_MAP[fieldKey]);
				inp.setAttribute('data-fss4-sub-field', PROFILE_CONTROL_MAP[fieldKey]);
				inp.setAttribute('data-fss4-sub-focus-key', PROFILE_CONTROL_MAP[fieldKey]);
				/* Preserve user-typed URL draft across re-renders without echoing raw saved secret URL! */
				inp.value = isUrl ? strVal(center._getEditorUrlInputValue ? center._getEditorUrlInputValue() : '', '') : strVal(currentVal, '');
				if (placeholder) inp.setAttribute('placeholder', placeholder);
				attachFocusSafeTextInput(inp, function(val, isSilent) {
					return center.setProfileEditorField(fieldKey, val, {silent: isSilent});
				}, statusRef);
				r.appendChild(inp);
				if (allowInheritBtn && pInfo && !pInfo.isInherited) {
					r.appendChild(mkBtn(doc, '跟随默认', 'fss4-sub-btn', function() {
						center.setProfileEditorField(fieldKey, 'inherit');
					}, {'data-fss4-sub-inherit': fieldKey}));
				}
				edCard.appendChild(r);
			}

			function addCheckboxField(fieldKey, label, checkedVal, allowInheritBtn) {
				var r = mkEl(doc, 'div', 'fss4-sub-field-row');
				var pInfo = prov[fieldKey];
				var pTag = pInfo ? (' [' + pInfo.provenanceLabel + ']') : '';
				var chk = doc.createElement('input');
				chk.type = 'checkbox';
				chk.setAttribute('id', prefix + '-' + PROFILE_CONTROL_MAP[fieldKey]);
				chk.setAttribute('data-fss4-sub-field', PROFILE_CONTROL_MAP[fieldKey]);
				chk.setAttribute('data-fss4-sub-focus-key', PROFILE_CONTROL_MAP[fieldKey]);
				chk.checked = Boolean(checkedVal);
				chk.addEventListener('change', function() {
					center.setProfileEditorField(fieldKey, Boolean(chk.checked));
				}, false);
				r.appendChild(chk);
				r.appendChild(mkEl(doc, 'span', '', ' ' + label + pTag));
				if (allowInheritBtn && pInfo && !pInfo.isInherited) {
					r.appendChild(mkBtn(doc, '跟随默认', 'fss4-sub-btn', function() {
						center.setProfileEditorField(fieldKey, 'inherit');
					}, {'data-fss4-sub-inherit': fieldKey}));
				}
				edCard.appendChild(r);
			}

			function addSelectField(fieldKey, label, options, currentVal, includeInherit) {
				var r = mkEl(doc, 'div', 'fss4-sub-field-row');
				var pInfo = prov[fieldKey];
				var pTag = pInfo ? (' [' + pInfo.provenanceLabel + ']') : '';
				r.appendChild(mkEl(doc, 'label', 'fss4-sub-label', label + pTag + '：'));
				var optsList = includeInherit ? withInheritOption(options, pInfo ? pInfo.value : '') : options;
				var selVal = (includeInherit && (currentVal === undefined || currentVal === null || currentVal === 'inherit')) ? 'inherit' : currentVal;
				r.appendChild(mkSelect(doc, prefix + '-' + PROFILE_CONTROL_MAP[fieldKey], PROFILE_CONTROL_MAP[fieldKey], optsList, selVal, function(val) {
					center.setProfileEditorField(fieldKey, val);
				}));
				edCard.appendChild(r);
			}

			addTextField('name', '订阅别名', dd.name, '例如：主力机场', false, false);
			addTextField('url', '订阅链接（脱敏：' + dd.urlMasked + '）', '', ed.isNew ? '请输入 http(s):// 订阅链接' : '留空保持原链接，输入新 http(s):// 链接替换', true, false);
			addCheckboxField('enabled', '启用该订阅档案', dd.enabled, false);
			addSelectField('subscribe_mode', '节点模式', SUBSCRIBE_MODES, dd.subscribe_mode, true);
			addSelectField('download_policy', '下载策略', DOWNLOAD_POLICIES, dd.download_policy, true);
			if (dd.effectiveDownloadPolicy === 'proxy') {
				edCard.appendChild(mkEl(doc, 'div', 'fss4-sub-line', '当前系统代理：' + vm.systemProxy.label));
			}
			addSelectField('ua_mode', 'UA 模式', UA_MODES, dd.ua_mode, true);
			if (dd.effectiveUaMode === 'fixed') {
				addSelectField('ua_preset', 'UA 预设', UA_PRESETS, dd.ua_preset, true);
			} else {
				addTextField('ua_custom', 'UA 自定义', dd.ua_custom, '输入自定义 User-Agent 字符串', false, false);
			}
			addTextField('exclude', '排除关键词（英文逗号分隔）', dd.exclude, dd.excludeIsInherit ? ('跟随旧版默认值（' + strVal(prov.exclude.value, '空') + '）') : '例如：测试,过期', false, true);
			addTextField('include', '包含关键词（英文逗号分隔）', dd.include, dd.includeIsInherit ? ('跟随旧版默认值（' + strVal(prov.include.value, '空') + '）') : '例如：香港,东京', false, true);
			addCheckboxField('allow_insecure', '允许不安全（新档案默认关闭）', dd.allow_insecure, true);
			addTextField('hy2_up', 'Hy2 上行（Mbps）', dd.hy2_up, dd.hy2UpIsInherit ? ('跟随旧版默认值（' + strVal(prov.hy2_up.value, '空') + '）') : '留空', false, true);
			addTextField('hy2_dl', 'Hy2 下行（Mbps）', dd.hy2_dl, dd.hy2DlIsInherit ? ('跟随旧版默认值（' + strVal(prov.hy2_dl.value, '空') + '）') : '留空', false, true);
			addSelectField('hy2_tfo_switch', 'Hy2 TCP Fast Open', HY2_TFO_OPTIONS, dd.hy2_tfo_switch, true);
			addSelectField('hy2_cg_opt', 'Hy2 拥塞控制', HY2_CG_OPTIONS, dd.hy2_cg_opt, true);

			/* Schedule section (all 5 modes) */
			addCheckboxField('schedule_enabled', '启用定时更新', dd.schedule_enabled, false);
			if (dd.schedule_enabled) {
				addSelectField('schedule_type', '更新频率', SCHEDULE_TYPES, dd.schedule_type, false);
				if (dd.schedule_type === '2') addSelectField('schedule_week', '星期', SCHEDULE_WEEKS, dd.schedule_week, false);
				if (dd.schedule_type === '3') addSelectField('schedule_day', '每月日期', numOptions(1, 31, '日'), dd.schedule_day, false);
				if (dd.schedule_type === '4') {
					var maxIv = dd.schedule_interval_unit === '2' ? 23 : 30;
					addSelectField('schedule_interval_value', '间隔数量', numOptions(1, maxIv, ''), dd.schedule_interval_value, false);
					addSelectField('schedule_interval_unit', '间隔单位', SCHEDULE_INTERVAL_UNITS, dd.schedule_interval_unit, false);
				}
				if (dd.schedule_type === '5') {
					addTextField('schedule_custom_hours', '指定小时（0–23，英文逗号分隔）', dd.schedule_custom_hours, '例如：3,8,12', false, false);
				}
				if (dd.schedule_type !== '5' && (dd.schedule_type !== '4' || dd.schedule_interval_unit === '3')) {
					addSelectField('schedule_hour', '小时', numOptions(0, 23, '时'), dd.schedule_hour, false);
				}
				if (dd.schedule_type !== '4' || dd.schedule_interval_unit !== '1') {
					addSelectField('schedule_minute', '分钟', numOptions(0, 59, '分'), dd.schedule_minute, false);
				}
			}
			if (ed.scheduleValidation && ed.scheduleValidation.legacyOverflowHours) {
				edCard.appendChild(mkEl(doc, 'div', 'fss4-sub-line fss4-sub-warn', ed.scheduleValidation.warnings[0].message));
			}
			if (ed.nextRun) {
				edCard.appendChild(mkEl(doc, 'div', 'fss4-sub-line',
					'计划预览：' + ed.nextRun.summary + (ed.nextRun.nextRunAt ? (' ｜ 下次执行：' + ed.nextRun.nextRunAt) : '')));
				if (ed.nextRun.shortMonthExplanation) {
					edCard.appendChild(mkEl(doc, 'div', 'fss4-sub-line fss4-sub-warn', ed.nextRun.shortMonthExplanation));
				}
			}

			var edActs = mkEl(doc, 'div', 'fss4-sub-actions');
			edActs.appendChild(mkBtn(doc, '仅保存本档（预览 · 0次下载）', 'fss4-sub-btn fss4-sub-btn-primary', function() {
				center.previewSaveProfile(ed.profileId);
			}, {'data-fss4-sub-action': 'preview-save-profile'}));
			/* Available for BOTH existing and newly created profiles! */
			edActs.appendChild(mkBtn(doc, '保存并同步本档（预览）', 'fss4-sub-btn', function() {
				center.previewSyncProfile(ed.profileId, {status: 'unchanged', nodes: []}, {saveAndSync: true});
			}, {'data-fss4-sub-action': 'preview-save-and-sync'}));
			edActs.appendChild(mkBtn(doc, '取消编辑', 'fss4-sub-btn', function() {
				center.cancelProfileEditor();
			}, {'data-fss4-sub-action': 'cancel-editor'}));
			edCard.appendChild(edActs);
			wrap.appendChild(edCard);
		}

		/* 4. Pending Preview Drawer */
		if (vm.pendingPreview && vm.pendingPreview.actionKind !== 'save_defaults' && vm.pendingPreview.actionKind !== 'save_and_subscribe_legacy') {
			wrap.appendChild(renderPreviewPanel(doc, center, vm.pendingPreview));
		}

		/* 5. Live Log Viewer & History Drawer (retrievable after close!) */
		if (vm.liveLog.open) {
			var logCard = mkEl(doc, 'div', 'fss4-sub-card fss4-sub-log');
			logCard.setAttribute('data-fss4-sub-section', 'live-log');
			logCard.appendChild(mkEl(doc, 'h4', 'fss4-sub-subheading', '订阅实时输出（已脱敏，关闭后可从历史找回）'));
			var histBar = mkEl(doc, 'div', 'fss4-sub-actions');
			for (var hi = 0; hi < vm.liveLog.historyIndex.length; hi++) {
				(function(hRec) {
					histBar.appendChild(mkBtn(doc, hRec.taskId + ' (' + hRec.scope + ')', 'fss4-sub-btn', function() {
						center.reopenLogFromHistory(hRec.taskId);
					}, {'data-fss4-sub-log-task': hRec.taskId}));
				})(vm.liveLog.historyIndex[hi]);
			}
			histBar.appendChild(mkBtn(doc, '关闭输出窗口', 'fss4-sub-btn', function() {
				center.closeLogViewer();
			}, {'data-fss4-sub-action': 'close-log'}));
			logCard.appendChild(histBar);
			var pre = mkEl(doc, 'pre', 'fss4-sub-pre',
				vm.liveLog.activeRecord
					? vm.liveLog.activeRecord.entries.map(function(e) { return '[' + e.ts + '][' + e.level + '] ' + e.message; }).join('\n')
					: '暂无订阅任务日志输出。');
			pre.setAttribute('data-fss4-sub-log-text', '1');
			logCard.appendChild(pre);
			wrap.appendChild(logCard);
		}

		clearChildren(host);
		host.appendChild(wrap);
	}

	function renderDefaultsView(doc, host, center, prefix) {
		var vm = center.getViewModel('defaults');
		var d = vm.defaults;
		var vals = d.valuesDisplay;
		var wrap = mkEl(doc, 'div', 'fss4-sub-view fss4-sub-defaults-view');
		wrap.setAttribute('data-fss4-sub-view', 'defaults');

		var errBox = renderActionErrorBanner(doc, center, vm.lastActionError);
		if (errBox) wrap.appendChild(errBox);

		var headCard = mkEl(doc, 'div', 'fss4-sub-card');
		headCard.appendChild(mkEl(doc, 'h3', 'fss4-sub-heading', '旧版订阅默认值（#defaults）'));
		headCard.appendChild(mkEl(doc, 'div', 'fss4-sub-line',
			'与独立订阅档案严格分离：公共默认值不能借用“全部同步”，绝不覆盖独立档案已有显式值；逐节点日志与保留信息节点仅作用于旧来源。'));
		headCard.appendChild(mkEl(doc, 'div', 'fss4-sub-line',
			'已配置旧版链接：' + vals.ss_online_links_summary +
			(vals.ss_online_links_masked.length ? ('（' + vals.ss_online_links_masked.join('、') + '）') : '')));
		wrap.appendChild(headCard);

		var formCard = mkEl(doc, 'div', 'fss4-sub-card');
		formCard.setAttribute('data-fss4-sub-section', 'defaults-form');
		formCard.appendChild(mkEl(doc, 'h4', 'fss4-sub-subheading', '公共默认参数（保留 3.6.10 全部 19 项设置与操作）'));

		/* ss_online_links (masked summary + preserved user-typed replacement textarea across re-renders!) */
		var linkRow = mkEl(doc, 'div', 'fss4-sub-field-row');
		linkRow.appendChild(mkEl(doc, 'label', 'fss4-sub-label', '旧版多行订阅地址（ss_online_links，已脱敏保护）：'));
		var ta = doc.createElement('textarea');
		ta.className = 'fss4-sub-textarea';
		ta.setAttribute('id', prefix + '-ss_online_links');
		ta.setAttribute('data-fss4-sub-field', 'ss_online_links');
		ta.setAttribute('data-fss4-sub-focus-key', 'ss_online_links');
		ta.setAttribute('placeholder', '输入新多行 http(s):// 链接以替换（敏感原地址不直接明文回显）');
		ta.value = strVal(center._getDefaultsLinksInputValue ? center._getDefaultsLinksInputValue() : '', '');
		attachFocusSafeTextInput(ta, function(val, isSilent) {
			return center.setDefaultsField('ss_online_links', val, {silent: isSilent});
		}, null);
		linkRow.appendChild(ta);
		formCard.appendChild(linkRow);

		function addDefSelect(key, label, options, curVal) {
			var r = mkEl(doc, 'div', 'fss4-sub-field-row');
			r.appendChild(mkEl(doc, 'label', 'fss4-sub-label', label + '（' + key + '）：'));
			r.appendChild(mkSelect(doc, prefix + '-' + key, key, options, curVal, function(val) {
				center.setDefaultsField(key, val);
			}));
			formCard.appendChild(r);
		}
		function addDefCheckbox(key, label, curVal, legacyOnlyNote) {
			var r = mkEl(doc, 'div', 'fss4-sub-field-row');
			var chk = doc.createElement('input');
			chk.type = 'checkbox';
			chk.setAttribute('id', prefix + '-' + key);
			chk.setAttribute('data-fss4-sub-field', key);
			chk.setAttribute('data-fss4-sub-focus-key', key);
			chk.checked = curVal === '1';
			chk.addEventListener('change', function() {
				center.setDefaultsField(key, chk.checked ? '1' : '0');
			}, false);
			r.appendChild(chk);
			r.appendChild(mkEl(doc, 'span', '', ' ' + label + '（' + key + (legacyOnlyNote ? ' · 仅旧来源生效' : '') + '）'));
			formCard.appendChild(r);
		}
		function addDefText(key, label, curVal, placeholder) {
			var r = mkEl(doc, 'div', 'fss4-sub-field-row');
			r.appendChild(mkEl(doc, 'label', 'fss4-sub-label', label + '（' + key + '）：'));
			var inp = doc.createElement('input');
			inp.type = 'text';
			inp.className = 'fss4-sub-input';
			inp.setAttribute('id', prefix + '-' + key);
			inp.setAttribute('data-fss4-sub-field', key);
			inp.setAttribute('data-fss4-sub-focus-key', key);
			inp.value = strVal(curVal, '');
			if (placeholder) inp.setAttribute('placeholder', placeholder);
			attachFocusSafeTextInput(inp, function(val, isSilent) {
				return center.setDefaultsField(key, val, {silent: isSilent});
			}, null);
			r.appendChild(inp);
			formCard.appendChild(r);
		}

		addDefSelect('ssr_subscribe_mode', '订阅节点模式设定', SUBSCRIBE_MODES, vals.ssr_subscribe_mode);
		addDefSelect('ss_basic_online_links_proxy', '下载订阅时走代理网络', LEGACY_DOWNLOAD_POLICIES, vals.ss_basic_online_links_proxy);
		addDefSelect('ss_basic_online_ua', '自定义 UserAgent', LEGACY_UA_OPTIONS, vals.ss_basic_online_ua);
		addDefCheckbox('ss_basic_sub_ai', '订阅节点允许不安全', vals.ss_basic_sub_ai, false);
		addDefCheckbox('ss_basic_sub_node_log', '订阅逐节点日志', vals.ss_basic_sub_node_log, true);
		addDefCheckbox('ss_basic_sub_keep_info_node', '保留订阅信息节点', vals.ss_basic_sub_keep_info_node, true);
		addDefText('ss_basic_exclude', '[排除]关键词', vals.ss_basic_exclude, '多个关键词用英文逗号分隔');
		addDefText('ss_basic_include', '[包括]关键词', vals.ss_basic_include, '多个关键词用英文逗号分隔');

		/* Advanced toggle (ss_adv_sub): preserves hidden Hy2 fields when collapsed! */
		addDefCheckbox('ss_adv_sub', '展开高级订阅设置（Hy2 默认参数）', vals.ss_adv_sub, false);
		var advBox = mkEl(doc, 'div', 'fss4-sub-advanced');
		advBox.setAttribute('data-fss4-sub-branch', 'advanced');
		advBox.style.display = d.advancedVisible ? 'block' : 'none';
		var hy2UpRow = mkEl(doc, 'div', 'fss4-sub-field-row');
		hy2UpRow.appendChild(mkEl(doc, 'label', 'fss4-sub-label', 'Hy2 上行 Mbps（ss_basic_hy2_up_speed）：'));
		var upInp = doc.createElement('input');
		upInp.type = 'text';
		upInp.setAttribute('id', prefix + '-ss_basic_hy2_up_speed');
		upInp.setAttribute('data-fss4-sub-field', 'ss_basic_hy2_up_speed');
		upInp.setAttribute('data-fss4-sub-focus-key', 'ss_basic_hy2_up_speed');
		upInp.value = strVal(vals.ss_basic_hy2_up_speed, '');
		attachFocusSafeTextInput(upInp, function(val, isSilent) { return center.setDefaultsField('ss_basic_hy2_up_speed', val, {silent: isSilent}); }, null);
		hy2UpRow.appendChild(upInp);
		advBox.appendChild(hy2UpRow);

		var hy2DlRow = mkEl(doc, 'div', 'fss4-sub-field-row');
		hy2DlRow.appendChild(mkEl(doc, 'label', 'fss4-sub-label', 'Hy2 下行 Mbps（ss_basic_hy2_dl_speed）：'));
		var dlInp = doc.createElement('input');
		dlInp.type = 'text';
		dlInp.setAttribute('id', prefix + '-ss_basic_hy2_dl_speed');
		dlInp.setAttribute('data-fss4-sub-field', 'ss_basic_hy2_dl_speed');
		dlInp.setAttribute('data-fss4-sub-focus-key', 'ss_basic_hy2_dl_speed');
		dlInp.value = strVal(vals.ss_basic_hy2_dl_speed, '');
		attachFocusSafeTextInput(dlInp, function(val, isSilent) { return center.setDefaultsField('ss_basic_hy2_dl_speed', val, {silent: isSilent}); }, null);
		hy2DlRow.appendChild(dlInp);
		advBox.appendChild(hy2DlRow);

		var hy2TfoRow = mkEl(doc, 'div', 'fss4-sub-field-row');
		hy2TfoRow.appendChild(mkEl(doc, 'label', 'fss4-sub-label', 'Hy2 TCP Fast Open（ss_basic_hy2_tfo_switch）：'));
		hy2TfoRow.appendChild(mkSelect(doc, prefix + '-ss_basic_hy2_tfo_switch', 'ss_basic_hy2_tfo_switch', HY2_TFO_OPTIONS, vals.ss_basic_hy2_tfo_switch, function(val) {
			center.setDefaultsField('ss_basic_hy2_tfo_switch', val);
		}));
		advBox.appendChild(hy2TfoRow);

		var hy2CgRow = mkEl(doc, 'div', 'fss4-sub-field-row');
		hy2CgRow.appendChild(mkEl(doc, 'label', 'fss4-sub-label', 'Hy2 拥塞控制（ss_basic_hy2_cg_opt）：'));
		hy2CgRow.appendChild(mkSelect(doc, prefix + '-ss_basic_hy2_cg_opt', 'ss_basic_hy2_cg_opt', HY2_CG_OPTIONS, vals.ss_basic_hy2_cg_opt, function(val) {
			center.setDefaultsField('ss_basic_hy2_cg_opt', val);
		}));
		advBox.appendChild(hy2CgRow);
		formCard.appendChild(advBox);

		/* Legacy weekly schedule */
		addDefSelect('ss_basic_node_update', '订阅计划任务', [['0', '禁用'], ['1', '开启']], vals.ss_basic_node_update);
		addDefSelect('ss_basic_node_update_day', '更新日期', LEGACY_UPDATE_DAYS, vals.ss_basic_node_update_day);
		addDefSelect('ss_basic_node_update_hr', '更新时间', numOptions(0, 23, '点'), vals.ss_basic_node_update_hr);
		formCard.appendChild(mkEl(doc, 'div', 'fss4-sub-line',
			'旧版定时计划预览：' + d.scheduleInfo.summary + (d.scheduleInfo.nextRunAt ? (' ｜ 下次执行：' + d.scheduleInfo.nextRunAt) : '')));

		/* Impact preview + Isolated action buttons */
		if (d.dirty) {
			formCard.appendChild(mkEl(doc, 'div', 'fss4-sub-line fss4-sub-warn',
				'待保存旧默认值变更：' + d.changedKeys.join(', ') +
				' ｜ 受影响来源：' + (d.affectedSources.length ? d.affectedSources.map(function(a) { return a.name; }).join('、') : '无') +
				' ｜ 不受覆盖的独立档案：' + (d.unaffectedExplicitProfiles.length ? d.unaffectedExplicitProfiles.map(function(u) { return u.name; }).join('、') : '无')));
		}

		var defActs = mkEl(doc, 'div', 'fss4-sub-actions');
		defActs.appendChild(mkBtn(doc, '仅保存订阅设置（get_online_nodes(2) · 0次下载）', 'fss4-sub-btn fss4-sub-btn-primary', function() {
			center.previewSaveDefaults({mode: 'save_only'});
		}, {'data-fss4-sub-action': 'defaults-save-only'}));
		defActs.appendChild(mkBtn(doc, '保存并订阅旧来源（get_online_nodes(3) · 预览）', 'fss4-sub-btn', function() {
			center.previewSaveDefaults({mode: 'save_and_subscribe'});
		}, {'data-fss4-sub-action': 'defaults-save-subscribe'}));
		defActs.appendChild(mkBtn(doc, '删除全部节点（#89 引用预检）', 'fss4-sub-btn', function() {
			center.previewBatchDelete('all');
		}, {'data-fss4-sub-action': 'batch-delete-all'}));
		defActs.appendChild(mkBtn(doc, '删除全部订阅节点（#89 引用预检）', 'fss4-sub-btn', function() {
			center.previewBatchDelete('subscribe');
		}, {'data-fss4-sub-action': 'batch-delete-sub'}));
		defActs.appendChild(mkBtn(doc, '返回订阅档案（#profiles）', 'fss4-sub-btn', function() {
			center.triggerLocate('#profiles', {source: 'defaults'});
		}, {'data-fss4-sub-action': 'goto-profiles'}));
		formCard.appendChild(defActs);
		wrap.appendChild(formCard);

		if (vm.pendingPreview && (vm.pendingPreview.actionKind === 'save_defaults' || vm.pendingPreview.actionKind === 'save_and_subscribe_legacy')) {
			wrap.appendChild(renderPreviewPanel(doc, center, vm.pendingPreview));
		}

		if (vm.lastBatchDeletePreview) {
			var bd = vm.lastBatchDeletePreview;
			var bdCard = mkEl(doc, 'div', 'fss4-sub-card');
			bdCard.setAttribute('data-fss4-sub-section', 'batch-delete-89');
			bdCard.appendChild(mkEl(doc, 'div', 'fss4-sub-line fss4-sub-warn',
				'#89 批量删除引用预检（' + bd.legacyAnchor + '）：待核对节点 ' + String(bd.targetCount) +
				' 个，allowed=' + String(bd.refsPlan ? bd.refsPlan.allowed : false) + '（不直接删除，交 #89 处理）'));
			bdCard.appendChild(mkBtn(doc, '前往 #89 引用修复与节点库（#nodes）', 'fss4-sub-btn', function() {
				center.triggerLocate(bd.handoff.hash, bd.handoff.params);
			}, {'data-fss4-sub-action': 'handoff-batch-89'}));
			wrap.appendChild(bdCard);
		}

		clearChildren(host);
		host.appendChild(wrap);
	}

	function mountSubscribe(target, opts) {
		opts = isObj(opts) ? opts : {};
		var doc = opts.document || (typeof document !== 'undefined' ? document : null);
		if (!doc) throw new Error('mountSubscribe requires document');
		var el = typeof target === 'string' ? doc.getElementById(target) : target;
		if (!el) throw new Error('mountSubscribe target element not found');
		var route = opts.route === 'defaults' ? 'defaults' : 'profiles';
		var center = opts.center || createSubscribeCenter(opts.centerOptions || opts);
		mountIdCounter += 1;
		var prefix = 'fss4-sub-m' + String(mountIdCounter) + '-' + route;
		var mounted = true;

		function render() {
			if (!mounted) return;
			/* Capture active element focus ONLY if it belongs inside THIS mount container (never steal external focus!). */
			var activeEl = doc.activeElement || null;
			var activeInside = Boolean(activeEl && isDescendant(el, activeEl));
			var focusKey = (activeInside && activeEl.getAttribute) ? activeEl.getAttribute('data-fss4-sub-focus-key') : null;
			var selStart = (activeInside && typeof activeEl.selectionStart === 'number') ? activeEl.selectionStart : null;
			var selEnd = (activeInside && typeof activeEl.selectionEnd === 'number') ? activeEl.selectionEnd : null;

			if (route === 'defaults') renderDefaultsView(doc, el, center, prefix);
			else renderProfilesView(doc, el, center, prefix);

			if (focusKey) {
				var restored = findByFocusKey(el, focusKey);
				if (restored && typeof restored.focus === 'function') {
					try { restored.focus(); } catch (e1) {}
					if (selStart !== null && typeof restored.setSelectionRange === 'function') {
						try { restored.setSelectionRange(selStart, selEnd !== null ? selEnd : selStart); } catch (e2) {}
					}
				}
			}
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

	function mountSubscribeRoutes(opts) {
		opts = isObj(opts) ? opts : {};
		var doc = opts.document || (typeof document !== 'undefined' ? document : null);
		if (!doc) throw new Error('mountSubscribeRoutes requires document');
		var center = opts.center || createSubscribeCenter(opts.centerOptions || opts);
		var profEl = doc.getElementById(opts.profilesId || 'fss4-sub-profiles');
		var defEl = doc.getElementById(opts.defaultsId || 'fss4-sub-defaults');
		var profHandle = profEl ? mountSubscribe(profEl, {document: doc, center: center, route: 'profiles'}) : null;
		var defHandle = defEl ? mountSubscribe(defEl, {document: doc, center: center, route: 'defaults'}) : null;
		function show(route) {
			var r = String(route || '').replace(/^#/, '') === 'defaults' ? 'defaults' : 'profiles';
			if (profHandle) { if (r === 'profiles') profHandle.show(); else profHandle.hide(); }
			if (defHandle) { if (r === 'defaults') defHandle.show(); else defHandle.hide(); }
			return r === 'defaults' ? defHandle : profHandle;
		}
		return {
			center: center,
			profiles: profHandle,
			defaults: defHandle,
			show: show
		};
	}

	return {
		ROUTES: ROUTES.slice(),
		PARSER_VERSION_DEFAULT: PARSER_VERSION_DEFAULT,
		SUBSCRIBE_MODES: deepClone(SUBSCRIBE_MODES),
		DOWNLOAD_POLICIES: deepClone(DOWNLOAD_POLICIES),
		UA_MODES: deepClone(UA_MODES),
		UA_PRESETS: deepClone(UA_PRESETS),
		HY2_TFO_OPTIONS: deepClone(HY2_TFO_OPTIONS),
		HY2_CG_OPTIONS: deepClone(HY2_CG_OPTIONS),
		SCHEDULE_TYPES: deepClone(SCHEDULE_TYPES),
		SCHEDULE_WEEKS: deepClone(SCHEDULE_WEEKS),
		SCHEDULE_INTERVAL_UNITS: deepClone(SCHEDULE_INTERVAL_UNITS),
		LEGACY_UPDATE_DAYS: deepClone(LEGACY_UPDATE_DAYS),
		LEGACY_ONLY_DEFAULT_KEYS: LEGACY_ONLY_DEFAULT_KEYS.slice(),
		INHERITABLE_PROFILE_FIELDS: INHERITABLE_PROFILE_FIELDS.slice(),
		LEGACY_DEFAULTS_19: deepClone(LEGACY_DEFAULTS_19),
		LEGACY_PROFILES_30: deepClone(LEGACY_PROFILES_30),
		LEGACY_CONTROLS_49: deepClone(LEGACY_CONTROLS_49),
		DEFAULTS_BASELINE: deepClone(DEFAULTS_BASELINE),
		PROFILE_CONTROL_MAP: deepClone(PROFILE_CONTROL_MAP),

		decodeBase64Utf8: decodeBase64Utf8,
		parseJsonOrBase64: parseJsonOrBase64,
		detectStorageSchema: detectStorageSchema,
		collectSecretsFromKv: collectSecretsFromKv,
		maskUrlForDisplay: maskUrlForDisplay,
		redactText: redactText,
		redactTree: redactTree,
		extractLegacyDefaultsFromKv: extractLegacyDefaultsFromKv,
		extractNodesFromKv: extractNodesFromKv,
		extractRefsFromKv: extractRefsFromKv,
		extractProfilesFromKv: extractProfilesFromKv,
		resolveProfileEffectiveFields: resolveProfileEffectiveFields,
		parseCustomHoursList: parseCustomHoursList,
		validateSchedule: validateSchedule,
		computeNextRun: computeNextRun,
		computeLegacyScheduleInfo: computeLegacyScheduleInfo,
		validateProfileDraft: validateProfileDraft,
		validateLegacyDefaults: validateLegacyDefaults,
		computeSourceInputFingerprint: computeSourceInputFingerprint,
		diffNodeFields: diffNodeFields,
		createSampleFixtures: createSampleFixtures,
		createSubscribeCenter: createSubscribeCenter,
		mountSubscribe: mountSubscribe,
		mountSubscribeRoutes: mountSubscribeRoutes
	};
}));
