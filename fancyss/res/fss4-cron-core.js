/* Fancyss Horizon 4.0 Scheduled Reboot, Performance & Startup Checks (Issue #105).
 *
 * Pure ES5 UMD module (window.Fss4CronCore / module.exports):
 * - Two routes under Maintenance:
 *   1) #cron (#fss4-page-cron-reboot)  : Scheduled reboot (all 11 3.6.10 controls), exact
 *      ss_reboot_job.sh cron expression parity, BusyBox router-calendar & DST-aware next-run
 *      preview (cross-day, cross-month, short-month & spring-forward skips, honest unknown-TZ
 *      rejection), single-job invariant, and strict separation between Save Schedule vs
 *      Immediate Reboot (interruption confirm, saved revision only, stopped guard, sync
 *      collision queue/reject, requestId & in-flight dedup, WS reconnect query, readback).
 *   2) #core (#fss4-page-perf-startup) : Performance preferences (mcore, global TFO separated
 *      from per-node protocol TFO with accurate runtime condition note, Xray hot reload with
 *      full ss_node_shunt.sh/ss_shunt_hot_reload.sh IPv6 downgrade parity), 4 startup check
 *      skip toggles (explicit "跳过", lost evidence, skipped_by_user without fabricated pass
 *      samples, non-bypassable mandatory checks, #checks link), #82 Fss4Drafts diff isolation,
 *      and read-only diagnostic view for the 5 internal optimization keys.
 * - Strict DOM safety: createElement/textContent/addEventListener only (zero innerHTML,
 *   zero inline handlers, zero Web Storage, zero legacy DBus writes, full recursive redaction).
 */
(function(root, factory) {
	if (typeof module === 'object' && module.exports) {
		module.exports = factory(root);
	} else {
		root.Fss4CronCore = factory(root);
	}
}(typeof globalThis !== 'undefined' ? globalThis : this, function(root) {
	'use strict';

	var ROUTES = ['cron', 'core'];
	var NAV_ALLOWED_KEYS = ['field', 'focus', 'anchor', 'q', 'limitation', 'return', 'notice', 'editor', 'source'];
	var REBOOT_CRON_ID = 'ss_reboot';
	var REBOOT_CRON_CMD = '/bin/sh /koolshare/ss/ssconfig.sh restart';

	var CRON_FIELDS = [
		'ss_reboot_check',
		'ss_basic_week',
		'ss_basic_day',
		'ss_basic_inter_min',
		'ss_basic_inter_hour',
		'ss_basic_inter_day',
		'ss_basic_inter_pre',
		'ss_basic_custom',
		'ss_basic_time_hour',
		'ss_basic_time_min'
	];

	var PERF_FIELDS = [
		'ss_basic_mcore',
		'ss_basic_tfo',
		'ss_basic_shunt_hot_reload',
		'ss_basic_xray_node_hot_switch'
	];

	var STARTUP_SKIP_FIELDS = [
		'ss_basic_nonetcheck',
		'ss_basic_nochnipcheck',
		'ss_basic_nofrnipcheck',
		'ss_basic_noruncheck'
	];

	var CORE_PREF_FIELDS = PERF_FIELDS.concat(STARTUP_SKIP_FIELDS);

	var INTERNAL_OPT_KEYS = [
		'ss_basic_fw_batch_restore',
		'ss_basic_fp_reuse_dnsmasq',
		'ss_basic_fp_reuse_chnroute',
		'ss_basic_fp_reuse_xray',
		'ss_basic_fp_reuse_airport_dns'
	];

	var CRON_MODES = [
		{value: '0', label: '关闭'},
		{value: '1', label: '每天'},
		{value: '2', label: '每周'},
		{value: '3', label: '每月'},
		{value: '4', label: '每隔'},
		{value: '5', label: '自定义'}
	];

	var WEEK_OPTIONS = [
		{value: '1', label: '一'},
		{value: '2', label: '二'},
		{value: '3', label: '三'},
		{value: '4', label: '四'},
		{value: '5', label: '五'},
		{value: '6', label: '六'},
		{value: '7', label: '日'}
	];

	var WEEK_LABELS = {
		'0': '日',
		'1': '一',
		'2': '二',
		'3': '三',
		'4': '四',
		'5': '五',
		'6': '六',
		'7': '日'
	};

	var INTER_UNITS = [
		{value: '1', label: '分钟'},
		{value: '2', label: '小时'},
		{value: '3', label: '天'}
	];

	var INTER_MIN_PRESETS = ['1', '5', '10', '15', '20', '25', '30'];
	var INTER_HOUR_PRESETS = ['1', '2', '3', '4', '5', '6', '7', '8', '9', '10', '11', '12'];
	var INTER_DAY_PRESETS = [];
	var DAY_OPTIONS = [];
	var HOUR_OPTIONS = [];
	var MIN_OPTIONS = [];
	var _initIdx;
	for (_initIdx = 1; _initIdx <= 30; _initIdx++) INTER_DAY_PRESETS.push(String(_initIdx));
	for (_initIdx = 1; _initIdx <= 31; _initIdx++) DAY_OPTIONS.push({value: String(_initIdx), label: String(_initIdx) + '日'});
	for (_initIdx = 0; _initIdx <= 23; _initIdx++) HOUR_OPTIONS.push({value: String(_initIdx), label: String(_initIdx) + '时'});
	for (_initIdx = 0; _initIdx <= 59; _initIdx++) MIN_OPTIONS.push({value: String(_initIdx), label: String(_initIdx) + '分'});

	/* Authoritative 3.6.10 18-item parity catalog for Issue #105 (#cron + #core). */
	var LEGACY_CONTROLS_18 = [
		{id: 'ss_reboot_check', route: 'cron', kind: 'select', label: '重启频率'},
		{id: 'ss_basic_week', route: 'cron', kind: 'select', label: '星期'},
		{id: 'ss_basic_day', route: 'cron', kind: 'select', label: '日期'},
		{id: 'ss_basic_inter_min', route: 'cron', kind: 'select', label: '间隔分钟数'},
		{id: 'ss_basic_inter_hour', route: 'cron', kind: 'select', label: '间隔小时数'},
		{id: 'ss_basic_inter_day', route: 'cron', kind: 'select', label: '间隔天数'},
		{id: 'ss_basic_inter_pre', route: 'cron', kind: 'select', label: '间隔单位'},
		{id: 'ss_basic_custom', route: 'cron', kind: 'text', label: '指定小时（逗号分隔）'},
		{id: 'ss_basic_time_hour', route: 'cron', kind: 'select', label: '小时'},
		{id: 'ss_basic_time_min', route: 'cron', kind: 'select', label: '分钟'},
		{id: 'set_cron(1)', route: 'cron', kind: 'action', label: '保存定时重启任务'},
		{id: 'ss_basic_mcore', route: 'core', kind: 'checkbox', label: 'ssr开启多核心支持'},
		{id: 'ss_basic_tfo', route: 'core', kind: 'checkbox', label: 'ss/v2ray/xray开启tcp fast open'},
		{id: 'ss_basic_shunt_hot_reload', route: 'core', kind: 'checkbox', label: 'Xray 热重载'},
		{id: 'ss_basic_nonetcheck', route: 'core', kind: 'checkbox', label: '插件开启时 - 跳过网络可用性检测'},
		{id: 'ss_basic_nochnipcheck', route: 'core', kind: 'checkbox', label: '插件开启时 - 跳过国内出口ip检测'},
		{id: 'ss_basic_nofrnipcheck', route: 'core', kind: 'checkbox', label: '插件开启时 - 跳过代理出口ip检测'},
		{id: 'ss_basic_noruncheck', route: 'core', kind: 'checkbox', label: '插件开启时 - 跳过程序启动检测'}
	];

	var PERF_META = {
		ss_basic_mcore: {
			field: 'ss_basic_mcore',
			label: 'SSR 开启多核心支持',
			protocols: '仅 ShadowsocksR (SSR)',
			platformLimit: 'HND / HND v8 等非 2.6 内核支持；arm 2.6 内核自动跳过。',
			restartScope: 'full_restart',
			effectTiming: '下次启动或完整重启后生效',
			defaultValue: '0'
		},
		ss_basic_tfo: {
			field: 'ss_basic_tfo',
			label: 'SS / V2Ray / Xray 开启全局 TCP Fast Open',
			protocols: 'Shadowsocks (SS) / VMess (V2Ray) / Xray 全局',
			platformLimit: '写入内核 tcp_fastopen=3 并下发到 SS/V2Ray/Xray 进程；与单节点/Hysteria2 协议自身 TFO 设置完全分开；arm 2.6 内核不适用。',
			restartScope: 'full_restart',
			effectTiming: '下次启动或完整重启后生效',
			defaultValue: '0'
		},
		ss_basic_xray_node_hot_switch: {
			field: 'ss_basic_xray_node_hot_switch',
			label: 'Xray 节点无重启热切',
			protocols: '非分流模式的 Xray 同核心节点，包含通过预检的前置链',
			platformLimit: '需本机 API、有效前置链与一致的 DNS、防火墙和监听配置。热切失败时须重新核对可用的回退范围。',
			restartScope: 'full_restart',
			effectTiming: '明确应用并重启后生效，缺省关闭。分流规则另用 Xray 热重载开关。',
			defaultValue: '0'
		},
		ss_basic_shunt_hot_reload: {
			field: 'ss_basic_shunt_hot_reload',
			label: 'Xray 热重载',
			protocols: '仅模式 7（Xray 分流模式）下的 Xray 规则变更',
			platformLimit: '使用独立 IPv6 入口（tproxy-in-v6 / 独立 IPv6 出口 node/reject/direct 或规则级 IPv6 node/reject）、IPv6 等待恢复、目标节点依赖外部辅助进程或 Xray API 未就绪时自动降级为完整重启。',
			restartScope: 'save_only',
			effectTiming: '仅保存偏好，控制后续分流规则修改的生效方式',
			defaultValue: '0'
		}
	};

	var STARTUP_SKIP_META = {
		ss_basic_nonetcheck: {
			field: 'ss_basic_nonetcheck',
			label: '跳过网络可用性检测',
			legacyTitle: '插件开启时 - 跳过网络可用性检测',
			scriptHook: 'ssconfig.sh::check_internet',
			lostEvidence: '失去启动前 WAN IPv4/IPv6 基础连通性（ICMP Ping 与 HTTP 204）及认证门户/断网拦截证据。',
			mandatoryBoundary: '不绕过路由模式（sw_mode=1）、JFFS 脚本前置、Fail-Closed 保护与提交回读。',
			defaultFreshClear: '1',
			defaultMissing: '0'
		},
		ss_basic_nochnipcheck: {
			field: 'ss_basic_nochnipcheck',
			label: '跳过国内出口 IP 检测',
			legacyTitle: '插件开启时 - 跳过国内出口ip检测',
			scriptHook: 'ssconfig.sh::check_chn_public_ip',
			lostEvidence: '失去启动日志中的国内公网出口 IP 与 WAN 口地址核对证据。',
			mandatoryBoundary: '不绕过 WAN 绕过规则写入、防火墙恢复与提交回读。',
			defaultFreshClear: '0',
			defaultMissing: '0'
		},
		ss_basic_nofrnipcheck: {
			field: 'ss_basic_nofrnipcheck',
			label: '跳过代理出口 IP 检测',
			legacyTitle: '插件开启时 - 跳过代理出口ip检测',
			scriptHook: 'ssconfig.sh::finish_start -> check_frn_public_ip',
			lostEvidence: '失去启动完成后的代理出口 IP 连通性与海外出口归属实测证据。',
			mandatoryBoundary: '不绕过代理进程就绪检查、DNS 监听验证与提交回读；跳过绝不记作通过。',
			defaultFreshClear: '0',
			defaultMissing: '0'
		},
		ss_basic_noruncheck: {
			field: 'ss_basic_noruncheck',
			label: '跳过程序启动检测',
			legacyTitle: '插件开启时 - 跳过程序启动检测',
			scriptHook: 'ss_base.sh::detect_running_status（非 force 调用）',
			lostEvidence: '失去非强制子进程的启动轮询证据，异常进程退出可能延迟暴露。',
			mandatoryBoundary: '无法绕过脚本中带 force 标记的强制检测（如 Xray 23456 端口 detect_running_status3 ... force）、Fail-Closed 保护与提交回读。',
			defaultFreshClear: '1',
			defaultMissing: '0'
		}
	};

	var INTERNAL_OPT_META = {
		ss_basic_fw_batch_restore: {
			key: 'ss_basic_fw_batch_restore',
			label: '防火墙规则批量恢复（iptables-restore --noflush）',
			component: 'iptables / ip6tables',
			description: '将多条防火墙规则合并为单次 restore 批处理；需宿主 iptables-restore 支持 --noflush。'
		},
		ss_basic_fp_reuse_dnsmasq: {
			key: 'ss_basic_fp_reuse_dnsmasq',
			label: 'dnsmasq 指纹复用',
			component: 'dnsmasq',
			description: '主配置与 hosts 指纹一致且 UDP 53 监听正常时跳过重启（仅 hosts 变化时 SIGHUP）。'
		},
		ss_basic_fp_reuse_chnroute: {
			key: 'ss_basic_fp_reuse_chnroute',
			label: 'chnroute / chnroute6 集合指纹复用',
			component: 'ipset chnroute/chnroute6',
			description: '规则文件与内核 ipset 成员数及成员签名一致时跳过重建。'
		},
		ss_basic_fp_reuse_xray: {
			key: 'ss_basic_fp_reuse_xray',
			label: 'Xray 进程指纹复用',
			component: 'xray',
			description: 'Xray 输入签名、进程身份与透明代理端口监听均一致时跳过重启主进程。'
		},
		ss_basic_fp_reuse_airport_dns: {
			key: 'ss_basic_fp_reuse_airport_dns',
			label: '机场 / 运行态 DNS 指纹复用',
			component: 'ChinaDNS-NG / SmartDNS',
			description: 'DNS 方案输入、规则文件签名与 TCP/UDP 监听一致时跳过重启 DNS 进程。'
		}
	};

	var REBUILD_REASON_LABELS = {
		wan_redial: 'WAN 重拨 / 出口 IP 或上游变化触发重建',
		config_changed: '配置或输入签名变化触发重建',
		process_failed: '目标进程缺失、重启或身份不一致触发重建',
		listener_unhealthy: '端口或 UDP/TCP 监听核验未通过触发重建',
		ipset_drift: '内核 ipset 集合缺失或成员漂移触发重建',
		capability_missing: '缺少 iptables-restore --noflush 或校验工具，回退逐条/完整重建',
		signature_missing: '无历史指纹记录（冷启或已清空），执行完整构建',
		force_restart: '存在强制重启标记或 Fail-Closed 保护回退，执行完整重建'
	};

	var PROTOCOL_LABELS = {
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

	/* Known IANA zones mapped to exact fixed offsets or POSIX DST transition rules. */
	var KNOWN_IANA_TZ = {
		'etc/utc': {posix: 'UTC0'},
		'etc/gmt': {posix: 'GMT0'},
		'asia/shanghai': {posix: 'CST-8'},
		'asia/hong_kong': {posix: 'HKT-8'},
		'asia/taipei': {posix: 'CST-8'},
		'asia/singapore': {posix: 'SGT-8'},
		'asia/tokyo': {posix: 'JST-9'},
		'asia/seoul': {posix: 'KST-9'},
		'america/new_york': {posix: 'EST5EDT,M3.2.0/2,M11.1.0/2'},
		'america/chicago': {posix: 'CST6CDT,M3.2.0/2,M11.1.0/2'},
		'america/denver': {posix: 'MST7MDT,M3.2.0/2,M11.1.0/2'},
		'america/los_angeles': {posix: 'PST8PDT,M3.2.0/2,M11.1.0/2'},
		'europe/london': {posix: 'GMT0BST,M3.5.0/1,M10.5.0/2'},
		'europe/berlin': {posix: 'CET-1CEST,M3.5.0/2,M10.5.0/3'},
		'europe/paris': {posix: 'CET-1CEST,M3.5.0/2,M10.5.0/3'},
		'australia/sydney': {posix: 'AEST-10AEDT,M10.1.0/2,M4.1.0/3'}
	};

	var BARE_US_POSIX_DST = {
		'EST5EDT': 'EST5EDT,M3.2.0/2,M11.1.0/2',
		'CST6CDT': 'CST6CDT,M3.2.0/2,M11.1.0/2',
		'MST7MDT': 'MST7MDT,M3.2.0/2,M11.1.0/2',
		'PST8PDT': 'PST8PDT,M3.2.0/2,M11.1.0/2'
	};

	var SENSITIVE_KEY_RE = /(^fss_node_\d+$|^ss_subprof_(?!ids$)|^ss_online_links$|^ss_base64_links$|^ss_basic_.*_json$|^ssconf_basic_.*_json_\d+$|^ss_basic_.*_pass$|^sslinks_login_password$|^sslinks_login_result$|ss_subscribe_profile_payload|password|passwd|passphrase|secret|token|cookie|authorization|auth_data|uuid|publickey|private[_-]?key|privateKey|privkey|shortid|psk|preshared|pre[_-]?shared[_-]?key|preSharedKey|fm_pass|fmpass|finalmask|api[_-]?key|apiKey|subscribe[_-]?url|sub[_-]?url|sub_bak_url|naive_user|naive_pass|anytls_pass|hy2_pass|hy2_obfs_pass|wg_secret_key|wg_preshared_key|wg_fm_pass|masque_pass|masque_warp_privkey|l3_finalmask_json|rss_protocol_param|trojan_uuid|xray_uuid|v2ray_uuid|v2ray_json|xray_json|tuic_json|input[_-]?handle|grant[_-]?id|credential|rawUri|raw_uri|rawUrl|raw_url|(^|[_.-])(pass|auth|private|privkey|link|links|pbk|sid|psk|pwd|pw)($|[_.-]))/i;
	var SAFE_DISPLAY_KEYS = [
		'cronExpression', 'cruLine', 'command', 'routerTimezone', 'nowFormatted', 'humanSchedule',
		'ss_reboot_check', 'ss_basic_week', 'ss_basic_day', 'ss_basic_inter_min',
		'ss_basic_inter_hour', 'ss_basic_inter_day', 'ss_basic_inter_pre', 'ss_basic_custom',
		'ss_basic_time_hour', 'ss_basic_time_min', 'ss_basic_mcore', 'ss_basic_tfo',
		'ss_basic_shunt_hot_reload', 'ss_basic_xray_node_hot_switch', 'ss_basic_nonetcheck', 'ss_basic_nochnipcheck',
		'ss_basic_nofrnipcheck', 'ss_basic_noruncheck', 'ss_basic_fw_batch_restore',
		'ss_basic_fp_reuse_dnsmasq', 'ss_basic_fp_reuse_chnroute', 'ss_basic_fp_reuse_xray',
		'ss_basic_fp_reuse_airport_dns', 'ss_basic_status_mode', 'ss_basic_hy2_tfo_switch',
		'recoveryLink', 'checksLink', 'targetHash', 'returnHash', 'hash', 'field', 'scope',
		'requestId', 'taskId', 'code', 'status', 'state', 'rebuildReason', 'downgradeReason',
		'nextRunConfidence', 'lifecycle'
	];
	var AUTH_HEADER_RE = /\b(Authorization\s*[:=]\s*)(?:Bearer|Basic|Token|Digest)\s+[^\s"',;]+/gi;
	var BEARER_BARE_RE = /\b(Bearer|Basic|Token)\s+[^\s,;"'<>}]+/gi;
	var SHARE_URI_RE = /\b(?:ss|ssr|vmess|vless|trojan|naive\+https|naive\+quic|tuic|hysteria2|hy2|anytls|wg|wireguard|masque):\/\/[^\s"'<>]+/gi;
	var CRED_HTTP_RE = /\b(https?:\/\/)([^@\s/]+)@/gi;
	var HTTP_URI_RE = /\bhttps?:\/\/[^\s"'<>]+/gi;
	var MASKED_HTTP_URI_RE = /^https?:\/\/[^/\s:?#@]+(?::\d+)?\/\[redacted\]$/i;
	var QUERY_SECRET_RE = /([?&](?:token|access_token|auth|key|api[_-]?key|apiKey|private[_-]?key|privateKey|privkey|pass|password|passwd|secret|sig|signature|uuid|pwd|sub|obfs-password|pbk|sid|psk|fmpass|fm_pass|pre[_-]?shared[_-]?key|preSharedKey)=)([^&#\s"'<>]+)/gi;
	var INLINE_SECRET_RE = /(["']?(?:password|passwd|pass|hy2_pass|hy2_obfs_pass|naive_pass|anytls_pass|wg_secret_key|wg_preshared_key|wg_fm_pass|masque_pass|masque_warp_privkey|l3_finalmask_json|secret|token|auth_data|uuid|xray_uuid|v2ray_uuid|trojan_uuid|authorization|auth|cookie|publicKey|publickey|shortId|shortid|private[_-]?key|privateKey|privkey|api[_-]?key|apiKey|pbk|sid|psk|fmpass|fm_pass|pre[_-]?shared[_-]?key|preSharedKey|pwd|pw|subscribe_url|sub_bak_url|rawUrl|raw_url)["']?\s*[:=]\s*)("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^,&;\s}"']+)/gi;
	var UUID_RE = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi;

	var hasOwn = Object.prototype.hasOwnProperty;
	var mountSeq = 0;
	var rebootReqSeq = 0;
	var scheduleReqSeq = 0;

	/* ---------------- Pure ES5 Helpers ---------------- */

	function own(o, k) { return o !== null && o !== undefined && hasOwn.call(o, k); }
	function isObj(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }
	function nstr(v) { return (v === null || v === undefined) ? '' : String(v); }
	function trimStr(v) { return nstr(v).replace(/^\s+|\s+$/g, ''); }
	function inArr(arr, v) { return Array.isArray(arr) && arr.indexOf(v) !== -1; }

	function deepClone(v) {
		if (Array.isArray(v)) {
			var a = [];
			for (var i = 0; i < v.length; i++) a.push(deepClone(v[i]));
			return a;
		}
		if (isObj(v)) {
			var o = {};
			var ks = Object.keys(v);
			for (var j = 0; j < ks.length; j++) o[ks[j]] = deepClone(v[ks[j]]);
			return o;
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

	function pad2(n) {
		var s = String(n);
		return s.length < 2 ? ('0' + s) : s;
	}

	function filterNavParams(params) {
		var out = {};
		if (!isObj(params)) return out;
		for (var i = 0; i < NAV_ALLOWED_KEYS.length; i++) {
			var k = NAV_ALLOWED_KEYS[i];
			if (own(params, k) && params[k] !== null && params[k] !== undefined && String(params[k]) !== '') {
				out[k] = String(params[k]);
			}
		}
		return out;
	}

	function detectStorageSchema(kv) {
		if (!isObj(kv)) return 1;
		if (String(kv.fss_data_schema || '') === '2') return 2;
		var ks = Object.keys(kv);
		for (var i = 0; i < ks.length; i++) {
			if (/^fss_node_\d+$/.test(ks[i]) || ks[i] === 'fss_node_order') return 2;
		}
		return 1;
	}

	/* ---------------- Base64 UTF-8 (Pure ES5) ---------------- */

	function utf8ToBytes(str) {
		var s = nstr(str);
		var bytes = [];
		for (var i = 0; i < s.length; i++) {
			var cp = s.charCodeAt(i);
			if (cp >= 0xD800 && cp <= 0xDBFF && i + 1 < s.length) {
				var lo = s.charCodeAt(i + 1);
				if (lo >= 0xDC00 && lo <= 0xDFFF) {
					cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
					i += 1;
				}
			}
			if (cp < 0x80) bytes.push(cp);
			else if (cp < 0x800) bytes.push(0xC0 | (cp >> 6), 0x80 | (cp & 0x3F));
			else if (cp < 0x10000) bytes.push(0xE0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3F), 0x80 | (cp & 0x3F));
			else bytes.push(0xF0 | (cp >> 18), 0x80 | ((cp >> 12) & 0x3F), 0x80 | ((cp >> 6) & 0x3F), 0x80 | (cp & 0x3F));
		}
		return bytes;
	}

	function bytesToUtf8(bytes) {
		var out = '', i = 0;
		while (i < bytes.length) {
			var b0 = bytes[i++];
			if (b0 < 0x80) {
				out += String.fromCharCode(b0);
			} else if ((b0 & 0xE0) === 0xC0 && i < bytes.length && (bytes[i] & 0xC0) === 0x80) {
				out += String.fromCharCode(((b0 & 0x1F) << 6) | (bytes[i++] & 0x3F));
			} else if ((b0 & 0xF0) === 0xE0 && i + 1 < bytes.length && (bytes[i] & 0xC0) === 0x80 && (bytes[i + 1] & 0xC0) === 0x80) {
				var c1 = bytes[i++], c2 = bytes[i++];
				out += String.fromCharCode(((b0 & 0x0F) << 12) | ((c1 & 0x3F) << 6) | (c2 & 0x3F));
			} else if ((b0 & 0xF8) === 0xF0 && i + 2 < bytes.length && (bytes[i] & 0xC0) === 0x80 && (bytes[i + 1] & 0xC0) === 0x80 && (bytes[i + 2] & 0xC0) === 0x80) {
				var d1 = bytes[i++], d2 = bytes[i++], d3 = bytes[i++];
				var cp4 = (((b0 & 0x07) << 18) | ((d1 & 0x3F) << 12) | ((d2 & 0x3F) << 6) | (d3 & 0x3F)) - 0x10000;
				out += String.fromCharCode(0xD800 + (cp4 >> 10), 0xDC00 + (cp4 & 0x3FF));
			} else {
				out += String.fromCharCode(b0);
			}
		}
		return out;
	}

	function decodeBase64Utf8Once(raw) {
		if (typeof raw !== 'string') return null;
		var cleaned = raw.replace(/\s+/g, '');
		if (!cleaned || (cleaned.length % 4) === 1 || !/^[A-Za-z0-9+/=_-]+$/.test(cleaned)) return null;
		var std = cleaned.replace(/-/g, '+').replace(/_/g, '/');
		while ((std.length % 4) !== 0) std += '=';
		if (typeof Buffer === 'function' && typeof Buffer.from === 'function') {
			try { return Buffer.from(std, 'base64').toString('utf8'); } catch (e1) { return null; }
		}
		var chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
		var bytes = [], buf = 0, bits = 0, i;
		for (i = 0; i < std.length; i++) {
			var c = std.charAt(i);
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
		return bytesToUtf8(bytes);
	}

	function encodeBase64Utf8(str) {
		var s = nstr(str);
		if (!s) return '';
		if (typeof Buffer === 'function' && typeof Buffer.from === 'function') {
			return Buffer.from(s, 'utf8').toString('base64');
		}
		var bytes = utf8ToBytes(s);
		var chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
		var out = '', i;
		for (i = 0; i < bytes.length; i += 3) {
			var b0 = bytes[i];
			var has1 = i + 1 < bytes.length;
			var has2 = i + 2 < bytes.length;
			var b1 = has1 ? bytes[i + 1] : 0;
			var b2 = has2 ? bytes[i + 2] : 0;
			var trip = (b0 << 16) | (b1 << 8) | b2;
			out += chars.charAt((trip >> 18) & 63);
			out += chars.charAt((trip >> 12) & 63);
			out += has1 ? chars.charAt((trip >> 6) & 63) : '=';
			out += has2 ? chars.charAt(trip & 63) : '=';
		}
		return out;
	}

	function decodeCustomHoursField(raw) {
		var s = nstr(raw);
		if (!s) return '';
		if (/^[0-9,]+$/.test(s)) return s;
		var dec = decodeBase64Utf8Once(s);
		if (dec !== null && dec.length > 0 && /^[\x20-\x7e]+$/.test(dec)) {
			var stripped = s.replace(/\s+/g, '');
			var reEnc = encodeBase64Utf8(dec);
			if (stripped === reEnc || stripped.replace(/=+$/, '') === reEnc.replace(/=+$/, '')) {
				return dec;
			}
		}
		return s;
	}

	function encodeCustomHoursField(raw) {
		var s = nstr(raw);
		if (!s) return '';
		return encodeBase64Utf8(s);
	}

	/* Redact plaintext BEFORE Base64-encoding so secrets can NEVER leak inside Base64 output! */
	function encodeSafeCustomForPublicKv(rawCustom, secrets) {
		var plain = nstr(rawCustom);
		if (!plain) return '';
		var safe = redactText(plain, secrets);
		if (safe !== plain || safe.indexOf('[redacted') !== -1) {
			return '[redacted]';
		}
		return encodeCustomHoursField(safe);
	}

	function parseJsonOrBase64Array(raw) {
		if (Array.isArray(raw)) return raw;
		if (typeof raw !== 'string') return [];
		var t = trimStr(raw);
		if (!t) return [];
		if (t.charAt(0) === '[') {
			try {
				var p1 = JSON.parse(t);
				if (Array.isArray(p1)) return p1;
			} catch (e1) {}
		}
		var dec = decodeBase64Utf8Once(t);
		if (dec && trimStr(dec).charAt(0) === '[') {
			try {
				var p2 = JSON.parse(trimStr(dec));
				if (Array.isArray(p2)) return p2;
			} catch (e2) {}
		}
		return [];
	}

	/* ---------------- Secret Collection & Recursive Redaction ---------------- */

	function addSecretToken(list, seen, val) {
		if (typeof val !== 'string') return;
		var s = trimStr(val);
		if (!s || s.length < 3 || own(seen, s)) return;
		seen[s] = true;
		list.push(s);
	}

	function collectSecretsFromKv(kv, extra) {
		var list = [], seen = {};
		var i, k, v;
		if (Array.isArray(extra)) {
			for (i = 0; i < extra.length; i++) addSecretToken(list, seen, extra[i]);
		}
		if (!isObj(kv)) return list;
		var ks = Object.keys(kv);
		for (i = 0; i < ks.length; i++) {
			k = ks[i];
			v = kv[k];
			if (typeof v !== 'string' || !v) continue;
			if (inArr(SAFE_DISPLAY_KEYS, k)) continue;
			if (SENSITIVE_KEY_RE.test(k)) {
				addSecretToken(list, seen, v);
				var dec = decodeBase64Utf8Once(v);
				if (dec && dec.length >= 3 && /^[\x09\x0a\x0d\x20-\x7e]+$/.test(dec)) {
					addSecretToken(list, seen, dec);
					if (dec.charAt(0) === '{') {
						try {
							var parsed = JSON.parse(dec);
							if (isObj(parsed)) {
								var pks = Object.keys(parsed);
								for (var j = 0; j < pks.length; j++) {
									if (SENSITIVE_KEY_RE.test(pks[j]) && typeof parsed[pks[j]] === 'string') {
										addSecretToken(list, seen, parsed[pks[j]]);
									}
								}
							}
						} catch (eJson) {}
					}
				}
			}
		}
		return list;
	}

	function redactText(text, secrets) {
		var s = nstr(text);
		if (!s) return '';
		if (Array.isArray(secrets) && secrets.length) {
			var sorted = secrets.slice().sort(function(a, b) { return nstr(b).length - nstr(a).length; });
			for (var i = 0; i < sorted.length; i++) {
				var sec = nstr(sorted[i]);
				if (sec.length >= 3 && s.indexOf(sec) !== -1) {
					s = s.split(sec).join('[redacted]');
				}
			}
		}
		s = s.replace(AUTH_HEADER_RE, '$1[redacted]');
		s = s.replace(BEARER_BARE_RE, '$1 [redacted]');
		s = s.replace(SHARE_URI_RE, function(m) {
			var idx = m.indexOf('://');
			return m.slice(0, idx + 3) + '[redacted]';
		});
		s = s.replace(CRED_HTTP_RE, '$1[redacted]@');
		s = s.replace(HTTP_URI_RE, function(m) {
			if (MASKED_HTTP_URI_RE.test(m)) return m;
			var hm = /^(https?):\/\/(?:[^@\s/]+@)?([^/\s:?#]+)(?::(\d+))?/i.exec(m);
			if (!hm) return '[redacted-url]';
			return hm[1].toLowerCase() + '://' + hm[2] + (hm[3] ? (':' + hm[3]) : '') + '/[redacted]';
		});
		s = s.replace(QUERY_SECRET_RE, '$1[redacted]');
		s = s.replace(INLINE_SECRET_RE, '$1[redacted]');
		s = s.replace(UUID_RE, '[redacted-uuid]');
		return s;
	}

	function redactTree(val, secrets, keyHint) {
		if (typeof val === 'string') {
			if (keyHint && !inArr(SAFE_DISPLAY_KEYS, keyHint) && SENSITIVE_KEY_RE.test(keyHint)) {
				return val ? '[redacted]' : '';
			}
			return redactText(val, secrets);
		}
		if (Array.isArray(val)) {
			var arr = [];
			for (var i = 0; i < val.length; i++) arr.push(redactTree(val[i], secrets, keyHint));
			return arr;
		}
		if (isObj(val)) {
			var out = {};
			var ks = Object.keys(val);
			for (var j = 0; j < ks.length; j++) {
				var k = ks[j];
				var v = val[k];
				if (!inArr(SAFE_DISPLAY_KEYS, k) && SENSITIVE_KEY_RE.test(k)) {
					if (typeof v === 'string') out[k] = v ? '[redacted]' : '';
					else if (v === null || v === undefined || typeof v === 'boolean' || typeof v === 'number') out[k] = v;
					else out[k] = '[redacted]';
				} else {
					out[k] = redactTree(v, secrets, k);
				}
			}
			return out;
		}
		return val;
	}

	/* ---------------- Router Timezone, POSIX DST Rules & Calendar Stepping ---------------- */

	function formatOffsetLabel(offsetMinutes) {
		var sign = offsetMinutes >= 0 ? '+' : '-';
		var abs = Math.abs(offsetMinutes);
		var hh = Math.floor(abs / 60);
		var mm = abs % 60;
		return 'UTC' + sign + pad2(hh) + ':' + pad2(mm);
	}

	function daysInMonth(year, month1) {
		return new Date(Date.UTC(year, month1, 0)).getUTCDate();
	}

	function parsePosixMDate(raw) {
		var m = /^M(\d{1,2})\.([1-5])\.([0-6])(?:\/(\d{1,2})(?::(\d{2}))?)?$/.exec(trimStr(raw));
		if (!m) return null;
		var month = parseInt(m[1], 10);
		var week = parseInt(m[2], 10);
		var dow = parseInt(m[3], 10);
		var hour = m[4] !== undefined ? parseInt(m[4], 10) : 2;
		var minute = m[5] !== undefined ? parseInt(m[5], 10) : 0;
		if (month < 1 || month > 12 || hour < 0 || hour > 23 || minute < 0 || minute > 59) return null;
		return {month: month, week: week, dow: dow, hour: hour, minute: minute};
	}

	function parsePosixOffsetMinutes(signStr, hrStr, minStr) {
		var h = parseInt(hrStr, 10);
		var m = minStr ? parseInt(minStr, 10) : 0;
		if (!isFinite(h) || !isFinite(m) || h > 14 || m >= 60) return null;
		/* POSIX TZ sign is inverted: '-' is East of UTC (+), '+' or empty is West (-). */
		var sign = signStr === '-' ? 1 : -1;
		var mins = sign * (h * 60 + m);
		return mins === 0 ? 0 : mins;
	}

	function parsePosixTzString(posixStr, displayPrefix, sourceTag) {
		var s = trimStr(posixStr);
		if (own(BARE_US_POSIX_DST, s)) {
			s = BARE_US_POSIX_DST[s];
		}
		var m = /^([A-Za-z]{2,6})([+-]?)(\d{1,2})(?::(\d{2}))?(?:([A-Za-z]{2,6})(?:([+-]?)(\d{1,2})(?::(\d{2}))?)?(?:,([^,]+),([^,]+))?)?$/.exec(s);
		if (!m) return null;
		var stdOffset = parsePosixOffsetMinutes(m[2], m[3], m[4]);
		if (stdOffset === null) return null;
		var dstName = m[5] || '';
		if (!dstName) {
			var fixedLabel = displayPrefix ? (displayPrefix + ' (' + formatOffsetLabel(stdOffset) + ')') : (s + ' (' + formatOffsetLabel(stdOffset) + ')');
			return {
				label: fixedLabel,
				offsetMinutes: stdOffset,
				stdOffset: stdOffset,
				dstOffset: stdOffset,
				dstObserved: false,
				dstRule: null,
				tzKnown: true,
				nextRunConfidence: 'exact',
				source: sourceTag || 'router_posix'
			};
		}
		var dstOffset = m[7] !== undefined ? parsePosixOffsetMinutes(m[6], m[7], m[8]) : (stdOffset + 60);
		if (dstOffset === null) return null;
		if (!m[9] || !m[10]) {
			/* DST zone without explicit transition dates: refuse to fabricate fixed offset! */
			return null;
		}
		var startRule = parsePosixMDate(m[9]);
		var endRule = parsePosixMDate(m[10]);
		if (!startRule || !endRule) return null;
		var dstLabel = (displayPrefix || s) + ' (' + formatOffsetLabel(stdOffset) + '/' + formatOffsetLabel(dstOffset) + ' DST)';
		return {
			label: dstLabel,
			offsetMinutes: stdOffset,
			stdOffset: stdOffset,
			dstOffset: dstOffset,
			dstObserved: true,
			dstRule: {start: startRule, end: endRule},
			tzKnown: true,
			nextRunConfidence: 'exact',
			source: sourceTag || 'router_posix_dst'
		};
	}

	function parseRouterTimezone(tzSpec, secrets) {
		var sec = Array.isArray(secrets) ? secrets : [];
		if (isObj(tzSpec)) {
			if (typeof tzSpec.offsetMinutes === 'number' && isFinite(tzSpec.offsetMinutes)) {
				var off = Math.round(tzSpec.offsetMinutes);
				var objLbl = trimStr(tzSpec.label || tzSpec.tz || formatOffsetLabel(off));
				return redactTree({
					label: objLbl || formatOffsetLabel(off),
					offsetMinutes: off,
					stdOffset: off,
					dstOffset: off,
					dstObserved: false,
					dstRule: null,
					tzKnown: true,
					nextRunConfidence: 'exact',
					source: trimStr(tzSpec.source || 'router')
				}, sec);
			}
			if (tzSpec.tz || tzSpec.label) {
				return parseRouterTimezone(nstr(tzSpec.tz || tzSpec.label), sec);
			}
		}
		if (typeof tzSpec === 'number' && isFinite(tzSpec)) {
			var numOff = Math.round(tzSpec);
			return redactTree({
				label: formatOffsetLabel(numOff),
				offsetMinutes: numOff,
				stdOffset: numOff,
				dstOffset: numOff,
				dstObserved: false,
				dstRule: null,
				tzKnown: true,
				nextRunConfidence: 'exact',
				source: 'router'
			}, sec);
		}
		var raw = trimStr(tzSpec);
		if (!raw) {
			return {
				label: 'CST-8 (UTC+08:00)',
				offsetMinutes: 480,
				stdOffset: 480,
				dstOffset: 480,
				dstObserved: false,
				dstRule: null,
				tzKnown: true,
				nextRunConfidence: 'exact',
				source: 'router_default'
			};
		}
		var low = raw.toLowerCase();
		if (low === 'utc' || low === 'gmt' || low === 'z' || low === 'utc0' || low === 'gmt0') {
			return {
				label: 'UTC+00:00',
				offsetMinutes: 0,
				stdOffset: 0,
				dstOffset: 0,
				dstObserved: false,
				dstRule: null,
				tzKnown: true,
				nextRunConfidence: 'exact',
				source: 'router'
			};
		}
		if (own(KNOWN_IANA_TZ, low)) {
			var ianaParsed = parsePosixTzString(KNOWN_IANA_TZ[low].posix, raw, 'router_iana');
			if (ianaParsed) return redactTree(ianaParsed, sec);
		}
		/* Human offset: UTC+08:00, UTC-05:30, GMT+8, GMT-8, +08:00, -04:00 */
		var hm = /^(?:UTC|GMT)?\s*([+-])(\d{1,2})(?::?(\d{2}))?$/i.exec(raw);
		if (hm) {
			var sign = hm[1] === '-' ? -1 : 1;
			var h = parseInt(hm[2], 10);
			var m = hm[3] ? parseInt(hm[3], 10) : 0;
			if (h <= 14 && m < 60) {
				var mins = sign * (h * 60 + m);
				return redactTree({
					label: formatOffsetLabel(mins),
					offsetMinutes: mins,
					stdOffset: mins,
					dstOffset: mins,
					dstObserved: false,
					dstRule: null,
					tzKnown: true,
					nextRunConfidence: 'exact',
					source: 'router'
				}, sec);
			}
		}
		var posixParsed = parsePosixTzString(raw, null, 'router_posix');
		if (posixParsed) return redactTree(posixParsed, sec);

		/* Unlisted / unknown timezone: NEVER fabricate UTC+08:00! */
		return redactTree({
			label: raw + '（未知时区）',
			offsetMinutes: null,
			stdOffset: null,
			dstOffset: null,
			dstObserved: false,
			dstRule: null,
			tzKnown: false,
			nextRunConfidence: 'unconfirmed',
			source: 'unknown_unconfirmed'
		}, sec);
	}

	function posixRuleToUtcMs(year, rule, baseOffsetMinutes) {
		var dim = daysInMonth(year, rule.month);
		var day;
		if (rule.week === 5) {
			var lastDow = new Date(Date.UTC(year, rule.month - 1, dim)).getUTCDay();
			var diffBack = (lastDow - rule.dow + 7) % 7;
			day = dim - diffBack;
		} else {
			var firstDow = new Date(Date.UTC(year, rule.month - 1, 1)).getUTCDay();
			var diffFwd = (rule.dow - firstDow + 7) % 7;
			day = 1 + diffFwd + (rule.week - 1) * 7;
			if (day > dim) day -= 7;
		}
		return Date.UTC(year, rule.month - 1, day, rule.hour, rule.minute, 0) - baseOffsetMinutes * 60000;
	}

	function getOffsetMinutesAtUtc(tz, utcMs) {
		if (!tz || !tz.tzKnown) return null;
		if (!tz.dstRule) return tz.offsetMinutes;
		var y = new Date(utcMs + tz.stdOffset * 60000).getUTCFullYear();
		var startUtc = posixRuleToUtcMs(y, tz.dstRule.start, tz.stdOffset);
		var endUtc = posixRuleToUtcMs(y, tz.dstRule.end, tz.dstOffset);
		var isDst = startUtc < endUtc
			? (utcMs >= startUtc && utcMs < endUtc)
			: (utcMs >= startUtc || utcMs < endUtc);
		return isDst ? tz.dstOffset : tz.stdOffset;
	}

	function resolveWallTimeToUtc(tz, y, m, d, hr, mn, afterUtcMs) {
		var wallAsUtc = Date.UTC(y, m - 1, d, hr, mn, 0);
		if (!tz.dstRule) {
			return {
				exists: true,
				gap: false,
				utcMs: wallAsUtc - tz.offsetMinutes * 60000,
				offsetMinutes: tz.offsetMinutes,
				isDst: false
			};
		}
		var utcDst = wallAsUtc - tz.dstOffset * 60000;
		var utcStd = wallAsUtc - tz.stdOffset * 60000;
		var okDst = getOffsetMinutesAtUtc(tz, utcDst) === tz.dstOffset;
		var okStd = getOffsetMinutesAtUtc(tz, utcStd) === tz.stdOffset;
		if (!okDst && !okStd) {
			return {exists: false, gap: true, utcMs: null, offsetMinutes: null, isDst: false};
		}
		if (okDst && okStd) {
			/* Fall-back ambiguous hour: pick earliest valid occurrence strictly after afterUtcMs. */
			var first = utcDst < utcStd ? {utcMs: utcDst, offsetMinutes: tz.dstOffset, isDst: true} : {utcMs: utcStd, offsetMinutes: tz.stdOffset, isDst: false};
			var second = utcDst < utcStd ? {utcMs: utcStd, offsetMinutes: tz.stdOffset, isDst: false} : {utcMs: utcDst, offsetMinutes: tz.dstOffset, isDst: true};
			if (typeof afterUtcMs !== 'number' || first.utcMs > afterUtcMs) {
				return {exists: true, gap: false, utcMs: first.utcMs, offsetMinutes: first.offsetMinutes, isDst: first.isDst};
			}
			return {exists: true, gap: false, utcMs: second.utcMs, offsetMinutes: second.offsetMinutes, isDst: second.isDst};
		}
		if (okDst) {
			return {exists: true, gap: false, utcMs: utcDst, offsetMinutes: tz.dstOffset, isDst: true};
		}
		return {exists: true, gap: false, utcMs: utcStd, offsetMinutes: tz.stdOffset, isDst: false};
	}

	/* ---------------- Shared Cron Mode Descriptor Table (6 Modes x 3 Units) ---------------- */

	function isCronIntInRange(raw, min, max) {
		var s = nstr(raw);
		if (!s || !/^[0-9]+$/.test(s)) return false;
		var n = parseInt(s, 10);
		return isFinite(n) && n >= min && n <= max;
	}

	function validateCustomHours(raw) {
		var s = nstr(raw);
		if (!trimStr(s)) {
			return {
				ok: false,
				code: 'EMPTY_CUSTOM_HOURS',
				field: 'ss_basic_custom',
				message: '自定义小时不能为空，请填写逗号分隔的 0–23 整数（如 8,10,15）。',
				hours: []
			};
		}
		if (/[^0-9,]/.test(s) || s.charAt(0) === ',' || s.charAt(s.length - 1) === ',' || s.indexOf(',,') !== -1) {
			return {
				ok: false,
				code: 'INVALID_CUSTOM_FORMAT',
				field: 'ss_basic_custom',
				message: '自定义小时仅允许逗号分隔的 0–23 纯数字（拒绝空格、分号、星号、空项或命令字符）。',
				hours: []
			};
		}
		var parts = s.split(',');
		var hours = [];
		var seen = {};
		for (var i = 0; i < parts.length; i++) {
			var tok = parts[i];
			if (!isCronIntInRange(tok, 0, 23)) {
				return {
					ok: false,
					code: 'INVALID_CUSTOM_HOUR',
					field: 'ss_basic_custom',
					message: '自定义小时包含超出 0–23 的非法值：' + tok + '。',
					hours: []
				};
			}
			var num = parseInt(tok, 10);
			if (own(seen, String(num))) {
				return {
					ok: false,
					code: 'DUPLICATE_CUSTOM_HOUR',
					field: 'ss_basic_custom',
					message: '自定义小时存在重复项：' + String(num) + ' 时，请去重后再保存。',
					hours: []
				};
			}
			seen[String(num)] = true;
			hours.push(num);
		}
		hours.sort(function(a, b) { return a - b; });
		return {ok: true, code: null, field: 'ss_basic_custom', message: '', hours: hours, raw: s};
	}

	function validateHourMin(schedule, addErr) {
		if (!isCronIntInRange(schedule.ss_basic_time_hour, 0, 23)) {
			addErr('ss_basic_time_hour', 'INVALID_HOUR', '小时必须为 0–23 的整数。');
		}
		if (!isCronIntInRange(schedule.ss_basic_time_min, 0, 59)) {
			addErr('ss_basic_time_min', 'INVALID_MINUTE', '分钟必须为 0–59 的整数（不支持 60 分或非数字字符）。');
		}
	}

	var CRON_MODE_SPECS = {
		'0': {
			enabled: false,
			visibleFields: ['ss_reboot_check'],
			validate: function() {},
			buildExpression: function() {
				return {expression: null, human: '关闭（不创建定时重启任务，0 条重启计划）'};
			},
			buildMatcher: function() { return null; }
		},
		'1': {
			enabled: true,
			visibleFields: ['ss_reboot_check', 'ss_basic_time_hour', 'ss_basic_time_min'],
			validate: function(sc, addErr) { validateHourMin(sc, addErr); },
			buildExpression: function(sc) {
				var minS = nstr(sc.ss_basic_time_min), hrS = nstr(sc.ss_basic_time_hour);
				return {
					expression: minS + ' ' + hrS + ' * * *',
					human: '每天 ' + pad2(parseInt(hrS, 10)) + ':' + pad2(parseInt(minS, 10)) + ' 重启插件'
				};
			},
			buildMatcher: function(sc) {
				var hrVal = parseInt(nstr(sc.ss_basic_time_hour), 10);
				var minVal = parseInt(nstr(sc.ss_basic_time_min), 10);
				return {
					matchDay: function() { return true; },
					matchHour: function(h) { return h === hrVal; },
					matchMinute: function(m) { return m === minVal; },
					targetDayOfMonth: null
				};
			}
		},
		'2': {
			enabled: true,
			visibleFields: ['ss_reboot_check', 'ss_basic_week', 'ss_basic_time_hour', 'ss_basic_time_min'],
			validate: function(sc, addErr) {
				validateHourMin(sc, addErr);
				if (!isCronIntInRange(sc.ss_basic_week, 0, 7)) {
					addErr('ss_basic_week', 'INVALID_WEEK', '星期必须为 1–7（或历史周日值 0）。');
				}
			},
			buildExpression: function(sc) {
				var minS = nstr(sc.ss_basic_time_min), hrS = nstr(sc.ss_basic_time_hour), wkS = nstr(sc.ss_basic_week);
				return {
					expression: minS + ' ' + hrS + ' * * ' + wkS,
					human: '每周' + (WEEK_LABELS[wkS] || wkS) + ' ' + pad2(parseInt(hrS, 10)) + ':' + pad2(parseInt(minS, 10)) + ' 重启插件'
				};
			},
			buildMatcher: function(sc) {
				var wkVal = parseInt(nstr(sc.ss_basic_week), 10) % 7;
				var hrVal = parseInt(nstr(sc.ss_basic_time_hour), 10);
				var minVal = parseInt(nstr(sc.ss_basic_time_min), 10);
				return {
					matchDay: function(day, dow) { return dow === wkVal; },
					matchHour: function(h) { return h === hrVal; },
					matchMinute: function(m) { return m === minVal; },
					targetDayOfMonth: null
				};
			}
		},
		'3': {
			enabled: true,
			visibleFields: ['ss_reboot_check', 'ss_basic_day', 'ss_basic_time_hour', 'ss_basic_time_min'],
			validate: function(sc, addErr, calendarNotes) {
				validateHourMin(sc, addErr);
				if (!isCronIntInRange(sc.ss_basic_day, 1, 31)) {
					addErr('ss_basic_day', 'INVALID_DAY', '日期必须为 1–31 的整数。');
				} else {
					var dNum = parseInt(nstr(sc.ss_basic_day), 10);
					if (dNum >= 29) {
						calendarNotes.push('每月 ' + dNum + ' 日按路由器日历执行：不含 ' + dNum + ' 日的短月（如 2 月' + (dNum === 31 ? '/4/6/9/11 月' : '') + '）将跳过执行，不会提前改到月末最后一天。');
					}
				}
			},
			buildExpression: function(sc) {
				var minS = nstr(sc.ss_basic_time_min), hrS = nstr(sc.ss_basic_time_hour), dayS = nstr(sc.ss_basic_day);
				return {
					expression: minS + ' ' + hrS + ' ' + dayS + ' * *',
					human: '每月 ' + dayS + ' 日 ' + pad2(parseInt(hrS, 10)) + ':' + pad2(parseInt(minS, 10)) + ' 重启插件'
				};
			},
			buildMatcher: function(sc) {
				var dayVal = parseInt(nstr(sc.ss_basic_day), 10);
				var hrVal = parseInt(nstr(sc.ss_basic_time_hour), 10);
				var minVal = parseInt(nstr(sc.ss_basic_time_min), 10);
				return {
					matchDay: function(day) { return day === dayVal; },
					matchHour: function(h) { return h === hrVal; },
					matchMinute: function(m) { return m === minVal; },
					targetDayOfMonth: dayVal
				};
			}
		},
		'4:1': {
			enabled: true,
			visibleFields: ['ss_reboot_check', 'ss_basic_inter_pre', 'ss_basic_inter_min'],
			validate: function(sc, addErr, calendarNotes) {
				if (!isCronIntInRange(sc.ss_basic_inter_min, 1, 59)) {
					addErr('ss_basic_inter_min', 'INVALID_INTERVAL_MIN', '间隔分钟必须为 1–59 的整数。');
				} else {
					var imNum = parseInt(nstr(sc.ss_basic_inter_min), 10);
					if (60 % imNum !== 0) {
						calendarNotes.push('每隔 ' + imNum + ' 分钟使用 */' + imNum + '，每小时整点（:00）重新对齐，跨小时边界不保证固定相隔 ' + imNum + ' 分钟。');
					}
				}
			},
			buildExpression: function(sc) {
				var imS = nstr(sc.ss_basic_inter_min);
				return {
					expression: '*/' + imS + ' * * * *',
					human: '每隔 ' + imS + ' 分钟重启插件（按小时整点对齐）'
				};
			},
			buildMatcher: function(sc) {
				var imVal = parseInt(nstr(sc.ss_basic_inter_min), 10);
				return {
					matchDay: function() { return true; },
					matchHour: function() { return true; },
					matchMinute: function(m) { return (m % imVal) === 0; },
					targetDayOfMonth: null
				};
			}
		},
		'4:2': {
			enabled: true,
			visibleFields: ['ss_reboot_check', 'ss_basic_inter_pre', 'ss_basic_inter_hour'],
			validate: function(sc, addErr, calendarNotes) {
				if (!isCronIntInRange(sc.ss_basic_inter_hour, 1, 23)) {
					addErr('ss_basic_inter_hour', 'INVALID_INTERVAL_HOUR', '间隔小时必须为 1–23 的整数（标准选项 1–12）。');
				} else {
					var ihNum = parseInt(nstr(sc.ss_basic_inter_hour), 10);
					calendarNotes.push('每隔 ' + ihNum + ' 小时按整点执行（0 */' + ihNum + ' * * *），每日 00:00 重新对齐' + (24 % ihNum !== 0 ? '，跨日间隔会短于 ' + ihNum + ' 小时' : '') + '。');
				}
			},
			buildExpression: function(sc) {
				var ihS = nstr(sc.ss_basic_inter_hour);
				return {
					expression: '0 */' + ihS + ' * * *',
					human: '每隔 ' + ihS + ' 小时整点重启插件（按每日 00:00 对齐）'
				};
			},
			buildMatcher: function(sc) {
				var ihVal = parseInt(nstr(sc.ss_basic_inter_hour), 10);
				return {
					matchDay: function() { return true; },
					matchHour: function(h) { return (h % ihVal) === 0; },
					matchMinute: function(m) { return m === 0; },
					targetDayOfMonth: null
				};
			}
		},
		'4:3': {
			enabled: true,
			visibleFields: ['ss_reboot_check', 'ss_basic_inter_pre', 'ss_basic_inter_day', 'ss_basic_time_hour', 'ss_basic_time_min'],
			validate: function(sc, addErr, calendarNotes) {
				if (!isCronIntInRange(sc.ss_basic_inter_day, 1, 31)) {
					addErr('ss_basic_inter_day', 'INVALID_INTERVAL_DAY', '间隔天数必须为 1–31 的整数（标准选项 1–30）。');
				} else {
					var idNum = parseInt(nstr(sc.ss_basic_inter_day), 10);
					calendarNotes.push('每隔 ' + idNum + ' 天使用 BusyBox crond 日历步进 */' + idNum + '（匹配当月满足 day % ' + idNum + ' == 0 的日期），跨月按新月份重新计数，短月缺少对应日期时跳过，不保证固定相隔 ' + (idNum * 24) + ' 小时。');
				}
				validateHourMin(sc, addErr);
			},
			buildExpression: function(sc) {
				var minS = nstr(sc.ss_basic_time_min), hrS = nstr(sc.ss_basic_time_hour), idS = nstr(sc.ss_basic_inter_day);
				return {
					expression: minS + ' ' + hrS + ' */' + idS + ' * *',
					human: '每隔 ' + idS + ' 天（当月日历步进 */' + idS + '）的 ' + pad2(parseInt(hrS, 10)) + ':' + pad2(parseInt(minS, 10)) + ' 重启插件'
				};
			},
			buildMatcher: function(sc) {
				var idVal = parseInt(nstr(sc.ss_basic_inter_day), 10);
				var hrVal = parseInt(nstr(sc.ss_basic_time_hour), 10);
				var minVal = parseInt(nstr(sc.ss_basic_time_min), 10);
				return {
					/* BusyBox crond ParseField(cl_Days, 32, 0): i=0..31 step idVal => day % idVal === 0 */
					matchDay: function(day) { return day >= 1 && day <= 31 && (day % idVal === 0); },
					matchHour: function(h) { return h === hrVal; },
					matchMinute: function(m) { return m === minVal; },
					targetDayOfMonth: idVal >= 29 ? idVal : null
				};
			}
		},
		'5': {
			enabled: true,
			visibleFields: ['ss_reboot_check', 'ss_basic_custom', 'ss_basic_time_min'],
			validate: function(sc, addErr) {
				var cv = validateCustomHours(sc.ss_basic_custom);
				if (!cv.ok) addErr(cv.field, cv.code, cv.message);
				if (!isCronIntInRange(sc.ss_basic_time_min, 0, 59)) {
					addErr('ss_basic_time_min', 'INVALID_MINUTE', '分钟必须为 0–59 的整数（不支持 60 分或非数字字符）。');
				}
			},
			buildExpression: function(sc) {
				var minS = nstr(sc.ss_basic_time_min), custS = nstr(sc.ss_basic_custom);
				return {
					expression: minS + ' ' + custS + ' * * *',
					human: '每天指定小时（' + custS + ' 时）的 ' + pad2(parseInt(minS, 10)) + ' 分重启插件'
				};
			},
			buildMatcher: function(sc) {
				var cv = validateCustomHours(sc.ss_basic_custom);
				var minVal = parseInt(nstr(sc.ss_basic_time_min), 10);
				return {
					matchDay: function() { return true; },
					matchHour: function(h) { return inArr(cv.hours, h); },
					matchMinute: function(m) { return m === minVal; },
					targetDayOfMonth: null
				};
			}
		}
	};

	function resolveCronModeSpec(schedule) {
		schedule = isObj(schedule) ? schedule : {};
		var mode = nstr(schedule.ss_reboot_check || '0');
		if (mode === '4') {
			var pre = nstr(schedule.ss_basic_inter_pre || '');
			return own(CRON_MODE_SPECS, '4:' + pre) ? CRON_MODE_SPECS['4:' + pre] : null;
		}
		return own(CRON_MODE_SPECS, mode) ? CRON_MODE_SPECS[mode] : null;
	}

	function getVisibleCronFields(schedule) {
		schedule = isObj(schedule) ? schedule : {};
		var spec = resolveCronModeSpec(schedule);
		if (spec) return spec.visibleFields.slice();
		if (nstr(schedule.ss_reboot_check) === '4') return ['ss_reboot_check', 'ss_basic_inter_pre'];
		return ['ss_reboot_check'];
	}

	function inspectLegacyCronNotes(schedule, visibleFields) {
		var notes = [];
		function addNote(field, value, reason) {
			notes.push({
				field: field,
				value: nstr(value),
				hidden: !inArr(visibleFields, field),
				reason: reason
			});
		}
		var wk = nstr(schedule.ss_basic_week);
		if (wk === '0') {
			addNote('ss_basic_week', wk, '历史星期值 0 已原样保留；cron 按周日（与 7 等价）解释。');
		} else if (wk && !isCronIntInRange(wk, 1, 7)) {
			addNote('ss_basic_week', wk, '历史星期值超出 1–7，已原样保留；切换至每周模式并保存前需修正。');
		}
		var day = nstr(schedule.ss_basic_day);
		if (day && !isCronIntInRange(day, 1, 31)) {
			addNote('ss_basic_day', day, '历史日期值超出 1–31，已原样保留；切换至每月模式并保存前需修正。');
		}
		var im = nstr(schedule.ss_basic_inter_min);
		if (im && isCronIntInRange(im, 1, 59) && !inArr(INTER_MIN_PRESETS, String(parseInt(im, 10)))) {
			addNote('ss_basic_inter_min', im, '历史间隔分钟 ' + im + ' 不在标准档位（1/5/10/15/20/25/30），已原样保留并按 ss_reboot_job.sh 允许范围（1–59）解释为 */' + im + '。');
		} else if (im && !isCronIntInRange(im, 1, 59)) {
			addNote('ss_basic_inter_min', im, '历史间隔分钟超出 1–59，已原样保留；后端 ss_reboot_job.sh 会拒绝此值。');
		}
		var ih = nstr(schedule.ss_basic_inter_hour);
		if (ih && isCronIntInRange(ih, 13, 23)) {
			addNote('ss_basic_inter_hour', ih, '历史间隔小时 ' + ih + ' 超出标准选项（1–12），已原样保留并按 ss_reboot_job.sh 允许范围（1–23）解释为 0 */' + ih + '。');
		} else if (ih && !isCronIntInRange(ih, 1, 23)) {
			addNote('ss_basic_inter_hour', ih, '历史间隔小时超出 1–23，已原样保留；后端 ss_reboot_job.sh 会拒绝此值。');
		}
		var iday = nstr(schedule.ss_basic_inter_day);
		if (iday && isCronIntInRange(iday, 31, 31)) {
			addNote('ss_basic_inter_day', iday, '历史间隔天数 31 超出标准选项（1–30），已原样保留并按 ss_reboot_job.sh 允许范围（1–31）解释为 */31。');
		} else if (iday && !isCronIntInRange(iday, 1, 31)) {
			addNote('ss_basic_inter_day', iday, '历史间隔天数超出 1–31，已原样保留；后端 ss_reboot_job.sh 会拒绝此值。');
		}
		var hr = nstr(schedule.ss_basic_time_hour);
		if (hr && !isCronIntInRange(hr, 0, 23)) {
			addNote('ss_basic_time_hour', hr, '历史小时值 ' + hr + ' 超出 0–23，已原样保留；使用该字段的模式保存前需修正。');
		}
		var mn = nstr(schedule.ss_basic_time_min);
		if (mn === '60') {
			addNote('ss_basic_time_min', mn, '历史旧版表单曾允许 60 分，已原样保留；但 ss_reboot_job.sh 仅接受 0–59，保存前需改为 0–59。');
		} else if (mn && !isCronIntInRange(mn, 0, 59)) {
			addNote('ss_basic_time_min', mn, '历史分钟值 ' + mn + ' 超出 0–59，已原样保留；使用该字段的模式保存前需修正。');
		}
		var cust = nstr(schedule.ss_basic_custom);
		if (cust && !inArr(visibleFields, 'ss_basic_custom')) {
			var cv = validateCustomHours(cust);
			if (!cv.ok) {
				addNote('ss_basic_custom', cust, '隐藏的自定义小时历史值包含非法项，已原样保留，不影响当前模式；切回自定义模式保存前需修正。');
			}
		}
		return notes;
	}

	function validateCronSchedule(schedule, secrets) {
		schedule = isObj(schedule) ? schedule : {};
		var mode = nstr(schedule.ss_reboot_check || '0');
		var visibleFields = getVisibleCronFields(schedule);
		var errors = [];
		var fieldErrors = {};
		var calendarNotes = [];
		var legacyNotes = inspectLegacyCronNotes(schedule, visibleFields);

		function addErr(field, code, message) {
			var msg = redactText(message, secrets);
			errors.push({field: field, code: code, message: msg});
			if (!own(fieldErrors, field)) fieldErrors[field] = msg;
		}

		if (!/^[0-5]$/.test(mode)) {
			addErr('ss_reboot_check', 'INVALID_MODE', '重启频率非法（仅支持 0–5）。');
		} else {
			var spec = resolveCronModeSpec(schedule);
			if (!spec) {
				addErr('ss_basic_inter_pre', 'INVALID_INTERVAL_UNIT', '间隔单位非法（仅支持 1=分钟、2=小时、3=天）。');
			} else {
				spec.validate(schedule, addErr, calendarNotes);
			}
		}

		return redactTree({
			ok: errors.length === 0,
			mode: mode,
			visibleFields: visibleFields,
			errors: errors,
			fieldErrors: fieldErrors,
			legacyNotes: legacyNotes,
			calendarNotes: calendarNotes
		}, secrets);
	}

	/* Exact parity with fancyss/scripts/ss_reboot_job.sh (L51-85) & ssconfig.sh (L12478-12512). */
	function buildCronExpression(schedule, secrets) {
		schedule = isObj(schedule) ? schedule : {};
		var val = validateCronSchedule(schedule, secrets);
		if (!val.ok) {
			return redactTree({
				ok: false,
				enabled: false,
				mode: val.mode,
				expression: null,
				command: null,
				cruLine: null,
				jobCount: 0,
				humanSchedule: '当前计划参数存在错误，未生成任务表达式（已保存计划保持不变）。',
				errors: val.errors,
				fieldErrors: val.fieldErrors,
				legacyNotes: val.legacyNotes,
				calendarNotes: val.calendarNotes
			}, secrets);
		}
		var spec = resolveCronModeSpec(schedule);
		var built = spec.buildExpression(schedule);
		if (!spec.enabled) {
			return redactTree({
				ok: true,
				enabled: false,
				mode: val.mode,
				expression: null,
				command: null,
				cruLine: null,
				jobCount: 0,
				humanSchedule: built.human,
				errors: [],
				fieldErrors: {},
				legacyNotes: val.legacyNotes,
				calendarNotes: []
			}, secrets);
		}
		return redactTree({
			ok: true,
			enabled: true,
			mode: val.mode,
			expression: built.expression,
			command: REBOOT_CRON_CMD,
			cruLine: 'cru a ' + REBOOT_CRON_ID + ' "' + built.expression + ' ' + REBOOT_CRON_CMD + '"',
			jobCount: 1,
			humanSchedule: built.human,
			errors: [],
			fieldErrors: {},
			legacyNotes: val.legacyNotes,
			calendarNotes: val.calendarNotes
		}, secrets);
	}

	function parseNowMs(nowInput) {
		if (nowInput instanceof Date && isFinite(nowInput.getTime())) return nowInput.getTime();
		if (typeof nowInput === 'number' && isFinite(nowInput)) return nowInput;
		if (typeof nowInput === 'string' && trimStr(nowInput)) {
			var parsed = Date.parse(nowInput);
			if (isFinite(parsed)) return parsed;
		}
		return Date.now();
	}

	function formatLocalParts(d) {
		return d.getUTCFullYear() + '-' + pad2(d.getUTCMonth() + 1) + '-' + pad2(d.getUTCDate()) +
			' ' + pad2(d.getUTCHours()) + ':' + pad2(d.getUTCMinutes());
	}

	function formatIsoOffset(d, offsetMinutes) {
		var sign = offsetMinutes >= 0 ? '+' : '-';
		var abs = Math.abs(offsetMinutes);
		return d.getUTCFullYear() + '-' + pad2(d.getUTCMonth() + 1) + '-' + pad2(d.getUTCDate()) +
			'T' + pad2(d.getUTCHours()) + ':' + pad2(d.getUTCMinutes()) + ':00' +
			sign + pad2(Math.floor(abs / 60)) + ':' + pad2(abs % 60);
	}

	function findNextCalendarMatch(afterUtcMs, tz, matcher, baseYear, baseMonth, baseDay) {
		var curOff = getOffsetMinutesAtUtc(tz, afterUtcMs);
		var startWallMs = Math.floor((afterUtcMs + curOff * 60000) / 60000) * 60000 + 60000;
		var curWallMs = startWallMs;
		var maxDays = 366 * 8 + 10;
		var checkedDays = 0;
		var skippedShortMonths = [];
		var seenSkipped = {};
		var skippedDstGaps = [];
		var seenGaps = {};
		var lastDayKey = '';

		while (checkedDays <= maxDays) {
			var d = new Date(curWallMs);
			var y = d.getUTCFullYear();
			var m = d.getUTCMonth() + 1;
			var day = d.getUTCDate();
			var dow = d.getUTCDay();
			var hr = d.getUTCHours();
			var mn = d.getUTCMinutes();

			if (matcher.targetDayOfMonth !== null) {
				var dim = daysInMonth(y, m);
				var ymKey = y + '-' + pad2(m);
				if (dim < matcher.targetDayOfMonth && !own(seenSkipped, ymKey)) {
					seenSkipped[ymKey] = true;
					skippedShortMonths.push(ymKey);
				}
			}

			var dayKey = y + '-' + m + '-' + day;
			if (!matcher.matchDay(day, dow)) {
				if (dayKey !== lastDayKey) {
					checkedDays += 1;
					lastDayKey = dayKey;
				}
				curWallMs = Date.UTC(y, m - 1, day + 1, 0, 0, 0);
				continue;
			}
			if (!matcher.matchHour(hr)) {
				curWallMs = Date.UTC(y, m - 1, day, hr + 1, 0, 0);
				continue;
			}
			if (!matcher.matchMinute(mn)) {
				curWallMs += 60000;
				continue;
			}

			var resolved = resolveWallTimeToUtc(tz, y, m, day, hr, mn, afterUtcMs);
			if (!resolved.exists) {
				var gapKey = formatLocalParts(d);
				if (!own(seenGaps, gapKey)) {
					seenGaps[gapKey] = true;
					skippedDstGaps.push(gapKey);
				}
				curWallMs += 60000;
				continue;
			}
			if (resolved.utcMs <= afterUtcMs) {
				curWallMs += 60000;
				continue;
			}

			var dowNum = dow === 0 ? 7 : dow;
			return {
				formatted: formatLocalParts(d),
				iso: formatIsoOffset(d, resolved.offsetMinutes),
				epochMs: resolved.utcMs,
				offsetMinutes: resolved.offsetMinutes,
				isDst: resolved.isDst,
				year: y,
				month: m,
				day: day,
				hour: hr,
				minute: mn,
				dow: dowNum,
				dowLabel: '周' + WEEK_LABELS[String(dowNum)],
				crossesDay: (y !== baseYear || m !== baseMonth || day !== baseDay),
				crossesMonth: (y !== baseYear || m !== baseMonth),
				skippedShortMonths: skippedShortMonths,
				skippedDstGaps: skippedDstGaps
			};
		}
		return null;
	}

	function computeNextRun(nowInput, tzSpec, schedule, opts) {
		opts = isObj(opts) ? opts : {};
		var secrets = Array.isArray(opts.secrets) ? opts.secrets : [];
		var tz = parseRouterTimezone(tzSpec, secrets);
		var nowMs = parseNowMs(nowInput);
		var exprRes = buildCronExpression(schedule, secrets);

		if (!tz.tzKnown) {
			return redactTree({
				ok: exprRes.ok,
				enabled: exprRes.enabled,
				tzKnown: false,
				nextRunConfidence: 'unconfirmed',
				routerTimezone: tz.label,
				tzOffsetMinutes: null,
				nowFormatted: '未知时区（未推算）',
				cronExpression: exprRes.expression,
				cruLine: exprRes.cruLine,
				humanSchedule: exprRes.humanSchedule,
				nextRun: null,
				upcomingRuns: [],
				errors: exprRes.errors,
				fieldErrors: exprRes.fieldErrors,
				legacyNotes: exprRes.legacyNotes,
				calendarNotes: exprRes.calendarNotes.concat([
					'无法识别路由器时区「' + tz.label + '」，已拒绝按 UTC+08:00 推算下一次执行时间；请使用明确偏移（如 UTC+08:00）或标准 POSIX TZ 规则。'
				]),
				calendarGuarantee: '当前时区规则未知（nextRunConfidence=unconfirmed），不输出未确认的下一次执行时间。'
			}, secrets);
		}

		var activeOff = getOffsetMinutesAtUtc(tz, nowMs);
		var localNowDate = new Date(nowMs + activeOff * 60000);
		var nowFormatted = formatLocalParts(localNowDate);

		if (!exprRes.ok) {
			return redactTree({
				ok: false,
				enabled: false,
				tzKnown: true,
				nextRunConfidence: 'exact',
				routerTimezone: tz.label,
				tzOffsetMinutes: activeOff,
				nowFormatted: nowFormatted,
				cronExpression: null,
				cruLine: null,
				humanSchedule: exprRes.humanSchedule,
				nextRun: null,
				upcomingRuns: [],
				errors: exprRes.errors,
				fieldErrors: exprRes.fieldErrors,
				legacyNotes: exprRes.legacyNotes,
				calendarNotes: exprRes.calendarNotes,
				calendarGuarantee: 'cron 按路由器日历步进，不保证固定相隔时长，也不会在不存在的日期执行。'
			}, secrets);
		}
		if (!exprRes.enabled) {
			return redactTree({
				ok: true,
				enabled: false,
				tzKnown: true,
				nextRunConfidence: 'exact',
				routerTimezone: tz.label,
				tzOffsetMinutes: activeOff,
				nowFormatted: nowFormatted,
				cronExpression: null,
				cruLine: null,
				humanSchedule: exprRes.humanSchedule,
				nextRun: null,
				upcomingRuns: [],
				errors: [],
				fieldErrors: {},
				legacyNotes: exprRes.legacyNotes,
				calendarNotes: [],
				calendarGuarantee: '定时重启已关闭，当前不会创建任何重启计划任务。'
			}, secrets);
		}

		var spec = resolveCronModeSpec(schedule);
		var matcher = spec.buildMatcher(schedule);
		var count = typeof opts.count === 'number' && opts.count >= 1 && opts.count <= 10 ? Math.floor(opts.count) : 3;
		var upcoming = [];
		var cursorUtcMs = nowMs;
		var baseY = localNowDate.getUTCFullYear();
		var baseM = localNowDate.getUTCMonth() + 1;
		var baseD = localNowDate.getUTCDate();
		for (var i = 0; i < count; i++) {
			var hit = findNextCalendarMatch(cursorUtcMs, tz, matcher, baseY, baseM, baseD);
			if (!hit) break;
			upcoming.push(hit);
			cursorUtcMs = hit.epochMs;
			baseY = hit.year;
			baseM = hit.month;
			baseD = hit.day;
		}
		var firstRun = upcoming.length ? upcoming[0] : null;
		var notes = exprRes.calendarNotes.slice();
		if (firstRun && firstRun.skippedShortMonths && firstRun.skippedShortMonths.length) {
			notes.push('已自动跳过不存在目标日期的短月：' + firstRun.skippedShortMonths.join('、') + '。');
		}
		if (firstRun && firstRun.skippedDstGaps && firstRun.skippedDstGaps.length) {
			notes.push('已跳过夏令时春跳不存在的本地时刻：' + firstRun.skippedDstGaps.join('、') + '。');
		}
		return redactTree({
			ok: true,
			enabled: true,
			tzKnown: true,
			nextRunConfidence: 'exact',
			routerTimezone: tz.label,
			tzOffsetMinutes: activeOff,
			nowFormatted: nowFormatted,
			cronExpression: exprRes.expression,
			cruLine: exprRes.cruLine,
			humanSchedule: exprRes.humanSchedule,
			nextRun: firstRun,
			upcomingRuns: upcoming,
			errors: [],
			fieldErrors: {},
			legacyNotes: exprRes.legacyNotes,
			calendarNotes: notes,
			calendarGuarantee: 'cron 按路由器日历（' + tz.label + '）步进，不保证固定相隔时长，且绝不会承诺不存在的日期（如 2 月 30/31 日）或夏令时春跳空洞时刻。'
		}, secrets);
	}

	/* ---------------- Defaults, Performance, Startup Checks & 5 Internal Keys ---------------- */

	/* Fresh install and confirmed clear share the exact same default table. */
	function buildFreshInstallDefaults() {
		return {
			ss_reboot_check: '0',
			ss_basic_week: '1',
			ss_basic_day: '1',
			ss_basic_inter_min: '1',
			ss_basic_inter_hour: '1',
			ss_basic_inter_day: '1',
			ss_basic_inter_pre: '1',
			ss_basic_custom: '',
			ss_basic_time_hour: '0',
			ss_basic_time_min: '0',
			ss_basic_mcore: '0',
			ss_basic_tfo: '0',
			ss_basic_shunt_hot_reload: '0',
			ss_basic_xray_node_hot_switch: '0',
			ss_basic_nonetcheck: '1',
			ss_basic_nochnipcheck: '0',
			ss_basic_nofrnipcheck: '0',
			ss_basic_noruncheck: '1',
			ss_basic_fw_batch_restore: '0',
			ss_basic_fp_reuse_dnsmasq: '0',
			ss_basic_fp_reuse_chnroute: '0',
			ss_basic_fp_reuse_xray: '0',
			ss_basic_fp_reuse_airport_dns: '0'
		};
	}

	function buildPostClearDefaults() {
		return buildFreshInstallDefaults();
	}

	function resolveInternalOptKeys(kv, opts) {
		opts = isObj(opts) ? opts : {};
		kv = isObj(kv) ? kv : {};
		var sec = collectSecretsFromKv(kv, opts.secrets);
		var lifecycle = trimStr(opts.lifecycle || 'upgrade');
		var defaults = lifecycle === 'post_clear' ? buildPostClearDefaults() : buildFreshInstallDefaults();
		var values = {};
		var sources = {};
		var i, k;
		for (i = 0; i < INTERNAL_OPT_KEYS.length; i++) {
			k = INTERNAL_OPT_KEYS[i];
			if (lifecycle === 'fresh_install' || lifecycle === 'post_clear') {
				values[k] = defaults[k];
				sources[k] = lifecycle + '_default_zero';
			} else if (own(kv, k) && trimStr(kv[k]) !== '') {
				values[k] = redactText(trimStr(kv[k]), sec);
				sources[k] = 'preserved_upgrade_kv';
			} else {
				values[k] = '0';
				sources[k] = 'missing_interpreted_off';
			}
		}
		return redactTree({
			lifecycle: lifecycle,
			values: values,
			sources: sources,
			readOnly: true,
			oneClickEnableAllowed: false
		}, sec);
	}

	function rulesHaveIpv6Request(rules) {
		if (!Array.isArray(rules)) return false;
		for (var i = 0; i < rules.length; i++) {
			var r = rules[i];
			if (!isObj(r)) continue;
			var enabled = r.enabled === undefined ? '1' : String(r.enabled);
			if (enabled === '0' || r.enabled === false) continue;
			var im = trimStr(r.ipv6_mode || r.ipv6Mode || '');
			if (im === 'node' || im === 'reject') return true;
		}
		return false;
	}

	/* Strictly aligned with ss_node_shunt.sh::fss_shunt_needs_ipv6_inbound (L1711-1720) &
	 * ss_shunt_hot_reload.sh::hot_has_dedicated_ipv6 (L716-745). */
	function evaluateHotReloadState(ctx, secrets) {
		ctx = isObj(ctx) ? ctx : {};
		var prefEnabled = nstr(ctx.hotReloadPref) === '1' || ctx.hotReloadPref === true;
		var mode = nstr(ctx.mode || '2');
		var serviceRunning = ctx.serviceRunning !== false;
		var proxyIpv6 = nstr(ctx.proxyIpv6 || '0') === '1' || ctx.proxyIpv6 === true;
		var ipv6RuntimeMode = trimStr(ctx.ipv6RuntimeMode || '');
		var ipv6Outbound = trimStr(ctx.ipv6Outbound || 'follow');
		var hasPerRuleIpv6 = ctx.hasPerRuleIpv6 === true ||
			ctx.hasRejectIpv6Rule === true ||
			ctx.hasNodeIpv6Rule === true ||
			rulesHaveIpv6Request(ctx.rules);
		var runningDedicatedV6 = ctx.runningDedicatedV6 === true;
		var ipv6WaitState = trimStr(ctx.ipv6WaitState || 'ready');
		var helperNodeRequired = ctx.helperNodeRequired === true;
		var xrayApiReady = ctx.xrayApiReady !== false;
		var changeRequiresFullRestart = ctx.changeRequiresFullRestart === true;

		var needsDedicatedIpv6 = runningDedicatedV6 || (
			proxyIpv6 &&
			ipv6RuntimeMode !== 'reject_fw' &&
			(ipv6Outbound === 'node' || ipv6Outbound === 'reject' || ipv6Outbound === 'direct' || hasPerRuleIpv6)
		);

		var applicableProtocols = '模式 7（Xray 分流）：SS / VMess / VLESS / Trojan / Hysteria2 原生 Xray 出站';
		var capabilityLimits = [
			'仅模式 7（Xray 分流）生效，单节点模式（1/2/3/5/6）走完整重启。',
			'启用独立 IPv6 入口（tproxy-in-v6 / 独立 IPv6 出口 node、reject、direct / 规则级 IPv6 node 或 reject）时，修改分流规则会跳过热重载并完整重启。',
			'IPv6 处于等待恢复态（WAIT_STATE=waiting）、节点依赖外部辅助进程（helper）或 Xray API（127.0.0.1:10085）不可达时，降级为完整重启。'
		];

		var available = true;
		var effectiveAction = 'hot_reload';
		var downgradeCode = null;
		var downgradeReason = null;

		if (!prefEnabled) {
			available = false;
			effectiveAction = 'full_restart';
			downgradeCode = 'PREF_DISABLED';
			downgradeReason = '用户未开启「Xray 热重载」偏好，分流规则变更将执行完整重启。';
		} else if (!serviceRunning) {
			available = false;
			effectiveAction = 'full_restart';
			downgradeCode = 'SERVICE_STOPPED';
			downgradeReason = '插件当前未运行，下次启用时将直接冷启动（无法执行热重载）。';
		} else if (mode !== '7') {
			available = false;
			effectiveAction = 'full_restart';
			downgradeCode = 'NON_SHUNT_MODE';
			downgradeReason = '当前主模式为模式 ' + mode + '（非模式 7 Xray 分流），不支持 Xray 热重载，实际执行完整重启。';
		} else if (needsDedicatedIpv6) {
			available = false;
			effectiveAction = 'full_restart';
			downgradeCode = 'DEDICATED_IPV6_INGRESS';
			downgradeReason = '检测到独立 IPv6 入口（tproxy-in-v6 / 全局 IPv6 出口 ' + ipv6Outbound + ' 或规则级 IPv6 node/reject），按 ss_shunt_hot_reload.sh 规则跳过热重载并执行完整重启。';
		} else if (proxyIpv6 && ipv6WaitState !== 'ready' && ipv6WaitState !== '') {
			available = false;
			effectiveAction = 'full_restart';
			downgradeCode = 'IPV6_WAITING_RECOVERY';
			downgradeReason = 'IPv6 运行态处于等待恢复状态（WAIT_STATE=' + ipv6WaitState + '），跳过热重载并降级为完整重启。';
		} else if (helperNodeRequired) {
			available = false;
			effectiveAction = 'full_restart';
			downgradeCode = 'HELPER_NODE_REQUIRED';
			downgradeReason = '目标分流节点依赖外部辅助进程（helper，如 SS TLS obfs / Full 辅助核心），无法通过 Xray API 动态添加出站，实际降级为完整重启。';
		} else if (!xrayApiReady) {
			available = false;
			effectiveAction = 'full_restart';
			downgradeCode = 'XRAY_API_UNAVAILABLE';
			downgradeReason = 'Xray 本地控制 API（127.0.0.1:10085）未就绪，实际降级为完整重启。';
		} else if (changeRequiresFullRestart) {
			available = false;
			effectiveAction = 'full_restart';
			downgradeCode = 'FULL_RESTART_KEY_CHANGED';
			downgradeReason = '本次变更包含需完整重启的参数（如多核心、全局 TFO 或模式变更），实际执行完整重启。';
		}

		return redactTree({
			preferenceEnabled: prefEnabled,
			available: available,
			expectedAction: prefEnabled ? 'hot_reload' : 'full_restart',
			effectiveAction: effectiveAction,
			downgraded: prefEnabled && effectiveAction !== 'hot_reload',
			downgradeCode: downgradeCode,
			downgradeReason: downgradeReason,
			applicableProtocols: applicableProtocols,
			capabilityLimits: capabilityLimits
		}, secrets);
	}

	function evaluateStartupChecks(checksConfig, runtimeCtx, secrets) {
		checksConfig = isObj(checksConfig) ? checksConfig : {};
		runtimeCtx = isObj(runtimeCtx) ? runtimeCtx : {};
		var probes = isObj(runtimeCtx.probes) ? runtimeCtx.probes : {};
		var mandatoryInput = isObj(runtimeCtx.mandatory) ? runtimeCtx.mandatory : {};

		var items = [];
		var skippedCount = 0;
		for (var i = 0; i < STARTUP_SKIP_FIELDS.length; i++) {
			var field = STARTUP_SKIP_FIELDS[i];
			var meta = STARTUP_SKIP_META[field];
			var skipped = nstr(checksConfig[field]) === '1' || checksConfig[field] === true;
			var probe = isObj(probes[field]) ? probes[field] : null;
			var status = 'not_run';
			var passed = false;
			var evidenceStatus = 'no_sample';
			var sample = null;

			if (skipped) {
				skippedCount += 1;
				status = 'skipped_by_user';
				passed = false;
				evidenceStatus = 'missing_due_to_skip';
				sample = null;
			} else if (probe && probe.executed === true) {
				passed = probe.ok === true;
				status = passed ? 'passed' : 'failed';
				evidenceStatus = passed ? 'verified_probe' : 'failed_probe';
				sample = redactTree({
					ok: passed,
					summary: nstr(probe.summary || (passed ? '探测通过' : '探测失败')),
					observedAt: nstr(probe.observedAt || ''),
					detail: nstr(probe.detail || '')
				}, secrets);
			}

			items.push({
				field: field,
				label: meta.label,
				legacyTitle: meta.legacyTitle,
				scriptHook: meta.scriptHook,
				skipped: skipped,
				status: status,
				statusLabel: skipped ? '已跳过（无样本 · 不记作通过）' : (status === 'passed' ? '已执行并通过' : (status === 'failed' ? '已执行但失败' : '启用检测（等待下次启动采样）')),
				passed: passed,
				fabricatedSample: false,
				evidenceStatus: evidenceStatus,
				lostEvidence: meta.lostEvidence,
				mandatoryBoundary: meta.mandatoryBoundary,
				sample: sample
			});
		}

		var mandatoryChecks = [
			{
				id: 'commit_readback',
				label: '提交回读与 loadedRevision 运行态核验',
				bypassable: false,
				skipToggleIgnored: true,
				status: trimStr(mandatoryInput.commitReadback || 'enforced'),
				detail: '仅组件回读与运行证据完整时才推进 loadedRevision，任何启动跳过开关均不可绕过。'
			},
			{
				id: 'fail_closed_guard',
				label: 'Fail-Closed 保护与防泄漏回滚',
				bypassable: false,
				skipToggleIgnored: true,
				status: trimStr(mandatoryInput.failClosedGuard || 'enforced'),
				detail: '防火墙劫持或 DNS 启动异常时保持保护/回滚，跳过开关无法关闭保护。'
			},
			{
				id: 'forced_process_ready',
				label: '强制进程与端口就绪检测（detect_running_status3 ... force）',
				bypassable: false,
				skipToggleIgnored: true,
				status: trimStr(mandatoryInput.forcedProcessReady || 'enforced'),
				detail: 'ss_base.sh 与 ssconfig.sh 中带 force 标记的进程/端口检测（如 Xray 23456）强制执行，不受 ss_basic_noruncheck=1 跳过。'
			},
			{
				id: 'router_env_prereq',
				label: '路由模式（sw_mode=1）与 JFFS 脚本前置检查',
				bypassable: false,
				skipToggleIgnored: true,
				status: trimStr(mandatoryInput.routerEnvPrereq || 'enforced'),
				detail: '非路由模式或未启用 JFFS 自定义脚本时强制中止启动。'
			}
		];

		return redactTree({
			items: items,
			skippedCount: skippedCount,
			activeCheckCount: items.length - skippedCount,
			anySkipped: skippedCount > 0,
			fabricatedPassSampleCount: 0,
			mandatoryChecks: mandatoryChecks,
			processCheckMode: trimStr(runtimeCtx.statusMode || 'serve'),
			checksLink: {
				label: '前往检测设置（#checks · #91）',
				hash: '#checks',
				params: filterNavParams({field: 'ss_basic_status_mode', 'return': 'core'})
			}
		}, secrets);
	}

	function evaluateInternalOptimizations(optState, runtimeSignals, secrets) {
		optState = isObj(optState) ? optState : resolveInternalOptKeys({}, {});
		var values = isObj(optState.values) ? optState.values : optState;
		var sources = isObj(optState.sources) ? optState.sources : {};
		runtimeSignals = isObj(runtimeSignals) ? runtimeSignals : {};

		var rows = [];
		var enabledKeys = [];
		var hitKeys = [];
		var rebuiltKeys = [];

		for (var i = 0; i < INTERNAL_OPT_KEYS.length; i++) {
			var k = INTERNAL_OPT_KEYS[i];
			var meta = INTERNAL_OPT_META[k];
			var rawVal = own(values, k) ? nstr(values[k]) : '0';
			var enabled = rawVal === '1';
			var sig = isObj(runtimeSignals[k]) ? runtimeSignals[k] : null;
			var status = 'disabled';
			var rebuildReason = null;
			var rebuildReasonLabel = null;
			var detail = '未启用（默认值 0）；保持传统完整执行路径。';

			if (enabled) {
				enabledKeys.push(k);
				if (sig && sig.status === 'hit') {
					status = 'hit';
					hitKeys.push(k);
					detail = nstr(sig.detail || (meta.component + ' 指纹/能力命中，本次启动复用成功。'));
				} else if (sig && sig.status === 'invalidated_rebuild') {
					status = 'invalidated_rebuild';
					rebuiltKeys.push(k);
					rebuildReason = trimStr(sig.reason || 'config_changed');
					rebuildReasonLabel = REBUILD_REASON_LABELS[rebuildReason] || redactText(nstr(sig.reasonLabel || rebuildReason), secrets);
					detail = nstr(sig.detail || (meta.component + ' 未命中复用，原因：' + rebuildReasonLabel + '。'));
				} else if (runtimeSignals.wanRedial === true) {
					status = 'invalidated_rebuild';
					rebuiltKeys.push(k);
					rebuildReason = 'wan_redial';
					rebuildReasonLabel = REBUILD_REASON_LABELS.wan_redial;
					detail = meta.component + ' 因 WAN 重拨导致环境签名变化，已失效并执行完整重建。';
				} else if (runtimeSignals.configChanged === true) {
					status = 'invalidated_rebuild';
					rebuiltKeys.push(k);
					rebuildReason = 'config_changed';
					rebuildReasonLabel = REBUILD_REASON_LABELS.config_changed;
					detail = meta.component + ' 因配置变更导致输入签名变化，已失效并执行完整重建。';
				} else if (runtimeSignals.processFailed === true) {
					status = 'invalidated_rebuild';
					rebuiltKeys.push(k);
					rebuildReason = 'process_failed';
					rebuildReasonLabel = REBUILD_REASON_LABELS.process_failed;
					detail = meta.component + ' 因进程或监听失效，已清空指纹并执行完整重建。';
				} else {
					status = 'invalidated_rebuild';
					rebuiltKeys.push(k);
					rebuildReason = 'signature_missing';
					rebuildReasonLabel = REBUILD_REASON_LABELS.signature_missing;
					detail = meta.component + ' 尚无本次运行态命中记录，按首次/冷启重建解释。';
				}
			}

			rows.push({
				key: k,
				label: meta.label,
				component: meta.component,
				description: meta.description,
				rawValue: rawVal,
				enabled: enabled,
				source: sources[k] || (own(values, k) ? 'preserved_upgrade_kv' : 'missing_interpreted_off'),
				status: status,
				statusLabel: status === 'disabled' ? '未启用 (0)' : (status === 'hit' ? '命中复用' : '失效重建'),
				rebuildReason: rebuildReason,
				rebuildReasonLabel: rebuildReasonLabel,
				detail: detail,
				readOnly: true,
				oneClickToggleAllowed: false
			});
		}

		var comboMode = enabledKeys.length === 0 ? 'all_off' : (enabledKeys.length === 1 ? 'single_on' : 'combined_on');
		return redactTree({
			rows: rows,
			combinationMode: comboMode,
			enabledCount: enabledKeys.length,
			enabledKeys: enabledKeys,
			hitKeys: hitKeys,
			rebuiltKeys: rebuiltKeys,
			readOnly: true,
			oneClickEnableAllowed: false,
			policyNote: '五项内部优化键仅作诊断展示，不提供普通一键开启；新装与清空默认均为 0，升级保留已明确的值，任何默认推广须独立依据 #93 实测结果。'
		}, secrets);
	}

	/* ---------------- Center State Machine ---------------- */

	function createCronCoreCenter(options) {
		options = isObj(options) ? options : {};
		var rawKv = isObj(options.kv) ? deepClone(options.kv) : {};
		var extraSecrets = collectSecretsFromKv(rawKv, options.secrets);
		var edition = trimStr(options.edition || options.pkgType || 'full').toLowerCase() === 'lite' ? 'lite' : 'full';
		var arch = trimStr(options.arch || 'hnd').toLowerCase();
		var schema = options.schema !== undefined ? Number(options.schema) : detectStorageSchema(rawKv);
		var lifecycle = trimStr(options.lifecycle || 'upgrade');
		var routerTz = parseRouterTimezone(options.routerTimezone !== undefined ? options.routerTimezone : options.tz, extraSecrets);
		var nowProvider = typeof options.nowMs === 'function'
			? options.nowMs
			: function() { return typeof options.nowMs === 'number' && isFinite(options.nowMs) ? options.nowMs : Date.now(); };
		var onNavigate = typeof options.onNavigate === 'function' ? options.onNavigate : null;
		var draftSession = isObj(options.draftSession) ? options.draftSession : null;
		var rebootExecutor = typeof options.rebootExecutor === 'function' ? options.rebootExecutor : null;
		var scheduleExecutor = typeof options.scheduleExecutor === 'function' ? options.scheduleExecutor : null;

		var defaults = lifecycle === 'post_clear' ? buildPostClearDefaults() : buildFreshInstallDefaults();

		/* Honor fresh_install / post_clear defaults; preserve legacy KV verbatim on upgrade. */
		function extractCronFromKv(kv) {
			var out = {};
			for (var i = 0; i < CRON_FIELDS.length; i++) {
				var k = CRON_FIELDS[i];
				if (lifecycle === 'fresh_install' || lifecycle === 'post_clear') {
					out[k] = defaults[k];
				} else if (own(kv, k) && kv[k] !== undefined && kv[k] !== null && String(kv[k]) !== '') {
					out[k] = k === 'ss_basic_custom' ? decodeCustomHoursField(kv[k]) : String(kv[k]);
				} else {
					out[k] = defaults[k];
				}
			}
			return out;
		}

		function extractCoreFromKv(kv) {
			var out = {};
			var missing = [];
			for (var i = 0; i < CORE_PREF_FIELDS.length; i++) {
				var k = CORE_PREF_FIELDS[i];
				if (lifecycle === 'fresh_install' || (lifecycle === 'post_clear' && k !== 'ss_basic_xray_node_hot_switch')) {
					out[k] = defaults[k];
				} else if (own(kv, k) && kv[k] !== undefined && kv[k] !== null && String(kv[k]) !== '') {
					out[k] = String(kv[k]) === '1' ? '1' : '0';
				} else {
					out[k] = '0';
					missing.push(k);
				}
			}
			return {values: out, missingKeysDefaulted: missing};
		}

		var savedCron = extractCronFromKv(rawKv);
		var draftCron = deepClone(savedCron);
		var coreInit = extractCoreFromKv(rawKv);
		var savedCore = deepClone(coreInit.values);
		var draftCore = deepClone(coreInit.values);
		var missingCoreKeys = coreInit.missingKeysDefaulted.slice();
		var internalOptState = resolveInternalOptKeys(rawKv, {lifecycle: lifecycle, secrets: extraSecrets});
		var optSignals = isObj(options.optSignals) ? deepClone(options.optSignals) : {};

		/* Non-reboot cron jobs preserved untouched across all reboot schedule operations. */
		var cronJobs = [];
		if (Array.isArray(options.cronJobs)) {
			cronJobs = deepClone(options.cronJobs);
		} else {
			if (nstr(rawKv.ss_basic_node_update) === '1') {
				cronJobs.push({
					id: 'ss_node_update',
					kind: 'subscribe',
					expression: '0 ' + nstr(rawKv.ss_basic_node_update_hr || '3') + ' * * ' + ({0:'*',7:'0'}[nstr(rawKv.ss_basic_node_update_day)] || nstr(rawKv.ss_basic_node_update_day || '6')),
					command: '/koolshare/scripts/ss_node_subscribe.sh fancyss 3'
				});
			}
			if (nstr(rawKv.ss_basic_rule_update) === '1') {
				cronJobs.push({
					id: 'ss_rule_update',
					kind: 'rule_update',
					expression: '0 ' + nstr(rawKv.ss_basic_rule_update_time || '4') + ' * * *',
					command: '/bin/sh /koolshare/scripts/ss_rule_update.sh 1'
				});
			}
			var initExpr = buildCronExpression(savedCron, extraSecrets);
			if (initExpr.ok && initExpr.enabled) {
				cronJobs.push({
					id: REBOOT_CRON_ID,
					kind: 'reboot',
					expression: initExpr.expression,
					command: REBOOT_CRON_CMD
				});
			}
		}

		var parsedSavedRev = typeof options.savedRevision === 'number' && isFinite(options.savedRevision)
			? options.savedRevision
			: (/^\d+$/.test(trimStr(rawKv.fss4_saved_revision || '')) ? parseInt(trimStr(rawKv.fss4_saved_revision), 10) : 0);
		var parsedLoadedRev = (options.loadedRevision !== undefined) ? options.loadedRevision : null;
		var initialRules = Array.isArray(options.shuntRules)
			? deepClone(options.shuntRules)
			: parseJsonOrBase64Array(rawKv.ss_basic_shunt_rules);

		function isServiceRunning(value) {
			return value === true || value === 1 || value === '1';
		}
		var planMeta = {
			savedRevision: parsedSavedRev,
			loadedRevision: parsedLoadedRev,
			activeOutbound: redactText(nstr(options.activeOutbound || rawKv.fss_node_current || rawKv.ssconf_basic_node || '未选择'), extraSecrets),
			mode: nstr(options.mode !== undefined ? options.mode : (rawKv.ss_basic_mode || '2')),
			protocolType: nstr(options.protocolType !== undefined ? options.protocolType : (rawKv.ss_basic_type || '4')),
			dnsPlan: nstr(options.dnsPlan !== undefined ? options.dnsPlan : (rawKv.ss_basic_dns_plan || '1')),
			serviceRunning: options.serviceRunning !== undefined
				? isServiceRunning(options.serviceRunning)
				: (nstr(rawKv.ss_basic_enable) === '1' && (!own(rawKv, 'ss_basic_status') || isServiceRunning(rawKv.ss_basic_status))),
			proxyIpv6: nstr(options.proxyIpv6 !== undefined ? options.proxyIpv6 : (rawKv.ss_basic_proxy_ipv6 || '0')),
			ipv6RuntimeMode: trimStr(options.ipv6RuntimeMode || ''),
			ipv6Outbound: trimStr(options.ipv6Outbound || rawKv.ss_basic_proxy_ipv6_outbound || 'follow'),
			hasRejectIpv6Rule: options.hasRejectIpv6Rule === true,
			hasNodeIpv6Rule: options.hasNodeIpv6Rule === true,
			hasPerRuleIpv6: options.hasPerRuleIpv6 === true,
			shuntRules: initialRules,
			runningDedicatedV6: options.runningDedicatedV6 === true,
			ipv6WaitState: trimStr(options.ipv6WaitState || 'ready'),
			helperNodeRequired: options.helperNodeRequired === true,
			xrayApiReady: options.xrayApiReady !== false,
			statusMode: trimStr(options.statusMode || rawKv.ss_basic_status_mode || 'serve'),
			perNodeProtocolTfo: {
				hy2Switch: trimStr(rawKv.ss_basic_hy2_tfo_switch || '2'),
				hy2Label: trimStr(rawKv.ss_basic_hy2_tfo_switch || '2') === '1' ? '开启' : (trimStr(rawKv.ss_basic_hy2_tfo_switch || '2') === '0' ? '关闭' : '跟随节点/默认'),
				nodeLevelTfoPreserved: true
			}
		};

		var activeExternalTasks = Array.isArray(options.activeTasks) ? deepClone(options.activeTasks) : [];
		var startupRuntimeCtx = isObj(options.startupRuntime) ? deepClone(options.startupRuntime) : {};
		var unrelatedDrafts = Array.isArray(options.unrelatedDrafts) ? deepClone(options.unrelatedDrafts) : [];
		var stagedCoreFields = [];

		/* Schedule save task tracking & dedup */
		var scheduleTasksById = {};
		var activeScheduleSaveId = null;

		/* Reboot execution & deduplication state */
		var pendingRebootConfirm = null;
		var rebootTasksById = {};
		var rebootTaskOrder = [];
		var activeRebootId = null;
		var rebootExecutionCount = 0;

		/* Accounting & notices */
		var accounting = {
			scheduleSaves: 0,
			scheduleSaveDeduplicated: 0,
			rebootRequests: 0,
			rebootExecutions: 0,
			rebootDeduplicated: 0,
			rebootBlocked: 0,
			coreStaged: 0,
			dbusWrites: 0
		};
		var lastCronNotice = null;
		var lastCoreNotice = null;
		var lastCronReadback = null;

		function countUncommittedExternalDrafts() {
			var n = unrelatedDrafts.length;
			if (draftSession) {
				try {
					var items = null;
					if (typeof draftSession.getDiffModel === 'function') {
						var dm = draftSession.getDiffModel();
						if (dm && Array.isArray(dm.items)) items = dm.items;
					} else if (typeof draftSession.listDrafts === 'function') {
						items = draftSession.listDrafts();
					} else if (typeof draftSession.getDiff === 'function') {
						var d0 = draftSession.getDiff();
						if (d0 && Array.isArray(d0.items)) items = d0.items;
					}
					if (Array.isArray(items)) {
						for (var i = 0; i < items.length; i++) {
							if (items[i] && !inArr(CORE_PREF_FIELDS, items[i].field)) n += 1;
						}
					}
				} catch (eD) {}
			}
			return n;
		}

		function revertDraftSessionFields(fields) {
			var reverted = [];
			if (!draftSession || !Array.isArray(fields) || !fields.length) return reverted;
			var revertFn = typeof draftSession.revertDraft === 'function'
				? draftSession.revertDraft
				: (typeof draftSession.revert === 'function' ? draftSession.revert : null);
			if (!revertFn) return reverted;
			for (var i = 0; i < fields.length; i++) {
				var f = fields[i];
				try {
					var r = revertFn.call(draftSession, f);
					if (r && (r.ok || (Array.isArray(r.removed) && r.removed.length > 0))) reverted.push(f);
				} catch (eRev) {}
			}
			return reverted;
		}

		function isCronDirty() {
			for (var i = 0; i < CRON_FIELDS.length; i++) {
				var k = CRON_FIELDS[i];
				if (nstr(draftCron[k]) !== nstr(savedCron[k])) return true;
			}
			return false;
		}

		function getCoreDraftDiff() {
			var changes = [];
			var needsFullRestart = false;
			for (var i = 0; i < CORE_PREF_FIELDS.length; i++) {
				var f = CORE_PREF_FIELDS[i];
				var before = nstr(savedCore[f]);
				var after = nstr(draftCore[f]);
				if (before !== after) {
					var isPerf = own(PERF_META, f);
					var rs = isPerf ? PERF_META[f].restartScope : 'save_only';
					if (rs === 'full_restart') needsFullRestart = true;
					changes.push({
						field: f,
						label: isPerf ? PERF_META[f].label : STARTUP_SKIP_META[f].label,
						category: isPerf ? 'performance' : 'startup_check',
						before: before,
						after: after,
						restartScope: rs,
						page: '#core'
					});
				}
			}
			return redactTree({
				dirty: changes.length > 0,
				count: changes.length,
				changes: changes,
				restartScope: changes.length === 0 ? 'none' : (needsFullRestart ? 'full_restart' : 'save_only'),
				unrelatedDraftCount: countUncommittedExternalDrafts(),
				perNodeProtocolTfoUnchanged: true,
				internalOptKeysUnchanged: true
			}, extraSecrets);
		}

		function isDirty() {
			return isCronDirty() || getCoreDraftDiff().dirty || pendingRebootConfirm !== null ||
				activeRebootId !== null || activeScheduleSaveId !== null;
		}

		function getRebootJobs() {
			var out = [];
			for (var i = 0; i < cronJobs.length; i++) {
				if (cronJobs[i] && cronJobs[i].id === REBOOT_CRON_ID) out.push(deepClone(cronJobs[i]));
			}
			return out;
		}

		function getOtherCronJobs() {
			var out = [];
			for (var i = 0; i < cronJobs.length; i++) {
				if (cronJobs[i] && cronJobs[i].id !== REBOOT_CRON_ID) out.push(deepClone(cronJobs[i]));
			}
			return out;
		}

		/* ---------------- Schedule Editing & Save (Strictly Scoped + RequestId Dedup) ---------------- */

		function setCronField(field, value) {
			if (!inArr(CRON_FIELDS, field)) {
				return redactTree({ok: false, code: 'UNKNOWN_CRON_FIELD', field: nstr(field)}, extraSecrets);
			}
			var v = nstr(value);
			draftCron[field] = v;
			lastCronNotice = null;
			return redactTree({
				ok: true,
				field: field,
				value: v,
				visibleFields: getVisibleCronFields(draftCron),
				hiddenFieldsPreserved: true,
				validation: validateCronSchedule(draftCron, extraSecrets)
			}, extraSecrets);
		}

		function setCronMode(modeVal) { return setCronField('ss_reboot_check', modeVal); }
		function setIntervalUnit(unitVal) { return setCronField('ss_basic_inter_pre', unitVal); }

		function resetCronDraft() {
			draftCron = deepClone(savedCron);
			lastCronNotice = {kind: 'info', message: '已重置定时重启表单草稿为当前已保存计划。'};
			return redactTree({ok: true, dirty: false, schedule: deepClone(draftCron)}, extraSecrets);
		}

		/* Redact plaintext ss_basic_custom BEFORE Base64-encoding for all public/sanitized outputs! */
		function buildSafeNextCronKv(schedule) {
			var kv = {};
			for (var i = 0; i < CRON_FIELDS.length; i++) {
				var k = CRON_FIELDS[i];
				kv[k] = k === 'ss_basic_custom'
					? encodeSafeCustomForPublicKv(schedule[k], extraSecrets)
					: redactText(nstr(schedule[k]), extraSecrets);
			}
			return kv;
		}

		function previewScheduleSave() {
			var exprRes = buildCronExpression(draftCron, extraSecrets);
			var nextPreview = computeNextRun(nowProvider(), routerTz, draftCron, {secrets: extraSecrets});
			var changedFields = [];
			for (var i = 0; i < CRON_FIELDS.length; i++) {
				var k = CRON_FIELDS[i];
				if (nstr(draftCron[k]) !== nstr(savedCron[k])) {
					changedFields.push({field: k, before: nstr(savedCron[k]), after: nstr(draftCron[k])});
				}
			}
			if (!exprRes.ok) {
				return redactTree({
					ok: false,
					blocked: true,
					code: exprRes.errors[0] ? exprRes.errors[0].code : 'INVALID_SCHEDULE',
					scope: ['cron.reboot'],
					errors: exprRes.errors,
					fieldErrors: exprRes.fieldErrors,
					savedScheduleUnchanged: true,
					unrelatedDraftsSubmitted: false,
					rebootTriggered: false
				}, extraSecrets);
			}
			return redactTree({
				ok: true,
				blocked: false,
				scope: ['cron.reboot'],
				cronExpression: exprRes.expression,
				cruLine: exprRes.cruLine,
				jobCount: exprRes.jobCount,
				humanSchedule: exprRes.humanSchedule,
				nextRun: nextPreview.nextRun,
				tzKnown: nextPreview.tzKnown,
				nextRunConfidence: nextPreview.nextRunConfidence,
				changedFields: changedFields,
				nextCronKv: buildSafeNextCronKv(draftCron),
				unrelatedDraftsSubmitted: false,
				unrelatedDraftCountPreserved: countUncommittedExternalDrafts(),
				rebootTriggered: false,
				planRevisionUnchanged: true,
				activeOutboundUnchanged: true,
				internalOptKeysUnchanged: true
			}, extraSecrets);
		}

		function commitScheduleSnapshot(snapshotCron, prev) {
			savedCron = deepClone(snapshotCron);
			var preservedOthers = getOtherCronJobs();
			if (prev.jobCount === 1 && prev.cronExpression) {
				preservedOthers.push({
					id: REBOOT_CRON_ID,
					kind: 'reboot',
					expression: prev.cronExpression,
					command: REBOOT_CRON_CMD
				});
			}
			cronJobs = preservedOthers;
			accounting.scheduleSaves += 1;

			var readback = {
				savedAtMs: nowProvider(),
				mode: savedCron.ss_reboot_check,
				cronExpression: prev.cronExpression,
				cruLine: prev.cruLine,
				rebootJobCount: getRebootJobs().length,
				otherCronJobs: getOtherCronJobs(),
				planRevision: planMeta.savedRevision,
				loadedRevision: planMeta.loadedRevision,
				activeOutbound: planMeta.activeOutbound,
				internalOptValues: deepClone(internalOptState.values),
				unrelatedDraftsSubmitted: false,
				rebootTriggered: false
			};
			lastCronReadback = readback;
			lastCronNotice = {
				kind: 'info',
				message: prev.jobCount === 0
					? '已关闭定时重启（当前重启任务 0 条）；订阅与规则更新计划、活动出口及其他草稿均未改动。'
					: '已保存定时重启计划（' + prev.cronExpression + '，有效重启任务 1 条）；未触发立即重启，其他草稿与活动出口未改动。'
			};
			return readback;
		}

		function taskOutcome(value, id) {
			if (!isObj(value) || (own(value, 'requestId') && value.requestId !== id)) return 'pending';
			if (value.state === 'in_progress') return 'in_progress';
			if (value.state === 'failed') return 'failed';
			if (own(value, 'state') && value.state !== 'succeeded') return 'pending';
			if (value.ok === false || value.saved === false) return 'failed';
			if (own(value, 'ok') && value.ok !== true) return 'pending';
			return value.ok === true || value.state === 'succeeded' ? 'succeeded' : 'pending';
		}

		function saveSchedule(opts) {
			opts = isObj(opts) ? opts : {};
			var reqId = trimStr(opts.requestId || '');
			if (reqId && own(scheduleTasksById, reqId)) {
				accounting.scheduleSaveDeduplicated += 1;
				var existing = scheduleTasksById[reqId];
				return redactTree(mergeObj(existing.response, {deduplicated: true, requestId: reqId}), extraSecrets);
			}
			if (activeScheduleSaveId && own(scheduleTasksById, activeScheduleSaveId)) {
				var curSched = scheduleTasksById[activeScheduleSaveId];
				if (curSched.state === 'in_progress' || curSched.state === 'disconnected_pending_query') {
					accounting.scheduleSaveDeduplicated += 1;
					return redactTree({
						ok: true,
						saved: false,
						deduplicated: true,
						code: 'SCHEDULE_SAVE_ALREADY_ACTIVE',
						requestId: curSched.requestId,
						state: curSched.state,
						unrelatedDraftsSubmitted: false,
						rebootTriggered: false
					}, extraSecrets);
				}
			}

			var prev = previewScheduleSave();
			if (!prev.ok) {
				lastCronNotice = {
					kind: 'error',
					message: '定时重启参数校验未通过，已保留原有已保存计划：' + (prev.errors[0] ? prev.errors[0].message : '请修正标红项')
				};
				return redactTree({
					ok: false,
					saved: false,
					blocked: true,
					code: prev.code,
					errors: prev.errors,
					fieldErrors: prev.fieldErrors,
					savedScheduleUnchanged: true,
					rebootJobCount: getRebootJobs().length,
					otherCronJobsCount: getOtherCronJobs().length,
					unrelatedDraftsSubmitted: false,
					rebootTriggered: false
				}, extraSecrets);
			}

			if (!reqId) {
				scheduleReqSeq += 1;
				reqId = 'cs_' + String(planMeta.savedRevision) + '_' + String(scheduleReqSeq);
			}
			var snapshotCron = deepClone(draftCron);

			var outcome = opts.simulateDisconnect === true ? 'pending' : 'succeeded';
			var execRes;
			if (scheduleExecutor && outcome !== 'pending') {
				try {
					execRes = scheduleExecutor({
						requestId: reqId, scope: 'cron.reboot',
						cronKv: deepClone(prev.nextCronKv), expression: prev.cronExpression,
						cruLine: prev.cruLine, jobCount: prev.jobCount
					});
				} catch (err) { execRes = null; }
				outcome = taskOutcome(execRes, reqId);
			}
			if (outcome === 'pending') {
				var discResp = {
					ok: true,
					saved: false,
					deduplicated: false,
					requestId: reqId,
					state: 'disconnected_pending_query',
					scope: ['cron.reboot'],
					unrelatedDraftsSubmitted: false,
					rebootTriggered: false
				};
				scheduleTasksById[reqId] = {
					requestId: reqId,
					state: 'disconnected_pending_query',
					snapshotCron: snapshotCron,
					prev: prev,
					response: discResp
				};
				activeScheduleSaveId = reqId;
				lastCronNotice = {kind: 'warn', message: '保存计划连接中断，请使用原任务号 ' + reqId + ' 查询结果，切勿重复写入。'};
				return redactTree(discResp, extraSecrets);
			}

			if (scheduleExecutor) {
				if (outcome === 'in_progress') {
					var progResp = {
						ok: true,
						saved: false,
						deduplicated: false,
						requestId: reqId,
						state: 'in_progress',
						scope: ['cron.reboot'],
						unrelatedDraftsSubmitted: false,
						rebootTriggered: false
					};
					scheduleTasksById[reqId] = {
						requestId: reqId,
						state: 'in_progress',
						snapshotCron: snapshotCron,
						prev: prev,
						response: progResp
					};
					activeScheduleSaveId = reqId;
					return redactTree(progResp, extraSecrets);
				}
				if (outcome === 'failed') {
					var errMsg = redactText(nstr(execRes.message || '保存定时重启计划失败，原有任务保持不变。'), extraSecrets);
					lastCronNotice = {kind: 'error', message: errMsg};
					var failResp = {
						ok: false,
						saved: false,
						blocked: true,
						requestId: reqId,
						state: 'failed',
						code: trimStr(execRes.code || 'SCHEDULE_SAVE_FAILED'),
						message: errMsg,
						savedScheduleUnchanged: true,
						rebootJobCount: getRebootJobs().length,
						otherCronJobsCount: getOtherCronJobs().length,
						unrelatedDraftsSubmitted: false,
						rebootTriggered: false
					};
					scheduleTasksById[reqId] = {
						requestId: reqId,
						state: 'failed',
						snapshotCron: snapshotCron,
						prev: prev,
						response: failResp
					};
					return redactTree(failResp, extraSecrets);
				}
			}

			var readback = commitScheduleSnapshot(snapshotCron, prev);
			var okResp = {
				ok: true,
				saved: true,
				blocked: false,
				deduplicated: false,
				requestId: reqId,
				state: 'succeeded',
				scope: ['cron.reboot'],
				cronExpression: prev.cronExpression,
				cruLine: prev.cruLine,
				rebootJobCount: readback.rebootJobCount,
				otherCronJobsCount: readback.otherCronJobs.length,
				nextCronKv: prev.nextCronKv,
				readback: readback,
				unrelatedDraftsSubmitted: false,
				rebootTriggered: false,
				planRevisionUnchanged: true,
				activeOutboundUnchanged: true,
				internalOptKeysUnchanged: true
			};
			scheduleTasksById[reqId] = {
				requestId: reqId,
				state: 'succeeded',
				snapshotCron: snapshotCron,
				prev: prev,
				response: okResp
			};
			activeScheduleSaveId = null;
			return redactTree(okResp, extraSecrets);
		}

		function queryScheduleSaveTask(requestId, remoteOutcome) {
			var reqId = trimStr(requestId || activeScheduleSaveId || '');
			if (!reqId || !own(scheduleTasksById, reqId)) {
				return redactTree({ok: false, found: false, code: 'TASK_NOT_FOUND', requestId: reqId}, extraSecrets);
			}
			var rec = scheduleTasksById[reqId];
			var outcome = taskOutcome(remoteOutcome, reqId);
			if (outcome !== 'pending' && (rec.state === 'in_progress' || rec.state === 'disconnected_pending_query')) {
				if (outcome === 'in_progress') {
					rec.response.state = rec.state = 'in_progress';
				} else if (outcome === 'failed') {
					rec.state = 'failed';
					activeScheduleSaveId = null;
					var failMsg = redactText(nstr(remoteOutcome.message || '保存计划失败，原有计划保持不变。'), extraSecrets);
					rec.response = {
						ok: false,
						saved: false,
						requestId: reqId,
						state: 'failed',
						code: trimStr(remoteOutcome.code || 'SCHEDULE_SAVE_FAILED'),
						message: failMsg,
						savedScheduleUnchanged: true,
						rebootJobCount: getRebootJobs().length,
						otherCronJobsCount: getOtherCronJobs().length,
						unrelatedDraftsSubmitted: false,
						rebootTriggered: false
					};
					lastCronNotice = {kind: 'error', message: failMsg};
				} else {
					rec.state = 'succeeded';
					activeScheduleSaveId = null;
					var rb = commitScheduleSnapshot(rec.snapshotCron, rec.prev);
					rec.response = {
						ok: true,
						saved: true,
						requestId: reqId,
						state: 'succeeded',
						scope: ['cron.reboot'],
						cronExpression: rec.prev.cronExpression,
						cruLine: rec.prev.cruLine,
						rebootJobCount: rb.rebootJobCount,
						otherCronJobsCount: rb.otherCronJobs.length,
						nextCronKv: rec.prev.nextCronKv,
						readback: rb,
						unrelatedDraftsSubmitted: false,
						rebootTriggered: false,
						planRevisionUnchanged: true,
						activeOutboundUnchanged: true,
						internalOptKeysUnchanged: true
					};
				}
			}
			return redactTree({
				ok: true,
				found: true,
				reExecuted: false,
				requestId: reqId,
				state: rec.state,
				result: deepClone(rec.response)
			}, extraSecrets);
		}

		/* ---------------- Immediate Reboot (Strictly Separated + Full In-Flight Dedup) ---------------- */

		function findConflictingActiveTask() {
			for (var i = 0; i < activeExternalTasks.length; i++) {
				var t = activeExternalTasks[i];
				if (t && (t.state === 'running' || t.state === 'in_progress')) return deepClone(t);
			}
			return null;
		}

		function nextRebootRequestId() {
			rebootReqSeq += 1;
			return 'rb_' + String(planMeta.savedRevision) + '_' + String(rebootReqSeq);
		}

		function buildRebootReadback(ok, failureReason, raw, task) {
			return {
				verified: false,
				executedSavedRevision: own(raw, 'executedSavedRevision') ? raw.executedSavedRevision : task.savedRevision,
				uncommittedDraftsApplied: own(raw, 'uncommittedDraftsApplied') ? raw.uncommittedDraftsApplied : false,
				failureReason: ok === true ? null : redactText(nstr(failureReason || '重启后运行态核验未通过'), extraSecrets),
				recoveryLink: {
					label: '查看记录与回退 / 日志排查（#main）',
					hash: '#main',
					params: filterNavParams({'return': 'cron', focus: 'recovery'})
				}
			};
		}

		function settleReboot(task, result, outcome) {
			if (outcome === 'pending' || outcome === 'in_progress') {
				task.disconnected = outcome === 'pending';
				task.state = task.disconnected ? 'disconnected_pending_query' : 'in_progress';
				task.readback = null;
				activeRebootId = task.requestId;
				if (task.disconnected) lastCronNotice = {
					kind: 'warn', message: '重启结果未确认，请使用原任务号 ' + task.requestId + ' 查询，切勿重复重启。'
				};
				return;
			}
			var raw = isObj(result.readback) ? result.readback : {};
			var proc = isObj(raw.processStatus) ? raw.processStatus : {};
			var path = isObj(raw.actualPath) ? raw.actualPath : {};
			var conflict = (own(raw, 'executedSavedRevision') && raw.executedSavedRevision !== task.savedRevision) ||
				(own(raw, 'uncommittedDraftsApplied') && raw.uncommittedDraftsApplied !== false) ||
				proc.running === false || path.fullRestart === false ||
				(own(path, 'mode') && path.mode !== planMeta.mode) ||
				(own(path, 'dnsPlan') && path.dnsPlan !== planMeta.dnsPlan) ||
				(own(path, 'activeOutbound') && path.activeOutbound !== planMeta.activeOutbound);
			var ok = outcome === 'succeeded' && !conflict;
			var rb = buildRebootReadback(ok, result.failureReason || raw.failureReason, raw, task);
			rb.verified = ok && raw.verified !== false && proc.running === true && typeof proc.core === 'string' && !!trimStr(proc.core) && (path.mode !== '7' || proc.core === 'xray') &&
				path.fullRestart === true && path.mode === planMeta.mode && path.activeOutbound === planMeta.activeOutbound &&
				path.dnsPlan === planMeta.dnsPlan && raw.executedSavedRevision === task.savedRevision &&
				raw.uncommittedDraftsApplied === false;
			rb.processStatus = deepClone(proc);
			rb.actualPath = deepClone(path);
			task.readback = rb;
			task.disconnected = false;
			task.state = ok ? 'succeeded' : 'failed';
			task.completedAtMs = nowProvider();
			if (activeRebootId === task.requestId) activeRebootId = null;
			lastCronNotice = {
				kind: rb.verified ? 'info' : (ok ? 'warn' : 'error'),
				message: rb.verified ? '立即重启已完成，进程与路径回读正常。' :
					(ok ? '已收到重启回执，运行态尚未核实。' : '立即重启失败：' + rb.failureReason)
			};
		}

		function findActiveInFlightReboot() {
			if (!activeRebootId || !own(rebootTasksById, activeRebootId)) return null;
			var t = rebootTasksById[activeRebootId];
			if (t && (t.state === 'in_progress' || t.state === 'disconnected_pending_query' || t.state === 'queued')) {
				return t;
			}
			return null;
		}

		function requestImmediateReboot(opts) {
			opts = isObj(opts) ? opts : {};
			accounting.rebootRequests += 1;
			if (!planMeta.serviceRunning) {
				accounting.rebootBlocked += 1;
				lastCronNotice = {
					kind: 'error',
					message: '服务当前已停用，禁止触发立即重启；请先在方案总览启用插件后再操作。'
				};
				return redactTree({
					ok: false,
					blocked: true,
					code: 'SERVICE_STOPPED_CANNOT_REBOOT',
					message: lastCronNotice.message,
					executions: rebootExecutionCount
				}, extraSecrets);
			}

			/* Deduplicate against any existing active/in-flight/disconnected/queued reboot task! */
			var activeTask = findActiveInFlightReboot();
			if (activeTask) {
				accounting.rebootDeduplicated += 1;
				return redactTree({
					ok: true,
					deduplicated: true,
					code: 'REBOOT_ALREADY_ACTIVE',
					task: deepClone(activeTask),
					executions: rebootExecutionCount
				}, extraSecrets);
			}

			var explicitReqId = trimStr(opts.requestId || '');
			if (explicitReqId && own(rebootTasksById, explicitReqId)) {
				accounting.rebootDeduplicated += 1;
				return redactTree({
					ok: true,
					deduplicated: true,
					task: deepClone(rebootTasksById[explicitReqId]),
					executions: rebootExecutionCount
				}, extraSecrets);
			}

			/* Reuse existing open confirmation handle rather than minting a duplicate confirmation ID! */
			if (pendingRebootConfirm && (!explicitReqId || explicitReqId === pendingRebootConfirm.requestId)) {
				accounting.rebootDeduplicated += 1;
				return redactTree({
					ok: true,
					deduplicated: true,
					confirmationRequired: true,
					pendingConfirm: deepClone(pendingRebootConfirm),
					executions: rebootExecutionCount
				}, extraSecrets);
			}

			var reqId = explicitReqId || nextRebootRequestId();
			var conflict = findConflictingActiveTask();
			var uncommitted = countUncommittedExternalDrafts() + (isCronDirty() ? 1 : 0) + (getCoreDraftDiff().dirty ? 1 : 0);
			pendingRebootConfirm = {
				requestId: reqId,
				savedRevision: planMeta.savedRevision,
				loadedRevision: planMeta.loadedRevision,
				activeOutbound: planMeta.activeOutbound,
				interruptionWarning: '立即重启会短暂中断当前代理连接（Fail-Closed 保护重启），且仅按已保存版本 R' + String(planMeta.savedRevision) + ' 执行，不会提交任何未保存草稿。',
				uncommittedDraftsPresent: uncommitted > 0,
				uncommittedDraftCount: uncommitted,
				conflictTask: conflict,
				collisionPolicy: opts.collisionPolicy === 'queue' ? 'queue' : 'reject',
				requestedAtMs: nowProvider()
			};
			lastCronNotice = {
				kind: 'warn',
				message: '请确认立即重启影响（将按已保存版本 R' + String(planMeta.savedRevision) + ' 执行，不携带未保存草稿）。'
			};
			return redactTree({
				ok: true,
				confirmationRequired: true,
				pendingConfirm: deepClone(pendingRebootConfirm),
				executions: rebootExecutionCount
			}, extraSecrets);
		}

		function cancelImmediateReboot() {
			var had = pendingRebootConfirm !== null;
			pendingRebootConfirm = null;
			lastCronNotice = {kind: 'info', message: '已取消立即重启操作，当前运行服务未受影响。'};
			return redactTree({
				ok: true,
				cancelled: had,
				executions: rebootExecutionCount
			}, extraSecrets);
		}

		function runRebootExecutorForTask(task, opts) {
			opts = isObj(opts) ? opts : {};
			if (task.executedOnce) {
				accounting.rebootDeduplicated += 1;
				return deepClone(task);
			}
			task.executedOnce = true;
			rebootExecutionCount += 1;
			accounting.rebootExecutions += 1;

			var result = null;
			if (opts.simulateDisconnect !== true) {
				try {
					result = rebootExecutor ? rebootExecutor({
						requestId: task.requestId, savedRevision: task.savedRevision,
						uncommittedDraftsIncluded: false
					}) : {ok: true};
				} catch (err) { result = null; }
			}
			settleReboot(task, result, taskOutcome(result, task.requestId));
			return deepClone(task);
		}

		function confirmImmediateReboot(opts) {
			opts = isObj(opts) ? opts : {};
			if (opts.confirmed !== true) {
				return redactTree({
					ok: false,
					blocked: true,
					code: 'CONFIRMATION_REQUIRED',
					message: '必须明确确认中断影响后才可执行立即重启。',
					executions: rebootExecutionCount
				}, extraSecrets);
			}
			if (!planMeta.serviceRunning) {
				accounting.rebootBlocked += 1;
				pendingRebootConfirm = null;
				return redactTree({
					ok: false,
					blocked: true,
					code: 'SERVICE_STOPPED_CANNOT_REBOOT',
					message: '服务当前已停用，禁止触发立即重启。',
					executions: rebootExecutionCount
				}, extraSecrets);
			}

			var reqId = trimStr(opts.requestId || (pendingRebootConfirm ? pendingRebootConfirm.requestId : '') || '');
			if (reqId && own(rebootTasksById, reqId)) {
				accounting.rebootDeduplicated += 1;
				pendingRebootConfirm = null;
				return redactTree({
					ok: true,
					deduplicated: true,
					task: deepClone(rebootTasksById[reqId]),
					executions: rebootExecutionCount
				}, extraSecrets);
			}
			var activeTask = findActiveInFlightReboot();
			if (activeTask) {
				accounting.rebootDeduplicated += 1;
				pendingRebootConfirm = null;
				return redactTree({
					ok: true,
					deduplicated: true,
					code: 'REBOOT_ALREADY_ACTIVE',
					task: deepClone(activeTask),
					executions: rebootExecutionCount
				}, extraSecrets);
			}
			if (!reqId) reqId = nextRebootRequestId();

			var policy = opts.collisionPolicy || (pendingRebootConfirm ? pendingRebootConfirm.collisionPolicy : 'reject');
			var conflict = findConflictingActiveTask();
			pendingRebootConfirm = null;

			if (conflict) {
				if (policy === 'queue') {
					var qTask = {
						requestId: reqId,
						savedRevision: planMeta.savedRevision,
						uncommittedDraftsApplied: false,
						state: 'queued',
						queuedBehind: conflict,
						executedOnce: false,
						disconnected: false,
						createdAtMs: nowProvider(),
						completedAtMs: null,
						readback: null
					};
					rebootTasksById[reqId] = qTask;
					rebootTaskOrder.unshift(reqId);
					activeRebootId = reqId;
					lastCronNotice = {
						kind: 'warn',
						message: '当前存在进行中的同步/更新任务（' + nstr(conflict.label || conflict.id) + '），重启任务 ' + reqId + ' 已排队等待。'
					};
					return redactTree({
						ok: true,
						queued: true,
						code: 'TASK_COLLISION_QUEUED',
						task: deepClone(qTask),
						executions: rebootExecutionCount
					}, extraSecrets);
				}
				accounting.rebootBlocked += 1;
				lastCronNotice = {
					kind: 'error',
					message: '检测到正在执行的同步/更新任务（' + nstr(conflict.label || conflict.id) + '），已拒绝并发重启，请等待该任务完成后重试。'
				};
				return redactTree({
					ok: false,
					blocked: true,
					code: 'TASK_COLLISION_REJECTED',
					conflictTask: conflict,
					message: lastCronNotice.message,
					executions: rebootExecutionCount
				}, extraSecrets);
			}

			var task = {
				requestId: reqId,
				savedRevision: planMeta.savedRevision,
				uncommittedDraftsApplied: false,
				state: 'in_progress',
				queuedBehind: null,
				executedOnce: false,
				disconnected: false,
				createdAtMs: nowProvider(),
				completedAtMs: null,
				readback: null
			};
			rebootTasksById[reqId] = task;
			rebootTaskOrder.unshift(reqId);
			var settled = runRebootExecutorForTask(task, opts);
			return redactTree({
				ok: settled.state !== 'failed',
				deduplicated: false,
				task: settled,
				executions: rebootExecutionCount
			}, extraSecrets);
		}

		function queryRebootTask(requestId, remoteOutcome) {
			var reqId = trimStr(requestId || activeRebootId || (rebootTaskOrder[0] || ''));
			if (!reqId || !own(rebootTasksById, reqId)) {
				return redactTree({ok: false, found: false, code: 'TASK_NOT_FOUND', requestId: reqId}, extraSecrets);
			}
			var task = rebootTasksById[reqId];
			var outcome = taskOutcome(remoteOutcome, reqId);
			if (outcome !== 'pending' && (task.state === 'disconnected_pending_query' || task.state === 'in_progress' ||
				(task.state === 'succeeded' && rebootTaskOrder[0] === reqId && !task.readback.verified && outcome === 'succeeded' && isObj(remoteOutcome.readback)))) {
				settleReboot(task, remoteOutcome, outcome);
			}
			return redactTree({
				ok: true,
				found: true,
				reExecuted: false,
				task: deepClone(task),
				executions: rebootExecutionCount
			}, extraSecrets);
		}

		function reconnectRebootTask(requestId, remoteOutcome) {
			var res = queryRebootTask(requestId, remoteOutcome);
			if (res.found) {
				lastCronNotice = {
					kind: res.task.state === 'succeeded' ? 'info' : 'warn',
					message: '断线重连已按原任务号 ' + res.task.requestId + ' 查询状态（' + res.task.state + '），未重复触发重启。'
				};
			}
			return res;
		}

		function setActiveExternalTasks(tasks) {
			activeExternalTasks = Array.isArray(tasks) ? deepClone(tasks) : [];
			return redactTree({ok: true, activeTaskCount: activeExternalTasks.length}, extraSecrets);
		}

		function advanceRebootQueue(opts) {
			if (!activeRebootId || !own(rebootTasksById, activeRebootId)) {
				return redactTree({ok: false, code: 'NO_QUEUED_REBOOT', executions: rebootExecutionCount}, extraSecrets);
			}
			var task = rebootTasksById[activeRebootId];
			if (task.state !== 'queued') {
				return redactTree({ok: false, code: 'NOT_QUEUED', task: deepClone(task), executions: rebootExecutionCount}, extraSecrets);
			}
			var conflict = findConflictingActiveTask();
			if (conflict) {
				return redactTree({ok: false, blocked: true, code: 'STILL_COLLIDING', conflictTask: conflict, executions: rebootExecutionCount}, extraSecrets);
			}
			var settled = runRebootExecutorForTask(task, opts || {});
			return redactTree({ok: settled.state !== 'failed', task: settled, executions: rebootExecutionCount}, extraSecrets);
		}

		/* ---------------- Performance & Startup Check Editing (#core) ---------------- */

		function setCoreField(field, value) {
			if (inArr(INTERNAL_OPT_KEYS, field)) {
				lastCoreNotice = {
					kind: 'warn',
					message: '内部优化键 ' + field + ' 仅作诊断只读展示，不提供普通一键开启。'
				};
				return redactTree({
					ok: false,
					blocked: true,
					code: 'INTERNAL_OPT_READ_ONLY',
					field: field,
					message: lastCoreNotice.message
				}, extraSecrets);
			}
			if (!inArr(CORE_PREF_FIELDS, field)) {
				return redactTree({ok: false, code: 'UNKNOWN_CORE_FIELD', field: nstr(field)}, extraSecrets);
			}
			var nextVal = (value === true || nstr(value) === '1') ? '1' : '0';
			draftCore[field] = nextVal;
			lastCoreNotice = null;
			return redactTree({
				ok: true,
				field: field,
				value: nextVal,
				diff: getCoreDraftDiff(),
				perNodeProtocolTfoUnchanged: true,
				internalOptKeysUnchanged: true
			}, extraSecrets);
		}

		function stageCoreToDraft() {
			var diff = getCoreDraftDiff();
			var staged = [];
			if (draftSession && typeof draftSession.setIntent === 'function') {
				for (var i = 0; i < diff.changes.length; i++) {
					var ch = diff.changes[i];
					draftSession.setIntent({
						field: ch.field,
						label: redactText(ch.label, extraSecrets),
						before: redactText(ch.before, extraSecrets),
						after: redactText(ch.after, extraSecrets),
						page: '#core',
						object: ch.category === 'performance' ? '性能选项' : '启动检查跳过开关',
						scope: 'core.prefs',
						actionSave: 'save_only',
						actionApply: ch.restartScope === 'full_restart' ? 'full_restart' : 'save_only'
					});
					staged.push(ch.field);
					if (!inArr(stagedCoreFields, ch.field)) stagedCoreFields.push(ch.field);
				}
				var toClear = [];
				for (var j = 0; j < CORE_PREF_FIELDS.length; j++) {
					var cf = CORE_PREF_FIELDS[j];
					if (!inArr(staged, cf) && inArr(stagedCoreFields, cf)) toClear.push(cf);
				}
				revertDraftSessionFields(toClear);
			}
			accounting.coreStaged += staged.length;
			lastCoreNotice = {
				kind: 'info',
				message: diff.count === 0
					? '性能与启动参数当前无未保存差异。'
					: '已将 ' + diff.count + ' 项性能与启动变更纳入统一差异预览（不提交定时重启或其他页面草稿）。'
			};
			return redactTree({
				ok: true,
				stagedFields: staged,
				stagedCount: staged.length,
				diff: diff,
				unrelatedDraftsPreserved: true,
				cronScheduleUntouched: true
			}, extraSecrets);
		}

		function cancelCoreDraft() {
			draftCore = deepClone(savedCore);
			var reverted = revertDraftSessionFields(CORE_PREF_FIELDS);
			stagedCoreFields = [];
			lastCoreNotice = {kind: 'info', message: '已撤销性能与启动草稿；其他页面草稿与定时重启计划保持不变。'};
			return redactTree({
				ok: true,
				dirty: false,
				revertedFields: reverted,
				unrelatedDraftsPreserved: true,
				cronScheduleUntouched: true
			}, extraSecrets);
		}

		function setRuntimeContext(patch) {
			patch = isObj(patch) ? patch : {};
			if (patch.serviceRunning !== undefined) {
				planMeta.serviceRunning = isServiceRunning(patch.serviceRunning);
				if (!planMeta.serviceRunning) {
					pendingRebootConfirm = null;
					var waiting = findActiveInFlightReboot();
					if (waiting && waiting.state === 'queued') {
						waiting.state = 'cancelled';
						waiting.code = 'SERVICE_STOPPED_CANNOT_REBOOT';
						waiting.completedAtMs = nowProvider();
						activeRebootId = null;
						accounting.rebootBlocked += 1;
						lastCronNotice = {kind: 'warn', message: '服务已停用，排队中的重启已取消。'};
					}
				}
			}
			if (patch.mode !== undefined) planMeta.mode = nstr(patch.mode);
			if (patch.protocolType !== undefined) planMeta.protocolType = nstr(patch.protocolType);
			if (patch.proxyIpv6 !== undefined) planMeta.proxyIpv6 = nstr(patch.proxyIpv6);
			if (patch.ipv6RuntimeMode !== undefined) planMeta.ipv6RuntimeMode = trimStr(patch.ipv6RuntimeMode);
			if (patch.ipv6Outbound !== undefined) planMeta.ipv6Outbound = trimStr(patch.ipv6Outbound);
			if (patch.hasRejectIpv6Rule !== undefined) planMeta.hasRejectIpv6Rule = Boolean(patch.hasRejectIpv6Rule);
			if (patch.hasNodeIpv6Rule !== undefined) planMeta.hasNodeIpv6Rule = Boolean(patch.hasNodeIpv6Rule);
			if (patch.hasPerRuleIpv6 !== undefined) planMeta.hasPerRuleIpv6 = Boolean(patch.hasPerRuleIpv6);
			if (Array.isArray(patch.shuntRules)) planMeta.shuntRules = deepClone(patch.shuntRules);
			if (patch.runningDedicatedV6 !== undefined) planMeta.runningDedicatedV6 = Boolean(patch.runningDedicatedV6);
			if (patch.ipv6WaitState !== undefined) planMeta.ipv6WaitState = trimStr(patch.ipv6WaitState);
			if (patch.helperNodeRequired !== undefined) planMeta.helperNodeRequired = Boolean(patch.helperNodeRequired);
			if (patch.xrayApiReady !== undefined) planMeta.xrayApiReady = Boolean(patch.xrayApiReady);
			if (patch.statusMode !== undefined) planMeta.statusMode = trimStr(patch.statusMode);
			if (isObj(patch.startupRuntime)) startupRuntimeCtx = mergeObj(startupRuntimeCtx, patch.startupRuntime);
			if (isObj(patch.optSignals)) optSignals = deepClone(patch.optSignals);
			return redactTree({ok: true, planMeta: deepClone(planMeta)}, extraSecrets);
		}

		function getSanitizedKv() {
			var combined = mergeObj(rawKv, {});
			var i, k;
			for (i = 0; i < CRON_FIELDS.length; i++) {
				k = CRON_FIELDS[i];
				combined[k] = k === 'ss_basic_custom'
					? encodeSafeCustomForPublicKv(savedCron[k], extraSecrets)
					: redactText(nstr(savedCron[k]), extraSecrets);
			}
			for (i = 0; i < CORE_PREF_FIELDS.length; i++) {
				k = CORE_PREF_FIELDS[i];
				combined[k] = nstr(savedCore[k]);
			}
			for (i = 0; i < INTERNAL_OPT_KEYS.length; i++) {
				k = INTERNAL_OPT_KEYS[i];
				combined[k] = nstr(internalOptState.values[k]);
			}
			return redactTree(combined, extraSecrets);
		}

		function getCronViewModel() {
			var draftExpr = buildCronExpression(draftCron, extraSecrets);
			var savedExpr = buildCronExpression(savedCron, extraSecrets);
			var nextPreview = computeNextRun(nowProvider(), routerTz, draftCron, {secrets: extraSecrets});
			var savedPreview = computeNextRun(nowProvider(), routerTz, savedCron, {secrets: extraSecrets});
			var latestTask = rebootTaskOrder.length ? deepClone(rebootTasksById[rebootTaskOrder[0]]) : null;

			return redactTree({
				route: 'cron',
				edition: edition,
				arch: arch,
				schema: schema,
				routerTimezone: nextPreview.routerTimezone,
				tzKnown: nextPreview.tzKnown,
				nextRunConfidence: nextPreview.nextRunConfidence,
				tzOffsetMinutes: nextPreview.tzOffsetMinutes,
				nowFormatted: nextPreview.nowFormatted,
				dirty: isCronDirty(),
				draft: deepClone(draftCron),
				saved: deepClone(savedCron),
				visibleFields: getVisibleCronFields(draftCron),
				validation: {
					ok: draftExpr.ok,
					errors: draftExpr.errors,
					fieldErrors: draftExpr.fieldErrors,
					legacyNotes: draftExpr.legacyNotes,
					calendarNotes: nextPreview.calendarNotes
				},
				preview: {
					enabled: nextPreview.enabled,
					tzKnown: nextPreview.tzKnown,
					nextRunConfidence: nextPreview.nextRunConfidence,
					cronExpression: nextPreview.cronExpression,
					cruLine: nextPreview.cruLine,
					humanSchedule: nextPreview.humanSchedule,
					nextRun: nextPreview.nextRun,
					upcomingRuns: nextPreview.upcomingRuns,
					calendarGuarantee: nextPreview.calendarGuarantee
				},
				savedSummary: {
					enabled: savedExpr.enabled,
					cronExpression: savedExpr.expression,
					cruLine: savedExpr.cruLine,
					humanSchedule: savedExpr.humanSchedule,
					nextRun: savedPreview.nextRun
				},
				cronJobs: {
					rebootJobs: getRebootJobs(),
					rebootJobCount: getRebootJobs().length,
					otherJobs: getOtherCronJobs(),
					otherJobCount: getOtherCronJobs().length
				},
				serviceRunning: planMeta.serviceRunning,
				savedRevision: planMeta.savedRevision,
				loadedRevision: planMeta.loadedRevision,
				activeOutbound: planMeta.activeOutbound,
				activeExternalTasks: deepClone(activeExternalTasks),
				pendingRebootConfirm: pendingRebootConfirm ? deepClone(pendingRebootConfirm) : null,
				latestRebootTask: latestTask,
				lastReadback: lastCronReadback ? deepClone(lastCronReadback) : null,
				unrelatedDraftCount: countUncommittedExternalDrafts(),
				notice: lastCronNotice ? deepClone(lastCronNotice) : null,
				accounting: deepClone(accounting),
				links: {
					core: {hash: '#core', params: filterNavParams({'return': 'cron'})},
					main: {hash: '#main', params: filterNavParams({'return': 'cron', focus: 'recovery'})},
					logs: {hash: '#logs', params: filterNavParams({'return': 'cron'})}
				}
			}, extraSecrets);
		}

		function getCoreViewModel() {
			var diff = getCoreDraftDiff();
			var hotReload = evaluateHotReloadState({
				hotReloadPref: draftCore.ss_basic_shunt_hot_reload,
				mode: planMeta.mode,
				serviceRunning: planMeta.serviceRunning,
				proxyIpv6: planMeta.proxyIpv6,
				ipv6RuntimeMode: planMeta.ipv6RuntimeMode,
				ipv6Outbound: planMeta.ipv6Outbound,
				hasRejectIpv6Rule: planMeta.hasRejectIpv6Rule,
				hasNodeIpv6Rule: planMeta.hasNodeIpv6Rule,
				hasPerRuleIpv6: planMeta.hasPerRuleIpv6,
				rules: planMeta.shuntRules,
				runningDedicatedV6: planMeta.runningDedicatedV6,
				ipv6WaitState: planMeta.ipv6WaitState,
				helperNodeRequired: planMeta.helperNodeRequired,
				xrayApiReady: planMeta.xrayApiReady,
				changeRequiresFullRestart: diff.restartScope === 'full_restart'
			}, extraSecrets);

			var startup = evaluateStartupChecks(draftCore, mergeObj(startupRuntimeCtx, {
				statusMode: planMeta.statusMode
			}), extraSecrets);

			var internalOpts = evaluateInternalOptimizations(internalOptState, optSignals, extraSecrets);
			var currentProtoName = planMeta.mode === '7' ? 'Xray 分流模式（模式 7）' : (PROTOCOL_LABELS[planMeta.protocolType] || ('协议 ' + planMeta.protocolType));
			var mcoreActive = planMeta.mode !== '7' && planMeta.protocolType === '1' && arch !== 'arm';
			var tfoActive = (planMeta.mode === '7' || planMeta.protocolType === '0' || planMeta.protocolType === '3' || planMeta.protocolType === '4') && arch !== 'arm';

			var nodeHot = PERF_META.ss_basic_xray_node_hot_switch;
			var nodeHotReason = planMeta.mode === '7' ? '当前处于分流模式，仅保留此偏好。'
				: (!inArr(['0', '3', '4', '5', '8', '10'], planMeta.protocolType) ? '当前节点不适用 Xray 节点热切。'
				: (draftCore[nodeHot.field] !== '1' ? '未启用。切换时按运行条件评估轻量重载或完整重启。'
				: '已选择此偏好。切换前仍需核实本机 API、节点和前置链，保存偏好不会切换节点。'));
			var perfItems = [
				{
					field: 'ss_basic_mcore',
					label: PERF_META.ss_basic_mcore.label,
					checked: draftCore.ss_basic_mcore === '1',
					savedValue: savedCore.ss_basic_mcore,
					protocols: PERF_META.ss_basic_mcore.protocols,
					platformLimit: PERF_META.ss_basic_mcore.platformLimit,
					effectTiming: PERF_META.ss_basic_mcore.effectTiming,
					restartScope: 'full_restart',
					activeOnCurrentProtocol: mcoreActive,
					runtimeConditionNote: mcoreActive
						? '当前为 SSR 协议且非 arm 2.6 内核，重启后可启用 SSR 多核心。'
						: '当前运行环境为 ' + currentProtoName + '（架构 ' + arch + '，非适用条件），已保留用户偏好（' + (draftCore.ss_basic_mcore === '1' ? '开启' : '关闭') + '）且切换页面不改写；仅切换到 SSR 节点且非 arm 2.6 内核后生效。'
				},
				{
					field: 'ss_basic_tfo',
					label: PERF_META.ss_basic_tfo.label,
					checked: draftCore.ss_basic_tfo === '1',
					savedValue: savedCore.ss_basic_tfo,
					protocols: PERF_META.ss_basic_tfo.protocols,
					platformLimit: PERF_META.ss_basic_tfo.platformLimit,
					effectTiming: PERF_META.ss_basic_tfo.effectTiming,
					restartScope: 'full_restart',
					separateProtocolTfoNote: '与协议/节点自身 TFO 分开：例如 Hysteria2 订阅 TFO（ss_basic_hy2_tfo_switch=' + planMeta.perNodeProtocolTfo.hy2Switch + '，' + planMeta.perNodeProtocolTfo.hy2Label + '）及单节点参数不受本开关改写。',
					activeOnCurrentProtocol: tfoActive,
					runtimeConditionNote: tfoActive
						? '当前运行环境（' + currentProtoName + '，架构 ' + arch + '）支持全局 TFO；开启后将在下次启动时写入内核 tcp_fastopen=3 并下发给 SS/V2Ray/Xray，不改写节点独立协议 TFO。'
						: '当前运行环境为 ' + currentProtoName + '（架构 ' + arch + '），不适用 SS/V2Ray/Xray 全局 TFO；已保留用户偏好（' + (draftCore.ss_basic_tfo === '1' ? '开启' : '关闭') + '），切换页面不会改写，仅在切换到适用协议且非 arm 2.6 内核后生效。'
				},
				{
					field: 'ss_basic_shunt_hot_reload',
					label: PERF_META.ss_basic_shunt_hot_reload.label,
					checked: draftCore.ss_basic_shunt_hot_reload === '1',
					savedValue: savedCore.ss_basic_shunt_hot_reload,
					protocols: PERF_META.ss_basic_shunt_hot_reload.protocols,
					platformLimit: PERF_META.ss_basic_shunt_hot_reload.platformLimit,
					effectTiming: PERF_META.ss_basic_shunt_hot_reload.effectTiming,
					restartScope: 'save_only',
					hotReloadState: hotReload
				},
				{
					field: nodeHot.field, label: nodeHot.label,
					checked: draftCore[nodeHot.field] === '1',
					savedValue: savedCore[nodeHot.field],
					protocols: nodeHot.protocols, platformLimit: nodeHot.platformLimit,
					effectTiming: nodeHot.effectTiming, restartScope: nodeHot.restartScope,
					runtimeConditionNote: nodeHotReason
				}
			];

			return redactTree({
				route: 'core',
				edition: edition,
				arch: arch,
				schema: schema,
				lifecycle: lifecycle,
				currentMode: planMeta.mode,
				currentProtocolName: currentProtoName,
				dirty: diff.dirty,
				draft: deepClone(draftCore),
				saved: deepClone(savedCore),
				missingKeysDefaulted: missingCoreKeys.slice(),
				perNodeProtocolTfo: deepClone(planMeta.perNodeProtocolTfo),
				performance: {
					items: perfItems,
					hotReload: hotReload
				},
				startupChecks: startup,
				internalOptimizations: internalOpts,
				diff: diff,
				notice: lastCoreNotice ? deepClone(lastCoreNotice) : null,
				accounting: deepClone(accounting),
				links: {
					cron: {hash: '#cron', params: filterNavParams({'return': 'core'})},
					checks: startup.checksLink,
					main: {hash: '#main', params: filterNavParams({'return': 'core'})}
				}
			}, extraSecrets);
		}

		function getViewModel(route) {
			return route === 'core' ? getCoreViewModel() : getCronViewModel();
		}

		function navigateTo(targetHash, params) {
			if (!onNavigate) return false;
			onNavigate(nstr(targetHash), filterNavParams(params));
			return true;
		}

		return {
			getViewModel: getViewModel,
			getCronViewModel: getCronViewModel,
			getCoreViewModel: getCoreViewModel,
			getSanitizedKv: getSanitizedKv,
			setCronField: setCronField,
			setCronMode: setCronMode,
			setIntervalUnit: setIntervalUnit,
			resetCronDraft: resetCronDraft,
			previewScheduleSave: previewScheduleSave,
			saveSchedule: saveSchedule,
			queryScheduleSaveTask: queryScheduleSaveTask,
			requestImmediateReboot: requestImmediateReboot,
			confirmImmediateReboot: confirmImmediateReboot,
			cancelImmediateReboot: cancelImmediateReboot,
			queryRebootTask: queryRebootTask,
			reconnectRebootTask: reconnectRebootTask,
			setActiveExternalTasks: setActiveExternalTasks,
			advanceRebootQueue: advanceRebootQueue,
			setCoreField: setCoreField,
			getCoreDraftDiff: getCoreDraftDiff,
			stageCoreToDraft: stageCoreToDraft,
			cancelCoreDraft: cancelCoreDraft,
			setRuntimeContext: setRuntimeContext,
			isDirty: isDirty,
			isCronDirty: isCronDirty,
			navigateTo: navigateTo,
			getAccounting: function() { return deepClone(accounting); }
		};
	}

	/* ---------------- Strict No-innerHTML DOM Renderer ---------------- */

	function clearChildren(el) {
		while (el && el.firstChild) el.removeChild(el.firstChild);
	}

	function mkEl(doc, tag, className, text) {
		var el = doc.createElement(tag);
		if (className) el.className = className;
		if (text !== undefined && text !== null) el.textContent = String(text);
		return el;
	}

	function appendOptions(doc, sel, optionsList, currentVal, extraLegacyLabel) {
		var found = false;
		var cur = nstr(currentVal);
		for (var i = 0; i < optionsList.length; i++) {
			var item = optionsList[i];
			var v = isObj(item) ? nstr(item.value) : nstr(item);
			var lbl = isObj(item) ? nstr(item.label) : nstr(item);
			var opt = mkEl(doc, 'option', '', lbl);
			opt.setAttribute('value', v);
			opt.value = v;
			if (v === cur) {
				opt.selected = true;
				found = true;
			}
			sel.appendChild(opt);
		}
		if (!found && cur !== '') {
			var legOpt = mkEl(doc, 'option', '', (extraLegacyLabel || '历史值：') + cur);
			legOpt.setAttribute('value', cur);
			legOpt.value = cur;
			legOpt.selected = true;
			sel.appendChild(legOpt);
		}
		sel.value = cur;
	}

	function mountCronCore(targetEl, options) {
		options = isObj(options) ? options : {};
		var doc = options.document || (targetEl && targetEl.ownerDocument) || (typeof document !== 'undefined' ? document : null);
		if (!targetEl || !doc) return null;
		var route = options.route === 'core' ? 'core' : 'cron';
		var center = options.center || createCronCoreCenter(options.centerOptions || options);
		var mid = 'm' + String(++mountSeq);
		var mounted = true;
		var visible = false;
		var composing = false;
		var pendingFocusField = null;
		var pendingSelection = null;

		function dynId(suffix) {
			return 'fss4-cc-' + mid + '-' + route + '-' + suffix;
		}

		function renderCronView(view) {
			var vm = center.getCronViewModel();

			var headerCard = mkEl(doc, 'div', 'fss4-cc-card');
			headerCard.appendChild(mkEl(doc, 'h3', 'fss4-cc-heading', '维护 · 定时重启（#cron）'));
			headerCard.appendChild(mkEl(doc, 'div', 'fss4-cc-line',
				'路由器时区：' + vm.routerTimezone + ' · 当前参考时间：' + vm.nowFormatted +
				' · 服务状态：' + (vm.serviceRunning ? '运行中' : '已停用') +
				' · 已保存版本：R' + String(vm.savedRevision) +
				' · 已加载版本：' + (vm.loadedRevision === null ? '未知（待回读）' : ('R' + String(vm.loadedRevision))) +
				' · 活动出口：' + vm.activeOutbound));
			headerCard.appendChild(mkEl(doc, 'div', 'fss4-cc-line fss4-cc-muted',
				'作用域说明：「保存定时重启计划」仅写入重启定时字段（最多 1 条 ss_reboot 任务），不提交其他页草稿、不改订阅/规则更新计划、不改活动出口或内部优化键；「立即重启」需单独确认中断影响并仅使用已保存版本。'));

			var navBar = mkEl(doc, 'div', 'fss4-cc-actions');
			var btnToCore = mkEl(doc, 'button', 'fss4-cc-btn', '前往性能与启动（#core）');
			btnToCore.type = 'button';
			btnToCore.setAttribute('data-fss4-cc-nav', '#core');
			btnToCore.addEventListener('click', function() { center.navigateTo('#core', {'return': 'cron'}); }, false);
			navBar.appendChild(btnToCore);
			var btnToMain = mkEl(doc, 'button', 'fss4-cc-btn', '记录与回退（#main）');
			btnToMain.type = 'button';
			btnToMain.setAttribute('data-fss4-cc-nav', '#main');
			btnToMain.addEventListener('click', function() { center.navigateTo('#main', {'return': 'cron', focus: 'recovery'}); }, false);
			navBar.appendChild(btnToMain);
			headerCard.appendChild(navBar);
			view.appendChild(headerCard);

			if (vm.notice) {
				var nCls = vm.notice.kind === 'error' ? 'fss4-cc-error' : (vm.notice.kind === 'warn' ? 'fss4-cc-warn' : 'fss4-cc-notice');
				view.appendChild(mkEl(doc, 'div', nCls, vm.notice.message));
			}

			var formCard = mkEl(doc, 'div', 'fss4-cc-card');
			formCard.appendChild(mkEl(doc, 'div', 'fss4-cc-subheading', '定时重启计划表单（仅显示当前模式必要字段，隐藏字段原样保留）'));

			function addSelectRow(field, labelText, optsList, legacyPrefix) {
				var row = mkEl(doc, 'div', 'fss4-cc-field-row');
				var lbl = mkEl(doc, 'label', 'fss4-cc-label', labelText);
				var id = dynId(field);
				lbl.setAttribute('for', id);
				var sel = mkEl(doc, 'select', 'fss4-cc-select');
				sel.setAttribute('id', id);
				sel.setAttribute('data-fss4-cc-field', field);
				appendOptions(doc, sel, optsList, vm.draft[field], legacyPrefix);
				sel.addEventListener('change', function() {
					center.setCronField(field, sel.value);
					render();
				}, false);
				row.appendChild(lbl);
				row.appendChild(sel);
				if (vm.validation.fieldErrors && own(vm.validation.fieldErrors, field)) {
					var errEl = mkEl(doc, 'div', 'fss4-cc-error', vm.validation.fieldErrors[field]);
					errEl.setAttribute('data-fss4-cc-error-for', field);
					row.appendChild(errEl);
				}
				formCard.appendChild(row);
			}

			addSelectRow('ss_reboot_check', '重启频率（ss_reboot_check）', CRON_MODES, '历史频率：');
			if (inArr(vm.visibleFields, 'ss_basic_week')) {
				addSelectRow('ss_basic_week', '星期（ss_basic_week）', WEEK_OPTIONS, '历史星期：');
			}
			if (inArr(vm.visibleFields, 'ss_basic_day')) {
				addSelectRow('ss_basic_day', '日期（ss_basic_day）', DAY_OPTIONS, '历史日期：');
			}
			if (inArr(vm.visibleFields, 'ss_basic_inter_pre')) {
				addSelectRow('ss_basic_inter_pre', '间隔单位（ss_basic_inter_pre）', INTER_UNITS, '历史单位：');
			}
			if (inArr(vm.visibleFields, 'ss_basic_inter_min')) {
				addSelectRow('ss_basic_inter_min', '间隔分钟数（ss_basic_inter_min）', INTER_MIN_PRESETS, '历史分钟：');
			}
			if (inArr(vm.visibleFields, 'ss_basic_inter_hour')) {
				addSelectRow('ss_basic_inter_hour', '间隔小时数（ss_basic_inter_hour，整点）', INTER_HOUR_PRESETS, '历史小时：');
			}
			if (inArr(vm.visibleFields, 'ss_basic_inter_day')) {
				addSelectRow('ss_basic_inter_day', '间隔天数（ss_basic_inter_day）', INTER_DAY_PRESETS, '历史天数：');
			}
			if (inArr(vm.visibleFields, 'ss_basic_custom')) {
				var crow = mkEl(doc, 'div', 'fss4-cc-field-row');
				var clbl = mkEl(doc, 'label', 'fss4-cc-label', '指定小时（ss_basic_custom，逗号分隔 0–23）');
				var cid = dynId('ss_basic_custom');
				clbl.setAttribute('for', cid);
				var inp = mkEl(doc, 'input', 'fss4-cc-input');
				inp.type = 'text';
				inp.setAttribute('type', 'text');
				inp.setAttribute('id', cid);
				inp.setAttribute('data-fss4-cc-field', 'ss_basic_custom');
				inp.setAttribute('placeholder', '8,10,15');
				inp.value = nstr(vm.draft.ss_basic_custom);
				inp.addEventListener('compositionstart', function() { composing = true; }, false);
				inp.addEventListener('compositionend', function() {
					composing = false;
					pendingFocusField = 'ss_basic_custom';
					pendingSelection = [inp.selectionStart, inp.selectionEnd];
					center.setCronField('ss_basic_custom', inp.value);
					render();
				}, false);
				inp.addEventListener('input', function(ev) {
					if (composing || (ev && ev.isComposing)) return;
					pendingFocusField = 'ss_basic_custom';
					pendingSelection = [inp.selectionStart, inp.selectionEnd];
					center.setCronField('ss_basic_custom', inp.value);
					render();
				}, false);
				crow.appendChild(clbl);
				crow.appendChild(inp);
				if (vm.validation.fieldErrors && own(vm.validation.fieldErrors, 'ss_basic_custom')) {
					var cerr = mkEl(doc, 'div', 'fss4-cc-error', vm.validation.fieldErrors.ss_basic_custom);
					cerr.setAttribute('data-fss4-cc-error-for', 'ss_basic_custom');
					crow.appendChild(cerr);
				}
				formCard.appendChild(crow);
			}
			if (inArr(vm.visibleFields, 'ss_basic_time_hour')) {
				addSelectRow('ss_basic_time_hour', '小时（ss_basic_time_hour）', HOUR_OPTIONS, '历史小时：');
			}
			if (inArr(vm.visibleFields, 'ss_basic_time_min')) {
				addSelectRow('ss_basic_time_min', '分钟（ss_basic_time_min，0–59）', MIN_OPTIONS, '历史分钟：');
			}

			if (vm.validation.legacyNotes.length > 0) {
				var legBox = mkEl(doc, 'div', 'fss4-cc-warn');
				legBox.setAttribute('data-fss4-cc-legacy-notes', '1');
				for (var li = 0; li < vm.validation.legacyNotes.length; li++) {
					var ln = vm.validation.legacyNotes[li];
					legBox.appendChild(mkEl(doc, 'div', 'fss4-cc-line',
						'[' + ln.field + '=' + ln.value + (ln.hidden ? ' · 隐藏保留' : ' · 当前字段') + '] ' + ln.reason));
				}
				formCard.appendChild(legBox);
			}

			var formActions = mkEl(doc, 'div', 'fss4-cc-actions');
			var saveBtn = mkEl(doc, 'button', 'fss4-cc-btn fss4-cc-btn-primary', '保存定时重启计划（仅保存计划，不立即重启）');
			saveBtn.type = 'button';
			saveBtn.setAttribute('data-fss4-cc-action', 'save-schedule');
			saveBtn.addEventListener('click', function() {
				center.saveSchedule();
				render();
			}, false);
			formActions.appendChild(saveBtn);

			var resetBtn = mkEl(doc, 'button', 'fss4-cc-btn', '重置计划草稿');
			resetBtn.type = 'button';
			resetBtn.setAttribute('data-fss4-cc-action', 'reset-schedule');
			resetBtn.addEventListener('click', function() {
				center.resetCronDraft();
				render();
			}, false);
			formActions.appendChild(resetBtn);
			formCard.appendChild(formActions);
			view.appendChild(formCard);

			var prevCard = mkEl(doc, 'div', 'fss4-cc-card');
			prevCard.setAttribute('data-fss4-cc-preview', '1');
			prevCard.appendChild(mkEl(doc, 'div', 'fss4-cc-subheading', '计划预览与路由器日历推算'));
			prevCard.appendChild(mkEl(doc, 'div', 'fss4-cc-line', '可读计划：' + vm.preview.humanSchedule));
			prevCard.appendChild(mkEl(doc, 'div', 'fss4-cc-line', 'Cron 表达式：' + (vm.preview.cronExpression || '无（关闭，0 条重启任务）')));
			if (vm.preview.cruLine) {
				prevCard.appendChild(mkEl(doc, 'div', 'fss4-cc-pre', vm.preview.cruLine));
			}
			prevCard.appendChild(mkEl(doc, 'div', 'fss4-cc-line',
				'下一次执行（' + vm.routerTimezone + '）：' + (vm.preview.nextRun ? (vm.preview.nextRun.formatted + ' ' + vm.preview.nextRun.dowLabel) : (vm.preview.tzKnown ? '无' : '未推算（未知时区）'))));
			if (vm.preview.upcomingRuns && vm.preview.upcomingRuns.length > 1) {
				var upTexts = [];
				for (var ui = 0; ui < vm.preview.upcomingRuns.length; ui++) {
					upTexts.push(vm.preview.upcomingRuns[ui].formatted);
				}
				prevCard.appendChild(mkEl(doc, 'div', 'fss4-cc-line fss4-cc-muted', '后续推算：' + upTexts.join(' → ')));
			}
			prevCard.appendChild(mkEl(doc, 'div', 'fss4-cc-line fss4-cc-muted', vm.preview.calendarGuarantee));
			for (var ci = 0; ci < vm.validation.calendarNotes.length; ci++) {
				prevCard.appendChild(mkEl(doc, 'div', 'fss4-cc-line fss4-cc-muted', '• ' + vm.validation.calendarNotes[ci]));
			}
			prevCard.appendChild(mkEl(doc, 'div', 'fss4-cc-line',
				'当前已保存定时任务读回：重启任务 ' + vm.cronJobs.rebootJobCount + ' 条（上限 1 条），其他定时任务（订阅/规则等）' + vm.cronJobs.otherJobCount + ' 条保持不变。'));
			view.appendChild(prevCard);

			var rbCard = mkEl(doc, 'div', 'fss4-cc-card');
			rbCard.setAttribute('data-fss4-cc-reboot-card', '1');
			rbCard.appendChild(mkEl(doc, 'div', 'fss4-cc-subheading', '立即重启插件（与保存计划完全分离）'));
			rbCard.appendChild(mkEl(doc, 'div', 'fss4-cc-line',
				'立即重启仅按当前已保存版本 R' + String(vm.savedRevision) + ' 执行，不会提交任何未保存的规则、DNS、性能或定时计划草稿。'));
			if (!vm.serviceRunning) {
				rbCard.appendChild(mkEl(doc, 'div', 'fss4-cc-warn', '服务当前已停用，禁止触发立即重启（SERVICE_STOPPED_CANNOT_REBOOT）。'));
			}
			var rbActions = mkEl(doc, 'div', 'fss4-cc-actions');
			var reqBtn = mkEl(doc, 'button', 'fss4-cc-btn', '立即重启插件…');
			reqBtn.type = 'button';
			reqBtn.disabled = !vm.serviceRunning;
			reqBtn.setAttribute('data-fss4-cc-action', 'request-reboot');
			reqBtn.addEventListener('click', function() {
				center.requestImmediateReboot();
				render();
			}, false);
			rbActions.appendChild(reqBtn);

			if (vm.latestRebootTask) {
				var qBtn = mkEl(doc, 'button', 'fss4-cc-btn', '按原任务号重连查询（' + vm.latestRebootTask.requestId + '）');
				qBtn.type = 'button';
				qBtn.setAttribute('data-fss4-cc-action', 'reconnect-reboot');
				qBtn.addEventListener('click', function() {
					center.reconnectRebootTask(vm.latestRebootTask.requestId);
					render();
				}, false);
				rbActions.appendChild(qBtn);
			}
			rbCard.appendChild(rbActions);

			if (vm.pendingRebootConfirm) {
				var cBox = mkEl(doc, 'div', 'fss4-cc-warn');
				cBox.setAttribute('data-fss4-cc-reboot-confirm', '1');
				cBox.appendChild(mkEl(doc, 'div', 'fss4-cc-line', vm.pendingRebootConfirm.interruptionWarning));
				if (vm.pendingRebootConfirm.uncommittedDraftsPresent) {
					cBox.appendChild(mkEl(doc, 'div', 'fss4-cc-line',
						'提示：当前存在 ' + vm.pendingRebootConfirm.uncommittedDraftCount + ' 项未保存草稿，本次立即重启不会提交它们。'));
				}
				var cBtns = mkEl(doc, 'div', 'fss4-cc-actions');
				var okBtn = mkEl(doc, 'button', 'fss4-cc-btn fss4-cc-btn-primary', '确认立即重启（R' + String(vm.pendingRebootConfirm.savedRevision) + '）');
				okBtn.type = 'button';
				okBtn.setAttribute('data-fss4-cc-action', 'confirm-reboot');
				okBtn.addEventListener('click', function() {
					center.confirmImmediateReboot({confirmed: true, requestId: vm.pendingRebootConfirm.requestId});
					render();
				}, false);
				cBtns.appendChild(okBtn);

				var canBtn = mkEl(doc, 'button', 'fss4-cc-btn', '取消立即重启');
				canBtn.type = 'button';
				canBtn.setAttribute('data-fss4-cc-action', 'cancel-reboot');
				canBtn.addEventListener('click', function() {
					center.cancelImmediateReboot();
					render();
				}, false);
				cBtns.appendChild(canBtn);
				cBox.appendChild(cBtns);
				rbCard.appendChild(cBox);
			}

			if (vm.latestRebootTask) {
				var t = vm.latestRebootTask;
				var rBox = mkEl(doc, 'div', 'fss4-cc-row');
				rBox.setAttribute('data-fss4-cc-reboot-readback', '1');
				rBox.appendChild(mkEl(doc, 'div', 'fss4-cc-line',
					'最近重启任务：' + t.requestId + ' · 状态：' + t.state + ' · 请求版本：R' + String(t.savedRevision)));
				if (t.readback) {
					rBox.appendChild(mkEl(doc, 'div', 'fss4-cc-line',
						!t.readback.verified ? '运行态未核实，请核对进程、版本与实际路径。' :
						'进程回读：' + (t.readback.processStatus.running ? '运行正常' : '未就绪') +
						'（' + t.readback.processStatus.core + '） · 实际路径：模式 ' + t.readback.actualPath.mode + ' / 出口 ' + t.readback.actualPath.activeOutbound));
					if (t.readback.failureReason) {
						rBox.appendChild(mkEl(doc, 'div', 'fss4-cc-error', '失败原因：' + t.readback.failureReason));
					}
					if (t.readback.recoveryLink) {
						var recBtn = mkEl(doc, 'button', 'fss4-cc-btn', t.readback.recoveryLink.label);
						recBtn.type = 'button';
						recBtn.setAttribute('data-fss4-cc-nav', t.readback.recoveryLink.hash);
						recBtn.addEventListener('click', function() {
							center.navigateTo(t.readback.recoveryLink.hash, t.readback.recoveryLink.params);
						}, false);
						rBox.appendChild(recBtn);
					}
				}
				rbCard.appendChild(rBox);
			}
			view.appendChild(rbCard);
		}

		function renderCoreView(view) {
			var vm = center.getCoreViewModel();

			var headerCard = mkEl(doc, 'div', 'fss4-cc-card');
			headerCard.appendChild(mkEl(doc, 'h3', 'fss4-cc-heading', '维护 · 性能与启动（#core）'));
			headerCard.appendChild(mkEl(doc, 'div', 'fss4-cc-line',
				'当前运行环境：' + vm.currentProtocolName + ' · 安装包：' + vm.edition + ' · 存储结构：Schema ' + String(vm.schema)));
			var navBar = mkEl(doc, 'div', 'fss4-cc-actions');
			var btnCron = mkEl(doc, 'button', 'fss4-cc-btn', '前往定时重启（#cron）');
			btnCron.type = 'button';
			btnCron.setAttribute('data-fss4-cc-nav', '#cron');
			btnCron.addEventListener('click', function() { center.navigateTo('#cron', {'return': 'core'}); }, false);
			navBar.appendChild(btnCron);
			var btnChecks = mkEl(doc, 'button', 'fss4-cc-btn', vm.startupChecks.checksLink.label);
			btnChecks.type = 'button';
			btnChecks.setAttribute('data-fss4-cc-nav', '#checks');
			btnChecks.addEventListener('click', function() {
				center.navigateTo(vm.startupChecks.checksLink.hash, vm.startupChecks.checksLink.params);
			}, false);
			navBar.appendChild(btnChecks);
			headerCard.appendChild(navBar);
			view.appendChild(headerCard);

			if (vm.notice) {
				var nCls = vm.notice.kind === 'error' ? 'fss4-cc-error' : (vm.notice.kind === 'warn' ? 'fss4-cc-warn' : 'fss4-cc-notice');
				view.appendChild(mkEl(doc, 'div', nCls, vm.notice.message));
			}

			var perfCard = mkEl(doc, 'div', 'fss4-cc-card');
			perfCard.setAttribute('data-fss4-cc-perf-section', '1');
			perfCard.appendChild(mkEl(doc, 'div', 'fss4-cc-subheading', '性能选项（用户偏好与运行条件明确区分）'));
			for (var pi = 0; pi < vm.performance.items.length; pi++) {
				var item = vm.performance.items[pi];
				var prow = mkEl(doc, 'div', 'fss4-cc-row');
				var topLine = mkEl(doc, 'div', 'fss4-cc-field-row');
				var cb = mkEl(doc, 'input', 'fss4-cc-checkbox');
				cb.type = 'checkbox';
				cb.setAttribute('type', 'checkbox');
				var cbId = dynId(item.field);
				cb.setAttribute('id', cbId);
				cb.setAttribute('data-fss4-cc-field', item.field);
				cb.checked = item.checked;
				(function(f, box) {
					box.addEventListener('change', function() {
						center.setCoreField(f, box.checked ? '1' : '0');
						render();
					}, false);
				}(item.field, cb));
				var lbl = mkEl(doc, 'label', 'fss4-cc-label', item.label + '（' + item.field + '）');
				lbl.setAttribute('for', cbId);
				topLine.appendChild(cb);
				topLine.appendChild(lbl);
				prow.appendChild(topLine);
				prow.appendChild(mkEl(doc, 'div', 'fss4-cc-line fss4-cc-muted', '适用协议：' + item.protocols + ' · 生效方式：' + item.effectTiming));
				prow.appendChild(mkEl(doc, 'div', 'fss4-cc-line fss4-cc-muted', '能力限制：' + item.platformLimit));
				if (item.separateProtocolTfoNote) {
					prow.appendChild(mkEl(doc, 'div', 'fss4-cc-line', item.separateProtocolTfoNote));
				}
				if (item.runtimeConditionNote) {
					prow.appendChild(mkEl(doc, 'div', 'fss4-cc-line', item.runtimeConditionNote));
				}
				if (item.hotReloadState) {
					var hr = item.hotReloadState;
					prow.appendChild(mkEl(doc, 'div', hr.downgraded ? 'fss4-cc-warn' : 'fss4-cc-line',
						'预计动作：' + hr.expectedAction + ' · 实际动作：' + hr.effectiveAction +
						(hr.downgradeReason ? (' · 降级原因：' + hr.downgradeReason) : ' · 当前满足热重载条件')));
				}
				perfCard.appendChild(prow);
			}
			view.appendChild(perfCard);

			var chkCard = mkEl(doc, 'div', 'fss4-cc-card');
			chkCard.setAttribute('data-fss4-cc-startup-section', '1');
			chkCard.appendChild(mkEl(doc, 'div', 'fss4-cc-subheading', '启动检查（勾选即「跳过」，跳过绝不产生通过样本）'));
			chkCard.appendChild(mkEl(doc, 'div', 'fss4-cc-line',
				'运行状态检测模式（ss_basic_status_mode）：' + vm.startupChecks.processCheckMode + '（详细检测配置位于 #checks · #91）。'));

			for (var si = 0; si < vm.startupChecks.items.length; si++) {
				var sitem = vm.startupChecks.items[si];
				var srow = mkEl(doc, 'div', 'fss4-cc-row');
				var sTop = mkEl(doc, 'div', 'fss4-cc-field-row');
				var scb = mkEl(doc, 'input', 'fss4-cc-checkbox');
				scb.type = 'checkbox';
				scb.setAttribute('type', 'checkbox');
				var scbId = dynId(sitem.field);
				scb.setAttribute('id', scbId);
				scb.setAttribute('data-fss4-cc-field', sitem.field);
				scb.checked = sitem.skipped;
				(function(f, box) {
					box.addEventListener('change', function() {
						center.setCoreField(f, box.checked ? '1' : '0');
						render();
					}, false);
				}(sitem.field, scb));
				var slbl = mkEl(doc, 'label', 'fss4-cc-label', '跳过：' + sitem.legacyTitle + '（' + sitem.field + '）');
				slbl.setAttribute('for', scbId);
				sTop.appendChild(scb);
				sTop.appendChild(slbl);
				srow.appendChild(sTop);
				srow.appendChild(mkEl(doc, 'div', sitem.skipped ? 'fss4-cc-warn' : 'fss4-cc-line',
					'当前有效状态：' + sitem.status + '（' + sitem.statusLabel + '）'));
				srow.appendChild(mkEl(doc, 'div', 'fss4-cc-line fss4-cc-muted', '开启跳过将失去的证据：' + sitem.lostEvidence));
				srow.appendChild(mkEl(doc, 'div', 'fss4-cc-line fss4-cc-muted', '保护边界：' + sitem.mandatoryBoundary));
				chkCard.appendChild(srow);
			}

			var mandBox = mkEl(doc, 'div', 'fss4-cc-row');
			mandBox.setAttribute('data-fss4-cc-mandatory-checks', '1');
			mandBox.appendChild(mkEl(doc, 'div', 'fss4-cc-subheading', '强制检查与保护（跳过开关不可绕过）'));
			for (var mi = 0; mi < vm.startupChecks.mandatoryChecks.length; mi++) {
				var mc = vm.startupChecks.mandatoryChecks[mi];
				mandBox.appendChild(mkEl(doc, 'div', 'fss4-cc-line', '• ' + mc.label + ' [' + mc.status + ']：' + mc.detail));
			}
			chkCard.appendChild(mandBox);
			view.appendChild(chkCard);

			var diffCard = mkEl(doc, 'div', 'fss4-cc-card');
			diffCard.setAttribute('data-fss4-cc-diff-card', '1');
			diffCard.appendChild(mkEl(doc, 'div', 'fss4-cc-subheading', '性能与启动变更差异（接入 #82 统一草稿）'));
			diffCard.appendChild(mkEl(doc, 'div', 'fss4-cc-line',
				'待暂存变更数：' + vm.diff.count + ' · 预计生效方式：' + vm.diff.restartScope +
				' · 其他页面未提交草稿：' + vm.diff.unrelatedDraftCount + ' 项（保持独立）'));
			for (var di = 0; di < vm.diff.changes.length; di++) {
				var dch = vm.diff.changes[di];
				diffCard.appendChild(mkEl(doc, 'div', 'fss4-cc-line',
					'• ' + dch.field + '：' + dch.before + ' → ' + dch.after + '（' + dch.restartScope + '）'));
			}
			var dActions = mkEl(doc, 'div', 'fss4-cc-actions');
			var stageBtn = mkEl(doc, 'button', 'fss4-cc-btn fss4-cc-btn-primary', '暂存性能与启动差异到草稿（#82）');
			stageBtn.type = 'button';
			stageBtn.setAttribute('data-fss4-cc-action', 'stage-core-draft');
			stageBtn.addEventListener('click', function() {
				center.stageCoreToDraft();
				render();
			}, false);
			dActions.appendChild(stageBtn);

			var undoBtn = mkEl(doc, 'button', 'fss4-cc-btn', '撤销本页性能与启动草稿');
			undoBtn.type = 'button';
			undoBtn.setAttribute('data-fss4-cc-action', 'cancel-core-draft');
			undoBtn.addEventListener('click', function() {
				center.cancelCoreDraft();
				render();
			}, false);
			dActions.appendChild(undoBtn);
			diffCard.appendChild(dActions);
			view.appendChild(diffCard);

			var optCard = mkEl(doc, 'div', 'fss4-cc-card');
			optCard.setAttribute('data-fss4-cc-internal-opts', 'readonly');
			optCard.appendChild(mkEl(doc, 'div', 'fss4-cc-subheading', '内部优化与指纹复用诊断（只读 · 不提供一键开启）'));
			optCard.appendChild(mkEl(doc, 'div', 'fss4-cc-line fss4-cc-muted', vm.internalOptimizations.policyNote));
			optCard.appendChild(mkEl(doc, 'div', 'fss4-cc-line',
				'组合状态：' + vm.internalOptimizations.combinationMode +
				'（已启用 ' + vm.internalOptimizations.enabledCount + '/5 · 命中 ' + vm.internalOptimizations.hitKeys.length +
				' · 失效重建 ' + vm.internalOptimizations.rebuiltKeys.length + '）'));
			for (var oi = 0; oi < vm.internalOptimizations.rows.length; oi++) {
				var orow = vm.internalOptimizations.rows[oi];
				var oel = mkEl(doc, 'div', 'fss4-cc-row');
				oel.setAttribute('data-fss4-cc-opt-key', orow.key);
				oel.setAttribute('data-fss4-cc-opt-status', orow.status);
				oel.appendChild(mkEl(doc, 'div', 'fss4-cc-line',
					orow.label + '（' + orow.key + '=' + orow.rawValue + '） · 状态：' + orow.status + '（' + orow.statusLabel + '）'));
				oel.appendChild(mkEl(doc, 'div', 'fss4-cc-line fss4-cc-muted',
					orow.detail + (orow.rebuildReason ? (' [' + orow.rebuildReason + ']') : '')));
				optCard.appendChild(oel);
			}
			view.appendChild(optCard);
		}

		function restoreFocusIfNeeded() {
			if (!pendingFocusField) return;
			var f = pendingFocusField;
			var selRange = pendingSelection;
			pendingFocusField = null;
			pendingSelection = null;
			var targetId = dynId(f);
			var el = typeof doc.getElementById === 'function' ? doc.getElementById(targetId) : null;
			if (!el) {
				var stack = [targetEl];
				while (stack.length) {
					var cur = stack.pop();
					if (cur && typeof cur.getAttribute === 'function' && cur.getAttribute('data-fss4-cc-field') === f) {
						el = cur;
						break;
					}
					var kids = (cur && cur.childNodes) ? cur.childNodes : [];
					for (var i = 0; i < kids.length; i++) stack.push(kids[i]);
				}
			}
			if (el && typeof el.focus === 'function') {
				el.focus();
				if (selRange && typeof el.setSelectionRange === 'function' && typeof selRange[0] === 'number') {
					try { el.setSelectionRange(selRange[0], selRange[1]); } catch (eSel) {}
				}
			}
		}

		function render() {
			if (!mounted) return false;
			clearChildren(targetEl);
			var view = mkEl(doc, 'div', 'fss4-cc-view');
			view.setAttribute('data-fss4-cc-view', route);
			if (route === 'core') renderCoreView(view);
			else renderCronView(view);
			targetEl.appendChild(view);
			restoreFocusIfNeeded();
			return true;
		}

		function show() {
			if (!mounted) return false;
			visible = true;
			if (targetEl.style) targetEl.style.display = 'block';
			render();
			return true;
		}

		function hide() {
			visible = false;
			if (targetEl.style) targetEl.style.display = 'none';
			return true;
		}

		function unmount() {
			mounted = false;
			visible = false;
			clearChildren(targetEl);
			if (targetEl.style) targetEl.style.display = 'none';
			return true;
		}

		render();
		return {
			route: route,
			center: center,
			render: render,
			show: show,
			hide: hide,
			unmount: unmount,
			isVisible: function() { return visible; }
		};
	}

	function mountCronCoreRoutes(options) {
		options = isObj(options) ? options : {};
		var doc = options.document || (typeof document !== 'undefined' ? document : null);
		if (!doc) return null;
		var center = options.center || createCronCoreCenter(options.centerOptions || options);
		var cronEl = options.cronTarget || doc.getElementById('fss4-cron-main');
		var coreEl = options.coreTarget || doc.getElementById('fss4-core-main');
		var cronHandle = cronEl ? mountCronCore(cronEl, {document: doc, route: 'cron', center: center}) : null;
		var coreHandle = coreEl ? mountCronCore(coreEl, {document: doc, route: 'core', center: center}) : null;

		function syncAll() {
			if (cronHandle) cronHandle.render();
			if (coreHandle) coreHandle.render();
			return true;
		}
		function show(route) {
			var r = route === 'core' ? 'core' : 'cron';
			if (cronHandle) { if (r === 'cron') cronHandle.show(); else cronHandle.hide(); }
			if (coreHandle) { if (r === 'core') coreHandle.show(); else coreHandle.hide(); }
			return r === 'core' ? coreHandle : cronHandle;
		}
		function unmount() {
			if (cronHandle) cronHandle.unmount();
			if (coreHandle) coreHandle.unmount();
			return true;
		}

		return {
			center: center,
			cron: cronHandle,
			core: coreHandle,
			syncAll: syncAll,
			show: show,
			unmount: unmount
		};
	}

	return {
		ROUTES: ROUTES,
		NAV_ALLOWED_KEYS: NAV_ALLOWED_KEYS,
		REBOOT_CRON_ID: REBOOT_CRON_ID,
		REBOOT_CRON_CMD: REBOOT_CRON_CMD,
		CRON_FIELDS: CRON_FIELDS,
		CRON_MODES: CRON_MODES,
		WEEK_OPTIONS: WEEK_OPTIONS,
		INTER_UNITS: INTER_UNITS,
		INTER_MIN_PRESETS: INTER_MIN_PRESETS,
		INTER_HOUR_PRESETS: INTER_HOUR_PRESETS,
		INTER_DAY_PRESETS: INTER_DAY_PRESETS,
		PERF_FIELDS: PERF_FIELDS,
		STARTUP_SKIP_FIELDS: STARTUP_SKIP_FIELDS,
		CORE_PREF_FIELDS: CORE_PREF_FIELDS,
		INTERNAL_OPT_KEYS: INTERNAL_OPT_KEYS,
		LEGACY_CONTROLS_18: LEGACY_CONTROLS_18,
		detectStorageSchema: detectStorageSchema,
		collectSecretsFromKv: collectSecretsFromKv,
		redactText: redactText,
		redactTree: redactTree,
		decodeCustomHoursField: decodeCustomHoursField,
		encodeCustomHoursField: encodeCustomHoursField,
		parseRouterTimezone: parseRouterTimezone,
		isCronIntInRange: isCronIntInRange,
		getVisibleCronFields: getVisibleCronFields,
		validateCustomHours: validateCustomHours,
		validateCronSchedule: validateCronSchedule,
		buildCronExpression: buildCronExpression,
		computeNextRun: computeNextRun,
		buildFreshInstallDefaults: buildFreshInstallDefaults,
		buildPostClearDefaults: buildPostClearDefaults,
		resolveInternalOptKeys: resolveInternalOptKeys,
		evaluateHotReloadState: evaluateHotReloadState,
		evaluateStartupChecks: evaluateStartupChecks,
		evaluateInternalOptimizations: evaluateInternalOptimizations,
		createCronCoreCenter: createCronCoreCenter,
		mountCronCore: mountCronCore,
		mountCronCoreRoutes: mountCronCoreRoutes
	};
}));
