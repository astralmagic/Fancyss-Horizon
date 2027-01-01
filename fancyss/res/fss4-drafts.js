/* Fancyss Horizon 4.0 unified cross-page drafts, local editor snapshots, bottom bar,
 * confirmation/diff model and #107 dns.plan save/apply orchestration (Issue #82 PR1).
 * Business write scope is strictly dns.plan -> ss_basic_dns_plan on mock storage.
 * roles.plan and all other scopes stay unopened; no legacy push_data / dummy_script is called.
 */
(function(root, factory) {
	if (typeof module === 'object' && module.exports) {
		module.exports = factory(require('./fss4-change.js'), require('./fss4-txn.js'), root);
	} else {
		root.Fss4Drafts = factory(root.Fss4Change, root.Fss4Txn, root);
	}
}(typeof globalThis !== 'undefined' ? globalThis : this, function(Change, Txn, root) {
	'use strict';

	var SCOPE_DNS_PLAN = 'dns.plan';
	var DNS_FIELD = 'ss_basic_dns_plan';
	var ROLE_SCOPE = 'roles.plan';
	var STAGE_METHOD = 'input.stage';
	var OPEN_WRITE_SCOPES = [SCOPE_DNS_PLAN];
	var DEFAULT_DNS_APPLY_EFFECTS = ['reload_dns', 'verify_udp_tcp', 'verify_query'];
	var TRANSPORT_CAPABILITIES = ['authenticated', 'sameOrigin', 'opaqueHandle', 'queryableResponse', 'prewriteIsolated'];
	var SENSITIVE_RE = /(password|passwd|secret|token|uuid|subscribe.*url|sub.*url|sub_url|api[_-]?key|private[_-]?key|privkey|preshared|pre[_-]?shared[_-]?key|naive_pass|anytls_pass|hy2_pass|hy2_obfs_pass|wg_secret_key|wg_preshared_key|wg_fm_pass|masque_pass|masque_warp_privkey|l3_finalmask_json|finalmask|ss_basic_.*_pass|publickey|shortid|ss_online_links|ss_base64_links|ss_basic_.*_json|ss_subscribe_profile_payload)/i;
	var KEY_RE = /^[A-Za-z0-9._:-]{1,160}$/;
	var FIELD_NAME_RE = /^[A-Za-z0-9_.:-]{1,96}$/;
	var UPLOAD_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
	var SHA256_RE = /^[0-9a-f]{64}$/;
	var UTC_SEC_RE = /^\d{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]Z$/;
	var CHNG_DNS_RE = /^ss_basic_chng_(china|trust)_(dns_[123]_chk|net_[123]_typ|(udp|tcp|dot)_[123]_(opt|usr))$/;
	var SMRT_DNS_RE = /^ss_basic_smrt_[A-Za-z0-9_]+$/;
	var RECONNECTABLE_FAULT_CODES = ['TRANSPORT_UNAVAILABLE', 'TIMEOUT', 'REPLY_LOST', 'QUERY_TIMEOUT', 'READBACK_TIMEOUT'];
	var TIMEOUT_FAULT_CODES = ['TIMEOUT', 'QUERY_TIMEOUT', 'READBACK_TIMEOUT'];
	var CLEAN_ZERO_WRITE_FAULTS = [
		'CONFLICT', 'SCOPE_DENIED', 'EXPIRED', 'REPLAN', 'PLAN_USED', 'ID_REUSED',
		'BUSY', 'FORBIDDEN', 'DURABILITY_UNAVAILABLE', 'STORAGE_READ_ERROR',
		'INPUT_CHANGED', 'INVALID_REQUEST', 'INVALID_INPUT', 'NO_SPACE',
		'GRANT_REQUIRED', 'TOOL_UNAVAILABLE', 'UNKNOWN_RECONCILE_REQUIRED'
	];
	var hasOwn = Object.prototype.hasOwnProperty;

	var PAGE_LABELS = {
		'#home': '概览 · 方案总览',
		'#dns': 'DNS 与分流 · DNS 设置',
		'#china': 'DNS 与分流 · ChinaDNS-NG 上游',
		'#smart': 'DNS 与分流 · SmartDNS 上游',
		'#rules': '分流与出口 · 规则与出口',
		'#config': '节点与订阅 · 节点配置',
		'#profiles': '节点与订阅 · 订阅档案',
		'#dual': '设备与网络 · IPv6',
		'#main': '维护 · 记录与回退'
	};

	var ACTION_LABELS = {
		save_only: '仅保存配置（不 reload）',
		reload_dns: 'DNS 重载并验证 UDP/TCP/实际查询',
		dns_reload: 'DNS 重载并验证 UDP/TCP/实际查询',
		hot_reload: '局部热重载',
		hot_reload_fallback: '热重载回退（保持旧运行版）',
		full_restart: '完整重启插件（需单独确认）',
		schedule_only: '仅更新定时计划（不触发下载）',
		restart_task: '独立重启任务（独立确认）',
		protected_guard: '已进入保护状态（需人工对账）',
		unknown: '状态未知（需人工对账）',
		none: '无运行动作',
		role_preview_only: '角色关系仅预览（#82 后续范围）'
	};

	var FIELD_DEFS = {
		ss_basic_dns_plan: {
			label: 'DNS 方案', page: '#dns', object: 'DNS 方案', role: 'dns', family: 'both',
			scope: SCOPE_DNS_PLAN, actionSave: 'save_only', actionApply: 'reload_dns',
			affected: ['dns.plan', 'dns.resolver_runtime'], unchanged: ['nodes', 'fallback', 'profiles', 'businessIPv6'],
			controlId: 'ss_basic_dns_plan', legacyTabIndex: 3
		},
		ss_basic_chng: {
			label: 'ChinaDNS-NG 参数', page: '#dns', object: 'DNS 上游', role: 'dns_upstream', family: 'both',
			scope: 'dns.upstream', actionSave: 'save_only', actionApply: 'dns_reload',
			affected: ['dns.upstream', 'dns.resolver_runtime'], unchanged: ['nodes', 'fallback', 'profiles', 'businessIPv6'],
			controlId: 'ss_basic_chng', legacyTabIndex: 3
		},
		ss_basic_smrt: {
			label: 'SmartDNS 参数', page: '#dns', object: 'DNS 上游', role: 'dns_upstream', family: 'both',
			scope: 'dns.upstream', actionSave: 'save_only', actionApply: 'dns_reload',
			affected: ['dns.upstream', 'dns.resolver_runtime'], unchanged: ['nodes', 'fallback', 'profiles', 'businessIPv6'],
			controlId: 'ss_basic_smrt', legacyTabIndex: 3
		},
		ss_basic_block_resov: {
			label: 'DNS 解析阻断', page: '#dns', object: 'DNS 设置', role: 'dns_upstream', family: 'both',
			scope: 'dns.upstream', actionSave: 'save_only', actionApply: 'dns_reload',
			affected: ['dns.resolver_runtime'], unchanged: ['nodes', 'fallback', 'profiles', 'businessIPv6'],
			controlId: 'ss_basic_block_resov', legacyTabIndex: 3
		},
		ss_basic_chng_ipv6_drop_direc: {
			label: 'ChinaDNS-NG 直连丢弃 IPv6', page: '#china', object: 'ChinaDNS-NG 上游', role: 'dns_upstream', family: '6',
			scope: 'dns.upstream', actionSave: 'save_only', actionApply: 'dns_reload',
			affected: ['dns.upstream', 'dns.resolver_runtime'], unchanged: ['nodes', 'fallback', 'profiles'],
			controlId: 'ss_basic_chng_ipv6_drop_direc', legacyTabIndex: 3
		},
		ss_basic_chng_ipv6_drop_proxy: {
			label: 'ChinaDNS-NG 代理丢弃 IPv6', page: '#china', object: 'ChinaDNS-NG 上游', role: 'dns_upstream', family: '6',
			scope: 'dns.upstream', actionSave: 'save_only', actionApply: 'dns_reload',
			affected: ['dns.upstream', 'dns.resolver_runtime'], unchanged: ['nodes', 'fallback', 'profiles'],
			controlId: 'ss_basic_chng_ipv6_drop_proxy', legacyTabIndex: 3
		},
		ss_basic_chng_china_dns_1_chk: {
			label: 'ChinaDNS-NG 国内上游 1 开关', page: '#china', object: 'ChinaDNS-NG 国内上游', role: 'dns_upstream', family: 'both',
			scope: 'dns.upstream', actionSave: 'save_only', actionApply: 'dns_reload',
			affected: ['dns.upstream.china', 'dns.resolver_runtime'], unchanged: ['nodes', 'fallback', 'profiles', 'businessIPv6'],
			controlId: 'ss_basic_chng_china_dns_1_chk', legacyTabIndex: 3
		},
		ss_basic_chng_china_net_1_typ: {
			label: 'ChinaDNS-NG 国内上游 1 协议', page: '#china', object: 'ChinaDNS-NG 国内上游', role: 'dns_upstream', family: 'both',
			scope: 'dns.upstream', actionSave: 'save_only', actionApply: 'dns_reload',
			affected: ['dns.upstream.china', 'dns.resolver_runtime'], unchanged: ['nodes', 'fallback', 'profiles', 'businessIPv6'],
			controlId: 'ss_basic_chng_china_net_1_typ', legacyTabIndex: 3
		},
		ss_basic_chng_china_udp_1_opt: {
			label: 'ChinaDNS-NG 国内 UDP 上游 1', page: '#china', object: 'ChinaDNS-NG 国内上游', role: 'dns_upstream', family: 'both',
			scope: 'dns.upstream', actionSave: 'save_only', actionApply: 'dns_reload',
			affected: ['dns.upstream.china', 'dns.resolver_runtime'], unchanged: ['nodes', 'fallback', 'profiles', 'businessIPv6'],
			controlId: 'ss_basic_chng_china_udp_1_opt', legacyTabIndex: 3
		},
		ss_basic_chng_china_udp_1_usr: {
			label: 'ChinaDNS-NG 国内自定义 UDP 1', page: '#china', object: 'ChinaDNS-NG 国内上游', role: 'dns_upstream', family: 'both',
			scope: 'dns.upstream', actionSave: 'save_only', actionApply: 'dns_reload',
			affected: ['dns.upstream.china', 'dns.resolver_runtime'], unchanged: ['nodes', 'fallback', 'profiles', 'businessIPv6'],
			controlId: 'ss_basic_chng_china_udp_1_usr', legacyTabIndex: 3
		},
		ss_basic_chng_trust_dns_1_chk: {
			label: 'ChinaDNS-NG 可信上游 1 开关', page: '#china', object: 'ChinaDNS-NG 可信上游', role: 'dns_upstream', family: 'both',
			scope: 'dns.upstream', actionSave: 'save_only', actionApply: 'dns_reload',
			affected: ['dns.upstream.trust', 'dns.resolver_runtime'], unchanged: ['nodes', 'fallback', 'profiles', 'businessIPv6'],
			controlId: 'ss_basic_chng_trust_dns_1_chk', legacyTabIndex: 3
		},
		ss_basic_chng_trust_net_1_typ: {
			label: 'ChinaDNS-NG 可信上游 1 协议', page: '#china', object: 'ChinaDNS-NG 可信上游', role: 'dns_upstream', family: 'both',
			scope: 'dns.upstream', actionSave: 'save_only', actionApply: 'dns_reload',
			affected: ['dns.upstream.trust', 'dns.resolver_runtime'], unchanged: ['nodes', 'fallback', 'profiles', 'businessIPv6'],
			controlId: 'ss_basic_chng_trust_net_1_typ', legacyTabIndex: 3
		},
		ss_basic_chng_trust_udp_1_opt: {
			label: 'ChinaDNS-NG 可信 UDP 上游 1', page: '#china', object: 'ChinaDNS-NG 可信上游', role: 'dns_upstream', family: 'both',
			scope: 'dns.upstream', actionSave: 'save_only', actionApply: 'dns_reload',
			affected: ['dns.upstream.trust', 'dns.resolver_runtime'], unchanged: ['nodes', 'fallback', 'profiles', 'businessIPv6'],
			controlId: 'ss_basic_chng_trust_udp_1_opt', legacyTabIndex: 3
		},
		ss_basic_chng_trust_udp_1_usr: {
			label: 'ChinaDNS-NG 可信自定义 UDP 1', page: '#china', object: 'ChinaDNS-NG 可信上游', role: 'dns_upstream', family: 'both',
			scope: 'dns.upstream', actionSave: 'save_only', actionApply: 'dns_reload',
			affected: ['dns.upstream.trust', 'dns.resolver_runtime'], unchanged: ['nodes', 'fallback', 'profiles', 'businessIPv6'],
			controlId: 'ss_basic_chng_trust_udp_1_usr', legacyTabIndex: 3
		},
		ss_basic_smrt_chn_dns: {
			label: 'SmartDNS 国内上游', page: '#smart', object: 'SmartDNS 上游', role: 'dns_upstream', family: 'both',
			scope: 'dns.upstream', actionSave: 'save_only', actionApply: 'dns_reload',
			affected: ['dns.upstream.smartdns_chn', 'dns.resolver_runtime'], unchanged: ['nodes', 'fallback', 'profiles', 'businessIPv6'],
			controlId: 'ss_basic_smrt_chn_dns', legacyTabIndex: 3
		},
		ss_basic_smrt_gfw_dns: {
			label: 'SmartDNS 可信上游', page: '#smart', object: 'SmartDNS 上游', role: 'dns_upstream', family: 'both',
			scope: 'dns.upstream', actionSave: 'save_only', actionApply: 'dns_reload',
			affected: ['dns.upstream.smartdns_gfw', 'dns.resolver_runtime'], unchanged: ['nodes', 'fallback', 'profiles', 'businessIPv6'],
			controlId: 'ss_basic_smrt_gfw_dns', legacyTabIndex: 3
		},
		ss_basic_proxy_ipv6: {
			label: 'IPv6 代理开关', page: '#dual', object: 'IPv6 代理', role: 'ipv6_enabled', family: '6',
			scope: 'ipv6.plan', actionSave: 'save_only', actionApply: 'full_restart',
			affected: ['ipv6.proxy.enabled', 'plugin.process'], unchanged: ['dns.plan', 'fallback'], controlId: 'ss_basic_proxy_ipv6', legacyTabIndex: 9
		},
		ss_basic_proxy_ipv6_outbound: {
			label: 'IPv6 出口策略', page: '#dual', object: 'IPv6 出口', role: 'ipv6_outbound', family: '6',
			scope: 'ipv6.plan', actionSave: 'save_only', actionApply: 'full_restart',
			affected: ['ipv6.global.outbound', 'plugin.process'], unchanged: ['dns.plan', 'fallback'], controlId: 'ss_basic_proxy_ipv6_outbound', legacyTabIndex: 9
		},
		ss_basic_proxy_ipv6_node: {
			label: 'IPv6 出口节点', page: '#dual', object: 'IPv6 出口', role: 'ipv6', family: '6',
			scope: 'ipv6.plan', actionSave: 'save_only', actionApply: 'full_restart',
			affected: ['ipv6.global.node', 'plugin.process'], unchanged: ['ipv4.rules', 'fallback', 'system.fixed'], controlId: 'ss_basic_proxy_ipv6_node', legacyTabIndex: 9
		},
		ss_basic_proxy_ipv6_node_identity: {
			label: 'IPv6 出口身份', page: '#dual', object: 'IPv6 出口', role: 'ipv6_identity', family: '6',
			scope: 'ipv6.plan', actionSave: 'save_only', actionApply: 'full_restart',
			affected: ['ipv6.global.identity', 'plugin.process'], unchanged: ['ipv4.rules', 'fallback'], controlId: 'ss_basic_proxy_ipv6_node_identity', legacyTabIndex: 9
		},
		ss_basic_proxy_ipv6_priority: {
			label: 'IPv6 代理优先级', page: '#dual', object: 'IPv6 代理', role: 'ipv6_priority', family: '6',
			scope: 'ipv6.plan', actionSave: 'save_only', actionApply: 'full_restart',
			affected: ['ipv6.proxy.priority', 'plugin.process'], unchanged: ['dns.plan', 'fallback'], controlId: 'ss_basic_proxy_ipv6_priority', legacyTabIndex: 9
		},
		ss_basic_node_ipv4_only: {
			label: '节点仅解析 IPv4', page: '#dual', object: '节点解析限制', role: 'node_ipv4', family: '4',
			scope: 'node.ipv4Only', actionSave: 'save_only', actionApply: 'full_restart',
			affected: ['node.dns_resolve', 'plugin.process'], unchanged: ['dns.plan'], controlId: 'ss_basic_node_ipv4_only', legacyTabIndex: 9
		},
		submgr_profile_schedule_week: {
			label: '订阅周计划星期', page: '#profiles', object: '订阅定时更新计划', role: 'schedule_week', family: 'both',
			scope: 'profile:schedule', actionSave: 'schedule_only', actionApply: 'schedule_only',
			affected: ['subscription.profile.schedule_week'], unchanged: ['dns.plan', 'ipv6.proxy', 'rules'], controlId: 'submgr_profile_schedule_week', legacyTabIndex: 7
		},
		submgr_profile_schedule_type: {
			label: '订阅定时更新周期', page: '#profiles', object: '订阅定时更新计划', role: 'schedule_type', family: 'both',
			scope: 'profile:schedule', actionSave: 'schedule_only', actionApply: 'schedule_only',
			affected: ['subscription.profile.schedule_type'], unchanged: ['dns.plan', 'ipv6.proxy', 'rules'], controlId: 'submgr_profile_schedule_type', legacyTabIndex: 7
		},
		ssconf_basic_node: {
			label: '系统代理节点', page: '#rules', object: '系统代理', role: 'system', family: 'both',
			scope: ROLE_SCOPE, actionSave: 'role_preview_only', actionApply: 'role_preview_only',
			affected: ['role.system'], unchanged: ['fallback.fixed', 'dns.plan'], controlId: 'ssconf_basic_node'
		},
		fss_node_current: {
			label: '系统代理节点', page: '#rules', object: '系统代理', role: 'system', family: 'both',
			scope: ROLE_SCOPE, actionSave: 'role_preview_only', actionApply: 'role_preview_only',
			affected: ['role.system'], unchanged: ['fallback.fixed', 'dns.plan'], controlId: 'fss_node_current'
		},
		ss_basic_shunt_default_node: {
			label: '未命中兜底', page: '#rules', object: '未命中出口', role: 'fallback', family: 'both',
			scope: ROLE_SCOPE, actionSave: 'role_preview_only', actionApply: 'role_preview_only',
			affected: ['role.fallback'], unchanged: ['role.system', 'dns.plan'], controlId: 'ss_basic_shunt_default_node'
		}
	};

	function own(obj, key) { return hasOwn.call(obj, key); }
	function isObj(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }
	function isUint(n) { return typeof n === 'number' && isFinite(n) && Math.floor(n) === n && n >= 0 && n <= 9007199254740991; }
	function nstr(v) { return v === null || v === undefined ? '' : String(v); }
	function deepClone(v) {
		if (Array.isArray(v)) return v.map(deepClone);
		if (isObj(v)) {
			var out = {};
			Object.keys(v).forEach(function(k) { out[k] = deepClone(v[k]); });
			return out;
		}
		return v;
	}
	function exactKeys(obj, keys) {
		if (!isObj(obj)) return false;
		var a = Object.keys(obj).sort();
		var b = keys.slice().sort();
		if (a.length !== b.length) return false;
		for (var i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
		return true;
	}
	function isId(s) {
		if (Txn && typeof Txn.isId === 'function') return Txn.isId(s);
		return typeof s === 'string' && s.length >= 1 && s.length <= 128 &&
			s !== '.' && s !== '..' && s.indexOf('\n') === -1 && s.indexOf('\r') === -1 &&
			/^[A-Za-z0-9._:-]{1,128}$/.test(s);
	}
	function uniqueStrings(arr) {
		var out = [];
		(arr || []).forEach(function(x) {
			var s = nstr(x);
			if (s && out.indexOf(s) === -1) out.push(s);
		});
		return out;
	}
	function isSensitiveField(field, explicit) {
		if (explicit !== undefined && explicit !== null) return explicit === true;
		return SENSITIVE_RE.test(nstr(field));
	}
	function redactText(value, sensitive, changed) {
		if (sensitive) return changed === false ? '（敏感值已隐藏）' : '已修改';
		return nstr(value);
	}
	function pageLabel(page) { return PAGE_LABELS[page] || nstr(page || '#home'); }
	function actionLabel(action) { return ACTION_LABELS[action] || nstr(action); }

	function dynamicFieldDef(field) {
		if (own(FIELD_DEFS, field)) return FIELD_DEFS[field];
		if (CHNG_DNS_RE.test(field)) {
			var isChina = field.indexOf('ss_basic_chng_china_') === 0;
			return {
				label: (isChina ? 'ChinaDNS-NG 国内上游 · ' : 'ChinaDNS-NG 可信上游 · ') + field,
				page: '#china',
				object: isChina ? 'ChinaDNS-NG 国内上游' : 'ChinaDNS-NG 可信上游',
				role: 'dns_upstream',
				family: 'both',
				scope: 'dns.upstream',
				actionSave: 'save_only',
				actionApply: 'dns_reload',
				affected: [isChina ? 'dns.upstream.china' : 'dns.upstream.trust', 'dns.resolver_runtime'],
				unchanged: ['nodes', 'fallback', 'profiles', 'businessIPv6'],
				controlId: field,
				legacyTabIndex: 3
			};
		}
		if (SMRT_DNS_RE.test(field)) {
			return {
				label: 'SmartDNS 上游 · ' + field,
				page: '#smart',
				object: 'SmartDNS 上游',
				role: 'dns_upstream',
				family: 'both',
				scope: 'dns.upstream',
				actionSave: 'save_only',
				actionApply: 'dns_reload',
				affected: ['dns.upstream.smartdns', 'dns.resolver_runtime'],
				unchanged: ['nodes', 'fallback', 'profiles', 'businessIPv6'],
				controlId: field,
				legacyTabIndex: 3
			};
		}
		return {};
	}

	function fieldMeta(field, overrides) {
		var base = dynamicFieldDef(field);
		overrides = overrides || {};
		var scope = overrides.scope || base.scope || field;
		var openWriteScope = scope === SCOPE_DNS_PLAN && field === DNS_FIELD;
		return {
			field: field,
			label: overrides.label || base.label || field,
			page: overrides.page || base.page || '#home',
			object: overrides.object || base.object || field,
			role: overrides.role || base.role || 'general',
			family: nstr(overrides.family || base.family || 'both'),
			scope: scope,
			openWriteScope: openWriteScope,
			sensitive: isSensitiveField(field, overrides.sensitive !== undefined ? overrides.sensitive : base.sensitive),
			actionSave: overrides.actionSave || base.actionSave || 'save_only',
			actionApply: overrides.actionApply || base.actionApply || (openWriteScope ? 'reload_dns' : 'hot_reload'),
			affected: uniqueStrings(overrides.affected || base.affected || [field]),
			unchanged: uniqueStrings(overrides.unchanged || base.unchanged || ['dns.plan']),
			controlId: overrides.controlId !== undefined ? overrides.controlId : (base.controlId || field),
			legacyTabIndex: overrides.legacyTabIndex !== undefined ? overrides.legacyTabIndex : (base.legacyTabIndex !== undefined ? base.legacyTabIndex : 3)
		};
	}

	function decodeCanonicalJson(raw) {
		if (typeof raw !== 'string') return null;
		if (Change && typeof Change.hasDuplicateJsonKey === 'function' && Change.hasDuplicateJsonKey(raw)) return null;
		if (Txn && typeof Txn.hasDuplicateJsonKey === 'function' && Txn.hasDuplicateJsonKey(raw)) return null;
		try { return JSON.parse(raw); } catch (e) { return null; }
	}

	function validateEpochLoose(ep) {
		if (!isObj(ep)) return false;
		if (Change && typeof Change.validateEpoch === 'function') return Change.validateEpoch(ep);
		return typeof ep.bootId === 'string' && typeof ep.savedRevision === 'number';
	}

	function savedKvValue(kv, field) {
		if (own(kv, field) && kv[field] !== null && kv[field] !== undefined) return String(kv[field]);
		return field === DNS_FIELD ? '1' : '';
	}

	function defaultDnsApplyEffects() {
		return (Change && Array.isArray(Change.DNS_APPLY_EFFECTS))
			? Change.DNS_APPLY_EFFECTS.slice()
			: DEFAULT_DNS_APPLY_EFFECTS.slice();
	}

	function makeChangePreviewRequest(data) {
		if (Change && typeof Change.makeRequest === 'function') return Change.makeRequest(data);
		return {v: 1, method: 'change.preview', kind: 'request', data: deepClone(data)};
	}

	function makeChangeFaultEnvelope(code, path, retry) {
		if (Change && typeof Change.faultEnvelope === 'function') return Change.faultEnvelope(code, path, retry);
		return {v: 1, method: 'change.preview', kind: 'error', data: {code: code, path: path, retry: retry, writes: 0, requestId: null, expected: null, observed: null}};
	}

	function makeTxnConfirmFromPlan(planObj, rid) {
		if (Txn && typeof Txn.makeConfirmFromPlan === 'function') return Txn.makeConfirmFromPlan(planObj, rid);
		return {v: 1, method: 'change.confirm', kind: 'request', data: {
			planId: planObj && planObj.planId, requestId: rid, inputDigest: planObj && planObj.inputDigest
		}};
	}

	function resolveShuntExecApi(explicit) {
		if (explicit && typeof explicit.buildCommitPreview === 'function') return explicit;
		if (root && root.Fss4ShuntExec && typeof root.Fss4ShuntExec.buildCommitPreview === 'function') return root.Fss4ShuntExec;
		if (typeof module === 'object' && module.exports) {
			try {
				var mod = require('./fss4-shunt-exec.js');
				if (mod && typeof mod.buildCommitPreview === 'function') return mod;
			} catch (e) { /* optional lazy linkage */ }
		}
		return null;
	}

	var SHUNT_EXEC_FIELD_RE = /^(ss_basic_shunt_|ss_basic_proxy_ipv6|ss_acl_|ss_basic_node_ipv4_only$|ss_basic_fw_batch_restore$|ss_basic_fp_reuse_)/;

	function hasShuntExecIntents(sessionState) {
		if (!isObj(sessionState) || !isObj(sessionState.intents)) return false;
		var keys = Object.keys(sessionState.intents);
		for (var i = 0; i < keys.length; i++) {
			var it = sessionState.intents[keys[i]];
			if (!isObj(it) || typeof it.field !== 'string') continue;
			if (SHUNT_EXEC_FIELD_RE.test(it.field)) return true;
		}
		return false;
	}

	function buildDraftShuntExecPreview(sessionState, shuntCtx, overrideInput, explicitApi) {
		var se = resolveShuntExecApi(explicitApi);
		if (!se || typeof se.buildCommitPreview !== 'function') return null;
		var src = isObj(overrideInput) ? overrideInput : (isObj(shuntCtx) ? shuntCtx : null);
		if (!src && !hasShuntExecIntents(sessionState)) return null;
		var changes = [];
		if (isObj(sessionState) && isObj(sessionState.intents)) {
			var iks = Object.keys(sessionState.intents).sort();
			for (var i = 0; i < iks.length; i++) {
				var it = sessionState.intents[iks[i]];
				if (!isObj(it) || typeof it.field !== 'string') continue;
				if (SHUNT_EXEC_FIELD_RE.test(it.field)) {
					changes.push({field: it.field, before: it.before, after: it.after});
				}
			}
		}
		var planInput = src ? deepClone(src) : {
			store: {
				savedRevision: sessionState.savedRevision,
				loadedRevision: sessionState.loadedRevision,
				epoch: deepClone(sessionState.epoch),
				kv: deepClone(sessionState.savedKv),
				loadedKv: deepClone(sessionState.loadedKv)
			},
			changes: changes
		};
		if (src && changes.length > 0 && !Array.isArray(planInput.changes)) {
			planInput.changes = changes;
		}
		var prev = se.buildCommitPreview(planInput);
		if (typeof se.summarizePreviewForUi === 'function') {
			return se.summarizePreviewForUi(prev);
		}
		return {available: true, ok: Boolean(prev.ok), writes: 0};
	}

	function buildDraftShuntExecReceipt(receipt, proof, shuntCtx, explicitApi) {
		var se = resolveShuntExecApi(explicitApi);
		if (!se || typeof se.normalizeReceipt !== 'function' || !isObj(receipt)) return null;
		var ctx = isObj(shuntCtx) ? deepClone(shuntCtx) : {};
		if (proof && typeof proof.ok === 'boolean') ctx.readbackVerified = proof.ok;
		var norm = se.normalizeReceipt(receipt, ctx);
		return {
			available: true,
			taskId: norm.taskId || norm.requestId || null,
			requestId: norm.requestId || null,
			state: norm.state || 'unknown',
			targetRevision: norm.targetRevision,
			savedRevision: norm.savedRevision,
			loadedRevision: norm.loadedRevision,
			loadedVerified: Boolean(norm.loadedVerified),
			tables: Array.isArray(norm.tables) ? norm.tables : [],
			frontIdentities: Array.isArray(norm.frontIdentities) ? norm.frontIdentities : [],
			unreclaimedObjects: Array.isArray(norm.unreclaimedObjects) ? norm.unreclaimedObjects : [],
			guardState: norm.guardState || 'unknown',
			guards: norm.guards || null,
			releaseGuard: Boolean(norm.releaseGuard),
			rollback: norm.rollback || null,
			evidenceLevel: norm.evidenceLevel || 'unknown',
			nextAction: norm.nextAction || 'reconcile',
			manualRepair: norm.manualRepair || null
		};
	}

	function safeReceiptViewModel(env) {
		if (Txn && typeof Txn.receiptViewModel === 'function') return Txn.receiptViewModel(env);
		if (!isObj(env) || !isObj(env.data)) return null;
		var d = env.data;
		if (env.kind === 'error') {
			return {
				kind: 'fault', requestId: d.requestId || null, state: 'error', code: d.code || 'UNKNOWN_ERROR',
				path: d.path || 'request', retry: d.retry || 'query', writes: own(d, 'writes') ? d.writes : 0,
				title: '提交未受理：' + nstr(d.code || 'UNKNOWN_ERROR'), savedRevision: null, loadedRevision: null,
				loadedVerified: false, isLoaded: false, nextAction: d.retry || 'query',
				autoApply: false, autoRetry: false, draftKept: true, manualOnly: true, manualActions: d.requestId ? ['query'] : []
			};
		}
		var loadedVerified = d.state === 'loaded' && d.loadedRevision !== null && d.loadedRevision === d.savedRevision;
		return {
			kind: 'receipt', requestId: d.requestId || null, state: d.state || 'unknown',
			title: d.state === 'unknown' ? '状态未知，需人工对账' : nstr(d.state || 'unknown'),
			badge: d.state || 'unknown', savedRevision: d.savedRevision, loadedRevision: d.loadedRevision,
			loadedVerified: loadedVerified, isLoaded: loadedVerified,
			bootId: d.bootId || 'unknown', wanEpoch: d.wanEpoch || 0, runEpoch: d.runEpoch || 0,
			versionsText: '保存版 ' + d.savedRevision + ' / 已加载版 ' + (d.loadedRevision === null ? '未知' : d.loadedRevision),
			components: isObj(d.components) ? deepClone(d.components) : {}, componentList: [],
			guardState: d.guardState || 'unknown', guardActive: d.guardState === 'active',
			rollback: d.rollback || 'unavailable', failure: deepClone(d.failure || null),
			nextAction: d.nextAction || 'reconcile', autoApply: false, autoRetry: false,
			draftKept: !loadedVerified, manualOnly: true, manualActions: ['reconcile', 'query']
		};
	}

	function normalizeDerivedDetails(it) {
		var out = [];
		if (Array.isArray(it.derivedDetails) && it.derivedDetails.length) {
			it.derivedDetails.forEach(function(d) {
				if (isObj(d)) {
					out.push({
						key: nstr(d.key || d.id || d.field || 'derived'),
						label: nstr(d.label || d.key || d.field || '联动派生'),
						reason: nstr(d.reason || '随主变更联动派生'),
						field: nstr(d.field || it.field),
						page: nstr(d.page || it.page),
						controlId: d.controlId !== undefined ? d.controlId : it.controlId,
						family: nstr(d.family || it.family)
					});
				}
			});
			return out;
		}
		(it.derived || []).forEach(function(tag) {
			var k = nstr(tag);
			if (!k) return;
			out.push({
				key: k,
				label: k,
				reason: '随主变更联动派生',
				field: it.field,
				page: it.page,
				controlId: it.controlId,
				family: it.family
			});
		});
		return out;
	}

	function isIndependentCovered(independentSavedTasks, idOrField) {
		if (!independentSavedTasks || !idOrField) return false;
		if (own(independentSavedTasks, idOrField)) return true;
		var keys = Object.keys(independentSavedTasks);
		for (var i = 0; i < keys.length; i++) {
			var rec = independentSavedTasks[keys[i]];
			if (rec && Array.isArray(rec.fields) && rec.fields.indexOf(idOrField) !== -1) return true;
		}
		return false;
	}

	function buildWritePlanData(sessionState, op, opts) {
		opts = opts || {};
		if (op !== 'save' && op !== 'apply') throw new Error('op must be save or apply');
		var items = Object.keys(sessionState.intents).map(function(k) { return sessionState.intents[k]; });
		items.sort(function(a, b) { return a.seq - b.seq; });
		var chosen = null;
		var skipped = [];
		var indepMap = sessionState.independentSavedTasks || {};
		items.forEach(function(it) {
			var keyMatch = !opts.intentIds && !opts.keys;
			if (opts.intentIds && opts.intentIds.indexOf(it.id) !== -1) keyMatch = true;
			if (opts.keys && (opts.keys.indexOf(it.id) !== -1 || opts.keys.indexOf(it.field) !== -1)) keyMatch = true;
			var selected = it.selected !== false;
			if (isIndependentCovered(indepMap, it.id) || isIndependentCovered(indepMap, it.field)) {
				skipped.push({id: it.id, field: it.field, reason: 'already_saved_independent_task', scope: it.scope});
			} else if (it.scope !== SCOPE_DNS_PLAN || it.field !== DNS_FIELD) {
				skipped.push({id: it.id, field: it.field, reason: 'scope_not_open', scope: it.scope});
			} else if (!selected) {
				skipped.push({id: it.id, field: it.field, reason: 'not_selected', scope: it.scope});
			} else if (!keyMatch) {
				skipped.push({id: it.id, field: it.field, reason: 'not_in_requested_selection', scope: it.scope});
			} else {
				chosen = it; // highest seq / explicit selection wins deterministically
			}
		});

		var savedDns = savedKvValue(sessionState.savedKv, DNS_FIELD);
		var loadedDns = savedKvValue(sessionState.loadedKv, DNS_FIELD);
		var target = chosen ? chosen.after : (own(opts, 'after') ? nstr(opts.after) : savedDns);
		var changes = [];
		if (target !== savedDns) {
			changes = [{field: DNS_FIELD, before: savedDns, after: target}];
		}
		var boundHandle = null;
		if (opts.inputHandle !== undefined) {
			boundHandle = opts.inputHandle;
		} else if (opts.useStagedInput !== false && sessionState.stagedInput && sessionState.stagedInput.inputHandle) {
			boundHandle = sessionState.stagedInput.inputHandle;
		}
		return {
			data: {
				baseRevision: sessionState.baseRevision,
				epoch: deepClone(sessionState.epoch),
				op: op,
				scope: [SCOPE_DNS_PLAN],
				changes: changes,
				inputHandle: boundHandle,
				grantId: opts.grantId !== undefined ? opts.grantId : null
			},
			meta: {
				targetDns: target,
				savedDns: savedDns,
				loadedDns: loadedDns,
				chosenIntentId: chosen ? chosen.id : null,
				chosenIntent: chosen ? {id: chosen.id, field: chosen.field, before: chosen.before, after: chosen.after, controlId: chosen.controlId} : null,
				skippedIntents: skipped,
				pureApplyOfSaved: op === 'apply' && changes.length === 0 && savedDns !== loadedDns
			}
		};
	}

	function makeDiffRow(it, sessionState) {
		var sensitive = it.sensitive === true;
		var openWrite = it.scope === SCOPE_DNS_PLAN && it.field === DNS_FIELD;
		var indepMap = sessionState && sessionState.independentSavedTasks ? sessionState.independentSavedTasks : null;
		var alreadySavedInd = Boolean(indepMap && (isIndependentCovered(indepMap, it.id) || isIndependentCovered(indepMap, it.field)));
		var derivedDetails = normalizeDerivedDetails(it);
		return {
			id: it.id,
			key: it.id,
			field: it.field,
			page: it.page,
			pageLabel: pageLabel(it.page),
			object: it.object,
			role: it.role,
			family: it.family,
			label: it.label,
			controlId: it.controlId,
			scope: it.scope,
			openWriteScope: openWrite,
			sensitive: sensitive,
			selected: it.selected !== false,
			alreadySavedIndependently: alreadySavedInd,
			inWriteSet: openWrite && it.selected !== false && !alreadySavedInd,
			currentValue: sensitive ? null : nstr(it.before),
			modifiedValue: sensitive ? null : nstr(it.after),
			currentText: sensitive ? redactText(it.before, true, false) : nstr(it.before),
			modifiedText: sensitive ? redactText(it.after, true, true) : nstr(it.after),
			valueLabel: sensitive ? '已修改' : (nstr(it.before) + ' → ' + nstr(it.after)),
			affected: it.affected.slice(),
			unchanged: it.unchanged.slice(),
			derived: (it.derived || []).slice(),
			derivedDetails: derivedDetails,
			actionSave: it.actionSave,
			actionApply: it.actionApply,
			actionText: actionLabel(it.actionSave) + ' / ' + actionLabel(it.actionApply),
			scopeNote: alreadySavedInd
				? '已由独立任务仅保存，全局应用将跳过'
				: (openWrite ? 'dns.plan（已开放模拟存储写范围）' : (it.scope === ROLE_SCOPE ? '角色关系未开放（#82 后续范围）' : '仅会话草稿，本范围未开放写入'))
		};
	}

	function getDiffModel(state, opts) {
		opts = opts || {};
		var items = Object.keys(state.intents).map(function(k) { return state.intents[k]; });
		items.sort(function(a, b) { return a.seq - b.seq; });
		var allRows = items.map(function(it) { return makeDiffRow(it, state); });
		var writeRows = allRows.filter(function(r) { return r.inWriteSet; });
		var deferredRows = allRows.filter(function(r) { return !r.inWriteSet; });
		return {
			kind: 'draft_diff_model',
			page: state.activePage,
			pageLabel: pageLabel(state.activePage),
			count: allRows.length,
			readOnly: allRows.length === 0 && !(state.savedKv[DNS_FIELD] !== state.loadedKv[DNS_FIELD]),
			items: allRows,
			writeItems: writeRows,
			deferredItems: deferredRows,
			savedRevision: state.savedRevision,
			loadedRevision: state.loadedRevision,
			versionsText: '保存版 ' + state.savedRevision + ' / 已加载版 ' + (state.loadedRevision === null ? '未知' : state.loadedRevision)
		};
	}

	function buildFaultSummary(method, envelope, timestamp) {
		var d = envelope && envelope.data ? envelope.data : {};
		var retry = nstr(d.retry || 'preview');
		var requestId = d.requestId || null;
		var inFlight = d.code === 'BUSY' && typeof d.observed === 'string' ? d.observed : null;
		var queryId = inFlight || requestId;
		return {
			kind: 'fault',
			method: method,
			state: 'error',
			code: d.code || 'UNKNOWN_ERROR',
			path: d.path || 'request',
			retry: retry,
			writes: own(d, 'writes') ? d.writes : 0,
			requestId: requestId,
			inFlightRequestId: inFlight,
			expected: own(d, 'expected') ? d.expected : null,
			observed: own(d, 'observed') ? d.observed : null,
			title: d.code === 'BUSY' ? ('有任务正在写入' + (inFlight ? '（' + inFlight + '）' : '')) : ('未写入或未完成：' + (d.code || 'UNKNOWN_ERROR')),
			savedRevision: null,
			loadedRevision: null,
			loadedVerified: false,
			isLoaded: false,
			draftKept: true,
			nextAction: retry,
			actualAction: 'none',
			actualActionLabel: actionLabel('none'),
			degradationReason: null,
			timestamp: timestamp || null,
			manualOnly: true,
			autoApply: false,
			autoRetry: false,
			manualActions: queryId ? ['query'] : [],
			queryEntry: {visible: Boolean(queryId), method: 'change.query', requestId: queryId, label: inFlight ? '查询正在执行的任务' : '按原任务号查单'},
			applyEntry: {visible: false, action: 'apply', manual: true, requiresPreview: true},
			userView: (Txn && typeof Txn.userStatusViewModel === 'function') ? Txn.userStatusViewModel({fault: d}) : undefined
		};
	}

	function buildConflictDiffs(state, faultData, opts) {
		opts = opts || {};
		var liveKv = opts.liveKv || null;
		var diffs = [];
		var seen = {};
		function pushItem(field, label, page, object, role, family, beforeVal, draftVal, liveVal, reason, sensitive, controlId) {
			var k = nstr(field) + '|' + nstr(reason);
			if (seen[k]) return;
			seen[k] = true;
			var sens = isSensitiveField(field, sensitive);
			var meta = fieldMeta(nstr(field));
			diffs.push({
				field: nstr(field),
				controlId: controlId !== undefined && controlId !== null ? nstr(controlId) : nstr(meta.controlId || field),
				label: nstr(label || field),
				page: nstr(page || '#home'),
				pageLabel: pageLabel(page || '#home'),
				object: nstr(object || field),
				role: nstr(role || 'general'),
				family: nstr(family || 'both'),
				reason: reason,
				sensitive: sens,
				draftBeforeText: redactText(beforeVal, sens, false),
				draftAfterText: redactText(draftVal, sens, true),
				liveText: redactText(liveVal, sens, false),
				expectedText: sens ? '（敏感值已隐藏）' : (liveVal === null || liveVal === undefined ? '' : nstr(liveVal)),
				observedDraftText: sens ? '已修改' : (draftVal === null || draftVal === undefined ? '' : nstr(draftVal))
			});
		}

		var fp = faultData && faultData.path ? nstr(faultData.path) : '';
		var exp = faultData && own(faultData, 'expected') ? faultData.expected : null;
		var obs = faultData && own(faultData, 'observed') ? faultData.observed : null;
		if (fp === 'baseRevision') {
			pushItem('baseRevision', '基线保存版本', '#home', '版本基线', 'revision', 'both', state.baseRevision, state.baseRevision, exp !== null ? exp : state.savedRevision, 'base_revision_changed', false, 'baseRevision');
		}
		if (fp === 'epoch' || fp === 'mockStore' || fp === 'recovery') {
			pushItem('epoch/' + fp, '配置版本或内容摘要', '#home', '配置快照', 'epoch', 'both', state.savedRevision, state.baseRevision, exp, 'epoch_or_store_digest_changed', false, fp);
		}
		var dnsMeta = fieldMeta(DNS_FIELD);
		Object.keys(state.intents).forEach(function(k) {
			var it = state.intents[k];
			var lv = (liveKv && own(liveKv, it.field)) ? nstr(liveKv[it.field]) : (it.field === DNS_FIELD && fp === 'changes.0.before' && exp !== null ? nstr(exp) : it.before);
			var liveVal = lv;
			var changedOnServer = nstr(lv) !== nstr(it.before);
			pushItem(it.field, it.label, it.page, it.object, it.role, it.family, it.before, it.after, liveVal,
				(it.field === DNS_FIELD && fp.indexOf('changes.') === 0) ? (changedOnServer ? 'server_value_changed' : 'intent_conflict') : (changedOnServer ? 'server_value_changed' : 'concurrent_draft_conflict'),
				it.sensitive, it.controlId);
		});
		if (!diffs.length && fp) {
			pushItem(fp, fp, dnsMeta.page, '事务校验', 'conflict', 'both', obs, null, exp, 'server_conflict', false, fp);
		}
		return diffs;
	}

	function buildComparisonDraft(currentKv, recoveryKv, opts) {
		opts = opts || {};
		currentKv = isObj(currentKv) ? currentKv : {};
		recoveryKv = isObj(recoveryKv) ? recoveryKv : {};
		var keys = Object.keys(currentKv).concat(Object.keys(recoveryKv));
		var uniq = {};
		keys.forEach(function(k) { uniq[k] = true; });
		var items = [];
		var intents = [];
		Object.keys(uniq).sort().forEach(function(k) {
			if (opts.onlyFields && opts.onlyFields.indexOf(k) === -1) return;
			var presentCur = own(currentKv, k), presentRec = own(recoveryKv, k);
			var b = presentCur ? nstr(currentKv[k]) : '', a = presentRec ? nstr(recoveryKv[k]) : '';
			if (presentCur === presentRec && b === a) return;
			var meta = fieldMeta(k, (opts.metaByField && opts.metaByField[k]) || {});
			// Non-open scopes (including roles.plan) still appear in comparison review, marked non-writable by makeDiffRow.
			var pseudo = {
				id: 'recovery:' + k, field: k, label: meta.label, page: meta.page, object: meta.object,
				role: meta.role, family: meta.family, scope: meta.scope, sensitive: meta.sensitive,
				controlId: meta.controlId,
				before: b, after: a, affected: meta.affected, unchanged: meta.unchanged,
				actionSave: meta.actionSave, actionApply: meta.actionApply, derived: []
			};
			items.push(makeDiffRow(pseudo, null));
			intents.push({
				id: pseudo.id, field: k, before: meta.sensitive ? null : b, after: meta.sensitive ? null : a,
				redacted: meta.sensitive === true, scope: meta.scope
			});
		});
		return {
			kind: 'comparison_draft', source: opts.source || 'recovery', createdFromRecovery: true,
			persisted: false, writes: 0, businessWrites: 0, readOnly: items.length === 0,
			baseSavedRevision: opts.baseSavedRevision !== undefined ? opts.baseSavedRevision : null,
			count: items.length, items: items, intents: intents,
			note: '由恢复点生成的新比较草稿，尚未写入；确认前仍需走统一预览/确认/查单。'
		};
	}

	function gateRoleConfirmation(input) {
		input = input || {};
		var scope = nstr(input.scope || ROLE_SCOPE);
		var openScopes = Array.isArray(input.openScopes) ? input.openScopes : OPEN_WRITE_SCOPES;
		// Strict boundary: only scopes present in BOTH caller openScopes and module OPEN_WRITE_SCOPES may pass.
		var scopeOpen = OPEN_WRITE_SCOPES.indexOf(scope) !== -1 && openScopes.indexOf(scope) !== -1;
		if (!scopeOpen) {
			return {
				ok: false, confirmed: false, persisted: false, code: 'SCOPE_DENIED', path: 'scope', retry: 'preview',
				scope: scope, issue: '#82', followupIssue: '#82', followupScope: scope,
				writes: 0, businessWrites: 0, loadedVerified: false, isLoaded: false,
				message: '角色关系确认（' + scope + '）属于 #82 后续开放范围，当前仅开放模拟存储 dns.plan；本次未写入任何配置，也未伪造成功。'
			};
		}
		if (input.confirmed !== true) {
			return {ok: false, confirmed: false, persisted: false, code: 'CONFIRMATION_REQUIRED', path: 'confirmed', scope: scope, writes: 0, businessWrites: 0, loadedVerified: false};
		}
		if (input.recoveryVerified !== true || input.hasRecovery !== true) {
			return {ok: false, confirmed: false, persisted: false, code: 'NO_SNAPSHOT', path: 'recovery', scope: scope, writes: 0, businessWrites: 0, loadedVerified: false,
				message: '缺少已验证恢复点，角色确认未执行。'};
		}
		var env = input.receiptEnvelope || null;
		if (!env && input.receipt) {
			env = {v: 1, method: Txn ? Txn.CONFIRM_METHOD : 'change.confirm', kind: 'response', data: input.receipt};
		}
		if (!env || !Txn || typeof Txn.receiptViewModel !== 'function') {
			return {ok: false, confirmed: false, persisted: false, code: 'RECEIPT_UNVERIFIED', path: 'receipt', scope: scope, writes: 0, businessWrites: 0, loadedVerified: false};
		}
		var rvm = Txn.receiptViewModel(env);
		if (!rvm) {
			return {ok: false, confirmed: false, persisted: false, code: 'RECEIPT_UNVERIFIED', path: 'receipt', scope: scope, writes: 0, businessWrites: 0, loadedVerified: false};
		}
		if (input.expectedRequestId && rvm.requestId !== input.expectedRequestId) {
			return {ok: false, confirmed: false, persisted: false, code: 'RECEIPT_UNVERIFIED', path: 'receipt.requestId', scope: scope, writes: 0, businessWrites: 0, loadedVerified: false};
		}
		// Receipts that are only accepted/saved/loading/protected/unknown/failed are never reported as success.
		var verifiedState = (rvm.state === 'loaded' && rvm.loadedVerified) || rvm.state === 'saved_only';
		if (!verifiedState) {
			return {ok: false, confirmed: false, persisted: false, code: 'RECEIPT_NOT_TERMINAL_VERIFIED', path: 'receipt.state', scope: scope,
				writes: 0, businessWrites: 0, loadedVerified: false, state: rvm.state, receiptView: rvm,
				message: '回执阶段为 ' + rvm.state + '，不能视为已加载或成功。'};
		}
		return {ok: true, confirmed: true, persisted: rvm.state === 'loaded', code: null, scope: scope, state: rvm.state, receiptView: rvm};
	}

	function buildIndependentTask(input, sessionState) {
		input = input || {};
		var kind = nstr(input.kind || input.taskKind || 'diagnostic');
		var allowedKinds = ['speedtest', 'latency', 'log', 'diagnostic', 'download', 'update', 'restart', 'subscription_sync', 'profile_save'];
		var known = allowedKinds.indexOf(kind) !== -1;
		var scopeMap = {
			speedtest: 'task.speedtest', latency: 'task.speedtest', log: 'task.log', diagnostic: 'task.diagnostic',
			download: 'task.download', update: 'task.update', restart: 'task.restart',
			subscription_sync: 'task.subscriptionSync', profile_save: 'task.profileSave'
		};
		var params = {};
		var rawParams = isObj(input.params) ? input.params : {};
		Object.keys(rawParams).forEach(function(k) {
			var v = rawParams[k];
			if (v === null || typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') {
				params[k] = isSensitiveField(k) ? '已修改' : v;
			}
		});
		var savedKv = (sessionState && sessionState.savedKv) || input.savedKv || {};
		var intents = (sessionState && sessionState.intents) || {};
		var indepMap = (sessionState && sessionState.independentSavedTasks) || {};
		var taskKey = nstr(input.taskKey || (input.profileId ? ('profile:' + input.profileId) : ''));
		var deps = [];
		var requiresSeparateConfirm = false;
		(input.dependsOn || []).forEach(function(dep) {
			var field = typeof dep === 'string' ? dep : nstr(dep.field);
			if (!field) return;
			var meta = fieldMeta(field);
			var explicitGiven = input.dependencyValues && own(input.dependencyValues, field);
			var draftPending = false;
			Object.keys(intents).forEach(function(k) { if (intents[k].field === field) draftPending = true; });
			var useExplicit = explicitGiven && input.confirmDependencies === true;
			if (draftPending) requiresSeparateConfirm = true;
			if (explicitGiven && !useExplicit) requiresSeparateConfirm = true;
			deps.push({
				field: field,
				source: useExplicit ? 'explicit_confirmed' : 'saved',
				value: meta.sensitive ? null : nstr(useExplicit ? input.dependencyValues[field] : savedKvValue(savedKv, field)),
				sensitive: meta.sensitive,
				draftPending: draftPending,
				draftValueUsed: false
			});
		});
		return {
			kind: 'independent_task',
			taskKind: kind,
			knownTaskKind: known,
			taskKey: taskKey || null,
			saveOnly: input.saveOnly === true,
			alreadySaved: Boolean(taskKey && isIndependentCovered(indepMap, taskKey)),
			scope: scopeMap[kind] || ('task.' + kind),
			taskId: nstr(input.taskId || ('T_' + kind + '_' + Object.keys(params).length)),
			params: params,
			paramsKeys: Object.keys(params).sort(),
			versionSource: input.versionSource || 'saved',
			draftIncluded: false,
			carriedDraftCount: 0,
			carriedDraftFields: [],
			dependencies: deps,
			requiresSeparateConfirm: requiresSeparateConfirm,
			executesBusinessWrite: false,
			mode: input.saveOnly === true ? 'isolated_save_only_task' : 'isolated_task_descriptor',
			writes: 0,
			businessWrites: 0,
			note: '独立任务只使用自身参数与明确依赖；不夹带会话草稿，不自动写业务键。'
		};
	}

	function checkStagePayload(payload) {
		if (!isObj(payload)) return {ok: false, code: 'INVALID_REQUEST', path: 'data', controlId: 'uploadId'};
		var uploadId = payload.uploadId;
		if (typeof uploadId !== 'string' || !UPLOAD_ID_RE.test(uploadId) || uploadId.indexOf('..') !== -1 || uploadId.length > 128) {
			return {ok: false, code: 'INVALID_REQUEST', path: 'uploadId', controlId: 'uploadId'};
		}
		var format = payload.format !== undefined ? payload.format : 'auto';
		if (format !== 'json' && format !== 'legacy' && format !== 'auto') {
			return {ok: false, code: 'INVALID_REQUEST', path: 'format', controlId: 'format'};
		}
		if (!isUint(payload.byteCount)) {
			return {ok: false, code: 'INVALID_REQUEST', path: 'byteCount', controlId: 'byteCount'};
		}
		var data = {uploadId: uploadId, format: format, byteCount: payload.byteCount};
		if (own(payload, 'filename') && payload.filename !== undefined && payload.filename !== null) {
			var fn = payload.filename;
			if (typeof fn !== 'string' || fn.length < 1 || fn.length > 255 || fn === '.' || fn === '..' || fn.indexOf('..') !== -1 || /[\\/]/.test(fn)) {
				return {ok: false, code: 'INVALID_REQUEST', path: 'filename', controlId: 'filename'};
			}
			data.filename = fn;
		}
		return {ok: true, data: data};
	}

	function validateStageResponseData(d) {
		if (!exactKeys(d, ['inputHandle', 'fileDigest', 'format', 'byteCount', 'expiresAt'])) return false;
		if (!isId(d.inputHandle) || typeof d.fileDigest !== 'string' || !SHA256_RE.test(d.fileDigest)) return false;
		if (d.format !== 'json' && d.format !== 'legacy') return false;
		if (!isUint(d.byteCount)) return false;
		return d.expiresAt === null || (typeof d.expiresAt === 'string' && d.expiresAt.length === 20 && UTC_SEC_RE.test(d.expiresAt));
	}

	function deriveExecutionFeedback(receipt, proof, opHint) {
		var st = receipt ? receipt.state : null;
		var failCode = receipt && receipt.failure && receipt.failure.code ? nstr(receipt.failure.code) : '';
		var ev = proof && proof.ok && isObj(proof.evidence) ? proof.evidence : null;
		var actualAction = 'none';
		var degradationReason = null;
		var hotReloadFallback = false;
		var readbackTimedOut = false;

		if (st === 'saved_only') {
			actualAction = 'save_only';
		} else if (st === 'loaded') {
			if (ev && typeof ev.actualAction === 'string' && ev.actualAction) {
				actualAction = ev.actualAction;
			} else {
				actualAction = opHint === 'save' ? 'save_only' : 'reload_dns';
			}
			if (ev && typeof ev.degradationReason === 'string' && ev.degradationReason && !SENSITIVE_RE.test(ev.degradationReason)) {
				degradationReason = ev.degradationReason;
				if (ev.degradationReason.indexOf('HOT_RELOAD') !== -1 || ev.degradationReason.indexOf('热重载') !== -1) {
					hotReloadFallback = true;
				}
			}
		} else if (st === 'old_running') {
			if (failCode === 'HOT_RELOAD_FALLBACK') {
				actualAction = 'hot_reload_fallback';
				degradationReason = '热重载失败，已回退保持旧运行版';
				hotReloadFallback = true;
			} else {
				actualAction = 'save_only';
				degradationReason = failCode ? ('已保存但未加载新运行版（' + failCode + '）') : '已保存但仍在运行旧版';
			}
		} else if (st === 'protected') {
			actualAction = 'protected_guard';
			var protMap = {
				DNS_UDP_VERIFY_FAILED: 'DNS UDP 验证失败，已进入保护状态',
				DNS_TCP_VERIFY_FAILED: 'DNS TCP 验证失败，已进入保护状态',
				DNS_QUERY_VERIFY_FAILED: 'DNS 实际查询验证失败，已进入保护状态',
				LOAD_VERIFY_FAILED: '加载回读验证失败，已进入保护状态',
				RUNTIME_PROOF_LOST: '加载运行证据丢失，已进入保护状态'
			};
			degradationReason = protMap[failCode] || (failCode ? ('已进入保护状态（' + failCode + '）') : '已进入保护状态');
		} else if (st === 'unknown') {
			actualAction = 'unknown';
			if (TIMEOUT_FAULT_CODES.indexOf(failCode) !== -1) {
				readbackTimedOut = true;
				degradationReason = '回读超时，运行状态未知，需人工对账';
			} else {
				degradationReason = failCode ? ('状态未知，需人工对账（' + failCode + '）') : '状态未知，需人工对账';
			}
		} else if (st === 'failed') {
			actualAction = 'none';
			degradationReason = failCode ? ('提交未生效（' + failCode + '）') : null;
		} else if (st === 'accepted' || st === 'saved' || st === 'loading') {
			actualAction = opHint === 'save' ? 'save_only' : 'reload_dns';
		}

		return {
			actualAction: actualAction,
			actualActionLabel: actionLabel(actualAction),
			degradationReason: degradationReason,
			hotReloadFallback: hotReloadFallback,
			readbackTimedOut: readbackTimedOut
		};
	}

	function createDraftSession(opts) {
		opts = opts || {};
		var kv = deepClone(opts.kv || {});
		if (!own(kv, DNS_FIELD) || kv[DNS_FIELD] === null || kv[DNS_FIELD] === '') kv[DNS_FIELD] = '1';
		var loadedKv = deepClone(isObj(opts.loadedKv) ? opts.loadedKv : {});
		loadedKv[DNS_FIELD] = own(loadedKv, DNS_FIELD) && loadedKv[DNS_FIELD] !== null && loadedKv[DNS_FIELD] !== '' ? String(loadedKv[DNS_FIELD]) : String(kv[DNS_FIELD]);
		var epoch = deepClone(opts.epoch || {
			bootId: 'B1', wanEpoch: 4, runEpoch: 7, savedRevision: Number(opts.savedRevision || opts.baseRevision || 12),
			loadedRevision: opts.loadedRevision === undefined ? Number(opts.savedRevision || opts.baseRevision || 12) : opts.loadedRevision,
			resourceDigest: 'rules1', capabilityDigest: 'cap1'
		});
		var savedRev = typeof opts.savedRevision === 'number' ? opts.savedRevision : epoch.savedRevision;
		var loadedRev = opts.loadedRevision !== undefined ? opts.loadedRevision : epoch.loadedRevision;
		var state = {
			schema: opts.schema === 1 ? 1 : 2,
			snapshotId: opts.snapshotId || 'R12',
			baseRevision: typeof opts.baseRevision === 'number' ? opts.baseRevision : savedRev,
			savedRevision: savedRev,
			loadedRevision: loadedRev,
			epoch: epoch,
			savedKv: kv,
			loadedKv: loadedKv,
			intents: {},
			pageInputs: {},
			activePage: opts.page || '#home',
			seq: 0,
			stagedInput: null,
			stagedInputs: {},
			independentSavedTasks: {}
		};
		if (epoch.savedRevision !== savedRev) state.epoch.savedRevision = savedRev;
		if (epoch.loadedRevision !== loadedRev) state.epoch.loadedRevision = loadedRev;

		var phase = 'idle';
		var editor = {
			open: false, multiField: false, id: null, key: null, field: null, controlId: null,
			entryValue: '', value: '', page: null, object: null, role: null, family: null, meta: null,
			entryFields: null, fields: null
		};
		var plan = null;
		var planMeta = null;
		var requestId = null;
		var requestIdPlanId = null;
		var requestNonce = 0;
		var lastConfirmEnvelope = null;
		var lastQueryEnvelope = null;
		var lastReceipt = null;
		var lastReceiptView = null;
		var lastReceiptTimestamp = null;
		var lastProof = null;
		var shuntExecCtx = isObj(opts.shuntExecContext) ? deepClone(opts.shuntExecContext) : null;
		var shuntExecApiOpt = opts.shuntExec || null;
		var lastPreviewEnvelope = null;
		var lastFault = null;
		var faultSummary = null;
		var conflictDiffs = [];
		var comparisonDraft = null;
		var lastResult = null;
		var lastActionLabel = null;
		var history = [];
		var inFlightConfirm = null;
		var uncertainRequests = {};
		var transport = opts.transport === 'ws' ? 'ws' : 'http';
		var caps = isObj(opts.capabilities) ? deepClone(opts.capabilities) : {};
		var send = typeof opts.send === 'function' ? opts.send : null;
		var readLiveKv = typeof opts.readLiveKv === 'function' ? opts.readLiveKv : null;
		var readRuntimeEvidence = typeof opts.readRuntimeEvidence === 'function' ? opts.readRuntimeEvidence : null;
		var readTaskRecord = typeof opts.readTaskRecord === 'function' ? opts.readTaskRecord : null;
		var taskBindings = {};
		var nowFn = typeof opts.now === 'function' ? opts.now : function() { return new Date().toISOString(); };
		var stats = {requests: {'change.preview': 0, 'change.confirm': 0, 'change.query': 0, 'input.stage': 0}, transports: []};

		function effectivePhase() {
			if (phase === 'idle' && Object.keys(state.intents).length > 0) return 'drafting';
			return phase;
		}

		function editorIsDirty() {
			if (!editor.open) return false;
			if (editor.multiField && isObj(editor.entryFields) && isObj(editor.fields)) {
				var ks = Object.keys(editor.entryFields);
				for (var i = 0; i < ks.length; i++) {
					if (editor.fields[ks[i]] !== editor.entryFields[ks[i]].entryValue) return true;
				}
				return false;
			}
			return editor.value !== editor.entryValue;
		}

		function wrappedSend(raw, meta) {
			if (!send) throw new Error('no internal txn channel configured');
			if (!meta || meta.prewrite !== false) throw new Error('prewrite channel rejected');
			if (['change.preview', 'change.confirm', 'change.query', STAGE_METHOD].indexOf(meta.method) === -1) {
				throw new Error('method outside unified scope');
			}
			stats.requests[meta.method] = (stats.requests[meta.method] || 0) + 1;
			stats.transports.push(meta.transport);
			return send(raw, meta);
		}

		function makePreviewAdapter() {
			if (!Change || typeof Change.createPreviewAdapter !== 'function') throw new Error('Fss4Change unavailable');
			return Change.createPreviewAdapter({transport: transport, capabilities: caps, send: wrappedSend});
		}
		function makeTxnAdapter() {
			if (!Txn || typeof Txn.createTxnAdapter !== 'function') throw new Error('Fss4Txn unavailable');
			return Txn.createTxnAdapter({transport: transport, capabilities: caps, send: wrappedSend});
		}

		function sanitizeForHistory(val, key) {
			var valueKeys = ['before', 'after', 'value', 'restored', 'entryValue', 'currentValue', 'modifiedValue', 'valueLabel', 'afterValue', 'beforeValue', 'inputHandle', 'grantId'];
			if (valueKeys.indexOf(key) !== -1) return key === 'after' ? '已修改' : undefined;
			if (key === 'message' || key === 'params' || key === 'kv' || key === 'kvPatch' || key === 'fields' || key === 'entryFields' || key === 'restoredFields') return undefined;
			if (key === 'changes' && Array.isArray(val)) {
				return val.map(function(c) { return {field: c && c.field ? String(c.field) : '', changed: true}; });
			}
			if (Array.isArray(val)) return val.map(function(x) { return sanitizeForHistory(x, ''); });
			if (isObj(val)) {
				var out = {};
				Object.keys(val).forEach(function(k) {
					var sv = sanitizeForHistory(val[k], k);
					if (sv !== undefined) out[k] = sv;
				});
				return out;
			}
			if (typeof val === 'string' && SENSITIVE_RE.test(val)) return '[redacted]';
			return val;
		}

		function recordHistory(entry) {
			var safeEntry = sanitizeForHistory(entry || {}, '') || {};
			var row = Object.assign({time: nowFn(), draftCountAfter: Object.keys(state.intents).length}, safeEntry);
			history.push(row);
			if (history.length > 100) history.shift();
		}

		function savedDnsValue() { return savedKvValue(state.savedKv, DNS_FIELD); }
		function loadedDnsValue() { return savedKvValue(state.loadedKv, DNS_FIELD); }

		function selectedDraftsSnapshot() {
			return Object.keys(state.intents).sort().filter(function(k) {
				return state.intents[k].selected !== false;
			}).map(function(k) {
				var it = state.intents[k];
				return {
					id: it.id,
					field: it.field,
					scope: it.scope,
					before: it.before,
					after: it.after,
					actionApply: it.actionApply
				};
			});
		}

		function clearIndependentCoverageFor(id, field) {
			Object.keys(state.independentSavedTasks).forEach(function(tk) {
				var rec = state.independentSavedTasks[tk];
				if (tk === id || tk === field) {
					delete state.independentSavedTasks[tk];
				} else if (rec && Array.isArray(rec.fields)) {
					var nextF = rec.fields.filter(function(f) { return f !== id && f !== field; });
					if (nextF.length !== rec.fields.length) {
						if (nextF.length === 0) delete state.independentSavedTasks[tk];
						else rec.fields = nextF;
					}
				}
			});
		}

		function upsertIntent(key, field, afterVal, o) {
			o = o || {};
			if (typeof field !== 'string' || !FIELD_NAME_RE.test(field)) throw new Error('invalid draft field');
			var id = nstr(key || field);
			if (!KEY_RE.test(id) || id === '.' || id === '..') throw new Error('invalid draft key');
			var meta = fieldMeta(field, o);
			var before = own(o, 'before') && o.before !== undefined && o.before !== null
				? nstr(o.before)
				: savedKvValue(state.savedKv, field);
			var after = nstr(afterVal);
			var existed = own(state.intents, id);
			clearIndependentCoverageFor(id, field);
			if (after === before) {
				if (existed) delete state.intents[id];
				if (phase === 'drafting' && Object.keys(state.intents).length === 0) phase = 'idle';
				return {changed: false, removed: existed, count: Object.keys(state.intents).length, id: id, field: field};
			}
			var prev = existed ? state.intents[id] : null;
			var mergedAffected = uniqueStrings((o.affected || meta.affected).concat(prev ? prev.affected : []));
			var derivedList = uniqueStrings((o.derived || (prev ? prev.derived : [])));
			var derivedDetails = Array.isArray(o.derivedDetails) ? deepClone(o.derivedDetails) : (prev && Array.isArray(prev.derivedDetails) ? deepClone(prev.derivedDetails) : null);
			state.intents[id] = {
				id: id, field: field, label: o.label || meta.label, page: o.page || meta.page,
				object: o.object || meta.object, role: o.role || meta.role, family: meta.family,
				scope: o.scope || meta.scope, sensitive: meta.sensitive,
				controlId: o.controlId !== undefined ? o.controlId : meta.controlId,
				before: before, after: after,
				actionSave: o.actionSave || meta.actionSave, actionApply: o.actionApply || meta.actionApply,
				affected: mergedAffected, unchanged: uniqueStrings(o.unchanged || (prev && prev.unchanged.length ? prev.unchanged : meta.unchanged)),
				derived: derivedList,
				derivedDetails: derivedDetails,
				derivedFrom: o.derivedFrom !== undefined ? nstr(o.derivedFrom) : (prev ? prev.derivedFrom : null),
				selected: o.selected !== undefined ? o.selected === true : (prev ? prev.selected : true),
				seq: prev ? prev.seq : ++state.seq
			};
			if (phase === 'idle' || phase === 'settled') phase = 'drafting';
			return {changed: true, removed: false, count: Object.keys(state.intents).length, id: id, field: field};
		}

		function clearPageInputForControl(page, controlId, field) {
			Object.keys(state.pageInputs).forEach(function(pg) {
				if (page && pg !== page) {
					// Also clean matching controlId on any other cached page to prevent stale restores.
				}
				var map = state.pageInputs[pg];
				if (!isObj(map)) return;
				if (controlId && own(map, controlId)) delete map[controlId];
				if (field && own(map, field)) delete map[field];
			});
		}

		function revertItem(keyOrField) {
			var removed = [];
			var removedIds = {};
			var removedFields = {};
			function collectMatch(k) {
				var it = state.intents[k];
				removed.push({
					id: k, field: it.field, page: it.page, controlId: it.controlId, restoreValue: it.before
				});
				removedIds[k] = true;
				removedFields[it.field] = true;
				clearPageInputForControl(it.page, it.controlId, it.field);
				delete state.intents[k];
			}

			Object.keys(state.intents).forEach(function(k) {
				if (k === keyOrField || state.intents[k].field === keyOrField) {
					collectMatch(k);
				}
			});
			// Cascade-remove dependent drafts explicitly derivedFrom a reverted item.
			var cascaded = true;
			while (cascaded) {
				cascaded = false;
				Object.keys(state.intents).forEach(function(k) {
					var dep = state.intents[k].derivedFrom;
					if (dep && (removedIds[dep] || removedFields[dep])) {
						collectMatch(k);
						cascaded = true;
					}
				});
			}
			// Recompute derived references on remaining intents.
			if (removed.length > 0) {
				Object.keys(state.intents).forEach(function(k) {
					var it = state.intents[k];
					if (Array.isArray(it.derived) && it.derived.length) {
						it.derived = it.derived.filter(function(tag) { return !removedIds[tag] && !removedFields[tag]; });
					}
					if (Array.isArray(it.derivedDetails) && it.derivedDetails.length) {
						it.derivedDetails = it.derivedDetails.filter(function(dd) {
							return !dd || (!removedIds[dd.key] && !removedFields[dd.field]);
						});
					}
				});
			}

			if (editor.open) {
				if (editor.multiField && isObj(editor.entryFields) && isObj(editor.fields)) {
					Object.keys(editor.entryFields).forEach(function(ef) {
						var spec = editor.entryFields[ef];
						if (ef === keyOrField || spec.field === keyOrField || spec.controlId === keyOrField || removedIds[ef] || removedFields[spec.field]) {
							editor.fields[ef] = spec.entryValue;
						}
					});
				} else if (editor.key === keyOrField || editor.field === keyOrField || editor.id === keyOrField || removedIds[editor.key] || removedFields[editor.field]) {
					editor.value = editor.entryValue;
				}
			}

			var planInvalidated = false;
			if (removed.length > 0) {
				if (plan !== null) {
					plan = null;
					planMeta = null;
					planInvalidated = true;
				}
				if (phase === 'preview_ready' || phase === 'drafting' || phase === 'conflict') {
					phase = Object.keys(state.intents).length > 0 ? 'drafting' : 'idle';
				}
			}
			recordHistory({type: 'revert', key: nstr(keyOrField), removedCount: removed.length, planInvalidated: planInvalidated});
			return {
				ok: true,
				removed: removed,
				count: Object.keys(state.intents).length,
				restored: removed.length ? removed[0].restoreValue : null,
				controlId: removed.length ? removed[0].controlId : null,
				phase: effectivePhase(),
				planInvalidated: planInvalidated
			};
		}

		function beginEditor(bo) {
			bo = bo || {};
			if (bo.fields && (isObj(bo.fields) || Array.isArray(bo.fields))) {
				var entryFields = {};
				var currentFields = {};
				var firstField = null;
				var firstControlId = null;
				var defaultPage = bo.page || '#rules';
				var specs = Array.isArray(bo.fields) ? bo.fields : Object.keys(bo.fields).map(function(fk) {
					var v = bo.fields[fk];
					return isObj(v) ? Object.assign({field: fk}, v) : {field: fk, entryValue: v, value: v};
				});
				if (!specs.length) throw new Error('editor fields required');
				specs.forEach(function(sp) {
					var f = nstr(sp.field || sp.name || '');
					if (!f) throw new Error('editor field required');
					var meta = fieldMeta(f, Object.assign({page: defaultPage}, sp));
					var existing = null;
					Object.keys(state.intents).forEach(function(k) {
						if (!existing && (k === (sp.key || f) || state.intents[k].field === f)) existing = state.intents[k];
					});
					var ev = sp.entryValue !== undefined ? nstr(sp.entryValue) : (sp.value !== undefined ? nstr(sp.value) : (existing ? existing.after : savedKvValue(state.savedKv, f)));
					var cv = sp.value !== undefined ? nstr(sp.value) : ev;
					var cid = sp.controlId !== undefined ? sp.controlId : meta.controlId;
					entryFields[f] = {
						field: f, key: nstr(sp.key || f), controlId: cid,
						entryValue: ev, sensitive: meta.sensitive === true, meta: meta, page: sp.page || meta.page || defaultPage
					};
					currentFields[f] = cv;
					if (!firstField) { firstField = f; firstControlId = cid; }
				});
				editor = {
					open: true, multiField: true,
					id: nstr(bo.id || ('ed:multi:' + firstField)),
					key: nstr(bo.key || bo.id || firstField),
					field: firstField, controlId: firstControlId,
					entryValue: entryFields[firstField].entryValue,
					value: currentFields[firstField],
					page: defaultPage, object: bo.object || '局部编辑', role: bo.role || 'general', family: nstr(bo.family || 'both'),
					meta: entryFields[firstField].meta,
					entryFields: entryFields, fields: currentFields
				};
				return getEditor();
			}

			var field = nstr(bo.field || '');
			if (!field) throw new Error('editor field required');
			var existing = null;
			Object.keys(state.intents).forEach(function(k) {
				if (!existing && state.intents[k].field === field) existing = state.intents[k];
			});
			var meta = fieldMeta(field, bo);
			var entry = bo.entryValue !== undefined ? nstr(bo.entryValue) : (existing ? existing.after : savedKvValue(state.savedKv, field));
			var controlId = bo.controlId !== undefined ? bo.controlId : meta.controlId;
			editor = {
				open: true, multiField: false, id: nstr(bo.id || ('ed:' + field)), key: nstr(bo.key || bo.id || field),
				field: field, controlId: controlId, entryValue: entry, value: bo.value !== undefined ? nstr(bo.value) : entry,
				page: bo.page || meta.page, object: bo.object || meta.object, role: bo.role || meta.role, family: meta.family,
				meta: meta, entryFields: null, fields: null
			};
			return getEditor();
		}

		function getEditor() {
			if (editor.multiField && isObj(editor.entryFields) && isObj(editor.fields)) {
				var pubFields = {};
				var pubEntry = {};
				var anySens = false;
				Object.keys(editor.entryFields).forEach(function(f) {
					var spec = editor.entryFields[f];
					if (spec.sensitive) {
						anySens = true;
						pubFields[f] = null;
						pubEntry[f] = null;
					} else {
						pubFields[f] = editor.fields[f];
						pubEntry[f] = spec.entryValue;
					}
				});
				var dirtyM = editorIsDirty();
				return {
					open: editor.open, multiField: true, id: editor.id, key: editor.key,
					field: editor.field, controlId: editor.controlId,
					entryValue: anySens ? null : editor.entryValue,
					value: anySens ? null : editor.value,
					currentValue: anySens ? null : editor.value,
					fields: pubFields, entryFields: pubEntry,
					dirty: dirtyM, page: editor.page, sensitive: anySens,
					valueLabel: anySens ? (dirtyM ? '已修改' : '（敏感值已隐藏）') : undefined
				};
			}
			var sens = editor.meta ? editor.meta.sensitive === true : false;
			var dirty = editorIsDirty();
			var out = {
				open: editor.open, multiField: false, id: editor.id, key: editor.key,
				field: editor.field, controlId: editor.controlId,
				entryValue: sens ? null : editor.entryValue,
				value: sens ? null : editor.value,
				currentValue: sens ? null : editor.value,
				dirty: dirty, page: editor.page, sensitive: sens
			};
			if (sens) {
				out.valueLabel = dirty ? '已修改' : '未修改';
				out.redacted = true;
			}
			return out;
		}

		function probeChannel() {
			var missing = [];
			if (!send || typeof send !== 'function') {
				return {
					ok: false, channelAvailable: false, code: 'TRANSPORT_UNAVAILABLE', transport: transport,
					missing: ['internalTxnSend'],
					message: '未接入已验证的安全内部提交通道（TRANSPORT_UNAVAILABLE）：当前为只读/本地草稿模式，不会写入真实配置，也不会伪造已保存或已加载。'
				};
			}
			var p = Change && Change.probeTransport ? Change.probeTransport({transport: transport, capabilities: caps}) : {ok: false, missing: ['Fss4Change']};
			var tc = Txn && Txn.probeTransport ? Txn.probeTransport({transport: transport, capabilities: caps, method: 'change.confirm'}) : {ok: false, missing: ['Fss4Txn']};
			missing = missing.concat(p.missing || []);
			(tc.missing || []).forEach(function(m) { if (missing.indexOf(m) === -1) missing.push(m); });
			var ok = Boolean(p.ok && tc.ok);
			return {
				ok: ok, channelAvailable: ok, code: ok ? null : 'TRANSPORT_UNAVAILABLE', transport: transport, missing: missing,
				message: ok ? '' : ('安全提交通道探针未通过（TRANSPORT_UNAVAILABLE，缺少能力 ' + missing.join(',') + '）：当前仅开放只读查看与本地草稿，提交不会执行。')
			};
		}

		function removeDraftForBinding(binding, targetDns) {
			var removed = false;
			if (binding && binding.chosenIntent) {
				var ci = binding.chosenIntent;
				var cur = own(state.intents, ci.id) ? state.intents[ci.id] : null;
				if (cur && cur.after === ci.after && cur.before === ci.before) {
					delete state.intents[ci.id];
					removed = true;
				}
			}
			if (targetDns !== undefined && targetDns !== null) {
				var td = nstr(targetDns);
				Object.keys(state.intents).forEach(function(k) {
					var it = state.intents[k];
					if (it.scope === SCOPE_DNS_PLAN && it.field === DNS_FIELD && it.after === td) {
						delete state.intents[k];
						removed = true;
					}
				});
			}
			return removed;
		}

		function applyVerifiedReceiptBaseline(r, binding, proof) {
			// Monotonic baseline updates; never regress revisions when reading an older historical task receipt.
			if (r.state === 'loaded') {
				if (proof && proof.ok) {
					var targetDns = proof.targetDns;
					if (r.savedRevision >= state.savedRevision) {
						state.savedRevision = r.savedRevision;
						state.epoch.savedRevision = r.savedRevision;
						state.baseRevision = r.savedRevision;
						state.savedKv[DNS_FIELD] = targetDns;
					}
					if (state.loadedRevision === null || r.loadedRevision >= state.loadedRevision) {
						state.loadedRevision = r.loadedRevision;
						state.epoch.loadedRevision = r.loadedRevision;
						state.loadedKv[DNS_FIELD] = targetDns;
					}
					state.epoch.runEpoch = r.runEpoch;
					if (r.bootId) state.epoch.bootId = r.bootId;
					state.epoch.wanEpoch = r.wanEpoch;
					removeDraftForBinding(binding, targetDns);
				}
				return;
			}
			if (r.state === 'saved_only' || r.state === 'old_running') {
				if (binding && r.savedRevision >= state.savedRevision) {
					var savedTarget = binding.targetDns;
					if (readLiveKv) {
						try {
							var lv = readLiveKv();
							if (lv && own(lv, DNS_FIELD) && lv[DNS_FIELD] !== null) savedTarget = nstr(lv[DNS_FIELD]);
						} catch (e) {}
					}
					state.savedRevision = r.savedRevision;
					state.epoch.savedRevision = r.savedRevision;
					state.baseRevision = r.savedRevision;
					state.savedKv[DNS_FIELD] = savedTarget;
					if (r.loadedRevision !== null) {
						state.loadedRevision = r.loadedRevision;
						state.epoch.loadedRevision = r.loadedRevision;
					}
					// Only saved_only clears the saved DNS intent; old_running keeps draft so draftKept=true is truthful.
					if (r.state === 'saved_only') {
						removeDraftForBinding(binding);
					}
				}
			}
		}

		function evaluateLoadedProof(r, binding) {
			var comps = r && isObj(r.components) ? r.components : {};
			if (!r || r.state !== 'loaded' || r.loadedRevision === null || r.loadedRevision !== r.savedRevision) {
				return {ok: false, code: 'LOADED_VERSION_MISMATCH'};
			}
			if (comps.dns !== 'verified' || comps.udp !== 'verified' || comps.tcp !== 'verified' || comps.query !== 'verified') {
				return {ok: false, code: 'DNS_COMPONENTS_NOT_VERIFIED'};
			}
			if (!binding) return {ok: false, code: 'TASK_BINDING_MISSING'};
			if (r.requestId !== binding.requestId) return {ok: false, code: 'REQUEST_ID_MISMATCH'};
			if (binding.bootId && r.bootId !== binding.bootId) return {ok: false, code: 'BOOT_EPOCH_MISMATCH'};
			if (binding.wanEpoch !== undefined && binding.wanEpoch !== null && r.wanEpoch !== binding.wanEpoch) return {ok: false, code: 'WAN_EPOCH_MISMATCH'};
			if (!readRuntimeEvidence) return {ok: false, code: 'RUNTIME_EVIDENCE_READER_MISSING'};
			var ev = null;
			try { ev = readRuntimeEvidence(); } catch (e) { ev = null; }
			if (!isObj(ev)) return {ok: false, code: 'RUNTIME_EVIDENCE_MISSING'};
			var expectedDns = nstr(binding.targetDns);
			if (nstr(ev.dnsPlan) !== expectedDns) return {ok: false, code: 'RUNTIME_EVIDENCE_DNS_MISMATCH'};
			if (ev.udp !== 'verified' || ev.tcp !== 'verified' || ev.query !== 'verified' || ev.verified !== true) {
				return {ok: false, code: 'RUNTIME_EVIDENCE_CHECKS_NOT_VERIFIED'};
			}
			if (nstr(ev.loadedRevision) !== nstr(r.loadedRevision) || nstr(ev.savedRevision) !== nstr(r.savedRevision) || nstr(ev.runEpoch) !== nstr(r.runEpoch)) {
				return {ok: false, code: 'RUNTIME_EVIDENCE_VERSION_MISMATCH'};
			}
			if (ev.lastRequestId !== r.requestId) return {ok: false, code: 'RUNTIME_EVIDENCE_REQUEST_MISMATCH'};
			if (ev.bootId !== r.bootId || nstr(ev.wanEpoch) !== nstr(r.wanEpoch)) return {ok: false, code: 'RUNTIME_EVIDENCE_EPOCH_MISMATCH'};
			return {ok: true, evidence: ev, targetDns: expectedDns};
		}

		function computeRuntimeEvidenceView(receipt, proof) {
			var comps = receipt && isObj(receipt.components) ? receipt.components : {};
			var proofOk = Boolean(proof && proof.ok);
			var diskEvidence = proofOk ? proof.evidence : null;
			return {
				dns: comps.dns || null, udp: comps.udp || null, tcp: comps.tcp || null, query: comps.query || null,
				udpVerified: comps.udp === 'verified', tcpVerified: comps.tcp === 'verified', queryVerified: comps.query === 'verified',
				allVerified: comps.dns === 'verified' && comps.udp === 'verified' && comps.tcp === 'verified' && comps.query === 'verified',
				diskEvidence: diskEvidence, diskReadbackVerified: receipt && receipt.state === 'loaded' ? proofOk : null
			};
		}

		function enrichReceiptView(rvm, receipt, proof, ts, opHint) {
			if (!rvm) return null;
			var fb = deriveExecutionFeedback(receipt, proof, opHint);
			var copy = deepClone(rvm);
			copy.actualAction = fb.actualAction;
			copy.actualActionLabel = fb.actualActionLabel;
			copy.degradationReason = fb.degradationReason;
			copy.hotReloadFallback = fb.hotReloadFallback;
			copy.readbackTimedOut = fb.readbackTimedOut;
			copy.timestamp = ts;
			copy.shuntExecReceipt = buildDraftShuntExecReceipt(receipt, proof, shuntExecCtx, shuntExecApiOpt);
			return copy;
		}

		function makeUnknownResult(rid, code, baseReceipt, binding, sourceMethod, mopts) {
			mopts = mopts || {};
			var ts = nowFn();
			var saved = (baseReceipt && typeof baseReceipt.savedRevision === 'number') ? baseReceipt.savedRevision
				: (binding && typeof binding.savedRevisionBefore === 'number' ? binding.savedRevisionBefore : state.savedRevision);
			var run = (baseReceipt && typeof baseReceipt.runEpoch === 'number') ? baseReceipt.runEpoch
				: (binding && typeof binding.runEpochBefore === 'number' ? binding.runEpochBefore : state.epoch.runEpoch);
			var boot = baseReceipt && baseReceipt.bootId ? baseReceipt.bootId : (binding && binding.bootId ? binding.bootId : state.epoch.bootId);
			var wan = (baseReceipt && baseReceipt.wanEpoch !== undefined) ? baseReceipt.wanEpoch
				: (binding && binding.wanEpoch !== undefined ? binding.wanEpoch : state.epoch.wanEpoch);
			var guard = baseReceipt && (baseReceipt.guardState === 'active' || baseReceipt.guardState === 'unknown') ? baseReceipt.guardState : 'unknown';
			var normCode = String(code || 'RECONCILE_REQUIRED').slice(0, 64);
			var env = {
				v: 1, method: sourceMethod === 'change.confirm' ? 'change.confirm' : 'change.query', kind: 'response',
				data: {
					requestId: rid || requestId || 'U_UNKNOWN', state: 'unknown', savedRevision: saved, loadedRevision: null,
					bootId: boot, wanEpoch: wan, runEpoch: run,
					components: {dns: 'unknown', udp: 'unknown', tcp: 'unknown', query: 'unknown'},
					guardState: guard, rollback: 'unavailable', nextAction: 'reconcile',
					failure: {code: normCode, path: TIMEOUT_FAULT_CODES.indexOf(normCode) !== -1 ? 'readback' : 'runtimeEvidence'}
				}
			};
			var rvm = enrichReceiptView(safeReceiptViewModel(env), env.data, null, ts, binding && binding.op);
			if (mopts.updateActiveState !== false) {
				lastReceipt = deepClone(env.data);
				lastReceiptView = rvm;
				lastReceiptTimestamp = ts;
				lastProof = null;
				phase = 'unknown';
			}
			var fb = deriveExecutionFeedback(env.data, null, binding && binding.op);
			return {
				ok: false, state: 'unknown', code: normCode, reasonCode: normCode,
				receipt: deepClone(env.data), view: rvm,
				savedRevision: saved, loadedRevision: null, loadedVerified: false, draftKept: true,
				actualAction: fb.actualAction, actualActionLabel: fb.actualActionLabel,
				degradationReason: fb.degradationReason,
				hotReloadFallback: fb.hotReloadFallback,
				readbackTimedOut: fb.readbackTimedOut,
				timestamp: ts,
				runtimeEvidence: computeRuntimeEvidenceView(env.data, null),
				confirmView: null
			};
		}

		function makeUnknownLockRejection(actionName) {
			var ts = nowFn();
			return {
				ok: false,
				kind: 'fault',
				code: 'UNKNOWN_RECONCILE_REQUIRED',
				path: 'phase',
				retry: 'reconcile',
				nextAction: 'reconcile',
				phase: 'unknown',
				writes: 0,
				businessWrites: 0,
				requestId: requestId,
				loadedRevision: null,
				loadedVerified: false,
				draftKept: true,
				timestamp: ts,
				message: '当前会话处于状态未知（unknown），已阻断 ' + actionName + '；仅允许按原任务号查单（change.query）或明确人工对账。'
			};
		}

		function resolveTaskBinding(rid, receipt) {
			if (own(taskBindings, rid)) return taskBindings[rid];
			if (readTaskRecord) {
				var rec = null;
				try { rec = readTaskRecord(rid); } catch (e) { rec = null; }
				if (isObj(rec) && rec.requestId === rid && typeof rec.planId === 'string') {
					var r = isObj(rec.receipt) ? rec.receipt : (receipt || {});
					var b = {
						requestId: rid, planId: rec.planId, inputDigest: rec.inputDigest || null, op: rec.op || 'apply',
						targetDns: rec.targetDns !== undefined && rec.targetDns !== null ? nstr(rec.targetDns) : '',
						beforeDns: rec.beforeDns !== undefined && rec.beforeDns !== null ? nstr(rec.beforeDns) : '',
						baseRevision: rec.savedBefore || (r.savedRevision || state.savedRevision),
						savedRevisionBefore: rec.savedBefore || state.savedRevision,
						runEpochBefore: rec.runEpoch || state.epoch.runEpoch,
						bootId: rec.bootId || r.bootId || state.epoch.bootId,
						wanEpoch: rec.wanEpoch !== undefined ? rec.wanEpoch : r.wanEpoch,
						chosenIntent: null
					};
					taskBindings[rid] = b;
					return b;
				}
			}
			return null;
		}

		function handleReceiptEnvelope(env, sourceMethod, binding, ropts) {
			ropts = ropts || {};
			var updateActive = ropts.updateActiveState !== false && ropts.affectPhase !== false;
			if (!Txn || typeof Txn.receiptViewModel !== 'function') throw new Error('Fss4Txn unavailable');
			var rawRvm = Txn.receiptViewModel(env);
			if (!rawRvm || !rawRvm.requestId) {
				var badRid = (env && env.data && env.data.requestId) || (binding && binding.requestId) || requestId;
				return makeUnknownResult(badRid, 'INVALID_RECEIPT', null, binding, sourceMethod, {updateActiveState: updateActive});
			}
			var r = env.data;
			var st = r.state;
			var proof = null;
			if (st === 'loaded') {
				proof = evaluateLoadedProof(r, binding);
				if (!proof.ok) {
					return makeUnknownResult(r.requestId, proof.code, r, binding, sourceMethod, {updateActiveState: updateActive});
				}
				applyVerifiedReceiptBaseline(r, binding, proof);
			} else if (st === 'saved_only' || st === 'old_running') {
				applyVerifiedReceiptBaseline(r, binding, null);
			}

			var ts = nowFn();
			var opHint = (binding && binding.op) || (plan && plan.op) || 'apply';
			var rvm = enrichReceiptView(rawRvm, r, proof, ts, opHint);
			var fb = deriveExecutionFeedback(r, proof, opHint);

			if (updateActive) {
				lastReceipt = deepClone(r);
				lastReceiptView = rvm;
				lastReceiptTimestamp = ts;
				lastProof = proof;
				if (st === 'protected') phase = 'protected';
				else if (st === 'unknown') phase = 'unknown';
				else if (st === 'failed') phase = 'failed';
				else if (st === 'loaded' || st === 'saved_only') phase = 'settled';
				else if (st === 'old_running') phase = 'drafting';
				else phase = 'querying';
				if (st === 'loaded' || st === 'saved_only' || st === 'old_running' || st === 'failed' || st === 'protected') {
					delete uncertainRequests[r.requestId];
				}
			}
			return {
				ok: (st === 'loaded' && proof && proof.ok) || st === 'saved_only',
				state: st, receipt: deepClone(r), view: rvm,
				savedRevision: r.savedRevision, loadedRevision: r.loadedRevision,
				loadedVerified: st === 'loaded' && rvm.loadedVerified === true && Boolean(proof && proof.ok),
				draftKept: st !== 'loaded' || !proof || !proof.ok ? true : !rvm.loadedVerified,
				actualAction: fb.actualAction, actualActionLabel: fb.actualActionLabel,
				degradationReason: fb.degradationReason,
				hotReloadFallback: fb.hotReloadFallback,
				readbackTimedOut: fb.readbackTimedOut,
				timestamp: ts,
				runtimeEvidence: computeRuntimeEvidenceView(r, proof)
			};
		}

		function safeFaultData(d) {
			d = d || {};
			var out = {
				code: nstr(d.code || 'UNKNOWN_ERROR'), path: nstr(d.path || 'request'), retry: nstr(d.retry || 'preview'),
				writes: own(d, 'writes') ? d.writes : 0, requestId: d.requestId || null,
				expected: null, observed: null
			};
			if (!SENSITIVE_RE.test(out.path)) {
				['expected', 'observed'].forEach(function(k) {
					var v = d[k];
					if (v === null || typeof v === 'number' || typeof v === 'boolean') out[k] = v === undefined ? null : v;
					else if (typeof v === 'string' && v.length <= 128 && !SENSITIVE_RE.test(v)) out[k] = v;
				});
			}
			return out;
		}

		function handleFaultEnvelope(method, env, fopts) {
			fopts = fopts || {};
			var updateActive = fopts.updateActiveState !== false;
			var ts = nowFn();
			var safeFd = safeFaultData(env && env.data ? env.data : {});
			env = {v: 1, method: method, kind: 'error', data: safeFd};
			var summary = buildFaultSummary(method, env, ts);
			var code = summary.code;
			var nextPhase = (code === 'CONFLICT' || code === 'REPLAN' || code === 'EXPIRED' || code === 'PLAN_USED' || code === 'ID_REUSED' || code === 'INPUT_CHANGED')
				? 'conflict'
				: 'failed';
			var diffs = code === 'CONFLICT' ? buildConflictDiffs(state, env.data || {}, {
				liveKv: fopts.liveKv || (readLiveKv ? readLiveKv() : null)
			}) : [];

			if (updateActive) {
				lastFault = deepClone(safeFd);
				lastReceipt = null;
				lastReceiptTimestamp = ts;
				lastProof = null;
				faultSummary = summary;
				lastReceiptView = summary;
				phase = nextPhase;
				conflictDiffs = diffs;
			}
			recordHistory({type: 'fault', method: method, code: code, path: summary.path, stateAfter: updateActive ? phase : effectivePhase()});
			return {
				ok: false, kind: 'fault', code: code, fault: deepClone(safeFd), view: summary,
				writes: safeFd.writes,
				savedRevision: null, loadedRevision: null,
				conflictDiffs: deepClone(diffs), draftKept: true, draftCount: Object.keys(state.intents).length,
				loadedVerified: false, phase: updateActive ? phase : effectivePhase(),
				timestamp: ts
			};
		}

		function stagedInputChangedSincePlan() {
			if (!planMeta) return false;
			if (planMeta.boundViaStage) {
				if (!state.stagedInput || state.stagedInput.inputHandle !== planMeta.stagedInputHandle) return true;
				if (planMeta.stagedFileDigest && state.stagedInput.fileDigest !== planMeta.stagedFileDigest) return true;
			} else if (!planMeta.stagedInputHandle && state.stagedInput && state.stagedInput.inputHandle) {
				return true;
			}
			return false;
		}

		function isPlanCurrent() {
			if (!plan || !planMeta) return false;
			if (plan.baseRevision !== state.baseRevision) return false;
			var cur = buildWritePlanData(state, plan.op, {
				intentIds: planMeta.intentIds ? planMeta.intentIds : undefined,
				inputHandle: planMeta.stagedInputHandle !== undefined ? planMeta.stagedInputHandle : null
			});
			if (plan.op !== cur.data.op) return false;
			if (JSON.stringify(cur.data.changes) !== JSON.stringify(plan.changes)) return false;
			if (JSON.stringify(selectedDraftsSnapshot()) !== planMeta.selectedSnapshot) return false;
			if (stagedInputChangedSincePlan()) return false;
			return true;
		}

		function computeExpectedActions(dm, op, pureApply) {
			var selectedRows = dm.items.filter(function(r) { return r.selected && !r.alreadySavedIndependently; });
			var excludedRows = dm.items.filter(function(r) { return !r.selected || r.alreadySavedIndependently; });
			var fullRestartRows = selectedRows.filter(function(r) { return r.actionApply === 'full_restart'; });
			var applyAction = 'none';
			if (fullRestartRows.length > 0) {
				applyAction = 'full_restart';
			} else if (selectedRows.some(function(r) { return r.actionApply === 'hot_reload'; })) {
				applyAction = 'hot_reload';
			} else if (selectedRows.some(function(r) { return r.actionApply === 'reload_dns' || r.actionApply === 'dns_reload'; }) || pureApply) {
				applyAction = 'reload_dns';
			} else if (selectedRows.some(function(r) { return r.actionApply === 'schedule_only'; })) {
				applyAction = 'schedule_only';
			} else if (selectedRows.some(function(r) { return r.actionApply === 'role_preview_only'; })) {
				applyAction = 'role_preview_only';
			} else if (selectedRows.length > 0) {
				applyAction = 'save_only';
			}
			var isSaveOnly = (op === 'save') || (!op && plan && plan.op === 'save');
			var expectedAction = isSaveOnly ? 'save_only' : applyAction;
			var requiresFullRestartConfirm = !isSaveOnly && applyAction === 'full_restart';
			return {
				selectedRows: selectedRows,
				excludedRows: excludedRows,
				fullRestartFields: fullRestartRows.map(function(r) { return r.field; }),
				expectedAction: expectedAction,
				expectedActionLabel: actionLabel(expectedAction),
				expectedApplyAction: applyAction,
				expectedApplyActionLabel: actionLabel(applyAction),
				requiresFullRestartConfirm: requiresFullRestartConfirm
			};
		}

		function sessionRuntimeEvidenceVerified() {
			if (state.loadedRevision === null || state.loadedRevision === undefined) return false;
			if (state.savedRevision !== state.loadedRevision) return false;
			if (lastReceipt && lastReceipt.state === 'loaded' && lastProof && lastProof.ok === true &&
				lastReceipt.savedRevision === state.savedRevision &&
				lastReceipt.loadedRevision === state.loadedRevision &&
				(!state.epoch.bootId || !lastReceipt.bootId || lastReceipt.bootId === state.epoch.bootId) &&
				(state.epoch.wanEpoch === undefined || lastReceipt.wanEpoch === undefined || nstr(lastReceipt.wanEpoch) === nstr(state.epoch.wanEpoch)) &&
				(state.epoch.runEpoch === undefined || lastReceipt.runEpoch === undefined || nstr(lastReceipt.runEpoch) === nstr(state.epoch.runEpoch)) &&
				(!lastProof.targetDns || nstr(lastProof.targetDns) === loadedDnsValue())) {
				return true;
			}
			if (!readRuntimeEvidence) return false;
			var ev = null;
			try { ev = readRuntimeEvidence(); } catch (e) { ev = null; }
			if (!isObj(ev) || ev.verified !== true) return false;
			if (ev.udp !== 'verified' || ev.tcp !== 'verified' || ev.query !== 'verified') return false;
			if (nstr(ev.loadedRevision) !== nstr(state.loadedRevision) || nstr(ev.savedRevision) !== nstr(state.savedRevision)) return false;
			if (ev.dnsPlan !== undefined && nstr(ev.dnsPlan) !== loadedDnsValue()) return false;
			if (ev.bootId !== undefined && state.epoch.bootId && ev.bootId !== state.epoch.bootId) return false;
			if (ev.wanEpoch !== undefined && state.epoch.wanEpoch !== undefined && nstr(ev.wanEpoch) !== nstr(state.epoch.wanEpoch)) return false;
			return true;
		}

		function sessionReceiptUserView(r) {
			if (!r) return null;
			if (r.state === 'loaded') return Txn.userStatusViewModel({receipt: r, loadedVerified: Boolean(lastProof && lastProof.ok)});
			return Txn.userStatusViewModel({receipt: r});
		}

		function getSessionUserStatusView() {
			if (!Txn || typeof Txn.userStatusViewModel !== 'function') return null;
			var dm = getDiffModel(state);
			var ph = effectivePhase();
			var techBase = {
				draftCount: dm.count,
				hasTask: Boolean(requestId),
				requestId: requestId || null,
				planId: plan ? plan.planId : null,
				baseRevision: state.baseRevision,
				savedRevision: state.savedRevision,
				loadedRevision: state.loadedRevision,
				runtimeEvidenceVerified: sessionRuntimeEvidenceVerified(),
				epoch: state.epoch
			};
			if (ph === 'unknown') {
				if (lastReceipt) return sessionReceiptUserView(lastReceipt);
				if (lastFault) return Txn.userStatusViewModel({fault: lastFault});
				return Txn.userStatusViewModel({fault: {code: 'RECONCILE_REQUIRED', path: 'phase', retry: 'query', writes: null, requestId: requestId || null}});
			}
			if (ph === 'protected') {
				if (lastReceipt) return sessionReceiptUserView(lastReceipt);
				return Txn.userStatusViewModel({fault: {code: 'GUARD_ACTIVE', path: 'guard', retry: 'reconcile', writes: null, requestId: requestId || null}});
			}
			if (ph === 'conflict' && lastFault) {
				return Txn.userStatusViewModel({fault: lastFault});
			}
			if (dm.count > 0 && (ph === 'drafting' || ph === 'previewing' || ph === 'preview_ready' || ph === 'idle')) {
				var actInfo = computeExpectedActions(dm, 'apply', false);
				var draftInput = deepClone(techBase);
				draftInput.expectedAction = actInfo.expectedAction;
				draftInput.effects = (plan && Array.isArray(plan.effects)) ? plan.effects.slice() : [];
				return Txn.userStatusViewModel(draftInput);
			}
			if (lastFault && ph === 'failed') {
				return Txn.userStatusViewModel({fault: lastFault});
			}
			if (lastReceipt && ph === 'failed') {
				return sessionReceiptUserView(lastReceipt);
			}
			if (lastReceipt && (ph === 'settled' || ph === 'querying' || ph === 'confirming' ||
				(ph === 'drafting' && lastReceipt.state === 'old_running'))) {
				return sessionReceiptUserView(lastReceipt);
			}
			return Txn.userStatusViewModel(techBase);
		}

		function buildConfirmViewModel(op, writeOnlyMeta) {
			var dm = getDiffModel(state);
			var effectiveOp = op || (plan ? plan.op : 'save');
			var pureApply = Boolean((planMeta && planMeta.pureApplyOfSaved) || (savedDnsValue() !== loadedDnsValue() && dm.writeItems.length === 0));
			var planEffects = plan
				? (plan.op === 'apply' && Array.isArray(plan.effects) ? plan.effects.slice() : [])
				: (op === 'apply' ? defaultDnsApplyEffects() : []);
			var actInfo = computeExpectedActions(dm, op, pureApply);
			var versionText = lastReceiptView && lastReceiptView.versionsText
				? lastReceiptView.versionsText
				: ('保存版 ' + state.savedRevision + ' / 已加载版 ' + (state.loadedRevision === null ? '未知' : state.loadedRevision));
			var allDerivedDetails = [];
			dm.items.forEach(function(r) {
				(r.derivedDetails || []).forEach(function(dd) { allDerivedDetails.push(dd); });
			});
			var skippedIndependentTasks = Object.keys(state.independentSavedTasks).map(function(tk) {
				return deepClone(state.independentSavedTasks[tk]);
			});
			var fb = lastReceipt
				? deriveExecutionFeedback(lastReceipt, lastProof, plan ? plan.op : effectiveOp)
				: (lastReceiptView && lastReceiptView.kind === 'fault'
					? {actualAction: 'none', actualActionLabel: actionLabel('none'), degradationReason: null, hotReloadFallback: false, readbackTimedOut: false}
					: {actualAction: null, actualActionLabel: null, degradationReason: null, hotReloadFallback: false, readbackTimedOut: false});
			var viewTs = lastReceiptTimestamp || (lastReceiptView && lastReceiptView.timestamp) || null;
			return {
				kind: 'confirm_view_model',
				op: effectiveOp,
				readOnly: dm.items.length === 0 && !plan,
				count: dm.count,
				writeRows: dm.writeItems,
				deferredRows: dm.deferredItems,
				allRows: dm.items,
				selectedRows: actInfo.selectedRows,
				excludedRows: actInfo.excludedRows,
				selectedIds: actInfo.selectedRows.map(function(r) { return r.id; }),
				excludedIds: actInfo.excludedRows.map(function(r) { return r.id; }),
				expectedAction: actInfo.expectedAction,
				expectedActionLabel: actInfo.expectedActionLabel,
				expectedApplyAction: actInfo.expectedApplyAction,
				expectedApplyActionLabel: actInfo.expectedApplyActionLabel,
				requiresFullRestartConfirm: actInfo.requiresFullRestartConfirm,
				fullRestartFields: actInfo.fullRestartFields,
				actualAction: fb.actualAction,
				actualActionLabel: fb.actualActionLabel,
				degradationReason: fb.degradationReason,
				hotReloadFallback: fb.hotReloadFallback,
				readbackTimedOut: fb.readbackTimedOut,
				timestamp: viewTs,
				derivedDetails: allDerivedDetails,
				skippedIndependentTasks: skippedIndependentTasks,
				planId: plan ? plan.planId : null,
				planOp: plan ? plan.op : null,
				planCurrent: isPlanCurrent(),
				planChanges: plan ? deepClone(plan.changes) : null,
				effects: plan ? (Array.isArray(plan.effects) ? plan.effects.slice() : []) : planEffects,
				effectLabels: (plan && Array.isArray(plan.effects) ? plan.effects : planEffects).map(function(e) {
					return {reload_dns: 'DNS 重载', verify_udp_tcp: 'UDP/TCP 连通验证', verify_query: '实际 DNS 查询验证'}[e] || e;
				}),
				untouched: plan && Array.isArray(plan.untouched) ? plan.untouched.slice() : ['nodes', 'fallback', 'profiles', 'businessIPv6'],
				untouchedText: '保持不变：系统代理、固定/跟随兜底、备用、前置、节点 mode 与 IPv6/IPv4 业务规则（未选中项不写入）',
				scope: [SCOPE_DNS_PLAN],
				skippedIntents: planMeta ? deepClone(planMeta.skippedIntents) : [],
				pureApplyOfSaved: planMeta ? planMeta.pureApplyOfSaved : false,
				versionsText: versionText,
				savedRevision: lastReceiptView && lastReceiptView.savedRevision !== null && lastReceiptView.savedRevision !== undefined ? lastReceiptView.savedRevision : state.savedRevision,
				loadedRevision: lastReceiptView && own(lastReceiptView, 'loadedRevision') && lastReceiptView.kind !== 'fault' ? lastReceiptView.loadedRevision : state.loadedRevision,
				receipt: lastReceipt ? deepClone(lastReceipt) : null,
				receiptView: lastReceiptView ? deepClone(lastReceiptView) : null,
				shuntExecPreview: buildDraftShuntExecPreview(state, shuntExecCtx, null, shuntExecApiOpt),
				shuntExecReceipt: lastReceipt ? buildDraftShuntExecReceipt(lastReceipt, lastProof, shuntExecCtx, shuntExecApiOpt) : null,
				runtimeEvidence: lastReceipt ? computeRuntimeEvidenceView(lastReceipt, lastProof) : null,
				conflictDiffs: deepClone(conflictDiffs),
				fault: faultSummary ? deepClone(faultSummary) : null,
				comparisonDraft: comparisonDraft ? deepClone(comparisonDraft) : null,
				draftKept: lastReceiptView ? lastReceiptView.draftKept : true,
				transport: transport,
				requestId: requestId,
				userView: getSessionUserStatusView()
			};
		}

		function stageInput(payload, sopts) {
			sopts = sopts || {};
			var ch = probeChannel();
			if (!ch.ok) {
				return Promise.resolve({
					ok: false, kind: 'fault', code: 'TRANSPORT_UNAVAILABLE', channelAvailable: false,
					writes: 0, businessWrites: 0, draftKept: true, loadedVerified: false, message: ch.message
				});
			}
			var chk = checkStagePayload(payload);
			if (!chk.ok) {
				return Promise.resolve({
					ok: false, kind: 'fault', code: chk.code, path: chk.path, controlId: chk.controlId,
					retry: 'repair', writes: 0, businessWrites: 0, draftKept: true, loadedVerified: false,
					message: '暂存输入参数不合法：' + chk.path
				});
			}
			var reqEnv = {v: 1, method: STAGE_METHOD, kind: 'request', data: chk.data};
			var raw = JSON.stringify(reqEnv);
			var meta = {transport: transport, method: STAGE_METHOD, contentType: 'application/json', prewrite: false};
			recordHistory({type: 'input_stage_start', format: chk.data.format, byteCount: chk.data.byteCount, transport: transport});
			var p;
			try {
				p = Promise.resolve(wrappedSend(raw, meta));
			} catch (e) {
				return Promise.resolve({
					ok: false, kind: 'fault', code: 'TRANSPORT_UNAVAILABLE', path: 'transport', retry: 'repair',
					writes: 0, businessWrites: 0, draftKept: true, loadedVerified: false
				});
			}
			return p.then(function(reply) {
				var parsed = typeof reply === 'string' ? decodeCanonicalJson(reply) : reply;
				if (!isObj(parsed) || !exactKeys(parsed, ['v', 'method', 'kind', 'data']) || parsed.v !== 1 || parsed.method !== STAGE_METHOD) {
					return {
						ok: false, kind: 'fault', code: 'INVALID_RESPONSE', path: 'response', retry: 'repair',
						writes: 0, businessWrites: 0, draftKept: true, loadedVerified: false
					};
				}
				if (parsed.kind === 'error') {
					return handleFaultEnvelope(STAGE_METHOD, parsed, {updateActiveState: sopts.updateActiveState === true});
				}
				if (parsed.kind !== 'response' || !validateStageResponseData(parsed.data)) {
					return {
						ok: false, kind: 'fault', code: 'INVALID_RESPONSE', path: 'response', retry: 'repair',
						writes: 0, businessWrites: 0, draftKept: true, loadedVerified: false
					};
				}
				var rec = {
					inputHandle: parsed.data.inputHandle,
					fileDigest: parsed.data.fileDigest,
					format: parsed.data.format,
					byteCount: parsed.data.byteCount,
					expiresAt: parsed.data.expiresAt
				};
				state.stagedInputs[rec.inputHandle] = deepClone(rec);
				if (sopts.bind !== false) {
					state.stagedInput = deepClone(rec);
				}
				recordHistory({type: 'input_stage_ok', format: rec.format, byteCount: rec.byteCount, bound: sopts.bind !== false});
				return {
					ok: true,
					inputHandle: rec.inputHandle,
					fileDigest: rec.fileDigest,
					format: rec.format,
					byteCount: rec.byteCount,
					expiresAt: rec.expiresAt,
					bound: sopts.bind !== false,
					writes: 0,
					businessWrites: 0
				};
			}, function() {
				return {
					ok: false, kind: 'fault', code: 'TRANSPORT_UNAVAILABLE', path: 'transport', retry: 'repair',
					writes: 0, businessWrites: 0, draftKept: true, loadedVerified: false
				};
			});
		}

		function validateDrafts() {
			var errors = [];
			Object.keys(state.intents).forEach(function(k) {
				var it = state.intents[k];
				if (it.field === DNS_FIELD && it.after !== '1' && it.after !== '2') {
					errors.push({
						id: it.id, field: it.field, controlId: it.controlId, page: it.page,
						code: 'INVALID_INPUT', message: 'DNS 方案仅支持 1 或 2'
					});
				}
			});
			return errors;
		}

		function preview(op, popts) {
			popts = popts || {};
			if (phase === 'unknown') {
				var lockedRes = makeUnknownLockRejection('change.preview');
				lastResult = lockedRes;
				recordHistory({type: 'preview_blocked', code: 'UNKNOWN_RECONCILE_REQUIRED', op: op});
				return Promise.resolve(lockedRes);
			}
			var built = buildWritePlanData(state, op, popts);
			var pd = built.data;
			lastFault = null;
			faultSummary = null;
			conflictDiffs = [];
			lastActionLabel = op === 'save' ? '仅保存 DNS（不 reload）' : '应用 DNS 方案';
			if (pd.changes.length === 0 && !(op === 'apply' && built.meta.savedDns !== built.meta.loadedDns)) {
				phase = Object.keys(state.intents).length ? 'drafting' : 'idle';
				var noChange = {ok: false, code: 'NO_CHANGE', phase: phase, writeSetEmpty: true, loadedRevision: state.loadedRevision, loadedVerified: false, message: '选中项没有可提交的 DNS 差异（其他范围草稿未开放，保留在草稿中）', confirmView: buildConfirmViewModel(op), writes: 0};
				lastResult = noChange;
				recordHistory({type: 'preview_skipped', code: 'NO_CHANGE', op: op});
				return Promise.resolve(noChange);
			}
			var ch = probeChannel();
			if (!ch.ok) {
				phase = Object.keys(state.intents).length ? 'drafting' : 'idle';
				var unAv = {ok: false, code: 'TRANSPORT_UNAVAILABLE', channelAvailable: false, phase: phase, message: ch.message, loadedVerified: false, loadedRevision: state.loadedRevision, draftKept: true, writes: 0};
				lastResult = unAv;
				recordHistory({type: 'preview_blocked', code: 'TRANSPORT_UNAVAILABLE', op: op});
				return Promise.resolve(unAv);
			}
			phase = 'previewing';
			var pAdapter;
			try { pAdapter = makePreviewAdapter(); } catch (e) {
				phase = Object.keys(state.intents).length ? 'drafting' : 'idle';
				return Promise.resolve({ok: false, code: 'TRANSPORT_UNAVAILABLE', phase: phase, message: ch.message, writes: 0, loadedVerified: false});
			}
			var selSnapAtPreview = JSON.stringify(selectedDraftsSnapshot());
			var boundViaStageAtPreview = Boolean(pd.inputHandle && (own(state.stagedInputs, pd.inputHandle) || (state.stagedInput && state.stagedInput.inputHandle === pd.inputHandle)));
			var stagedFileDigestAtPreview = boundViaStageAtPreview
				? ((state.stagedInputs[pd.inputHandle] && state.stagedInputs[pd.inputHandle].fileDigest) || (state.stagedInput && state.stagedInput.fileDigest) || null)
				: null;
			recordHistory({type: 'preview_start', op: op, transport: transport, changes: pd.changes});
			return Promise.resolve(pAdapter.preview(makeChangePreviewRequest(pd))).then(function(env) {
				lastPreviewEnvelope = env;
				if (!env || env.kind === 'error') {
					var f = handleFaultEnvelope('change.preview', env || makeChangeFaultEnvelope('TRANSPORT_UNAVAILABLE', 'transport', 'repair'), popts);
					lastResult = f;
					return f;
				}
				plan = deepClone(env.data);
				planMeta = {
					intentIds: popts.intentIds ? popts.intentIds.slice() : (popts.keys ? popts.keys.slice() : null),
					chosenIntent: built.meta.chosenIntent ? deepClone(built.meta.chosenIntent) : null,
					skippedIntents: built.meta.skippedIntents.slice(),
					targetDns: built.meta.targetDns,
					pureApplyOfSaved: built.meta.pureApplyOfSaved,
					selectedSnapshot: selSnapAtPreview,
					boundViaStage: boundViaStageAtPreview,
					stagedInputHandle: pd.inputHandle,
					stagedFileDigest: stagedFileDigestAtPreview
				};
				if (popts.requestId) {
					requestId = nstr(popts.requestId);
					requestIdPlanId = plan.planId;
				} else if (!requestId || requestIdPlanId !== plan.planId || popts.newRequestId || (lastReceipt && lastReceipt.state === 'failed')) {
					requestNonce += 1;
					var needNonce = Boolean(popts.newRequestId || (lastReceipt && lastReceipt.state === 'failed'));
					requestId = 'U82_' + String(plan.planId).slice(1, 25) + (needNonce ? '_' + requestNonce : '');
					requestIdPlanId = plan.planId;
				}
				phase = 'preview_ready';
				var res = {ok: true, phase: phase, plan: deepClone(plan), requestId: requestId, op: op, confirmView: buildConfirmViewModel(op), writes: 0, channelAvailable: true};
				recordHistory({type: 'preview_ok', op: op, planId: plan.planId, requestId: requestId, changes: plan.changes});
				lastResult = res;
				return res;
			});
		}

		function queryOriginal(qopts) {
			if (typeof qopts === 'string') qopts = {requestId: qopts};
			qopts = qopts || {};
			var rid = nstr(qopts.requestId || requestId || '');
			if (!rid) return Promise.resolve({ok: false, code: 'RECEIPT_UNAVAILABLE', loadedVerified: false, loadedRevision: null, draftKept: true, message: '尚无原任务号可查'});
			var isCurrentRid = rid === requestId;
			var affectActive = isCurrentRid && qopts.queryOnly !== true && qopts.affectPhase !== false;
			if (affectActive && phase !== 'confirming') phase = 'querying';
			var tAdapter;
			try { tAdapter = makeTxnAdapter(); } catch (e) {
				return Promise.resolve({ok: false, code: 'TRANSPORT_UNAVAILABLE', loadedVerified: false, loadedRevision: null, draftKept: true});
			}
			recordHistory({type: 'query_start', requestId: rid, transport: transport, readOnlyHistory: !affectActive});
			return Promise.resolve(tAdapter.query(rid)).then(function(env) {
				if (affectActive) lastQueryEnvelope = env;
				if (!env || env.kind !== 'response') {
					var ecode = env && env.data && env.data.code ? env.data.code : 'TRANSPORT_UNAVAILABLE';
					var qBind = resolveTaskBinding(rid, null);
					if (ecode === 'INVALID_RESPONSE') {
						return makeUnknownResult(rid, 'INVALID_RECEIPT_PROOF', null, qBind, 'change.query', {updateActiveState: affectActive});
					}
					if (TIMEOUT_FAULT_CODES.indexOf(ecode) !== -1) {
						return makeUnknownResult(rid, 'READBACK_TIMEOUT', null, qBind, 'change.query', {updateActiveState: affectActive});
					}
					var f = handleFaultEnvelope('change.query', env || {data: {code: 'TRANSPORT_UNAVAILABLE', path: 'transport', retry: 'query', writes: null, requestId: rid}}, Object.assign({}, qopts, {updateActiveState: affectActive}));
					f.requestId = rid;
					f.queryOnly = !affectActive;
					if (affectActive) lastResult = f;
					return f;
				}
				var binding = resolveTaskBinding(rid, env.data);
				var hr = handleReceiptEnvelope(env, 'change.query', binding, {affectPhase: affectActive, updateActiveState: affectActive});
				hr.requestId = rid;
				hr.planId = binding ? binding.planId : null;
				hr.queryOnly = !affectActive;
				hr.confirmView = buildConfirmViewModel(binding && binding.op ? binding.op : (plan ? plan.op : null));
				recordHistory({type: 'query_result', requestId: rid, state: hr.state || hr.code, loadedRevision: hr.loadedRevision, readOnlyHistory: !affectActive});
				if (affectActive) lastResult = hr;
				return hr;
			});
		}

		function executeConfirmSend(planAtConfirm, bindingAtConfirm, rid, isSameTaskReplay, copts) {
			var tAdapter;
			try { tAdapter = makeTxnAdapter(); } catch (e) {
				return Promise.resolve({ok: false, code: 'TRANSPORT_UNAVAILABLE', draftKept: true, loadedVerified: false, loadedRevision: null});
			}
			var msg = makeTxnConfirmFromPlan(planAtConfirm, rid);
			phase = 'confirming';
			recordHistory({type: 'confirm_start', requestId: rid, planId: planAtConfirm.planId, transport: transport});

			return Promise.resolve(tAdapter.confirm(msg)).then(function(env) {
				lastConfirmEnvelope = env;
				if (!env || env.kind === 'error') {
					var d = env && env.data ? env.data : {};
					var ecode = nstr(d.code || 'TRANSPORT_UNAVAILABLE');
					if (ecode === 'INVALID_RESPONSE') {
						uncertainRequests[rid] = {planId: planAtConfirm.planId, inputDigest: planAtConfirm.inputDigest, code: ecode};
						if (copts.autoQuery === false) {
							return makeUnknownResult(rid, 'INVALID_CONFIRM_RECEIPT', null, bindingAtConfirm, 'change.confirm');
						}
						return queryOriginal({requestId: rid}).then(function(qres) {
							if (qres && qres.receipt) return qres;
							return makeUnknownResult(rid, 'INVALID_CONFIRM_RECEIPT', null, bindingAtConfirm, 'change.confirm');
						});
					}
					var isReconnectable = RECONNECTABLE_FAULT_CODES.indexOf(ecode) !== -1;
					if (isReconnectable) {
						uncertainRequests[rid] = {planId: planAtConfirm.planId, inputDigest: planAtConfirm.inputDigest, code: ecode};
						if (copts.autoQuery === false) {
							var uCodeNoAuto = TIMEOUT_FAULT_CODES.indexOf(ecode) !== -1 ? 'READBACK_TIMEOUT' : 'ORIGINAL_TASK_UNCONFIRMED_AFTER_TRANSPORT_LOSS';
							return makeUnknownResult(rid, uCodeNoAuto, null, bindingAtConfirm, 'change.confirm');
						}
						return queryOriginal({requestId: rid}).then(function(qres) {
							if (qres && qres.receipt) return qres;
							var uCode = (TIMEOUT_FAULT_CODES.indexOf(ecode) !== -1 || (qres && TIMEOUT_FAULT_CODES.indexOf(qres.code) !== -1))
								? 'READBACK_TIMEOUT'
								: 'ORIGINAL_TASK_UNCONFIRMED_AFTER_TRANSPORT_LOSS';
							return makeUnknownResult(rid, uCode, null, bindingAtConfirm, 'change.confirm');
						});
					}
					// Clean zero-write server rejection (including BUSY, CONFLICT, INPUT_CHANGED, EXPIRED, FORBIDDEN, etc.):
					// Do NOT query a never-created task and do NOT turn into unknown.
					if (d.writes === 0 && !isSameTaskReplay) {
						delete taskBindings[rid];
					}
					var fOut = handleFaultEnvelope('change.confirm', env, copts);
					lastResult = fOut;
					return fOut;
				}
				delete uncertainRequests[rid];
				var hr = handleReceiptEnvelope(env, 'change.confirm', bindingAtConfirm, {affectPhase: true, updateActiveState: true});
				if (hr.receipt && (hr.receipt.state === 'accepted' || hr.receipt.state === 'saved' || hr.receipt.state === 'loading')) {
					if (copts.autoQuery === false) return hr;
					return queryOriginal({requestId: rid}).then(function(qres) {
						if (qres && qres.receipt) return qres;
						return hr;
					});
				}
				hr.confirmView = buildConfirmViewModel(planAtConfirm.op);
				lastResult = hr;
				return hr;
			});
		}

		function confirm(copts) {
			copts = copts || {};
			var ridCandidate = copts.requestId || requestId || (plan ? ('U82_' + String(plan.planId).slice(1, 25)) : null);
			var isUncertainRetry = Boolean(ridCandidate && own(uncertainRequests, ridCandidate));

			if (phase === 'unknown' && !isUncertainRetry) {
				var lockedRes = makeUnknownLockRejection('change.confirm');
				lastResult = lockedRes;
				recordHistory({type: 'confirm_blocked', code: 'UNKNOWN_RECONCILE_REQUIRED', requestId: ridCandidate});
				return Promise.resolve(lockedRes);
			}
			if (!plan) return Promise.resolve({ok: false, code: 'NO_PLAN', message: '请先预览方案', draftKept: true, loadedVerified: false, loadedRevision: null, writes: 0});
			if (copts.confirmed !== true) return Promise.resolve({ok: false, code: 'CONFIRMATION_REQUIRED', message: '需要明确确认', draftKept: true, loadedVerified: false, loadedRevision: null, writes: 0});
			var ch = probeChannel();
			if (!ch.ok) {
				return Promise.resolve({ok: false, code: 'TRANSPORT_UNAVAILABLE', channelAvailable: false, message: ch.message, draftKept: true, loadedVerified: false, loadedRevision: null, writes: 0});
			}
			var planAtConfirm = plan;
			var planMetaAtConfirm = planMeta;
			var rid = ridCandidate || ('U82_' + String(planAtConfirm.planId).slice(1, 25));
			var isSameTaskReplay = Boolean(taskBindings[rid]);
			if (!isPlanCurrent() && !isSameTaskReplay) {
				var inputChanged = stagedInputChangedSincePlan();
				plan = null;
				planMeta = null;
				phase = Object.keys(state.intents).length ? 'drafting' : 'idle';
				return Promise.resolve({
					ok: false,
					code: inputChanged ? 'INPUT_CHANGED' : 'REPLAN',
					retry: 'preview',
					reusePlan: false,
					writes: 0,
					message: inputChanged ? '暂存输入已在预览后变化，请重新预览' : '草稿、勾选项或基线已在预览后变化，请重新预览',
					draftKept: true,
					loadedVerified: false,
					loadedRevision: state.loadedRevision
				});
			}
			requestId = rid;
			var lockKey = rid + '|' + planAtConfirm.inputDigest;
			if (inFlightConfirm && inFlightConfirm.key === lockKey) return inFlightConfirm.promise;

			if (!taskBindings[rid]) {
				taskBindings[rid] = {
					requestId: rid, planId: planAtConfirm.planId, inputDigest: planAtConfirm.inputDigest, op: planAtConfirm.op,
					targetDns: (planAtConfirm.changes && planAtConfirm.changes.length === 1 && planAtConfirm.changes[0].field === DNS_FIELD) ? planAtConfirm.changes[0].after : savedDnsValue(),
					beforeDns: (planAtConfirm.changes && planAtConfirm.changes.length === 1) ? planAtConfirm.changes[0].before : savedDnsValue(),
					baseRevision: planAtConfirm.baseRevision,
					savedRevisionBefore: state.savedRevision, runEpochBefore: planAtConfirm.epoch.runEpoch,
					bootId: planAtConfirm.epoch.bootId, wanEpoch: planAtConfirm.epoch.wanEpoch,
					chosenIntent: planMetaAtConfirm && planMetaAtConfirm.chosenIntent ? deepClone(planMetaAtConfirm.chosenIntent) : null
				};
			}
			var bindingAtConfirm = taskBindings[rid];

			var promise;
			// At-most-once retry guard: after disconnect/timeout on existing requestId, query FIRST before ever re-sending confirm.
			if (isUncertainRetry || copts.queryFirst === true) {
				promise = queryOriginal({requestId: rid}).then(function(qres) {
					if (qres && qres.receipt) {
						if (qres.receipt.state !== 'unknown') delete uncertainRequests[rid];
						return qres;
					}
					if (qres && qres.kind === 'fault' && qres.code === 'RECEIPT_UNAVAILABLE') {
						delete uncertainRequests[rid];
						return executeConfirmSend(planAtConfirm, bindingAtConfirm, rid, isSameTaskReplay, copts);
					}
					var uCode = (qres && TIMEOUT_FAULT_CODES.indexOf(qres.code) !== -1)
						? 'READBACK_TIMEOUT'
						: 'ORIGINAL_TASK_UNCONFIRMED_AFTER_TRANSPORT_LOSS';
					return makeUnknownResult(rid, uCode, null, bindingAtConfirm, 'change.query');
				});
			} else {
				promise = executeConfirmSend(planAtConfirm, bindingAtConfirm, rid, isSameTaskReplay, copts);
			}

			inFlightConfirm = {key: lockKey, promise: promise};
			return promise.then(function(r) { inFlightConfirm = null; return r; }, function(e) { inFlightConfirm = null; throw e; });
		}

		function pollBudget(popts, op) {
			popts = popts || {};
			var intervalMs = (typeof popts.pollIntervalMs === 'number' && isFinite(popts.pollIntervalMs) && popts.pollIntervalMs >= 0) ? popts.pollIntervalMs : 150;
			var maxPolls = (typeof popts.maxPolls === 'number' && isFinite(popts.maxPolls) && popts.maxPolls > 0) ? Math.floor(popts.maxPolls) : 40;
			var timeoutMs = (typeof popts.maxDurationMs === 'number' && isFinite(popts.maxDurationMs) && popts.maxDurationMs > 0) ? popts.maxDurationMs
				: ((typeof popts.timeoutMs === 'number' && isFinite(popts.timeoutMs) && popts.timeoutMs > 0) ? popts.timeoutMs : 30000);
			return {
				intervalMs: Math.min(intervalMs, timeoutMs),
				maxPolls: Math.min(maxPolls, 10000),
				deadline: (typeof popts.deadlineMs === 'number' && isFinite(popts.deadlineMs)) ? popts.deadlineMs : (Date.now() + timeoutMs),
				sleepFn: typeof popts.sleep === 'function' ? popts.sleep : (typeof opts.sleep === 'function' ? opts.sleep : null),
				expectedState: popts.expectedState === 'saved_only' ? 'saved_only' : (popts.expectedState === 'loaded' ? 'loaded' : (op === 'save' ? 'saved_only' : 'loaded'))
			};
		}

		function pollSleep(b, ms, cancelToken) {
			if (ms <= 0) return Promise.resolve();
			if (b.sleepFn) {
				try { return Promise.resolve(b.sleepFn(ms)); } catch (e) { return Promise.resolve(); }
			}
			return new Promise(function(resolve) {
				var done = false;
				var tid = setTimeout(function() {
					if (done) return;
					done = true;
					if (cancelToken && cancelToken._cancelSleep === cancelNow) cancelToken._cancelSleep = null;
					resolve();
				}, ms);
				function cancelNow() {
					if (done) return;
					done = true;
					clearTimeout(tid);
					if (cancelToken && cancelToken._cancelSleep === cancelNow) cancelToken._cancelSleep = null;
					resolve();
				}
				if (cancelToken && typeof cancelToken === 'object') {
					cancelToken._cancelSleep = cancelNow;
					if (typeof cancelToken.cancel !== 'function') {
						cancelToken.cancel = function() {
							cancelToken.cancelled = true;
							if (typeof cancelToken._cancelSleep === 'function') cancelToken._cancelSleep();
						};
					}
				}
			});
		}

		function isTransientPollFault(q) {
			if (!q) return false;
			if (q.kind === 'fault' && !q.receipt) {
				var fc = nstr(q.code || '');
				return fc !== 'SCOPE_DENIED' && fc !== 'FORBIDDEN' && fc !== 'UNKNOWN_RECONCILE_REQUIRED';
			}
			if (q.receipt && q.receipt.state === 'unknown') {
				var c = nstr(q.code || '');
				return TIMEOUT_FAULT_CODES.indexOf(c) !== -1 || c === 'ORIGINAL_TASK_UNCONFIRMED_AFTER_TRANSPORT_LOSS' || c === 'QUERY_READBACK_UNAVAILABLE';
			}
			return false;
		}

		function buildPollOutput(q, rid, op, expectedState, confirmState, extra, commitState) {
			var shouldCommit = commitState !== false;
			var out = (q && q.receipt) ? q : makeUnknownResult(rid, (q && q.code) || 'QUERY_READBACK_UNAVAILABLE', null, taskBindings[rid], 'change.query', {updateActiveState: shouldCommit});
			out.requestId = rid;
			if (out.planId === undefined) out.planId = taskBindings[rid] ? taskBindings[rid].planId : (plan ? plan.planId : null);
			var st = out.receipt && out.receipt.state;
			var stateOk = st === expectedState && (expectedState !== 'loaded' || (out.loadedVerified === true && out.view && out.view.loadedVerified === true));
			out.ok = stateOk;
			out.expectedState = expectedState;
			out.confirmState = confirmState || null;
			out.queryState = (q && q.state) || st || null;
			out.confirmView = buildConfirmViewModel(op);
			if (extra) for (var k in extra) if (own(extra, k)) out[k] = extra[k];
			if (shouldCommit) lastResult = out;
			return out;
		}

		// Bounded read-only polling of an already dispatched (or possibly dispatched) task.
		// Never sends change.confirm; stops on terminal/verified states or explicit failure/unknown and never fakes loaded.
		function pollOriginal(rid, popts) {
			popts = popts || {};
			rid = nstr(rid || requestId || '');
			var op = popts.op === 'save' ? 'save' : (popts.op === 'apply' ? 'apply' : (plan && plan.op === 'save' ? 'save' : 'apply'));
			var b = pollBudget(popts, op);
			var expectedState = popts.expectedState || b.expectedState;
			var queryFn = typeof popts.queryFn === 'function' ? popts.queryFn : function(id) { return queryOriginal({requestId: id}); };
			var confirmState = popts.confirmState || null;
			var cancelToken = (popts.cancelToken && typeof popts.cancelToken === 'object') ? popts.cancelToken : null;
			if (!rid) return Promise.resolve({ok: false, code: 'RECEIPT_UNAVAILABLE', loadedVerified: false, loadedRevision: null, draftKept: true, confirmView: buildConfirmViewModel(op)});
			var lastQ = null;
			var polls = 0;
			function isCancelled() {
				return typeof popts.isCancelled === 'function' ? Boolean(popts.isCancelled()) : Boolean(cancelToken && cancelToken.cancelled);
			}
			function finish(extra) {
				var out = buildPollOutput(lastQ, rid, op, expectedState, confirmState, extra, true);
				out.pollCount = polls;
				return out;
			}
			function notify(out) {
				if (typeof popts.onUpdate === 'function') {
					try { popts.onUpdate(out); } catch (eNotify) {}
				}
			}
			function step() {
				if (isCancelled()) return Promise.resolve(finish({pollCancelled: true}));
				if (polls >= b.maxPolls || (polls > 0 && Date.now() >= b.deadline)) return Promise.resolve(finish({pollTimedOut: true}));
				polls += 1;
				var qp;
				try {
					qp = Promise.resolve(queryFn(rid)).then(null, function() {
						return {ok: false, kind: 'fault', code: 'TRANSPORT_UNAVAILABLE'};
					});
				} catch (eQuery) {
					qp = Promise.resolve({ok: false, kind: 'fault', code: 'TRANSPORT_UNAVAILABLE'});
				}
				return qp.then(function(q) {
					lastQ = q;
					var st = q && q.receipt ? q.receipt.state : null;
					var done = false;
					if (st === 'loaded') done = true;
					else if (st === 'saved_only' || st === 'old_running' || st === 'failed' || st === 'protected') done = true;
					else if ((!st || st === 'unknown') && !isTransientPollFault(q)) done = true;
					if (!done && isCancelled()) {
						var cancelledOut = finish({pollCancelled: true});
						notify(cancelledOut);
						return cancelledOut;
					}
					if (done) {
						var out = finish(null);
						notify(out);
						recordHistory({type: 'poll_done', op: op, ok: out.ok, state: st, pollCount: polls});
						return out;
					}
					if (polls >= b.maxPolls || Date.now() >= b.deadline) {
						var timedOut = finish({pollTimedOut: true});
						notify(timedOut);
						return timedOut;
					}
					notify(buildPollOutput(lastQ, rid, op, expectedState, confirmState, null, false));
					var waitMs = Math.min(b.intervalMs, Math.max(0, b.deadline - Date.now()));
					return pollSleep(b, waitMs, cancelToken).then(step);
				});
			}
			return step();
		}

		function runTransaction(op, topts) {
			topts = topts || {};
			var effectiveOp = op === 'save' ? 'save' : 'apply';
			var pvPromise;
			if (topts.reusePreview === true) {
				var ridMatches = !topts.requestId || requestId === topts.requestId;
				if (plan && plan.op === effectiveOp && ridMatches && isPlanCurrent()) {
					pvPromise = Promise.resolve({ok: true, plan: deepClone(plan), requestId: requestId, op: effectiveOp, confirmView: buildConfirmViewModel(effectiveOp), writes: 0, reusedPreview: true});
				} else {
					var staleCv = buildConfirmViewModel(effectiveOp);
					pvPromise = Promise.resolve({
						ok: false, code: 'REPLAN', retry: 'preview', writes: 0, draftKept: true, loadedVerified: false,
						loadedRevision: state.loadedRevision, phase: effectivePhase(), confirmView: staleCv, view: staleCv,
						fault: {code: 'REPLAN', path: 'plan', retry: 'preview', writes: 0},
						message: '草稿、勾选项或基线已在预览后变化，请重新预览后再确认'
					});
				}
			} else {
				pvPromise = preview(effectiveOp, topts);
			}
			return pvPromise.then(function(pv) {
				if (!pv || !pv.ok) return pv;
				var taskRid = pv.requestId;
				var deadline = Date.now() + ((typeof topts.maxDurationMs === 'number' && topts.maxDurationMs > 0) ? topts.maxDurationMs
					: ((typeof topts.timeoutMs === 'number' && topts.timeoutMs > 0) ? topts.timeoutMs : 30000));
				return confirm({confirmed: true, requestId: taskRid, autoQuery: false}).then(function(cf) {
					var rid = taskRid || requestId;
					if (cf && cf.kind === 'fault') {
						var cfCode = nstr(cf.code || '');
						var cfWrites = cf.fault && own(cf.fault, 'writes') ? cf.fault.writes : (own(cf, 'writes') ? cf.writes : null);
						if (CLEAN_ZERO_WRITE_FAULTS.indexOf(cfCode) !== -1 || (cfWrites === 0 && RECONNECTABLE_FAULT_CODES.indexOf(cfCode) === -1)) {
							return cf;
						}
					}
					if (!rid || (cf && cf.channelAvailable === false && !cf.receipt)) return cf;
					if (!cf || (!cf.receipt && cf.kind !== 'fault' && !cf.state)) return cf;
					var pollOpts = Object.assign({}, topts, {
						op: effectiveOp,
						expectedState: effectiveOp === 'save' ? 'saved_only' : 'loaded',
						confirmState: cf && (cf.state || (cf.receipt && cf.receipt.state)) || null,
						deadlineMs: deadline
					});
					return pollOriginal(rid, pollOpts).then(function(out) {
						recordHistory({type: 'transaction_done', op: effectiveOp, ok: out.ok, state: out.receipt ? out.receipt.state : null, savedRevision: out.savedRevision, loadedRevision: out.loadedRevision});
						return out;
					});
				});
			});
		}

		function setItemSelected(keyOrField, selected) {
			var n = 0;
			var sel = selected !== false;
			Object.keys(state.intents).forEach(function(k) {
				if (k === keyOrField || state.intents[k].field === keyOrField) {
					state.intents[k].selected = sel;
					n++;
				}
			});
			var selCount = Object.keys(state.intents).filter(function(k) { return state.intents[k].selected !== false; }).length;
			return {ok: true, updated: n, count: Object.keys(state.intents).length, selectedCount: selCount, planCurrent: isPlanCurrent()};
		}

		var api = {
			setFieldDraft: function(field, value, fopts) { return upsertIntent((fopts && fopts.key) || field, field, value, fopts); },
			setIntent: function(io) {
				io = io || {};
				return upsertIntent(io.id || io.key || io.field, nstr(io.field || io.key || io.id), io.after, io);
			},
			revert: revertItem,
			revertDraft: revertItem,
			setSelected: setItemSelected,
			setItemSelected: setItemSelected,
			isPlanCurrent: isPlanCurrent,
			validateDrafts: validateDrafts,
			stageInput: stageInput,
			getStagedInput: function() { return state.stagedInput ? deepClone(state.stagedInput) : null; },
			clearStagedInput: function() { state.stagedInput = null; return true; },
			bindStagedInput: function(inputHandle, expectedFileDigest) {
				if (!inputHandle || !own(state.stagedInputs, inputHandle)) {
					return {ok: false, code: 'INPUT_CHANGED', writes: 0};
				}
				var rec = state.stagedInputs[inputHandle];
				if (expectedFileDigest !== undefined && rec.fileDigest !== expectedFileDigest) {
					return {ok: false, code: 'INPUT_CHANGED', writes: 0};
				}
				state.stagedInput = deepClone(rec);
				return {ok: true, inputHandle: rec.inputHandle, fileDigest: rec.fileDigest, writes: 0};
			},
			markIndependentTaskSaved: function(taskKey, fields, mopts) {
				mopts = mopts || {};
				var tk = nstr(taskKey);
				if (!tk || !KEY_RE.test(tk) || tk === '.' || tk === '..') {
					return {ok: false, code: 'INVALID_REQUEST', path: 'taskKey', writes: 0};
				}
				var flist = uniqueStrings(Array.isArray(fields) ? fields : (fields ? [fields] : []));
				var savedAt = nowFn();
				state.independentSavedTasks[tk] = {
					taskKey: tk,
					fields: flist,
					op: nstr(mopts.op || 'save_only'),
					isolated: true,
					savedAt: savedAt
				};
				if (mopts.clearMatchingDrafts === true) {
					Object.keys(state.intents).forEach(function(k) {
						var it = state.intents[k];
						if (k === tk || it.field === tk || flist.indexOf(k) !== -1 || flist.indexOf(it.field) !== -1) {
							delete state.intents[k];
						}
					});
					if (Object.keys(state.intents).length === 0 && phase === 'drafting') phase = 'idle';
				}
				recordHistory({type: 'independent_task_saved', taskKey: tk, fieldCount: flist.length});
				return {ok: true, taskKey: tk, fields: flist.slice(), savedAt: savedAt, writes: 0};
			},
			isIndependentTaskAlreadySaved: function(taskKeyOrField) {
				return isIndependentCovered(state.independentSavedTasks, nstr(taskKeyOrField));
			},
			listIndependentSavedTasks: function() {
				return Object.keys(state.independentSavedTasks).sort().map(function(tk) {
					return deepClone(state.independentSavedTasks[tk]);
				});
			},
			clearIndependentTaskSaved: function(taskKey) {
				if (taskKey) delete state.independentSavedTasks[nstr(taskKey)];
				else state.independentSavedTasks = {};
				return true;
			},
			discardAll: function(dopts) {
				dopts = dopts || {};
				if (dopts.confirmed !== true) return {ok: false, code: 'CONFIRMATION_REQUIRED', count: Object.keys(state.intents).length, message: '放弃全部草稿需要确认'};
				var resets = [];
				Object.keys(state.intents).forEach(function(k) {
					var it = state.intents[k];
					var restoreVal = it.before !== undefined ? it.before : savedKvValue(state.savedKv, it.field);
					resets.push({id: k, field: it.field, controlId: it.controlId, value: restoreVal});
				});
				state.intents = {};
				state.pageInputs = {};
				state.stagedInput = null;
				editor.open = false;
				editor.multiField = false;
				editor.entryFields = null;
				editor.fields = null;
				plan = null;
				planMeta = null;
				comparisonDraft = null;
				if (phase === 'drafting' || phase === 'preview_ready' || phase === 'conflict') phase = 'idle';
				conflictDiffs = [];
				lastFault = null;
				faultSummary = null;
				recordHistory({type: 'discard_all', resetCount: resets.length});
				return {ok: true, count: 0, resets: resets};
			},
			reconcile: function(ropts) {
				ropts = ropts || {};
				if (ropts.storeDoc) {
					api.refreshBaselineFromMockStore(ropts.storeDoc, {reconciled: true});
					uncertainRequests = {};
					recordHistory({type: 'reconcile_store', savedRevision: state.savedRevision, loadedRevision: state.loadedRevision});
					return {ok: true, reconciled: true, phase: effectivePhase(), versions: api.getVersions()};
				}
				if (ropts.confirmed !== true) {
					return {ok: false, code: 'CONFIRMATION_REQUIRED', phase: effectivePhase(), message: '人工对账解除锁定需要确认或提供最新基线快照'};
				}
				uncertainRequests = {};
				plan = null;
				planMeta = null;
				lastFault = null;
				faultSummary = null;
				lastReceipt = null;
				lastReceiptView = null;
				lastProof = null;
				lastReceiptTimestamp = null;
				phase = Object.keys(state.intents).length > 0 ? 'drafting' : 'idle';
				recordHistory({type: 'reconcile_manual', stateAfter: phase});
				return {ok: true, reconciled: true, phase: effectivePhase(), versions: api.getVersions()};
			},
			getDraftCount: function() { return Object.keys(state.intents).length; },
			listDrafts: function() {
				return Object.keys(state.intents).map(function(k) {
					var it = deepClone(state.intents[k]);
					if (it.sensitive) { it.before = null; it.after = null; it.valueLabel = '已修改'; }
					return it;
				}).sort(function(a, b) { return a.seq - b.seq; });
			},
			getDiffModel: function() { return getDiffModel(state); },
			getUserStatusView: function() { return getSessionUserStatusView(); },
			getBottomBarModel: function() {
				var dm = getDiffModel(state);
				var hasSavedNotLoaded = savedDnsValue() !== loadedDnsValue();
				var uv = getSessionUserStatusView();
				var applySavedVisible = Boolean(uv && uv.state === 'saved_only' && uv.primaryAction && uv.primaryAction.id === 'apply_saved');
				var writeReady = (dm.writeItems.length > 0 || applySavedVisible) && phase !== 'unknown';
				var ch = probeChannel();
				var itemSummaries = dm.items.map(function(r) {
					return {id: r.id, field: r.field, label: r.label, valueLabel: r.valueLabel, openWriteScope: r.openWriteScope, selected: r.selected};
				});
				return {
					id: 'fss4_draft_bar', visible: true, count: dm.count, readOnly: dm.readOnly,
					channelAvailable: ch.ok, channelNotice: ch.message,
					unknownLocked: phase === 'unknown',
					readOnlyStatusText: dm.readOnly ? '只读：当前无未保存差异' : ('编辑中：' + dm.count + ' 项未保存草稿'),
					label: dm.count > 0 ? ('未保存变更 ' + dm.count + ' 项') : (hasSavedNotLoaded ? 'DNS 已保存未应用（保存版与加载版不同）' : '当前无未保存差异（只读）'),
					readOnlyNote: phase === 'unknown'
						? '当前处于状态未知，请先按原任务号查单或人工对账'
						: (writeReady ? '' : '没有可提交的 dns.plan 写集；未开放范围草稿仅保留在会话中'),
					versionsText: '保存版 ' + state.savedRevision + ' / 已加载版 ' + (state.loadedRevision === null ? '未知' : state.loadedRevision),
					editorOpen: editor.open, editorDirty: editorIsDirty(),
					phase: effectivePhase(), activePage: state.activePage, activePageLabel: pageLabel(state.activePage),
					buttons: {
						viewPlan: {visible: true, enabled: true, label: '查看方案'},
						previewApply: {visible: true, enabled: writeReady, label: '保存并生效'},
						discard: {visible: true, enabled: dm.count > 0, requiresConfirm: true, label: '放弃草稿'},
						saveDns: {visible: true, enabled: dm.writeItems.length > 0 && phase !== 'unknown', label: '仅保存（不应用到运行）'},
						applySaved: {visible: applySavedVisible, enabled: applySavedVisible && phase !== 'unknown', label: '应用已保存版本'}
					},
					items: itemSummaries,
					singleItemRevertSupported: true,
					userView: uv
				};
			},
			beginEditor: beginEditor,
			selectEditor: function(valueOrField, optsOrValue) {
				if (!editor.open) throw new Error('editor is not open');
				if (editor.multiField && isObj(editor.entryFields) && isObj(editor.fields)) {
					if (isObj(valueOrField)) {
						Object.keys(valueOrField).forEach(function(fk) {
							if (!own(editor.entryFields, fk)) return;
							editor.fields[fk] = nstr(valueOrField[fk]);
							var spec = editor.entryFields[fk];
							if (spec.controlId) {
								if (!state.pageInputs[spec.page]) state.pageInputs[spec.page] = {};
								state.pageInputs[spec.page][spec.controlId] = editor.fields[fk];
							}
						});
					} else {
						var fk2 = nstr(valueOrField);
						if (!own(editor.entryFields, fk2)) throw new Error('unknown editor field: ' + fk2);
						editor.fields[fk2] = nstr(optsOrValue);
						var spec2 = editor.entryFields[fk2];
						if (spec2.controlId) {
							if (!state.pageInputs[spec2.page]) state.pageInputs[spec2.page] = {};
							state.pageInputs[spec2.page][spec2.controlId] = editor.fields[fk2];
						}
					}
					if (editor.field && own(editor.fields, editor.field)) editor.value = editor.fields[editor.field];
					return getEditor();
				}
				editor.value = nstr(valueOrField);
				if (editor.controlId) {
					if (!state.pageInputs[editor.page]) state.pageInputs[editor.page] = {};
					state.pageInputs[editor.page][editor.controlId] = editor.value;
				}
				return getEditor();
			},
			setEditorValue: function(fieldOrValue, maybeValue) {
				if (!editor.open) throw new Error('editor is not open');
				if (editor.multiField && isObj(editor.entryFields) && isObj(editor.fields)) {
					if (arguments.length >= 2) {
						var fk = nstr(fieldOrValue);
						if (!own(editor.entryFields, fk)) throw new Error('unknown editor field: ' + fk);
						editor.fields[fk] = nstr(maybeValue);
					} else if (isObj(fieldOrValue)) {
						Object.keys(fieldOrValue).forEach(function(k) {
							if (own(editor.entryFields, k)) editor.fields[k] = nstr(fieldOrValue[k]);
						});
					} else if (editor.field) {
						editor.fields[editor.field] = nstr(fieldOrValue);
					}
					if (editor.field && own(editor.fields, editor.field)) editor.value = editor.fields[editor.field];
					return getEditor();
				}
				editor.value = nstr(fieldOrValue);
				return getEditor();
			},
			cancelEditor: function() {
				if (!editor.open) return {ok: false, changed: false, editor: getEditor()};
				if (editor.multiField && isObj(editor.entryFields) && isObj(editor.fields)) {
					var restoredFields = {};
					var restores = [];
					var anySens = false;
					Object.keys(editor.entryFields).forEach(function(fk) {
						var spec = editor.entryFields[fk];
						var rv = spec.entryValue;
						if (spec.controlId) {
							if (!state.pageInputs[spec.page]) state.pageInputs[spec.page] = {};
							state.pageInputs[spec.page][spec.controlId] = rv;
						}
						if (spec.sensitive) anySens = true;
						restoredFields[fk] = spec.sensitive ? null : rv;
						restores.push({
							field: fk,
							controlId: spec.controlId,
							value: spec.sensitive ? null : rv,
							sensitive: spec.sensitive,
							redacted: spec.sensitive
						});
					});
					var f0 = editor.field, cid0 = editor.controlId;
					var rv0 = editor.entryFields[f0] && editor.entryFields[f0].sensitive ? null : editor.entryValue;
					editor.open = false;
					editor.multiField = false;
					editor.entryFields = null;
					editor.fields = null;
					recordHistory({type: 'editor_cancel', multiField: true, fieldCount: restores.length, sensitive: anySens, modifiedMarker: '已恢复进入值'});
					return {
						ok: true, changed: false, multiField: true,
						restored: rv0, value: rv0, field: f0, controlId: cid0,
						restoredFields: restoredFields, restores: restores,
						sensitive: anySens, redacted: anySens,
						draftCount: Object.keys(state.intents).length
					};
				}
				var restored = editor.entryValue;
				var cid = editor.controlId, field = editor.field, pg = editor.page;
				if (cid) {
					if (!state.pageInputs[pg]) state.pageInputs[pg] = {};
					state.pageInputs[pg][cid] = restored;
				}
				var sens = editor.meta ? editor.meta.sensitive === true : false;
				editor.open = false;
				var out = {
					ok: true, changed: false, multiField: false,
					restored: sens ? null : restored,
					value: sens ? null : restored,
					field: field, controlId: cid,
					sensitive: sens, redacted: sens,
					valueLabel: sens ? '（敏感值已隐藏）' : undefined,
					draftCount: Object.keys(state.intents).length
				};
				recordHistory({type: 'editor_cancel', field: field, sensitive: sens, modifiedMarker: '已恢复进入值'});
				return out;
			},
			commitEditor: function() {
				if (!editor.open) return {ok: false, changed: 0, count: Object.keys(state.intents).length};
				if (editor.multiField && isObj(editor.entryFields) && isObj(editor.fields)) {
					var eFields = editor.entryFields;
					var cFields = editor.fields;
					var changedCount = 0;
					var ids = [];
					var anySensM = false;
					editor.open = false;
					editor.multiField = false;
					editor.entryFields = null;
					editor.fields = null;
					Object.keys(eFields).forEach(function(fk) {
						var spec = eFields[fk];
						if (spec.sensitive) anySensM = true;
						var r = upsertIntent(spec.key || fk, fk, cFields[fk], {
							controlId: spec.controlId,
							label: spec.meta && spec.meta.label,
							page: spec.page,
							before: own(state.savedKv, fk) ? savedKvValue(state.savedKv, fk) : spec.entryValue
						});
						if (r.changed) changedCount += 1;
						ids.push(r.id);
					});
					recordHistory({type: 'editor_commit', multiField: true, fieldCount: ids.length, changedCount: changedCount, sensitive: anySensM});
					return {ok: true, multiField: true, changed: changedCount, count: Object.keys(state.intents).length, ids: ids};
				}
				var eKey = editor.key, eField = editor.field, eValue = editor.value, eControl = editor.controlId, eLabel = editor.meta && editor.meta.label, eSens = editor.meta ? editor.meta.sensitive === true : false;
				editor.open = false;
				if (eField) {
					var r = upsertIntent(eKey || eField, eField, eValue, {controlId: eControl, label: eLabel});
					recordHistory({type: 'editor_commit', field: eField, sensitive: eSens, after: eValue});
					return {ok: true, changed: r.changed ? 1 : 0, count: r.count, id: r.id};
				}
				return {ok: true, changed: 0, count: Object.keys(state.intents).length};
			},
			getEditor: getEditor,
			switchPage: function(page) {
				state.activePage = nstr(page || '#home');
				return {page: state.activePage, pageLabel: pageLabel(state.activePage), draftCount: Object.keys(state.intents).length, editor: getEditor()};
			},
			setPageInput: function(page, controlId, value) {
				if (!state.pageInputs[page]) state.pageInputs[page] = {};
				state.pageInputs[page][controlId] = nstr(value);
			},
			getPageInputs: function(page) {
				var src = state.pageInputs[page] || {}, out = {};
				Object.keys(src).forEach(function(cid) {
					var isSens = isSensitiveField(cid);
					Object.keys(FIELD_DEFS).forEach(function(fk) { if (FIELD_DEFS[fk].controlId === cid && FIELD_DEFS[fk].sensitive) isSens = true; });
					out[cid] = isSens ? '已修改' : src[cid];
				});
				return out;
			},
			getRawPageInput: function(page, controlId) {
				var m = state.pageInputs[page];
				return m && own(m, controlId) ? m[controlId] : undefined;
			},
			setPageInputsBulk: function(page, map) {
				if (!state.pageInputs[page]) state.pageInputs[page] = {};
				Object.keys(map || {}).forEach(function(cid) { state.pageInputs[page][cid] = nstr(map[cid]); });
			},
			probeChannel: probeChannel,
			getTaskBinding: function(rid) { return taskBindings[rid] ? deepClone(taskBindings[rid]) : null; },
			hasUnsaved: function() { return Object.keys(state.intents).length > 0 || editorIsDirty() || comparisonDraft !== null; },
			beforeUnloadPrompt: function() {
				if (!api.hasUnsaved()) return null;
				var parts = [];
				if (Object.keys(state.intents).length > 0) parts.push(Object.keys(state.intents).length + ' 项未提交草稿');
				if (editorIsDirty()) parts.push('局部编辑未确认');
				if (comparisonDraft !== null) parts.push('恢复点比较草稿未处理（' + (comparisonDraft.count || 0) + ' 项）');
				return '仍有 ' + parts.join('、') + '，离开或刷新将丢失这些草稿。';
			},
			getVersions: function() { return {savedRevision: state.savedRevision, loadedRevision: state.loadedRevision, baseRevision: state.baseRevision, runEpoch: state.epoch.runEpoch, phase: effectivePhase()}; },
			getSavedKv: function() { return deepClone(state.savedKv); },
			getLoadedKv: function() { return deepClone(state.loadedKv); },
			getEpoch: function() { return deepClone(state.epoch); },
			getPhase: effectivePhase,
			getPlan: function() { return plan ? deepClone(plan) : null; },
			getRequestId: function() { return requestId; },
			setTransport: function(t) { transport = t === 'ws' ? 'ws' : 'http'; return transport; },
			getTransport: function() { return transport; },
			getStats: function() { return deepClone(stats); },
			getHistory: function() { return deepClone(history); },
			getLastReceiptView: function() { return lastReceiptView ? deepClone(lastReceiptView) : null; },
			getLastReceipt: function() { return lastReceipt ? deepClone(lastReceipt) : null; },
			getConflictDiffs: function() { return deepClone(conflictDiffs); },
			getLastResult: function() { return lastResult; },
			getConfirmViewModel: function(op) { return buildConfirmViewModel(op); },
			setShuntExecContext: function(ctx) { shuntExecCtx = isObj(ctx) ? deepClone(ctx) : null; return {ok: true, writes: 0}; },
			getShuntExecPreview: function(overrideInput) { return buildDraftShuntExecPreview(state, shuntExecCtx, overrideInput || null, shuntExecApiOpt); },
			presentShuntExecReceipt: function(rawReceipt, execCtx) {
				var se = resolveShuntExecApi(shuntExecApiOpt);
				if (!se || typeof se.normalizeReceipt !== 'function') return null;
				return se.normalizeReceipt(rawReceipt || lastReceipt, execCtx || shuntExecCtx || {});
			},
			buildPreviewData: function(op, popts) { return buildWritePlanData(state, op, popts).data; },
			buildWriteSet: function(popts) {
				var b = buildWritePlanData(state, 'save', popts || {});
				return {scope: b.data.scope, changes: b.data.changes, skipped: b.meta.skippedIntents, fields: b.data.changes.map(function(c) { return c.field; })};
			},
			preview: preview,
			confirm: confirm,
			queryOriginal: queryOriginal,
			query: queryOriginal,
			pollOriginal: pollOriginal,
			runTransaction: runTransaction,
			gateRoleConfirmation: gateRoleConfirmation,
			createRecoveryComparisonDraft: function(recoveryKv, copts) {
				comparisonDraft = buildComparisonDraft(state.savedKv, recoveryKv || {}, Object.assign({baseSavedRevision: state.savedRevision}, copts || {}));
				recordHistory({type: 'recovery_comparison', count: comparisonDraft.count});
				return deepClone(comparisonDraft);
			},
			getComparisonDraft: function() { return comparisonDraft ? deepClone(comparisonDraft) : null; },
			clearComparisonDraft: function() { comparisonDraft = null; return true; },
			buildIndependentTask: function(io) { return buildIndependentTask(io || {}, state); },
			refreshBaselineFromMockStore: function(storeDoc, ropts) {
				ropts = ropts || {};
				if (!isObj(storeDoc) || !isObj(storeDoc.kv) || !isObj(storeDoc.epoch)) throw new Error('invalid mock store doc');
				state.savedKv = deepClone(storeDoc.kv);
				state.savedKv[DNS_FIELD] = savedKvValue(storeDoc.kv, DNS_FIELD);
				state.loadedKv = deepClone(storeDoc.loadedKv || {});
				state.loadedKv[DNS_FIELD] = savedKvValue(state.loadedKv, DNS_FIELD);
				state.savedRevision = storeDoc.savedRevision;
				state.loadedRevision = storeDoc.loadedRevision === undefined ? null : storeDoc.loadedRevision;
				state.epoch = deepClone(storeDoc.epoch);
				state.baseRevision = storeDoc.savedRevision;
				Object.keys(state.intents).forEach(function(k) {
					var it = state.intents[k];
					if (it.field === DNS_FIELD && it.scope === SCOPE_DNS_PLAN) it.before = state.savedKv[DNS_FIELD];
					if (it.after === it.before) delete state.intents[k];
				});
				plan = null;
				planMeta = null;
				if (phase === 'conflict' || phase === 'failed' || (ropts.reconciled === true && (phase === 'unknown' || phase === 'protected'))) {
					phase = Object.keys(state.intents).length ? 'drafting' : 'idle';
				}
				return api.getVersions();
			}
		};
		return api;
	}

	return {
		SCOPE_DNS_PLAN: SCOPE_DNS_PLAN,
		DNS_FIELD: DNS_FIELD,
		ROLE_SCOPE: ROLE_SCOPE,
		STAGE_METHOD: STAGE_METHOD,
		OPEN_WRITE_SCOPES: OPEN_WRITE_SCOPES.slice(),
		PAGE_LABELS: deepClone(PAGE_LABELS),
		FIELD_DEFS: deepClone(FIELD_DEFS),
		ACTION_LABELS: deepClone(ACTION_LABELS),
		TRANSPORT_CAPABILITIES: TRANSPORT_CAPABILITIES.slice(),
		isSensitiveField: isSensitiveField,
		redactText: redactText,
		fieldMeta: fieldMeta,
		actionLabel: actionLabel,
		pageLabel: pageLabel,
		makeDiffRow: makeDiffRow,
		buildComparisonDraft: buildComparisonDraft,
		gateRoleConfirmation: gateRoleConfirmation,
		buildIndependentTask: buildIndependentTask,
		createDraftSession: createDraftSession,
		decodeCanonicalJson: decodeCanonicalJson,
		validateEpochLoose: validateEpochLoose
	};
}));
