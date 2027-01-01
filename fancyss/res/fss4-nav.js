(function(root, factory) {
	if (typeof module === "object" && module.exports) {
		module.exports = factory();
	} else {
		root.Fss4Nav = factory();
	}
})(typeof window !== "undefined" ? window : this, function() {
"use strict";
var GROUPS = [
	{ id: "overview", title: "概览", defaultPage: "plan-overview" },
	{ id: "shunt", title: "分流", defaultPage: "shunt-rules", shuntGroup: true },
	{ id: "nodes", title: "节点与订阅", defaultPage: "node-library" },
	{ id: "network", title: "设备与网络", defaultPage: "device-access" },
	{ id: "system", title: "工具与维护", defaultPage: "diag-path" }
];
var PAGE_ROWS = [
	["plan-overview", "overview", "home", "网络概览", 85, ""],
	["shunt-rules", "shunt", "rules", "分流规则", 87, ""],
	["ip-lists", "shunt", "lists", "黑白名单", 101, ""],
	["node-library", "nodes", "nodes", "节点库", 86, ""],
	["subscriptions", "nodes", "subscriptions", "订阅与导入", 98, ""],
	["latency-test", "nodes", "speed", "延迟测试", 97, ""],
	["device-access", "network", "devices", "设备访问控制", 100, ""],
	["network-family", "network", "network", "IPv6 与防泄漏", 88, ""],
	["dns-plan", "network", "dns", "DNS 与解析", 102, ""],
	["diag-path", "system", "diag", "路径诊断", 91, ""],
	["history-logs", "system", "logs", "日志", 103, ""],
	["protection", "system", "protection", "故障与监测", 83, ""],
	["system-maintenance", "system", "system", "系统维护", 92, ""]
];
var PAGES = [];
var PAGE_BY_ID = {};
var PAGE_BY_HASH = {};
var GROUP_BY_ID = {};
for (var g = 0; g < GROUPS.length; g++) GROUP_BY_ID[GROUPS[g].id] = GROUPS[g];
for (var p = 0; p < PAGE_ROWS.length; p++) {
	var pr = PAGE_ROWS[p];
	var pageObj = { id: pr[0], group: pr[1], hash: pr[2], title: pr[3], issue: pr[4], desc: pr[5], index: p };
	PAGES.push(pageObj);
	PAGE_BY_ID[pageObj.id] = pageObj;
	PAGE_BY_HASH[pageObj.hash] = pageObj;
}
// Legacy 33-route -> 13-page mapping. Canonical pages register only canonical hashes.
var LEGACY_ROUTE_MAP = {
	status: { to: "home", open: "runtime" },
	welcome: { to: "home" },
	help: { to: "home", open: "help", params: function(p) { return p.q ? { q: p.q } : {}; } },
	library: { to: "rules", params: function(p) { return { tab: "presets", preset: p.preset || "", q: p.q || "" }; } },
	custom: { to: "rules", params: function(p) { return { tab: "presets", kind: "custom", preset: p.preset || "" }; } },
	flow: { to: "rules" },
	config: { to: "nodes", params: function(p) { var n = p.node || p.uid || p.locator || p.nodeId || ""; var out = {}; if (n) out.node = n; if (p.field) out.field = p.field; if (!n && !p.field) out.open = "newNode"; return out; } },
	profiles: { to: "subscriptions", params: function(p) { return p.profile || p.preset ? { profile: p.profile || p.preset } : {}; } },
	imports: { to: "subscriptions", params: function(p) { return { open: "import", importTab: p.kind || p.tab || "uri" }; } },
	defaults: { to: "subscriptions", params: { open: "defaults" } },
	prefs: { to: "nodes", params: { open: "viewPrefs" } },
	acl: { to: "devices", params: function(p) { return { device: p.device || "", field: p.field || p.focus || "" }; } },
	wan: { to: "lists", params: function(p) { return { kind: p.kind || (/white/.test(p.field || "") ? "white" : (/black/.test(p.field || "") ? "black" : "")), field: p.field || "" }; } },
	china: { to: "dns", params: function(p) { return { engine: "china", field: p.field || p.focus || "" }; } },
	smart: { to: "dns", params: function(p) { return { engine: "smart", field: p.field || p.focus || "" }; } },
	dual: { to: "network", params: function(p) { return { focus: p.field || p.focus || "ipv6" }; } },
	rtc: { to: "network", params: function(p) { return { focus: p.field || p.focus || "rtc" }; } },
	fail: { to: "protection", params: function(p) { return { focus: p.focus || "" }; } },
	checks: { to: "protection", params: function(p) { return { focus: p.field || p.focus || "checks" }; } },
	dig: { to: "diag", params: function(p) { return { tab: "dns", q: p.q || p.target || "" }; } },
	main: { to: "home", open: "tasks", params: function(p) { var t = p.task || p.notice || ""; return t ? { task: t } : {}; } },
	update: { to: "system", params: { tab: "update" } },
	backup: { to: "system", params: { tab: "backup" } },
	cron: { to: "system", params: { tab: "schedule", focus: "cron" } },
	core: { to: "system", params: { tab: "schedule", focus: "core" } }
};
var LEGACY_TABS = [
	{ index: 0, label: "帐号设置", aliases: ["账号设置", "帐号", "账号"], pageId: "node-library", extraPages: [], splitNote: "" },
	{ index: 1, label: "节点管理", aliases: ["节点列表"], pageId: "node-library", extraPages: ["latency-test"], splitNote: "" },
	{ index: 2, label: "故障转移", aliases: ["故障切换"], pageId: "protection", extraPages: [], splitNote: "" },
	{ index: 3, label: "DNS设定", aliases: ["DNS设置", "DNS", "dns设定"], pageId: "dns-plan", extraPages: ["diag-path"], splitNote: "" },
	{ index: 4, label: "黑白名单", aliases: ["白名单", "黑名单"], pageId: "ip-lists", extraPages: [], splitNote: "" },
	{ index: 5, label: "节点分流", aliases: ["分流规则", "分流"], pageId: "shunt-rules", extraPages: [], splitNote: "" },
	{ index: 7, label: "更新管理", aliases: ["更新", "订阅管理"], pageId: "subscriptions", extraPages: ["system-maintenance"], splitNote: "" },
	{ index: 8, label: "访问控制", aliases: ["ACL", "acl"], pageId: "device-access", extraPages: [], splitNote: "" },
	{ index: 9, label: "附加功能", aliases: ["附加设置", "扩展功能"], pageId: "network-family", extraPages: ["system-maintenance"], splitNote: "" },
	{ index: 10, label: "查看日志", aliases: ["日志", "日志查看"], pageId: "history-logs", extraPages: [], splitNote: "" }
];
var LEGACY_BY_INDEX = {};
for (var li = 0; li < LEGACY_TABS.length; li++) LEGACY_BY_INDEX[LEGACY_TABS[li].index] = LEGACY_TABS[li];
var PROTOCOLS = {
	"0": { name: "Shadowsocks (SS)", fullOnly: false, shunt: true, front: true, udp: true },
	"1": { name: "ShadowsocksR (SSR)", fullOnly: false, shunt: false, front: false, udp: true },
	"3": { name: "VMess", fullOnly: false, shunt: true, front: true, udp: true },
	"4": { name: "VLESS", fullOnly: false, shunt: true, front: true, udp: true },
	"5": { name: "Trojan", fullOnly: false, shunt: true, front: true, udp: true },
	"6": { name: "NaïveProxy", fullOnly: true, shunt: false, front: false, udp: false, keyword: "NaïveProxy" },
	"7": { name: "TUIC", fullOnly: true, shunt: false, front: false, udp: true, keyword: "TUIC" },
	"8": { name: "Hysteria2 (HY2)", fullOnly: false, shunt: true, front: true, udp: true },
	"9": { name: "AnyTLS", fullOnly: true, shunt: false, front: false, udp: false, keyword: "AnyTLS" },
	"10": { name: "L3 隧道 (WG / MASQUE)", fullOnly: false, shunt: true, front: false, udp: true, l3Tunnel: true }
};
function protocolCapability(type, edition, extra) {
	var key = String(type);
	var proto = PROTOCOLS[key] || { name: "未知协议(" + key + ")", fullOnly: false, shunt: false, front: false, udp: false };
	var ed = edition === "lite" ? "lite" : "full";
	var allowed = !(proto.fullOnly && ed === "lite");
	var isSsTlsObfs = key === "0" && extra && String(extra.ss_obfs || "0") === "tls";
	var customL3 = String((extra && extra.customL3Proto) || "").toLowerCase();
	var isL3 = !!proto.l3Tunnel || (customL3 === "wireguard" || customL3 === "masque");
	var l3Proto = key === "10" ? String((extra && (extra.l3_proto || extra.l3Proto)) || "wireguard").toLowerCase() : customL3;
	var masqueAlpn = String((extra && (extra.masque_alpn || extra.masqueAlpn)) || "h3").toLowerCase();
	var requiresUdpFront = isL3 && (l3Proto !== "masque" || masqueAlpn !== "h2");
	return {
		type: key,
		name: proto.name,
		edition: ed,
		fullOnly: !!proto.fullOnly,
		available: allowed,
		save: allowed,
		run: allowed,
		shunt: allowed && !!proto.shunt && !isSsTlsObfs,
		front: allowed && !!proto.front && !isSsTlsObfs && !isL3,
		udp: allowed && !!proto.udp,
		l3Tunnel: isL3,
		requiresUdpFront: requiresUdpFront,
		limitation: !allowed ? proto.name + " 为 Full 专属协议。当前为 Lite 安装包，仅保留已有数据，不提供参数编辑、运行或分享；切换到 Full 包后才可使用，定位不会修改版本。" : ""
	};
}
var CANONICAL_ALIAS = {
	"network-overview": "home", "plan-overview": "home", "run-detail": "status", "first-setup": "welcome",
	"shunt-rules": "rules", "shunt-presets": "library", "shunt-custom": "custom", "shunt-status": "flow",
	"node-library": "nodes", "node-editor": "config", "sub-profiles": "profiles", "import-login": "imports",
	"sub-defaults": "defaults", "latency-test": "speed", "node-display": "prefs",
	"device-access": "devices", "net-ingress": "devices", "wblist": "wan", "ip-lists": "lists",
	"dns-plan": "dns", "chinadns": "china", "smartdns": "smart",
	"network-family": "network", "ipv6": "dual", "webrtc": "rtc",
	"diag-path": "diag", "failover": "fail", "check-settings": "checks", "dns-test": "dig",
	"history-logs": "logs", "txn-records": "main", "versions-rules": "update",
	"backup-restore": "backup", "cron-reboot": "cron", "perf-startup": "core",
	"overview": "home", "shunt": "rules", "network": "network", "system": "system", "maint": "system", "diag-home": "diag",
	"account": "config", "account-settings": "config", "node": "nodes", "node-manage": "nodes", "node-management": "nodes",
	"node-shunt": "rules", "shunt-tab": "rules", "shunt-old": "rules",
	"failover-tab": "protection", "failover-old": "protection", "failover-old-tab": "protection",
	"dns-old": "dns", "dns-setting": "dns", "whitelist": "lists", "wblist-old": "lists",
	"subscribe": "subscriptions", "subscription": "subscriptions", "subscribe-old": "subscriptions",
	"access-control": "devices", "acl-old": "devices", "addon": "network", "addons": "network", "extra": "network",
	"log": "logs", "logs-old": "logs"
};
function trim(s) { return String(s === null || typeof s === "undefined" ? "" : s).replace(/^\s+|\s+$/g, ""); }
function lower(s) { return String(s || "").toLowerCase(); }
function escapeHtml(s) {
	return String(s === null || typeof s === "undefined" ? "" : s).replace(/[&<>"']/g, function(ch) {
		return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[ch];
	});
}
function helpLinkIdForKey(key) {
	var s = String(key || "");
	var h = 2166136261;
	for (var i = 0; i < s.length; i++) {
		h ^= s.charCodeAt(i);
		h = (typeof Math.imul === "function" ? Math.imul(h, 16777619) : h * 16777619) >>> 0;
	}
	var slug = s.replace(/^field:/, "").replace(/[^a-zA-Z0-9_-]/g, "-").slice(0, 44);
	return "fss4-help-link-" + (h >>> 0).toString(36) + "-" + slug;
}
function safeDecode(s) {
	try { return decodeURIComponent(String(s || "").replace(/\+/g, " ")); } catch (e) { return String(s || ""); }
}
function safeEncode(s) { return encodeURIComponent(String(s)); }
function parseQuery(qs) {
	var out = {};
	if (!qs) return out;
	var parts = String(qs).split("&");
	for (var i = 0; i < parts.length; i++) {
		if (!parts[i]) continue;
		var eq = parts[i].indexOf("=");
		var k = safeDecode(eq === -1 ? parts[i] : parts[i].slice(0, eq));
		var v = safeDecode(eq === -1 ? "" : parts[i].slice(eq + 1));
		if (k) out[k] = v;
	}
	return out;
}
function serializeParams(params) {
	if (!params) return "";
	var keys = Object.keys(params).sort();
	var parts = [];
	for (var i = 0; i < keys.length; i++) {
		var v = params[keys[i]];
		if (v === null || typeof v === "undefined" || v === "") continue;
		parts.push(safeEncode(keys[i]) + "=" + safeEncode(v));
	}
	return parts.length ? "?" + parts.join("&") : "";
}
function legacyByIndex(idx) { return LEGACY_BY_INDEX[String(idx)] ? LEGACY_BY_INDEX[parseInt(idx, 10)] : null; }
function legacyTokenIndex(token) {
	var t = lower(trim(token)).replace(/^#/, "").replace(/^!/, "").replace(/^\/+/, "");
	var patterns = [
		/^(\d+)$/, /^tab[=\/_-]?(\d+)$/, /^tablet_?(\d+)$/, /^show[-_]btn(\d+)$/, /^legacy\/(\d+)$/,
		/^legacy[-_]tab[-_](\d+)$/, /^menu\/(\d+)$/, /^tabs\/(\d+)$/
	];
	for (var i = 0; i < patterns.length; i++) {
		var m = patterns[i].exec(t);
		if (m && legacyByIndex(m[1])) return parseInt(m[1], 10);
	}
	return null;
}
function buildHashForPage(pageId, params) {
	var page = PAGE_BY_ID[pageId] || PAGE_BY_HASH[pageId];
	if (!page) {
		var resolved = resolveRoute("#" + String(pageId || "home"));
		page = PAGE_BY_ID[resolved.pageId];
	}
	return "#" + page.hash + serializeParams(params || {});
}
var CONTEXT_KEYS = ["field", "focus", "anchor", "q", "limitation", "return", "notice", "editor", "source", "preset", "node", "uid", "locator", "role", "family", "device", "tabName", "tab", "engine", "kind", "open", "profile", "task", "from", "fromLabel", "importTab"];
function resolveRoute(rawHash, opts) {
	opts = opts || {};
	var defaultPage = PAGE_BY_HASH[opts.defaultPageHash] || PAGE_BY_ID[opts.defaultPageId] || PAGE_BY_HASH["home"];
	var raw = String(rawHash || "");
	if (!raw || raw === "#") {
		return { pageId: defaultPage.id, fullHash: buildHashForPage(defaultPage.id), canonicalHash: "#" + defaultPage.hash, params: {}, legacyTab: null, unknown: false, legacyFrom: "" };
	}
	var body = raw.replace(/^#/, "").replace(/^!/, "");
	var pathPart = body, queryPart = "";
	var qIdx = body.indexOf("?");
	if (qIdx !== -1) {
		pathPart = body.slice(0, qIdx);
		queryPart = body.slice(qIdx + 1);
	} else if (/^(?:tab|page|legacy_tab|legacyTab)=/.test(body)) {
		pathPart = "";
		queryPart = body;
	}
	var params = parseQuery(queryPart);
	var legacyIdx = null;
	if (!pathPart && typeof params.tab !== "undefined" && legacyTokenIndex("tab=" + params.tab) !== null && /^\d+$/.test(String(params.tab))) {
		legacyIdx = parseInt(params.tab, 10);
	} else if (typeof params.legacy_tab !== "undefined") legacyIdx = legacyTokenIndex("tab=" + params.legacy_tab);
	else if (typeof params.legacyTab !== "undefined") legacyIdx = legacyTokenIndex("tab=" + params.legacyTab);
	if (legacyIdx === null) legacyIdx = legacyTokenIndex(pathPart);
	var pathToken = trim(pathPart).replace(/^\/+/, '');
	var pm = /^(?:p|page|view|route)[\/=]([\w-]+)$/i.exec(pathToken);
	if (pm) pathToken = pm[1];
	if (!pathToken && params.page) pathToken = String(params.page);
	var tokenLower = lower(pathToken);
	var targetToken = tokenLower, legacyFrom = "";
	if (legacyIdx !== null && LEGACY_BY_INDEX[legacyIdx]) {
		targetToken = PAGE_BY_ID[LEGACY_BY_INDEX[legacyIdx].pageId].hash;
		legacyFrom = "tab=" + legacyIdx;
	} else {
		// Follow alias chains up to 3 hops (e.g. net-ingress -> devices, node-editor -> config -> nodes).
		var hops = 0, cur = tokenLower;
		while (CANONICAL_ALIAS[cur] && hops < 4) { cur = CANONICAL_ALIAS[cur]; hops++; }
		if (hops > 0) {
			targetToken = cur;
			if (targetToken !== tokenLower) legacyFrom = tokenLower;
		}
	}
	var legacyDef = LEGACY_ROUTE_MAP[targetToken];
	var page = PAGE_BY_HASH[targetToken];
	var out = {};
	if (legacyDef) {
		var mapped = typeof legacyDef.params === "function" ? legacyDef.params(params) : Object.assign({}, legacyDef.params || {});
		Object.keys(mapped).forEach(function(mk) { if (mapped[mk] !== "" && mapped[mk] !== null && mapped[mk] !== undefined) out[mk] = String(mapped[mk]); });
		if (legacyDef.open && !out.open) out.open = legacyDef.open;
		page = PAGE_BY_HASH[legacyDef.to];
		if (!legacyFrom) legacyFrom = targetToken;
	} else {
		if (!page) {
			// Forward common context params onto fallback page only when explicit.
			for (var i = 0; i < CONTEXT_KEYS.length; i++) {
				var pk = CONTEXT_KEYS[i];
				if (params[pk] !== undefined && params[pk] !== "") out[pk] = String(params[pk]);
			}
		} else {
			// Canonical page: forward supported context params.
			for (var j = 0; j < CONTEXT_KEYS.length; j++) {
				var k2 = CONTEXT_KEYS[j];
				if (params[k2] !== undefined && params[k2] !== "") out[k2] = String(params[k2]);
			}
			if (targetToken === "diag" && !out.q && params.target) out.q = String(params.target);
			if (!out.node && (out.uid || out.locator)) out.node = out.uid || out.locator;
			delete out.uid;
			delete out.locator;
		}
	}
	var unknown = false;
	if (!page) {
		unknown = true;
		page = defaultPage;
		if (!legacyFrom) legacyFrom = tokenLower;
	}
	return {
		pageId: page.id,
		fullHash: buildHashForPage(page.id, out),
		canonicalHash: "#" + page.hash,
		params: out,
		legacyTab: legacyIdx,
		unknown: unknown,
		legacyFrom: legacyFrom
	};
}
var CURATED_FIELDS = [
	{ fieldId: "ss_acl_match", pageId: "acl", title: "访问控制匹配方式", label: "匹配方式", legacyTab: 8, aliases: ["匹配方式", "ss_acl_match_N", "MAC匹配", "IP匹配", "ip_mac"], condition: "auto 按地址自动判断；mac 仅 MAC；ip 仅 IPv4/CIDR；ip_mac 同时匹配 IP 与 MAC。适用于 IPv4 ACL，四包均提供；定位只读取当前值，不改动匹配设置。" },
	{ fieldId: "ss_basic_node_ipv4_only", pageId: "dns-plan", title: "节点域名仅解析IPv4", label: "节点域名仅解析IPv4", legacyTab: 9, aliases: ["ss_basic_node_ipv4_only", "节点仅IPv4", "节点解析限制", "IPv4解析"], crossPageId: "ipv6", condition: "位于 DNS 方案页（原附加功能），IPv6 页提供交叉入口；控制节点域名是否仅查 A 记录，不关闭业务 IPv6。四包均提供，保留 3.6.9 缺键原值。" },
	{ fieldId: "ss_basic_xray_network_security", pageId: "node-editor", title: "Xray 传输安全", label: "底层传输安全", legacyTab: 0, focusId: "fss4-xray-security-anchor", editorIssue: 96, editorKey: "fss4-editor-96", condition: "协议为 VMess/VLESS（Xray）且未启用“使用json配置”时显示；可选关闭、TLS，VLESS 可选 Reality。原帐号设置与节点管理两个入口统一进入 #96 节点配置编辑器。", aliases: ["Xray传输安全", "Xray 传输安全", "传输安全", "底层传输安全", "xray network security"] },
	{ fieldId: "ss_node_table_xray_network_security", pageId: "node-editor", title: "Xray 传输安全（原节点管理）", label: "底层传输安全", legacyTab: 1, focusId: "fss4-xray-security-anchor", editorIssue: 96, editorKey: "fss4-editor-96", condition: "原节点管理新增/编辑弹窗的底层传输安全，与帐号设置同义字段共用 #96 统一节点编辑器；协议为 VMess/VLESS 且 JSON 关闭时展开条件项，定位不修改真实配置。", aliases: ["Xray传输安全", "Xray 传输安全", "传输安全", "底层传输安全", "节点管理 传输安全"] },
	{ fieldId: "ss_basic_v2ray_network_security", pageId: "node-editor", title: "VMess 传输安全", label: "底层传输安全", legacyTab: 0, aliases: ["VMess 传输安全", "v2ray 传输安全"], condition: "协议为 VMess 且未使用 JSON 配置时显示，可选关闭或 TLS。" },
	{ fieldId: "ss_basic_mode", pageId: "first-setup", title: "使用方式 / 主模式", label: "模式", legacyTab: 0, aliases: ["使用方式", "分流模式", "单节点模式", "系统代理模式"], condition: "模式 7 为 xray 分流，其余为单节点使用模式；切换选择只进入草稿，确认保存后才生效。" },
	{ fieldId: "ssconf_basic_node", pageId: "node-editor", title: "节点选择（编辑焦点）", label: "节点选择", legacyTab: 0, aliases: ["焦点节点", "编辑节点"], condition: "只选择当前查看/编辑的节点上下文，不代表改变已加载的系统代理。" },
	{ fieldId: "ss_basic_enable", pageId: "plan-overview", title: "科学上网开关", label: "插件启停", legacyTab: null, aliases: ["插件开关", "启用开关", "总开关"], condition: "顶部常驻开关，全局可见；开/关行为沿用原有点击处理。" },
	{ fieldId: "ss_basic_dns_plan", pageId: "dns-plan", title: "选择DNS主方案", label: "DNS 主方案", legacyTab: 3, aliases: ["DNS方案", "dns plan"], condition: "DNS 方案页显示当前主方案，修改后需确认保存及应用。" },
	{ fieldId: "ss_basic_chng", pageId: "chinadns", title: "ChinaDNS-NG 策略", label: "ChinaDNS 策略", legacyTab: 3, aliases: ["chinadns-ng", "ChinaDNS"], condition: "选择 ChinaDNS 主方案或相关策略时展开对应上游选项。" },
	{ fieldId: "ss_basic_smrt", pageId: "smartdns", title: "SmartDNS 策略", label: "SmartDNS 策略", legacyTab: 3, aliases: ["smartdns", "SmartDNS"], condition: "SmartDNS 方案及分组配置页。" },
	{ fieldId: "ss_basic_proxy_ipv6", pageId: "ipv6", title: "开启ipv6代理", label: "IPv6 代理开关", legacyTab: 9, aliases: ["IPv6开关"], condition: "控制业务 IPv6 代理；节点域名仅解析 IPv4 在 DNS 方案页单独设置。" },
	{ fieldId: "ss_basic_block_webrtc", pageId: "webrtc", title: "开启WebRTC防泄漏", label: "WebRTC 开关", legacyTab: 9, aliases: ["WebRTC"], condition: "WebRTC 拦截或代理转发设置。" },
	{ fieldId: "ss_failover_enable", pageId: "failover", title: "故障转移开关", label: "故障转移", legacyTab: 2, aliases: ["故障切换"], condition: "开启后按检测设置中的阈值执行已选动作。" },
	{ fieldId: "ss_basic_interval", pageId: "check-settings", title: "状态检测时间间隔", label: "检测间隔", legacyTab: 2, aliases: ["检测间隔"], condition: "同时影响顶部状态探测频率与故障检测节奏。" },
	{ fieldId: "ss_basic_qrcode", pageId: "node-display", title: "开启生成二维码功能", label: "二维码开关", legacyTab: 9, aliases: ["二维码"], condition: "关闭后隐藏二维码入口但保留原键值，节点分享能力同时受协议支持约束。" },
	{ fieldId: "ss_basic_dragable", pageId: "node-display", title: "开启节点排序功能", label: "拖拽排序开关", legacyTab: 9, aliases: ["拖拽", "排序"], condition: "关闭时节点列表只读不可拖序，不改变已保存顺序。" },
	{ fieldId: "ss_basic_tablet", pageId: "node-display", title: "节点管理页面设为默认标签页", label: "节点首页偏好", legacyTab: 9, aliases: ["默认标签", "首页偏好", "节点首页"], condition: "无深链打开插件时，保留该旧偏好决定落在节点库还是方案总览。" },
	{ fieldId: "ss_basic_row", pageId: "node-display", title: "节点列表最大显示行数", label: "列表行数", legacyTab: 9, aliases: ["行数"] , condition: "沿用原 save_row 偏好的即时保存行为。" },
	{ fieldId: "ss_basic_noserver", pageId: "node-display", title: "节点管理页面隐藏服务器地址", label: "隐藏服务器地址", legacyTab: 9, aliases: ["隐藏地址"] , condition: "只控制列表展示，不修改节点资料。" },
	{ fieldId: "ss_file", pageId: "backup-restore", title: "恢复 fancyss 配置文件", label: "备份恢复文件", legacyTab: 9, aliases: ["恢复配置", "上传备份", "备份恢复"], condition: "选择备份文件后需点击原“恢复配置”按钮才会执行恢复；切页不自动上传。" },
	{ fieldId: "ss_reboot_check", pageId: "cron-reboot", title: "插件定时重启设定", label: "定时重启", legacyTab: 9, aliases: ["重启计划", "定时任务"], condition: "由本页原“保存设置”按钮单独提交计划，不携带其他页草稿。" },
	{ fieldId: "ss_basic_tfo", pageId: "perf-startup", title: "TCP Fast Open", label: "TCP Fast Open", legacyTab: 9, aliases: ["tfo", "fast open"], condition: "性能选项，保留原键值。" },
	{ fieldId: "ss_basic_xray_node_hot_switch", pageId: "perf-startup", title: "Xray 节点无重启热切", label: "节点热切", legacyTab: 9, aliases: ["快速切换", "节点热切"], condition: "非分流模式，需验证同核心、前置链及运行能力。缺键默认关闭。" },
	{ fieldId: "ss_basic_shunt_hot_reload", pageId: "perf-startup", title: "Xray 热重载", label: "热重载", legacyTab: 9, aliases: ["热重载"], condition: "独立 IPv6 入口时修改规则会完整重启；原提示保留。" },
	{ fieldId: "ss_basic_lt_cru_opts", pageId: "latency-test", title: "定时测试节点延迟", label: "定时延迟测试", legacyTab: 1, aliases: ["定时测速", "测速网址"], condition: "位于延迟测试设置浮层；点击本页“延迟测试设置”按钮后编辑，定位不自动弹出或保存。" }
];
function fullOnlyField(fieldId, pageId, type, legacyTab, label, condition) {
	var proto = PROTOCOLS[String(type)];
	return {
		fieldId: fieldId, pageId: pageId, title: proto.keyword + " · " + label, label: label, legacyTab: legacyTab,
		protocolType: String(type), fullOnly: true, aliases: [proto.keyword, lower(proto.keyword), proto.name],
		condition: condition
	};
}
var FULL_ONLY_FIELDS = [
	fullOnlyField("ss_basic_anytls_server", "node-editor", 9, 0, "服务器", "AnyTLS 参数仅 Full 包展示并可编辑；条件为选择 AnyTLS 协议且未使用 JSON。"),
	fullOnlyField("ss_basic_anytls_port", "node-editor", 9, 0, "端口", "AnyTLS 端口字段（仅 Full 包展示）。"),
	fullOnlyField("ss_basic_anytls_pass", "node-editor", 9, 0, "认证密码", "AnyTLS 认证密码字段（仅 Full 包展示）。"),
	fullOnlyField("ss_basic_anytls_sni", "node-editor", 9, 0, "SNI（域名）", "AnyTLS SNI 字段（仅 Full 包展示）。"),
	fullOnlyField("ss_basic_anytls_ai", "node-editor", 9, 0, "允许不安全", "AnyTLS 跳过证书验证选项（仅 Full 包展示）。"),
	fullOnlyField("ss_node_table_anytls_server", "node-editor", 9, 1, "弹窗服务器", "节点管理弹窗中的 AnyTLS 服务器字段。"),
	fullOnlyField("ss_node_table_anytls_port", "node-editor", 9, 1, "弹窗端口", "节点管理弹窗中的 AnyTLS 端口字段。"),
	fullOnlyField("ss_node_table_anytls_pass", "node-editor", 9, 1, "弹窗认证密码", "节点管理弹窗中的 AnyTLS 认证密码字段。"),
	fullOnlyField("ss_node_table_anytls_sni", "node-editor", 9, 1, "弹窗 SNI（域名）", "节点管理弹窗中的 AnyTLS SNI 字段。"),
	fullOnlyField("ss_node_table_anytls_ai", "node-editor", 9, 1, "弹窗允许不安全", "节点管理弹窗中的 AnyTLS 允许不安全字段。"),
	fullOnlyField("ss_basic_naive_prot", "node-editor", 6, 0, "NaïveProxy 协议", "NaïveProxy 协议字段（仅 Full 包展示）。"),
	fullOnlyField("ss_basic_naive_server", "node-editor", 6, 0, "NaïveProxy 服务器", "NaïveProxy 参数仅 Full 包展示，单节点可用但不支持分流落地。"),
	fullOnlyField("ss_basic_naive_port", "node-editor", 6, 0, "NaïveProxy 端口", "NaïveProxy 端口字段（仅 Full 包展示）。"),
	fullOnlyField("ss_basic_naive_user", "node-editor", 6, 0, "NaïveProxy 账户", "NaïveProxy 账户字段（仅 Full 包展示）。"),
	fullOnlyField("ss_basic_naive_pass", "node-editor", 6, 0, "NaïveProxy 密码", "NaïveProxy 密码字段（仅 Full 包展示）。"),
	fullOnlyField("ss_node_table_naive_prot", "node-editor", 6, 1, "弹窗 NaïveProxy 协议", "节点管理弹窗中的 NaïveProxy 协议字段。"),
	fullOnlyField("ss_node_table_naive_server", "node-editor", 6, 1, "弹窗 NaïveProxy 服务器", "节点管理弹窗中的 NaïveProxy 服务器字段。"),
	fullOnlyField("ss_node_table_naive_port", "node-editor", 6, 1, "弹窗 NaïveProxy 端口", "节点管理弹窗中的 NaïveProxy 端口字段。"),
	fullOnlyField("ss_node_table_naive_user", "node-editor", 6, 1, "弹窗 NaïveProxy 账户", "节点管理弹窗中的 NaïveProxy 账户字段。"),
	fullOnlyField("ss_node_table_naive_pass", "node-editor", 6, 1, "弹窗 NaïveProxy 密码", "节点管理弹窗中的 NaïveProxy 密码字段。"),
	fullOnlyField("ss_basic_tuic_json", "node-editor", 7, 0, "tuic json", "TUIC JSON 配置仅 Full 包提供。"),
	fullOnlyField("ss_node_table_tuic_json", "node-editor", 7, 1, "弹窗 tuic json", "节点管理弹窗中的 TUIC JSON 字段（仅 Full 包提供）。")
];
function normalizeSearchText(s) {
	return lower(s).replace(/[\s_\-·（）()\[\]【】\/]+/g, "");
}
function buildStaticHelpCatalog() {
	var list = [];
	var seen = {};
	var allFields = CURATED_FIELDS.concat(FULL_ONLY_FIELDS);
	for (var i = 0; i < allFields.length; i++) {
		var f = allFields[i];
		if (seen[f.fieldId]) continue;
		seen[f.fieldId] = true;
		var pg = PAGE_BY_ID[f.pageId] || PAGE_BY_ID[resolveRoute("#" + f.pageId).pageId] || PAGES[0];
		var lt = f.legacyTab !== null && f.legacyTab !== undefined ? LEGACY_BY_INDEX[f.legacyTab] : null;
		var proto = f.protocolType ? PROTOCOLS[f.protocolType] : null;
		var aliases = (f.aliases || []).slice();
		if (lt) {
			aliases.push(lt.label);
			for (var a = 0; a < lt.aliases.length; a++) aliases.push(lt.aliases[a]);
		}
		list.push({
			key: "field:" + f.fieldId,
			fieldId: f.fieldId,
			title: f.title,
			label: f.label || f.title,
			pageId: pg.id,
			pageHash: "#" + pg.hash,
			pageTitle: pg.title,
			groupTitle: GROUP_BY_ID[pg.group].title,
			legacyLabel: lt ? lt.label : "",
			legacyTab: f.legacyTab,
			aliases: aliases,
			condition: f.condition || "",
			crossPageId: f.crossPageId || "",
			focusId: f.focusId || "",
			editorIssue: f.editorIssue || null,
			editorKey: f.editorKey || "",
			fullOnly: !!f.fullOnly,
			protocolType: f.protocolType || (proto ? f.protocolType : ""),
			limitation: proto && proto.fullOnly ? proto.keyword + "（" + proto.name + "）仅 Full 版本提供。当前为 Lite 安装包，仅显示版本限制说明，不展开或修改协议参数。" : ""
		});
	}
	return list;
}
var STATIC_HELP_CATALOG = buildStaticHelpCatalog();
function searchHelp(query, opts) {
	opts = opts || {};
	var edition = opts.edition === "lite" ? "lite" : "full";
	var q = trim(query);
	var catalog = opts.catalog || STATIC_HELP_CATALOG;
	var results = [];
	var tokens = q.toLowerCase().split(/\s+/).filter(function(t) { return !!t; });
	var compactQ = normalizeSearchText(q);
	for (var i = 0; i < catalog.length; i++) {
		var item = catalog[i];
		var score = 0;
		var fid = lower(item.fieldId || "");
		var titleL = lower(item.title + " " + (item.label || ""));
		var legacyL = lower((item.legacyLabel || "") + " " + (item.aliases || []).join(" "));
		var allText = lower([item.title, item.label, item.fieldId, item.pageTitle, item.groupTitle, item.legacyLabel, (item.aliases || []).join(" "), item.pageHash].join(" "));
		if (q) {
			if (fid && fid === q.toLowerCase()) score = 120;
			else if (fid && fid.indexOf(q.toLowerCase()) === 0) score = 95;
			else { var rowMatch = /^([a-z0-9_]+)_(\d+)$/i.exec(q); if (item.fieldId && rowMatch && fid.indexOf(lower(rowMatch[1])) === 0) score = 105; }
			if (score < 100) {
				for (var a = 0; a < (item.aliases || []).length; a++) {
					var al = lower(item.aliases[a]);
					if (al === q.toLowerCase()) score = Math.max(score, 100);
					else if (al.indexOf(q.toLowerCase()) === 0) score = Math.max(score, 72);
				}
			}
			if (titleL.indexOf(q.toLowerCase()) !== -1) score = Math.max(score, 75);
			if (legacyL.indexOf(q.toLowerCase()) !== -1) score = Math.max(score, 68);
			if (compactQ && normalizeSearchText(allText).indexOf(compactQ) !== -1) score = Math.max(score, 58);
			if (!score && tokens.length) {
				var allHit = true;
				for (var t = 0; t < tokens.length; t++) {
					if (allText.indexOf(tokens[t]) === -1 && normalizeSearchText(allText).indexOf(normalizeSearchText(tokens[t])) === -1) {
						allHit = false;
						break;
					}
				}
				if (allHit) score = 45;
			}
			if (!score) continue;
		} else if (i >= 12 && !item.featured) {
			continue;
		}
		var cap = item.protocolType && PROTOCOLS[item.protocolType] ? protocolCapability(item.protocolType, edition) : null;
		var restricted = !!(cap && !cap.available) || !!(item.fullOnly && !cap && edition === "lite");
		var limitationText = "";
		if (restricted) {
			if (cap) limitationText = cap.limitation;
			else limitationText = item.limitation || "该功能仅 Full 版本提供，当前 Lite 版本仅提示版本限制。";
		}
		var page = PAGE_BY_ID[item.pageId] || PAGE_BY_ID["plan-overview"];
		var targetFocus = item.focusId || "";
		if (restricted && page.id === "node-editor") targetFocus = "fss4-config-limitation";
		var href = "#" + page.hash;
		if (restricted) {
			href = "#" + page.hash + "?limitation=" + encodeURIComponent(item.protocolType || (item.fieldId || "full-only").replace(/[^a-z0-9]/gi, ""));
		}
		results.push({
			key: item.key,
			title: item.title,
			fieldId: item.fieldId || "",
			label: item.label || item.title,
			pageId: page.id,
			pageHash: "#" + page.hash,
			href: href,
			pageTitle: page.title,
			groupTitle: GROUP_BY_ID[page.group].title,
			legacyLabel: item.legacyLabel || "",
			legacyTab: item.legacyTab,
			condition: item.condition || "",
			crossPageId: item.crossPageId || "",
			focusId: targetFocus || item.fieldId || "",
			editorIssue: item.editorIssue || null,
			editorKey: item.editorKey || "",
			availability: restricted ? "restricted" : "available",
			limitation: limitationText,
			edition: edition,
			score: score,
			_order: i
		});
	}
	results.sort(function(a, b) { return (b.score - a.score) || (a._order - b._order); });
	return results.slice(0, opts.limit || 30);
}
var PAGE_UI = {
	"plan-overview": { showApply: false, poll: "status", actions: [
		{ label: "运行详情", hash: "status", primary: true }, { label: "首次配置", hash: "welcome" },
		{ label: "节点库", hash: "nodes" }, { label: "使用帮助", hash: "help" },
		{ label: "详细状态", action: "proc-status", id: "fss4-ov-proc-status" },
		{ label: "升级与兼容备份", action: "upgrade-open", id: "fss4-ov-upgrade-open" }
	] },
	"run-detail": { showApply: false, poll: "status", actions: [
		{ label: "详细状态", action: "proc-status", primary: true, id: "fss4-rd-proc-status" },
		{ label: "路径诊断", hash: "diag" }, { label: "检测设置", hash: "checks" },
		{ label: "方案总览", hash: "home" }, { label: "外部 IP 检测（仅观察浏览器访问）", external: "https://ip.skk.moe/" }
	] },
	"first-setup": { showApply: true, actions: [
		{ label: "手动添加节点", action: "add-node", primary: true, id: "fss4-welcome-add-node" },
		{ label: "分享链接 / YAML 导入", hash: "imports" }, { label: "订阅档案", hash: "profiles" },
		{ label: "恢复备份", hash: "backup" }, { label: "分流规则与出口", hash: "rules" }, { label: "方案总览", hash: "home" }
	] },
	"help": { showApply: false, actions: [
		{ label: "插件帮助（原弹窗）", action: "help-modal", primary: true, id: "fss4-help-pop-help" },
		{ label: "版本说明与提示", action: "version-hint", id: "fss4-help-version-hint" },
		{ label: "更新日志", external: "https://github.com/astralmagic/Fancyss-Horizon/blob/lts/Changelog.txt" },
		{ label: "返回软件中心", action: "softcenter", id: "fss4-help-softcenter" },
		{ label: "方案总览", hash: "home" }
	] },
	"shunt-rules": { showApply: true, actions: [
		{ label: "内置合集", hash: "library" }, { label: "定制规则", hash: "custom" },
		{ label: "分流状态", hash: "flow" }, { label: "IPv6 双栈", hash: "dual" },
		{ label: "延迟测试", hash: "speed" }, { label: "首次配置（切换使用方式）", hash: "welcome" }
	] },
	"shunt-presets": { showApply: false, actions: [
		{ label: "在规则与出口中引用", hash: "rules", primary: true }, { label: "定制规则", hash: "custom" }, { label: "分流状态", hash: "flow" }
	] },
	"shunt-custom": { showApply: false, actions: [
		{ label: "打开定制规则管理", action: "custom-presets", primary: true, id: "fss4-custom-open-manager" },
		{ label: "规则与出口", hash: "rules" }, { label: "内置合集", hash: "library" }
	] },
	"shunt-status": { showApply: false, poll: "shunt", actions: [
		{ label: "规则与出口", hash: "rules", primary: true }, { label: "路径诊断", hash: "diag" },
		{ label: "延迟测试", hash: "speed" }, { label: "运行详情", hash: "status" }
	] },
	"node-library": { showApply: false, actions: [
		{ label: "添加节点", action: "add-node", primary: true, id: "fss4-nodes-add-node" },
		{ label: "节点配置", hash: "config" }, { label: "节点二维码", action: "node-qrcode", id: "fss4-nodes-qrcode" },
		{ label: "订阅档案", hash: "profiles" }, { label: "导入与登录", hash: "imports" },
		{ label: "延迟测试", hash: "speed" }, { label: "显示与排序", hash: "prefs" }
	] },
	"node-editor": { showApply: true, actions: [
		{ label: "节点库", hash: "nodes" }, { label: "定位传输安全（#96 锚点）", action: "focus-xray-anchor", primary: true, id: "fss4-config-focus-xray" },
		{ label: "打开节点编辑层", action: "edit-node-overlay", id: "fss4-config-open-overlay" },
		{ label: "延迟测试", hash: "speed" }, { label: "首次配置", hash: "welcome" }
	] },
	"sub-profiles": { showApply: false, dataKey: "subscriptions", actions: [
		{ label: "打开订阅管理", action: "open-subscription", primary: true, id: "fss4-profiles-open-manager" },
		{ label: "订阅默认值", hash: "defaults" }, { label: "导入与登录", hash: "imports" },
		{ label: "订阅日志", action: "open-subscription-log", id: "fss4-profiles-sub-log" }, { label: "版本与规则更新", hash: "update" }
	] },
	"import-login": { showApply: false, actions: [
		{ label: "分享链接 / URI 导入", action: "subscription-tab-uri", primary: true, id: "fss4-import-uri" },
		{ label: "本地 YAML 导入", action: "subscription-tab-yaml", id: "fss4-import-yaml" },
		{ label: "打开订阅档案管理", action: "open-subscription", id: "fss4-import-open-manager" },
		{ label: "手动添加节点", action: "add-node", id: "fss4-import-add-node" },
		{ label: "订阅档案", hash: "profiles" }, { label: "备份恢复", hash: "backup" }
	] },
	"sub-defaults": { showApply: false, dataKey: "subscriptions", actions: [
		{ label: "订阅档案", hash: "profiles", primary: true }, { label: "导入与登录", hash: "imports" },
		{ label: "黑白名单", hash: "wan" }, { label: "打开订阅管理", action: "open-subscription", id: "fss4-defaults-open-manager" }
	] },
	"latency-test": { showApply: false, actions: [
		{ label: "延迟测试设置", action: "latency-settings", primary: true, id: "fss4-speed-open-settings" },
		{ label: "开始批量延迟测试", action: "latency-start", id: "fss4-speed-start-batch" },
		{ label: "停止批量测速", action: "latency-stop", id: "fss4-speed-stop-batch" },
		{ label: "节点库", hash: "nodes" }, { label: "检测设置", hash: "checks" }
	] },
	"node-display": { showApply: true, actions: [
		{ label: "节点库", hash: "nodes", primary: true }, { label: "延迟测试", hash: "speed" }, { label: "IPv6", hash: "dual" }
	] },
	"net-ingress": { showApply: false, dataKey: "acl-summary", actions: [
		{ label: "访问控制", hash: "acl", primary: true }, { label: "黑白名单", hash: "wan" },
		{ label: "DNS 方案", hash: "dns" }, { label: "IPv6", hash: "dual" }, { label: "WebRTC", hash: "rtc" }
	] },
	"acl": { showApply: true, dataKey: "acl", actions: [
		{ label: "定位匹配方式 ss_acl_match", action: "locate-acl-match", primary: true, id: "fss4-acl-locate-match" },
		{ label: "入口概览", hash: "devices" }, { label: "黑白名单", hash: "wan" }, { label: "IPv6 页", hash: "dual" }
	] },
	"wblist": { showApply: true, actions: [
		{ label: "访问控制", hash: "acl" }, { label: "DNS 方案", hash: "dns" }, { label: "路径诊断", hash: "diag" }
	] },
	"dns-plan": { showApply: true, actions: [
		{ label: "ChinaDNS", hash: "china" }, { label: "SmartDNS", hash: "smart" }, { label: "DNS 测试", hash: "dig" },
		{ label: "IPv6（含本页节点解析交叉入口）", hash: "dual" }, { label: "定位节点仅 IPv4", action: "locate-ipv4-only", id: "fss4-dns-locate-ipv4-only" }
	] },
	"chinadns": { showApply: true, actions: [
		{ label: "DNS 方案", hash: "dns", primary: true }, { label: "SmartDNS", hash: "smart" }, { label: "DNS 测试", hash: "dig" }
	] },
	"smartdns": { showApply: true, actions: [
		{ label: "DNS 方案", hash: "dns", primary: true }, { label: "ChinaDNS", hash: "china" }, { label: "DNS 测试", hash: "dig" }
	] },
	"ipv6": { showApply: true, actions: [
		{ label: "节点域名仅解析 IPv4（DNS 方案页）", action: "locate-ipv4-only", primary: true, id: "fss4-ipv6-cross-ipv4-only" },
		{ label: "ChinaDNS IPv6 过滤", action: "locate-chng-ipv6", id: "fss4-ipv6-cross-chng" },
		{ label: "WebRTC", hash: "rtc" }, { label: "DNS 方案", hash: "dns" }
	] },
	"webrtc": { showApply: true, actions: [
		{ label: "IPv6", hash: "dual" }, { label: "入口概览", hash: "devices" }, { label: "节点解析限制", action: "locate-ipv4-only" }
	] },
	"diag-path": { showApply: false, actions: [
		{ label: "运行详情", hash: "status" }, { label: "详细状态", action: "proc-status", primary: true, id: "fss4-diag-proc-status" },
		{ label: "DNS 测试", hash: "dig" }, { label: "检测设置", hash: "checks" },
		{ label: "故障转移", hash: "fail" }, { label: "外部 IP 检测", external: "https://ip.skk.moe/" }
	] },
	"failover": { showApply: true, actions: [
		{ label: "检测设置", hash: "checks" }, { label: "历史与日志", hash: "logs" }, { label: "延迟测试", hash: "speed" }
	] },
	"check-settings": { showApply: true, actions: [
		{ label: "延迟测试网址设置", action: "latency-settings", primary: true, id: "fss4-checks-latency-settings" },
		{ label: "故障转移", hash: "fail" }, { label: "性能与启动", hash: "core" }, { label: "运行详情", hash: "status" }
	] },
	"dns-test": { showApply: false, actions: [
		{ label: "DNS 方案", hash: "dns" }, { label: "下载 DIG 日志", action: "download-dig", id: "fss4-dig-download" },
		{ label: "下载解析日志", action: "download-resolv", id: "fss4-dig-download-resolv" },
		{ label: "历史与日志", hash: "logs" }
	] },
	"history-logs": { showApply: false, actions: [
		{ label: "插件日志", action: "log-plugin", id: "fss4-logs-view-plugin" },
		{ label: "订阅日志", action: "log-subscribe", id: "fss4-logs-view-sub" },
		{ label: "下载国外历史日志", action: "download-foreign", id: "fss4-logs-dl-foreign" },
		{ label: "下载国内历史日志", action: "download-china", id: "fss4-logs-dl-china" },
		{ label: "下载 DIG 日志", action: "download-dig", id: "fss4-logs-dl-dig" },
		{ label: "下载解析日志", action: "download-resolv", id: "fss4-logs-dl-resolv" },
		{ label: "DNS 测试", hash: "dig" }
	] },
	"txn-records": { showApply: false, actions: [
		{ label: "历史与日志（任务输出）", hash: "logs", primary: true }, { label: "备份与恢复（恢复点/文件）", hash: "backup" },
		{ label: "版本与规则", hash: "update" }, { label: "返回方案总览", hash: "home" }
	] },
	"versions-rules": { showApply: false, actions: [
		{ label: "检查并更新插件", action: "plugin-update", primary: true, id: "fss4-update-plugin" },
		{ label: "更新日志", external: "https://github.com/astralmagic/Fancyss-Horizon/blob/lts/Changelog.txt" },
		{ label: "版本说明与提示", action: "version-hint", id: "fss4-update-version-hint" },
		{ label: "备份与恢复", hash: "backup" }, { label: "记录与回退", hash: "main" }
	] },
	"backup-restore": { showApply: false, actions: [
		{ label: "记录与回退", hash: "main" }, { label: "版本与规则", hash: "update" }, { label: "首次配置", hash: "welcome" }
	] },
	"cron-reboot": { showApply: false, actions: [
		{ label: "性能与启动", hash: "core" }, { label: "记录与回退", hash: "main" }, { label: "版本与规则", hash: "update" }
	] },
	"perf-startup": { showApply: true, actions: [
		{ label: "定时重启", hash: "cron" }, { label: "检测设置", hash: "checks" }, { label: "故障转移", hash: "fail" }
	] }
};
for (var pui = 0; pui < PAGES.length; pui++) {
	var mergedUi = PAGE_UI[PAGES[pui].id] || {};
	PAGES[pui].showApply = mergedUi.showApply === true;
	PAGES[pui].poll = mergedUi.poll || null;
	PAGES[pui].dataKey = mergedUi.dataKey || null;
	PAGES[pui].actions = mergedUi.actions || [];
}
var CONDITION_TOKENS = {
	ss_on: "SS 协议", ssr_on: "SSR 协议", v2ray_on: "VMess 协议", xray_on: "Xray 协议", trojan_on: "Trojan 协议",
	hy2_on: "Hysteria2 协议", naive_on: "NaïveProxy 协议（Full 专属）", anytls_on: "AnyTLS 协议（Full 专属）", tuic_on: "TUIC 协议（Full 专属）",
	v_json_on: "VMess 使用 JSON 配置", v_json_off: "VMess 未使用 JSON 配置", x_json_on: "Xray 使用 JSON 配置", x_json_off: "Xray 未使用 JSON 配置",
	v_tls_on: "VMess 传输安全为 TLS", x_tls_on: "Xray 传输安全为 TLS", x_real_on: "Xray 传输安全为 Reality",
	v_net_tcp: "VMess 传输协议为 TCP", x_net_tcp: "Xray 传输协议为 TCP", x_xhttp_on: "Xray 传输协议为 XHTTP", x_grpc_on: "Xray 传输协议为 gRPC",
	chain_proxy_on: "节点支持链式前置代理", hy2_obfs_on: "HY2 混淆已开启"
};
function describeConditionAttrs(row, getAttr) {
	var parts = [];
	var showAll = getAttr(row, "data-show");
	var showAny = getAttr(row, "data-show-any");
	var i, m, tokens;
	if (showAll) {
		tokens = showAll.split(/\s+/);
		for (i = 0; i < tokens.length; i++) if (CONDITION_TOKENS[tokens[i]]) parts.push(CONDITION_TOKENS[tokens[i]]);
	}
	if (showAny) {
		tokens = showAny.split(/\s+/);
		var names = [];
		for (i = 0; i < tokens.length; i++) if (CONDITION_TOKENS[tokens[i]]) names.push(CONDITION_TOKENS[tokens[i]]);
		if (names.length) parts.push("满足任一：" + names.join(" / "));
	}
	return parts.join("；");
}
function isPlainHeaderRow(row) {
	if (!row) return false;
	var tag = String(row.tagName || "").toUpperCase();
	if (tag !== "TR") return false;
	if (row.getElementsByTagName("input").length || row.getElementsByTagName("select").length ||
		row.getElementsByTagName("textarea").length || row.getElementsByTagName("button").length ||
		row.getElementsByTagName("a").length) {
		return false;
	}
	return true;
}
function rowInfo(row, getAttr) {
	var ids = [];
	if (row.id) ids.push(row.id);
	var withId = row.querySelectorAll("[id]");
	for (var i = 0; i < withId.length; i++) {
		var id = getAttr(withId[i], "id");
		if (id) ids.push(id);
	}
	var handlers = [];
	var withClick = row.querySelectorAll("[onclick]");
	for (var j = 0; j < withClick.length; j++) handlers.push(getAttr(withClick[j], "onclick") || "");
	var cls = getAttr(row, "class") || row.className || "";
	return { ids: ids, handlers: handlers.join(" "), cls: String(cls), text: row.textContent || "" };
}
function infoHas(info, id) {
	for (var i = 0; i < info.ids.length; i++) if (info.ids[i] === id) return true;
	return false;
}
function infoPrefix(info, prefix) {
	for (var i = 0; i < info.ids.length; i++) if (info.ids[i].indexOf(prefix) === 0) return true;
	return false;
}
function classifyLegacyRow(tableId, row, getAttr) {
	var info = rowInfo(row, getAttr);
	if (isPlainHeaderRow(row)) return null;
	if (tableId === "table_basic") {
		if (infoHas(info, "ss_basic_mode")) return "first-setup";
		if (row.id === "xray_binary_update_tr" || info.handlers.indexOf("xray_binary_update(") !== -1) return null;
		return "node-editor";
	}
	if (tableId === "table_failover") {
		if (infoHas(info, "ss_basic_interval") || infoHas(info, "ss_failover_s5")) return "check-settings";
		if (row.id === "failover_settings_3" || infoHas(info, "look_logf")) return "history-logs";
		return "failover";
	}
	if (tableId === "table_dns") {
		if (infoHas(info, "ss_dns_test") || infoHas(info, "ss_dig_test") || infoHas(info, "ss_dnsmasq_restart") || infoHas(info, "ss_basic_dig_opt")) return "dns-test";
		if (info.cls.indexOf("chng") !== -1 || infoPrefix(info, "ss_basic_chng")) return "chinadns";
		if (info.cls.indexOf("smrt") !== -1 || infoHas(info, "ss_basic_smrt") || infoHas(info, "smartdns_chn_chips") || infoHas(info, "smartdns_gfw_chips") || infoPrefix(info, "ss_smrt") || infoPrefix(info, "ss_smartdns")) return "smartdns";
		return "dns-plan";
	}
	if (tableId === "table_wblist") return "wblist";
	if (tableId === "table_shunt") return "shunt-rules";
	if (tableId === "table_rules") return "versions-rules";
	if (tableId === "table_subscribe") {
		if (row.id === "subscription_manager_row" || infoHas(info, "subscription_manager_row")) return "sub-profiles";
		return "sub-defaults";
	}
	if (tableId === "table_addons") {
		if (infoHas(info, "ss_file") || info.handlers.indexOf("upload_ss_backup(") !== -1 || info.handlers.indexOf("download_route_file(1)") !== -1 ||
			info.handlers.indexOf("download_route_file(12") !== -1 || info.handlers.indexOf("download_route_file(2)") !== -1 ||
			info.handlers.indexOf("remove_SS_node(") !== -1) return "backup-restore";
		if (infoHas(info, "ss_reboot_check") || infoHas(info, "ss_basic_custom") || infoHas(info, "ss_basic_time_hour") || info.handlers.indexOf("set_cron(") !== -1) return "cron-reboot";
		if (infoHas(info, "ss_basic_row") || infoHas(info, "ss_basic_qrcode") || infoHas(info, "ss_basic_dragable") || infoHas(info, "ss_basic_node_cards") ||
			infoHas(info, "ss_basic_tablet") || infoHas(info, "ss_basic_noserver")) return "node-display";
		if (infoHas(info, "ss_basic_proxy_ipv6") || infoHas(info, "ss_basic_proxy_ipv6_outbound") || infoHas(info, "ss_basic_proxy_ipv6_node") ||
			infoHas(info, "ss_basic_proxy_ipv6_priority")) return "ipv6";
		if (infoHas(info, "ss_basic_node_ipv4_only") || infoHas(info, "ss_basic_proxy_newb")) return "dns-plan";
		if (infoPrefix(info, "ss_basic_block_webrtc")) return "webrtc";
		if (infoHas(info, "ss_basic_status_mode")) return "check-settings";
		if (infoHas(info, "ss_basic_mcore") || infoHas(info, "ss_basic_tfo") || infoHas(info, "ss_basic_shunt_hot_reload") || infoHas(info, "ss_basic_xray_node_hot_switch") ||
			infoHas(info, "ss_basic_nonetcheck") || infoHas(info, "ss_basic_nochnipcheck") ||
			infoHas(info, "ss_basic_nofrnipcheck") || infoHas(info, "ss_basic_noruncheck")) return "perf-startup";
		return "perf-startup";
	}
	return null;
}
function getDefaultDocument() { return typeof document !== "undefined" ? document : null; }
function createController(env) {
	env = env || {};
	var win = env.window || (typeof window !== "undefined" ? window : {});
	var doc = env.document || win.document || getDefaultDocument();
	var loc = env.location || win.location || { hash: "", search: "", pathname: "/Module_shadowsocks.asp" };
	var hist = env.history || win.history || null;
	var setT = env.setTimeout || function(fn, ms) { return win.setTimeout(fn, ms); };
	var clearT = env.clearTimeout || function(id) { return win.clearTimeout(id); };
	var getAttr = function(node, name) { return node && node.getAttribute ? node.getAttribute(name) : null; };
	var state = {
		started: false,
		currentPageId: null, currentHash: "", currentParams: {}, currentGroupId: null,
		lastGroupPage: {}, trail: [], trailIndex: -1,
		pageState: {}, timers: {}, timerMeta: {}, inflight: {}, loadGen: 0,
		aclLoadedOnce: false, aclLoading: false,
		subLoading: false, profilesCache: null, subLoadedAt: 0, subLastError: "",
		shuntStatsCache: null, shuntStatsAt: 0, statusLastText: "", statusLastAt: 0,
		helpQuery: "", helpResults: [], nodeFilter: { q: "", kind: "all" }, subAdvExpanded: false,
		pendingFocus: null, focusToken: 0, lastLocate: null, lastFocusedId: "",
		dialogTriggerStack: [], openingDialogDepth: 0, closingDialogGuard: false,
		openLayerIds: {}, wrappedHooks: [], externalDialogs: [],
		modalOpen: false, modalReturnFocus: null, modalKind: "",
		upgradeAutoShown: false, upgradeModalState: "closed",
		actionLog: [], referenceNoticeDismissed: false, migrationBannerDismissed: false,
		lastModeValue: ""
	};
	function logAction(type, detail) {
		state.actionLog.push({ type: type, pageId: state.currentPageId, detail: detail || "", writes: 0, time: Date.now() });
		if (state.actionLog.length > 400) state.actionLog.shift();
	}
	function dbSs() { return win.db_ss || {}; }
	function dbFss() { return win.db_fss || {}; }
	function byId(id) { return doc && doc.getElementById ? doc.getElementById(id) : null; }
	function create(tag, attrs, html) {
		var node = doc.createElement(tag);
		if (attrs) {
			for (var k in attrs) {
				if (!Object.prototype.hasOwnProperty.call(attrs, k) || attrs[k] === null || attrs[k] === undefined) continue;
				if (k === "text") node.textContent = String(attrs[k]);
				else node.setAttribute(k, String(attrs[k]));
			}
		}
		if (html !== undefined) node.innerHTML = html;
		return node;
	}
	function setVisible(node, visible) {
		if (!node) return;
		node.hidden = !visible;
		node.style.display = visible ? "block" : "none";
		if (visible) node.removeAttribute("hidden");
		else node.setAttribute("hidden", "hidden");
	}
	function isVisible(node) {
		if (!node) return false;
		if (node.nodeType === 3) node = node.parentNode;
		var cur = node;
		while (cur && cur.nodeType !== 9) {
			if (cur.hidden) return false;
			var st = cur.style || {};
			if (st.display === "none" || st.visibility === "hidden") return false;
			if (win.getComputedStyle && cur.nodeType === 1) {
				try {
					var cs = win.getComputedStyle(cur);
					if (cs && (cs.display === "none" || cs.visibility === "hidden")) return false;
				} catch (e) {}
			}
			cur = cur.parentNode;
		}
		return true;
	}
	function closestWithin(node, predicate, boundary) {
		var cur = node;
		if (cur && cur.nodeType === 3) cur = cur.parentNode;
		while (cur) {
			if (predicate(cur)) return cur;
			if (boundary && cur === boundary) break;
			cur = cur.parentNode;
		}
		return null;
	}
	function closestAttr(node, attrName, boundary) {
		return closestWithin(node, function(el) {
			return el.nodeType === 1 && getAttr(el, attrName) !== null;
		}, boundary);
	}
	function closestPageEl(node) {
		return closestWithin(node, function(el) {
			return el.nodeType === 1 && getAttr(el, "data-fss4-page") !== null;
		}, null);
	}
	function focusNode(node, preventScroll) {
		if (!node || typeof node.focus !== "function") return false;
		try { node.focus({ preventScroll: preventScroll !== false }); } catch (e) {
			try { node.focus(); } catch (e2) { return false; }
		}
		state.lastFocusedId = node.id || (getAttr(node, "id") || "");
		return true;
	}
	function scrollToPos(x, y) {
		if (typeof win.scrollTo === "function") {
			try { win.scrollTo(x, y); } catch (e) { try { win.scrollTo({ left: x, top: y }); } catch (e2) {} }
		}
		if (doc.documentElement) doc.documentElement.scrollTop = y;
		if (doc.body) doc.body.scrollTop = y;
	}
	function getScroll() {
		return {
			x: typeof win.scrollX === "number" ? win.scrollX : 0,
			y: typeof win.scrollY === "number" ? win.scrollY : (doc.documentElement ? doc.documentElement.scrollTop || 0 : 0)
		};
	}
	function scrollElementIntoView(node) {
		if (!node || typeof node.scrollIntoView !== "function") return;
		try { node.scrollIntoView({ block: "center", behavior: "auto" }); } catch (e) { try { node.scrollIntoView(false); } catch (e2) {} }
	}
	function modeValue() {
		var el = byId("ss_basic_mode");
		if (el && el.value !== undefined && el.value !== null && String(el.value) !== "") return String(el.value);
		return String(dbSs().ss_basic_mode || "");
	}
	function isMode7() { return modeValue() === "7"; }
	function serviceEnabled() {
		var cb = byId("ss_basic_enable");
		if (cb && typeof cb.checked === "boolean") return !!cb.checked;
		return String(dbSs().ss_basic_enable || "") === "1";
	}
	function editionInfo() {
		var pkgType = String(win.PKG_TYPE || "full").toLowerCase() === "lite" ? "lite" : "full";
		var arch = String(win.PKG_ARCH || "hnd");
		return { edition: pkgType, pkgType: pkgType, arch: arch, packageKey: arch + "_" + pkgType };
	}
	function isDocumentVisible() {
		if (!doc) return false;
		if (typeof doc.hidden === "boolean" && doc.hidden) return false;
		if (typeof doc.visibilityState === "string" && doc.visibilityState !== "visible") return false;
		if (typeof doc.visible === "boolean" && !doc.visible) return false;
		return true;
	}
	function isPageActive(pageId) { return state.started && isDocumentVisible() && state.currentPageId === pageId && isPageVisible(pageId); }
	function isPageVisible(pageId) {
		var el = byId("fss4-page-" + pageId);
		return !!(el && isVisible(el));
	}
	function dnsPlanValue() {
		var el = byId("ss_basic_dns_plan");
		if (el && el.value !== undefined && el.value !== null && String(el.value) !== "") return String(el.value);
		return String(dbSs().ss_basic_dns_plan || "1");
	}
	function dnsPlanLabel(plan) {
		return { "1": "ChinaDNS-NG（方案 1）", "2": "SmartDNS（方案 2）", "3": "其它 DNS 方案（方案 3）" }[String(plan || "")] || ("DNS 方案 " + String(plan || "未知"));
	}
	function isNodeShuntCapable(nodeId, conf) {
		var c = conf || (nodeId && win.confs ? win.confs[nodeId] : null);
		if (!c || c.type === undefined || c.type === null || c.type === "") return false;
		return protocolCapability(String(c.type), editionInfo().edition, c).shunt;
	}
	function nodeCountInfo() {
		var ids = [];
		if (Array.isArray(win.ss_nodes) && win.ss_nodes.length) ids = win.ss_nodes.slice();
		else {
			var ss = dbSs();
			for (var k in ss) if (Object.prototype.hasOwnProperty.call(ss, k) && k.indexOf("ssconf_basic_name_") === 0) ids.push(k.slice("ssconf_basic_name_".length));
			if (dbFss().fss_node_order) ids = String(dbFss().fss_node_order).split(",").filter(function(x) { return trim(x) !== ""; });
		}
		var compatible = 0;
		for (var i = 0; i < ids.length; i++) {
			if (isNodeShuntCapable(ids[i])) compatible++;
		}
		return { total: ids.length, ids: ids, shuntCompatible: compatible };
	}
	function safeGlobal(name, args) {
		if (typeof win[name] === "function") {
			try { return win[name].apply(win, args || []); } catch (e) {
				logAction("global-error", name + ":" + String((e && e.stack) || (e && e.message) || "").slice(0, 360));
			}
		}
		return undefined;
	}
	function ajaxImpl() {
		if (env.ajax) return env.ajax;
		if (win.$ && typeof win.$.ajax === "function") return function(opts) { return win.$.ajax(opts); };
		if (win.jQuery && typeof win.jQuery.ajax === "function") return function(opts) { return win.jQuery.ajax(opts); };
		return null;
	}
	function clearManagedTimer(key) {
		if (state.timers[key]) {
			clearT(state.timers[key]);
			delete state.timers[key];
			delete state.timerMeta[key];
		}
	}
	function setManagedTimer(key, pageId, fn, delay) {
		clearManagedTimer(key);
		if (!isDocumentVisible()) return;
		state.timerMeta[key] = { pageId: pageId };
		state.timers[key] = setT(function() {
			delete state.timers[key];
			delete state.timerMeta[key];
			if (!isDocumentVisible()) return;
			fn();
		}, delay);
	}
	function clearAllManagedTimers() {
		for (var k in state.timers) if (Object.prototype.hasOwnProperty.call(state.timers, k)) clearT(state.timers[k]);
		state.timers = {};
		state.timerMeta = {};
	}
	function trackInflight(key, xhr, pageId, gen) {
		if (!xhr) return;
		state.inflight[key] = { xhr: xhr, pageId: pageId, gen: gen };
	}
	function untrackInflight(key) { delete state.inflight[key]; }
	function abortPageLoads() {
		for (var k in state.inflight) {
			if (!Object.prototype.hasOwnProperty.call(state.inflight, k)) continue;
			var item = state.inflight[k];
			if (item.xhr && typeof item.xhr.abort === "function") {
				try { item.xhr.abort(); } catch (e) {}
			}
		}
		state.inflight = {};
	}
	function readGet(key, url, dataType, onDone, opts) {
		opts = opts || {};
		if (!isDocumentVisible()) return null;
		var gen = state.loadGen;
		var pageId = state.currentPageId;
		if (state.inflight[key] && !opts.allowParallel) return state.inflight[key].xhr;
		var ajax = ajaxImpl();
		if (!ajax) {
			if (onDone) onDone(null, { offlineStub: true });
			return null;
		}
		var finished = false;
		var finish = function(ok, payload) {
			if (finished) return;
			finished = true;
			untrackInflight(key);
			if (!isDocumentVisible() || gen !== state.loadGen || pageId !== state.currentPageId) return;
			if (onDone) onDone(ok, payload);
		};
		var xhr = ajax({
			type: "GET", url: url, dataType: dataType || "json", cache: false, timeout: opts.timeout || 15000,
			success: function(data) { finish(true, data); },
			error: function(xhrObj, status) { finish(false, { status: status || (xhrObj && xhrObj.statusText) || "error" }); }
		});
		trackInflight(key, xhr, pageId, gen);
		return xhr;
	}
	function collectPageFilters(pageId) {
		var pageEl = byId("fss4-page-" + pageId);
		var out = {};
		if (!pageEl || !pageEl.querySelectorAll) return out;
		var nodes = pageEl.querySelectorAll("[data-fss4-filter]");
		for (var i = 0; i < nodes.length; i++) {
			var id = getAttr(nodes[i], "id");
			if (id) out[id] = { value: nodes[i].value, checked: nodes[i].checked };
		}
		return out;
	}
	function capturePageState(pageId) {
		if (!pageId) return;
		var active = doc.activeElement || null;
		var focusId = active && active.id ? active.id : "";
		var sc = getScroll();
		var entry = state.pageState[pageId] || {};
		entry.scrollX = sc.x;
		entry.scrollY = sc.y;
		entry.focusId = focusId || "";
		entry.focusKey = active ? (getAttr(active, "data-fss4-focus-key") || "") : "";
		entry.helpKey = active ? (getAttr(active, "data-fss4-help-key") || "") : "";
		entry.filters = collectPageFilters(pageId);
		state.pageState[pageId] = entry;
		logAction("state-captured", pageId + ":scroll=" + entry.scrollY);
	}
	function primaryNavHtml() {
		var html = "";
		for (var i = 0; i < GROUPS.length; i++) {
			var g = GROUPS[i];
			var defaultPage = PAGE_BY_ID[g.defaultPage];
			html += '<a class="fss4-primary-btn" id="fss4-nav-group-' + escapeHtml(g.id) + '" href="#' + escapeHtml(defaultPage.hash) +
				'" data-fss4-group="' + escapeHtml(g.id) + '" aria-current="false">' + escapeHtml(g.title) + '</a>';
		}
		return html;
	}
	function actionHtml(page, a) {
		var cls = "fss4-btn" + (a.primary ? " fss4-btn-primary" : "");
		var idAttr = a.id ? ' id="' + escapeHtml(a.id) + '"' : "";
		if (a.hash) return '<a' + idAttr + ' class="' + cls + '" href="#' + escapeHtml(a.hash) + '" data-fss4-hash="' + escapeHtml(a.hash) + '">' + escapeHtml(a.label) + '</a>';
		if (a.external) return '<a' + idAttr + ' class="' + cls + '" href="' + escapeHtml(a.external) + '" target="_blank" rel="noopener noreferrer">' + escapeHtml(a.label) + '</a>';
		return '<button' + idAttr + ' type="button" class="' + cls + '" data-fss4-action="' + escapeHtml(a.action) + '">' + escapeHtml(a.label) + '</button>';
	}
	function buildHelpDirectoryHtml() {
		var html = '<div class="fss4-page-card"><h3>十个旧标签 → 新页面去向</h3><p class="fss4-page-desc">旧链接与旧哈希统一经下表映射；旧字段名可通过上方检索定位到具体控件。</p><div class="fss4-table-wrap"><table class="fss4-data-table"><thead><tr><th>旧标签（旧哈希）</th><th>主去向</th><th>拆分说明与细分链接</th></tr></thead><tbody>';
		for (var i = 0; i < LEGACY_TABS.length; i++) {
			var lt = LEGACY_TABS[i];
			var target = PAGE_BY_ID[lt.pageId];
			html += '<tr><td>' + escapeHtml(lt.label) + ' <code>#tab=' + lt.index + '</code></td><td><a class="fss4-sub-link" href="#' + escapeHtml(target.hash) + '" data-fss4-legacy-tab="' + lt.index + '">' + escapeHtml(GROUP_BY_ID[target.group].title + " → " + target.title) + '</a></td><td>' + escapeHtml(lt.splitNote) + '<br>';
			for (var j = 0; j < lt.extraPages.length; j++) {
				var ep = PAGE_BY_ID[lt.extraPages[j]];
				if (ep) html += ' <a class="fss4-sub-link" href="#' + escapeHtml(ep.hash) + '" data-fss4-hash="' + ep.hash + '">' + escapeHtml(ep.title) + '</a>';
			}
			html += '</td></tr>';
		}
		html += '</tbody></table></div></div><div class="fss4-page-card"><h3>33 个二级页面直达目录</h3>';
		for (var g = 0; g < GROUPS.length; g++) {
			html += '<p><strong>' + escapeHtml(GROUPS[g].title) + '</strong>：';
			for (var p = 0; p < PAGES.length; p++) {
				if (PAGES[p].group !== GROUPS[g].id) continue;
				html += ' <a class="fss4-sub-link" href="#' + escapeHtml(PAGES[p].hash) + '" data-fss4-hash="' + escapeHtml(PAGES[p].hash) + '">' + escapeHtml(PAGES[p].title) + '</a>';
			}
			html += '</p>';
		}
		return html + '</div>';
	}
	function pageStaticExtraHtml(page) {
		if (page.id === "help") {
			return '<div class="fss4-help-bar"><label for="fss4-help-search" class="fss4-tag">旧名 / 字段检索</label>' +
				'<input type="text" id="fss4-help-search" data-fss4-filter="1" autocomplete="off" placeholder="输入旧菜单名、原字段名或协议（如 ss_acl_match、AnyTLS、附加功能）" />' +
				'<button type="button" class="fss4-btn fss4-btn-primary" id="fss4-help-search-btn" data-fss4-action="help-search">检索</button>' +
				'<button type="button" class="fss4-btn" id="fss4-help-clear-btn" data-fss4-action="help-clear">清空</button></div>' +
				'<div class="fss4-page-desc">回车可直接定位首个结果；Lite 下检索 Full 专属协议仅展示版本限制说明，不修改版本或配置。</div>' +
				'<div class="fss4-notice fss4-notice-warn" id="fss4-help-limitation" tabindex="-1" style="display:none" role="status"></div>' +
				'<div id="fss4-help-results"></div><div id="fss4-help-directory">' + buildHelpDirectoryHtml() + '</div>';
		}
		if (page.id === "node-library") {
			return '<div class="fss4-help-bar"><label for="fss4-node-filter" class="fss4-tag">临时筛选</label>' +
				'<input type="text" id="fss4-node-filter" data-fss4-filter="1" autocomplete="off" placeholder="按名称、地址或协议筛选（不保存、不改用途）" />' +
				'<select id="fss4-node-filter-kind" data-fss4-filter="1" aria-label="节点筛选范围"><option value="all">全部节点</option><option value="compatible">分流兼容</option><option value="single-only">仅单节点（非分流）</option></select>' +
				'<button type="button" class="fss4-btn" id="fss4-node-filter-clear" data-fss4-action="clear-node-filter">清除筛选</button>' +
				'<span id="fss4-node-filter-status" aria-live="polite"></span></div>';
		}
		if (page.id === "node-editor") {
			return '<div class="fss4-notice" id="fss4-xray-security-anchor" tabindex="-1"><strong>Xray 传输安全 · #96 统一编辑器锚点</strong><br />' +
				'原帐号设置的 <code>ss_basic_xray_network_security</code> 与原节点管理的 <code>ss_node_table_xray_network_security</code> 均定位到本页（#config / #96）。' +
				'显示条件：VMess/VLESS 协议且“使用json配置”关闭；条件不满足时只在此说明触发条件，不替你切换协议或节点。</div>' +
				'<div class="fss4-notice fss4-notice-warn" id="fss4-config-limitation" tabindex="-1" style="display:none" role="status"></div>';
		}
		if (page.id === "sub-defaults") {
			return '<div class="fss4-actions"><button type="button" class="fss4-btn" id="fss4-sub-adv-toggle" data-fss4-action="toggle-sub-advanced" aria-expanded="false">展开旧版订阅高级设置</button><span class="fss4-page-desc">展开仅显示原有输入项，不改动任何值。</span></div>';
		}
		return "";
	}
	function buildShell() {
		if (doc.body && doc.body.classList) doc.body.classList.add("fss4-nav-on");
		var rootEl = byId("fss4-root");
		if (rootEl && rootEl.parentNode) rootEl.parentNode.removeChild(rootEl);
		rootEl = create("div", { id: "fss4-root", class: "fss4-nav-shell" });
		var anchor = byId("tablets");
		if (anchor && anchor.parentNode) {
			if (anchor.nextSibling) anchor.parentNode.insertBefore(rootEl, anchor.nextSibling);
			else anchor.parentNode.appendChild(rootEl);
		} else if (byId("FormTitle") && byId("FormTitle").parentNode) {
			byId("FormTitle").parentNode.appendChild(rootEl);
		} else {
			doc.body.appendChild(rootEl);
		}
		if (anchor) {
			anchor.style.display = "none";
			anchor.setAttribute("aria-hidden", "true");
		}
		var tabsWrap = create("div", { class: "fss4-primary-nav", role: "navigation", "aria-label": "一级导航" }, primaryNavHtml());
		rootEl.appendChild(tabsWrap);
		var histBar = create("div", { class: "fss4-history-bar" },
			'<button type="button" class="fss4-btn" id="fss4-btn-back" data-fss4-action="back">返回</button>' +
			'<button type="button" class="fss4-btn" id="fss4-btn-forward" data-fss4-action="forward">前进</button>' +
			'<span class="fss4-crumb" id="fss4-breadcrumb" aria-live="polite"></span>' +
			'<a class="fss4-sub-link" href="#help" data-fss4-hash="help">使用帮助 / 找回功能</a>');
		rootEl.appendChild(histBar);
		rootEl.appendChild(create("div", { class: "fss4-subnav", id: "fss4-subnav", role: "navigation", "aria-label": "二级导航" }));
		var pagesWrap = create("div", { class: "fss4-pages", id: "fss4-pages" });
		rootEl.appendChild(pagesWrap);
		for (var i = 0; i < PAGES.length; i++) {
			var pg = PAGES[i];
			var ui = PAGE_UI[pg.id] || { actions: [] };
			var actionLinks = "";
			for (var a = 0; a < ui.actions.length; a++) actionLinks += actionHtml(pg, ui.actions[a]);
			var section = create("section", {
				id: "fss4-page-" + pg.id, class: "fss4-page", "data-fss4-page": pg.id,
				"aria-labelledby": "fss4-title-" + pg.id, hidden: "hidden", style: "display:none"
			},
				'<div class="fss4-page-card">' +
					'<div class="fss4-page-head">' +
						'<div class="fss4-page-meta"><span class="fss4-tag">' + escapeHtml(GROUP_BY_ID[pg.group].title) + '</span>' +
						'<span>主责 Issue #' + pg.issue + '</span><span class="fss4-tag fss4-tag-muted" id="fss4-mode-tag-' + pg.id + '"></span></div>' +
						'<h2 class="fss4-page-title" id="fss4-title-' + pg.id + '" tabindex="-1">' + escapeHtml(pg.title) + '</h2>' +
						'<p class="fss4-page-desc">' + escapeHtml(pg.desc) + '</p>' +
					'</div>' +
					'<div class="fss4-notice fss4-notice-warn" id="fss4-page-notice-' + pg.id + '" style="display:none" role="status"></div>' +
					'<div class="fss4-actions">' + actionLinks + '</div>' +
					'<div class="fss4-notice" id="fss4-condition-' + pg.id + '" tabindex="-1" style="display:none" role="status"></div>' +
					pageStaticExtraHtml(pg) +
					'<div class="fss4-summary-slot" id="fss4-summary-' + pg.id + '"></div>' +
					'<div class="fss4-legacy-slot" id="fss4-legacy-' + pg.id + '"></div>' +
				'</div>');
			pagesWrap.appendChild(section);
		}
		rootEl.appendChild(create("div", { id: "fss4-apply-dock" }));
		state.rootEl = rootEl;
		var applyBtn = byId("apply_button");
		if (applyBtn) byId("fss4-apply-dock").appendChild(applyBtn);
		var modalMask = byId("fss4-modal-mask");
		if (modalMask && modalMask.parentNode) modalMask.parentNode.removeChild(modalMask);
		modalMask = create("div", { id: "fss4-modal-mask", class: "fss4-modal-mask", style: "display:none", hidden: "hidden" },
			'<div class="fss4-modal" role="dialog" aria-modal="true" aria-labelledby="fss4-modal-title">' +
				'<div class="fss4-modal-title" id="fss4-modal-title">提示</div>' +
				'<div class="fss4-modal-body" id="fss4-modal-body"></div>' +
				'<div class="fss4-modal-actions">' +
					'<button type="button" class="fss4-btn fss4-btn-primary" id="fss4-modal-download">下载旧版兼容备份</button>' +
					'<button type="button" class="fss4-btn" id="fss4-modal-later">稍后处理</button>' +
					'<button type="button" class="fss4-btn" id="fss4-modal-back">返回</button>' +
				'</div>' +
			'</div>');
		(doc.body || doc.documentElement).appendChild(modalMask);
	}
	function legacyTableHost(pageId) {
		var legacySlot = byId("fss4-legacy-" + pageId);
		if (!legacySlot) return null;
		var tableId = "fss4-legacy-table-" + pageId;
		var table = byId(tableId);
		if (!table) {
			table = create("table", { id: tableId, class: "FormTable fss4-legacy-table", width: "100%", border: "1", cellpadding: "4", cellspacing: "0" });
			legacySlot.appendChild(table);
		}
		return table;
	}
	function moveBlockToPage(blockId, pageId, prepend) {
		var node = byId(blockId);
		var slot = byId("fss4-legacy-" + pageId);
		if (!node || !slot) return false;
		if (prepend && slot.firstChild) slot.insertBefore(node, slot.firstChild);
		else slot.appendChild(node);
		return true;
	}
	function relocateLegacyContent() {
		var tableIds = ["table_basic", "table_failover", "table_dns", "table_wblist", "table_shunt", "table_rules", "table_subscribe", "table_addons"];
		var movedRows = 0, parkedHeaderRows = 0;
		for (var t = 0; t < tableIds.length; t++) {
			var tableId = tableIds[t];
			var table = byId(tableId);
			if (!table) continue;
			var rows = table.getElementsByTagName("tr");
			var snapshot = [];
			for (var r = 0; r < rows.length; r++) snapshot.push(rows[r]);
			for (var i = 0; i < snapshot.length; i++) {
				var row = snapshot[i];
				if (closestPageEl(row)) continue;
				var targetPageId = classifyLegacyRow(tableId, row, getAttr);
				if (!targetPageId) { parkedHeaderRows++; continue; }
				var host = legacyTableHost(targetPageId);
				if (host) { host.appendChild(row); movedRows++; }
			}
		}
		var nodeListHost = byId("fss4-legacy-node-library");
		if (nodeListHost) {
			var existingNodeTables = doc.querySelectorAll(".nodeTable");
			for (var nt = 0; nt < existingNodeTables.length; nt++) nodeListHost.appendChild(existingNodeTables[nt]);
			if (byId("ss_list_table")) nodeListHost.appendChild(byId("ss_list_table"));
		} else {
			moveBlockToPage("ss_list_table", "node-library", false);
		}
		moveBlockToPage("ss_acl_table", "acl", false);
		moveBlockToPage("ACL_note", "acl", false);
		moveBlockToPage("log_switch_panel", "history-logs", true);
		moveBlockToPage("log_content", "history-logs", false);
		var independentRows = ["interval_settings", "failover_settings_2", "failover_settings_3"];
		for (var ir = 0; ir < independentRows.length; ir++) {
			var rowEl = byId(independentRows[ir]);
			if (rowEl) { rowEl.style.display = ""; rowEl.hidden = false; rowEl.removeAttribute("hidden"); }
		}
		for (var idx in LEGACY_BY_INDEX) {
			if (!Object.prototype.hasOwnProperty.call(LEGACY_BY_INDEX, idx)) continue;
			var oldPanel = byId("tablet_" + idx);
			if (oldPanel) {
				oldPanel.style.display = "none";
				oldPanel.setAttribute("hidden", "hidden");
				oldPanel.setAttribute("data-fss4-parked", "1");
			}
		}
		state.relocationStats = { movedRows: movedRows, parkedHeaderRows: parkedHeaderRows };
		logAction("legacy-relocated", "movedRows=" + movedRows);
	}
	function buildHelpCatalog() {
		var catalog = [];
		var seen = {};
		for (var i = 0; i < STATIC_HELP_CATALOG.length; i++) {
			catalog.push(STATIC_HELP_CATALOG[i]);
			seen[STATIC_HELP_CATALOG[i].fieldId] = true;
		}
		var all = doc.querySelectorAll("[id]");
		for (var j = 0; j < all.length; j++) {
			var node = all[j];
			var id = getAttr(node, "id") || "";
			if (!/^(?:ss_basic_|ssconf_basic_|ss_acl_|ss_failover_|ss_wan_)/.test(id) || seen[id]) continue;
			var pageId = "";
			var pageContainer = closestPageEl(node);
			if (pageContainer) pageId = getAttr(pageContainer, "data-fss4-page");
			var anc = node, inAddOverlay = false, inLatencyOverlay = false, inDnsOverlay = false;
			while (anc && anc.nodeType !== 9) {
				var aid = getAttr(anc, "id");
				if (aid === "add_fancyss_node") inAddOverlay = true;
				if (aid === "latency_test_settings") inLatencyOverlay = true;
				if (aid === "dns_status_div") inDnsOverlay = true;
				anc = anc.parentNode;
			}
			if (inAddOverlay) pageId = "node-editor";
			else if (inLatencyOverlay) pageId = "latency-test";
			else if (inDnsOverlay) pageId = "dns-test";
			if (!pageId || !PAGE_BY_ID[pageId]) continue;
			seen[id] = true;
			var row = closestWithin(node, function(el) { return String(el.tagName || "").toUpperCase() === "TR"; }, null);
			var label = id;
			if (row && row.getElementsByTagName) {
				var ths = row.getElementsByTagName("th");
				if (ths.length) label = String(ths[0].textContent || "").replace(/\[说明\]/g, "").replace(/\s+/g, " ").replace(/^\s+|\s+$/g, "") || id;
			}
			var cond = row ? describeConditionAttrs(row, getAttr) : "";
			var legacyTab = null, legacyLabel = "";
			for (var t = 0; t < LEGACY_TABS.length; t++) {
				if (LEGACY_TABS[t].pageId === pageId) { legacyTab = LEGACY_TABS[t].index; legacyLabel = LEGACY_TABS[t].label; break; }
			}
			if (inAddOverlay) { legacyTab = 1; legacyLabel = "节点管理（编辑弹窗）"; }
			if (inLatencyOverlay) { legacyTab = 1; legacyLabel = "节点管理（测速设置）"; }
			if (inDnsOverlay) { legacyTab = 3; legacyLabel = "DNS设定（测试浮层）"; }
			catalog.push({
				key: "dom-field:" + id, fieldId: id, title: label, label: label, pageId: pageId,
				pageHash: "#" + PAGE_BY_ID[pageId].hash, aliases: [id, label], condition: cond || "在原页面表单中显示；若当前受协议或条件控制未展开，定位会说明触发条件而不改配置。",
				focusId: "", crossPageId: "", editorIssue: pageId === "node-editor" ? 96 : null,
				editorKey: pageId === "node-editor" ? "fss4-editor-96" : "", fullOnly: false, protocolType: "",
				limitation: "", legacyTab: legacyTab, legacyLabel: legacyLabel
			});
		}
		state.helpCatalog = catalog;
		return catalog;
	}
	function renderHelpResults() {
		var box = byId("fss4-help-results");
		if (!box) return [];
		var input = byId("fss4-help-search");
		var q = input ? String(input.value || "") : state.helpQuery;
		state.helpQuery = q;
		var ed = editionInfo();
		var results = searchHelp(q, { edition: ed.edition, catalog: state.helpCatalog || STATIC_HELP_CATALOG, limit: q ? 30 : 10 });
		state.helpResults = results;
		var html = '<p class="fss4-page-desc">当前安装包：<strong>' + escapeHtml(ed.packageKey) + '</strong>（' +
			escapeHtml(ed.edition === "full" ? "Full：9 类协议" : "Lite：6 类协议") + '）；共找到 ' + results.length + ' 个去向' +
			(q ? '（检索词：' + escapeHtml(q) + '）' : '（常用字段推荐，输入关键词检索全部）') + '。</p>';
		for (var i = 0; i < results.length; i++) {
			var r = results[i];
			var badge = r.availability === "restricted" ? '<span class="fss4-tag fss4-tag-warn">[版本限制] 当前 Lite 仅提示</span>' : '<span class="fss4-tag">四包/当前包可定位</span>';
			if (r.editorIssue) badge += ' <span class="fss4-tag">统一编辑器 #' + r.editorIssue + '</span>';
			if (r.legacyLabel) badge += ' <span class="fss4-tag fss4-tag-muted">原入口：' + escapeHtml(r.legacyLabel) + '</span>';
			html += '<div class="fss4-help-item"><div class="fss4-help-item-head"><strong>' + escapeHtml(r.title) + '</strong>' + badge + '</div>';
			if (r.fieldId) html += '<div><code>' + escapeHtml(r.fieldId) + '</code> <span class="fss4-page-desc">目标：' + escapeHtml(r.groupTitle + " → " + r.pageTitle + " " + r.pageHash) + '</span></div>';
			else html += '<div class="fss4-page-desc">目标：' + escapeHtml(r.groupTitle + " → " + r.pageTitle + " " + r.pageHash) + '</div>';
			if (r.availability === "restricted") html += '<p><strong>版本限制：</strong>' + escapeHtml(r.limitation) + '</p>';
			else if (r.condition) html += '<p><strong>条件与说明：</strong>' + escapeHtml(r.condition) + '</p>';
			html += '<div class="fss4-actions"><a id="' + escapeHtml(helpLinkIdForKey(r.key)) + '" class="fss4-btn ' + (r.availability === "restricted" ? "" : "fss4-btn-primary") + '" href="' + escapeHtml(r.href) + '" data-fss4-help-key="' + escapeHtml(r.key) + '" data-fss4-focus-key="' + escapeHtml(r.key) + '">' +
				(r.availability === "restricted" ? "查看版本限制（不修改版本）" : "定位到目标页") + '</a>';
			if (r.crossPageId && PAGE_BY_ID[r.crossPageId]) {
				html += ' <a class="fss4-btn" href="#' + escapeHtml(PAGE_BY_ID[r.crossPageId].hash) + '" data-fss4-hash="' + escapeHtml(PAGE_BY_ID[r.crossPageId].hash) + '">从 IPv6 交叉入口进入</a>';
			}
			html += '</div></div>';
		}
		box.innerHTML = html;
		return results;
	}
	function findHelpItem(key) {
		var i;
		for (i = 0; i < state.helpResults.length; i++) if (state.helpResults[i].key === key) return state.helpResults[i];
		var all = searchHelp(key.replace(/^field:|^dom-field:/, ""), { edition: editionInfo().edition, catalog: state.helpCatalog || STATIC_HELP_CATALOG, limit: 100 });
		for (i = 0; i < all.length; i++) if (all[i].key === key) return all[i];
		return null;
	}
	function locateHelpKey(key) {
		var item = findHelpItem(key);
		if (!item) return false;
		state.lastLocate = {
			key: item.key, pageId: item.pageId, fieldId: item.fieldId, focusId: item.focusId,
			availability: item.availability, limitation: item.limitation || "", editorIssue: item.editorIssue || null,
			editorKey: item.editorKey || "", hash: item.pageHash, edition: editionInfo().edition
		};
		logAction("help-locate", item.pageId + ":" + (item.fieldId || item.pageId));
		var anchorId = item.focusId && item.focusId.indexOf("fss4-") === 0 ? item.focusId : "";
		var pf = {
			pageId: item.pageId,
			fieldId: item.fieldId || "",
			anchorId: item.availability === "restricted" ? (item.pageId === "node-editor" ? "fss4-config-limitation" : "") : anchorId,
			condition: item.availability === "restricted" ? item.limitation : item.condition,
			limitation: item.availability === "restricted" ? item.limitation : "",
			token: ++state.focusToken
		};
		state.pendingFocus = pf;
		return navigateHash(item.href, { pendingFocus: pf, force: true });
	}
	function highlightElement(node) {
		var scope = byId("fss4-page-" + state.currentPageId);
		if (scope && scope.querySelectorAll) {
			var prev = scope.querySelectorAll(".fss4-field-highlight");
			for (var i = 0; i < prev.length; i++) prev[i].classList.remove("fss4-field-highlight");
		}
		var target = closestWithin(node, function(el) { return String(el.tagName || "").toUpperCase() === "TR"; }, scope || null) || node;
		if (target && target.classList) target.classList.add("fss4-field-highlight");
	}
	function showConditionNotice(text) {
		var banner = byId("fss4-condition-" + state.currentPageId);
		if (!banner) return null;
		banner.textContent = text;
		setVisible(banner, true);
		return banner;
	}
	function focusField(fieldId, opts) {
		opts = opts || {};
		if (!state.currentPageId) return { focused: "", fallback: false };
		if (opts.condition && opts.anchorId !== 'fss4-config-limitation') showConditionNotice(opts.condition);
		var anchorId = opts.anchorId || "";
		if (anchorId) {
			var anchorEl = byId(anchorId);
			if (anchorEl && isVisible(anchorEl)) {
				scrollElementIntoView(anchorEl);
				focusNode(anchorEl, true);
				highlightElement(anchorEl);
				logAction("focus", anchorId);
				return { focused: anchorId, fallback: false };
			}
		}
		var el = fieldId ? byId(fieldId) : null;
		if (el && isVisible(el)) {
			scrollElementIntoView(el);
			focusNode(el, true);
			highlightElement(el);
			logAction("focus", fieldId);
			return { focused: fieldId, fallback: false };
		}
		var desc = opts.condition || "";
		var msg = "[条件项定位] 目标 " + (fieldId || "指定区域") + " 当前未展开（可能受协议、JSON 开关或页面折叠条件限制）。" +
			(desc && desc.indexOf(fieldId || "\u0000never") === -1 ? " 条件说明：" + desc : "") + " 未修改真实配置、节点或协议选择。";
		var bannerEl = showConditionNotice(msg);
		if (bannerEl) {
			scrollElementIntoView(bannerEl);
			focusNode(bannerEl, true);
		}
		logAction("focus-fallback", fieldId || "");
		return { focused: bannerEl ? bannerEl.id : "", fallback: true };
	}
	function renderPendingFocus() {
		var pf = state.pendingFocus;
		if (!pf || pf.pageId !== state.currentPageId) return false;
		if (pf.limitation) {
			var lim = byId("fss4-config-limitation");
			if (lim && pf.pageId === "node-editor") {
				lim.textContent = "[版本限制] " + pf.limitation;
				setVisible(lim, true);
			}
		}
		var res = focusField(pf.fieldId, { condition: pf.condition, anchorId: pf.anchorId });
		pf.applied = true;
		pf.lastFallback = res.fallback;
		return !res.fallback || !pf.fieldId;
	}
	function renderSummary(page) {
		var slot = byId("fss4-summary-" + page.id);
		if (!slot) return;
		if (page.id === "help") {
			if (state.currentParams && state.currentParams.q !== undefined) {
				var qi = byId("fss4-help-search");
				if (qi) qi.value = String(state.currentParams.q);
			}
			renderHelpResults(); slot.innerHTML = ""; return;
		}
		var ed = editionInfo();
		function grid(pairs) {
			var h = '<div class="fss4-info-grid">';
			for (var i = 0; i < pairs.length; i++) {
				h += '<div class="fss4-info-card"><span class="fss4-info-label">' + escapeHtml(pairs[i][0]) + '</span><span class="fss4-info-value">' + escapeHtml(pairs[i][1]) + '</span></div>';
			}
			return h + '</div>';
		}
		function ctl(id) {
			var el = byId(id);
			if (!el) return { present: false, value: "", text: "不在当前包 DOM 中" };
			var isCb = String(getAttr(el, "type") || el.type || "").toLowerCase() === "checkbox";
			var v = isCb ? (el.checked ? "1" : "0") : String(el.value === undefined ? "" : el.value);
			var text = v;
			if (isCb) text = el.checked ? "开启（已勾选）" : "关闭（未勾选）";
			else if (el.tagName === "SELECT" && el.options && el.selectedIndex >= 0 && el.options[el.selectedIndex]) {
				text = String(el.options[el.selectedIndex].text || el.options[el.selectedIndex].textContent || v);
			}
			return { present: true, value: v, text: text, dirty: dbSs()[id] !== undefined && String(dbSs()[id]) !== v && !(isCb && String(dbSs()[id]) !== "1" && v === "0" && dbSs()[id] === "") };
		}
		function modeText(m) {
			return { "1": "GFW 黑名单（模式 1）", "2": "大陆白名单（模式 2）", "3": "游戏模式（模式 3）", "5": "全局代理（模式 5）", "7": "xray 分流（模式 7）" }[m] || ("模式 " + (m || "未知"));
		}
		var info = nodeCountInfo();
		var html = "";
		if (page.id === "plan-overview") {
			var currentNode = String(getAttrSafe(byId("ssconf_basic_node"), "value") || dbFss().fss_node_current || dbSs().ssconf_basic_node || "");
			var nodeName = currentNode && win.confs && win.confs[currentNode] && win.confs[currentNode].name ? win.confs[currentNode].name : (currentNode ? "定位号 " + currentNode : "未选择");
			if (nodeCountInfo().total === 0) nodeName = "暂无节点";
			html += grid([
				["插件运行状态", serviceEnabled() ? "已启用（勾选状态）" : "已停用（设备流量不受插件代理影响）"],
				["当前使用方式", modeText(modeValue())],
				["节点规模", "共 " + info.total + " 个节点 · 当前包分流兼容 " + info.shuntCompatible + " 个"],
				["当前选中/系统节点", nodeName + "（编号仅作定位）"],
				["安装包能力", ed.packageKey + " · " + (ed.edition === "full" ? "Full 9 类协议" : "Lite 6 类协议")],
				["节点域名仅解析 IPv4", (byId("ss_basic_node_ipv4_only") && ctl("ss_basic_node_ipv4_only").text) || "缺键（保留原值）"]
			]);
			var ss = dbFss();
			if (!state.migrationBannerDismissed && (String(ss.fss_data_schema || "1") !== "2" || ss.fss_data_migration_notice === "1")) {
				html += '<div class="fss4-notice fss4-notice-warn" role="status"><strong>[兼容提示]</strong> 当前检测到旧存储或已完成结构升级提示。打开页面未执行迁移、身份回填或配置写入。' +
					'<div class="fss4-actions"><button type="button" class="fss4-btn fss4-btn-primary" data-fss4-action="upgrade-open">查看升级说明与兼容备份</button>' +
					'<button type="button" class="fss4-btn" data-fss4-action="dismiss-migration-banner">稍后处理（仅关闭本提示）</button></div></div>';
			}
			if (!state.referenceNoticeDismissed && (ss.fss_data_reference_notice || ss.fss_reference_notice)) {
				var refPayload = readReferenceNoticePayload();
				var refItems = refPayload && Array.isArray(refPayload.items) ? refPayload.items : [];
				var refBody = "";
				if (refItems.length) {
					refBody = "检测到 <strong>" + refItems.length + "</strong> 项节点引用变化需要核对（仅只读展示，不会自动替你决定策略）：<ul style=\"margin:6px 0 4px 18px;padding:0;\">";
					for (var rni = 0; rni < refItems.length; rni++) {
						var rnItem = refItems[rni] || {};
						refBody += "<li><strong>" + escapeHtml(String(rnItem.title || "节点引用提醒")) + "</strong>" +
							(rnItem.message ? "：" + escapeHtml(String(rnItem.message)) : "") + "</li>";
					}
					refBody += "</ul>";
				} else {
					refBody = "后台记录了节点引用变化提醒；本横幅不在关闭时发送清除请求，请在节点库、分流规则、故障转移或订阅档案核对用途。";
				}
				html += '<div class="fss4-notice fss4-notice-warn" role="status"><strong>[引用提醒]</strong> ' + refBody +
					'<div class="fss4-actions">' +
					'<a class="fss4-btn" href="#nodes" data-fss4-hash="nodes">节点库</a>' +
					'<a class="fss4-btn" href="#rules" data-fss4-hash="rules">分流规则</a>' +
					'<a class="fss4-btn" href="#fail" data-fss4-hash="fail">故障转移</a>' +
					'<a class="fss4-btn" href="#profiles" data-fss4-hash="profiles">订阅档案</a>' +
					'<button type="button" class="fss4-btn" data-fss4-action="dismiss-reference-notice">本地隐藏提醒</button></div></div>';
			}
		} else if (page.id === "run-detail") {
			var s2 = byId("ss_state2"), s3 = byId("ss_state3"), s4 = byId("ss_state4");
			html += grid([
				["服务状态", serviceEnabled() ? "已启用" : "已停用（自动探测暂停）"],
				["国外 / IPv4 探测文本", s2 ? String(s2.textContent || "") : (state.statusLastText || "未验证")],
				["国内连接文本", s3 ? String(s3.textContent || "") : "未验证"],
				["IPv6 探测文本", s4 && isVisible(s4) ? String(s4.textContent || "") : "未开启或未提供"],
				["DNS 主方案字段值", ctl("ss_basic_dns_plan").present ? ctl("ss_basic_dns_plan").text : String(dbSs().ss_basic_dns_plan || "未读取")],
				["最近只读采样时间", state.statusLastAt ? new Date(state.statusLastAt).toLocaleTimeString() : "尚无本页采样"]
			]) + '<p class="fss4-page-desc">预测（配置）与已加载（状态文件）与真实业务访问分开判断；外部 IP 网站只能观察当前浏览器路径。</p>';
		} else if (page.id === "first-setup") {
			var guide = "零节点：保持停用，可从手动添加、分享链接、订阅或备份恢复导入。";
			if (info.total > 0 && info.shuntCompatible === 0) guide = "仅有分流不兼容节点：保留单节点模式使用，不自动切分流。";
			else if (info.shuntCompatible === 1 && info.total === 1) guide = "已有 1 个分流兼容节点：推荐方案可选择分流，仍需你确认范围后才启用。";
			else if (info.total > 1) guide = "已有多节点：请明确区分系统代理、兜底与规则分支，不自动跟随同名或同号。";
			html += '<div class="fss4-notice"><strong>[当前起点]</strong> ' + escapeHtml(guide) + '</div>' +
				grid([["模式（原字段）", ctl("ss_basic_mode").text], ["节点数 / 分流兼容数", info.total + " / " + info.shuntCompatible], ["当前启停", serviceEnabled() ? "已启用" : "停用"], ["存储格式", String(dbFss().fss_data_schema || "1") + "（只读解释）"]]);
		} else if (page.group === "shunt" && page.id !== "shunt-status") {
			var rules = win.shuntRulesState || [];
			if (page.id === "shunt-rules") {
				html += grid([["分流模式", isMode7() ? "模式 7（活动）" : "非模式 7（当前非活动，仅查看）"], ["规则条数", String(rules.length)], ["服务状态", serviceEnabled() ? "已启用" : "已停用"], ["底部保存", "保留原“保存&应用”按钮，点击才提交"]]);
			} else if (page.id === "shunt-presets") {
				var manifest = win.SHUNT_PRESET_MANIFEST || win.shuntPresetManifestState || [];
				var builtIn = [];
				for (var m = 0; m < manifest.length; m++) {
					var it = manifest[m];
					if (!it || !it.id) continue;
					if (String(it.id).indexOf("custom_") === 0 || it.custom === true) continue;
					builtIn.push(it);
				}
				var tHtml = '<div class="fss4-table-wrap"><table class="fss4-data-table"><thead><tr><th>内置合集</th><th>标识</th><th>当前规则引用</th></tr></thead><tbody>';
				for (var b = 0; b < builtIn.length; b++) {
					var cnt = 0;
					for (var r = 0; r < rules.length; r++) if (rules[r] && (rules[r].preset === builtIn[b].id || rules[r].source === builtIn[b].id)) cnt++;
					tHtml += '<tr><td>' + escapeHtml(builtIn[b].label || builtIn[b].name || builtIn[b].id) + '</td><td><code>' + escapeHtml(builtIn[b].id) + '</code></td><td>' + cnt + ' 条</td></tr>';
				}
				html += grid([["内置合集数量（实际清单）", String(builtIn.length)], ["自定义项混入处理", "不计入内置清单"]]) + (builtIn.length ? tHtml + '</tbody></table></div>' : '<p class="fss4-page-desc">内置清单尚未加载；可前往规则与出口查看合集下拉。</p>');
			} else if (page.id === "shunt-custom") {
				var cp = win.shuntCustomPresetsState || [];
				var cHtml = "";
				for (var c = 0; c < cp.length; c++) {
					var norm = typeof win.normalize_shunt_custom_preset === "function" ? win.normalize_shunt_custom_preset(cp[c], c + 1) : cp[c];
					var pol = norm.policy === "direct" ? "直连" : (norm.policy === "reject" ? "屏蔽" : "代理");
					cHtml += '<div class="fss4-help-item"><strong>' + escapeHtml(norm.label || norm.name || ("定制合集 " + (c + 1))) + '</strong> <span class="fss4-tag">动作：' + pol + '</span>' +
						'<p>规则规模字段：' + escapeHtml(String(norm.count || 0)) + '；说明：' + escapeHtml(norm.description || "—") + '</p></div>';
				}
				html += grid([["定制合集数量", String(cp.length)]]) + (cHtml || '<p class="fss4-page-desc">暂无定制合集；可点击上方“打开定制规则管理”新建（需你主动操作并确认保存）。</p>');
			}
		} else if (page.id === "shunt-status") {
			var sum = state.shuntStatsCache && (state.shuntStatsCache.summary || state.shuntStatsCache);
			if (!sum && win.shuntStatsSummary) sum = win.shuntStatsSummary;
			sum = sum || {};
			var helperUptime = typeof win.get_shunt_uptime_text === "function" ? trim(String(win.get_shunt_uptime_text() || "")) : "";
			var uptime = (helperUptime && helperUptime !== "—" && helperUptime !== "-") ? helperUptime : (trim(String(sum.uptime_text || "")) || "—");
			html += grid([
				["运行模式与活动性", isMode7() ? (serviceEnabled() ? "模式 7 · 采样运行中" : "模式 7 · 服务停用，未采样") : "非分流模式（非活动，停止采样）"],
				["规则 / 目标数", String((win.shuntRulesState || []).length) + " 条规则"],
				["运行时长", uptime || "—"], ["连接数（缓存字段）", String(sum.connection_count === undefined ? "—" : sum.connection_count)],
				["累计上行 / 下行", String(sum.total_uplink === undefined ? "—" : sum.total_uplink) + " / " + String(sum.total_downlink === undefined ? "—" : sum.total_downlink)],
				["采样来源与时间", state.shuntStatsAt ? ("本地统计缓存 · " + new Date(state.shuntStatsAt).toLocaleTimeString()) : "尚无本页采样"]
			]);
		} else if (page.id === "node-library") {
			html += grid([["节点总数", String(info.total)], ["当前分流模式", isMode7() ? "分流模式" : modeText(modeValue())], ["二维码偏好", ctl("ss_basic_qrcode").present ? ctl("ss_basic_qrcode").text : String(dbSs().ss_basic_qrcode || "")], ["拖拽排序偏好", ctl("ss_basic_dragable").present ? ctl("ss_basic_dragable").text : String(dbSs().ss_basic_dragable || "")]]);
			html += '<div class="fss4-notice" id="fss4-node-action-note" tabindex="-1" style="display:none" role="status"></div>';
		} else if (page.id === "node-editor") {
			var selNode = String(getAttrSafe(byId("ssconf_basic_node"), "value") || dbFss().fss_node_current || dbSs().ssconf_basic_node || "");
			var cfg = selNode && win.confs && win.confs[selNode] ? win.confs[selNode] : null;
			var ntype = cfg && cfg.type !== undefined ? String(cfg.type) : "0";
			var cap = protocolCapability(ntype, ed.edition, cfg);
			var capText = cap.available ? ("可编辑/单节点运行 · " + (cap.shunt ? "可分流落地" : "不参与分流落地") + " · " + (cap.front ? "可作前置" : "不作前置")) : cap.limitation;
			html += grid([
				["当前编辑焦点定位号", selNode || "未选择"], ["节点名称", cfg && cfg.name ? cfg.name : (cfg ? "（未命名）" : "当前资料不在内存缓存中")],
				["协议类型", ntype + " · " + cap.name], ["包能力判定", capText]
			]);
			if (state.currentParams.limitation && !state.pendingFocus) {
				var limEl = byId("fss4-config-limitation");
				if (limEl) { limEl.textContent = "[版本限制] " + limitationForKey(state.currentParams.limitation); setVisible(limEl, true); }
			}
		} else if (page.id === "sub-profiles") {
			html += renderSubscriptionProfilesSummary();
		} else if (page.id === "import-login") {
			html += grid([
				["分享链接 / URI", "支持，通过订阅管理的 URI 页导入"], ["本地 YAML / TXT", "支持，通过订阅管理的 YAML 页与文件入口导入"],
				["ssLinks 登录", "当前安装包未随附后端脚本，登录入口不可用"], ["替代路径", "分享链接手动导入或备份恢复"]
			]) + '<div class="fss4-notice"><strong>[包能力说明]</strong> ssLinks 后端未进入正式安装包，因此不提供可点击后失败的假入口；请使用上方 URI 或 YAML 导入按钮。</div>';
		} else if (page.id === "sub-defaults") {
			html += grid([["高级订阅字段", state.subAdvExpanded ? "已展开（仅界面显示）" : "折叠（保持原显示状态）"], ["订阅档案数", state.profilesCache ? String(state.profilesCache.length) : "按需读取中/未读取"], ["修改方式", "原键保留，显式保存后生效"]]);
		} else if (page.id === "latency-test") {
			html += grid([["节点数", String(info.total)], ["延迟功能开关", typeof win.is_latency_feature_enabled === "function" && !win.is_latency_feature_enabled() ? "已关闭（原键保留）" : "已开启"], ["批量测速状态", win.batch_test_running ? "进行中" : "空闲"], ["单节点测速状态", win.single_test_running ? "进行中" : "空闲"]]);
		} else if (page.id === "node-display") {
			html += grid([["列表最大行数", ctl("ss_basic_row").text], ["二维码功能", ctl("ss_basic_qrcode").text], ["拖拽排序", ctl("ss_basic_dragable").text], ["卡片视图", ctl("ss_basic_node_cards").text], ["节点首页偏好", ctl("ss_basic_tablet").text], ["隐藏服务器地址", ctl("ss_basic_noserver").text]]);
		} else if (page.id === "net-ingress") {
			var ad = state.aclSummaryCache || win.db_acl || {};
			var aclCount = 0;
			for (var ak in ad) if (Object.prototype.hasOwnProperty.call(ad, ak) && /^ss_acl_(?:mode|port)_\d+$/.test(ak)) aclCount++;
			var ingressText = typeof win.get_shunt_ingress_mode_text === "function" && typeof win.get_shunt_ingress_mode === "function" ? String(win.get_shunt_ingress_mode_text(win.get_shunt_ingress_mode())) : String(dbSs().ss_basic_shunt_ingress_mode || "未设置");
			html += grid([["分流入口策略", ingressText], ["默认设备规则", String(ad.ss_acl_default_mode || "跟随主模式（缺省）")], ["默认代理端口", String(ad.ss_acl_default_ports || "22,80,443,8080,8443")], ["已见 ACL 字段计数", String(aclCount) + " 组"], ["IPv6 代理", ctl("ss_basic_proxy_ipv6").text], ["WebRTC", ctl("ss_basic_block_webrtc").text]]);
		} else if (page.id === "acl") {
			html += '<p class="fss4-page-desc">原 ACL 表格与说明已挂载到本页（ss_acl_match 为新增行匹配方式，各设备行使用 ss_acl_match_N）。首次进入按需 GET /_api/ss_acl 构建表格，再次进入不重绘表单以保留行内草稿。</p>';
		} else if (page.id === "wblist") {
			html += '<p class="fss4-page-desc">四个文本域保持原字段名与校验；隐藏字段不会在此反写，底部“保存&amp;应用”仅在你点击时执行。</p>';
		} else if (page.id === "dns-plan") {
			var ip4raw = dbSs().ss_basic_node_ipv4_only;
			html += grid([["DNS 主方案", ctl("ss_basic_dns_plan").text], ["节点域名仅解析 IPv4（本页字段）", ctl("ss_basic_node_ipv4_only").text], ["持久层原值", ip4raw === undefined ? "缺键（不回写）" : String(ip4raw)], ["New Bing 模式", ctl("ss_basic_proxy_newb").text]]);
		} else if (page.id === "ipv6") {
			html += grid([["开启 IPv6 代理", ctl("ss_basic_proxy_ipv6").text], ["IPv6 出口策略", ctl("ss_basic_proxy_ipv6_outbound").text], ["IPv6 优先级", ctl("ss_basic_proxy_ipv6_priority").text], ["节点域名解析限制交叉入口", "位于 DNS 方案页的 ss_basic_node_ipv4_only（点上方按钮直达）"]]);
		} else if (page.id === "webrtc") {
			html += grid([["WebRTC 防泄漏", ctl("ss_basic_block_webrtc").text], ["处理行为", ctl("ss_basic_block_webrtc_action").text], ["同时处理 IPv6", ctl("ss_basic_block_webrtc_ipv6").text]]);
		} else if (page.id === "chinadns" || page.id === "smartdns") {
			var curPlan = dnsPlanValue();
			var dnsEngineActive = (page.id === "chinadns" && curPlan === "1") || (page.id === "smartdns" && curPlan === "2");
			if (!dnsEngineActive) {
				var engineTitle = page.id === "chinadns" ? "ChinaDNS-NG" : "SmartDNS";
				html += '<div class="fss4-notice fss4-notice-warn" role="status"><strong>[非活动]</strong> 当前 DNS 主方案为 <strong>' + escapeHtml(dnsPlanLabel(curPlan)) +
					'</strong>，因此 ' + engineTitle + ' 的专属配置行按主方案处于隐藏状态（原配置未被清空）。如需编辑，请先切换到对应 DNS 主方案。' +
					'<div class="fss4-actions"><a class="fss4-btn fss4-btn-primary" href="#dns" data-fss4-hash="dns">前往 DNS 方案切换主方案</a></div></div>';
			} else {
				html += '<p class="fss4-page-desc">原 DNS 表中的对应上游分组已整体迁入本页，协议/条件子项仍由原 update_visibility 控制显示；未展开项可通过帮助检索字段名查看条件。</p>';
			}
		} else if (page.id === "diag-path") {
			html += grid([["预测（配置层）", "依据已保存表单与规则顺序解释，不等同已生效"], ["已加载（运行层）", "需状态文件/进程/组件回读证据"], ["真实探测（业务层）", "需终端或目标服务实际访问证据"], ["当前模式 / DNS", modeText(modeValue()) + " / " + String(dbSs().ss_basic_dns_plan || "—")], ["服务状态", serviceEnabled() ? "已启用" : "已停用"], ["未知项原则", "缺证据时显示未知，不当作通过"]]);
		} else if (page.id === "failover") {
			html += grid([["故障转移开关", ctl("ss_failover_enable").text], ["当前故障动作草稿", ctl("ss_failover_s4_1").text], ["检测间隔草稿", ctl("ss_basic_interval").text], ["独立保存", "底部同时保留“保存本页设置”（save_failover）与原保存按钮"]]);
		} else if (page.id === "check-settings") {
			html += grid([["检测间隔", ctl("ss_basic_interval").text], ["历史保留行数", ctl("ss_failover_s5").text], ["状态检测模式", ctl("ss_basic_status_mode").text], ["测速网址设置", "点上方按钮打开原延迟测试设置浮层"]]);
		} else if (page.id === "dns-test") {
			html += '<div class="fss4-notice"><strong>[独立测试说明]</strong> 测试按钮只在你点击后运行；测试以已加载配置为准，不提交其他页草稿。dig 依赖与缓存影响沿用原提示；关闭结果浮层（含 Escape）即停止本页测试轮询。</div>';
		} else if (page.id === "history-logs") {
			html += grid([["当前日志视图", win.current_log_view === "subscribe" ? "订阅日志" : "插件日志"], ["历史来源", "国外状态历史 / 国内状态历史按钮在下方"], ["下载对应", "国外=6、国内=7、DIG=10、解析=11"], ["轮询生命周期", "仅本页或历史浮层打开期间读取，切页即停"]]);
		} else if (page.id === "txn-records") {
			html += '<div class="fss4-notice"><strong>[只读阶段说明]</strong> #82 统一任务回执尚未接入本页，当前不虚报保存版/加载版回执。可前往历史与日志查看脚本输出，或到备份与恢复获取可回退文件。</div>';
		} else if (page.id === "versions-rules") {
			html += grid([["插件本地版本", String(dbSs().ss_basic_version_local || "未读取")], ["Xray 版本记录", String(dbSs().ss_basic_xray_version || "未读取")], ["更新方式", "插件、Xray 核心、基础规则各自独立执行"], ["与草稿关系", "独立更新不提交其他页未保存草稿"]]);
		} else if (page.id === "backup-restore") {
			html += '<div class="fss4-notice"><strong>[恢复与备份边界]</strong> 旧版兼容备份用于回退旧版 fancyss，新版本 JSON 用于当前版本原生恢复。下载、上传恢复、打包和清空按钮全部保留在下方原表单中，打开或定位本页不会执行其中任何动作。</div>';
		} else if (page.id === "cron-reboot") {
			html += '<div class="fss4-notice"><strong>[计划预览]</strong> ' + escapeHtml(describeCronPlan()) + '</div><p class="fss4-page-desc">保存请使用本行原“保存设置”（set_cron(1)）；切换计划类型仅显示对应输入，隐藏字段不改写。</p>';
		} else if (page.id === "perf-startup") {
			var optKeys = ["ss_basic_fw_batch_restore", "ss_basic_fp_reuse_dnsmasq", "ss_basic_fp_reuse_chnroute", "ss_basic_fp_reuse_xray", "ss_basic_fp_reuse_airport_dns"];
			var optPairs = [];
			for (var ok = 0; ok < optKeys.length; ok++) {
				var rawVal = dbSs()[optKeys[ok]];
				optPairs.push([optKeys[ok], rawVal === undefined ? "缺键：视图按关闭解释，不回写" : ("原值 " + rawVal + " → " + (String(rawVal) === "1" ? "开启" : "关闭"))]);
			}
			var skips = ["ss_basic_nonetcheck", "ss_basic_nochnipcheck", "ss_basic_nofrnipcheck", "ss_basic_noruncheck"];
			var skipCount = 0;
			for (var sk = 0; sk < skips.length; sk++) if (byId(skips[sk]) && byId(skips[sk]).checked) skipCount++;
			html += '<div class="fss4-notice ' + (skipCount ? "fss4-notice-warn" : "") + '"><strong>[' + (skipCount ? "提示" : "状态") + ']</strong> 当前勾选了 ' + skipCount + ' 项“跳过启动检查”。跳过的检查会减少启动成功证据，文案明确标记，不只靠颜色区分。</div>' + grid(optPairs);
		}
		slot.innerHTML = html;
		if (win.Fss4Stage3 && typeof win.Fss4Stage3.render === "function") {
			win.Fss4Stage3.render(slot, page.id, win.fss4Stage3Evidence);
		}
	}
	function getAttrSafe(el, name) { return el && el.getAttribute ? (name === "value" ? el.value : el.getAttribute(name)) : ""; }
	function limitationForKey(key) {
		var k = lower(String(key || ""));
		if (k === "9" || k.indexOf("anytls") !== -1) return PROTOCOLS["9"].name + " 为 Full 专属协议。当前为 Lite 安装包，仅保留已有数据，不提供参数编辑、运行或分享；定位未修改版本或配置。";
		if (k === "6" || k.indexOf("naive") !== -1) return "NaïveProxy 为 Full 专属协议。当前为 Lite 安装包，仅保留已有数据；定位未修改版本或配置。";
		if (k === "7" || k.indexOf("tuic") !== -1) return "TUIC 为 Full 专属协议。当前为 Lite 安装包，仅保留已有数据；定位未修改版本或配置。";
		return "该功能或协议为 Full 专属，当前 Lite 安装包不支持编辑或运行；页面未切换版本、未写入配置。";
	}
	function parseProfilesFallback(raw) {
		raw = raw || {};
		var ids = trim(String(raw.ss_subprof_ids || "")).split(",").filter(Boolean);
		var items = [];
		for (var i = 0; i < ids.length; i++) {
			var rec = raw["ss_subprof_" + ids[i]];
			var st = raw["ss_subprof_" + ids[i] + "_state"] || {};
			if (typeof rec === "string") {
				try { rec = JSON.parse(decodeBase64Utf8(rec)); } catch (e1) { try { rec = JSON.parse(rec); } catch (e2) { rec = null; } }
			}
			if (typeof st === "string") { try { st = JSON.parse(decodeBase64Utf8(st)) || {}; } catch (e3) { st = {}; } }
			if (!rec) continue;
			items.push({ id: ids[i], name: rec.name || rec.label || ("订阅 " + ids[i]), enabled: rec.enabled !== false, node_count: rec.node_count || 0, schedule_enabled: !!(rec.schedule_enabled || (rec.schedule && rec.schedule.enabled)), last_ok_ts: st.last_ok_ts || 0 });
		}
		return items;
	}
	function decodeBase64Utf8(s) {
		try {
			var bin = win.atob ? win.atob(String(s || "")) : "";
			if (!bin) return "";
			var hex = [];
			for (var i = 0; i < bin.length; i++) hex.push("%" + ("0" + bin.charCodeAt(i).toString(16)).slice(-2));
			try { return decodeURIComponent(hex.join("")); } catch (e1) { return bin; }
		} catch (e) { return ""; }
	}
	function readReferenceNoticePayload() {
		if (typeof win.get_reference_notice_payload === "function") {
			try {
				var viaGlobal = win.get_reference_notice_payload();
				if (viaGlobal && Array.isArray(viaGlobal.items)) return viaGlobal;
			} catch (e0) {}
		}
		var raw = dbFss().fss_data_reference_notice || dbFss().fss_reference_notice || "";
		if (!raw) return null;
		if (typeof raw === "object" && Array.isArray(raw.items)) return raw;
		try {
			var decoded = JSON.parse(decodeBase64Utf8(raw) || "{}");
			if (decoded && Array.isArray(decoded.items) && decoded.items.length) return decoded;
		} catch (e1) {}
		try {
			var plain = JSON.parse(String(raw));
			if (plain && Array.isArray(plain.items) && plain.items.length) return plain;
		} catch (e2) {}
		return null;
	}
	function renderSubscriptionProfilesSummary() {
		if (state.subLoading && !state.profilesCache) return '<p class="fss4-page-desc">正在按需只读获取订阅档案（GET /_api/ss_subprof_）…</p>';
		if (state.subLastError && !state.profilesCache) return '<div class="fss4-notice fss4-notice-warn"><strong>[读取失败]</strong> 读取订阅档案失败：' + escapeHtml(state.subLastError) + '（未重试写入、未触发迁移）。</div>';
		var items = state.profilesCache || [];
		var html = '<p class="fss4-page-desc">已按当前页只读加载 ' + items.length + ' 个订阅档案；摘要已省略完整订阅地址与凭据。</p>';
		if (!items.length) return html + '<div class="fss4-notice">暂无已建档订阅档案。旧版链接不会在你打开页面时自动迁移为档案；可点击“打开订阅管理”查看或由你明确导入。</div>';
		html += '<div class="fss4-table-wrap"><table class="fss4-data-table"><thead><tr><th>档案名称</th><th>启停</th><th>节点数</th><th>计划同步</th><th>最近成功时间</th></tr></thead><tbody>';
		for (var i = 0; i < items.length; i++) {
			var p = items[i] || {};
			var ts = parseInt(p.last_ok_ts || 0, 10);
			if (ts > 0 && ts < 100000000000) ts *= 1000;
			html += '<tr><td>' + escapeHtml(p.name || p.label || p.id || "未命名档案") + '</td><td>' + (p.enabled === false ? "已停用" : "启用") + '</td><td>' +
				escapeHtml(String(p.node_count === undefined ? "—" : p.node_count)) + '</td><td>' + (p.schedule_enabled === false ? "关闭" : "开启") + '</td><td>' +
				(ts ? escapeHtml(new Date(ts).toLocaleString()) : "未同步") + '</td></tr>';
		}
		return html + '</tbody></table></div>';
	}
	function describeCronPlan() {
		var kind = String(getAttrSafe(byId("ss_reboot_check"), "value") || "0");
		var names = { "0": "关闭定时重启", "1": "每天", "2": "每周", "3": "每月", "4": "按间隔", "5": "自定义小时" };
		var base = names[kind] || ("计划类型 " + kind);
		if (kind === "0") return base + "（当前计划停用）";
		var hm = String(getAttrSafe(byId("ss_basic_time_hour"), "value") || "0") + ":" + String(getAttrSafe(byId("ss_basic_time_min"), "value") || "0");
		if (kind === "5") return base + "：" + (getAttrSafe(byId("ss_basic_custom"), "value") || "（未填写小时）") + " 时 " + String(getAttrSafe(byId("ss_basic_time_min"), "value") || "0") + " 分";
		if (kind === "2") return base + "：星期 " + String(getAttrSafe(byId("ss_basic_week"), "value") || "1") + " 的 " + hm;
		if (kind === "3") return base + "：每月 " + String(getAttrSafe(byId("ss_basic_day"), "value") || "1") + " 日的 " + hm;
		if (kind === "4") return base + "：间隔 " + String(getAttrSafe(byId("ss_basic_inter_hour"), "value") || "1") + " / 自定义间隔值（以原表单显示项为准）";
		return base + "：每天 " + hm + "（仅预览，未提交计划）";
	}
	function nodeMatchesFilter(nodeId, textContent, q, kind) {
		var c = nodeId && win.confs ? win.confs[nodeId] : null;
		var proto = c && c.type !== undefined ? PROTOCOLS[String(c.type)] : null;
		var haystack = lower(textContent || "");
		if (c) {
			haystack += " " + lower([c.name, c.group, c.server, c.hy2_server, c.naive_server, c.anytls_server, c.xray_prot, c.protoc, proto ? proto.name : ""].join(" "));
		}
		if (q && haystack.indexOf(q) === -1) return false;
		if (kind === "all") return true;
		if (kind === "compatible") {
			return c ? isNodeShuntCapable(nodeId, c) : false;
		}
		if (kind === "single-only") {
			if (!c || c.type === undefined || c.type === null || c.type === "") return false;
			var cap = protocolCapability(String(c.type), editionInfo().edition, c);
			return cap.available && !cap.shunt;
		}
		return true;
	}
	function applyNodeFilter() {
		if (!isPageActive("node-library")) return;
		var qInput = byId("fss4-node-filter"), kindSel = byId("fss4-node-filter-kind");
		var q = lower(qInput ? qInput.value : "").replace(/^\s+|\s+$/g, "");
		var kind = kindSel ? String(kindSel.value || "all") : "all";
		state.nodeFilter = { q: q, kind: kind };
		var cards = doc.querySelectorAll("#fss4-page-node-library .node-card");
		var shown = 0, total = 0;
		if (cards.length) {
			total = cards.length;
			for (var i = 0; i < cards.length; i++) {
				var m = /^node_(.+)$/.exec(getAttr(cards[i], "id") || "");
				var ok = nodeMatchesFilter(m ? m[1] : "", cards[i].textContent || "", q, kind);
				cards[i].style.display = ok ? "" : "none";
				if (ok) shown++;
			}
		} else {
			var rows = doc.querySelectorAll("#ss_node_list_table tr");
			for (var r = 0; r < rows.length; r++) {
				var row = rows[r];
				var rm = /^node_(.+)$/.exec(getAttr(row, "id") || "");
				if (!rm && rows.length > 0 && row.getElementsByTagName && row.getElementsByTagName("th").length) continue;
				total++;
				var okRow = nodeMatchesFilter(rm ? rm[1] : "", row.textContent || "", q, kind);
				row.style.display = okRow ? "" : "none";
				if (okRow) shown++;
			}
		}
		var statusEl = byId("fss4-node-filter-status");
		if (statusEl) statusEl.textContent = (q || kind !== "all") ? ("筛选命中 " + shown + " / " + total + " 项（仅临时显示）") : "";
	}
	function statusDelayMs() {
		var v = String((byId("ss_basic_interval") && byId("ss_basic_interval").value) || dbSs().ss_basic_interval || "2");
		return { "1": 3000, "2": 7000, "3": 15000, "4": 31000, "5": 63000 }[v] || 7000;
	}
	function startPageRuntime(page) {
		clearAllManagedTimers();
		if (!isDocumentVisible()) return;
		if (page.poll === "status") {
			if (!serviceEnabled()) { logAction("poll-skip-disabled", page.id); return; }
			var tickStatus = function() {
				if (!isPageActive(page.id) || !serviceEnabled()) { clearManagedTimer("poll-status"); return; }
				var scheduled = false;
				var scheduleNext = function() {
					if (scheduled) return;
					scheduled = true;
					if (!isPageActive(page.id)) return;
					setManagedTimer("poll-status", page.id, tickStatus, statusDelayMs());
				};
				readGet("poll-status", "/_temp/ss_status.txt?_=" + new Date().getTime(), "html", function(ok, text) {
					if (!isPageActive(page.id)) return;
					if (ok && text !== null && text !== undefined) {
						state.statusLastText = String(text).replace(/^\s+|\s+$/g, "");
						state.statusLastAt = Date.now();
						safeGlobal("apply_ss_status", [state.statusLastText, false, false]);
						safeGlobal("set_ss_status_layout");
					}
					renderSummary(page);
					scheduleNext();
				});
			};
			tickStatus();
			logAction("poll-start", "status:" + page.id);
		} else if (page.poll === "shunt") {
			if (!isMode7() || !serviceEnabled()) { logAction("poll-skip-inactive", page.id); return; }
			var tickShunt = function() {
				if (!isPageActive("shunt-status") || !isMode7() || !serviceEnabled()) { clearManagedTimer("poll-shunt"); return; }
				readGet("poll-shunt", "/_temp/ss_shunt_stats.json?_=" + new Date().getTime(), "json", function(ok, data) {
					if (!isPageActive("shunt-status") || !isMode7()) return;
					if (ok) { state.shuntStatsCache = data; state.shuntStatsAt = Date.now(); }
					renderSummary(page);
					if (isPageActive("shunt-status") && isMode7()) setManagedTimer("poll-shunt", "shunt-status", tickShunt, 3000);
				});
			};
			tickShunt();
			logAction("poll-start", "shunt:" + page.id);
		}
	}
	var LEGACY_OVERLAYS = [
		{ id: "overDiv", closeFn: null },
		{ id: "add_fancyss_node", closeFn: "cancel_add_node" },
		{ id: "latency_test_settings", closeFn: "leav_test_sett" },
		{ id: "qrcode_show", closeFn: "cleanCode" },
		{ id: "detail_status", closeFn: "close_proc_status" },
		{ id: "dns_status_div", closeFn: "close_dns_status" },
		{ id: "ssf_status_div", closeFn: "close_ssf_status" },
		{ id: "ssc_status_div", closeFn: "close_ssc_status" }
	];
	var BUILTIN_EXTERNAL_DIALOG_IDS = ["fss4_ref_gate_modal", "fss4_draft_modal"];
	function isOverDivVisible(el) {
		return !!(el && isVisible(el) && el.childNodes && el.childNodes.length > 0);
	}
	function closeOverDiv() {
		if (typeof win.nd === "function") {
			try { win.nd(); } catch (e) {}
		}
		var el = byId("overDiv");
		if (el) {
			el.style.visibility = "hidden";
			if (el.style.display && el.style.display !== "none") el.style.display = "none";
		}
	}
	function stopActiveRuntime(opts) {
		opts = opts || {};
		state.loadGen++;
		clearAllManagedTimers();
		abortPageLoads();
		state.aclLoading = false;
		state.subLoading = false;
		safeGlobal("stop_front_status_runtime");
		safeGlobal("stop_shunt_stats_runtime");
		safeGlobal("stop_node_latency_live_runtime");
		safeGlobal("stop_proc_status_runtime");
		safeGlobal("clear_text_file_poll_state", ["main_log"]);
		safeGlobal("clear_text_file_poll_state", ["realtime_log"]);
		safeGlobal("close_optional_socket", ["wsl"]);
		if (win.textFilePollStates && typeof win.textFilePollStates === "object") {
			var keys = Object.keys(win.textFilePollStates);
			for (var i = 0; i < keys.length; i++) safeGlobal("clear_text_file_poll_state", [keys[i]]);
		}
		if (opts.closeOverlays) {
			state.dnsTestActive = false;
			closePageOverlaysForSwitch();
		}
	}
	function teardownRuntime() {
		stopActiveRuntime({ closeOverlays: true });
		logAction("poll-stop", "all");
	}
	function closePageOverlaysForSwitch() {
		state.closingDialogGuard = true;
		try {
			for (var i = 0; i < LEGACY_OVERLAYS.length; i++) {
				var item = LEGACY_OVERLAYS[i];
				var el = byId(item.id);
				if (item.id === "overDiv") {
					if (isOverDivVisible(el)) closeOverDiv();
					continue;
				}
				if (el && isVisible(el) && item.closeFn && typeof win[item.closeFn] === "function") {
					try { win[item.closeFn](); } catch (e) {}
				}
			}
		} finally {
			state.closingDialogGuard = false;
		}
		state.dialogTriggerStack = [];
	}
	function applySubAdvancedVisibility() {
		var toggleBtn = byId("fss4-sub-adv-toggle");
		if (toggleBtn) {
			toggleBtn.setAttribute("aria-expanded", state.subAdvExpanded ? "true" : "false");
			toggleBtn.textContent = state.subAdvExpanded ? "收起旧版订阅高级设置" : "展开旧版订阅高级设置";
		}
		var advIds = ["ss_online_links", "ssr_subscribe_mode", "ss_basic_hy2_up_speed", "ss_basic_sub_ai", "ss_basic_sub_node_log",
			"ss_basic_sub_keep_info_node", "ss_basic_online_links_proxy", "ss_basic_online_ua", "ss_basic_exclude", "ss_basic_include",
			"ss_basic_node_update", "ss_adv_sub", "ss_basic_remove_node", "ss_sub_save_only"];
		for (var i = 0; i < advIds.length; i++) {
			var ctrlEl = byId(advIds[i]);
			if (!ctrlEl) continue;
			var rowEl = closestWithin(ctrlEl, function(n) { return String(n.tagName || "").toUpperCase() === "TR"; }, null);
			if (rowEl) rowEl.style.display = state.subAdvExpanded ? "" : "none";
		}
		if (state.subAdvExpanded) safeGlobal("update_visibility");
	}
	function onEnterPage(page) {
		if (!isDocumentVisible()) return;
		if (page.dataKey === "acl") {
			if (byId("ACL_table") || state.aclLoadedOnce || state.aclLoading) return;
			state.aclLoading = true;
			var gen = state.loadGen;
			if (typeof win.refresh_acl_table === "function") {
				var doneCalled = false;
				var cb = function() {
					if (doneCalled) return;
					doneCalled = true;
					delete state.inflight["page-acl"];
					state.aclLoading = false;
					if (!isDocumentVisible() || gen !== state.loadGen || state.currentPageId !== "acl") return;
					state.aclLoadedOnce = true;
					renderSummary(page);
					if (renderPendingFocus()) state.pendingFocus = null;
				};
				try {
					var xhr = win.refresh_acl_table(null, cb);
					if (xhr) trackInflight("page-acl", xhr, page.id, gen);
					// Some test doubles complete synchronously before returning the handle.
					if (doneCalled) delete state.inflight["page-acl"];
				} catch (e) {
					state.aclLoading = false;
				}
			} else {
				readGet("page-acl", "/_api/ss_acl", "json", function(ok, data) {
					state.aclLoading = false;
					if (ok && data) {
						win.db_acl = (data.result && data.result[0]) || data;
						state.aclLoadedOnce = true;
					}
					renderSummary(page);
					renderPendingFocus();
				});
			}
		} else if (page.dataKey === "acl-summary") {
			readGet("acl-summary", "/_api/ss_acl", "json", function(ok, data) {
				if (ok) state.aclSummaryCache = (data && data.result && data.result[0]) || data || {};
				renderSummary(page);
			});
		}
		if (page.dataKey === "subscriptions" || page.id === "sub-defaults") {
			state.subLoading = true;
			state.subLastError = "";
			if (!state.profilesCache) renderSummary(page);
			readGet("subprof", "/_api/ss_subprof_", "json", function(ok, data) {
				state.subLoading = false;
				if (ok) {
					var raw = (data && data.result && data.result[0]) || data || {};
					var payload = typeof win.build_subscription_profiles_payload_from_dbus === "function"
						? win.build_subscription_profiles_payload_from_dbus(raw) : { items: parseProfilesFallback(raw) };
					state.profilesCache = payload.items || [];
					state.subLoadedAt = Date.now();
					state.subLastError = "";
				} else {
					state.subLastError = "网络或接口读取失败";
				}
				renderSummary(page);
			});
		}
		if (page.id === "history-logs") {
			safeGlobal("show_log_switch_panel");
			safeGlobal("get_log");
		} else {
			safeGlobal("hide_log_switch_panel");
		}
		if (page.id === "latency-test") safeGlobal("load_latency_cache");
		if (page.id === "node-editor" || page.id === "first-setup" || page.id === "cron-reboot" || page.id === "failover") safeGlobal("verifyFields");
		if (page.id === "dns-plan" || page.id === "chinadns" || page.id === "smartdns" || page.id === "dns-test" ||
			page.id === "check-settings" || page.id === "sub-defaults" || page.id === "cron-reboot" ||
			page.id === "webrtc" || page.id === "ipv6" || page.id === "versions-rules" || page.id === "failover") safeGlobal("update_visibility");
		if (page.id === "sub-defaults") applySubAdvancedVisibility();
		if (page.id === "wblist") {
			var wids = ["ss_wan_white_ip", "ss_wan_white_domain", "ss_wan_black_ip", "ss_wan_black_domain"];
			for (var i = 0; i < wids.length; i++) if (byId(wids[i])) safeGlobal("autoTextarea", [byId(wids[i]), 0, 400]);
		}
	}
	function syncApplyBar(page) {
		var dock = byId("fss4-apply-dock");
		var applyBtn = byId("apply_button");
		if (applyBtn && dock && applyBtn.parentNode !== dock) dock.appendChild(applyBtn);
		if (dock) dock.style.display = page.showApply ? "block" : "none";
		var failoverSave = byId("ss_failover_save");
		if (failoverSave) {
			failoverSave.style.display = page.id === "failover" ? "inline-block" : "none";
			if (win.Fss4Stage3) failoverSave.value = "预演本页设置";
		}
	}
	function updatePrimaryNav() {
		for (var i = 0; i < GROUPS.length; i++) {
			var g = GROUPS[i];
			var a = byId("fss4-nav-group-" + g.id);
			if (!a) continue;
			var active = g.id === state.currentGroupId;
			if (active) {
				a.classList.add("active");
				a.setAttribute("aria-current", "page");
			} else {
				a.classList.remove("active");
				a.setAttribute("aria-current", "false");
			}
		}
	}
	function renderSubNav() {
		var box = byId("fss4-subnav");
		if (!box || !state.currentGroupId) return;
		var g = GROUP_BY_ID[state.currentGroupId];
		var html = "";
		for (var i = 0; i < PAGES.length; i++) {
			var p = PAGES[i];
			if (p.group !== g.id) continue;
			var active = p.id === state.currentPageId;
			var inactiveShunt = g.id === "shunt" && !isMode7();
			var cls = "fss4-sub-link" + (active ? " active" : "") + (inactiveShunt ? " is-inactive" : "");
			html += '<a class="' + cls + '" href="#' + escapeHtml(p.hash) + '" data-fss4-hash="' + escapeHtml(p.hash) + '" aria-current="' + (active ? "page" : "false") + '">' +
				escapeHtml(p.title) + (inactiveShunt ? " [非活动]" : "") + '</a>';
		}
		box.innerHTML = html;
	}
	function renderPageModeTagAndNotice(page) {
		var tagEl = byId("fss4-mode-tag-" + page.id);
		var notice = byId("fss4-page-notice-" + page.id);
		var isShunt = page.group === "shunt";
		var curPlan = dnsPlanValue();
		var isInactiveDns = (page.id === "chinadns" && curPlan !== "1") || (page.id === "smartdns" && curPlan !== "2");
		if (tagEl) {
			if (isShunt) {
				tagEl.textContent = isMode7() ? "[活动] 模式 7" : "[非活动] 当前模式 " + modeValue();
				tagEl.className = "fss4-tag" + (!isMode7() ? " fss4-tag-warn" : "");
			} else if (isInactiveDns) {
				tagEl.textContent = "[非活动] 当前主方案：" + dnsPlanLabel(curPlan);
				tagEl.className = "fss4-tag fss4-tag-warn";
			} else {
				tagEl.textContent = serviceEnabled() ? "[已启用] 插件开关开启" : "[已停用] 插件开关关闭";
				tagEl.className = "fss4-tag" + (!serviceEnabled() ? " fss4-tag-warn" : "");
			}
		}
		if (!notice) return;
		var msg = "";
		if (isShunt && !isMode7()) {
			msg = "[非活动提示] 当前主模式为 " + modeTextForNotice(modeValue()) + "，节点分流（模式 7）未启用。按约定保留本入口供查看，原分流配置未被清空或改写；切换到模式 7 后才激活。";
		} else if (isShunt && isMode7() && !serviceEnabled()) {
			msg = "[非活动提示] 当前处于模式 7，但插件总开关已停用；分流规则尚未承载流量，状态采样保持暂停。";
		} else if (isInactiveDns) {
			var dnsName = page.id === "chinadns" ? "ChinaDNS-NG" : "SmartDNS";
			msg = "[非活动] 当前 DNS 主方案为 " + dnsPlanLabel(curPlan) + "，" + dnsName + " 专属表单行按主方案隐藏；原配置未被清空，可在 DNS 方案页（#dns）切换后编辑。";
		} else if (!serviceEnabled() && page.poll === "status") {
			msg = "[服务停用] 插件当前已停用，本页不启动状态轮询；开关状态与历史配置保持原样。";
		} else if (page.id === "node-library" && nodeCountInfo().total === 0) {
			msg = "[零节点] 当前没有节点。可前往首次配置或导入页添加节点；页面未自动弹出添加框、未触发任何写入。";
		}
		notice.textContent = msg;
		setVisible(notice, !!msg);
	}
	function modeTextForNotice(m) {
		return { "1": "GFW 黑名单（1）", "2": "大陆白名单（2）", "3": "游戏（3）", "5": "全局代理（5）", "7": "xray 分流（7）" }[m] || m;
	}
	function restoreSavedPageState(pageId) {
		var saved = state.pageState[pageId];
		if (!saved) return false;
		if (saved.filters) {
			for (var id in saved.filters) {
				if (!Object.prototype.hasOwnProperty.call(saved.filters, id)) continue;
				var el = byId(id);
				if (el) {
					if (saved.filters[id].value !== undefined) el.value = saved.filters[id].value;
					if (saved.filters[id].checked !== undefined) el.checked = saved.filters[id].checked;
				}
			}
		}
		if (pageId === "node-library") applyNodeFilter();
		if (pageId === "help") renderHelpResults();
		var pageEl = byId("fss4-page-" + pageId);
		var findByAttr = function(attrName, value) {
			if (!pageEl || !value) return null;
			var list = pageEl.querySelectorAll("[" + attrName + "]");
			for (var i = 0; i < list.length; i++) {
				if (getAttr(list[i], attrName) === value && isVisible(list[i])) return list[i];
			}
			return null;
		};
		var fe = findByAttr("data-fss4-focus-key", saved.focusKey) || findByAttr("data-fss4-help-key", saved.helpKey || saved.focusKey);
		if (!fe && saved.focusId) {
			var cand = byId(saved.focusId);
			if (cand && (!pageEl || containsNode(pageEl, cand)) && isVisible(cand)) fe = cand;
		}
		if (fe) focusNode(fe, true);
		state.lastRestoredFocus = {
			pageId: pageId, requestedFocusId: saved.focusId || "", requestedFocusKey: saved.focusKey || "",
			matched: !!fe, matchedId: fe ? (getAttr(fe, "id") || "") : "", matchedFocusKey: fe ? (getAttr(fe, "data-fss4-focus-key") || "") : ""
		};
		scrollToPos(saved.scrollX || 0, saved.scrollY || 0);
		var gen = state.loadGen;
		setManagedTimer("scroll-restore", pageId, function() {
			if (gen === state.loadGen) scrollToPos(saved.scrollX || 0, saved.scrollY || 0);
		}, 0);
		logAction("state-restored", pageId + ":scroll=" + (saved.scrollY || 0));
		return true;
	}
	function focusFreshPageHeading(page) {
		var heading = byId("fss4-title-" + page.id);
		if (heading) focusNode(heading, true);
		if (state.rootEl && typeof state.rootEl.scrollIntoView === "function") {
			try { state.rootEl.scrollIntoView({ block: "start", behavior: "auto" }); } catch (e) { scrollToPos(0, 0); }
		}
	}
	function applyResolved(resolved, opts) {
		opts = opts || {};
		var page = PAGE_BY_ID[resolved.pageId];
		if (!page || !state.started) return false;
		if (opts.pendingFocus) state.pendingFocus = opts.pendingFocus;
		if (state.currentPageId === page.id && state.currentHash === resolved.fullHash) {
			if (opts.pendingFocus || resolved.params.field || resolved.params.focus) {
				state.pendingFocus = opts.pendingFocus || { pageId: page.id, fieldId: resolved.params.field || resolved.params.focus || "", condition: "" };
				renderPendingFocus();
			}
			renderSubNav();
			return true;
		}
		if (state.currentPageId === page.id) {
			state.currentHash = resolved.fullHash;
			state.currentParams = resolved.params || {};
			renderBreadcrumb();
			if (state.pendingFocus) {
				var doneSoft = renderPendingFocus();
				if (doneSoft || !state.pendingFocus.fieldId) state.pendingFocus = null;
			} else if (resolved.params.field || resolved.params.focus) {
				focusField(resolved.params.field || resolved.params.focus, { condition: resolved.params.field });
			}
			return true;
		}
		var prevId = state.currentPageId;
		if (prevId) capturePageState(prevId);
		teardownRuntime();
		for (var i = 0; i < PAGES.length; i++) setVisible(byId("fss4-page-" + PAGES[i].id), false);
		state.currentPageId = page.id;
		state.currentHash = resolved.fullHash;
		state.currentParams = resolved.params || {};
		state.currentGroupId = page.group;
		state.lastGroupPage[page.group] = page.id;
		state.pendingFocus = opts.pendingFocus || null;
		setVisible(byId("fss4-page-" + page.id), true);
		if (byId("fss4-condition-" + page.id)) setVisible(byId("fss4-condition-" + page.id), false);
		if (page.id === "node-editor" && byId("fss4-config-limitation")) setVisible(byId("fss4-config-limitation"), false);
		updatePrimaryNav();
		renderSubNav();
		renderPageModeTagAndNotice(page);
		renderBreadcrumb();
		syncApplyBar(page);
		renderSummary(page);
		onEnterPage(page);
		startPageRuntime(page);
		logAction("enter", page.id + (resolved.legacyTab !== null ? " from legacy " + resolved.legacyTab : ""));
		if (state.pendingFocus) {
			var okFocus = renderPendingFocus();
			if (okFocus || !state.pendingFocus.fieldId) state.pendingFocus = null;
		} else if (resolved.params.limitation) {
			var lim = byId("fss4-config-limitation");
			if (lim) {
				lim.textContent = "[版本限制] " + limitationForKey(resolved.params.limitation);
				setVisible(lim, true);
			}
			focusField("", { anchorId: "fss4-config-limitation", condition: limitationForKey(resolved.params.limitation) });
		} else if (resolved.params.field || resolved.params.focus || resolved.params.anchor) {
			state.pendingFocus = {
				pageId: page.id,
				fieldId: resolved.params.field || resolved.params.focus || "",
				anchorId: resolved.params.anchor || "",
				condition: "由链接指定定位字段；若条件未展开则只说明触发条件，不改动配置。",
				token: ++state.focusToken
			};
			var okParamFocus = renderPendingFocus();
			if (okParamFocus || !state.pendingFocus.fieldId) state.pendingFocus = null;
		} else if (opts.isBack || opts.isForward || opts.fromHistory) {
			if (!restoreSavedPageState(page.id)) focusFreshPageHeading(page);
		} else {
			focusFreshPageHeading(page);
		}
		return true;
	}
	function renderBreadcrumb() {
		var el = byId("fss4-breadcrumb");
		var page = PAGE_BY_ID[state.currentPageId];
		if (!el || !page) return;
		var extra = "";
		if (state.legacyOriginLabel) extra = "（旧「" + state.legacyOriginLabel + "」入口映射）";
		el.textContent = GROUP_BY_ID[page.group].title + " / " + page.title + " " + (state.currentHash || ("#" + page.hash)) + extra;
	}
	function writeBrowserHash(fullHash, replace) {
		if (!loc) return;
		if (loc.hash === fullHash) return;
		if (hist && (replace ? typeof hist.replaceState === "function" : typeof hist.pushState === "function")) {
			try {
				if (replace) hist.replaceState({ fss4: true }, "", fullHash);
				else hist.pushState({ fss4: true }, "", fullHash);
				return;
			} catch (e) {}
		}
		loc.hash = fullHash;
	}
	function computeDefaultPageId() {
		if (nodeCountInfo().total === 0) return "first-setup";
		if (isMode7()) return "shunt-rules";
		var cb = byId("ss_basic_tablet");
		var pref = (cb && typeof cb.checked === "boolean") ? (cb.checked ? "1" : "0") : String(dbSs().ss_basic_tablet || "0");
		return pref === "1" ? "node-library" : "plan-overview";
	}
	function navigateHash(rawHash, opts) {
		opts = opts || {};
		if (!state.started) return false;
		var resolved = resolveRoute(rawHash, { defaultPageId: computeDefaultPageId() });
		if (opts.pendingFocus) state.pendingFocus = opts.pendingFocus;
		if (!opts.fromHistory) {
			writeBrowserHash(resolved.fullHash, !!opts.replace);
			if (opts.replace && state.trailIndex >= 0) {
				state.trail[state.trailIndex] = resolved.fullHash;
			} else if (!(state.trailIndex >= 0 && state.trail[state.trailIndex] === resolved.fullHash)) {
				state.trail = state.trail.slice(0, state.trailIndex + 1);
				state.trail.push(resolved.fullHash);
				state.trailIndex = state.trail.length - 1;
			}
			if (resolved.legacyTab !== null && resolved.legacyTab !== undefined) state.legacyOriginLabel = LEGACY_BY_INDEX[resolved.legacyTab].label;
			else state.legacyOriginLabel = "";
		}
		return applyResolved(resolved, opts);
	}
	function openLegacyTab(index, opts) {
		var lt = LEGACY_BY_INDEX[String(index)];
		if (!lt) return navigateHash("#home", opts);
		state.legacyOriginLabel = lt.label;
		var targetHash = "#" + PAGE_BY_ID[lt.pageId].hash;
		navigateHash(targetHash, opts || {});
		state.legacyOriginLabel = lt.label;
		renderBreadcrumb();
		return true;
	}
	function openGroup(groupId) {
		var g = GROUP_BY_ID[groupId];
		if (!g) return false;
		var targetId = state.lastGroupPage[groupId] || g.defaultPage;
		state.legacyOriginLabel = "";
		return navigateHash("#" + PAGE_BY_ID[targetId].hash);
	}
	function syncTrailFromBrowser(fullHash) {
		if (state.trailIndex >= 0 && state.trail[state.trailIndex] === fullHash) return {};
		for (var i = state.trailIndex - 1; i >= 0; i--) {
			if (state.trail[i] === fullHash) {
				state.trailIndex = i;
				return { isBack: true };
			}
		}
		for (var j = state.trailIndex + 1; j < state.trail.length; j++) {
			if (state.trail[j] === fullHash) {
				state.trailIndex = j;
				return { isForward: true };
			}
		}
		state.trail = state.trail.slice(0, state.trailIndex + 1);
		state.trail.push(fullHash);
		state.trailIndex = state.trail.length - 1;
		return {};
	}
	function onHashChange() {
		if (!state.started) return;
		var raw = loc.hash || "";
		var resolved = resolveRoute(raw, { defaultPageId: computeDefaultPageId() });
		if (resolved.fullHash === state.currentHash && state.currentPageId === resolved.pageId) {
			if (raw !== resolved.fullHash) writeBrowserHash(resolved.fullHash, true);
			return;
		}
		if (resolved.fullHash !== raw) writeBrowserHash(resolved.fullHash, true);
		var dir = syncTrailFromBrowser(resolved.fullHash);
		applyResolved(resolved, { fromHistory: !!(dir.isBack || dir.isForward), isBack: !!dir.isBack, isForward: !!dir.isForward });
	}
	function goBack() {
		if (state.modalOpen) { closeUpgradeModal("later"); return false; }
		if (state.trailIndex > 0) {
			var target = state.trail[state.trailIndex - 1];
			state.trailIndex--;
			applyResolved(resolveRoute(target, { defaultPageId: computeDefaultPageId() }), { fromHistory: true, isBack: true });
			var usedNative = false;
			if (hist && typeof hist.back === "function") {
				try { hist.back(); usedNative = true; } catch (e) { usedNative = false; }
			}
			if (!usedNative) writeBrowserHash(target, false);
			return true;
		}
		var returnTo = state.currentParams && state.currentParams.return;
		return navigateHash(returnTo || "#home", { replace: false });
	}
	function goForward() {
		if (state.trailIndex + 1 < state.trail.length) {
			var target = state.trail[state.trailIndex + 1];
			state.trailIndex++;
			applyResolved(resolveRoute(target, { defaultPageId: computeDefaultPageId() }), { fromHistory: true, isForward: true });
			var usedNative = false;
			if (hist && typeof hist.forward === "function") {
				try { hist.forward(); usedNative = true; } catch (e) { usedNative = false; }
			}
			if (!usedNative) writeBrowserHash(target, false);
			return true;
		}
		return false;
	}
	function syncMode() {
		state.lastModeValue = modeValue();
		var page = PAGE_BY_ID[state.currentPageId];
		if (!page) return;
		renderSubNav();
		renderPageModeTagAndNotice(page);
		if (page.group === "shunt") {
			if (!isMode7()) clearManagedTimer("poll-shunt");
			else if (page.poll === "shunt" && !state.timers["poll-shunt"]) startPageRuntime(page);
			renderSummary(page);
		}
		logAction("mode-sync", "mode=" + modeValue() + ":page=" + page.id);
	}
	function onModeSelected(nextMode) {
		syncMode();
		if (String(nextMode) === "7") {
			var page = PAGE_BY_ID[state.currentPageId];
			if (!page || page.group !== "shunt") navigateHash("#rules");
		}
	}
	function showUpgradeNotice(opts) {
		opts = opts || {};
		var mask = byId("fss4-modal-mask");
		if (!mask) return false;
		if (state.modalOpen) return true;
		state.modalOpen = true;
		state.modalKind = "upgrade";
		state.upgradeModalState = "open";
		state.modalReturnFocus = (doc.activeElement && doc.activeElement !== doc.body) ? doc.activeElement : byId("fss4-title-" + state.currentPageId);
		var legacyCount = 0;
		var ss = dbSs();
		for (var k in ss) if (Object.prototype.hasOwnProperty.call(ss, k) && k.indexOf("ssconf_basic_name_") === 0) legacyCount++;
		var schema = String(dbFss().fss_data_schema || "1");
		byId("fss4-modal-title").textContent = "节点数据升级与兼容备份";
		byId("fss4-modal-body").innerHTML =
			'<p>当前节点存储格式：<strong>schema ' + escapeHtml(schema) + '</strong>；旧格式节点字段组：<strong>' + legacyCount + '</strong> 组。</p>' +
			'<p>兼容约定：打开、切页、关闭提醒和“稍后处理”均不会执行迁移、身份回填或计划重建。只有“下载旧版兼容备份”会在你的点击后导出兼容文件，且不会替你确认新关系。</p>';
		setVisible(mask, true);
		var laterBtn = byId("fss4-modal-later");
		focusNode(laterBtn, true);
		logAction("modal-open", "upgrade:auto=" + (!!opts.auto));
		return true;
	}
	function closeUpgradeModal(action) {
		if (!state.modalOpen) return false;
		var mask = byId("fss4-modal-mask");
		if (mask) setVisible(mask, false);
		state.modalOpen = false;
		state.modalKind = "";
		state.upgradeModalState = action || "close";
		var returnFocus = state.modalReturnFocus;
		state.modalReturnFocus = null;
		if (action === "download") {
			logAction("upgrade-download", "explicit-user-click");
			safeGlobal("download_route_file", [1]);
		} else {
			logAction("upgrade-dismiss", action || "close");
		}
		if (action === "back") {
			if (state.trailIndex > 0) {
				goBack();
				return true;
			}
			if (state.currentPageId !== "plan-overview") {
				navigateHash("#home", { replace: true });
				return true;
			}
		}
		if (returnFocus && returnFocus.parentNode && isVisible(returnFocus)) focusNode(returnFocus, true);
		else if (PAGE_BY_ID[state.currentPageId]) focusFreshPageHeading(PAGE_BY_ID[state.currentPageId]);
		return true;
	}
	function containsNode(container, node) {
		if (!container || !node) return false;
		if (typeof container.contains === "function") return container.contains(node);
		var cur = node;
		while (cur) { if (cur === container) return true; cur = cur.parentNode; }
		return false;
	}
	function getFocusable(container) {
		if (!container || !container.querySelectorAll) return [];
		var nodes = container.querySelectorAll("a[href], button, input, select, textarea, [tabindex]");
		var list = [];
		for (var i = 0; i < nodes.length; i++) {
			var n = nodes[i];
			if (n.disabled || getAttr(n, "disabled") !== null) continue;
			if (lower(getAttr(n, "type") || "") === "hidden") continue;
			if (getAttr(n, "tabindex") === "-1") continue;
			if (isVisible(n)) list.push(n);
		}
		return list;
	}
	function classHasToken(el, token) {
		return (" " + String(el && el.className || "") + " ").indexOf(" " + token + " ") !== -1;
	}
	function isLayerToast(el) {
		return !!(el && (classHasToken(el, "layui-layer-msg") || classHasToken(el, "layui-layer-tips") || classHasToken(el, "layui-layer-loading")));
	}
	function activeLayerDialog() {
		var layers = doc.querySelectorAll(".layui-layer");
		for (var i = layers.length - 1; i >= 0; i--) {
			if (isLayerToast(layers[i])) continue;
			if (isVisible(layers[i])) return layers[i];
		}
		return null;
	}
	function registerExternalDialog(id, closeFn) {
		if (!id) return false;
		var sid = String(id);
		for (var i = 0; i < state.externalDialogs.length; i++) {
			if (state.externalDialogs[i].id === sid) {
				state.externalDialogs[i].closeFn = typeof closeFn === "function" ? closeFn : null;
				return true;
			}
		}
		state.externalDialogs.push({ id: sid, closeFn: typeof closeFn === "function" ? closeFn : null });
		return true;
	}
	function unregisterExternalDialog(id) {
		var sid = String(id || "");
		state.externalDialogs = state.externalDialogs.filter(function(item) { return item.id !== sid; });
	}
	function findExternalDialogEntry(id) {
		for (var i = state.externalDialogs.length - 1; i >= 0; i--) {
			if (state.externalDialogs[i].id === id) return state.externalDialogs[i];
		}
		return null;
	}
	function pushDialogTrigger(el) {
		state.dialogTriggerStack.push(el || null);
		if (state.dialogTriggerStack.length > 20) state.dialogTriggerStack.shift();
	}
	function notifyDialogOpened(triggerEl) {
		pushDialogTrigger(triggerEl || doc.activeElement || null);
		focusDialogIfOpened();
	}
	function activeDialogContainer() {
		if (state.modalOpen) return byId("fss4-modal-mask");
		for (var e = state.externalDialogs.length - 1; e >= 0; e--) {
			var extEl = byId(state.externalDialogs[e].id);
			if (extEl && isVisible(extEl)) return extEl;
		}
		for (var b = 0; b < BUILTIN_EXTERNAL_DIALOG_IDS.length; b++) {
			var bEl = byId(BUILTIN_EXTERNAL_DIALOG_IDS[b]);
			if (bEl && isVisible(bEl)) return bEl;
		}
		var layerEl = activeLayerDialog();
		if (layerEl) return layerEl;
		for (var i = 0; i < LEGACY_OVERLAYS.length; i++) {
			var item = LEGACY_OVERLAYS[i];
			var el = byId(item.id);
			if (item.id === "overDiv") {
				if (isOverDivVisible(el)) return el;
			} else if (el && isVisible(el)) {
				return el;
			}
		}
		return null;
	}
	function restoreDialogFocus() {
		while (state.dialogTriggerStack.length) {
			var candidate = state.dialogTriggerStack.pop();
			if (candidate && candidate.parentNode && isVisible(candidate)) {
				focusNode(candidate, true);
				return true;
			}
		}
		if (doc.activeElement && doc.activeElement !== doc.body && isVisible(doc.activeElement) && !containsNode(byId("fss4-modal-mask"), doc.activeElement)) {
			return true;
		}
		if (state.currentPageId) { focusFreshPageHeading(PAGE_BY_ID[state.currentPageId]); return true; }
		return false;
	}
	function focusDialogIfOpened() {
		var dlg = activeDialogContainer();
		if (!dlg) return false;
		if (containsNode(dlg, doc.activeElement)) return true;
		var focusables = getFocusable(dlg);
		if (focusables.length) { focusNode(focusables[0], true); return true; }
		dlg.setAttribute("tabindex", "-1");
		focusNode(dlg, true);
		return true;
	}
	function closeDialogContainer(dlg) {
		if (!dlg) return false;
		if (state.modalOpen || containsNode(byId("fss4-modal-mask"), dlg)) { closeUpgradeModal("escape"); return true; }
		var id = getAttr(dlg, "id") || "";
		var ext = id ? findExternalDialogEntry(id) : null;
		if (ext || BUILTIN_EXTERNAL_DIALOG_IDS.indexOf(id) !== -1) {
			clearManagedTimer("dialog-focus");
			state.closingDialogGuard = true;
			try {
				if (ext && typeof ext.closeFn === "function") {
					try { ext.closeFn(dlg); } catch (e0) {}
				} else {
					var closeBtn = dlg.querySelector && dlg.querySelector("[data-fss4-modal-close], .fss4-modal-close");
					if (closeBtn && typeof closeBtn.click === "function") closeBtn.click();
					else setVisible(dlg, false);
				}
			} finally {
				state.closingDialogGuard = false;
			}
			restoreDialogFocus();
			return true;
		}
		if (classHasToken(dlg, "layui-layer") || closestWithin(dlg, function(n) { return classHasToken(n, "layui-layer"); }, null)) {
			var layerRoot = classHasToken(dlg, "layui-layer") ? dlg : closestWithin(dlg, function(n) { return classHasToken(n, "layui-layer"); }, null);
			var m = /^layui-layer(\d+)$/.exec(layerRoot.id || "");
			clearManagedTimer("dialog-focus");
			state.closingDialogGuard = true;
			try {
				if (m && win.layer && typeof win.layer.close === "function") {
					try { win.layer.close(parseInt(m[1], 10)); } catch (e) {}
				} else {
					var layerCloseBtn = layerRoot.querySelectorAll(".layui-layer-close");
					if (layerCloseBtn.length && layerCloseBtn[0].click) layerCloseBtn[0].click();
				}
			} finally {
				state.closingDialogGuard = false;
			}
			restoreDialogFocus();
			return true;
		}
		if (id === "overDiv") {
			clearManagedTimer("dialog-focus");
			closeOverDiv();
			restoreDialogFocus();
			return true;
		}
		var fn = null;
		for (var i = 0; i < LEGACY_OVERLAYS.length; i++) {
			if (LEGACY_OVERLAYS[i].id === id) { fn = LEGACY_OVERLAYS[i].closeFn; break; }
		}
		if (id === "dns_status_div") state.dnsTestActive = false;
		if (fn && typeof win[fn] === "function") {
			clearManagedTimer("dialog-focus");
			state.closingDialogGuard = true;
			try { win[fn](); } catch (e2) {} finally { state.closingDialogGuard = false; }
			restoreDialogFocus();
			return true;
		}
		return false;
	}
	function onDocKeyDown(e) {
		if (!state.started || !e) return;
		var key = e.key || (e.keyCode === 27 ? "Escape" : (e.keyCode === 9 ? "Tab" : (e.keyCode === 13 ? "Enter" : "")));
		if (key === "Enter" && e.target && getAttr(e.target, "id") === "fss4-help-search") {
			if (e.preventDefault) e.preventDefault();
			renderHelpResults();
			if (state.helpResults.length) locateHelpKey(state.helpResults[0].key);
			return;
		}
		if (key !== "Escape" && key !== "Esc" && key !== "Tab") return;
		var dlg = activeDialogContainer();
		if (!dlg) return;
		if (key === "Escape" || key === "Esc") {
			if (e.preventDefault) e.preventDefault();
			if (e.stopPropagation) e.stopPropagation();
			closeDialogContainer(dlg);
			return;
		}
		var focusables = getFocusable(dlg);
		var active = doc.activeElement;
		var idx = focusables.indexOf(active);
		if (!focusables.length) {
			if (e.preventDefault) e.preventDefault();
			dlg.setAttribute("tabindex", "-1");
			focusNode(dlg, true);
			return;
		}
		if (e.shiftKey) {
			if (idx <= 0 || !containsNode(dlg, active)) {
				if (e.preventDefault) e.preventDefault();
				focusNode(focusables[focusables.length - 1], true);
			}
		} else if (idx === focusables.length - 1 || idx === -1) {
			if (e.preventDefault) e.preventDefault();
			focusNode(focusables[0], true);
		}
	}
	function registerWrappedHook(target, prop, wrapped, orig) {
		state.wrappedHooks.push({ target: target, prop: prop, wrapped: wrapped, orig: orig });
		target[prop] = wrapped;
	}
	function uninstallDialogHooks() {
		for (var i = state.wrappedHooks.length - 1; i >= 0; i--) {
			var h = state.wrappedHooks[i];
			if (h && h.target && h.target[h.prop] === h.wrapped) {
				h.target[h.prop] = h.orig;
			}
		}
		state.wrappedHooks = [];
		state.wrappersInstalled = false;
		state.openLayerIds = {};
		state.openingDialogDepth = 0;
		state.closingDialogGuard = false;
	}
	function installDialogHooks() {
		if (state.wrappersInstalled) return;
		state.wrappersInstalled = true;
		function wrapFn(name, kind) {
			var orig = win[name];
			if (typeof orig !== "function" || orig.__fss4NavKind) return;
			var wrapped = function() {
				if (name === "openssHint" && arguments[1] === 1) {
					return orig.apply(this, arguments);
				}
				var out;
				if (kind === "open") {
					if (state.openingDialogDepth === 0) pushDialogTrigger(doc.activeElement || null);
					if (name === "dns_test") state.dnsTestActive = true;
					state.openingDialogDepth++;
					try {
						out = orig.apply(this, arguments);
					} finally {
						state.openingDialogDepth--;
					}
					focusDialogIfOpened();
					setManagedTimer("dialog-focus", state.currentPageId, function() {
						if (!state.modalOpen) focusDialogIfOpened();
					}, 0);
				} else {
					if (name === "close_dns_status") state.dnsTestActive = false;
					out = orig.apply(this, arguments);
					clearManagedTimer("dialog-focus");
					if (!state.closingDialogGuard) restoreDialogFocus();
				}
				return out;
			};
			wrapped.__fss4NavKind = kind;
			wrapped.__fss4NavOrig = orig;
			registerWrappedHook(win, name, wrapped, orig);
		}
		var openers = ["Add_profile", "edit_conf_table", "open_node_card_editor", "open_subscription_manager", "open_node_card_qrcode",
			"open_latency_sett", "get_proc_status", "dns_test", "lookup_status_log", "open_shunt_custom_presets_manager", "pop_help", "openssHint"];
		for (var i = 0; i < openers.length; i++) wrapFn(openers[i], "open");
		for (var j = 0; j < LEGACY_OVERLAYS.length; j++) {
			if (LEGACY_OVERLAYS[j].closeFn) wrapFn(LEGACY_OVERLAYS[j].closeFn, "close");
		}
		if (win.layer && typeof win.layer.open === "function" && !win.layer.open.__fss4NavKind) {
			var origLayerOpen = win.layer.open;
			var wrappedLayerOpen = function(opts) {
				var prevFocus = doc.activeElement || null;
				var idx = origLayerOpen.apply(this, arguments);
				var lel = byId("layui-layer" + idx);
				var toast = isLayerToast(lel) || (opts && (opts.type === 3 || opts.type === 4 || (opts.skin && String(opts.skin).indexOf("msg") !== -1)));
				if (!toast) {
					state.openLayerIds[String(idx)] = true;
					if (state.openingDialogDepth === 0) pushDialogTrigger(prevFocus);
					var focusInLayer = function() {
						var curEl = byId("layui-layer" + idx) || activeLayerDialog();
						if (!curEl || isLayerToast(curEl) || !isVisible(curEl)) return;
						if (containsNode(curEl, doc.activeElement)) return;
						var f = getFocusable(curEl);
						if (f.length) focusNode(f[0], true);
						else { curEl.setAttribute("tabindex", "-1"); focusNode(curEl, true); }
					};
					focusInLayer();
					setManagedTimer("dialog-focus", state.currentPageId, focusInLayer, 0);
				}
				return idx;
			};
			wrappedLayerOpen.__fss4NavKind = "open";
			wrappedLayerOpen.__fss4NavOrig = origLayerOpen;
			registerWrappedHook(win.layer, "open", wrappedLayerOpen, origLayerOpen);
		}
		if (win.layer && typeof win.layer.close === "function" && !win.layer.close.__fss4NavKind) {
			var origLayerClose = win.layer.close;
			var wrappedLayerClose = function(idx) {
				var key = String(idx);
				var lel = byId("layui-layer" + idx);
				var wasDialog = !!state.openLayerIds[key] || (!!lel && !isLayerToast(lel));
				delete state.openLayerIds[key];
				var out = origLayerClose.apply(this, arguments);
				if (wasDialog && state.openingDialogDepth === 0 && !state.closingDialogGuard) {
					clearManagedTimer("dialog-focus");
					restoreDialogFocus();
				}
				return out;
			};
			wrappedLayerClose.__fss4NavKind = "close";
			wrappedLayerClose.__fss4NavOrig = origLayerClose;
			registerWrappedHook(win.layer, "close", wrappedLayerClose, origLayerClose);
		}
		if (win.layer && typeof win.layer.closeAll === "function" && !win.layer.closeAll.__fss4NavKind) {
			var origLayerCloseAll = win.layer.closeAll;
			var wrappedLayerCloseAll = function(type) {
				var isToastOnly = type === "loading" || type === "tips" || type === "msg";
				var hadDialog = !isToastOnly && (Object.keys(state.openLayerIds).length > 0 || !!activeLayerDialog());
				if (!isToastOnly) state.openLayerIds = {};
				var out = origLayerCloseAll.apply(this, arguments);
				if (hadDialog && state.openingDialogDepth === 0 && !state.closingDialogGuard) {
					clearManagedTimer("dialog-focus");
					restoreDialogFocus();
				}
				return out;
			};
			wrappedLayerCloseAll.__fss4NavKind = "close";
			wrappedLayerCloseAll.__fss4NavOrig = origLayerCloseAll;
			registerWrappedHook(win.layer, "closeAll", wrappedLayerCloseAll, origLayerCloseAll);
		}
	}
	function openFocusedNodeQr(explicitNodeId) {
		var noteEl = byId("fss4-node-action-note");
		function showNote(text) {
			if (noteEl) { noteEl.textContent = text; setVisible(noteEl, true); focusNode(noteEl, true); }
		}
		var cb = byId("ss_basic_qrcode");
		var qrEnabled = cb ? !!cb.checked : String(dbSs().ss_basic_qrcode || "1") !== "0";
		if (!qrEnabled) {
			showNote("[二维码未开启] 显示与排序中的“开启生成二维码功能”处于关闭状态；本操作不会替你修改该偏好。可在显示与排序页调整。");
			return false;
		}
		var sel = byId("ssconf_basic_node");
		var nodeId = trim(explicitNodeId || (sel && sel.value) || "");
		if (!nodeId) {
			showNote("[未选择节点] 请先在节点库中明确选择一个节点再打开二维码（不会静默回退到首个节点）。");
			if (win.layer && typeof win.layer.msg === "function") {
				try { win.layer.msg("请先明确选择一个节点后再生成二维码"); } catch (e) {}
			}
			return false;
		}
		showNote("[二维码] 已为定位节点 " + nodeId + " 打开原二维码面板（关闭后清理展示）。");
		if (noteEl) noteEl.setAttribute("tabindex", "-1");
		safeGlobal("open_node_card_qrcode", [nodeId]);
		return true;
	}
	function openXraySecurityOverlay() {
		var sel = byId("ssconf_basic_node");
		var nodeId = sel && sel.value;
		if (nodeId && typeof win.edit_conf_table === "function") win.edit_conf_table(String(nodeId));
		else if (typeof win.Add_profile === "function") win.Add_profile();
		else safeGlobal("Add_profile");
		var field = byId("ss_node_table_xray_network_security");
		if (field && isVisible(field)) {
			focusNode(field, true);
			return true;
		}
		focusDialogIfOpened();
		if (win.layer && typeof win.layer.msg === "function") {
			try { win.layer.msg("当前协议未展开底层传输安全项（需 VMess/VLESS 且关闭 JSON 配置），未更改协议或配置"); } catch (e) {}
		}
		return true;
	}
	function runAction(action, sourceEl) {
		logAction("action", action);
		switch (action) {
		case "back": return goBack();
		case "forward": return goForward();
		case "help-search": renderHelpResults(); return true;
		case "help-clear":
			if (byId("fss4-help-search")) { byId("fss4-help-search").value = ""; focusNode(byId("fss4-help-search"), true); }
			state.helpQuery = "";
			renderHelpResults();
			return true;
		case "upgrade-open": return showUpgradeNotice({ auto: false });
		case "dismiss-migration-banner":
			state.migrationBannerDismissed = true;
			if (PAGE_BY_ID[state.currentPageId]) renderSummary(PAGE_BY_ID[state.currentPageId]);
			return true;
		case "dismiss-reference-notice":
			state.referenceNoticeDismissed = true;
			if (PAGE_BY_ID[state.currentPageId]) renderSummary(PAGE_BY_ID[state.currentPageId]);
			return true;
		case "open-subscription":
			win.subscribeManagerActiveTab = "profiles";
			safeGlobal("handle_subscription_manager_tab", ["profiles"]);
			safeGlobal("open_subscription_manager");
			return true;
		case "subscription-tab-uri":
			win.subscribeManagerActiveTab = "uri";
			safeGlobal("handle_subscription_manager_tab", ["uri"]);
			safeGlobal("open_subscription_manager");
			return true;
		case "subscription-tab-yaml":
			win.subscribeManagerActiveTab = "yaml";
			safeGlobal("handle_subscription_manager_tab", ["yaml"]);
			safeGlobal("open_subscription_manager");
			return true;
		case "open-subscription-log":
			win.current_log_view = "subscribe";
			return navigateHash("#logs");
		case "add-node": safeGlobal("Add_profile"); return true;
		case "node-qrcode": return openFocusedNodeQr(sourceEl && getAttr(sourceEl, "data-fss4-node-id"));
		case "clear-node-filter":
			if (byId("fss4-node-filter")) { byId("fss4-node-filter").value = ""; focusNode(byId("fss4-node-filter"), true); }
			if (byId("fss4-node-filter-kind")) byId("fss4-node-filter-kind").value = "all";
			state.nodeFilter = { q: "", kind: "all" };
			applyNodeFilter();
			return true;
		case "focus-xray-anchor":
			return focusField("ss_basic_xray_network_security", {
				anchorId: "fss4-xray-security-anchor",
				condition: "Xray 传输安全统一入口（#96）：协议为 VMess/VLESS 且 JSON 配置关闭时显示传输安全控件。"
			});
		case "edit-node-overlay": return openXraySecurityOverlay();
		case "custom-presets": safeGlobal("open_shunt_custom_presets_manager"); return true;
		case "latency-settings": safeGlobal("open_latency_sett"); return true;
		case "latency-start": safeGlobal("test_latency_now", [2]); return true;
		case "latency-stop": safeGlobal("stop_latency_batch"); return true;
		case "proc-status": safeGlobal("get_proc_status"); return true;
		case "help-modal": safeGlobal("pop_help"); return true;
		case "version-hint": safeGlobal("openssHint", [0]); return true;
		case "softcenter": safeGlobal("reload_Soft_Center"); return true;
		case "plugin-update": safeGlobal("update_ss"); return true;
		case "locate-acl-match":
			focusField("ss_acl_match", { condition: "匹配方式（ss_acl_match）：auto / mac / ip / ip_mac；定位不修改值。" });
			return true;
		case "locate-ipv4-only":
			state.legacyOriginLabel = "";
			return navigateHash("#dns", { pendingFocus: { pageId: "dns-plan", fieldId: "ss_basic_node_ipv4_only", condition: "节点域名仅解析 IPv4（位于 DNS 方案页，四包可用；不改变业务 IPv6）。", token: ++state.focusToken } });
		case "locate-chng-ipv6":
			return navigateHash("#china?field=ss_basic_chng_ipv6_drop_proxy");
		case "download-dig": safeGlobal("download_route_file", [10]); return true;
		case "download-resolv": safeGlobal("download_route_file", [11]); return true;
		case "download-foreign": safeGlobal("download_route_file", [6]); return true;
		case "download-china": safeGlobal("download_route_file", [7]); return true;
		case "log-plugin": safeGlobal("switch_log_view", ["plugin"]); return true;
		case "log-subscribe": safeGlobal("switch_log_view", ["subscribe"]); return true;
		case "toggle-sub-advanced":
			state.subAdvExpanded = !state.subAdvExpanded;
			applySubAdvancedVisibility();
			renderSummary(PAGE_BY_ID["sub-defaults"]);
			return true;
		default: return false;
		}
	}
	function onRootClick(e) {
		var target = e.target || e.srcElement;
		var helpEl = closestAttr(target, "data-fss4-help-key", state.rootEl);
		if (helpEl) { if (e.preventDefault) e.preventDefault(); focusNode(helpEl, true); locateHelpKey(getAttr(helpEl, "data-fss4-help-key")); return; }
		var actEl = closestAttr(target, "data-fss4-action", state.rootEl);
		if (actEl) { if (e.preventDefault) e.preventDefault(); runAction(getAttr(actEl, "data-fss4-action"), actEl); return; }
		var grpEl = closestAttr(target, "data-fss4-group", state.rootEl);
		if (grpEl) { if (e.preventDefault) e.preventDefault(); state.legacyOriginLabel = ""; openGroup(getAttr(grpEl, "data-fss4-group")); return; }
		var legEl = closestAttr(target, "data-fss4-legacy-tab", state.rootEl);
		if (legEl) { if (e.preventDefault) e.preventDefault(); openLegacyTab(parseInt(getAttr(legEl, "data-fss4-legacy-tab"), 10)); return; }
		var hashEl = closestAttr(target, "data-fss4-hash", state.rootEl);
		if (hashEl) {
			if (e.preventDefault) e.preventDefault();
			state.legacyOriginLabel = "";
			var h = getAttr(hashEl, "data-fss4-hash");
			navigateHash(h.charAt(0) === "#" ? h : "#" + h);
		}
	}
	function onRootInput(e) {
		var target = e.target;
		if (!target) return;
		var id = getAttr(target, "id");
		if (id === "fss4-help-search") renderHelpResults();
		else if (id === "fss4-node-filter") applyNodeFilter();
	}
	function onRootChange(e) {
		var target = e.target;
		if (!target) return;
		var id = getAttr(target, "id");
		if (id === "fss4-node-filter-kind") applyNodeFilter();
		if (id === "ss_basic_dns_plan" && PAGE_BY_ID[state.currentPageId]) {
			renderPageModeTagAndNotice(PAGE_BY_ID[state.currentPageId]);
			renderSummary(PAGE_BY_ID[state.currentPageId]);
		}
		if (PAGE_BY_ID[state.currentPageId] && (state.currentPageId === "cron-reboot" || state.currentPageId === "node-display")) {
			renderSummary(PAGE_BY_ID[state.currentPageId]);
		}
	}
	function onModalClick(e) {
		var id = getAttr(e.target, "id") || (e.target && e.target.parentNode ? getAttr(e.target.parentNode, "id") : "");
		if (id === "fss4-modal-download") closeUpgradeModal("download");
		else if (id === "fss4-modal-later") closeUpgradeModal("later");
		else if (id === "fss4-modal-back") closeUpgradeModal("back");
	}
	function bindEvents() {
		if (state.eventsBound) return;
		state.eventsBound = true;
		state.rootEl.addEventListener("click", onRootClick, false);
		state.rootEl.addEventListener("input", onRootInput, false);
		state.rootEl.addEventListener("change", onRootChange, false);
		if (byId("fss4-modal-mask")) byId("fss4-modal-mask").addEventListener("click", onModalClick, false);
		doc.addEventListener("keydown", onDocKeyDown, true);
		win.addEventListener("hashchange", onHashChange, false);
		win.addEventListener("popstate", onHashChange, false);
		win.addEventListener("pagehide", onPageHide, false);
		win.addEventListener("pageshow", onPageShow, false);
		doc.addEventListener("visibilitychange", onVisibilityChange, false);
	}
	function unbindEvents() {
		if (!state.eventsBound) return;
		state.eventsBound = false;
		if (state.rootEl) {
			state.rootEl.removeEventListener("click", onRootClick, false);
			state.rootEl.removeEventListener("input", onRootInput, false);
			state.rootEl.removeEventListener("change", onRootChange, false);
		}
		var mask = byId("fss4-modal-mask");
		if (mask) mask.removeEventListener("click", onModalClick, false);
		doc.removeEventListener("keydown", onDocKeyDown, true);
		win.removeEventListener("hashchange", onHashChange, false);
		win.removeEventListener("popstate", onHashChange, false);
		win.removeEventListener("pagehide", onPageHide, false);
		win.removeEventListener("pageshow", onPageShow, false);
		doc.removeEventListener("visibilitychange", onVisibilityChange, false);
	}
	function onPageHide() {
		teardownRuntime();
		state.pausedByPageHide = true;
	}
	function onPageShow() {
		if (!state.started || !state.pausedByPageHide) return;
		state.pausedByPageHide = false;
		var page = PAGE_BY_ID[state.currentPageId];
		if (page) { startPageRuntime(page); onEnterPage(page); }
	}
	function suspendForHidden() {
		if (state.suspendedHidden) return;
		state.suspendedHidden = true;
		stopActiveRuntime({ closeOverlays: false });
		logAction("suspend-hidden", "abort-inflight-clear-timers");
	}
	function resumeForVisible() {
		if (!state.suspendedHidden || !isDocumentVisible()) return;
		state.suspendedHidden = false;
		var page = PAGE_BY_ID[state.currentPageId];
		if (!page) return;
		startPageRuntime(page);
		if (page.dataKey || page.id === "history-logs") onEnterPage(page);
		if (state.pendingFocus && renderPendingFocus()) state.pendingFocus = null;
		logAction("resume-visible", page.id);
	}
	function onVisibilityChange() {
		if (!state.started) return;
		if (!isDocumentVisible()) suspendForHidden();
		else resumeForVisible();
	}
	function start() {
		if (state.started) return true;
		if (!doc || !doc.createElement) return false;
		state.started = true;
		buildShell();
		relocateLegacyContent();
		buildHelpCatalog();
		installDialogHooks();
		bindEvents();
		var raw = loc.hash || "";
		if (!raw && loc.search && /[?&](?:tab|page)=/.test(loc.search)) raw = loc.search.replace(/^\?/, "");
		var resolved = resolveRoute(raw, { defaultPageId: computeDefaultPageId() });
		writeBrowserHash(resolved.fullHash, true);
		state.trail = [resolved.fullHash];
		state.trailIndex = 0;
		state.legacyOriginLabel = resolved.legacyTab !== null && resolved.legacyTab !== undefined ? LEGACY_BY_INDEX[resolved.legacyTab].label : "";
		applyResolved(resolved, { initial: true });
		state.legacyOriginLabel = resolved.legacyTab !== null && resolved.legacyTab !== undefined ? LEGACY_BY_INDEX[resolved.legacyTab].label : "";
		renderBreadcrumb();
		if (String(dbFss().fss_data_migration_notice || "") === "1" && !state.upgradeAutoShown) {
			state.upgradeAutoShown = true;
			showUpgradeNotice({ auto: true });
		}
		logAction("start", editionInfo().packageKey);
		return true;
	}
	function stop() {
		if (!state.started) return;
		teardownRuntime();
		uninstallDialogHooks();
		unbindEvents();
		if (state.modalOpen) {
			state.modalOpen = false;
			if (byId("fss4-modal-mask")) setVisible(byId("fss4-modal-mask"), false);
		}
		state.started = false;
		if (doc.body && doc.body.classList) doc.body.classList.remove("fss4-nav-on");
	}
	function searchHelpOnCurrent(query) {
		return searchHelp(query, { edition: editionInfo().edition, catalog: state.helpCatalog || STATIC_HELP_CATALOG });
	}
	function getDiagnostics() {
		var visibleIds = [];
		for (var i = 0; i < PAGES.length; i++) if (isPageVisible(PAGES[i].id)) visibleIds.push(PAGES[i].id);
		return {
			started: state.started, activePageId: state.currentPageId, activeHash: state.currentHash,
			canonicalHash: state.currentPageId ? "#" + PAGE_BY_ID[state.currentPageId].hash : "",
			groupId: state.currentGroupId, edition: editionInfo(), mode: modeValue(), mode7: isMode7(),
			serviceEnabled: serviceEnabled(), pageVisible: state.currentPageId ? isPageVisible(state.currentPageId) : false,
			documentVisible: isDocumentVisible(), activeInDom: state.currentPageId ? isPageActive(state.currentPageId) : false,
			suspendedHidden: !!state.suspendedHidden, lastRestoredFocus: state.lastRestoredFocus || null,
			visiblePageIds: visibleIds, managedTimers: Object.keys(state.timers), timerCount: Object.keys(state.timers).length,
			inflightCount: Object.keys(state.inflight).length, modalOpen: state.modalOpen, upgradeModalState: state.upgradeModalState,
			trailLength: state.trail.length, trailIndex: state.trailIndex,
			helpQuery: state.helpQuery, relocation: state.relocationStats || null,
			lastLocate: state.lastLocate, lastFocusedId: state.lastFocusedId || (doc.activeElement && doc.activeElement.id || ""),
			legacyOriginLabel: state.legacyOriginLabel || ""
		};
	}
	return {
		isEnabled: function() { return true; },
		start: start, stop: stop,
		navigateHash: navigateHash, openLegacyTab: openLegacyTab, openGroup: openGroup,
		goBack: goBack, goForward: goForward,
		isPageActive: isPageActive,
		isDocumentVisible: isDocumentVisible,
		isSubAdvancedExpanded: function() { return !!state.subAdvExpanded; },
		allowsNodeLatencyLive: function() { return state.started && (isPageActive("node-library") || isPageActive("latency-test")); },
		isDnsTestPollAllowed: function() { return state.started && isPageActive("dns-test") && state.dnsTestActive; },
		registerExternalDialog: registerExternalDialog,
		unregisterExternalDialog: unregisterExternalDialog,
		notifyDialogOpened: notifyDialogOpened,
		syncMode: syncMode, onModeSelected: onModeSelected,
		searchHelp: searchHelpOnCurrent, searchHelpForEdition: function(q, edition) { return searchHelp(q, { edition: edition, catalog: state.helpCatalog || STATIC_HELP_CATALOG }); },
		locateHelpKey: locateHelpKey, focusField: focusField,
		showUpgradeNotice: showUpgradeNotice, closeUpgradeModal: closeUpgradeModal,
		handleKey: function(key, opts) { opts = opts || {}; onDocKeyDown({ key: key, shiftKey: !!opts.shiftKey, target: opts.target || doc.activeElement, preventDefault: function() {}, stopPropagation: function() {} }); },
		runAction: runAction,
		getDiagnostics: getDiagnostics,
		getHelpCatalog: function() { return state.helpCatalog || []; },
		getPageState: function(pageId) { return state.pageState[pageId] || null; },
		getActionLog: function() { return state.actionLog.slice(); },
		_isVisible: isVisible,
		_state: state
	};
}
var defaultController = null;
function getDefaultController() {
	if (!defaultController && typeof window !== "undefined" && window.document) {
		defaultController = createController({ window: window, document: window.document, location: window.location, history: window.history });
	}
	return defaultController;
}
return {
	GROUPS: GROUPS,
	PAGES: PAGES,
	LEGACY_TABS: LEGACY_TABS,
	PROTOCOLS: PROTOCOLS,
	PAGE_BY_ID: PAGE_BY_ID,
	PAGE_BY_HASH: PAGE_BY_HASH,
	protocolCapability: protocolCapability,
	resolveRoute: resolveRoute,
	buildHashForPage: buildHashForPage,
	serializeParams: serializeParams,
	LEGACY_ROUTE_MAP: LEGACY_ROUTE_MAP,
	helpLinkIdForKey: helpLinkIdForKey,
	searchHelp: function(query, opts) {
		if (opts) return searchHelp(query, opts);
		var c = getDefaultController();
		if (c) return c.searchHelp(query);
		return searchHelp(query, { edition: "full" });
	},
	createController: createController,
	getDefaultController: getDefaultController,
	_setDefaultController: function(c) { defaultController = c; },
	isEnabled: function() { return typeof window !== "undefined" && !!window.document; },
	start: function() { var c = getDefaultController(); return c ? c.start() : false; },
	stop: function() { var c = getDefaultController(); if (c) c.stop(); },
	openLegacyTab: function(index, opts) { var c = getDefaultController(); return c ? c.openLegacyTab(index, opts) : false; },
	openGroup: function(g) { var c = getDefaultController(); return c ? c.openGroup(g) : false; },
	navigateHash: function(h, opts) { var c = getDefaultController(); return c ? c.navigateHash(h, opts) : false; },
	goBack: function() { var c = getDefaultController(); return c ? c.goBack() : false; },
	goForward: function() { var c = getDefaultController(); return c ? c.goForward() : false; },
	isPageActive: function(id) { var c = getDefaultController(); return c ? c.isPageActive(id) : false; },
	isDocumentVisible: function() { var c = getDefaultController(); return c ? c.isDocumentVisible() : false; },
	isSubAdvancedExpanded: function() { var c = getDefaultController(); return c ? c.isSubAdvancedExpanded() : false; },
	allowsNodeLatencyLive: function() { var c = getDefaultController(); return c ? c.allowsNodeLatencyLive() : false; },
	isDnsTestPollAllowed: function() { var c = getDefaultController(); return c ? c.isDnsTestPollAllowed() : false; },
	registerExternalDialog: function(id, closeFn) { var c = getDefaultController(); return c ? c.registerExternalDialog(id, closeFn) : false; },
	unregisterExternalDialog: function(id) { var c = getDefaultController(); if (c) c.unregisterExternalDialog(id); },
	notifyDialogOpened: function(el) { var c = getDefaultController(); if (c) c.notifyDialogOpened(el); },
	syncMode: function() { var c = getDefaultController(); if (c) c.syncMode(); },
	onModeSelected: function(m) { var c = getDefaultController(); if (c) c.onModeSelected(m); },
	focusField: function(f, o) { var c = getDefaultController(); return c ? c.focusField(f, o) : null; },
	showUpgradeNotice: function(o) { var c = getDefaultController(); return c ? c.showUpgradeNotice(o) : false; },
	getDiagnostics: function() { var c = getDefaultController(); return c ? c.getDiagnostics() : { started: false }; }
};
});
