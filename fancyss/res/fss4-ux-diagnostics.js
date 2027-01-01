/* UX-H. Path diagnosis, live failover policy & monitoring, DIG probe, logs and task records. */
(function() {
	'use strict';
	window.Fss4UX.register(function(u) {
		var win = u.win, state = u.state, e = u.el, b = u.btn, box = u.box, stack = u.stack, row = u.row;
		var sub = function(text) { return e('div', {class:'sub'}, text); }, title = function(text) { return e('h3', {}, text); };
		var line = u.line, tools = u.tools, link = u.link, note = u.note, tag = u.tag;
		var logs = win.Fss4Logs, health = win.Fss4Health, fo = win.Fss4Failover, network = win.Fss4Network;
		var failPrefix = 'ss_failover_', historyKey = failPrefix + 's5', intervalKey = 'ss_basic_interval';
		var logTitles = {plugin:'插件日志',subscription:'订阅日志',foreign:'国外历史',domestic:'国内历史',dig:'DNS 日志',resolver:'解析日志'};
		var logPaths = {plugin:'/_temp/ss_log.txt',subscription:'/_temp/ss_subscribe_log.txt',foreign:'/_temp/ssf_status.txt',
			domestic:'/_temp/ssc_status.txt',dig:'/_temp/dns_dig_result.txt'};
		var resolverFiles = ['dns_cdn','dns_cdn_apple','dns_cdn_google','dns_gfwlist','dns_cdn_china'];
		var digGroups = {cdn:'CDN','apple-cn':'Apple 中国','google-cn':'Google 中国',gfwlist:'GFWList',chnlist:'CHNList',custom:'自定义'};
		var intervals = [['1','2–3 秒'],['2','4–7 秒'],['3','8–15 秒'],['4','16–31 秒'],['5','32–63 秒']];
		var historySizes = ['1000','2000','3000','4000'], bands = ['10','15','20'];
		var values = {s1:['2','3','4','5'],s2_1:bands,s2_2:['2','3','4','5','6','7','8'],s3_1:bands,
			s3_2:['100','150','200','250','300','350','400','450','500','1000'],s5:historySizes};
		var defs = {enable:'0',c1:'1',c2:'0',c3:'0',s1:'3',s2_1:'10',s2_2:'3',s3_1:'10',s3_2:'500',s5:'1000'};
		var conditionNames = {enable:'故障提醒',c1:'连续检测失败',c2:'近期失败次数较多',c3:'平均延迟过高',s1:'连续失败次数',
			s2_1:'失败统计窗口',s2_2:'失败次数阈值',s3_1:'延迟统计窗口',s3_2:'延迟上限',s5:'历史记录上限'};
		function own(obj, k) { return Object.prototype.hasOwnProperty.call(obj, k); }
		function pick(obj, k) { return own(obj, k) ? obj[k] : '未记录'; }
		function attrs(key, name) { return {id:'ux-' + key, 'data-ux-field':key, 'aria-label':name}; }
		function when(ms) { return ms && isFinite(Number(ms)) ? new Date(Number(ms)).toLocaleString() : '未记录时间'; }
		function items() { return state.receipts ? state.receipts() : []; }
		function schema() { return String(u.fss().fss_data_schema || u.saved('fss_data_schema', '1')) === '2' ? 2 : 1; }
		function saved(k, d) { return String(u.saved(k, d)); }
		function displayPlan(p) { return p === '1' ? 'ChinaDNS-NG' : p === '2' ? 'SmartDNS' : '待核实'; }
		function nameOf(uid) {
			var names = state.nodes ? state.nodes(true).filter(function(n) { return n.uid === uid && !n.blocked; }) : [];
			return uid && names.length === 1 ? names[0].name : '身份待核实';
		}
		function pairs(vals, suffix) { return vals.map(function(v) { return [v, suffix ? v + suffix : v]; }); }
		function domain(value) {
			return value.length <= 253 && value.indexOf('.') > 0 && /[a-z]/i.test(value.split('.').pop()) &&
				value.split('.').every(function(s) { return /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(s); });
		}

		state.routeInputs = function() {
			var acl = state.aclPreview && state.aclPreview();
			if (!acl || !acl.ok || !acl.scopeSummary) return {};
			return {acl:{rows:acl.scopeSummary.aclRows, defaults:acl.scopeSummary.aclDefaults,
				mainMode:acl.mainMode, dnsHijack:acl.dnsHijack},
				kv:{ss_basic_shunt_ingress_mode:saved('ss_basic_shunt_ingress_mode', '2'), ss_basic_dns_hijack:saved('ss_basic_dns_hijack', '1')}};
		};
		var query = {device:'default', target:'', ip:'', mac:'', port:'443', transport:'tcp', family:'4', ruleId:'', result:null};
		var internal = {socks:'插件内部 SOCKS', relay:'代理 DNS 中继', probe:'代理连通性检测'};
		function stop(text, route) { return {stop:text, fix:route || 'acl'}; }
		function gate(vm, q) {
			if (!/^[1-9]\d{0,4}$/.test(q.port) || Number(q.port) > 65535) return stop('请输入 1–65535 之间的端口。', 'diag');
			if (!vm || !vm.ok) return stop('尚未取得设备范围，请重新读取。');
			if (vm.scopeSummary.invalidRowCount) return stop('例外中有待修记录，请先检查设备访问控制。');
			var selected = q.device === 'default' ? vm.defaultRow : vm.rows.filter(function(r) { return r.id === q.device; })[0];
			if (!selected || !selected.effective || selected.valid === false) return stop('设备已变更，请重新选择。');
			var eff = selected.effective;
			if (q.family === '6') {
				if (!vm.entry6) return stop('IPv6 入口未开启，未进入分流。', 'dual');
				if (q.device !== 'default' && !eff.ipv6Applicable) return stop('此例外不匹配 IPv6，请核对后续例外或其余设备范围。');
			}
			if (eff.mode === 0) return stop('设备已绕过，未进入分流。');
			if (q.transport === 'udp' && !eff.udp) return stop('设备未开启 UDP 代理，未进入分流。');
			if (q.transport === 'udp' && q.port === '443' && eff.blockQuic) return stop('设备屏蔽 QUIC，请核对 UDP 443。');
			if (q.transport === 'tcp' && eff.ports !== 'all' && String(eff.ports).split(',').indexOf(q.port) < 0) return stop('TCP 端口不在代理范围，未进入分流。');
			if (eff.mode !== 7) return stop('设备采用独立代理策略，不经过服务分流表。');
			return {raw:selected.raw || {}, label:q.device === 'default' ? '其余设备' : selected.name || '指定设备',
				hasOverlap:!!(selected.overlaps && selected.overlaps.length)};
		}
		function listEntries() {
			var W = win.Fss4Wblist, all = {}, entries = [];
			if (!W) return null;
			var fields = ['ss_wan_white_domain', 'ss_wan_black_domain', 'ss_wan_white_ip', 'ss_wan_black_ip'];
			fields.forEach(function(k) { all[k] = W.decodeMaybeBase64(u.saved(k, '')); });
			var report = W.validateLists(all);
			if (!report.ok) return null;
			fields.forEach(function(k) {
				report.byList[k].uniqueEntries.forEach(function(x) {
					var item = {side:k.indexOf('_white_') >= 0 ? 'direct' : 'proxy', line:x.lineNumber};
					if (k.indexOf('_domain') >= 0) item.domains = [x.canonical];
					else item.ips = [x.rawToken];
					entries.push(item);
				});
			});
			return entries;
		}
		function predictionTable(manager, entries) {
			var routes = win.Fss4Routes;
			if (!routes || !manager.compileRoutes) return null;
			return manager.compileRoutes({view:'draft', routesApi:{
				computeRoutesTraceDetailed:routes.computeRoutesTraceDetailed,
				computeRoutesCompileDetailed:function(request, snapshot) {
					return routes.computeRoutesCompileDetailed(request, Object.assign({}, snapshot, {lists:entries}));
				}
			}});
		}
		function defaultProbeHost(vm) {
			var rows = (vm && vm.rows) || [];
			var ip = '198.51.100.254', mac = '02:00:00:00:00:FE';
			for (var i = 254; i >= 1; i--) {
				var cand = '198.51.100.' + i;
				var hit = rows.some(function(r) {
					var rip = r.raw && r.raw.ip;
					if (!rip) return false;
					if (rip === cand) return true;
					return rip.indexOf('/') >= 0 && win.Fss4Acl && win.Fss4Acl.ipInSource(cand, rip);
				});
				if (!hit) { ip = cand; break; }
			}
			for (var j = 254; j >= 1; j--) {
				var m = '02:00:00:00:00:' + (j < 16 ? '0' : '') + j.toString(16).toUpperCase();
				if (!rows.some(function(r) { return r.raw && String(r.raw.mac || '').toUpperCase() === m; })) { mac = m; break; }
			}
			return {ip:ip, mac:mac};
		}
		function internalRoute(q) {
			var m = state.pathModel && state.pathModel(true), api = win.Fss4Dualstack;
			if (!m || m.error || !api || !api.resolveFrontChain) return stop('路径资料不完整。', 'rules');
			var unified = m.mode === '7' && m.unified, target = m.system, front = null;
			var match = m.mode !== '7' ? '当前节点' : unified ? '跟随未命中出口' : '旧版内部请求，待迁移';
			var v6 = q.device === 'probe' && q.family === '6';
			if (unified) { target = m.fallback; front = target && target.front; }
			if (v6) {
				if (!m.entry6) return stop('IPv6 入口未开启。', 'dual');
				if (!unified) return stop('当前方案无法确认 IPv6 探测出口。', 'dual');
				if (m.global6.mode === 'node') { target = m.global6.node; front = null; match = 'IPv6 指定出口'; }
				else if (m.global6.mode === 'direct' || m.global6.mode === 'reject') return stop('IPv6 未使用代理出口，探测请求被阻止。', 'dual');
				else if (m.global6.mode !== 'follow') return stop('请先核对 IPv6 出口。', 'dual');
			}
			if (unified && target && target.id === 'DIRECT') return stop('未命中流量直连，仅限代理的内部请求被阻止。', 'rules');
			if (!target || !target.id || (unified && !target.identity)) return stop('出口身份待修复。', 'rules');
			if (front && front.id && front.id !== 'NONE' && !front.identity) return stop('前置身份待修复。', 'rules');
			var chain = api.resolveFrontChain(m.nodes, target, front || {id:''}, {family:v6 ? '6' : '4', edition:u.lite ? 'lite' : 'full'});
			if (!chain.ok || !chain.pathLabels.length) return stop('节点或前置不可用，请核对出口。', 'rules');
			return {entry:internal[q.device], rule:match, path:chain.pathLabels.join(' → '), internal:true,
				front:chain.pathLabels.length > 1 ? chain.pathLabels.slice(0, -1).join(' → ') : '无前置',
				landing:chain.pathLabels[chain.pathLabels.length - 1],
				dns:q.device === 'relay' ? '仅适用于已配置的代理中继' : ''};
		}
		function entryLabelFor(q) {
			if (own(internal, q.device)) return internal[q.device];
			if (q.device === 'default') return '其余设备';
			var vm = state.aclPreview && state.aclPreview(true);
			var row = vm && vm.rows ? vm.rows.filter(function(r) { return r.id === q.device; })[0] : null;
			return row && row.name ? row.name : '所选设备入口';
		}
		function ruleFrontLanding(ruleId, family, useDraft) {
			var m = state.pathModel && state.pathModel(!useDraft);
			if (!m || !m.rules) return {};
			var rule = m.rules.filter(function(r) { return r.id === ruleId; })[0];
			if (!rule) return {};
			function nodeLabel(id) {
				var n = (m.nodes || []).filter(function(x) { return String(x.id) === String(id); })[0];
				return n ? n.name : '引用待修复';
			}
			if (family === '6') {
				if (rule.ipv6_mode === 'node') return {front:rule.ipv6_dialer_node_id && rule.ipv6_dialer_node_id !== 'NONE' ? nodeLabel(rule.ipv6_dialer_node_id) : '继承节点前置',
					landing:nodeLabel(rule.ipv6_node_id)};
				if (rule.ipv6_mode === 'direct' || rule.ipv6_mode === 'reject') return {front:'不适用', landing:rule.ipv6_mode === 'direct' ? '直连' : '拒绝'};
				return {front:'按 IPv6 继承策略', landing:'按 IPv6 继承策略'};
			}
			if (rule.action === 'direct' || rule.action === 'reject') return {front:'不适用', landing:rule.action === 'direct' ? '直连' : '拒绝'};
			return {front:rule.dialer_node_id && rule.dialer_node_id !== 'NONE' ? nodeLabel(rule.dialer_node_id) : (rule.dialer_node_id === 'NONE' ? '不使用前置' : '继承节点前置'),
				landing:nodeLabel(rule.target_node_id)};
		}
		var examplePackCache = null;
		function exampleMaterialPack() {
			var SR = win.Fss4ShuntRules, mft = win.SHUNT_PRESET_MANIFEST;
			if (!SR || !SR.exampleAssetMaterials || !Array.isArray(mft)) return null;
			if (!examplePackCache || examplePackCache.manifest !== mft) examplePackCache = {manifest:mft, pack:SR.exampleAssetMaterials(mft)};
			return examplePackCache.pack;
		}
		function predict(q) {
			var p = predictBase(q), summaries, ctxSummary;
			p.contextRuleId = q.ruleId || '';
			if (!p.entryLabel) p.entryLabel = entryLabelFor(q);
			summaries = state.pathSummary ? state.pathSummary(true) : [];
			ctxSummary = p.contextRuleId ? summaries.filter(function(s) { return s.id === p.contextRuleId; })[0] : null;
			if (ctxSummary) { p.serviceName = ctxSummary.name; p.rulePathText = q.family === '6' ? ctxSummary.v6 : ctxSummary.v4; }
			if (p.contextRuleId) {
				if (p.stop) p.ruleMatchState = 'stopped';
				else if (p.matchedRuleId && p.matchedRuleId === p.contextRuleId) { p.ruleMatchState = 'hit'; p.ruleCheckText = '命中所选规则'; }
				else if (p.internal) p.ruleMatchState = 'internal';
				else { p.ruleMatchState = 'miss'; p.ruleCheckText = '未命中所选规则'; }
			}
			return p;
		}
		function predictBase(q) {
			if (own(internal, q.device)) return internalRoute(q);
			var vm = state.aclPreview && state.aclPreview(true), entry = gate(vm, q);
			if (entry.stop) return entry;
			var host = q.target.toLowerCase().trim(), summaries = state.pathSummary ? state.pathSummary(true) : [];
			var services = summaries.filter(function(s) { return s.name.toLowerCase() === host; });
			if (!host) return stop('先填写域名或已启用的服务名。', 'diag');
			if (services.length > 1) return stop('服务名重复，请使用具体域名核对。', 'rules');
			if (services.length === 1 && !domain(host)) {
				var service = services[0];
				if (!service.valid) return stop('该服务路径存在失效引用。', 'rules');
				var fl = ruleFrontLanding(service.id, q.family, false);
				return {entry:entry.label, rule:service.name, path:q.family === '6' ? service.v6 : service.v4,
					dns:'输入完整域名后可核对解析方式。', configOnly:true, overlap:entry.hasOverlap,
					matchedRuleId:service.id, serviceName:service.name, front:fl.front, landing:fl.landing};
			}
			if (!domain(host)) return stop('未找到此服务，请填写完整域名。', 'diag');
			var entries = listEntries();
			if (!entries) return stop('名单无法读取或有无效行，需先检查黑白名单。', 'wan');
			var pack = exampleMaterialPack();
			var useExamples = !!(pack && own(pack.domainMap, host) && Object.keys(pack.materials.siteAssets).length);
			var manager = state.pathCompiler && state.pathCompiler(null, true, useExamples ? pack.materials : null);
			if (!manager || !manager.traceDualstackDomain) return stop('缺少可用的分流编译结果。', 'rules');
			var raw = entry.raw;
			var src = raw.ip && raw.ip.indexOf('/') < 0 ? raw.ip : q.ip.trim();
			var mac = raw.mac || q.mac.trim();
			if (src && win.Fss4Acl && !win.Fss4Acl.validIpv4Host(src)) return stop('请核对设备的 IPv4 地址。', 'diag');
			if (mac && win.Fss4Acl && !win.Fss4Acl.validMac(mac)) return stop('请核对设备的 MAC 地址。', 'diag');
			if (raw.ip && raw.ip.indexOf('/') >= 0 && src && win.Fss4Acl && !win.Fss4Acl.ipInSource(src, raw.ip)) return stop('设备 IPv4 不在所选范围。', 'diag');
			if (q.device === 'default' && (!src || !mac)) {
				var synth = defaultProbeHost(vm);
				if (!src) src = synth.ip;
				if (!mac) mac = synth.mac;
			}
			var compilation = predictionTable(manager, entries);
			if (entries.length && !compilation) return stop('暂时无法核对名单优先级。', 'wan');
			var compiled = manager.traceDualstackDomain({domain:host, address:null, source4:src,
				mac:mac, transport:q.transport, port:Number(q.port), entry:'lan', dnsSource:'trusted'}, {compileResult:compilation});
			var trace = compiled && (q.family === '6' ? compiled.ipv6 : compiled.ipv4);
			if (!trace || String(trace.family) !== q.family) return stop('当前资料不足以核对同一地址族的路径。', 'rules');
			if (trace.reason === 'DEVICE_SOURCE_UNKNOWN') return stop('需要填写设备的实际' + (q.family === '6' ? ' MAC' : ' IPv4') + ' 地址。', 'diag');
			if (trace.aclId && q.device === 'default' && trace.aclId !== 'default') return stop('此设备命中了指定例外，请选择对应的设备记录。');
			if (trace.source === 'list_direct') return {entry:entry.label, rule:'命中优先直连名单', path:'直连', list:true, matchedRuleId:null,
				front:'不适用', landing:'直连', traceReason:trace.reason || 'LIST_DIRECT',
				dns:(compiled.resolver === 'smart' ? 'SmartDNS' : 'ChinaDNS-NG') + ' · 直连域名解析'};
			if (!trace.entered) return stop('当前配置未进入分流，请核对设备范围。');
			var match = summaries.filter(function(s) { return s.id === trace.ruleId; })[0];
			var action = pick({blocked:'路径受限', direct:'直连', reject:'拒绝', proxy:'代理'}, trace.action);
			if (trace.action === 'blocked') return stop('当前分支暂不可用，请核对路径及引用。', 'rules');
			if (!match && trace.ruleId && trace.reason !== 'NO_SERVICE_MATCH' && !/^(fallback|fallback_follow|global6)$/.test(trace.source)) return stop('规则已变化，请刷新后重试。', 'rules');
			if (trace.action === 'proxy' && (!trace.path || !trace.path.length)) return stop('出口身份待修复。', 'rules');
			var hopPath = trace.path || [], front = '不适用', landing = action;
			if (trace.action === 'proxy') {
				landing = hopPath.length ? nameOf(hopPath[hopPath.length - 1]) : '出口待核实';
				front = hopPath.length > 1 ? hopPath.slice(0, -1).map(nameOf).join(' → ') : '无前置';
			}
			return {entry:entry.label, rule:match ? match.name : trace.source === 'global6' ? 'IPv6 默认出口' : '未命中，使用默认出口',
				path:trace.path && trace.path.length ? trace.path.map(nameOf).join(' → ') : action,
				front:front, landing:landing, matchedRuleId:trace.ruleId || null, traceReason:trace.reason || '',
				dns:(compiled.resolver === 'smart' ? 'SmartDNS' : 'ChinaDNS-NG') + ' · ' +
					(q.family === '6' ? 'AAAA' : 'A') + (trace.dnsAAAA === 'drop' && q.family === '6' ? ' 已过滤' : ''),
				limited:!match, overlap:entry.hasOverlap};
		}
		function fixLink(fix) {
			var map = {acl:['devices', '查看设备规则'], dual:['network', '查看 IPv6 设置'], wan:['lists', '查看黑白名单'],
				rules:['rules', '查看分流规则'], failover:['protection', '查看故障与监测']};
			var m = map[fix];
			return m ? link(m[1], m[0]) : null;
		}
		function displayPrediction(p) {
			if (!p) return sub('尚未计算。');
			if (p.stop) return stack(note(p.stop, 'warn'), p.fix === 'diag' ? null : fixLink(p.fix));
			return stack(
				p.overlap ? note('存在重叠设备例外，当前结果按第一条命中顺序计算。', 'warn') : null,
				line('来源', p.entry + (p.internal ? ' · 专用入口' : p.list ? ' · 直连名单' : '')),
				line('匹配规则', p.rule),
				p.ruleCheckText ? line('规则核对', p.ruleCheckText) : null,
				p.rulePathText && p.contextRuleId ? line('所选规则路径', p.rulePathText) : null,
				line('解析方式', p.dns || (p.internal ? '专用入口使用自身 DNS 配置' : '未进入域名分流')),
				p.front !== undefined ? line('前置', p.front) : null,
				p.landing !== undefined ? line('落地', p.landing) : null,
				line('出口路径', p.path));
		}

		// Live device runtime observation (read-only).
		var runtimeSlot, runtimeSample, runtimeTimer, runtimeReceived = 0, runtimeSeq = 0, runtimeReading = false, runtimeIssue = null;
		function channelFailureModel(code, area) {
			var dm = win.Fss4Diagnostics;
			if (dm && dm.channelFailure) return dm.channelFailure(code, area);
			var labels = {query_failed:'查询失败', execution_failed:'执行失败', receipt_unavailable:'回执不可用', unverifiable_response:'响应不可验证'};
			return {code:code, label:labels[code] || '回执不可用', reason:'操作未完成，请重试。', retryLabel:'重试'};
		}
		function sampleTime(at) { return at < 1e11 ? at * 1000 : Number(at); }
		function remaining(at) {
			var age = Date.now() - sampleTime(at);
			return isFinite(age) && age >= -15000 ? Math.max(0, 60000 - Math.max(0, age)) : 0;
		}
		function stopRuntime() {
			runtimeSeq++;
			runtimeReading = false;
			runtimeSlot = runtimeSample = null;
			runtimeIssue = null;
			win.clearTimeout(runtimeTimer);
		}
		function readRuntime() {
			var api = win.Fss4Transport, overview = win.Fss4Overview;
			if (runtimeReading || !api || !api.observe || !overview || !overview.runtimeReadback) return;
			var seq = ++runtimeSeq;
			runtimeReading = true;
			state.refreshDiagnosticRuntime();
			function accept(raw, rejected) {
				if (runtimeSeq !== seq) return;
				runtimeReading = false;
				runtimeReceived = Date.now();
				try { runtimeSample = raw && overview.runtimeReadback(raw); } catch (_) { runtimeSample = null; }
				runtimeIssue = runtimeSample ? null :
					channelFailureModel(rejected ? 'execution_failed' : raw == null ? 'receipt_unavailable' : 'unverifiable_response', 'diag');
				if (!runtimeSample) u.toast('未读取到设备状态。');
				state.refreshDiagnosticRuntime();
			}
			try { api.observe('runtime-read', []).then(function(raw) { accept(raw, false); }, function() { accept(null, true); }); }
			catch (_) { accept(null, true); }
		}
		state.refreshDiagnosticRuntime = function() {
			if (!runtimeSlot || !win.document.contains(runtimeSlot)) return;
			runtimeSlot.textContent = '';
			runtimeSlot.appendChild(runtimeContent());
		};
		function liveRuntimeLine() {
			runtimeSlot = e('div', {'aria-live':'polite'}, runtimeContent());
			return runtimeSlot;
		}
		function fmtBytes(n) {
			if (typeof n !== 'number' || !isFinite(n)) return '0 B';
			if (n >= 1048576) return (n / 1048576).toFixed(1) + ' MB';
			if (n >= 1024) return (n / 1024).toFixed(0) + ' KB';
			return Math.round(n) + ' B';
		}
		function runtimeContent() {
			win.clearTimeout(runtimeTimer);
			var canRead = win.Fss4Transport && win.Fss4Transport.observe && win.Fss4Overview && win.Fss4Overview.runtimeReadback;
			var button = canRead ? b(runtimeReading ? '读取中…' : '读取运行状态', readRuntime, 'sm link', {disabled:runtimeReading}) : null;
			var rt = state.latestRuntime && state.latestRuntime();
			if (runtimeSample && (!rt || (remaining(runtimeSample.sampledAt) && runtimeSample.sampledAt >= rt.sampledAt))) rt = runtimeSample;
			var left = rt && remaining(rt.sampledAt);
			if (rt && rt === runtimeSample) left = Math.max(0, Math.min(left, runtimeReceived + 60000 - Date.now()));
			if (!left) {
var base = row(sub(rt ? '运行状态采样已过期' : '尚未读取运行状态'), button);
					return runtimeIssue ? stack(base, note(runtimeIssue.label + ' · ' + runtimeIssue.reason,'warn')) : base;
			}
			runtimeTimer = win.setTimeout(state.refreshDiagnosticRuntime, left);
			var text = (rt.owner ? '服务运行中' : '服务未运行') + ' · ' +
				(rt.order === 'different' ? '路由顺序不一致' : rt.order === 'matched' ? '路由顺序一致' : '路由顺序待核对');
			if (rt.metrics && isFinite(Number(rt.metrics.rssKiB))) text += ' · 内存 ' + (Number(rt.metrics.rssKiB) / 1024).toFixed(1) + ' MB';
			if (rt.traffic) text += ' · 下载 ' + fmtBytes(rt.traffic.download) + ' / 上传 ' + fmtBytes(rt.traffic.upload);
			return stack(row(text, button), sub('更新于 ' + when(sampleTime(rt.sampledAt)) + (runtimeIssue ? ' · ' + runtimeIssue.label : '')));
		}
		function keyFor(q) {
			return JSON.stringify([q.device, q.target, q.port, q.transport, q.family, q.ip, q.mac, q.ruleId || '']);
		}

		// Path diagnosis + DNS probe merged into canonical `diag` with two tabs.
		var viewTab = 'path', diagParams = null, diagReturn = false;
		function keyChoices(currentKey) {
			var base = [['443|tcp', '443 · TCP / HTTPS'], ['80|tcp', '80 · TCP / HTTP'], ['443|udp', '443 · UDP / QUIC'],
				['53|udp', '53 · DNS / UDP'], ['853|tcp', '853 · DNS / TCP']];
			if (!base.some(function(o) { return o[0] === currentKey; })) base.unshift([currentKey, currentKey.replace('|', ' · ').toUpperCase()]);
			return base;
		}
		function goBackFromDiag() {
			if (query.ruleId) u.go('rules', {focus: 'ux-path-' + encodeURIComponent(query.ruleId)});
			else if (win.history && win.history.length > 1) win.history.back();
			else u.go('rules');
		}
		function diagPage() {
			var params = u.params(), vm = state.aclPreview && state.aclPreview(true), ev = u.evidence(), autoRun = false;
			if (diagParams !== params) {
				diagParams = params;
				viewTab = params.tab === 'dns' ? 'dns' : 'path';
				delete params.tab;
				diagReturn = !!(params.source === 'rules' || params.from || params['return']);
				if (viewTab === 'dns') {
					if (params.q && domain(String(params.q).toLowerCase().trim())) {
						resetDig(); dig.host = String(params.q).toLowerCase().trim(); dig.group = 'custom';
						dig.type = params.family === '6' ? 'AAAA' : 'A';
					}
					delete params.q; delete params.device; delete params.family; delete params.source; delete params.role; delete params.preset;
				} else {
					var hand = state.diagContext;
					state.diagContext = null;
					if (hand && typeof hand === 'object') {
						if (hand.target) query.target = String(hand.target);
						if (hand.device) query.device = String(hand.device);
						if (hand.family === '4' || hand.family === '6') query.family = hand.family;
						if (hand.port && /^[1-9]\d{0,4}$/.test(String(hand.port)) && Number(hand.port) <= 65535) query.port = String(hand.port);
						if (hand.transport === 'tcp' || hand.transport === 'udp') query.transport = hand.transport;
						query.ruleId = hand.ruleId || '';
						autoRun = true;
					}
					if (params.device) { query.device = params.device; query.ip = ''; query.mac = ''; }
					if (params.family === '4' || params.family === '6') query.family = params.family;
					if (params.source === 'wan' && state.wanTarget) { query.target = state.wanTarget; autoRun = true; }
					if (params.q) { query.target = String(params.q); autoRun = true; }
					if (params.source === 'rules' || params.role) {
						query.ruleId = params.role && /^[a-zA-Z0-9_.:-]{1,96}$/.test(params.role) ? params.role : query.ruleId;
						autoRun = true;
					} else if (params.source && params.source !== 'diag') query.ruleId = '';
					delete params.q; delete params.device; delete params.family; delete params.source; delete params.role; delete params.preset;
					if (autoRun) query.result = {key:keyFor(query), at:Date.now(), revision:ev.loadedRevision};
				}
			}
			function switchTab(k) {
				if (viewTab === k) return;
				viewTab = k;
				u.render();
			}
			function inspect() {
				query.result = {key:keyFor(query), at:Date.now(), revision:ev.loadedRevision};
				u.render();
			}
			var tabs = e('div', {class:'tabs', role:'tablist', id:'ux-diag-tabs'},
				b('路径检查', function() { switchTab('path'); }, viewTab === 'path' ? 'sm primary' : 'sm ghost', {role:'tab', 'aria-selected':viewTab === 'path'}),
				b('DNS 测试', function() { switchTab('dns'); }, viewTab === 'dns' ? 'sm primary' : 'sm ghost', {role:'tab', 'aria-selected':viewTab === 'dns'}));
			if (viewTab === 'dns') return stack(u.top('路径诊断', ''), tabs, digView());
			var devices = vm && vm.ok ? vm.rows.map(function(r) { return [r.id, r.name || '指定设备 ' + r.index]; }) : [];
			if (!query.device) query.device = 'default';
			devices.push(['default', '其余设备']);
			Object.keys(internal).forEach(function(k) { devices.push([k, internal[k]]); });
			var dedicated = own(internal, query.device);
			if (!devices.some(function(d) { return d[0] === query.device; })) devices.unshift(['', '请选择设备', true]);
			function choice(name, key, opts) {
				return u.field(name, u.select(opts, query[key], function(v) {
					query[key] = v;
					if (key === 'device') { query.ip = ''; query.mac = ''; }
					query.result = null;
					u.render();
				}, attrs('diag-' + key, name)));
			}
			function edit(name, key, placeholder) {
				return u.field(name, u.input(query[key], null, Object.assign(attrs('diag-' + key, name), {
					placeholder:placeholder,
					oninput:function(evt) {
						query[key] = evt.target.value; query.result = null;
						if (output) { output.hidden = true; output.textContent = ''; }
					},
					onkeydown:function(evt) { if (evt.key === 'Enter') { evt.preventDefault(); inspect(); } }
				})));
			}
			var portKey = query.port + '|' + query.transport;
			function portChoice() {
				return u.field('端口与协议', u.select(keyChoices(portKey), portKey, function(v) {
					var parts = String(v).split('|');
					query.port = parts[0] || '443';
					query.transport = parts[1] === 'udp' ? 'udp' : 'tcp';
					query.result = null;
					u.render();
				}, attrs('diag-port', '端口与协议')));
			}
			var selectedRow = vm && vm.ok && vm.rows.filter(function(r) { return r.id === query.device; })[0];
			var source = selectedRow && selectedRow.raw || {};
			var showAddress = query.device !== 'default' && (query.family === '4' ? (!source.ip || source.ip.indexOf('/') >= 0) : !source.mac);
			var checked = query.result && query.result.key === keyFor(query) ? query.result : null;
			var prediction = checked ? predict(query) : null;
			var pm = state.pathModel && state.pathModel(true);
			var ctxRule = pm && query.ruleId && pm.rules ? pm.rules.filter(function(r) { return r.id === query.ruleId; })[0] : null;
			function checkService() {
				if (!prediction || !prediction.serviceName) return;
				query.target = prediction.serviceName;
				query.result = {key:keyFor(query), at:Date.now(), revision:ev.loadedRevision};
				u.render();
			}
			var backBtn = (diagReturn || ctxRule || params.from || params['return']) ? b('返回', goBackFromDiag, 'sm link') : null;
			var output = checked ? e('div', {class:'box', id:'ux-diag-result'},
				row(title('检查结果'), tag('配置推算', 'ok')),
				prediction && prediction.overlap ? note('存在重叠设备例外，当前结果按第一条命中顺序计算。', 'warn') : null,
				displayPrediction(prediction),
				sub('按当前配置估算的结果'),
				tools(link('分流规则', 'rules'), link('设备规则', 'devices'), link('黑白名单', 'lists'), backBtn,
					prediction && prediction.serviceName && query.target !== prediction.serviceName && prediction.ruleMatchState !== 'hit' ?
						b('按服务名核对', checkService, 'sm ghost', {id:'ux-diag-service-check'}) : null)) : null;
			var detailNotes = checked ? e('details', {}, e('summary', {}, '技术详情'),
				line('查询条件', query.target || '设备入口') , line('端口与地址族', query.port + ' · ' + query.transport.toUpperCase() + ' · IPv' + query.family),
				line('计算时间', when(checked.at)), line('分流版本', ev.loadedRevision != null ? 'v' + ev.loadedRevision : '待核实')) : null;
			var portRow = u.grid(portChoice(), choice('地址族', 'family', [['4', 'IPv4'], ['6', 'IPv6']]));
			var addrRow = showAddress ? (query.family === '4' ? edit('设备 IPv4', 'ip', '指定设备实际 IPv4') : edit('设备 MAC', 'mac', '指定设备实际 MAC')) : null;
			var bodyInputs = dedicated ?
				(query.device === 'probe' ? choice('地址族', 'family', [['4', 'IPv4'], ['6', 'IPv6']]) : null) : stack(portRow, addrRow);
			return stack(u.top('路径诊断', ''), tabs,
				box(u.grid(choice('来源设备', 'device', devices), dedicated ? null : edit('目标域名', 'target', '如 netflix.com')),
					bodyInputs,
					tools(b('检查路径', inspect, 'primary'), liveRuntimeLine())),
				output, detailNotes,
				tools(link('查看日志', 'logs')));
		}

		// DIG / dns.sample probe inside the `diag` DNS tab.
		var dig = {group:'custom', host:'', type:'A', generation:0, running:false, sample:null, raw:null, failure:null, meta:null};
		var digTimer, digClient = null;
		function digFailModel(info) {
			var dm = win.Fss4Diagnostics;
			if (dm && dm.digFailure) return dm.digFailure(info);
			return channelFailureModel(info && info.result && info.result !== 'ok' && !info.expired && !info.stale && info.validSample && info.rawReceived ? 'query_failed' :
				!info || !info.supported || (info.supported && info.rawReceived === false) ? 'receipt_unavailable' :
				info && info.rejected ? 'execution_failed' : 'unverifiable_response', 'dig');
		}
		function resetDig() {
			win.clearTimeout(digTimer);
			dig.generation++;
			dig.sample = null; dig.raw = null; dig.running = false; dig.failure = null; dig.meta = null;
		}
		function requestSample(host, type) {
			if (typeof state.sampleDns === 'function') {
				var direct = null, threw = false;
				try { direct = state.sampleDns(host, type); } catch (_) { threw = true; }
				if (threw) return null;
				if (direct && typeof direct.then === 'function') return direct;
			}
			var api = win.Fss4Transport;
			if (api && typeof api.createRouterTransport === 'function') {
				try {
					digClient = digClient || api.createRouterTransport(win.FSS4_REAL_DNS_TRANSPORT_OPTS || {});
					return digClient.sampleDns(host, type);
				} catch (_) { return null; }
			}
			return null;
		}
		function runDig() {
			if (dig.running) return;
			var host = dig.host.trim().toLowerCase(), type = dig.type;
			if (!domain(host)) { u.toast('请填写有效域名，不含网址前缀、端口或路径。'); return; }
			resetDig();
			var promise = requestSample(host, type);
			if (!promise || typeof promise.then !== 'function') {
				dig.failure = digFailModel({supported:false});
				u.render(); return;
			}
			dig.running = true;
			u.render();
			function finish(raw, rejected) {
				if (ticket !== dig.generation || u.route() !== 'diag') return;
				dig.running = false;
				var sample = raw != null && logs ? logs.sample(raw, 'custom', type, host) : null, current = u.evidence();
				var expired = sample ? !remaining(sample.sampledAt) : false;
				var stale = sample && !expired ? ((current.loadedRevision != null && current.loadedRevision !== sample.revision) ||
					(current.dnsPlan && current.dnsPlan !== sample.plan)) : false;
				var failure = digFailModel({supported:true, rejected:!!rejected, rawReceived:raw != null, validSample:!!sample,
					expired:!!expired, stale:!!stale, result:sample && sample.result});
				if (failure) {
					dig.failure = failure;
					dig.meta = sample ? {at:sample.sampledAt, plan:sample.plan, revision:sample.revision} : null;
					dig.sample = null; dig.raw = null;
				} else {
					dig.failure = null; dig.meta = null; dig.sample = sample; dig.raw = raw;
				}
				u.render();
			}
			var ticket = dig.generation;
			return promise.then(function(raw) { finish(raw, false); }, function() { finish(null, true); });
		}
		function digFailureView(f) {
			if (!f) return null;
			return stack(note(f.label + ' · ' + f.reason, 'warn'),
				b('重试', runDig, 'sm primary', {id:'ux-dig-retry', disabled:dig.running || !domain(dig.host.trim().toLowerCase())}));
		}
		function digResultView(sample) {
			var raw = dig.raw || {}, upstreamLabel = {cache:'本机缓存', loopback:'本机服务', external:'外部上游'}[sample.upstream] || '';
			var resolverText = (raw.server && typeof raw.server === 'string' ? raw.server : displayPlan(sample.plan)) +
				(upstreamLabel ? ' · ' + upstreamLabel : '');
			var answers = Array.isArray(raw.answers) ? raw.answers.filter(function(x) { return typeof x === 'string' && x; }).join('、') : '';
			var answerText = answers || (sample.count + ' 条记录' + (sample.aliases ? '（含 ' + sample.aliases + ' 个别名）' : ''));
			var ttlText = raw.ttl != null && isFinite(Number(raw.ttl)) ? String(raw.ttl) + ' 秒' : '—';
			return stack(row(e('strong', {}, sample.target + ' · ' + sample.type),
					tag(sample.elapsedMs == null ? '查询成功' : '查询成功 · ' + sample.elapsedMs + ' ms', 'ok')),
				line('使用的 DNS', resolverText),
				line('应答记录', answerText),
				line('TTL', ttlText),
				sub('采样于 ' + when(sampleTime(sample.sampledAt))));
		}
		function digView() {
			if (!logs) return note('DNS 测试组件未加载。', 'warn');
			var ev = u.evidence(), sample = dig.sample;
			var stale = sample && ((ev.loadedRevision != null && ev.loadedRevision !== sample.revision) || (ev.dnsPlan && ev.dnsPlan !== sample.plan));
			win.clearTimeout(digTimer);
			if (sample && !remaining(sample.sampledAt)) {
				resetDig(); sample = null;
				dig.failure = digFailModel({supported:true, rawReceived:true, validSample:true, expired:true});
			} else if (sample) {
				digTimer = win.setTimeout(function() {
					if (u.route() !== 'diag' || sample !== dig.sample) return;
					resetDig(); dig.failure = digFailModel({supported:true, rawReceived:true, validSample:true, expired:true}); u.render();
				}, remaining(sample.sampledAt));
			}
			var activeFailure = dig.failure || (stale ? digFailModel({supported:true, rawReceived:true, validSample:true, stale:true}) : null);
			var quickKeys = ['cdn', 'apple-cn', 'google-cn', 'gfwlist', 'chnlist'];
			var display = noticeNode(dig.running ? '查询中…' : activeFailure ? digFailureView(activeFailure) :
				(sample && sample.result === 'ok' ? digResultView(sample) : (sample ? note(pick({failed:'解析失败', timeout:'查询超时', refused:'查询被拒绝', nxdomain:'域名不存在', empty:'无记录'}, sample.result) + '（' + sample.count + ' 条）', 'warn') : null)));
			return stack(box(e('div', {class:'sub', style:{marginBottom:'6px'}}, '快捷测试：'),
				e('div', {class:'tools', style:{marginBottom:'10px'}}, quickKeys.map(function(k) {
					return b(digGroups[k], function() {
						resetDig();
						dig.group = k;
						dig.host = logs.sampleName(k) || '';
						runDig();
					}, dig.group === k ? 'primary sm' : 'ghost sm', {'aria-pressed':dig.group === k});
				})),
				u.grid(u.field('查询域名', u.input(dig.host, null, Object.assign(attrs('ss_basic_dig_opt_usr', '查询域名'), {
					placeholder:'输入完整域名', disabled:dig.running,
					oninput:function(evt) { resetDig(); dig.host = evt.target.value; },
					onkeydown:function(evt) { if (evt.key === 'Enter') { evt.preventDefault(); runDig(); } }
				}))), u.field('记录类型', u.select([['A', 'A · IPv4'], ['AAAA', 'AAAA · IPv6']], dig.type, function(v) {
					resetDig(); dig.type = v; u.render();
				}, {'aria-label':'记录类型', disabled:dig.running}))),
				tools(b(dig.running ? '查询中…' : '开始查询', runDig, 'primary', {id:'ux-dig-run', disabled:dig.running})), display),
				tools(link('DNS 设置', 'dns'), link('查看 DNS 日志', 'logs', {tabName:'dig'})));
		}
		function noticeNode(content) { return e('div', {role:'status', 'aria-live':'polite'}, content || ''); }

		// Policy context, manual switch and merged protection page.
		function policyContext() {
			var sc = schema(), kv = Object.assign({}, u.db(), u.fss()), edition = u.lite ? 'lite' : 'full';
			var shunt = String(kv.ss_basic_mode) === '7', current = sc === 2 ? kv.fss_node_current : kv.ssconf_basic_node;
			var ctx = {schema:sc, kv:kv, shunt:shunt, nodes:[], system:null};
			ctx.unified = shunt && String(kv.ss_basic_shunt_unified) === '1';
			if (ctx.unified) current = kv.ss_basic_shunt_default_node;
			ctx.direct = ctx.unified && current === 'DIRECT';
			var known = network ? network.extractNodesFromKv(kv, {schema:sc, edition:edition}) : [];
			var remainingNodes = state.nodes && state.nodes(true);
			var extras = {}, all = [];
			known.forEach(function(n) {
				var lm = n.l3Meta && n.l3Meta.isL3 ? n.l3Meta : {};
				var item = {uid:n.uid, locator:n.locator, identity:n.identity, name:n.name, state:n.state, valid:n.state === 'ready',
					type:n.type, compatible:shunt ? n.capability.shunt : n.capability.run, shunt:n.capability.shunt, run:n.capability.run,
					l3Meta:n.l3Meta || null, l3Proto:lm.proto, l3V6Ready:lm.v6Ready, customL3Proto:lm.customL3Proto};
				all.push(item);
				extras[String(n.locator)] = {ssObfs:n.ssObfs || '0', dialerRaw:n.dialerRaw || '', dialerIdent:n.dialerIdent || '',
					l3Proto:lm.proto, l3V6Ready:lm.v6Ready, customL3Proto:lm.customL3Proto, masqueMode:lm.masqueMode, masqueAlpn:lm.masqueAlpn};
				var present = !remainingNodes || remainingNodes.some(function(r) {
					return !r.blocked && r.id === String(n.locator) && r.uid === n.uid;
				});
				if (present && item.valid && item.identity && item.uid && !/^local:loc\d+$/.test(item.uid)) {
					ctx.nodes.push(item);
					if (String(current) === String(item.locator) &&
						(!ctx.unified || kv.ss_basic_shunt_default_node_identity === item.identity)) ctx.system = item.uid;
				}
			});
			ctx.view = {nodes:all, extras:extras, edition:edition, kv:{ss_basic_mode:kv.ss_basic_mode, ss_basic_proxy_ipv6:kv.ss_basic_proxy_ipv6,
				ss_basic_proxy_ipv6_outbound:kv.ss_basic_proxy_ipv6_outbound}};
			var probe = internalRoute({device:'probe', family:'4'});
			ctx.paused = ctx.unified && (!ctx.system || !!probe.stop);
			ctx.front = ctx.unified ? String(kv.ss_basic_shunt_default_dialer_node || '') : '';
			return ctx;
		}
		function readBackup(ctx) {
			var kv = ctx.kv, second = ctx.schema === 2;
			var id = String((second ? kv.fss_node_failover_backup : kv.ss_failover_s4_3) || '');
			var identity = second ? kv.fss_node_failover_identity || kv.fss_failover_node_identity :
				kv.fss_failover_node_identity || kv.ss_failover_node_identity;
			var found = ctx.nodes.filter(function(n) {
				return !!identity && String(n.locator) === id && (n.uid === identity || n.identity === identity);
			});
			return {id:id, uid:found.length === 1 ? found[0].uid : null};
		}
		function makeRequestId(prefix) {
			if (win.crypto && win.crypto.getRandomValues) {
				var bytes = new Uint32Array(3);
				win.crypto.getRandomValues(bytes);
				return prefix + '_' + bytes[0].toString(16) + '_' + bytes[1].toString(16) + '_' + bytes[2].toString(16);
			}
			return prefix + '_' + Date.now() + '_' + Math.floor(Math.random() * 1000000000);
		}

		// Manual switch to saved backup via workspace manualFailover with 15-min speed sample & identity guards.
		var manualCheckSeq = 0;
		function simpleNodeBlob(doc) {
			return doc && /^[03458]$/.test(String(doc.type)) &&
				['_dialer_proxy', '_dialer_proxy_identity', '_clash_dialer_proxy_raw', 'ss_obfs', 'v2ray_use_json', 'xray_use_json']
					.every(function(k) { return /^(0|)$/.test(String(doc[k] == null ? '' : doc[k])); });
		}
		function manualPlan(ctx) {
			var kv = ctx.kv, D = win.Fss4Dualstack;
			if (!D || !D.sha256Hex || !D.base64DecodeUtf8 || ctx.schema !== 2) return null;
			if (String(kv.ss_basic_enable) !== '1' || String(kv.ss_basic_proxy_ipv6) === '1') return null;
			var mode = String(kv.ss_basic_mode || ''), split = mode === '7';
			if (!/^[12357]$/.test(mode)) return null;
			if (split && (String(kv.ss_basic_shunt_unified) !== '1' || kv.ss_basic_shunt_default_dialer_node)) return null;
			var curId = String(split ? kv.ss_basic_shunt_default_node || '' : kv.fss_node_current || '');
			var curIdent = String(split ? kv.ss_basic_shunt_default_node_identity || '' : kv.fss_node_current_identity || '');
			if (!curId || !curIdent || curId === 'DIRECT') return null;
			var backup = readBackup(ctx);
			if (!backup.id || !backup.uid || String(kv.fss_node_failover_backup) !== backup.id || String(kv.fss_node_failover_identity) !== backup.uid) return null;
			var rawNodes = network.extractNodesFromKv(kv, {schema:2, edition:u.lite ? 'lite' : 'full'});
			var beforeRaw = rawNodes.filter(function(n) { return String(n.locator) === curId; })[0];
			var targetRaw = rawNodes.filter(function(n) { return String(n.locator) === backup.id && n.uid === backup.uid; })[0];
			if (!beforeRaw || !targetRaw || beforeRaw.uid === targetRaw.uid || targetRaw.compatible === false) return null;
			function decode(n) {
				try { return JSON.parse(D.base64DecodeUtf8(u.fss()['fss_node_' + n.locator] || '')); } catch (_) { return null; }
			}
			if (!simpleNodeBlob(decode(beforeRaw)) || !simpleNodeBlob(decode(targetRaw))) return null;
			function ident(n) {
				return {id:String(n.locator), uid:n.uid, source:n.source, identity:n.identity,
					blob:D.sha256Hex(String(u.fss()['fss_node_' + n.locator] || ''))};
			}
			return {before:ident(beforeRaw), target:ident(targetRaw), from:beforeRaw.name, to:targetRaw.name,
				split:split, system:ctx.system};
		}
		function manualSpeedRow(result, target) {
			var D = win.Fss4Dualstack, age = Math.floor(Date.now() / 1000) - (result && result.at);
			if (!D || !result || result.state !== 'done' || !/^SP_[A-Za-z0-9_-]{8,70}$/.test(result.requestId) ||
				! /^(google|gstatic|cloudflare)$/.test(result.url) || typeof result.at !== 'number' ||
				result.at !== Math.floor(result.at) || !(age >= 0 && age < 900) || !Array.isArray(result.results) ||
				result.total !== result.results.length || result.completed !== result.total) return null;
			var rows = result.results.filter(function(x) { return x && x.id === target.id; }), r = rows[0];
			if (!r) return null;
			var key = D.sha256Hex(JSON.stringify([target.id, target.uid, target.source, target.identity, target.blob]));
			return rows.length === 1 && r.binding === key && r.status === 'ok' && typeof r.ms === 'number' &&
				isFinite(r.ms) && r.ms === Math.floor(r.ms) && r.ms >= 0 ? r : null;
		}
		function openManualSwitch() {
			if (typeof state.nativeAction !== 'function' || typeof state.speedRequest !== 'function') {
				u.toast('手动切换组件未就绪，请稍后重试。'); return;
			}
			var plan = manualPlan(policyContext());
			if (!plan || plan.target.id === (plan.before && plan.before.id)) {
				u.toast('请先保存一个与当前出口不同的可用备用节点。'); return;
			}
			var seq = ++manualCheckSeq, planJson = JSON.stringify(plan);
			function currentPlan() { var p = manualPlan(policyContext()); return p ? JSON.stringify(p) : ''; }
			function active() { return seq === manualCheckSeq; }
			function needSpeed() {
				u.modal('请先测速', u.note('请在 15 分钟内成功测试「' + plan.to + '」后再切换。'),
					[u.cancel(), u.btn('前往测速', function() { u.close(); u.go('speed'); }, 'primary')]);
			}
			u.modal('核对备用节点', u.note('正在读取最近测速结果…'), [u.cancel()], function() { manualCheckSeq++; });
			return state.speedRequest('query', {requestId:''}).then(function(r) {
				if (!active()) return;
				if (currentPlan() !== planJson) return u.modal('配置已变化', u.note('配置已变化，请重新操作。'), [u.cancel()]);
				var measured = manualSpeedRow(r, plan.target);
				if (!measured) return needSpeed();
				var before = plan.before, target = plan.target;
				return state.nativeAction({action:'manualFailover', title:'切换到备用节点', label:'确认切换',
					params:{before:before, target:target, front:'', sample:r.requestId},
					canSwitch:function() { return active() && currentPlan() === planJson && !!manualSpeedRow(r, target); },
					details:u.stack(u.line('出口', plan.from + ' → ' + plan.to),
						u.note('插件将重启，连接会短暂中断。请确认后继续。', 'warn')),
					onSuccess:function() { manualCheckSeq++; }});
			}, function() { if (active()) needSpeed(); });
		}

		var foreignChecks = ['http://www.google.com/generate_204', 'http://www.gstatic.com/generate_204', 'http://developer.google.cn/generate_204',
			'http://connectivitycheck.gstatic.com/generate_204', 'http://edge.microsoft.com/captiveportal/generate_204', 'http://cp.cloudflare.com',
			'http://captive.apple.com', 'http://www.google.com', 'http://www.google.com.hk', 'http://www.google.com.tw'];
		var domesticChecks = ['http://www.baidu.com', 'http://www.sina.com', 'http://www.weibo.com', 'http://www.163.com',
			'http://connect.rom.miui.com/generate_204', 'http://connectivitycheck.platform.hicloud.com/generate_204', 'http://wifi.vivo.com.cn/generate_204',
			'http://www.apple.com/library/test/success.html', 'http://www.msftconnecttest.com/connecttest.txt'];
		function targets(links) { return links.map(function(v) { return [v, v.slice(7)]; }); }
		function urlChoices(links, current) {
			var opts = targets(links);
			if (!opts.some(function(o) { return o[0] === current; })) opts.unshift([current, current || '未设置']);
			return opts;
		}
		function protectionDefaults() {
			var ctx = policyContext(), orig = readBackup(ctx), d = {
				enable:saved(failPrefix + 'enable', defs.enable),
				backupUid:orig.uid || '',
				interval:saved(intervalKey, '3'),
				s5:saved(historyKey, defs.s5),
				furl:saved('ss_basic_furl', foreignChecks[0]),
				curl:saved('ss_basic_curl', domesticChecks[0])
			};
			['c1', 'c2', 'c3', 's1', 's2_1', 's2_2', 's3_1', 's3_2'].forEach(function(k) { d[k] = saved(failPrefix + k, defs[k]); });
			return d;
		}
		function protectionPlan(d, ctx, base) {
			var fields = {}, errors = [], backupUid = null;
			['enable', 'c1', 'c2', 'c3', 's1', 's2_1', 's2_2', 's3_1', 's3_2'].forEach(function(k) {
				if (values[k] ? values[k].indexOf(d[k]) < 0 : !/^[01]$/.test(d[k])) errors.push(conditionNames[k] + '设置无效');
				else if (d[k] !== base[k]) fields[failPrefix + k] = d[k];
			});
			if (['1', '2', '3', '4', '5'].indexOf(d.interval) < 0) errors.push('检测间隔设置无效');
			else if (d.interval !== base.interval) fields[intervalKey] = d.interval;
			if (values.s5.indexOf(d.s5) < 0) errors.push('历史记录上限设置无效');
			else if (d.s5 !== base.s5) fields[historyKey] = d.s5;
			if (d.enable === '1' && !['c1', 'c2', 'c3'].some(function(k) { return d[k] === '1'; })) errors.push('请至少开启一个提醒条件');
			if (d.enable === '1' && ctx.paused) errors.push(ctx.direct ? '未命中流量直连，监控已暂停' : '请先核对未命中出口与前置');
			if (d.backupUid !== base.backupUid) {
				if (d.backupUid && (ctx.paused || !ctx.system || ctx.front === d.backupUid)) errors.push('当前出口不可用，请稍后核对备用节点');
				var ch = fo && fo.editBackup(ctx, d.backupUid || null);
				if (!ch || ch.error || !ch.fields) errors.push('请核对备用节点选择');
				else { Object.keys(ch.fields).forEach(function(k) { fields[k] = ch.fields[k]; }); backupUid = d.backupUid || null; }
			}
			var urlPatch = {};
			if (d.furl !== base.furl) urlPatch.ss_basic_furl = d.furl;
			if (d.curl !== base.curl) urlPatch.ss_basic_curl = d.curl;
			return {errors:errors, fields:fields, backupUid:backupUid, urlPatch:urlPatch, payload:{schema:ctx.schema, fields:fields, backupUid:backupUid}};
		}
		function groupApiPrefix(k) {
			if (k.indexOf('fss_node_failover_') === 0) return 'fss_node_failover_';
			if (k === 'fss_failover_node_identity') return k;
			if (k.indexOf('ss_failover_') === 0) return 'ss_failover_';
			return k;
		}
		function sameProtectionBase(fields) {
			var keys = Object.keys(fields);
			if (!keys.length) return Promise.resolve(true);
			if (!(win.$ && win.$.ajax)) return Promise.resolve(false);
			var groups = {};
			keys.forEach(function(k) { var p = groupApiPrefix(k); (groups[p] || (groups[p] = [])).push(k); });
			return Promise.all(Object.keys(groups).map(function(prefix) {
				return new Promise(function(resolve) {
					win.$.ajax({type:'GET', url:'/_api/' + prefix, dataType:'json', cache:false, timeout:12000,
						error:function() { resolve(false); },
						success:function(body) {
							var values = body && body.result && body.result[0];
							if (!values || typeof values !== 'object' || Array.isArray(values)) { resolve(false); return; }
							resolve(groups[prefix].every(function(k) {
								var db = k.indexOf('fss_') === 0 ? u.fss() : u.db();
								return String(values[k] == null ? '' : values[k]) === String(db[k] == null ? '' : db[k]);
							}));
						}});
				});
			})).then(function(rs) { return rs.every(Boolean); }, function() { return false; });
		}
		var protSaving = false;
		function saveProtection(fs) {
			if (protSaving) return;
			var ctx = policyContext(), base = protectionDefaults(), plan = protectionPlan(fs.get(), ctx, base);
			if (plan.errors.length) { u.toast(plan.errors[0]); return; }
			var hasPolicy = Object.keys(plan.fields).length > 0, hasUrls = Object.keys(plan.urlPatch).length > 0;
			if (!hasPolicy && !hasUrls) { fs.clear(); u.render(); return; }
			var canStaticFo = win.Fss4Transport && typeof win.Fss4Transport.saveFailover === 'function';
			var canInstFo = win.Fss4Transport && typeof win.Fss4Transport.createRouterTransport === 'function';
			if (hasPolicy && !canStaticFo && !canInstFo) { u.toast('当前设备连接不可写，请稍后重试。'); return; }
			if (hasUrls && typeof state.nativeAction !== 'function') { u.toast('当前设备连接不可写，请稍后重试。'); return; }
			protSaving = true;
			u.render();
			var sentFields = JSON.parse(JSON.stringify(plan.fields));
			var urlPatch = JSON.parse(JSON.stringify(plan.urlPatch));
			function finishAll() {
				protSaving = false;
				if (!fs.dirty()) fs.clear();
				u.render();
				u.toast('故障与监测设置已保存');
			}
			function runUrlsOrDone() {
				if (!hasUrls) return finishAll();
				var stepDone = false;
				return state.nativeAction({action:'checks', params:urlPatch, title:'保存检测设置', confirm:false,
					onSuccess:function() {
						if (stepDone) return;
						stepDone = true;
						Object.keys(urlPatch).forEach(function(k) { u.db()[k] = urlPatch[k]; });
						finishAll();
					},
					onFailure:function() {
						if (stepDone) return;
						stepDone = true;
						protSaving = false; u.render();
					},
					onCancel:function() {
						if (stepDone) return;
						stepDone = true;
						protSaving = false; u.render();
					}
				});
			}
			if (!hasPolicy) return runUrlsOrDone();
			var rid = makeRequestId('FO');
			var foPayload = {requestId:rid, schema:plan.payload.schema, backupUid:plan.backupUid, fields:sentFields};
			function callSaveFailover() {
				if (canStaticFo) return win.Fss4Transport.saveFailover(foPayload, win.FSS4_REAL_DNS_TRANSPORT_OPTS || {});
				var rt = win.Fss4Transport.createRouterTransport(win.FSS4_REAL_DNS_TRANSPORT_OPTS || {});
				return Promise.resolve(rt.saveFailover(foPayload, {requestId:rid})).then(function(r) {
					if (rt.close) rt.close();
					return r;
				}, function(err) {
					if (rt.close) rt.close();
					throw err;
				});
			}
			return sameProtectionBase(sentFields).then(function(same) {
				if (!same) {
					protSaving = false; u.render();
					u.toast('设备设置已变化，请核对后再保存。'); return;
				}
				return callSaveFailover().then(function(r) {
					if (r && r.ok && r.readbackVerified === true && r.requestId === rid) {
						Object.keys(sentFields).forEach(function(k) {
							var db = k.indexOf('fss_') === 0 ? u.fss() : u.db();
							db[k] = sentFields[k];
						});
						runUrlsOrDone();
					} else {
						protSaving = false; u.render();
						u.toast(r && r.writes === 0 ? '保存未完成，请核对设置后重试。' : '保存结果暂未确认，请在任务与恢复中查询。');
					}
				}, function() {
					protSaving = false; u.render();
					u.toast('连接中断，请在任务与恢复中核对结果。');
				});
			}, function() { protSaving = false; u.render(); u.toast('保存失败，请重试。'); });
		}
		function focusProtectionTarget(fk) {
			var doc = win.document, node = null, all, i;
			if (fk === 'checks') { node = doc.getElementById('ux-protection-checks'); }
			if (!node) node = doc.getElementById('ux-' + fk) || doc.getElementById(fk);
			if (!node) {
				all = doc.querySelectorAll('[data-ux-field]');
				for (i = 0; i < all.length; i++) if (all[i].getAttribute('data-ux-field') === fk) { node = all[i]; break; }
			}
			if (node) {
				if (node.focus) try { node.focus({preventScroll:true}); } catch (_) { node.focus(); }
				if (node.scrollIntoView) node.scrollIntoView({block:'nearest'});
			}
		}
		function protectionPage() {
			if (!fo || !network) return note('故障策略组件未加载。', 'warn');
			var fs = u.formState('protection', protectionDefaults), d = fs.get(), ctx = policyContext(), base = protectionDefaults();
			var plan = protectionPlan(d, ctx, base);
			var params = u.params();
			if (params.focus) {
				var fk = String(params.focus);
				delete params.focus;
				win.setTimeout(function() { focusProtectionTarget(fk); }, 0);
			}
			function seg(text, active, fn, key) {
				return b(text, fn, active ? 'primary' : 'ghost', Object.assign({'aria-pressed':active}, key ? attrs(key, text) : {}));
			}
			function toggleRow(k) {
				return u.toggle(conditionNames[k], d[k] === '1', function(on) {
					fs.update(function(draft) { draft[k] = on ? '1' : '0'; });
				}, attrs(failPrefix + k, conditionNames[k]));
			}
			function numSelect(k, suffix) {
				var opts = pairs(values[k], suffix);
				if (opts.map(function(o) { return o[0]; }).indexOf(d[k]) < 0) opts.unshift([d[k], d[k], true]);
				return u.select(opts, d[k], function(v) { fs.update(function(draft) { draft[k] = v; }); }, attrs(failPrefix + k, conditionNames[k]));
			}
			var backupOptions = [['', '不指定备用']];
			ctx.nodes.forEach(function(n) {
				if (ctx.system !== n.uid && ctx.front !== String(n.locator) && (!fo || !fo.editBackup(ctx, n.uid).error)) {
					backupOptions.push([n.uid, n.name || ('节点 ' + n.locator)]);
				}
			});
			if (d.backupUid && !backupOptions.some(function(o) { return o[0] === d.backupUid; })) {
				backupOptions.unshift([d.backupUid, '原备用需重新核对']);
			}
			return stack(u.top('故障与监测', '', b('切换到备用节点', openManualSwitch, 'ghost')),
				box(title('监测模式'),
					row(seg('关闭', d.enable !== '1', function() { fs.update(function(dr) { dr.enable = '0'; }); }),
						seg('仅提醒', d.enable === '1', function() { fs.update(function(dr) { dr.enable = '1'; }); }, failPrefix + 'enable')),
					sub('发现异常时提醒你，不会自动更换节点。')),
				box(title('提醒条件'),
					row(toggleRow('c1'), u.field('连续失败次数', numSelect('s1', ' 次'))),
					row(toggleRow('c2'), u.field('统计窗口', numSelect('s2_1', ' 次')), u.field('失败超过', numSelect('s2_2', ' 次'))),
					row(toggleRow('c3'), u.field('统计窗口', numSelect('s3_1', ' 次')), u.field('平均延迟超过', numSelect('s3_2', ' ms'))),
					u.field('备用节点', u.select(backupOptions, d.backupUid, function(v) {
						fs.update(function(draft) { draft.backupUid = v; });
					}, attrs(failPrefix + 's4_3', '备用节点')))),
				e('div', {class:'box', id:'ux-protection-checks'},
					title('检测设置'),
					u.grid(u.field('检测间隔', u.select(intervals, d.interval, function(v) {
							fs.update(function(draft) { draft.interval = v; });
						}, attrs(intervalKey, '检测间隔'))),
						u.field('历史记录上限', u.select(pairs(historySizes, ' 行'), d.s5, function(v) {
							fs.update(function(draft) { draft.s5 = v; });
						}, attrs(historyKey, '历史记录上限'))),
						u.field('国外检测网址', u.select(urlChoices(foreignChecks, d.furl), d.furl, function(v) {
							fs.update(function(draft) { draft.furl = v; });
						}, attrs('ss_basic_furl', '国外检测网址'))),
						u.field('国内检测网址', u.select(urlChoices(domesticChecks, d.curl), d.curl, function(v) {
							fs.update(function(draft) { draft.curl = v; });
						}, attrs('ss_basic_curl', '国内检测网址'))))),
				plan.errors.length ? stack(plan.errors.map(function(t) { return note(t, 'warn'); })) : null,
				u.saveBar(fs, {saveLabel:'保存', onSave:function() { saveProtection(fs); },
					busy:function() { return protSaving; }, disabled:function() { return plan.errors.length > 0; }}));
		}

		// Logs page with real masked log lines, source tabs, pause/manual refresh and export download.
		var book, bookSize, source = 'plugin', resolver = 'cdn', logParams = null, logIssue = null, logTaskFilter = '';
		var logGeneration = 0, pollTimer, reader, paused = {}, range = {from:'', to:''}, rawLines = [];
		function endPoll() {
			logGeneration++;
			if (pollTimer) win.clearTimeout(pollTimer);
			pollTimer = null;
			if (reader) reader.abort();
			reader = null;
		}
		state.onDiagnosticsLeave = function(was) {
			if (was === 'logs') endPoll();
			if (was === 'diag') { win.clearTimeout(digTimer); if (dig.running) resetDig(); stopRuntime(); }
		};
		win.addEventListener('pagehide', function() { endPoll(); stopRuntime(); resetDig(); });
		win.document.addEventListener('visibilitychange', function() {
			if (!win.document.hidden && u.route() === 'diag') u.render();
			if (u.route() !== 'logs') return;
			if (win.document.hidden) endPoll();
			else u.render();
		});
		function maskLogLine(text) {
			return String(text == null ? '' : text)
				.replace(/\b(?:ss|ssr|vmess|vless|trojan|hysteria2?|tuic|anytls):\/\/[^\s"'<>]+/gi, '[已隐藏链接]')
				.replace(/((?:token|password|passwd|pass|secret|auth|uuid|cookie|authorization|key)\s*["']?\s*[=:]\s*["']?)[^\s&;"',}]+/gi, '$1***')
				.replace(/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi, '****-****');
		}
		function lineTime(t) {
			var m = /(\d{2}:\d{2})(?::\d{2})?/.exec(String(t || ''));
			return m ? m[1] : '';
		}
		function inRange(text) {
			var time = lineTime(text);
			if (!range.from && !range.to) return true;
			if (range.from && range.to && range.from > range.to) return !!time && (time >= range.from || time <= range.to);
			return !!time && (!range.from || time >= range.from) && (!range.to || time <= range.to);
		}
		function logPage() {
			if (!logs) return note('日志解析组件未加载。', 'warn');
			endPoll();
			var generation = logGeneration, size = +saved(historyKey, defs.s5), params = u.params();
			if (!book || size !== bookSize) { book = logs.logs(size); bookSize = size; paused = {}; rawLines = []; }
			if (params !== logParams) {
				logParams = params;
				if (own(logTitles, params.tabName)) source = params.tabName;
				if (logs.groups.indexOf(params.preset) >= 0) resolver = params.preset;
				logTaskFilter = String(params.task || params.notice || '').replace(/[^A-Za-z0-9_-]/g, '').slice(0, 80);
				delete params.tabName; delete params.preset; delete params.task; delete params.notice;
				logIssue = null;
			}
			book.select(source);
			var output = e('pre', {tabindex:'0', style:{maxHeight:'360px', overflow:'auto', whiteSpace:'pre-wrap'}}, '正在读取…');
			var status = e('div', {role:'status', 'aria-live':'polite'}, '正在读取…'), failSlot = e('div', {});
			var latestShown = [], filterSlot = e('div', {});
			function logFailModel(info) {
				var dm = win.Fss4Diagnostics;
				if (dm && dm.logFailure) return dm.logFailure(info);
				return channelFailureModel(info && info.threw ? 'query_failed' : info && info.rejected ? 'execution_failed' : 'receipt_unavailable', 'logs');
			}
			function classifyLogAttempt(fetchThrew, lastHttp) {
				if (!win.fetch) return logFailModel({noFetch:true});
				if (fetchThrew) return logFailModel({threw:true});
				if (!lastHttp) return logFailModel({});
				if (lastHttp.status !== 200 || lastHttp.redirected) return logFailModel({httpBad:true, status:lastHttp.status});
				return logFailModel({contentFailed:true});
			}
			function extractRawLines(text) {
				if (typeof text !== 'string' || /^\s*</.test(text)) return [];
				return text.split(/\r?\n/).filter(function(line) {
					return line && line.length <= 4096 && line.indexOf('XU6J03M6') < 0;
				}).map(maskLogLine);
			}
			function exportLogs() {
				var v = book.read(), lines = latestShown.slice();
				if (!lines.length) { u.toast('当前没有可导出的日志。'); return; }
				if (!win.Blob || !win.URL || !win.URL.createObjectURL || !win.URL.revokeObjectURL) { u.toast('当前浏览器不支持文件下载。'); return; }
				var url, a;
				try {
					url = win.URL.createObjectURL(new win.Blob([lines.join('\n') + '\n'], {type:'text/plain;charset=utf-8'}));
					a = e('a', {href:url, download:'fancyss-' + source + '-logs.txt'});
					win.document.body.appendChild(a); a.click();
					u.toast('日志文件已开始下载');
				} catch (_) { u.toast('下载失败，请检查浏览器权限。'); }
				finally {
					if (a && a.parentNode) a.parentNode.removeChild(a);
					if (url) win.setTimeout(function() { win.URL.revokeObjectURL(url); }, 1000);
				}
			}
			var download = b('导出日志', exportLogs, 'primary');
			function retryRead() { if (u.route() !== 'logs' || paused[source]) return; logIssue = null; u.render(); }
			function paint() {
				if (generation !== logGeneration) return;
				var v = book.read(), pos = output.scrollTop;
var failed = v.status === 'failed' || Boolean(logIssue);
				var lines = rawLines.length ? rawLines.filter(inRange) : [];
				if (logTaskFilter) lines = lines.filter(function (ln) { return ln.indexOf(logTaskFilter) !== -1; });
				latestShown = lines.length ? lines.slice() : [];
				var f = failed ? (logIssue || logFailModel({})) : null;
				var stateText = paused[source] ? '已暂停' : (failed ? '读取失败' : pick({failed:'读取失败', history:'定时刷新', live:'实时', empty:'暂时没有日志'}, v.status));
				status.textContent = stateText + ' · ' + lines.length + ' 条' + (f ? ' · ' + f.label : '') + (v.truncated ? ' · 已截断较早内容' : '') + (failed && lines.length ? ' · 保留上次结果' : '');
				failSlot.textContent = '';
				filterSlot.textContent = '';
				if (logTaskFilter) filterSlot.appendChild(row(note('筛选任务号：' + logTaskFilter),
					b('清除筛选', function () { logTaskFilter = ''; u.render(); }, 'sm link')));
				if (f) failSlot.appendChild(stack(note(f.label + ' · ' + f.reason, 'warn'),
					b(f.retryLabel || '重试读取', retryRead, 'sm link', {id:'ux-log-retry', disabled:!!paused[source]})));
				output.textContent = lines.length ? lines.join('\n') : (failed ? '' : '暂无匹配日志');
				output.scrollTop = pos;
			}
			function poll() {
				if (generation !== logGeneration || u.route() !== 'logs' || win.document.hidden || paused[source]) return;
				reader = win.AbortController ? new win.AbortController() : null;
				var fetchThrew = false, lastHttp = null, capturedText = null, textPending = [];
				function fetchFile(path, options) {
					if (generation !== logGeneration || !win.fetch) { fetchThrew = true; return null; }
					options = options || {};
					if (reader) options.signal = reader.signal;
					return win.fetch(path, options).then(function(r) {
						lastHttp = r;
						if (!r || typeof r.text !== 'function') return r;
						var tp = Promise.resolve(r.text());
						textPending.push(tp.then(function(t) { capturedText = t; }, function() { return null; }));
						return {status:r.status, redirected:r.redirected, headers:r.headers, text:function() { return tp; }};
					}, function(err) { fetchThrew = true; throw err; });
				}
				var job;
				try { job = book.refresh(fetchFile, resolver); } catch (_) { job = null; }
				if (!job || typeof job.then !== 'function') {
					if (generation !== logGeneration || u.route() !== 'logs') return;
					logIssue = logFailModel({rejected:true});
					paint();
					return;
				}
				job.then(function() {
					return Promise.all(textPending);
				}).then(function() {
					if (generation !== logGeneration || u.route() !== 'logs') return;
					reader = null;
					var v = book.read();
					if (v && v.status === 'failed') logIssue = classifyLogAttempt(fetchThrew, lastHttp);
					else if (v) logIssue = null;
					rawLines = extractRawLines(capturedText);
					paint();
					pollTimer = win.setTimeout(poll, 5000);
				}, function() {
					if (generation !== logGeneration || u.route() !== 'logs') return;
					reader = null;
					logIssue = logFailModel({rejected:true});
					paint();
				});
			}
			function pickSource(k) {
				endPoll(); source = k; logIssue = null; rawLines = []; u.render();
			}
			function timeField(text, k) {
				return u.field(text, u.input(range[k], function(v) { range[k] = v; paint(); }, {type:'time', 'aria-label':text}));
			}
			if (paused[source]) paint(); else poll();
			return stack(u.top('日志', '', download),
				e('div', {class:'tabs'}, Object.keys(logTitles).map(function(k) {
					return b(logTitles[k], function() { pickSource(k); }, source === k ? 'sm primary' : 'sm ghost', {'aria-pressed':source === k});
				})),
				source === 'resolver' ? u.field('解析组', u.select(logs.groups.map(function(k) { return [k, digGroups[k]]; }), resolver,
					function(v) { resolver = v; rawLines = []; u.render(); }, {disabled:!!paused[source]})) : null,
				u.grid(timeField('起始时间', 'from'), timeField('结束时间', 'to')),
				box(status, filterSlot, failSlot, output, tools(b(paused[source] ? '恢复刷新' : '暂停刷新', function() {
						paused[source] = !paused[source]; book.pause(paused[source]); u.render();
					}, 'sm ghost'), b('手动刷新', function() { logIssue = null; u.render(); }, 'sm link', {disabled:!!paused[source]}))),
				row(link('路径诊断', 'diag'), b('返回', function() {
					if (win.history && win.history.length > 1) win.history.back(); else u.go('diag');
				}, 'sm link')));
		}

		// Global task records modal (hooked by core chrome, auto-open and links).
		function findInnerButton(node) {
			if (!node) return null;
			if (node.tagName === 'BUTTON') return node;
			return node.querySelector ? node.querySelector('button') : null;
		}
		state.openTasksModal = function(taskId) {
			var events = items(), pend = events.filter(function(x) { return x.pending; })[0], ev = u.evidence() || {};
			var wantedId = taskId == null ? '' : String(taskId), hitCard = null;
			var bannerNode = state.guardBanner ? state.guardBanner() : null;
			var protectedPending = events.some(function(x) { return x.pending && /保护/.test(x.result || ''); });
			var guardActionBtn = findInnerButton(bannerNode);
			if (!guardActionBtn && protectedPending) guardActionBtn = findInnerButton(state.guardButton && state.guardButton());
			var guardBox = (bannerNode || protectedPending) ? box(
				e('div', {}, e('strong', {}, '配置保护中')),
				e('div', {}, '上次修改未能确认是否完成。为避免配置出错，已暂时锁定修改功能。'),
				guardActionBtn ? b('检查并恢复', function() { guardActionBtn.click(); }, 'primary') : null) : null;
			function statusTag(x) {
				if (x.pending) return tag('待确认', 'warn');
				return /生效|加载|完成|成功/.test(String(x.result || '')) ? tag('已生效', 'ok') : tag('已保存');
			}
			var list = events.length ? events.map(function(x) {
				var card = box(row(title(x.title), statusTag(x)),
					line('时间', when(x.at)),
					e('details', {}, e('summary', {}, '技术详情'),
						line('requestId', x.id || '—'),
						line('结果说明', x.result || '—'),
						line('已保存版本', ev.savedRevision != null ? 'v' + ev.savedRevision : '待核实'),
						line('已加载版本', ev.loadedRevision != null ? 'v' + ev.loadedRevision : '待核实')));
				var tid = x && x.id != null ? String(x.id) : '';
				card.setAttribute('data-task-id', tid);
				card.setAttribute('tabindex', '-1');
				if (wantedId && tid === wantedId && !hitCard) {
					hitCard = card;
					card.className = (card.className ? card.className + ' ' : '') + 'hl';
					card.style.outline = '2px solid #7dd3fc';
				}
				return card;
			}) : note('暂无任务记录。');
			u.modal('任务与恢复', stack(
				guardBox,
				pend ? box(row(title('有一项操作尚未确认结果'), tag('待确认', 'warn')),
					b('查询结果', function() { queryOriginal(); }, 'primary')) : null,
				title('最近记录'), list
			), [b('查看日志', function() { u.close(); u.go('logs'); }, 'link sm'), u.cancel('关闭')]);
			if (hitCard) u.focus(hitCard);
		};
		function queryOriginal() { if (state.queryOriginal) state.queryOriginal(); }

		u.page('diag', diagPage);
		u.page('logs', logPage);
		u.page('protection', protectionPage);
	});
})();
