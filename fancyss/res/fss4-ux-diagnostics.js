/* UX-H. Diagnostics, live failover policy save (single-modal confirm), DIG probe, logs & receipts. */
(function() {
	'use strict';
	window.Fss4UX.register(function(u) {
		var win = u.win, state = u.state, e = u.el, b = u.btn, box = u.box, stack = u.stack, row = u.row;
		var line = u.line, tools = u.tools, link = u.link, note = u.note, tag = u.tag;
		var logs = win.Fss4Logs, health = win.Fss4Health, fo = win.Fss4Failover, network = win.Fss4Network;
		var failPrefix = 'ss_failover_', historyKey = failPrefix + 's5', intervalKey = 'ss_basic_interval';
		var logTitles = {plugin:'插件日志',subscription:'订阅日志',foreign:'国外历史',domestic:'国内历史',dig:'DIG 日志',resolver:'解析日志'};
		var logEvent = {success:'成功',failed:'失败',timeout:'超时',refused:'拒绝',protected:'保护中',registration:'登记',rollback:'回退',start:'开始'};
		var digGroups = {cdn:'CDN','apple-cn':'Apple 中国','google-cn':'Google 中国',gfwlist:'GFWList',chnlist:'CHNList',custom:'自定义'};
		var intervals = [['1','2–3 秒'],['2','4–7 秒'],['3','8–15 秒'],['4','16–31 秒'],['5','32–63 秒']];
		var historySizes = ['1000','2000','3000','4000'], bands = ['10','15','20'];
		var values = {s1:['2','3','4','5'],s2_1:bands,s2_2:['2','3','4','5','6','7','8'],s3_1:bands,
			s3_2:['100','150','200','250','300','350','400','450','500','1000'],s5:historySizes};
		var defs = {enable:'0',c1:'1',c2:'0',c3:'0',s1:'3',s2_1:'10',s2_2:'3',s3_1:'10',s3_2:'500',s5:'1000'};
		var conditionNames = {enable:'故障提醒',c1:'连续失败',c2:'窗口内失败',c3:'平均成功耗时',s1:'连续失败次数',
			s2_1:'失败统计窗口',s2_2:'失败次数阈值',s3_1:'耗时统计窗口',s3_2:'耗时阈值',s5:'历史上限'};
		function own(obj,k) { return Object.prototype.hasOwnProperty.call(obj,k); }
		function pick(obj,k) { return own(obj,k) ? obj[k] : '未记录'; }
		function attrs(key,name) { return {id:'ux-' + key,'data-ux-field':key,'aria-label':name}; }
		function sub(text) { return e('div',{class:'sub'},text); }
		function title(text) { return e('h3',{},text); }
		function when(ms) { return ms && isFinite(Number(ms)) ? new Date(Number(ms)).toLocaleString() : '未记录时间'; }
		function items() { return state.receipts ? state.receipts() : []; }
		function schema() { return String(u.fss().fss_data_schema || u.saved('fss_data_schema','1')) === '2' ? 2 : 1; }
		function saved(k,d) { return String(u.saved(k,d)); }
		function get(k,d) { return String(u.get(k,saved(k,d))); }
		function ver(v) { return v == null ? '待核实' : 'v' + v; }
		function displayPlan(p) { return p === '1' ? 'ChinaDNS-NG' : p === '2' ? 'SmartDNS' : '待核实'; }
		function nameOf(uid) {
			var names = state.nodes ? state.nodes(true).filter(function(n) { return n.uid === uid && !n.blocked; }) : [];
			return uid && names.length === 1 ? names[0].name : '身份待核实';
		}
		function pairs(vals) { return vals.map(function(v) { return [v,v]; }); }
		function notice(text) { return e('div',{role:'status','aria-live':'polite'},text); }
		function latest() {
			var recent = items()[0];
			return recent ? box(row(title('最近事件'),link('全部记录','main')),line(recent.title,recent.result)) : null;
		}
		function domain(value) {
			return value.length <= 253 && value.indexOf('.') > 0 && /[a-z]/i.test(value.split('.').pop()) &&
				value.split('.').every(function(s) { return /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(s); });
		}

		state.routeInputs = function() {
			var acl = state.aclPreview && state.aclPreview();
			if (!acl || !acl.ok || !acl.scopeSummary) return {};
			return {acl:{rows:acl.scopeSummary.aclRows, defaults:acl.scopeSummary.aclDefaults,
				mainMode:acl.mainMode,dnsHijack:acl.dnsHijack},
				kv:{ss_basic_shunt_ingress_mode:saved('ss_basic_shunt_ingress_mode','2'),ss_basic_dns_hijack:saved('ss_basic_dns_hijack','1')}};
		};
		var query = {device:'',target:'',ip:'',mac:'',port:'443',transport:'tcp',family:'4',result:null};
		var internal = {socks:'插件内部 SOCKS',relay:'代理 DNS 中继',probe:'代理连通性检测'};
		var previousParams;
		function stop(text,route) { return {stop:text,fix:route || 'acl'}; }
		function gate(vm, q) {
			if (!/^[1-9]\d{0,4}$/.test(q.port) || Number(q.port) > 65535) return stop('请输入 1–65535 之间的端口。','diag');
			if (!vm || !vm.ok) return stop('尚未取得设备范围，请重新读取。');
			if (vm.scopeSummary.invalidRowCount) return stop('例外中有待修记录，请先检查访问控制。');
			var selected = q.device === 'default' ? vm.defaultRow : vm.rows.filter(function(r) { return r.id === q.device; })[0];
			if (!selected || !selected.effective || selected.valid === false) return stop('设备已变更，请重新选择。');
			var eff = selected.effective;
			if (q.family === '6') {
				if (!vm.entry6) return stop('IPv6 入口未开启，未进入分流。','dual');
				if (q.device !== 'default' && !eff.ipv6Applicable) {
					return stop('此例外不匹配 IPv6，需按后续例外或其余设备范围核对。');
				}
			}
			if (eff.mode === 0) return stop('设备已绕过，未进入分流。');
			if (q.transport === 'udp' && !eff.udp) return stop('设备未开启 UDP 代理，未进入分流。');
			if (q.transport === 'udp' && q.port === '443' && eff.blockQuic) return stop('设备屏蔽 QUIC，请核对 UDP 443。');
			if (q.transport === 'tcp' && eff.ports !== 'all' && String(eff.ports).split(',').indexOf(q.port) < 0) {
				return stop('TCP 端口不在代理范围，未进入分流。');
			}
			if (eff.mode !== 7) return stop('设备采用独立代理策略，不经过服务分流表。');
			return {raw:selected.raw || {}, label:q.device === 'default' ? '其余设备' : selected.name || '指定设备',
				hasOverlap:!!(selected.overlaps && selected.overlaps.length)};
		}
		function listEntries() {
			var W = win.Fss4Wblist, all = {}, entries = [];
			if (!W) return null;
			var fields = ['ss_wan_white_domain','ss_wan_black_domain','ss_wan_white_ip','ss_wan_black_ip'];
			fields.forEach(function(k) { all[k] = W.decodeMaybeBase64(u.saved(k,'')); });
			var report = W.validateLists(all);
			if (!report.ok) return null;
			fields.forEach(function(k) {
				report.byList[k].uniqueEntries.forEach(function(x) {
					var item = {side:k.indexOf('_white_') >= 0 ? 'direct' : 'proxy',line:x.lineNumber};
					if (k.indexOf('_domain') >= 0) item.domains = [x.canonical];
					else item.ips = [x.rawToken];
					entries.push(item);
				});
			});
			return entries;
		}
		function predictionTable(manager,entries) {
			var routes = win.Fss4Routes;
			if (!routes || !manager.compileRoutes) return null;
			return manager.compileRoutes({view:'draft',routesApi:{
				computeRoutesTraceDetailed:routes.computeRoutesTraceDetailed,
				computeRoutesCompileDetailed:function(request,snapshot) {
					return routes.computeRoutesCompileDetailed(request,Object.assign({},snapshot,{lists:entries}));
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
			if (!m || m.error || !api || !api.resolveFrontChain) return stop('路径资料不完整。','rules');
			var unified = m.mode === '7' && m.unified, target = m.system, front = null;
			var match = m.mode !== '7' ? '当前节点' : unified ? '跟随未命中出口' : '旧版内部请求，待迁移';
			var v6 = q.device === 'probe' && q.family === '6';
			if (unified) {
				target = m.fallback;
				front = target && target.front;
			}
			if (v6) {
				if (!m.entry6) return stop('IPv6 入口未开启。','dual');
				if (!unified) return stop('当前方案无法确认 IPv6 探测出口。','dual');
				if (m.global6.mode === 'node') {
					target = m.global6.node; front = null; match = 'IPv6 指定出口';
				} else if (m.global6.mode === 'direct' || m.global6.mode === 'reject') {
					return stop('IPv6 未使用代理出口，探测请求被阻止。','dual');
				} else if (m.global6.mode !== 'follow') return stop('请先核对 IPv6 出口。','dual');
			}
			if (unified && target && target.id === 'DIRECT') return stop('未命中流量直连，仅限代理的内部请求被阻止。','rules');
			if (!target || !target.id || (unified && !target.identity)) return stop('出口身份待修复。','rules');
			if (front && front.id && front.id !== 'NONE' && !front.identity) return stop('前置身份待修复。','rules');
			var chain = api.resolveFrontChain(m.nodes,target,front || {id:''},{family:v6?'6':'4',edition:u.lite?'lite':'full'});
			if (!chain.ok || !chain.pathLabels.length) return stop('节点或前置不可用，请核对出口。','rules');
			return {entry:internal[q.device],rule:match,path:chain.pathLabels.join(' → '),internal:true,
				dns:q.device === 'relay' ? '仅适用于已配置的代理中继' : ''};
		}
		function predict(q, useDraft) {
			if (own(internal,q.device)) return internalRoute(q);
			var vm = state.aclPreview && state.aclPreview(!useDraft), entry = gate(vm,q);
			if (entry.stop) return entry;
			var host = q.target.toLowerCase().trim(), summaries = state.pathSummary ? state.pathSummary(!useDraft) : [];
			var services = summaries.filter(function(s) { return s.name.toLowerCase() === host; });
			if (!host) return stop('先填写域名或已启用的服务名。','diag');
			if (services.length > 1) return stop('服务名重复，请使用具体域名核对。','rules');
			if (services.length === 1 && !domain(host)) {
				var service = services[0];
				if (!service.valid) return stop('该服务路径存在失效引用。','rules');
				return {entry:entry.label,rule:service.name,path:q.family === '6' ? service.v6 : service.v4,
					dns:'需输入域名才能判断名单、优先级和 DNS。',configOnly:true,overlap:entry.hasOverlap};
			}
			if (!domain(host)) return stop('未找到此服务，请填写完整域名。','diag');
			var entries = listEntries();
			if (!entries) return stop('名单无法读取或有无效行，需先检查黑白名单。','wan');
			var manager = state.pathCompiler && state.pathCompiler(null, !useDraft);
			if (!manager || !manager.traceDualstackDomain) return stop('缺少可用的分流编译结果。','rules');
			var raw = entry.raw;
			var src = raw.ip && raw.ip.indexOf('/') < 0 ? raw.ip : q.ip.trim();
			var mac = raw.mac || q.mac.trim();
			if (src && win.Fss4Acl && !win.Fss4Acl.validIpv4Host(src)) return stop('请核对设备的 IPv4 地址。','diag');
			if (mac && win.Fss4Acl && !win.Fss4Acl.validMac(mac)) return stop('请核对设备的 MAC 地址。','diag');
			if (raw.ip && raw.ip.indexOf('/') >= 0 && src && win.Fss4Acl && !win.Fss4Acl.ipInSource(src,raw.ip)) {
				return stop('设备 IPv4 不在所选范围。','diag');
			}
			// For generic "其余设备" checks without an explicit IP/MAC, synthesize a non-exception LAN host.
			if (q.device === 'default' && (!src || !mac)) {
				var synth = defaultProbeHost(vm);
				if (!src) src = synth.ip;
				if (!mac) mac = synth.mac;
			}
			var compilation = predictionTable(manager,entries);
			if (entries.length && !compilation) return stop('暂时无法核对名单优先级。','wan');
			var compiled = manager.traceDualstackDomain({domain:host,address:null,source4:src,
				mac:mac,transport:q.transport,port:Number(q.port),entry:'lan',dnsSource:'trusted'},{compileResult:compilation});
			var trace = compiled && (q.family === '6' ? compiled.ipv6 : compiled.ipv4);
			if (!trace || String(trace.family) !== q.family) return stop('当前资料不足以核对同一地址族的路径。','rules');
			if (trace.reason === 'DEVICE_SOURCE_UNKNOWN') return stop('需要填写设备的实际' + (q.family === '6' ? ' MAC' : ' IPv4') + ' 地址。','diag');
			if (trace.aclId && q.device === 'default' && trace.aclId !== 'default') return stop('此设备命中了指定例外，请选择对应的设备记录。');
			if (trace.source === 'list_direct') return {entry:entry.label,rule:'命中优先直连名单',path:'直连',list:true};
			if (!trace.entered) return stop('编译结果显示未进入分流，需核对入口。');
			var match = summaries.filter(function(s) { return s.id === trace.ruleId; })[0];
			var action = pick({blocked:'路径受限',direct:'直连',reject:'拒绝',proxy:'代理'},trace.action);
			if (trace.action === 'blocked') return stop('当前分支暂不可用，请核对路径及引用。','rules');
			if (!match && trace.ruleId && trace.reason !== 'NO_SERVICE_MATCH' && !/^(fallback|fallback_follow|global6)$/.test(trace.source))
				return stop('规则已变化，请刷新后重试。','rules');
			if (trace.action === 'proxy' && (!trace.path || !trace.path.length)) return stop('出口身份待修复。','rules');
			return {entry:entry.label,rule:match ? match.name : trace.source === 'global6' ? 'IPv6 统一出口' : '未命中，使用默认出口',
				path:trace.path && trace.path.length ? trace.path.map(nameOf).join(' → ') : action,
				dns:(compiled.resolver === 'smart' ? 'SmartDNS' : 'ChinaDNS-NG') + ' · ' +
					(q.family === '6' ? 'AAAA' : 'A') + (trace.dnsAAAA === 'drop' && q.family === '6' ? ' 已过滤' : ''),
				limited:!match, overlap:entry.hasOverlap};
		}
		function displayPrediction(p) {
			if (!p) return sub('尚未计算。');
			if (p.stop) return stack(note(p.stop,'warn'),p.fix === 'diag' ? null :
				link(pick({acl:'查看访问控制',dual:'查看 IPv6',wan:'查看黑白名单',rules:'管理规则'},p.fix),p.fix));
			return stack(
				p.overlap ? note('存在重叠设备例外，当前结果按第一条命中顺序计算。','warn') : null,
				line('入口',p.entry + (p.internal ? ' · 专用入口' : p.list ? ' · 绕过分流' : ' · 已纳入')),
				line(p.configOnly ? '指定服务' : p.internal ? '出口来源' : '匹配结果',p.rule),
				line('出口路径',p.path),
				p.dns ? line('DNS',p.dns) : null,
				tools(p.internal ? null : link('访问控制','acl'),p.list ? link('黑白名单','wan') : link('管理规则','rules'),
					p.internal ? null : link('DNS 测试','dig',{source:'diag'})));
		}
		// Same read-only adapter and freshness boundary as the overview.
		var runtimeSlot, runtimeSample, runtimeTimer, runtimeReceived = 0, runtimeSeq = 0, runtimeReading = false;
		function sampleTime(at) { return at < 1e11 ? at * 1000 : Number(at); }
		function remaining(at) {
			var age = Date.now() - sampleTime(at);
			return isFinite(age) && age >= -15000 ? Math.max(0,60000 - Math.max(0,age)) : 0;
		}
		function stopRuntime() {
			runtimeSeq++;
			runtimeReading = false;
			runtimeSlot = runtimeSample = null;
			win.clearTimeout(runtimeTimer);
		}
		function readRuntime() {
			var api = win.Fss4Transport, overview = win.Fss4Overview;
			if (runtimeReading || !api || !api.observe || !overview || !overview.runtimeReadback) return;
			var seq = ++runtimeSeq;
			runtimeReading = true;
			state.refreshDiagnosticRuntime();
			function accept(raw) {
				if (runtimeSeq !== seq) return;
				runtimeReading = false;
				runtimeReceived = Date.now();
				try { runtimeSample = raw && overview.runtimeReadback(raw); } catch (_) { runtimeSample = null; }
				if (!runtimeSample) u.toast('未读取到设备状态。');
				state.refreshDiagnosticRuntime();
			}
			try { api.observe('runtime-read',[]).then(accept,function() { accept(null); }); } catch (_) { accept(null); }
		}
		state.refreshDiagnosticRuntime = function () {
			if (!runtimeSlot || !win.document.contains(runtimeSlot)) return;
			runtimeSlot.textContent = '';
			runtimeSlot.appendChild(runtimeContent());
		};
		function liveRuntimeLine() {
			runtimeSlot = e('div', {'aria-live':'polite'}, runtimeContent());
			return runtimeSlot;
		}
		function runtimeContent() {
			win.clearTimeout(runtimeTimer);
			var rt = state.latestRuntime && state.latestRuntime();
			if (runtimeSample && (!rt || remaining(runtimeSample.sampledAt) && runtimeSample.sampledAt >= rt.sampledAt)) rt = runtimeSample;
			var left = rt && remaining(rt.sampledAt);
			if (rt && rt === runtimeSample) left = Math.max(0,Math.min(left,runtimeReceived+60000-Date.now()));
			var button = win.Fss4Transport && win.Fss4Transport.observe && win.Fss4Overview && win.Fss4Overview.runtimeReadback ?
				b(runtimeReading ? '读取中…' : '读取运行状态',readRuntime,'sm link',{disabled:runtimeReading}) : link('运行详情','status');
			if (!left) return line('运行证据',row(sub(rt ? '采样已过期或设备时钟异常' : '尚未核实'),button));
			runtimeTimer = win.setTimeout(state.refreshDiagnosticRuntime,left);
			var text = !rt.owner ? '未确认 Xray 监听' : (rt.order === 'different' ? 'Xray 运行中 · 路由顺序不一致' :
				(rt.order === 'matched' ? 'Xray 运行中 · 路由顺序一致' : 'Xray 运行中 · 路由未核实'));
			return stack(line('设备回读', row(text,button)),
				sub('采样于 ' + when(sampleTime(rt.sampledAt)) + ' · 60 秒内有效'));
		}
		function keyFor(q) {
			return JSON.stringify([q.device,q.target,q.port,q.transport,q.family,q.ip,q.mac]);
		}
		function diagPage() {
			var params = u.params(), vm = state.aclPreview && state.aclPreview(true), ev = u.evidence();
			if (previousParams !== params) {
				previousParams = params;
				if (params.device && params.device !== query.device) { query.device = params.device; query.ip = ''; query.mac = ''; }
				if (params.family === '4' || params.family === '6') query.family = params.family;
				if (params.source === 'wan' && state.wanTarget) query.target = state.wanTarget;
				if (params.q) query.target = params.q;
			}
			var devices = vm && vm.ok ? vm.rows.map(function(r) { return [r.id,r.name || '指定设备 ' + r.index]; }) : [];
			if (!query.device && vm && vm.ok) query.device = devices.length === 1 ? devices[0][0] : 'default';
			devices.push(['default','其余设备']);
			Object.keys(internal).forEach(function (key) { devices.push([key,internal[key]]); });
			var dedicated = own(internal,query.device);
			if (!devices.some(function(d) { return d[0] === query.device; })) devices.unshift(['','请选择设备',true]);
			function inspect(draft) {
				query.result = {key:keyFor(query),draft:!!draft,at:Date.now(),revision:ev.loadedRevision};
				u.render();
			}
			function choice(name,key,opts) {
				return u.field(name,u.select(opts,query[key],function(v) { query[key] = v; if (key === 'device') { query.ip = ''; query.mac = ''; } query.result = null; u.render(); },attrs('diag-'+key,name)));
			}
			function edit(name,key) {
				return u.field(name,u.input(query[key],null,Object.assign(attrs('diag-'+key,name),{
					placeholder:pick({target:'输入域名（如 netflix.com）或服务名',port:'1–65535',ip:'可选：指定设备 IPv4',mac:'可选：指定设备 MAC'},key),
					oninput:function(evt) {
						query[key] = evt.target.value; query.result = null;
						if (output) { output.hidden = true; output.textContent = ''; stopRuntime(); }
					},
					onkeydown:function(evt) { if (evt.key === 'Enter') { evt.preventDefault(); inspect(false); } }
				})));
			}
			var selectedRow = vm && vm.ok && vm.rows.filter(function(r) { return r.id === query.device; })[0];
			var source = selectedRow && selectedRow.raw || {};
			var showAddress = qNeedsAddress(selectedRow, source);
			function qNeedsAddress(sel, src) {
				if (query.device === 'default') return false;
				return query.family === '4' ? (!src.ip || src.ip.indexOf('/') >= 0) : !src.mac;
			}
			var hasRouteDraft = u.items().some(function(i) { return i.scope === 'paths' || i.key === 'ss_basic_dns_plan'; });
			var checked = query.result && query.result.key === keyFor(query) ? query.result : null;
			var prediction = checked ? predict(query, checked.draft) : null;
			var family = choice('地址族','family',[['4','IPv4'],['6','IPv6']]);
			var output = checked ? box(row(title(dedicated ? internal[query.device] : query.target || '设备入口'),
				dedicated ? (query.device === 'probe' ? tag('IPv' + query.family) : null) : tag(query.transport.toUpperCase() + ' ' + query.port + ' · IPv' + query.family)),
				line('检查时间',when(checked.at)),
				title(checked.draft ? '路径预测 · 含草稿' : '路径预测 · 已保存'),
				displayPrediction(prediction),
				liveRuntimeLine()) : null;
			var ctx = policyContext(), backup = readBackup(ctx);
			return stack(u.top('路径诊断','',link('查看日志','logs')),
				box(u.grid(choice('请求来源','device',devices),dedicated ? (query.device === 'probe' ? family : null) : edit('目标服务或域名','target')),
					dedicated ? null : u.grid(edit('端口','port'),tools(choice('协议','transport',[['tcp','TCP'],['udp','UDP']]),family)),
					!dedicated && showAddress ? (query.family === '4' ? edit('设备 IPv4','ip') : edit('设备 MAC 地址','mac')) : null,
					tools(b('检查路径',function() { inspect(false); },'primary'),
						!dedicated && hasRouteDraft ? b('对比草稿预测',function() { inspect(true); },'ghost') : null)),
				output,
				dedicated ? null : box(row(title(ctx.label + ' · ' + ctx.path),
					link('监控 · ' + (saved(failPrefix + 'enable',defs.enable) !== '1' ? '已关闭' : ctx.paused ? '已暂停' : '只提醒'),'fail')),
					ctx.paused ? null : row(title('备用节点 · ' + (backup.id ? nameOf(backup.uid) : '未指定')),link('设置','fail'))),
				tools(link('访问控制','acl'),link('检测设置','checks'),link('DNS 测试','dig',{source:'diag'}),link('运行详情','status')),latest());
		}

		// Failover policy (real writable via failover.save) with direct single-modal confirmation.
		function policyContext() {
			var sc = schema(), kv = Object.assign({},u.db(),u.fss()), edition = u.lite ? 'lite' : 'full';
			var shunt = String(kv.ss_basic_mode) === '7', current = sc === 2 ? kv.fss_node_current : kv.ssconf_basic_node;
			var ctx = {schema:sc,kv:kv,shunt:shunt,nodes:[],system:null};
			ctx.unified = shunt && String(kv.ss_basic_shunt_unified) === '1';
			if (ctx.unified) current = kv.ss_basic_shunt_default_node;
			ctx.direct = ctx.unified && current === 'DIRECT';
			var known = network ? network.extractNodesFromKv(kv,{schema:sc,edition:edition}) : [];
			var remaining = state.nodes && state.nodes(true);
			var extras = {}, all = [];
			known.forEach(function(n) {
				var lm = n.l3Meta && n.l3Meta.isL3 ? n.l3Meta : {};
				var item = {uid:n.uid,locator:n.locator,identity:n.identity,state:n.state,valid:n.state === 'ready',
					type:n.type,compatible:shunt ? n.capability.shunt : n.capability.run,shunt:n.capability.shunt,run:n.capability.run,
					l3Meta:n.l3Meta || null,l3Proto:lm.proto,l3V6Ready:lm.v6Ready,customL3Proto:lm.customL3Proto};
				all.push(item);
				extras[String(n.locator)] = {ssObfs:n.ssObfs || '0',dialerRaw:n.dialerRaw || '',dialerIdent:n.dialerIdent || '',
					l3Proto:lm.proto,l3V6Ready:lm.v6Ready,customL3Proto:lm.customL3Proto,masqueMode:lm.masqueMode,masqueAlpn:lm.masqueAlpn};
				var present = !remaining || remaining.some(function(row) {
					return !row.blocked && row.id === String(n.locator) && row.uid === n.uid;
				});
				if (present && item.valid && item.identity && item.uid && !/^local:loc\d+$/.test(item.uid)) {
					ctx.nodes.push(item);
					if (String(current) === String(item.locator) &&
						(!ctx.unified || kv.ss_basic_shunt_default_node_identity === item.identity)) ctx.system = item.uid;
				}
			});
			ctx.view = {nodes:all,extras:extras,edition:edition,kv:{ss_basic_mode:kv.ss_basic_mode,ss_basic_proxy_ipv6:kv.ss_basic_proxy_ipv6,
				ss_basic_proxy_ipv6_outbound:kv.ss_basic_proxy_ipv6_outbound}};
			var probe = internalRoute({device:'probe',family:'4'});
			ctx.label = shunt ? (ctx.unified ? '未命中出口' : '内部请求（待迁移）') : '当前节点';
			ctx.paused = ctx.unified && (!ctx.system || !!probe.stop);
			ctx.path = ctx.direct ? '直连' : ctx.paused ? '出口待核对' : probe.path || nameOf(ctx.system);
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
			return {id:id,uid:found.length === 1 ? found[0].uid : null};
		}
		function raw(k) { return get(failPrefix+k,defs[k]); }
		function changeSetting(key,v,base,name,route,describe) {
			u.set(key,String(v),{base:String(base),page:route,label:name,describe:describe,scope:'failover.settings'});
			u.render(); u.focus('ux-'+key);
		}
		function change(k,v) {
			changeSetting(failPrefix+k,v,saved(failPrefix+k,defs[k]),conditionNames[k],'fail',
				/^(enable|c\d)$/.test(k) ? function(x) { return x === '1' ? '开启' : '关闭'; } : null);
		}
		function condition(k) {
			return u.toggle(conditionNames[k],raw(k) === '1',function(checked) { change(k,checked?'1':'0'); },attrs(failPrefix+k,conditionNames[k]));
		}
		function setting(k,options) {
			var v = raw(k), choices = options || pairs(values[k]);
			if (!choices.some(function(o) { return o[0] === v; })) choices = [['','原值越界，请调整',true]].concat(choices);
			return u.select(choices,values[k].indexOf(v) >= 0 ? v : '',function(next) { change(k,next); },attrs(failPrefix+k,conditionNames[k]));
		}
		function policyPlan(ctx,backup) {
			var fields = {}, errors = [], enabled = raw('enable') === '1';
			var edits = u.items().filter(function(it) { return it.page === 'fail' && it.scope === 'failover.settings'; });
			if (!enabled && edits.length === 1 && edits[0].key === failPrefix+'enable') {
				return {errors:[],payload:{schema:ctx.schema,fields:{ss_failover_enable:'0'},backupUid:null}};
			}
			Object.keys(defs).forEach(function(k) {
				if (k === 's5') return;
				var v = raw(k);
				if (values[k] ? values[k].indexOf(v) < 0 : !/^[01]$/.test(v)) errors.push(conditionNames[k] + '超出允许范围');
				else if (edits.some(function(it) { return it.key === failPrefix+k; })) fields[failPrefix+k] = v;
			});
			if (enabled && !['c1','c2','c3'].some(function(k) { return raw(k) === '1'; })) errors.push('请选择至少一个触发条件');
			if (enabled && ctx.paused) errors.push(ctx.direct ? '未命中流量直连，暂停代理监控' : '请先核对未命中出口与前置');
			var backupUid = null, edit = u.get('diagnosis.backup');
			if (edit) {
				var ch = fo && fo.editBackup(ctx,backup.uid);
				var key = ctx.schema === 2 ? 'fss_node_failover_backup' : 'ss_failover_s4_3';
				if (!ch || ch.error || !ch.fields || ch.fields[key] !== backup.id ||
					(backup.uid && (ctx.paused || !ctx.system || ctx.front === backup.id))) {
					errors.push('请核对备用节点、默认出口和前置链');
				} else {
					Object.assign(fields,ch.fields);
					backupUid = backup.uid;
				}
			}
			return {errors:errors,payload:{schema:ctx.schema,fields:fields,backupUid:backupUid}};
		}
		function thresholds() {
			var cond = {consecutive:raw('c1') === '1' ? +raw('s1') : null,countWindow:raw('c2') === '1' ? +raw('s2_1') : null,
				maxFailures:+raw('s2_2'),meanWindow:raw('c3') === '1' ? +raw('s3_1') : null,maxMeanMs:+raw('s3_2')};
			var labels = [];
			if (cond.consecutive) labels.push('连续失败 ' + cond.consecutive + ' 次');
			if (cond.countWindow) labels.push('近 ' + cond.countWindow + ' 次失败超 ' + cond.maxFailures + ' 次');
			if (cond.meanWindow) labels.push('近 ' + cond.meanWindow + ' 次均耗超 ' + cond.maxMeanMs + ' ms');
			return {policy:cond,text:labels.join('，或')};
		}
		function saveFailoverDirect() {
			var ctx = policyContext(), backup = u.get('diagnosis.backup',readBackup(ctx));
			var trial = policyPlan(ctx,backup), gates = thresholds();
			if (trial.errors.length) { u.toast(trial.errors[0]); return; }
			if (!Object.keys(trial.payload.fields).length) { u.toast('当前没有需要保存的故障策略修改。'); return; }
			if (!state.canSavePolicy || !state.canSavePolicy() || typeof state.confirmPolicy !== 'function') {
				u.toast('当前设备连接不可写，请稍后重试。'); return;
			}
			var enabled = raw('enable') === '1';
			var desc = enabled ? '只提醒 · ' + ctx.path + ' · ' + gates.text : '关闭故障监控';
			if (u.get('diagnosis.backup')) desc += ' · 备用 ' + (backup.uid ? nameOf(backup.uid) : '未指定');
			state.confirmPolicy(trial.payload, desc);
		}
		state.saveFailoverDirect = saveFailoverDirect;

		function failPage() {
			if (!fo || !health || !network) return note('缺少故障策略组件，无法核对候选链。','warn');
			var ctx = policyContext(), original = readBackup(ctx), backup = u.get('diagnosis.backup',original);
			var options = [['','不指定备用']];
			ctx.nodes.forEach(function(n) {
				if (ctx.system && ctx.front !== String(n.locator) && !fo.editBackup(ctx,n.uid).error) options.push([n.uid,nameOf(n.uid)]);
			});
			var invalid = !!backup.id && (!backup.uid || !options.some(function(o) { return o[0] === backup.uid; }));
			if (invalid) options.unshift(['invalid','原备用待修正',true]);
			var enabled = raw('enable') === '1', pending = items().some(function(x) { return x.pending; });
			var trial = policyPlan(ctx, backup), changed = Object.keys(trial.payload.fields).length > 0;
			var canSave = !!(state.canSavePolicy && state.canSavePolicy() && !trial.errors.length && changed && typeof state.confirmPolicy === 'function');
			function choose(text,active,fn,key) { return b(text,fn,active ? 'primary' : 'ghost',Object.assign({'aria-pressed':active},key ? attrs(key,text) : {})); }
			var gates = thresholds();
			var simOut = notice('输入空格分隔的毫秒数或「失败」，在本地模拟触发条件。');
			var simInput = u.input('',null,{'aria-label':'演练样本',placeholder:'例如：120 失败 失败 失败'});
			function rehearse() {
				var rawSamples = simInput.value.trim().split(/[\s，,]+/).filter(Boolean);
				if (!rawSamples.length || rawSamples.length > 20 || rawSamples.some(function(x) { return !/^(\d{1,6}|失败)$/.test(x); })) {
					simOut.textContent = '请输入 1–20 项样本，毫秒数为整数，失败填「失败」。'; return;
				}
				var windows = [gates.policy.consecutive,gates.policy.countWindow,gates.policy.meanWindow].filter(Boolean);
				if (!windows.length || Math.min.apply(null,windows) > rawSamples.length) {
					simOut.textContent = '样本不足'; return;
				}
				var res = health.evaluateThresholds(rawSamples.map(function(x) {
					return x === '失败' ? {result:'failed'} : {result:'ok',latencyMs:Number(x)};
				}),gates.policy);
				var why = res.hits.map(function(k) { return pick({consecutive:'连续失败',countWindow:'失败频次',meanWindow:'平均耗时'},k); });
				simOut.textContent = (why.length ? '命中：' + why.join('、') : '未达到阈值') +
					(res.meanMs == null ? '' : ' · 成功均耗 ' + res.meanMs + ' ms');
			}
			return stack(
				u.top('故障转移','',link('检测设置','checks')),
				box(title('监控模式'),line(ctx.label,ctx.path),tools(
					choose('关闭',!enabled,function() { change('enable','0'); }),
					ctx.paused ? (enabled ? tag('已暂停') : null) : choose('只提醒',enabled,function() { change('enable','1'); },failPrefix+'enable')),
					line('自动处理','未授权，不自动切换或重启')),
				ctx.paused ? null : box(title('触发条件 · 满足任意一项'),
					row(condition('c1'),tools('达到',setting('s1'),'次')),
					row(condition('c2'),tools('最近',setting('s2_1'),'次中超过',setting('s2_2'),'次')),
					row(condition('c3'),tools('最近',setting('s3_1'),'次中超过',setting('s3_2'),'ms'))),
				ctx.paused ? null : box(title('故障候选'),
					u.field('备用节点',u.select(options,invalid ? 'invalid' : backup.uid || '',function(uid) {
						var chosen = ctx.nodes.filter(function(n) { return n.uid === uid; })[0];
						u.set('diagnosis.backup',{id:chosen ? String(chosen.locator) : '',uid:uid || null},
							{base:original,label:'故障备用节点',page:'fail',scope:'failover.settings',
								describe:function(x) { return x && x.id ? nameOf(x.uid) : '未指定'; }});
						u.render();
					},attrs(failPrefix+'s4_3','备用节点'))),
					!invalid && !changed && !pending && original.uid && !trial.errors.length && state.manualFailover ?
						state.manualFailover(original) : null,
					line('检测间隔与历史',pick(intervals.reduce(function(r,o) { r[o[0]] = o[1]; return r; },{}),saved(intervalKey,'3')) + ' · ' + saved(historyKey,defs.s5) + ' 行')),
				trial.errors.length ? stack(trial.errors.map(function(t) { return note(t,'warn'); })) : null,
				pending ? row(note('有任务正在核对，请先查询原任务。','warn'),b('查询原任务',queryOriginal,'primary sm')) :
					row(sub(changed ? (canSave ? '仅保存策略，启用监控需重启插件' : '等待设备连接或修正上方提示') : '暂无未保存修改'),
						b('保存故障策略',saveFailoverDirect,'primary',{disabled:!canSave})),
				enabled && !ctx.paused ? box(e('details',{},e('summary',{},'本地阈值演练（可选）'),stack(simInput,b('计算触发条件',rehearse,'sm ghost'),simOut))) : null,
				tools(link('路径诊断','diag'),link('国外检测日志','logs',{tabName:'foreign'})),latest());
		}
		// Limit requests to the firmware's named targets. Never reflect an old
		// custom URL (which might contain credentials) in a label or receipt.
		var foreignChecks = ["http://www.google.com/generate_204","http://www.gstatic.com/generate_204","http://developer.google.cn/generate_204","http://connectivitycheck.gstatic.com/generate_204","http://edge.microsoft.com/captiveportal/generate_204","http://cp.cloudflare.com","http://captive.apple.com","http://www.google.com","http://www.google.com.hk","http://www.google.com.tw"];
		var domesticChecks = ["http://www.baidu.com","http://www.sina.com","http://www.weibo.com","http://www.163.com","http://connect.rom.miui.com/generate_204","http://connectivitycheck.platform.hicloud.com/generate_204","http://wifi.vivo.com.cn/generate_204","http://www.apple.com/library/test/success.html","http://www.msftconnecttest.com/connecttest.txt"];
		function checksPage() {
			var patch={}, changes=[];
			function field(k,label,opts,fallback) {
				var base=saved(k,fallback), next=get(k,fallback);
				function name(v) {
					var match=opts.filter(function(o){return o[0]===v;})[0];
					return match ? match[1] : '原有设置';
				}
				var choices=opts.slice();
				if (!opts.some(function(o){return o[0]===next;})) choices.unshift([next,'原有设置',true]);
				else if (next!==base) {
					patch[k]=next;
					changes.push(line(label,name(base)+' → '+name(next)));
				}
				return u.field(label,u.select(choices,next,function(v) {
					if (!opts.some(function(o){return o[0]===v;})) return;
					u.set(k,v,{base:base,page:'checks',label:label,scope:'checks',describe:name});
					u.render();u.focus('ux-'+k);
				},attrs(k,label)));
			}
			function targets(links){return links.map(function(v){return [v,v.slice(7)];});}
			var form=box(field('ss_basic_status_mode','检测模式',[['serve','常驻低开销'],['once','按次启动'],['','兼容模式']],'serve'),
				field(intervalKey,'检测间隔',intervals,'3'),
				field(historyKey,'历史上限',historySizes.map(function(v){return [v,v+' 行'];}),defs.s5),
				field('ss_basic_furl','国外目标',targets(foreignChecks),foreignChecks[0]),
				field('ss_basic_curl','国内目标',targets(domesticChecks),domesticChecks[0]));
			function reset(){
				Object.keys(patch).forEach(function(k){if (get(k,'')===patch[k]) u.revert(k);});
			}
			function submit(){
				if (!changes.length || !state.nativeAction) return;
				return state.nativeAction({action:'checks',params:patch,title:'保存检测设置',label:'确认保存',
					details:stack(changes,note('仅保存，不重启服务。')),onSuccess:reset});
			}
			return stack(u.top('检测设置'),form,
				row(b('撤销修改',function(){reset();u.render();},'ghost',{disabled:!changes.length}),
					b('保存检测设置',submit,'primary',{disabled:!changes.length || !state.nativeAction})),
				tools(link('故障转移','fail'),link('国外检测日志','logs',{tabName:'foreign'}),link('国内检测日志','logs',{tabName:'domestic'}),link('延迟测试','speed')));
		}

		var dig = {group:'custom',host:'',type:'A',generation:0,running:false,status:'',sample:null};
		var digParams;
		var digTimer;
		function resetDig() {
			win.clearTimeout(digTimer);
			dig.generation++;
			dig.sample = null; dig.running = false; dig.status = '';
		}
		function runDig() {
			if (dig.running) return;
			var host = dig.host.trim().toLowerCase(), type = dig.type, ev = u.evidence();
			if (!domain(host)) { u.toast('请填写有效域名，不含网址前缀、端口或路径。'); return; }
			resetDig();
			var ticket = dig.generation, promise = state.sampleDns && state.sampleDns(host,type);
			if (!promise || typeof promise.then !== 'function') {
				dig.status = '当前无法连接设备 DNS 探测，请核对服务状态。'; u.render(); return;
			}
			dig.running = true;
			u.render();
			function finish(raw) {
				if (ticket !== dig.generation || u.route() !== 'dig') return;
				dig.running = false;
				var sample = logs.sample(raw,'custom',type,host), current = u.evidence();
				if (!sample) dig.status = '查询失败或未收到有效回执。';
				else if (!remaining(sample.sampledAt)) dig.status = '采样已过期或设备时钟异常，请重新查询。';
				else if ((ev.loadedRevision != null && ev.loadedRevision !== sample.revision) ||
					(current.loadedRevision != null && current.loadedRevision !== sample.revision) ||
					(current.dnsPlan && current.dnsPlan !== sample.plan)) dig.status = '加载方案已变化，请重新查询。';
				else dig.sample = sample;
				u.render();
			}
			return promise.then(finish,function() { finish(null); });
		}
		function digPage() {
			if (!logs) return note('缺少 DNS 检测组件。','warn');
			var ev = u.evidence(), params = u.params();
			if (params !== digParams) {
				digParams = params;
				var wanted = params.source === 'diag' ? query.target : params.q;
				if (wanted && domain(wanted)) {
					resetDig(); dig.host = wanted; dig.group = 'custom';
					if (params.source === 'diag') dig.type = query.family === '6' ? 'AAAA' : 'A';
				}
			}
			function choose(k) {
				resetDig(); dig.group = k;
				dig.host = k === 'custom' ? '' : logs.sampleName(k);
				u.render(); u.focus('ux-ss_basic_dig_opt_usr');
			}
			var sample = dig.sample;
			var stale = sample && ((ev.loadedRevision != null && ev.loadedRevision !== sample.revision) ||
				(ev.dnsPlan && ev.dnsPlan !== sample.plan));
			win.clearTimeout(digTimer);
			if (sample && !remaining(sample.sampledAt)) {
				resetDig(); sample = null;
				dig.status = '采样已过期，请重新查询。';
			} else if (sample) {
				digTimer = win.setTimeout(function() {
					if (u.route() !== 'dig' || sample !== dig.sample) return;
					resetDig(); dig.status = '采样已过期，请重新查询。'; u.render();
				},remaining(sample.sampledAt));
			}
			var display = notice(dig.running ? '正在查询…' : dig.status || (stale ? '已加载方案变化，请重新查询。' : sample ?
				stack(line(sample.target, sample.type + ' · ' + displayPlan(sample.plan) + ' ' + ver(sample.revision)),
					line('查询结果',pick({ok:'有应答',failed:'解析失败',timeout:'超时',refused:'被拒绝',nxdomain:'域名不存在',empty:'无记录'},sample.result) + ' · ' + sample.count + ' 条'),
					line('上游',pick({cache:'缓存',loopback:'本机',external:'外部上游'},sample.upstream)),
					line('耗时',sample.elapsedMs == null ? '无耗时记录' : sample.elapsedMs + ' ms'),
					sub('路由器 DIG · ' + when(sampleTime(sample.sampledAt)) + ' · 60 秒内有效')) : '输入域名并点击「执行 DIG」'));
			return stack(u.top('DNS 测试',ev.dnsPlan && ev.loadedRevision != null ? displayPlan(ev.dnsPlan) + ' · ' + ver(ev.loadedRevision) : '',link('查看日志','logs',{tabName:'dig'})),
				box(e('div',{class:'tools',id:'ux-ss_basic_dig_opt'},Object.keys(digGroups).map(function(k) {
					return b(digGroups[k],function() { choose(k); },dig.group === k ? 'primary sm' : 'ghost sm',{'aria-pressed':dig.group === k});
				})),
				u.grid(u.field('测试域名',u.input(dig.host,null,Object.assign(attrs('ss_basic_dig_opt_usr','测试域名'),{
					placeholder:'输入完整域名',disabled:dig.running,
					oninput:function(evt) { resetDig(); dig.host = evt.target.value; display.textContent = ''; },
					onkeydown:function(evt) { if (evt.key === 'Enter') { evt.preventDefault(); runDig(); } }
				}))),u.field('记录类型',u.select([['A','A · IPv4'],['AAAA','AAAA · IPv6']],dig.type,function(v) {
					resetDig(); dig.type = v; u.render();
				},{'aria-label':'记录类型',disabled:dig.running}))),
				row(sub('测试使用路由器当前已加载的 DNS'),b(dig.running ? '正在查询…' : '执行 DIG',runDig,'primary',{disabled:dig.running})),display),
				tools(link('DNS 方案','dns'),link('解析日志','logs',{tabName:'resolver',preset:dig.group === 'custom' ? 'cdn' : dig.group}),
					link('路径诊断','diag'),link('运行详情','status')));
		}

		var book, bookSize, source = 'plugin', resolver = 'cdn', logParams;
		var logGeneration = 0, pollTimer, reader, paused = {}, range = {from:'',to:'',task:''};
		function endPoll() {
			logGeneration++;
			if (pollTimer) win.clearTimeout(pollTimer);
			pollTimer = null;
			if (reader) reader.abort();
			reader = null;
		}
		state.onDiagnosticsLeave = function(was) {
			if (was === 'logs') endPoll();
			if (was === 'dig') { win.clearTimeout(digTimer); if (dig.running) resetDig(); }
			if (was === 'diag' || was === 'main') stopRuntime();
		};
		win.addEventListener('pagehide',function() { endPoll(); stopRuntime(); resetDig(); });
		win.document.addEventListener('visibilitychange',function() {
			if (!win.document.hidden && (u.route() === 'dig' || u.route() === 'main' || u.route() === 'diag')) u.render();
			if (u.route() !== 'logs') return;
			if (win.document.hidden) endPoll();
			else u.render();
		});
		function inRange(t) {
			var time = String(t || '').match(/(\d{2}:\d{2})(?::\d{2})?$/);
			if (!range.from && !range.to) return true;
			if (range.from && range.to && range.from > range.to) return !!time && (time[1] >= range.from || time[1] <= range.to);
			return !!time && (!range.from || time[1] >= range.from) && (!range.to || time[1] <= range.to);
		}
		function formatted(x) {
			var stamp = /^(?:\d{8} )?(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d$/.test(x.time) ? x.time :
				typeof x.at === 'number' ? when(sampleTime(x.at)) : '无时间记录';
			return stamp + '   ' + pick(logEvent,x.event);
		}
		function logPage() {
			if (!logs) return note('缺少日志解析组件。','warn');
			endPoll();
			var generation = logGeneration, size = +saved(historyKey, defs.s5), params = u.params();
			if (!book || size !== bookSize) {
				book = logs.logs(size); bookSize = size; paused = {};
			}
			if (params !== logParams) {
				logParams = params;
				if (own(logTitles,params.tabName)) source = params.tabName;
				if (logs.groups.indexOf(params.preset) >= 0) resolver = params.preset;
				range.task = params.notice || '';
			}
			var history = items(), task = history.filter(function(x) { return x.id === range.task; })[0];
			book.select(source);
			var output = e('pre',{tabindex:'0',style:{maxHeight:'320px',overflow:'auto',whiteSpace:'pre-wrap'}});
			var status = notice('正在读取…');
			var download = b('下载脱敏记录',function() {
				// Even for sources without a router-side download action, only
				// export locally parsed timestamps + enumerated events.
				if (generation !== logGeneration || u.route() !== 'logs') return;
				var result = book.read();
				if (!result || result.status === 'failed' || !win.Blob || !win.URL || !win.URL.createObjectURL ||
					!win.URL.revokeObjectURL) { u.toast('当前没有可下载的记录。'); return; }
				var data = result.items.filter(function(x) { return inRange(x.time); }).map(formatted);
				if (!data.length) { u.toast('筛选范围内没有记录。'); return; }
				var url, a;
				try {
					url = win.URL.createObjectURL(new win.Blob([data.join('\n')],{type:'text/plain;charset=utf-8'}));
					a = e('a',{href:url,download:'fancyss-' + source + '.txt'});
					win.document.body.appendChild(a); a.click();
				} catch (_) { u.toast('下载失败，请检查浏览器权限。'); }
				finally {
					if (a && a.parentNode) a.parentNode.removeChild(a);
					if (url) win.setTimeout(function() { win.URL.revokeObjectURL(url); },1000);
				}
			},'ghost sm',{disabled:true});
			function paint() {
				var v = book.read(), pos = output.scrollTop;
				var shown = v.items.filter(function(x) { return inRange(x.time); });
				var stateText = paused[source] ? '已暂停' : pick({failed:'读取失败',history:'定时刷新',live:'实时',empty:'暂时没有日志'},v.status);
				status.textContent = stateText + ' · ' + shown.length + ' 条' + (v.truncated ? ' · 已截断旧记录' : '') +
					(v.status === 'failed' && shown.length ? ' · 保留上次结果' : '');
				output.textContent = shown.map(formatted).join('\n');
				output.scrollTop = pos;
				download.disabled = !shown.length || v.status === 'failed';
			}
			function poll() {
				if (generation !== logGeneration || u.route() !== 'logs' || win.document.hidden || paused[source]) return;
				reader = win.AbortController ? new win.AbortController() : null;
				book.refresh(function(path,options) {
					if (generation !== logGeneration || !win.fetch) return null;
					if (reader) options.signal = reader.signal;
					return win.fetch(path,options);
				},resolver).then(function() {
					if (generation !== logGeneration || u.route() !== 'logs') return;
					reader = null;
					paint();
					pollTimer = win.setTimeout(poll,5000);
				});
			}
			function pickSource(k) {
				endPoll(); source = k; range.task = ''; u.render();
			}
			function timeField(text,k) {
				return u.field(text,u.input(range[k],function(v) { range[k] = v; paint(); },{type:'time','aria-label':text}));
			}
			if (paused[source]) paint();
			else poll();
			return stack(u.top('历史与日志','',link('返回记录','main')),
				e('div',{class:'tabs'},Object.keys(logTitles).map(function(k) {
					return b(logTitles[k],function() { pickSource(k); },source === k ? 'sm primary' : 'sm ghost',{'aria-pressed':source === k});
				})),
				source === 'resolver' ? u.field('解析组',u.select(logs.groups.map(function(k) { return [k,digGroups[k]]; }),resolver,
					function(v) { resolver = v; u.render(); },{disabled:!!paused[source]})) : null,
				history.length ? u.field('定位任务',u.select([['','全部记录']].concat(history.map(function(x) { return [x.id,x.title + ' · ' + when(x.at)]; })),
					task ? task.id : '',function(v) { range.task = v; u.render(); })) : null,
				task ? box(line(task.title,task.result)) : null,
				u.grid(timeField('起始时间','from'),timeField('结束时间','to')),
				box(row(status,tools(b(paused[source] ? '恢复刷新' : '暂停刷新',function() {
					paused[source] = !paused[source]; book.pause(paused[source]); u.render();
				},'sm ghost', source === 'foreign' || source === 'domestic' ? attrs(source === 'foreign' ? 'ss_failover_c4' : 'ss_failover_c5',paused[source] ? '恢复刷新' : '暂停刷新') : null),
					b('手动刷新',function() { u.render(); },'sm link',{disabled:!!paused[source]}))),
					output,tools(download,link('DNS 测试','dig'),
						b('返回',function() { endPoll(); u.go(task ? 'main' : source === 'dig' || source === 'resolver' ? 'dig' : 'diag'); },'sm link'))));
		}
		function queryOriginal() {
			if (state.queryOriginal) state.queryOriginal();
		}
		function main() {
			var events = items(), recent = events[0], ev = u.evidence();
			var pending = events.filter(function (event) { return event.pending; })[0];
			var stale = ev.savedRevision != null && ev.loadedRevision != null && ev.savedRevision !== ev.loadedRevision;
			var guard = state.guardButton ? state.guardButton() : null;
			return stack(u.top('记录与回退','本次管理会话',link('查看日志','logs')),
				box(row(title(recent ? recent.title : '最近任务'),ev.savedRevision != null ? tag('DNS 保存 ' + ver(ev.savedRevision) + (ev.loadedRevision != null ? ' · 加载 ' + ver(ev.loadedRevision) : ''),stale ? 'warn' : '') : null),
					recent ? line(when(recent.at),recent.result) : sub('尚无任务记录。'),
					pending ? b('查询原任务',queryOriginal,'primary') : null,
					stale ? note('DNS 已保存与已加载版本不同，可在 DNS 方案页加载最新配置。','warn') : null,
					guard),
				box(liveRuntimeLine()),
				box(row(title('版本与规则'),link('前往查看','update')),
					row(title('备份与恢复'),link('前往管理','backup'))),
				row(title('操作记录'),tag(events.length + ' 条')),
				events.length ? events.map(function(x) {
					return box(row(title(x.title),tag(x.pending ? '待核对' : '历史回执', x.pending ? 'warn' : '')),
						line(when(x.at),x.result),
						e('details',{},e('summary',{},'查看操作详情'),line('原任务号',x.id),
							line('任务结果',x.result),
							tools(link('定位日志','logs',{notice:x.id}),link('复查路径','diag',{source:'main'}))));
				}) : note('暂无记录'));
		}
		u.page('diag',diagPage);
		u.page('fail',failPage);
		u.page('checks',checksPage);
		u.page('dig',digPage);
		u.page('logs',logPage);
		u.page('main',main);
	});
})();
