/* UX-H. Route predictions, probe results and device evidence are different observations.
 * Read already-published files through the allowlisted parser. All mutations are delegated
 * to the workspace confirmation path. No legacy commands or automatic failover here.
 */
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
			s3_2:['100','150','200','250','300','350','400','450','500','1000'],s4_1:['0','1','2'],s4_2:['1','2','3'],s5:historySizes};
		var defs = {enable:'1',c1:'1',c2:'0',c3:'0',s1:'3',s2_1:'10',s2_2:'3',s3_1:'10',s3_2:'500',s4_1:'2',s4_2:'2',s5:'1000'};
		var conditionNames = {enable:'故障提醒',c1:'连续失败',c2:'窗口内失败',c3:'平均成功耗时',s1:'连续失败次数',
			s2_1:'失败统计窗口',s2_2:'失败次数阈值',s3_1:'耗时统计窗口',s3_2:'耗时阈值',s4_1:'旧恢复动作',s4_2:'候选选择',s5:'历史上限'};
		function own(obj,k) { return Object.prototype.hasOwnProperty.call(obj,k); }
		function pick(obj,k) { return own(obj,k) ? obj[k] : '未知'; }
		function attrs(key,name) { return {id:'ux-' + key,'data-ux-field':key,'aria-label':name}; }
		function sub(text) { return e('div',{class:'sub'},text); }
		function title(text) { return e('h3',{},text); }
		function when(ms) { return ms && isFinite(Number(ms)) ? new Date(Number(ms)).toLocaleString() : '时间未知'; }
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
		function pairs(values) { return values.map(function(v) { return [v,v]; }); }
		function notice(text) { return e('div',{role:'status','aria-live':'polite'},text); }
		function latest() {
			var recent = items()[0];
			return recent ? box(row(title('最近事件'),link('全部记录','main')),line(recent.title,recent.result)) : null;
		}
		function domain(value) {
			return value.length <= 253 && value.indexOf('.') > 0 && /[a-z]/i.test(value.split('.').pop()) &&
				value.split('.').every(function(s) { return /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(s); });
		}

		// Inputs to the same compiler as the service editor. An unavailable ACL has
		// no implicit "all devices" meaning and cannot authorize a prediction.
		state.routeInputs = function() {
			var acl = state.aclPreview && state.aclPreview();
			if (!acl || !acl.ok || !acl.scopeSummary) return {};
			return {acl:{rows:acl.scopeSummary.aclRows, defaults:acl.scopeSummary.aclDefaults,
				mainMode:acl.mainMode,dnsHijack:acl.dnsHijack},
				kv:{ss_basic_shunt_ingress_mode:get('ss_basic_shunt_ingress_mode','2'),ss_basic_dns_hijack:get('ss_basic_dns_hijack','1')}};
		};
		var query = {device:'',target:'',ip:'',mac:'',port:'443',transport:'tcp',family:'4',result:null};
		var previousParams;
		function stop(text,route) { return {stop:text,fix:route || 'acl'}; }
		function gate(vm, q) {
			if (!/^[1-9]\d{0,4}$/.test(q.port) || Number(q.port) > 65535) return stop('请输入 1–65535 之间的端口。','diag');
			if (!vm || !vm.ok) return stop('尚未取得设备范围，请重新读取。');
			if (vm.scopeSummary.invalidRowCount) return stop('例外中有待修记录，请先检查匹配条件。');
			var selected = q.device === 'default' ? vm.defaultRow : vm.rows.filter(function(r) { return r.id === q.device; })[0];
			if (!selected || !selected.effective || selected.valid === false) return stop('设备已变更，请重新选择。');
			var eff = selected.effective;
			if (q.family === '6') {
				if (!vm.entry6) return stop('IPv6 入口未开启，未进入分流。','dual');
				if (q.device !== 'default' && !eff.ipv6Applicable) {
					return stop('此例外不匹配 IPv6，需按后续例外或其余设备范围核对。');
				}
			}
			if (selected.overlaps && selected.overlaps.length) return stop('存在重叠例外，请先核对设备匹配顺序。');
			if (eff.mode === 0) return stop('设备已绕过，未进入分流。');
			if (q.transport === 'udp' && !eff.udp) return stop('设备未开启 UDP 代理，未进入分流。');
			if (q.transport === 'udp' && q.port === '443' && eff.blockQuic) return stop('设备屏蔽 QUIC，请核对 UDP 443。');
			if (q.transport === 'tcp' && eff.ports !== 'all' && String(eff.ports).split(',').indexOf(q.port) < 0) {
				return stop('TCP 端口不在代理范围，未进入分流。');
			}
			if (eff.mode !== 7) return stop('设备采用独立代理策略，不经过服务分流表。');
			return {raw:selected.raw || {},label:q.device === 'default' ? '其余设备' : selected.name || '指定设备'};
		}
		function listEntries() {
			var W = win.Fss4Wblist, all = {}, entries = [];
			if (!W) return null;
			var fields = ['ss_wan_white_domain','ss_wan_black_domain','ss_wan_white_ip','ss_wan_black_ip'];
			fields.forEach(function(k) { all[k] = u.get(k,W.decodeMaybeBase64(u.saved(k,''))); });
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
			// The dual-stack editor owns the snapshot. Add list material before
			// compilation, so list precedence and DNS share the same ordered table.
			var routes = win.Fss4Routes;
			if (!routes || !manager.compileRoutes) return null;
			return manager.compileRoutes({view:'draft',routesApi:{
				computeRoutesTraceDetailed:routes.computeRoutesTraceDetailed,
				computeRoutesCompileDetailed:function(request,snapshot) {
					return routes.computeRoutesCompileDetailed(request,Object.assign({},snapshot,{lists:entries}));
				}
			}});
		}
		function predict(q) {
			var vm = state.aclPreview && state.aclPreview(), entry = gate(vm,q);
			if (entry.stop) return entry;
			var host = q.target.toLowerCase().trim(), summaries = state.pathSummary ? state.pathSummary() : [];
			var services = summaries.filter(function(s) { return s.name.toLowerCase() === host; });
			if (!host) return stop('先填写域名或已启用的服务名。','diag');
			if (services.length > 1) return stop('服务名重复，请使用具体域名核对。','rules');
			if (services.length === 1 && !domain(host)) {
				var service = services[0];
				if (!service.valid) return stop('该服务路径存在失效引用。','rules');
				return {entry:entry.label,rule:service.name,path:q.family === '6' ? service.v6 : service.v4,
					dns:'需输入域名才能判断名单、优先级和 DNS。',configOnly:true};
			}
			if (!domain(host)) return stop('未找到此服务，请填写完整域名。','diag');
			var entries = listEntries();
			if (!entries) return stop('名单无法读取或有无效行，需先核对匹配范围。','wan');
			var manager = state.pathCompiler && state.pathCompiler();
			if (!manager || !manager.traceDualstackDomain) return stop('缺少可用的分流编译结果。','rules');
			var raw = entry.raw;
			var src = raw.ip && raw.ip.indexOf('/') < 0 ? raw.ip : q.ip.trim();
			var mac = raw.mac || q.mac.trim();
			if (src && win.Fss4Acl && !win.Fss4Acl.validIpv4Host(src)) return stop('请核对设备的 IPv4 地址。','diag');
			if (mac && win.Fss4Acl && !win.Fss4Acl.validMac(mac)) return stop('请核对设备的 MAC 地址。','diag');
			if (raw.ip && raw.ip.indexOf('/') >= 0 && src && win.Fss4Acl && !win.Fss4Acl.ipInSource(src,raw.ip)) {
				return stop('设备 IPv4 不在所选范围。','diag');
			}
			var compilation = predictionTable(manager,entries);
			if (entries.length && !compilation) return stop('暂时无法核对名单优先级。','wan');
			var compiled = manager.traceDualstackDomain({domain:host,address:null,source4:src,
				mac:mac,transport:q.transport,port:Number(q.port),entry:'lan',dnsSource:'trusted'},{compileResult:compilation});
			var trace = compiled && (q.family === '6' ? compiled.ipv6 : compiled.ipv4);
			if (!trace || String(trace.family) !== q.family) return stop('当前资料不足以核对同一地址族的路径。','rules');
			if (trace.reason === 'DEVICE_SOURCE_UNKNOWN') return stop('需要填写设备的实际' + (q.family === '6' ? ' MAC' : ' IPv4') + ' 地址。','diag');
			if (trace.aclId && q.device === 'default' && trace.aclId !== 'default') return stop('此设备命中了指定例外，请选择对应的设备记录。');
			if (trace.source === 'list_direct') return stop('命中优先直连，业务规则不接管此域名。','wan');
			if (!trace.entered) return stop('编译结果显示未进入分流，需核对入口。');
			var match = summaries.filter(function(s) { return s.id === trace.ruleId; })[0];
			var action = pick({blocked:'路径受限',direct:'直连',reject:'拒绝',proxy:'代理'},trace.action);
			if (trace.action === 'blocked') return stop('当前分支暂不可用，请核对路径及引用。','rules');
			return {entry:entry.label,rule:match ? match.name : '当前材料未命中有效规则',
				path:trace.path && trace.path.length ? trace.path.map(nameOf).join(' → ') : action,
				dns:(compiled.resolver === 'smart' ? 'SmartDNS' : 'ChinaDNS-NG') + ' · ' +
					(q.family === '6' ? 'AAAA' : 'A') + (trace.dnsAAAA === 'drop' && q.family === '6' ? ' 已过滤' : ''),
				limited:!match};
		}
		function displayPrediction(p) {
			if (!p) return sub('尚未计算。');
			if (p.stop) return stack(note(p.stop,'warn'),p.fix === 'diag' ? null :
				link(pick({acl:'编辑设备例外',dual:'查看 IPv6',wan:'核对黑白名单',rules:'管理规则'},p.fix),p.fix));
			return stack(line('入口',p.entry + ' · 已纳入'),line(p.configOnly ? '指定服务' : '名单与规则',p.rule),
				line('前置与落地',p.path),line('DNS',p.dns),
				p.limited ? note('本地规则材料可能不完整，未命中结果不能证明真实兜底。','warn') : null,
				tools(link('设备例外','acl'),link('服务规则','rules'),link('DNS 测试','dig',{source:'diag'})));
		}
		function keyFor(q) {
			return JSON.stringify([q.device,q.target,q.port,q.transport,q.family,q.ip,q.mac]);
		}
		function diagPage() {
			var params = u.params(), vm = state.aclPreview && state.aclPreview(), ev = u.evidence();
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
			if (!devices.some(function(d) { return d[0] === query.device; })) devices.unshift(['','请选择设备',true]);
			function choice(name,key,opts) {
				return u.field(name,u.select(opts,query[key],function(v) { query[key] = v; if (key === 'device') { query.ip = ''; query.mac = ''; } query.result = null; u.render(); },attrs('diag-'+key,name)));
			}
			function edit(name,key) {
				return u.field(name,u.input(query[key],null,Object.assign(attrs('diag-'+key,name),{
					placeholder:pick({target:'服务名或完整域名',port:'1–65535',ip:'设备当前 IPv4',mac:'设备 MAC 地址'},key),
					oninput:function(evt) { query[key] = evt.target.value; query.result = null; output.hidden = true; }
				})));
			}
			var selectedRow = vm && vm.ok && vm.rows.filter(function(r) { return r.id === query.device; })[0];
			var source = selectedRow && selectedRow.raw || {};
			var address = query.family === '4' ? (!source.ip || source.ip.indexOf('/') >= 0 ? edit('设备 IPv4','ip') : null) :
				(!source.mac ? edit('设备 MAC 地址','mac') : null);
			function inspect(draft) {
				query.result = {key:keyFor(query),draft:draft,at:Date.now(),revision:ev.loadedRevision};
				u.render();
			}
			var checked = query.result && query.result.key === keyFor(query) ? query.result : null;
			var current = checked && checked.revision === ev.loadedRevision;
			var prediction = null;
			if (checked) {
				if (checked.draft || !u.items().length) prediction = predict(query);
				else {
					var savedGate = gate(state.aclPreview && state.aclPreview(true),query);
					prediction = savedGate.stop ? savedGate : null;
				}
			}
			var output = checked ? box(row(title(query.target || '设备入口'),tag(query.transport.toUpperCase() + ' ' + query.port + ' · IPv' + query.family)),
				line('检查时间',when(checked.at)), title(checked.draft ? '配置预测 · 草稿' : '配置预测 · 已保存'), prediction ? displayPrediction(prediction) : sub('已保存入口允许。另有待应用修改，可单独查看草稿预测。'),
				line('加载证据',current ? '没有同设备、目标和地址族的加载证据' : '加载版本已变化，请重新检查'),
				line('设备实测','尚无可比样本'),sub('系统探测、节点延迟和隧道连接均不能替代设备访问结果。')) : e('div',{hidden:true});
			var ctx = policyContext(), backup = readBackup(ctx);
			return stack(u.top('路径诊断','加载版本 ' + ver(ev.loadedRevision) + ' · 检查设备入口，再核对服务路径。',link('查看日志','logs')),
				box(u.grid(choice('设备','device',devices),edit('目标服务或域名','target')),
					u.grid(edit('端口','port'),tools(choice('协议','transport',[['tcp','TCP'],['udp','UDP']]),
						choice('地址族','family',[['4','IPv4'],['6','IPv6']]))),
					address,
					row(b('检查路径',function() { inspect(false); },'primary'),b('查看草稿预测',function() { inspect(true); },'ghost'))),
				output, box(row(title('系统代理 · ' + nameOf(ctx.system)),link('监控 · ' + (saved(failPrefix + 'enable','1') === '1' ? '只提醒' : '已关闭'),'fail')),
					sub('系统检测与业务访问分别核对。'),row(title('备用节点 · ' + (backup.id ? nameOf(backup.uid) : '未指定')),link('设置','fail'))),
				tools(link('设备例外','acl'),link('检测设置','checks'),link('DNS 测试','dig',{source:'diag'}),link('运行详情','status')),latest());
		}


		// Serialize only policy fields and an explicitly confirmed identity pair. A
		// saved legacy action remains a preference, never authorization to run it.
		function policyContext() {
			var sc = schema(), kv = Object.assign({},u.db(),u.fss()), edition = u.lite ? 'lite' : 'full';
			var shunt = String(kv.ss_basic_mode) === '7', current = sc === 2 ? kv.fss_node_current : kv.ssconf_basic_node;
			var ctx = {schema:sc,kv:kv,shunt:shunt,nodes:[],system:null};
			var known = network ? network.extractNodesFromKv(kv,{schema:sc,edition:edition}) : [];
			var remaining = state.nodes && state.nodes(false);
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
					if (String(current) === String(item.locator)) ctx.system = item.uid;
				}
			});
			ctx.view = {nodes:all,extras:extras,edition:edition,kv:{ss_basic_mode:kv.ss_basic_mode,ss_basic_proxy_ipv6:kv.ss_basic_proxy_ipv6,
				ss_basic_proxy_ipv6_outbound:kv.ss_basic_proxy_ipv6_outbound}};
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
			Object.keys(defs).forEach(function(k) {
				if (k === 's5') return; // History and interval belong to the preview-only checks page.
				var v = raw(k);
				if (values[k] ? values[k].indexOf(v) < 0 : !/^[01]$/.test(v)) errors.push(conditionNames[k] + '超出允许范围');
				else if (edits.some(function(it) { return it.key === failPrefix+k; })) fields[failPrefix+k] = v;
			});
			if (enabled && !['c1','c2','c3'].some(function(k) { return raw(k) === '1'; })) errors.push('请选择至少一个触发条件');
			if (ctx.shunt && raw('s4_1') !== '2') errors.push('分流模式下不使用关闭或重启插件，请改为仅考虑切换');
			if (backup.id && !backup.uid) errors.push('原备用节点缺失或身份已变，请按用途重新选择');
			if (enabled && raw('s4_1') === '2' && raw('s4_2') === '1' && !backup.uid) errors.push('请指定有效备用或改选其他候选策略');
			var backupUid = null, edit = u.get('diagnosis.backup');
			if (backup.uid || edit) {
				var change = fo && fo.editBackup(ctx,backup.uid);
				var key = ctx.schema === 2 ? 'fss_node_failover_backup' : 'ss_failover_s4_3';
				if (!change || change.error || !change.fields || change.fields[key] !== backup.id || (backup.uid && !ctx.system)) {
					errors.push('备用身份、系统代理或完整前置链无法核对，请重新选择');
				} else if (edit) {
					Object.assign(fields,change.fields);
					backupUid = backup.uid;
				}
			}
			return {errors:errors,payload:{schema:ctx.schema,fields:fields,backupUid:backupUid}};
		}
		function thresholds() {
			var cond = {consecutive:raw('c1') === '1' ? +raw('s1') : null,countWindow:raw('c2') === '1' ? +raw('s2_1') : null,
				maxFailures:+raw('s2_2'),meanWindow:raw('c3') === '1' ? +raw('s3_1') : null,maxMeanMs:+raw('s3_2')};
			var labels = [];
			if (cond.consecutive) labels.push('连续失败达到 ' + cond.consecutive + ' 次');
			if (cond.countWindow) labels.push('近 ' + cond.countWindow + ' 次失败超过 ' + cond.maxFailures + ' 次');
			if (cond.meanWindow) labels.push('近 ' + cond.meanWindow + ' 次中成功请求平均耗时超过 ' + cond.maxMeanMs + ' ms');
			return {policy:cond,text:labels.join('，或')};
		}
		var auto = false;
		function previewPolicy() {
			var ctx = policyContext(), backup = u.get('diagnosis.backup',readBackup(ctx));
			var trial = policyPlan(ctx,backup), gates = thresholds(), proposed = JSON.stringify(trial.payload);
			var tests = notice('输入演练样本，例如用空格分隔的成功毫秒数或「失败」。仅在本地计算。');
			var input = u.input('',null,{'aria-label':'演练样本',placeholder:'按先后顺序输入已完成预热的样本'});
			function rehearse() {
				var rawSamples = input.value.trim().split(/[\s，,]+/);
				if (rawSamples.length > 20 || rawSamples.some(function(x) { return !/^(\d{1,6}|失败)$/.test(x); })) {
					tests.textContent = '请输入 1–20 项样本，毫秒数为整数，失败填「失败」。'; return;
				}
				var result = health.evaluateThresholds(rawSamples.map(function(x) {
					return x === '失败' ? {result:'failed'} : {result:'ok',latencyMs:Number(x)};
				}),gates.policy);
				var why = result.hits.map(function(k) { return pick({consecutive:'连续失败',countWindow:'失败频次',meanWindow:'平均耗时'},k); });
				tests.textContent = (why.length ? '演练命中 ' + why.join('、') + '，同轮只提醒一次。' : '演练未达到阈值，未满窗口不判定。') +
					(result.meanMs == null ? ' 没有完整成功均值。' : ' 成功平均耗时 ' + result.meanMs + ' ms。') + ' 实际执行 0 次。';
			}
			var enabled = raw('enable') === '1';
			var desc = (enabled ? '只提醒。' + gates.text : '关闭检测。') + ' 备用 ' + (backup.uid ? nameOf(backup.uid) : '未指定') +
				'。只保存检测与候选设置，不授权自动处理。';
			var can = !auto && state.canSavePolicy && state.canSavePolicy() && !trial.errors.length && typeof state.confirmPolicy === 'function';
			var changed = Object.keys(trial.payload.fields).length > 0;
			var actions = [u.cancel()];
			if (can && changed) actions.push(b('核对并保存策略',function() {
				var next = policyContext(), fresh = policyPlan(next,u.get('diagnosis.backup',readBackup(next)));
				if (fresh.errors.length || proposed !== JSON.stringify(fresh.payload) || !state.canSavePolicy()) {
					u.close(); u.toast('配置或权限已变化，请重新预演。'); return;
				}
				state.confirmPolicy(fresh.payload,desc);
			},'primary'));
			u.modal('预演影响范围',stack(note(desc),trial.errors.map(function(t) { return note(t,'warn'); }),
				line('只涉及','系统代理与显式跟随它的出口'),line('保持原路径','固定、独立、直连和拒绝分支'),
				line('预热','前 ' + health.WARMUP_COUNT + ' 次不计入窗口，空成功样本不计算平均值'),
				line('恢复方式','手动恢复。连续失败后的冷却为 60 / 180 / 300 秒。'),
				raw('s4_2') === '3' ? note('手动测速有效 15 分钟，定时测速按周期失效。缺少同代合格样本时只提醒。') : null,
				enabled ? stack(input,b('计算触发条件',rehearse,'sm ghost'),tests) : null,
				auto ? note('自动处理仅演练，未授权执行。') : !can && !trial.errors.length ? sub('当前只可预演。') : null),actions);
		}
		function failPage() {
			if (!fo || !health || !network) return note('缺少故障策略组件，无法核对候选链。','warn');
			var ctx = policyContext(), original = readBackup(ctx), backup = u.get('diagnosis.backup',original);
			var options = [['','不指定备用']];
			ctx.nodes.forEach(function(n) {
				if (ctx.system && !fo.editBackup(ctx,n.uid).error) options.push([n.uid,nameOf(n.uid)]);
			});
			var invalid = !!backup.id && (!backup.uid || !options.some(function(o) { return o[0] === backup.uid; }));
			if (invalid) options.unshift(['invalid','原备用待修正',true]);
			var enabled = raw('enable') === '1', pending = items().some(function(x) { return x.pending; });
			function choose(text,active,fn,key) { return b(text,fn,active ? 'primary' : 'ghost',Object.assign({'aria-pressed':active},key ? attrs(key,text) : {})); }
			function toggle(v) { auto = false; change('enable',v); }
			var inherited = u.saved(failPrefix + 's4_1');
			return stack(
				u.top('故障转移','系统探测失败只影响系统及明确跟随的出口。',link('检测设置','checks')),
				box(title('当前策略'),tools(choose('关闭',!auto && !enabled,function() { toggle('0'); }),
					choose('只提醒',!auto && enabled,function() { toggle('1'); },failPrefix+'enable'),
					choose('自动处理 · 仅演练',auto,function() { auto = true; u.render(); })),
					sub('Beta 不执行自动关闭、重启或切换。设置保存与运行情况分开核对。'),
					inherited != null ? sub('原有意图 · ' + pick({'0':'关闭插件','1':'重启插件','2':'切换出口'},inherited) + '，只保留配置。') : null),
				box(title('触发条件 · 满足任意一项'),
					row(condition('c1'),tools('达到',setting('s1'),'次')),
					row(condition('c2'),tools('最近',setting('s2_1'),'次中超过',setting('s2_2'),'次')),
					row(condition('c3'),tools('最近',setting('s3_1'),'次中超过',setting('s3_2'),'ms')),
					sub('预热后才开始统计。最近窗口未满不判断，耗时只计算成功样本。')),
				box(title('预演影响范围'),
					u.grid(u.field('已保留动作',setting('s4_1',[['2','只考虑切换'],['0','关闭插件',ctx.shunt],['1','重启插件',ctx.shunt]])),
						u.field('候选选择',setting('s4_2',[['1','备用节点'],['2','下一个合格节点'],['3','最低延迟']]))),
					u.field('备用节点',u.select(options,invalid ? 'invalid' : backup.uid || '',function(uid) {
						var chosen = ctx.nodes.filter(function(n) { return n.uid === uid; })[0];
						u.set('diagnosis.backup',{id:chosen ? String(chosen.locator) : '',uid:uid || null},
							{base:original,label:'故障备用节点',page:'fail',scope:'failover.settings',
								describe:function(x) { return x && x.id ? nameOf(x.uid) : '未指定'; }});
						u.render();
					},attrs(failPrefix+'s4_3','备用节点'))),
					invalid ? note('备用身份或链路失效，需显式重新选择。','warn') : null,
					line('固定规则与独立出口','保持不变'),line('检测间隔与历史',pick(intervals.reduce(function(result,option) { result[option[0]] = option[1]; return result; },{}),get(intervalKey,'3')) + ' · ' + raw('s5') + ' 行')),
				pending ? row(note('先核对上次提交，不能重复保存。','warn'),link('查询原任务','main')) :
					row(sub(auto || !state.canSavePolicy || !state.canSavePolicy() ? '当前只可预演' : '预演后可单独保存本页修改'),
						b('预演影响范围',previewPolicy,'primary')),
				tools(link('系统诊断','diag'),link('查看日志','logs',{tabName:'foreign'})),latest());
		}
		function checksPage() {
			function choice(k,titleText,options,def) {
				return u.field(titleText,u.select(options,get(k,def),function(v) { changeSetting(k,v,saved(k,def),titleText,'checks'); },attrs(k,titleText)));
			}
			return stack(u.top('检测设置','检测与测速共用目标。修改留作预览，不启动额外探测。',link('故障策略','fail')),
				box(choice('ss_basic_status_mode','运行状态检测模式',[['serve','常驻低开销'],['once','按次启动'],['','兼容模式']],'serve'),
					u.grid(choice(intervalKey,'状态检测时间间隔',intervals,'3'),choice(historyKey,'历史日志上限（行）',pairs(historySizes),defs.s5))),
				title('检测目标'),u.form('speed',{only:['ss_basic_furl','ss_basic_curl']}),
				tools(link('国外检测日志','logs',{tabName:'foreign'}),link('国内检测日志','logs',{tabName:'domestic'}),link('延迟测试','speed')));
		}


		var dig = {group:'custom',host:'',type:'A',generation:0,running:false,status:'',sample:null};
		var digParams;
		function resetDig() {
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
				dig.status = '当前无法读取已加载版本的 DNS 探测结果。请核对服务和授权。'; u.render(); return;
			}
			dig.running = true;
			u.render();
			function finish(raw) {
				if (ticket !== dig.generation || u.route() !== 'dig') return;
				dig.running = false;
				var sample = logs.sample(raw,'custom',type,host), current = u.evidence();
				if (!sample) dig.status = '查询失败或未收到可验证的回执。';
				else if ((ev.loadedRevision != null && ev.loadedRevision !== sample.revision) ||
					(current.loadedRevision != null && current.loadedRevision !== sample.revision) ||
					(current.dnsPlan && current.dnsPlan !== sample.plan)) dig.status = '加载方案已变化，旧结果不可比较，请重新查询。';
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
			var sample = dig.sample, dormant = saved('ss_basic_enable','0') !== '1', replaced = saved('ss_basic_dns_serverx','0') === '1';
			var stale = sample && ((ev.loadedRevision != null && ev.loadedRevision !== sample.revision) ||
				(ev.dnsPlan && ev.dnsPlan !== sample.plan));
			var display = notice(dig.running ? '正在查询已加载的 DNS…' : dig.status || (stale ? '已加载方案变化，请重新查询。' : sample ?
				stack(line(sample.target, sample.type + ' · ' + displayPlan(sample.plan) + ' ' + ver(sample.revision)),
					line('查询结果',pick({ok:'有应答',failed:'解析失败',timeout:'超时',refused:'被拒绝',nxdomain:'域名不存在',empty:'无记录'},sample.result) + ' · ' + sample.count + ' 条'),
					line('上游',pick({cache:'缓存',loopback:'本机',external:'外部上游'},sample.upstream)),
					line('耗时',sample.elapsedMs == null ? '无耗时记录' : sample.elapsedMs + ' ms'),
					sub(when(sample.sampledAt < 1e11 ? sample.sampledAt * 1000 : sample.sampledAt) + ' · 解析结果不代表客户端业务访问成功。')) : '尚未查询'));
			return stack(u.top('DNS 测试','已加载 ' + displayPlan(ev.dnsPlan) + ' · ' + ver(ev.loadedRevision) + '。仅检查当前加载版本。',link('查看日志','logs',{tabName:'dig'})),
				box(e('div',{class:'tools',id:'ux-ss_basic_dig_opt'},Object.keys(digGroups).map(function(k) {
					return b(digGroups[k],function() { choose(k); },dig.group === k ? 'primary sm' : 'ghost sm',{'aria-pressed':dig.group === k});
				})),
				u.grid(u.field('测试域名',u.input(dig.host,null,Object.assign(attrs('ss_basic_dig_opt_usr','测试域名'),{
					placeholder:'输入完整域名',disabled:dig.running,oninput:function(evt) {
						resetDig(); dig.host = evt.target.value; display.textContent = '尚未查询';
					}
				}))),u.field('记录类型',u.select([['A','A · IPv4'],['AAAA','AAAA · IPv6']],dig.type,function(v) {
					resetDig(); dig.type = v; u.render();
				},{'aria-label':'记录类型',disabled:dig.running}))),
				row(sub('不会提交主方案或其他草稿。'),b(dig.running ? '正在查询…' : '执行 DIG',runDig,'primary',{disabled:dig.running})),display),
				box(title('独立操作'),line('重启 dnsmasq',dormant ? '服务停用' : replaced ? '当前已替换 dnsmasq' : '可能短暂中断解析'),
					sub('当前没有独立重启授权。检测与修改主方案均不会触发此操作。'),
					tools(link('DNS 方案','dns'),link('解析日志','logs',{tabName:'resolver',preset:dig.group === 'custom' ? 'cdn' : dig.group}),
						link('路径诊断','diag'))));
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
			if (was === 'dig' && dig.running) resetDig();
		};
		win.addEventListener('pagehide',function() { endPoll(); if (dig.running) resetDig(); });
		win.document.addEventListener('visibilitychange',function() {
			if (u.route() !== 'logs') return;
			if (win.document.hidden) endPoll();
			else u.render();
		});
		function inRange(t) {
			var time = String(t || '').match(/(\d{2}:\d{2})(?::\d{2})?$/);
			if (!range.from && !range.to) return true;
			return !!time && (!range.from || time[1] >= range.from) && (!range.to || time[1] <= range.to);
		}
		function formatted(x) { return (x.time || (x.at != null ? when(x.at) : '无时间记录')) + '   ' + pick(logEvent,x.event); }
		function logPage() {
			if (!logs) return note('缺少日志解析组件。','warn');
			endPoll();
			var generation = logGeneration, size = +raw('s5'), params = u.params();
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
				var result = book.download(0,9007199254740991);
				if (!result || !win.Blob || !win.URL || !win.URL.createObjectURL) { u.toast('当前没有可下载的记录。'); return; }
				var data = result.items.filter(function(x) { return inRange(x.time); }).map(formatted);
				if (!data.length) { u.toast('筛选范围内没有记录。'); return; }
				var url = win.URL.createObjectURL(new win.Blob([data.join('\n')],{type:'text/plain;charset=utf-8'}));
				var a = e('a',{href:url,download:'fancyss-' + source + '.txt'});
				win.document.body.appendChild(a); a.click(); a.parentNode.removeChild(a);
				win.setTimeout(function() { win.URL.revokeObjectURL(url); },1000);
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
			return stack(u.top('历史与日志','按来源显示可核对的事件。日志正文、账号、订阅链接和密钥不进入下载。',link('返回记录','main')),
				e('div',{class:'tabs'},Object.keys(logTitles).map(function(k) {
					return b(logTitles[k],function() { pickSource(k); },source === k ? 'sm primary' : 'sm ghost',{'aria-pressed':source === k});
				})),
				source === 'resolver' ? u.field('解析组',u.select(logs.groups.map(function(k) { return [k,digGroups[k]]; }),resolver,
					function(v) { resolver = v; u.render(); },{disabled:!!paused[source]})) : null,
				history.length ? u.field('定位任务',u.select([['','全部记录']].concat(history.map(function(x) { return [x.id,x.title + ' · ' + when(x.at)]; })),
					task ? task.id : '',function(v) { range.task = v; u.render(); })) : null,
				task ? box(line(task.title,task.result),sub('文件只提供事件时间。无法核实关联的日志不归入此任务。')) : null,
				u.grid(timeField('起始时间','from'),timeField('结束时间','to')),
				box(row(status,tools(b(paused[source] ? '恢复刷新' : '暂停刷新',function() {
					paused[source] = !paused[source]; book.pause(paused[source]); u.render();
				},'sm ghost', source === 'foreign' || source === 'domestic' ? attrs(source === 'foreign' ? 'ss_failover_c4' : 'ss_failover_c5',paused[source] ? '恢复刷新' : '暂停刷新') : null),
					b('手动刷新',function() { u.render(); },'sm link',{disabled:!!paused[source]}))),
					output,tools(source === 'plugin' || source === 'subscription' ? null : download,link('DNS 解析测试','dig'),
						b('关闭输出',function() { endPoll(); u.go(task ? 'main' : source === 'dig' || source === 'resolver' ? 'dig' : 'diag'); },'sm link'))));
		}
		function queryOriginal() {
			if (state.queryOriginal) state.queryOriginal();
		}
		function main() {
			var events = items(), recent = events[0], ev = u.evidence();
			var stale = ev.savedRevision != null && ev.loadedRevision != null && ev.savedRevision !== ev.loadedRevision;
			var guard = state.guardButton ? state.guardButton() : null;
			return stack(u.top('记录与回退','只核对原任务。结果未知时不重新提交。',link('查看日志','logs')),
				box(row(title(recent ? recent.title : '最近任务'),tag('保存 ' + ver(ev.savedRevision) + ' · 加载 ' + ver(ev.loadedRevision),stale ? 'warn' : '')),
					recent ? line(when(recent.at),recent.result) : sub('尚无任务记录。'),
					recent && recent.pending ? b('查询原任务',queryOriginal,'primary') :
						stale ? note('已保存与已加载的版本不同。先核对差异，不能据此推断回退成功。','warn') : null,
					guard ? tools(guard, sub('仅核对授权、任务和运行证据，对账不会替代回退。')) : null),
				box(row(title('规则资源'),link('查看影响','update')),
					sub('检查规则更新对命中顺序、服务合集和现有引用的影响。'),
					row(title('上次可用配置'),link('备份与恢复','backup')),
					sub('尚无已核实的恢复点。选择备份后先比较差异，不直接覆盖当前配置。')),
				row(title('操作记录'),tag(events.length + ' 条')),
				events.length ? events.map(function(x) {
					return box(row(title(x.title),tag(x.pending ? '待核对' : '已收到回执')),
						line(when(x.at),x.result),
						e('details',{},e('summary',{},'查看操作详情'),line('原任务号',x.id),
							line('来源','本次管理会话'),line('实际状态',x.result),
							sub('未附带可核验耗时、完整运行证据或恢复点的任务，仅显示已知状态。'),
							tools(link('定位日志','logs',{notice:x.id}),link('复查路径','diag',{source:'main'}))));
				}) : note('还没有记录。执行、回退与故障事件将在这里显示。'));
		}
		u.page('diag',diagPage);
		u.page('fail',failPage);
		u.page('checks',checksPage);
		u.page('dig',digPage);
		u.page('logs',logPage);
		u.page('main',main);
	});
})();
