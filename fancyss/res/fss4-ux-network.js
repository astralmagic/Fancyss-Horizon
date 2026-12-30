/* UX-C / UX-D. DNS main plan stays directly writable (dns.plan scope);
 * non-writable DNS details, ACL, and WBList present clean read-only views with 1-click classic links. */
(function() {
	'use strict';
	window.Fss4UX.register(function(u) {
		var win = u.win, e = u.el, page = u.state;
		var dns = win.Fss4DnsConfig, acl = win.Fss4AclEditor, lists = win.Fss4Wblist;
		var PLAN = 'ss_basic_dns_plan', V6 = 'ss_basic_proxy_ipv6', OUT = V6 + '_outbound';
		var INGRESS = 'ss_basic_shunt_ingress_mode', RTC = 'ss_basic_block_webrtc';
		var plans = [['1', 'ChinaDNS-NG'], ['2', 'SmartDNS']];
		var strategyLabels = {'1':'国内优先','2':'国外优先','3':'智能判断'};
		var modeLabels = {'0':'绕过代理','1':'GFWList','2':'大陆白名单','3':'游戏模式','5':'全局代理','6':'回国模式','7':'按规则分流'};
		var matchLabels = {'':'自动','mac':'仅 MAC','ip':'仅 IP / CIDR','ip_mac':'IP + MAC'};
		var groups = {china:'国内直连', trust:'可信代理', chn:'国内解析', gfw:'境外解析'};

		function own(o, k) { return Object.prototype.hasOwnProperty.call(o, k); }
		function join() {
			var result = Object.create(null);
			for (var i = 0; i < arguments.length; i++) {
				var o = arguments[i] || {};
				for (var k in o) if (own(o, k)) result[k] = o[k];
			}
			return result;
		}
		function noModule() { return u.note('组件缺失，请检查安装包。', 'warn'); }
		function saved(key, def) {
			var value = u.saved(key, def);
			return value == null || value === '' ? def : String(value);
		}
		function get(key, def) { return u.get(key, saved(key, def)); }
		function onSaved(key, def) { return saved(key, def || '0') === '1'; }
		function planName(v) { return v === '1' ? 'ChinaDNS-NG' : v === '2' ? 'SmartDNS' : '待核实'; }
		function label(map, key) { return own(map, key) ? map[key] : '待修正'; }
		function field(key, title, props) { return join({'data-ux-field':key, id:'ux-' + key, 'aria-label':title}, props); }
		function small(text) { return e('div', {class:'sub ux-net-small'}, text); }
		function heading(text) { return e('h3', {}, text); }
		function block() { return e('div', {class:'ux-net-block'}, Array.prototype.slice.call(arguments)); }
		function line(title, desc, control) {
			return e('div', {class:'ux-net-line'}, e('div', {}, e('strong', {}, title), desc ? small(desc) : null), control);
		}
		function action(text, route, params, props) {
			return u.btn(text, function() { u.go(route, params); }, 'sm link', props);
		}
		function rerender(key) { u.render(); if (key) u.focus('ux-' + key); }

		function dnsStore(includeDraft, target) {
			var kv = {};
			dns.FIELD_KEYS.concat([V6, OUT, V6 + '_priority', 'ss_basic_mode', 'ss_basic_enable']).forEach(function(k) {
				var value = includeDraft && k === PLAN ? u.get(k) : u.saved(k);
				if (value != null) kv[k] = value;
			});
			if (target) kv[PLAN] = target;
			return dns.createDnsConfigStore({
				edition:u.lite ? 'lite' : 'full', kv:kv,
				ipv6Available:typeof smartdnsIpv6ServiceEnabled === 'undefined' || !!smartdnsIpv6ServiceEnabled,
				ispDns1:typeof isp_dns_1 !== 'undefined' ? isp_dns_1 : win.isp_dns_1,
				ispDns2:typeof isp_dns_2 !== 'undefined' ? isp_dns_2 : win.isp_dns_2,
				chinaDnsData:typeof china_dnsData !== 'undefined' ? china_dnsData : win.china_dnsData,
				trustDnsData:typeof trust_dnsData !== 'undefined' ? trust_dnsData : win.trust_dnsData
			});
		}
		page.dnsCheck = function(plan) {
			if (!dns || !/^[12]$/.test(plan) || !/^[12]$/.test(saved(PLAN, '1'))) {
				return {ok:false,message:'主方案读取异常，请先同步配置。'};
			}
			var result = dnsStore(false, String(plan)).validate();
			return {ok:result.ok, message:result.ok ? '' : '所选方案的已保存参数不可用，请先检查上游配置。'};
		};
		function selectPlan(value) {
			u.set(PLAN, value, {base:saved(PLAN, '1'), label:'DNS 主方案', page:'dns', describe:planName, scope:'dns.plan'});
			rerender(u.route() === 'dns' ? PLAN : '');
		}
		function dig() { return action('DNS 测试', 'dig', {source:u.route(),target:u.params().target || ''}); }
		function revision(v) { return v == null ? '' : ' v' + v; }
		function selectionRow(item, current) {
			return line(item[1], (current === item[0] ? '当前选用' : '已保留参数') +
				(item[0] === '1' ? ' · 三路直连、三路代理及 AAAA 过滤' : ' · 国内与境外解析组'),
				action('查看上游', item[0] === '1' ? 'china' : 'smart', {}, {'aria-label':'查看 ' + item[1]}));
		}
		var statusSlot;
		u.state.refreshDnsStatus = function () {
			if (!statusSlot || !u.win.document.contains(statusSlot)) return;
			statusSlot.textContent = dnsStatus(u.evidence(), get(PLAN,'1'), saved(PLAN,'1'));
		};
		function dnsStatus(ev, current, base) {
			return (current !== base ? (ev.canWriteDns ? '待应用 ' : '预览 ') + planName(current) + ' · ' : '') +
				'已保存' + revision(ev.savedRevision) + ' ' + planName(base) +
				(ev.dnsPlan ? ' · 已加载' + revision(ev.loadedRevision) + ' ' + planName(String(ev.dnsPlan)) : ' · 暂无加载回执');
		}
		function dnsPage() {
			if (!dns) return noModule();
			var store = dnsStore(true), data = store.getViewModel(), ev = u.evidence() || {};
			var current = get(PLAN, '1'), base = saved(PLAN, '1'), invalid = !/^[12]$/.test(base);
			var custom = data.planFields;
			var selected = plans.slice();
			if (invalid) selected.unshift([base, '方案待核实']);
			function roOption(key, title, note) {
				var v = custom[key];
				return line(title, note, u.tag(v ? '已开启' : '已关闭', v ? 'ok' : ''));
			}
			return u.stack(
				u.top('DNS 方案', '',
					u.tools(!ev.canWriteDns || current !== base || (ev.canLoadDns && ev.savedRevision !== ev.loadedRevision) ?
						u.btn(ev.canWriteDns ? '保存 / 应用 DNS' : '预览 DNS', function() { u.dnsReview(); }, current !== base ? 'primary sm' : 'ghost sm') : null,
						u.compat('dns', null, '编辑详细参数', 'ghost sm'))),
				block(line('DNS 主方案', ev.canWriteDns ? (current !== base ? '已修改（未应用）' : '') : '仅预览',
					u.select(selected, current, selectPlan, field(PLAN, '选择 DNS 主方案', {disabled:invalid}))),
					statusSlot = e('div', {class:'ux-net-status','aria-live':'polite'}, dnsStatus(ev, current, base))),
				invalid ? u.note('无法识别已保存的主方案，请同步后核对。','warn') : null,
				block(plans.map(function(item) { return selectionRow(item, current); })),
				block(roOption('ss_basic_node_ipv4_only','节点域名仅解析 IPv4',
						'仅影响节点及前置域名，不影响业务 AAAA。'),
					roOption('ss_basic_block_resov','屏蔽 BlockList 域名解析'),
					roOption('ss_basic_dns_serverx','替换 dnsmasq（实验性）','开启时自定义 dnsmasq 暂不生效。'),
					roOption('ss_basic_dns_hijack','DNS 重定向'),
					roOption('ss_basic_proxy_newb','New Bing 模式'),
					line('自定义 dnsmasq', custom.dnsmasqDecodeError ? '原配置无法读取，已保留原值。' :
						custom.ss_dnsmasq ? custom.ss_dnsmasq.split('\n').length + ' 行自定义规则' : '未配置',
						u.compat('dns', 'ss_dnsmasq', '编辑', 'sm link'))),
				u.tools(action('IPv6 详情', 'dual'), dig())
			);
		}

		function planHeader(title, target, strategy) {
			var selected = get(PLAN, '1') === target;
			return u.stack(
				u.top(title, '上游参数只读概览',
					u.tools(action('返回 DNS 方案', 'dns', {field:PLAN}),
						u.compat(target === '1' ? 'china' : 'smart', null, '在兼容管理中编辑上游', 'primary sm'))),
				!selected ? u.row(u.tag('当前未选用', 'warn'), u.btn('切换主方案为此项', function() { selectPlan(target); }, 'ghost sm')) : null,
				block(line('解析策略', '', u.tag(label(strategyLabels, strategy), 'ok')))
			);
		}
		function renderChina() {
			if (!dns) return noModule();
			var store = dnsStore(false), vm = store.getViewModel('china'), china = vm.china, aaaa = china.aaaa;
			function slotView(s) {
				var labelText = groups[s.group] + ' ' + s.slot, proto = s.protocol.toUpperCase();
				var selected = s.candidates.filter(function(c) { return c.value === s.selectedOpt; })[0];
				var addr = !s.enabled ? '未启用' : s.isCustom ? (s.customValue || '自定义（空）') :
					selected ? [selected.isIsp ? '运营商' : selected.provider, selected.addr].filter(Boolean).join(' · ') : s.selectedOpt;
				return line(labelText, s.enabled ? proto + ' · ' + addr : '已关闭',
					u.tag(s.enabled ? (s.validWhenEnabled ? proto : '待修正') : '停用', s.enabled ? (s.validWhenEnabled ? 'ok' : 'warn') : ''));
			}
			function groupBlock(k) {
				var slots = china.slots[k];
				return u.stack(heading(groups[k] + ' · ' + slots.filter(function(s) { return s.enabled; }).length + ' / 3'),
					block(slots.map(slotView)),
					!slots.some(function(s) { return s.enabled && s.validWhenEnabled; }) ?
						u.note('该组缺少可用上游，请在兼容管理中补充。','warn') : null);
			}
			return u.stack(
				planHeader('ChinaDNS-NG', '1', china.strategy),
				groupBlock('china'), groupBlock('trust'),
				heading('AAAA 过滤'),
				block(line('过滤直连 AAAA', '', u.tag(aaaa.dropDirect ? '已开启' : '已关闭', aaaa.dropDirect ? 'ok' : '')),
					line('过滤代理 AAAA', aaaa.proxyLocked ? aaaa.proxyLockReason : '',
						u.tag(aaaa.dropProxy ? '已开启' : '已关闭', aaaa.dropProxy ? 'ok' : ''))),
				u.tools(action('IPv6 详情', 'dual'), dig()));
		}
		function renderSmart() {
			if (!dns) return noModule();
			var store = dnsStore(false), data = store.getViewModel('smart').smart;
			function groupView(k) {
				var group = data[k], name = groups[k] + ' · ' + k;
				return u.stack(
					u.row(heading(name),u.tag(group.count + ' / ' + group.limit, group.overLimit ? 'warn' : '')),
					group.corrupt ? u.note('无法读取该组原有参数，请检查备份或在兼容管理核对。','warn') : null,
					group.overLimit ? u.note('超出 16 个上游限制，请在兼容管理清理多余项。','warn') : null,
					block(group.items.length ? e('div',{class:'tools ux-net-chips'},group.items.map(function(item) {
						var text = item.proto.toUpperCase() + ' · ' + (item.address || item.provider) + (item.port && item.port !== 53 ? ':' + item.port : '');
						return u.tag(text + (item.enabled ? '' : ' · 停用'), item.enabled ? 'ok' : '');
					})) : small('尚未配置上游')),
					!group.enabledCount ? u.note('至少需要一个启用的上游。','warn') : null);
			}
			return u.stack(planHeader('SmartDNS','2',data.strategy),
				groupView('chn'),groupView('gfw'),u.tools(dig(),action('DNS 方案','dns')));
		}

		// Read-only ACL snapshot loader. Never writes to win.db_acl.
		var read = {state:'idle',generation:0,snapshot:null,updated:null};
		function version() {
			var ev = u.evidence() || {};
			return JSON.stringify([ev.savedRevision, u.fss().fss_data_schema, u.saved('ss_basic_mode')]);
		}
		function decodeAcl(data) {
			if (!data || !Array.isArray(data.result) || data.result.length !== 1) return null;
			var source = data.result[0];
			if (!source || typeof source !== 'object' || Array.isArray(source)) return null;
			var keys = Object.keys(source), kv = {};
			for (var i = 0; i < keys.length; i++) {
				var key = keys[i];
				if (!/^ss_acl_/.test(key) || !/^(string|number)$/.test(typeof source[key])) return null;
				kv[key] = String(source[key]);
			}
			var parsed = acl.extractAclRowsAndDefaults(kv);
			if (!/^(|follow|[0123567])$/.test(parsed.defaults.mode)) return null;
			if (keys.some(function(k) {
				return /^(ss_acl_(ip|mac|mode|match|name|port|udp|quic))_/.test(k) &&
					!/^ss_acl_(ip|mac|mode|match|name|port|udp|quic)_[1-9]\d*$/.test(k) && !!kv[k];
			})) return null;
			parsed.saved = kv;
			parsed.signature = JSON.stringify([parsed.rows,parsed.defaults]);
			return parsed;
		}
		page.savedAclKv = function() {
			return read.state === 'ready' && read.version === version() ? join(read.snapshot.saved) : null;
		};
		function redrawNetwork() {
			if (/^(home|devices|acl|diag|welcome|status)$/.test(u.route())) u.render();
		}
		function publish(snapshot) {
			read.snapshot = snapshot;
			read.state = 'ready';
			read.updated = new Date().toLocaleTimeString();
		}
		function ensureAcl(force) {
			if (!acl) return;
			var starting = version();
			if (!force && read.version === starting && read.state !== 'idle') return;
			var ticket = ++read.generation;
			read.version = starting;
			read.state = 'loading';
			function done(data) {
				if (read.generation !== ticket || read.state !== 'loading') return;
				if (version() !== starting) { ensureAcl(true); return; }
				var next = null;
				try { next = decodeAcl(data); } catch (_) { next = null; }
				if (!next) read.state = data ? 'invalid' : 'failed';
				else publish(next);
				redrawNetwork();
				if (u.route() === 'acl' && u.params().field) u.focus('ux-' + u.params().field);
			}
			try {
				var xhr = new win.XMLHttpRequest();
				xhr.open('GET','/_api/ss_acl',true);
				xhr.timeout = 12000;
				xhr.setRequestHeader('Cache-Control','no-cache');
				xhr.onload = function() {
					var data = null;
					if (xhr.status === 200) {
						try { data = JSON.parse(xhr.responseText); } catch (_) { data = {}; }
					}
					done(data);
				};
				xhr.onerror = xhr.ontimeout = xhr.onabort = function() { done(null); };
				xhr.send(null);
			} catch (_) { done(null); }
		}
		page.ensureAcl = ensureAcl;
		function statusLabel() {
			return ({idle:'设备范围未读取',loading:'正在读取设备范围…',failed:'设备范围读取失败',invalid:'设备范围数据不完整'})[read.state];
		}
		function readStatus() {
			if (!acl) return noModule();
			var loading = read.state === 'loading';
			return u.stack(u.note(statusLabel() + (read.updated ? ' · 上次成功 ' + read.updated : ''), loading ? '' : 'warn'),
				loading ? null : u.btn('重试', function() { ensureAcl(true); u.render(); }, 'ghost'));
		}
		function aclModel(currentRows, defs) {
			var kv = join(u.db(),u.fss(),{
				ss_basic_mode:saved('ss_basic_mode','7'),ss_basic_proxy_ipv6:saved(V6,'0'),
				ss_basic_dns_hijack:saved('ss_basic_dns_hijack','1')
			});
			return acl.createAclEditor({kv:kv,aclRows:currentRows,aclDefaults:defs,
				clientList:win.clientList,edition:u.lite ? 'lite' : 'full'}).getViewModel();
		}
		function preview() {
			if (acl && read.state !== 'idle' && read.version !== version()) ensureAcl();
			if (!acl || read.state !== 'ready' || read.version !== version()) return null;
			return aclModel(read.snapshot.rows, read.snapshot.defaults);
		}
		page.aclPreview = preview;
		page.devicePorts = function() {
			var vm = preview();
			if (!vm || !vm.ok || vm.scopeSummary.invalidRowCount) return '协议待核实';
			var eff = vm.defaultRow.effective;
			return eff.mode === 0 ? '其余设备直连' : 'TCP · UDP ' + (eff.udp ? '开' : '关');
		};
		page.deviceSummary = function() {
			var vm = preview();
			if (!vm) return statusLabel() || '设备范围待核实';
			if (!vm.ok || vm.scopeSummary.invalidRowCount) return '设备范围待修正';
			if (!vm.rows.length) return '跟随主模式';
			return (vm.defaultRow.effective.mode === 0 ? '其余设备绕过' : '跟随主模式') + ' · ' + vm.rows.length + ' 条例外';
		};
		function defaultText(vm) {
			if (!vm.ok || vm.scopeSummary.invalidRowCount) return '存在待修记录';
			return vm.defaultRow.effective.mode === 0 ? '绕过代理' : '跟随主模式 · ' + label(modeLabels,vm.mainMode);
		}
		function rowTitle(r) { return r.name || '指定设备 ' + r.index; }
		function reach(item, view) {
			if (!item || !item.valid || !item.effective) return u.note(item && item.errorMessage || '匹配条件待修正。','warn');
			var eff = item.effective;
			function hijack(act) { return act === 'dnat' ? '重定向' : act === 'return' ? '直连' : '无此规则'; }
			return u.stack(
				u.line('实际匹配',label(matchLabels,eff.match)),
				u.line('IPv4', label(modeLabels,eff.mode)),
				u.line('IPv6', !view.entry6 ? '入口关闭' : eff.ipv6Applicable ? label(modeLabels,eff.mode) : '继续后续规则或默认范围'),
				u.line('DNS', 'IPv4 ' + hijack(eff.hijackAction4) + ' · IPv6 ' + hijack(eff.hijackAction6)),
				item.overlaps && item.overlaps.length ? u.note('存在重叠条件，按列表顺序第一条生效。','warn') : null);
		}
		function aclPage() {
			ensureAcl();
			var vm = preview();
			var top = u.top('访问控制', '',
				u.tools(u.btn('重新读取', function() { ensureAcl(true); u.render(); }, 'sm ghost'),
					u.compat('acl', 'addTr', '在兼容管理中管理例外', 'primary sm')));
			if (!vm || !vm.ok) return u.stack(top,vm ? noModule() : readStatus());
			var eff = vm.defaultRow.effective;
			function member(item) {
				var name = rowTitle(item);
				return e('div',{class:'ux-net-device'},
					e('div',{},e('strong',{},name),small([label(matchLabels,item.matchMode), item.raw && (item.raw.ip || item.raw.mac)].filter(Boolean).join(' · '))),
					item.valid ? u.tag(label(modeLabels,item.effective.mode), item.effective.mode === 0 ? '' : 'ok') : u.tag('待修正','warn'),
					item.valid ? small(item.effective.mode === 0 ? '直连' : ['TCP ' + item.effective.ports,
						item.effective.udp ? 'UDP 开' : 'UDP 关', item.effective.blockQuic ? '屏蔽 QUIC' : '允许 QUIC'].join(' · ')) : small('请前往兼容管理修正'),
					e('details',{},e('summary',{},'查看 IPv4 / IPv6 / DNS 生效详情'),reach(item,vm),
						action('诊断该设备','diag',{device:item.id,source:'acl',family:'4'})));
			}
			return u.stack(top,
				vm.scopeSummary.invalidRowCount ? u.note('存在待修设备记录，请前往兼容管理核对。','warn') : null,
				heading('其余设备默认策略'),
				vm.scopeSummary.invalidRowCount ? null : block(
					line('默认模式', '', u.tag(defaultText(vm), eff.mode === 0 ? '' : 'ok')),
					eff.mode === 0 ? null : line('代理端口', '', eff.ports || '22,80,443,8080,8443'),
					eff.mode === 0 ? null : line('UDP / QUIC', '', (eff.udp ? 'UDP 开启' : 'UDP 关闭') + ' · ' + (eff.blockQuic ? '屏蔽 QUIC' : '允许 QUIC'))),
				heading('指定设备例外 · ' + vm.rows.length),
				vm.rows.length ? block(vm.rows.map(member)) : u.note('尚未设置例外，所有设备跟随默认策略。'),
				u.tools(action('入口概览','devices'),action('路径诊断','diag',{source:'acl'})));
		}
		function devices() {
			ensureAcl();
			var vm = preview(), title = u.top('设备与网络','',
				u.tools(action('路径诊断','diag',{source:'devices'}),
					u.compat('devices',null,'在兼容管理中修改','ghost sm')));
			if (!vm || !vm.ok) return u.stack(title,vm ? noModule() : readStatus());
			var eff = vm.defaultRow.effective, entry = saved(INGRESS,'2'), mode = saved('ss_basic_mode','7');
			var out = saved(OUT,'follow');
			return u.stack(title,
				block(line('流量入口', mode === '7' ? (entry === '2' ? '大陆地址直连，其余进入分流。' : '全量流量进入分流规则。') : '单节点模式（分流入口已保留）',
					u.tag(mode === '7' ? (entry === '2' ? '大陆白名单' : '全量引流') : label(modeLabels, mode), 'ok'))),
				block(
					vm.scopeSummary.invalidRowCount ? u.note('存在待修正设备匹配，请检查访问控制。','warn') :
						line('其余设备 · ' + defaultText(vm),
							eff.mode === 0 ? '默认绕过代理' : 'TCP ' + eff.ports + ' · UDP ' + (eff.udp ? '开' : '关') + ' · ' + (eff.blockQuic ? '屏蔽' : '允许') + ' QUIC',
							action('访问控制','acl')),
					line('指定设备例外', vm.rows.length ? vm.rows.map(rowTitle).slice(0, 4).join('、') + (vm.rows.length > 4 ? ' 等 ' + vm.rows.length + ' 台' : '') : '暂无例外',
						u.tag(vm.rows.length + ' 条'))),
				block(
					line('IPv6 代理', onSaved(V6) ? '全局策略：' + label({follow:'继承',reject:'拒绝并回退',node:'指定出口',direct:'直连'}, out) : '当前未启用',
						action(onSaved(V6) ? '已开启 · 详情' : '已关闭 · 详情', 'dual')),
					line('WebRTC 防泄漏', onSaved(RTC) ? '已启用保护' : '当前未启用',
						action(onSaved(RTC) ? '已开启 · 详情' : '已关闭 · 详情', 'rtc'))),
				e('div',{class:'tools'},action('访问控制','acl'),action('黑白名单','wan'),action('DNS · ' + planName(get(PLAN,'1')),'dns'),
					action('IPv6','dual'),action('WebRTC','rtc')));
		}
		function wan() {
			if (!lists) return noModule();
			var fields = ['ss_wan_white_ip','ss_wan_white_domain','ss_wan_black_ip','ss_wan_black_domain'];
			var titles = ['优先直连 IP / CIDR','优先直连域名','强制代理 IP / CIDR','强制代理域名'];
			var model = {};
			fields.forEach(function(k) { model[k] = lists.decodeMaybeBase64(u.saved(k,'')); });
			var report = lists.validateLists(model);
			var conflicts = lists.analyzeConflictsAndBroadCoverage(report,{
				mode:saved('ss_basic_mode','7'), ingressMode:saved(INGRESS,'2'), dnsPlan:get(PLAN,'1')
			});
			var problems = [];
			fields.forEach(function(k, idx) {
				var result = report.byList[k];
				result.errors.forEach(function(err) {
					problems.push(u.note(titles[idx] + ' · 第 ' + err.lineNumber + ' 行：' + (result.kind === 'ip' ? '地址或前缀无效' : '域名格式待核对'), 'warn'));
				});
			});
			conflicts.conflicts.forEach(function(c) {
				problems.push(u.note('白名单第 ' + c.direct.lineNumber + ' 行与黑名单第 ' + c.proxy.lineNumber + ' 行冲突（' + c.precedence.winnerLabel + '）', 'warn'));
			});
			if (conflicts.broadCount) problems.push(u.note('存在 ' + conflicts.broadCount + ' 处范围重叠，请核对优先级。', 'warn'));
			function listCard(k, i) {
				var counts = report.byList[k].counts, text = model[k].trim();
				return u.box(u.stack(
					u.row(e('strong', {}, i % 2 ? '域名' : 'IP / CIDR'),
						small('有效 ' + counts.uniqueEntries + (counts.duplicateEntries ? ' · 重复 ' + counts.duplicateEntries : '') +
							(counts.invalidEntries ? ' · 非法 ' + counts.invalidEntries : ''))),
					text ? e('pre', {id:'ux-' + k, 'data-ux-field':k, style:{maxHeight:'160px',overflow:'auto',fontSize:'12px'}}, text) :
						small('未配置')));
			}
			return u.stack(u.top('黑白名单','IPv4 /1–32 · IPv6 /1–128',
					u.tools(action('入口概览','devices'), u.compat('wan', null, '在兼容管理中编辑名单', 'primary sm'))),
				heading('优先直连（原白名单）'),u.grid(listCard(fields[0],0),listCard(fields[1],1)),
				heading('强制代理（原黑名单）'),u.grid(listCard(fields[2],2),listCard(fields[3],3)),
				problems.length ? u.stack(problems) : null,
				u.tools(action('去路径诊断验证域名','diag',{source:'wan'})));
		}

		u.page('dns',dnsPage);
		u.page('china',renderChina);
		u.page('smart',renderSmart);
		u.page('devices',devices);
		u.page('acl',aclPage);
		u.page('wan',wan);
	});
})();
