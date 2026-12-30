/* UX-C / UX-D. DNS main plan stays directly writable (dns.plan scope);
 * Device and list changes are submitted through typed workspace actions. */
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
			return {ok:result.ok, message:result.ok ? '' : '所选方案的已保存参数不可用，请先在兼容管理检查上游配置。'};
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
					u.tools(u.btn(ev.canWriteDns ? '保存 / 应用 DNS' : '预览 DNS', function() { u.dnsReview(); }, current !== base ? 'primary sm' : 'ghost sm'),
						u.compat('dns', null, '编辑详细参数', 'ghost sm'))),
				block(line('DNS 主方案', ev.canWriteDns ? (current !== base ? '已修改（未应用）' : '') : '仅预览',
					u.select(selected, current, selectPlan, field(PLAN, '选择 DNS 主方案', {disabled:invalid}))),
					statusSlot = e('div', {class:'ux-net-status','aria-live':'polite'}, dnsStatus(ev, current, base))),
				invalid ? u.note('无法识别已保存的主方案，请在兼容管理核对。','warn') : null,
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
			var model = aclModel(read.snapshot.rows, read.snapshot.defaults);
			model.sourceSignature = read.snapshot.signature;
			return model;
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
		var ACL_KEY = /^ss_acl_(default_(mode|mode_format|ports|udp|quic)|(ip|mac|mode|match|name|port|udp|quic)_[1-9][0-9]*)$/;
		function aclValues(source) {
			return Object.keys(source).sort().filter(function(k) { return ACL_KEY.test(k) && String(source[k]) !== ''; })
				.map(function(k) { return k+'='+source[k]+'\n'; }).join('');
		}
		function canEdit() {
			if (!page.nativeAction) { u.toast('当前固件缺少配置组件。'); return false; }
			if (u.items().length) { u.toast('请先处理待确认的变更。'); return false; }
			return true;
		}
		function aclIsCurrent(vm) {
			if (!canEdit()) return false;
			if (!page.savedAclKv() || aclValues(page.savedAclKv()) !== aclValues(u.db()) ||
				!vm || vm.sourceSignature !== read.snapshot.signature || String(vm.mainMode) !== saved('ss_basic_mode','7')) {
				u.toast('设备范围已变化，请刷新页面后重试。'); return false;
			}
			return true;
		}
		function applyNetwork(actionName,params,title,details) {
			var running = onSaved('ss_basic_enable');
			page.nativeAction({action:actionName,params:params,title:title,
				label:running ? '确认并应用' : '确认保存',
				details:u.stack(details, running ? u.note('应用时连接会短暂中断。') : u.note('已停用，下次启动时生效。'))});
		}
		function policyText(eff) {
			if (!eff) return '待修正';
			return eff.mode === 0 ? '绕过代理' : [label(modeLabels,eff.mode), eff.ports === 'all' ? '全部端口' : eff.ports,
				eff.udp ? 'UDP 开' : 'UDP 关', eff.blockQuic ? '屏蔽 QUIC' : '允许 QUIC'].join(' · ');
		}
		function aclChange(vm,params,title) {
			if (!aclIsCurrent(vm)) return;
			var before = read.snapshot, rows = before.rows.slice(), defs = join(before.defaults);
			var index = params.index, at = rows.map(function(r) {return r.index;}).indexOf(index);
			var item = vm.rows[at], moved = null, row = params.row;
			if (params.op === 'default') {
				defs = join(defs,{mode:row.mode,ports:row.port,format:'2',udp:row.udp,quic:row.quic});
			} else if (params.op === 'add') {
				rows.push(join(row,{index:index,id:'acl_'+index}));
			} else if (!item) return u.toast('设备范围已变化。');
			else if (params.op === 'edit') rows[at] = join(row,{index:index,id:item.id});
			else if (params.op === 'delete') rows.splice(at,1);
			else {
				var other = at + (params.op === 'up' ? -1 : 1);
				moved = rows[other];
				if (!moved) return;
				rows[other] = join(rows[at],{index:moved.index,id:moved.id});
				rows[at] = join(moved,{index:index,id:item.id});
				index = moved.index;
			}
			var next = aclModel(rows,defs);
			var changed = next.rows && next.rows.filter(function(r) {return r.index === index;})[0];
			if (!next.ok || (changed && !changed.valid)) return u.toast(changed && changed.errorMessage || '检查设备条件、模式与端口。');
			if (next.scopeSummary.invalidRowCount) return u.toast('请先修正其他无效记录。');
			var overlaps = next.rows.filter(function(r) { return r.overlaps && r.overlaps.length; });
			var boundary = (vm.rows.length === 0) !== (rows.length === 0), after = next.defaultRow.effective;
			var oldPolicy = policyText(vm.defaultRow.effective), afterPolicy = policyText(after);
			var impact = [
				item ? u.line('原例外',rowTitle(item)+' · '+policyText(item.effective)) : null,
				changed ? u.line('新例外',rowTitle(changed)+' · '+policyText(changed.effective)) : null,
				changed ? reach(changed,next) : null,
				moved ? u.line('调整后顺序',next.rows.map(rowTitle).join(' → ')) : null,
				overlaps.length ? u.note('重叠条件按从上到下首次匹配。'+overlaps.map(rowTitle).join(' → '),'warn') : null,
				row && item && item.raw.mac && !row.mac ? u.note('已解除 MAC 绑定，同一 IP 的其他设备也将命中。','warn') : null,
				u.line('其他设备',oldPolicy === afterPolicy ? afterPolicy : oldPolicy+' → '+afterPolicy),
				boundary ? u.note(rows.length ? '新增首条例外，其余设备将按默认策略处理。' :
					'删除末条例外，所有设备恢复跟随主模式。','warn') : null,
				vm.defaultRow.effective.mode === 0 && after.mode !== 0 ? u.note('代理范围将扩大至其他设备。','warn') : null
			];
			applyNetwork('device',params,title,impact);
		}
		function deviceEditor(vm,item,defaults) {
			if (!aclIsCurrent(vm)) return;
			var row = defaults ? vm.defaultRow : item, raw = row && row.raw || {}, eff = row && row.effective;
			var modeOptions = defaults ? [['follow','跟随主模式'],['0','绕过代理',!vm.rows.length]] :
				['0','1','2','3','5','7'].map(function(m) {return [m,modeLabels[m],m === '7' && String(vm.mainMode) !== '7'];});
			var start = defaults ? raw.normalizedMode : (raw.mode || String(vm.mainMode));
			var mode = u.select(modeOptions,start,update,field('acl_mode','策略'));
			var match = u.select([['ip','IP / CIDR'],['mac','仅 MAC'],['ip_mac','IP + MAC']],
				raw.match || (eff && eff.match) || 'ip', update, field('acl_match','匹配方式'));
			var name = u.input(raw.name,null,field('acl_name','名称',{maxlength:64}));
			var ip = u.input(raw.ip,null,field('acl_ip','IPv4 / CIDR',{placeholder:'192.168.50.20'}));
			var mac = u.input(raw.mac,null,field('acl_mac','MAC',{placeholder:'AA:BB:CC:DD:EE:FF'}));
			var port = u.input(defaults && row.legacyFollow ? eff.ports : raw.ports || raw.port || '22,80,443,8080,8443',null,
				field('acl_port','端口',{placeholder:'all 或逗号分隔'}));
			var udp = u.select([['0','关闭'],['1','开启']],eff && eff.udp ? '1' : '0',update,field('acl_udp','UDP'));
			var quic = u.select([['1','屏蔽'],['0','允许']],eff && !eff.blockQuic ? '0' : '1',null,field('acl_quic','QUIC'));
			var clients = acl.extractLanClients({clientList:win.clientList});
			var pick = clients.length ? u.select([['','手动填写']].concat(clients.map(function(c,i) {
				return [String(i),c.name+' · '+(c.ip || c.mac)];
			})),'',function(i){
				if (!clients[i]) return;
				var c = clients[i]; name.value = c.name; ip.value = c.ip; mac.value = c.mac;
				match.value = c.mac ? 'mac' : 'ip'; update();
			},field('acl_client','在线设备')) : null;
			function update() {
				var real = mode.value === 'follow' || (defaults && !vm.rows.length) ? String(vm.mainMode) : mode.value;
				ip.disabled = match.value === 'mac';
				mac.disabled = match.value === 'ip';
				port.disabled = real === '0' || real === '3';
				udp.disabled = port.disabled || !vm.capabilities.udp;
				if (real === '3') udp.value = '1';
				if (!vm.capabilities.udp) udp.value = '0';
				quic.disabled = real === '0' || udp.value !== '1';
				if (quic.disabled) quic.value = '1';
			}
			update();
			var title = defaults ? '修改默认策略' : item ? '修改设备例外' : '添加设备例外';
			function submit() {
				var r = {mode:mode.value,port:port.value.trim(),udp:udp.value,quic:quic.value};
				if (r.mode === '3') r.port = 'all';
				if (r.port !== 'all' && (!/^[1-9]\d{0,4}(,[1-9]\d{0,4}){0,14}$/.test(r.port) ||
					r.port.split(',').some(function(p) {return +p>65535;}))) return u.toast('请输入 all 或最多 15 个端口（1–65535）。');
				if (defaults) return aclChange(vm,{op:'default',row:r},title);
				r.name = name.value.trim(); r.ip = ip.value.trim(); r.match = match.value;
				r.mac = mac.disabled ? '' : mac.value.trim().replace(/-/g,':').toUpperCase();
				if (!/^[\w .()\u3400-\u9fff-]{0,64}$/.test(r.name)) return u.toast('名称可用中文、字母、数字、空格、点、括号、短横线或下划线。');
				if (!mac.disabled && (!/^[0-9A-F][02468ACE](:[0-9A-F]{2}){5}$/.test(r.mac) ||
					r.mac === '00:00:00:00:00:00')) return u.toast('请输入有效的单播 MAC。');
				if (ip.disabled && (!item || r.ip !== item.raw.ip || r.ip.indexOf('/') >= 0)) r.ip = '';
				if (!ip.disabled && (!/^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}(?:\/(?:[1-9]|[12]\d|3[0-2]))?$/.test(r.ip) ||
					r.ip.split('/')[0].split('.').some(function(s){return +s>255;}) || (r.match === 'ip_mac' && r.ip.indexOf('/') >= 0)))
					return u.toast('请输入有效的 IPv4 地址或网段。IP + MAC 仅支持单个地址。');
				var index = item ? item.index : (vm.rows.length ? vm.rows[vm.rows.length-1].index + 1 : 1);
				aclChange(vm,{op:item ? 'edit' : 'add',index:index,row:r},title);
			}
			u.modal(title,u.stack(block(defaults ? null : [
				pick ? line('在线设备','',pick) : null,line('名称','',name),line('匹配方式','',match),
				line('IPv4 / CIDR','',ip),line('MAC','',mac)],
				line('策略',defaults && !vm.rows.length ? '无例外时跟随主模式' : '',mode),
				line('端口','all 或逗号分隔',port),line('UDP','',udp),line('QUIC','',quic))),
				[u.cancel(),u.btn('预览变更',submit,'primary')]);
		}
		function aclPage() {
			ensureAcl();
			var vm = preview();
			var top = u.top('访问控制', '',
				u.tools(u.btn('重新读取', function() { ensureAcl(true); u.render(); }, 'sm ghost'),
					vm && vm.ok ? u.btn('添加设备例外',function() { deviceEditor(vm); },'primary sm') : null));
			if (!vm || !vm.ok) return u.stack(top,vm ? noModule() : readStatus());
			var eff = vm.defaultRow.effective;
			function member(item,pos) {
				var name = rowTitle(item);
				return e('div',{class:'ux-net-device'},
					e('div',{},e('strong',{},name),small([label(matchLabels,item.matchMode), item.raw && (item.raw.ip || item.raw.mac)].filter(Boolean).join(' · '))),
					item.valid ? u.tag(label(modeLabels,item.effective.mode), item.effective.mode === 0 ? '' : 'ok') : u.tag('待修正','warn'),
					item.valid ? small(item.effective.mode === 0 ? '直连' : ['TCP ' + item.effective.ports,
						item.effective.udp ? 'UDP 开' : 'UDP 关', item.effective.blockQuic ? '屏蔽 QUIC' : '允许 QUIC'].join(' · ')) : small('请修正匹配条件'),
					u.tools(u.btn('编辑',function(){deviceEditor(vm,item);},'sm link'),
						u.btn('上移',function(){aclChange(vm,{op:'up',index:item.index},'调整匹配顺序');},'sm ghost',{disabled:pos === 0}),
						u.btn('下移',function(){aclChange(vm,{op:'down',index:item.index},'调整匹配顺序');},'sm ghost',{disabled:pos === vm.rows.length-1}),
						u.btn('删除',function(){aclChange(vm,{op:'delete',index:item.index},'删除设备例外');},'sm danger')),
					e('details',{},e('summary',{},'查看 IPv4 / IPv6 / DNS 生效详情'),reach(item,vm),
						action('诊断该设备','diag',{device:item.id,source:'acl',family:'4'})));
			}
			return u.stack(top,
				vm.scopeSummary.invalidRowCount ? u.note('请修正无效设备记录。','warn') : null,
				u.row(heading('其余设备默认策略'),u.btn('修改默认策略',function(){deviceEditor(vm,null,true);},'sm ghost')),
				vm.scopeSummary.invalidRowCount ? null : block(
					line('默认模式', '', u.tag(defaultText(vm), eff.mode === 0 ? '' : 'ok')),
					eff.mode === 0 ? null : line('代理端口', '', eff.ports || '22,80,443,8080,8443'),
					eff.mode === 0 ? null : line('UDP / QUIC', '', (eff.udp ? 'UDP 开启' : 'UDP 关闭') + ' · ' + (eff.blockQuic ? '屏蔽 QUIC' : '允许 QUIC'))),
				heading('指定设备例外 · ' + vm.rows.length),
				vm.rows.length ? block(vm.rows.map(member)) : u.note('尚未设置例外，所有设备跟随默认策略。'),
				u.tools(action('入口概览','devices'),action('路径诊断','diag',{source:'acl'})));
		}
		var PRIORITY = V6+'_priority', NODE6 = V6+'_node', RT_NODE = RTC+'_node';
		var outLabels = {follow:'跟随未命中出口',node:'指定节点',direct:'直连',reject:'拒绝并回退 IPv4'};
		function familyEditor(kind) {
			var dual = kind === 'dual', toggleKey = dual ? V6 : RTC;
			var bindingKey = dual ? NODE6 : RT_NODE;
			var m = page.pathModel ? page.pathModel(true) : null;
			var nodes = m ? m.nodes : page.nodes ? page.nodes(true) : [];
			var choices = nodes.filter(function(n) {
				return n.shunt && !n.blocked && !n.temporary && n.identity && n.uid && n.source;
			});
			var unified = saved('ss_basic_mode','7') === '7' && onSaved('ss_basic_shunt_unified');
			var schema2 = String(u.fss().fss_data_schema) === '2', sha = win.Fss4Dualstack;
			function target(id) {
				return choices.filter(function(n){return String(n.id) === id;})[0];
			}
			function binding(n) {
				if (!n) return null;
				var blob = u.fss()['fss_node_'+n.id];
				if (schema2 && (!blob || !sha)) return null;
				return {id:String(n.id),uid:n.uid,source:n.source,identity:n.identity,blob:schema2 ? sha.sha256Hex(blob) : ''};
			}
			function token() {
				return JSON.stringify([V6,OUT,NODE6,NODE6+'_identity',PRIORITY,RTC,RTC+'_action',RT_NODE,RT_NODE+'_identity',
					RTC+'_ports',RTC+'_ipv6','ss_basic_shunt_rules','ss_basic_shunt_default_node','ss_basic_shunt_default_node_identity',
					'ss_basic_mode','ss_basic_enable','ss_basic_shunt_unified'].map(function(k){return saved(k,'');}));
			}
			var base = token(), enabled = onSaved(toggleKey), bindingId = saved(bindingKey,''), ident = saved(bindingKey+'_identity','');
			var invalid = (bindingId || ident) && (!target(bindingId) || !ident || target(bindingId).identity !== ident);
			var candidates = [[dual ? '-' : '',dual ? '请选择节点' : '跟随各族默认出口',dual]];
			if (invalid) candidates.push(['?','原节点待确认',true]);
			var refs = Object.create(null);
			choices.forEach(function(n) {refs[n.id]=binding(n);candidates.push([String(n.id),n.name,!refs[n.id]]);});
			var enable = u.select([['0','关闭'],['1','开启']],enabled ? '1' : '0',update,field(toggleKey,'启用'));
			var node = u.select(candidates,invalid ? '?' : bindingId || (dual ? '-' : ''),null,field(bindingKey,'节点'));
			var outbound = u.select([['follow',outLabels.follow],['node',outLabels.node],['direct',outLabels.direct],['reject',outLabels.reject]],
				saved(OUT,'follow'),update,field(OUT,'IPv6 出口'));
			var priority = u.select([['override','统一继承'],['fallback','仅兜底']],saved(PRIORITY,'override'),null,field(PRIORITY,'继承优先级'));
			var behavior = u.select([['reject','拦截'],['proxy','节点转发']],saved(RTC+'_action','reject'),update,field(RTC+'_action','处理方式'));
			var ports = u.select([['common','常用 STUN / TURN 端口'],['all','全部 UDP，保留 DNS、DHCP、NTP']],saved(RTC+'_ports','common'),null,field(RTC+'_ports','端口'));
			var ipv6 = u.select([['1','IPv4 与 IPv6'],['0','仅 IPv4']],saved(RTC+'_ipv6','1'),null,field(RTC+'_ipv6','地址族'));
			var targetLine = line('转发节点','',node), priorityLine = line('继承优先级','',priority);
			var options = dual ? block(line('IPv6 出口','',outbound),targetLine,priorityLine) :
				block(line('处理方式','',behavior),targetLine,line('端口','',ports),line('地址族','',ipv6));
			function update() {
				options.hidden = enable.value !== '1';
				targetLine.hidden = dual ? outbound.value !== 'node' : behavior.value !== 'proxy';
				priorityLine.hidden = outbound.value === 'follow' || saved('ss_basic_mode','7') !== '7';
			}
			function name(r,stem) {
				var id = String(r[stem+'_id'] || ''), n = target(id);
				return id === 'DIRECT' ? '直连' : id === 'REJECT' ? '拒绝' :
					n && n.identity === r[stem+'_identity'] ? n.name : '引用待修复';
			}
			function sequence(params) {
				if (!m || m.mode !== '7' || params.enabled !== '1') return [];
				var skip = params.priority === 'override' && params.outbound !== 'follow';
				var rows = m.rules.filter(function(r){return r.enabled && !(skip && r.action === 'proxy' && (!r.ipv6_mode || r.ipv6_mode === 'inherit'));});
				var lines = rows.map(function(r,i) {
					var p = m.sources.filter(function(v){return v.id === r.preset;})[0];
					return u.line((i+1)+' · '+(p && p.label || r.remark || '自定义规则'), r.ipv6_mode === 'node' ? name(r,'ipv6_node') :
						r.ipv6_mode === 'reject' ? '拒绝' : name(r,'target_node'));
				});
				return [heading('IPv6 匹配顺序'),block(lines,u.line('未命中',params.target ? target(params.target.id).name : outLabels[params.outbound]))];
			}
			var title = dual ? 'IPv6 代理' : 'WebRTC 防泄漏';
			function submit() {
				if (!canEdit()) return;
				if (token() !== base) return u.toast('配置已变化，请重新打开设置。');
				var params = {page:kind,enabled:enable.value}, details = [u.line(title,params.enabled === '1' ? '开启' : '关闭')];
				if (params.enabled === '1') {
					if (saved('ss_basic_mode','7') === '7' && !unified) return u.toast('请先在方案总览统一出口。');
					if (!targetLine.hidden && node.value && !refs[node.value]) return u.toast('请重新选择有效节点。');
					params.target = !targetLine.hidden && node.value ? refs[node.value] : '';
					if (dual) {
						params.outbound = outbound.value;
						params.priority = priorityLine.hidden ? '' : priority.value;
						details.push(u.line('IPv6 出口',params.target ? target(params.target.id).name : outLabels[params.outbound]));
						if (params.priority) details.push(u.line('继承优先级',params.priority === 'override' ? '统一继承' : '仅兜底'));
						details = details.concat(sequence(params));
					} else {
						params.action = behavior.value; params.ports = ports.value; params.ipv6 = ipv6.value;
						if (params.action === 'proxy' && !unified) return u.toast('节点转发需要已统一出口的分流模式。');
						if (params.action === 'proxy' && params.ipv6 === '1' && !onSaved(V6)) return u.toast('请先开启 IPv6 代理，或改为仅处理 IPv4。');
						details.push(u.line('处理方式',params.action === 'reject' ? '拦截' : params.target ? '固定 · '+target(params.target.id).name : '跟随各族默认出口'),
							u.line('端口',params.ports === 'common' ? '3478–3481、5349、19302–19309' : '全部 UDP，保留 DNS、DHCP、NTP'),
							u.line('地址族',params.ipv6 === '1' ? 'IPv4 与 IPv6' : '仅 IPv4'));
						if (params.action === 'proxy' && !params.target) details.push(small('遇到直连或拒绝出口时阻断转发。'));
					}
				} else {
					if (dual && onSaved(RTC) && onSaved(RTC+'_ipv6','1') && saved(RTC+'_action','reject') === 'proxy')
						return u.toast('请先将 WebRTC 调为拦截或仅处理 IPv4。');
					details.push(u.note('关闭后仍保留原设置。','warn'));
				}
				applyNetwork('family',params,title,details);
			}
			update();
			u.modal(title,u.stack(block(line(title,'',enable)),options),[u.cancel(),u.btn('预览变更',submit,'primary')]);
		}
		page.familyPage = function(kind) {
			var dual = kind === 'dual';
			var title = u.top(dual ? 'IPv6' : 'WebRTC 防泄漏','',u.btn(dual ? '修改 IPv6' : '修改 WebRTC',function(){
				if (canEdit()) familyEditor(kind);
			},'primary sm'));
			if (dual) return title;
			var enabled = onSaved(RTC), proxy = saved(RTC+'_action','reject') === 'proxy';
			var id = saved(RT_NODE,''), identity = saved(RT_NODE+'_identity','');
			var selected = (page.nodes ? page.nodes(true) : []).filter(function(n){return String(n.id) === id && identity && n.identity === identity && !n.blocked;})[0];
			return u.stack(title,block(line('保护','',enabled ? '已开启' : '已关闭'),
				enabled ? line('处理方式','',proxy ? '节点转发' : '拦截') : null,
				enabled && proxy ? line('转发节点','',!id && !identity ? '跟随各族默认出口' :
					selected ? '固定 · '+selected.name : u.tag('原节点待确认','warn')) : null,
				enabled ? line('端口','',saved(RTC+'_ports','common') === 'common' ? '3478–3481、5349、19302–19309' : '全部 UDP，保留 DNS、DHCP、NTP') : null,
				enabled ? line('地址族','',onSaved(RTC+'_ipv6','1') ? 'IPv4 与 IPv6' : '仅 IPv4') : null),
				u.tools(action('IPv6 代理','dual'),action('入口概览','devices')));
		};
		function devices() {
			ensureAcl();
			var vm = preview(), title = u.top('设备与网络','',
				u.tools(action('路径诊断','diag',{source:'devices'}),
					page.openMode ? u.btn('调整入口',page.openMode,'sm primary') : null));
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
			function editLists() {
				if (!canEdit()) return;
				var params = {}, names = ['whiteIp','whiteDomain','blackIp','blackDomain'], inputs = {};
				var info = e('div',{role:'status',class:'stack'}), issues = [];
				function locate(k,n) {
					return u.btn(titles[fields.indexOf(k)]+' · 第 '+n+' 行',function() {
						var input = inputs[k], lines = input.value.split('\n');
						var start = lines.slice(0,n-1).join('\n').length+(n>1?1:0);
						input.focus();
						if (input.setSelectionRange) input.setSelectionRange(start,start+(lines[n-1] || '').length);
					},'sm link');
				}
				function check(submit) {
					var draft = {}, summary = [], bad = false;
					params = {}; issues = [];
					fields.forEach(function(k) {draft[k]=inputs[k].value;});
					var next = lists.validateLists(draft);
					var overlap = lists.analyzeConflictsAndBroadCoverage(next,{
						mode:saved('ss_basic_mode','7'),ingressMode:saved(INGRESS,'2'),dnsPlan:saved(PLAN,'1')
					});
					fields.forEach(function(k,i) {
						var result = next.byList[k], counts = result.counts;
						result.errors.forEach(function(err) {
							bad = true;
							issues.push(u.tools(locate(k,err.lineNumber),u.tag('格式错误','warn')));
						});
						if (draft[k] === model[k]) return;
						var values = result.uniqueEntries.map(function(v) {
							if (v.canonical) return v.canonical;
							var network = v.networkKey.slice(2);
							return v.isHost ? network.split('/')[0] : network;
						});
						params[names[i]] = values;
						summary.push(u.line(titles[i],report.byList[k].counts.uniqueEntries+' → '+values.length+' 条'));
						if (values.some(function(v){return v.indexOf('.')>=0 && v.indexOf(':')>=0;})) {
							bad = true; issues.push(u.note(titles[i]+' 请改为纯 IPv6 表示。','warn'));
						}
						if (counts.duplicateEntries || counts.inlineCommentLines || counts.commentLines)
							issues.push(u.note(titles[i]+' 将去重并去除注释。'));
						if (values.length>512 || values.join('\n').length>24576) {
							bad = true; issues.push(u.note(titles[i]+' 最多 512 条、24 KB。','warn'));
						}
					});
					overlap.conflicts.concat(overlap.broadOverlaps).forEach(function(c) {
						var a = c.direct || c.broad, b = c.proxy || c.narrow;
						issues.push(u.tools(locate(a.listKey,a.lineNumber),locate(b.listKey,b.lineNumber),
							u.tag((c.direct ? '冲突 · ' : '重叠 · ')+c.precedence.winnerLabel,'warn')));
					});
					info.textContent = '';
					info.appendChild(u.stack(issues.length ? issues : u.tag('格式检查通过','ok')));
					if (!submit || bad) return;
					if (!summary.length) return u.toast('没有变更。');
					if (!canEdit() || fields.some(function(k) {return lists.decodeMaybeBase64(u.saved(k,'')) !== model[k];}))
						return u.toast('配置已变化，请重新打开名单。');
					applyNetwork('list',params,'更新黑白名单',summary.concat(issues));
				}
				var controls = fields.map(function(k,i){
					inputs[k] = e('textarea',{id:'ux-edit-'+k,'aria-label':titles[i],rows:6,value:model[k],
						spellcheck:'false',oninput:function(){info.textContent='';}});
					return u.field(titles[i],inputs[k]);
				});
				u.modal('编辑黑白名单',u.stack(u.grid(controls),info),
					[u.cancel(),u.btn('检查冲突',function(){check(false);},'ghost'),u.btn('预览变更',function(){check(true);},'primary')]);
				check(false);
			}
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
					u.tools(action('入口概览','devices'), u.btn('编辑黑白名单',editLists,'primary sm'))),
				small('设备范围 → '+conflicts.precedence.winnerLabel+' → '+(saved('ss_basic_mode','7') === '7' ? '服务规则与未命中出口' : '当前节点')+' · 域名由 '+planName(saved(PLAN,'1'))+' 解析'),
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
