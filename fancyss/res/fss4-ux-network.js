/* Network family: black/white lists, device rules, IPv6/WebRTC and DNS.
 * Canonical pages only: lists, devices, network, dns. All page edits stay in page-local formState. */
(function () {
	'use strict';
	window.Fss4UX.register(function (u) {
		var win = u.win, e = u.el, page = u.state;
		var dns = win.Fss4DnsConfig, acl = win.Fss4AclEditor, lists = win.Fss4Wblist;
		var PLAN = 'ss_basic_dns_plan', V6 = 'ss_basic_proxy_ipv6', OUT = V6 + '_outbound';
		var INGRESS = 'ss_basic_shunt_ingress_mode', RTC = 'ss_basic_block_webrtc';
		var PRIORITY = V6 + '_priority', NODE6 = V6 + '_node', RT_NODE = RTC + '_node';
		var plans = [['1', 'ChinaDNS-NG'], ['2', 'SmartDNS']];
		var tagModeLabels = {'0':'直连', '1':'GFW 黑名单', '2':'大陆白名单', '3':'游戏模式', '5':'全局代理', '7':'按规则分流'};
		var modeLabels = {'0':'直连', '1':'GFW 黑名单', '2':'大陆白名单', '3':'游戏模式', '5':'全局代理', '6':'回国模式', '7':'按规则分流'};
		var matchLabels = {'':'自动', 'mac':'仅 MAC', 'ip':'仅 IP', 'ip_mac':'IP + MAC'};
		var outLabels = {follow:'跟随未命中出口', node:'指定节点', direct:'直连', reject:'拒绝并回退 IPv4'};

		function own(o, k) { return Object.prototype.hasOwnProperty.call(o, k); }
		function join() {
			var result = Object.create(null);
			for (var i = 0; i < arguments.length; i++) {
				var o = arguments[i] || {};
				for (var k in o) if (own(o, k)) result[k] = o[k];
			}
			return result;
		}
		function copyPlain(o) {
			var r = {};
			for (var k in o) if (own(o, k)) r[k] = o[k];
			return r;
		}
		function noModule() { return u.note('组件缺失，请检查安装包。', 'warn'); }
		function saved(key, def) {
			var value = u.saved(key, def);
			return value == null || value === '' ? def : String(value);
		}
		function onSaved(key, def) { return saved(key, def || '0') === '1'; }
		function running() { return saved('ss_basic_enable', '0') === '1'; }
		function planName(v) { return v === '1' ? 'ChinaDNS-NG' : v === '2' ? 'SmartDNS' : '待核实'; }
		function label(map, key) { return own(map, key) ? map[key] : '待核对'; }
		function fieldAttrs(key, title, extra) { return join({id:'ux-' + key, 'data-ux-field':key, 'aria-label':title || key}, extra || {}); }
		function small(text) { return e('div', {class:'sub ux-net-small'}, text); }
		function block() { return e('div', {class:'ux-net-block'}, Array.prototype.slice.call(arguments)); }
		function line(title, desc, control) {
			return e('div', {class:'ux-net-line'}, e('div', {}, e('strong', {}, title), desc ? small(desc) : null), control);
		}
		function switchInput(checked, change, attrs) {
			return e('input', join({type:'checkbox', role:'switch', checked:!!checked, onchange:function (ev) { change(ev.target.checked); }}, attrs));
		}
		function switchLine(title, desc, checked, change, attrs) {
			return line(title, desc, switchInput(checked, change, attrs));
		}
		function textArea(key, title, value, onInput, rows) {
			return e('textarea', join({id:'ux-' + key, 'data-ux-field':key, 'aria-label':title, rows:rows || 7,
				spellcheck:'false', value:value, oninput:function (ev) { onInput(ev.target.value); }}, {}));
		}
		function goLink(text, route, params) { return u.btn(text, function () { u.go(route, params); }, 'link sm'); }
		function focusSoon(id) {
			win.setTimeout(function () {
				try {
					var doc = win.document, node = typeof id === 'string' ? (doc.getElementById(id) || doc.getElementById('ux-' + id)) : id;
					if (node && node.focus) { node.focus({preventScroll:true}); if (node.scrollIntoView) node.scrollIntoView({block:'nearest'}); }
					u.focus(node || id);
				} catch (ignore) {}
			}, 0);
		}
		function sameKeys(a, b) {
			var ka = Object.keys(a || {}), kb = Object.keys(b || {});
			if (ka.length !== kb.length) return false;
			for (var i = 0; i < ka.length; i++) if (!own(b, ka[i]) || a[ka[i]] !== b[ka[i]]) return false;
			return true;
		}

		// Sequential nativeAction runner: each next step starts only after the previous
		// step has completed its verified onSuccess and released the global task lock.
		function runNativeSteps(steps, onFinish) {
			var idx = 0, finished = false;
			function finish(ok) {
				if (finished) return;
				finished = true;
				onFinish(ok);
			}
			function next() {
				if (idx >= steps.length) { finish(true); return; }
				var raw = steps[idx++], spec = {}, advanced = false;
				for (var k in raw) if (own(raw, k)) spec[k] = raw[k];
				spec.stepInfo = {index: idx, total: steps.length};
				var prevOk = raw.onSuccess, prevCancel = raw.onCancel;
				spec.onSuccess = function (r) {
					if (finished || advanced) return;
					advanced = true;
					if (prevOk) prevOk(r);
					win.setTimeout(next, 0);
				};
				spec.onFailure = function (code) {
					if (prevCancel) prevCancel();
					finish(false);
				};
				spec.onCancel = function () {
					if (prevCancel) prevCancel();
					finish(false);
				};
				if (!page.nativeAction) { finish(false); return; }
				try {
					var p = page.nativeAction(spec);
					if (p && typeof p.then === 'function') p.then(function () {}, function () { finish(false); });
				} catch (err) { finish(false); }
			}
			next();
		}

		function dnsStore(target) {
			if (!dns) return null;
			var kv = {};
			dns.FIELD_KEYS.concat([V6, OUT, PRIORITY, 'ss_basic_mode', 'ss_basic_enable']).forEach(function (k) {
				var value = u.saved(k);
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
		page.dnsCheck = function (plan) {
			if (!dns || !/^[12]$/.test(plan)) {
				return {ok:false, message:'主方案读取异常，请先同步配置。'};
			}
			var result = dnsStore(String(plan)).validate();
			return {ok:result.ok, message:result.ok ? '' : '所选方案的已保存参数不可用，请先检查上游配置。'};
		};
			page.refreshDnsStatus = function () {};

		// Read-only device rule snapshot. Never writes to win.db_acl.
		var read = {state:'idle', generation:0, snapshot:null, updated:null, version:''};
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
			if (keys.some(function (k) {
				return /^(ss_acl_(ip|mac|mode|match|name|port|udp|quic))_/.test(k) &&
					!/^ss_acl_(ip|mac|mode|match|name|port|udp|quic)_[1-9]\d*$/.test(k) && !!kv[k];
			})) return null;
			parsed.saved = kv;
			parsed.signature = JSON.stringify([parsed.rows, parsed.defaults]);
			return parsed;
		}
		page.savedAclKv = function () {
			return read.state === 'ready' && read.version === version() ? join(read.snapshot.saved) : null;
		};
		function redrawNetwork() {
			if (/^(home|devices|network|diag)$/.test(u.route())) u.render();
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
				try { next = decodeAcl(data); } catch (err) { next = null; }
				if (!next) read.state = data ? 'invalid' : 'failed';
				else publish(next);
				redrawNetwork();
			}
			try {
				var xhr = new win.XMLHttpRequest();
				xhr.open('GET', '/_api/ss_acl', true);
				xhr.timeout = 12000;
				xhr.setRequestHeader('Cache-Control', 'no-cache');
				xhr.onload = function () {
					var data = null;
					if (xhr.status === 200) {
						try { data = JSON.parse(xhr.responseText); } catch (err) { data = {}; }
					}
					done(data);
				};
				xhr.onerror = xhr.ontimeout = xhr.onabort = function () { done(null); };
				xhr.send(null);
			} catch (err) { done(null); }
		}
		function publish(snapshot) {
			read.snapshot = snapshot;
			read.state = 'ready';
			read.updated = new Date().toLocaleTimeString();
		}
		page.ensureAcl = ensureAcl;
		function statusLabel() {
			return {idle:'设备规则未读取', loading:'正在读取设备规则…', failed:'设备规则读取失败', invalid:'设备规则读取失败'}[read.state] || '设备规则未读取';
		}
		function readStatus() {
			if (!acl) return noModule();
			if (read.state === 'loading' || read.state === 'idle') return u.box(small(statusLabel()));
			return u.box(u.stack(u.note(statusLabel(), 'warn'),
				u.btn('重试', function () { ensureAcl(true); u.render(); }, 'ghost')));
		}
		function aclModel(currentRows, defs) {
			var kv = join(u.db(), u.fss(), {
				ss_basic_mode:saved('ss_basic_mode', '7'), ss_basic_proxy_ipv6:saved(V6, '0'),
				ss_basic_dns_hijack:saved('ss_basic_dns_hijack', '1')
			});
			return acl.createAclEditor({kv:kv, aclRows:currentRows, aclDefaults:defs,
				clientList:win.clientList, edition:u.lite ? 'lite' : 'full'}).getViewModel();
		}
		function preview() {
			if (acl && read.state !== 'idle' && read.version !== version()) ensureAcl();
			if (!acl || read.state !== 'ready' || read.version !== version()) return null;
			var model = aclModel(read.snapshot.rows, read.snapshot.defaults);
			model.sourceSignature = read.snapshot.signature;
			return model;
		}
		page.aclPreview = preview;
		page.devicePorts = function () {
			var vm = preview();
			if (!vm || !vm.ok || vm.scopeSummary.invalidRowCount) return '协议待核实';
			var eff = vm.defaultRow.effective;
			return eff.mode === 0 ? '其余设备直连' : 'TCP · UDP ' + (eff.udp ? '开' : '关');
		};
		page.deviceSummary = function () {
			var vm = preview();
			if (!vm) return statusLabel() || '设备规则待核实';
			if (!vm.ok || vm.scopeSummary.invalidRowCount) return '设备规则待修正';
			if (!vm.rows.length) return vm.defaultRow.effective.mode === 0 ? '全部设备直连' : '按当前模式代理';
			return (vm.defaultRow.effective.mode === 0 ? '其余设备直连' : '其余设备代理') + ' · ' + vm.rows.length + ' 条单独设置';
		};

		var ACL_KEY = /^ss_acl_(default_(mode|mode_format|ports|udp|quic)|(ip|mac|mode|match|name|port|udp|quic)_[1-9][0-9]*)$/;
		function aclValues(source) {
			return Object.keys(source).sort().filter(function (k) { return ACL_KEY.test(k) && String(source[k]) !== ''; })
				.map(function (k) { return k + '=' + source[k] + '\n'; }).join('');
		}
		function hasDbAcl() {
			var db = u.db();
			for (var k in db) if (own(db, k) && /^ss_acl_/.test(k)) return true;
			return false;
		}
		function canEditNative(report) {
			if (!page.nativeAction) {
				if (report) report('当前固件缺少配置组件。');
				return false;
			}
			return true;
		}
		function aclIsCurrent(vm, report) {
			if (!canEditNative(report)) return false;
			if (!vm || read.state !== 'ready' || vm.sourceSignature !== read.snapshot.signature ||
				(hasDbAcl() && page.savedAclKv() && aclValues(page.savedAclKv()) !== aclValues(u.db())) ||
				String(vm.mainMode) !== saved('ss_basic_mode', '7')) {
				if (report) report('设备规则已变化，请重试。');
				ensureAcl(true);
				return false;
			}
			return true;
		}
		function submitNetwork(actionName, params, title, details, opts) {
			opts = opts || {};
			var isRunning = running(), labelText = opts.label || (isRunning ? '保存并生效' : '保存');
			var body = details && details.length ? u.stack(details) : null;
			page.nativeAction({action:actionName, params:params, title:title, label:labelText, confirm:false,
				details:body, onSuccess:opts.onSuccess, onCancel:opts.onCancel});
		}
		function policyText(eff) {
			if (!eff) return '待核对';
			return eff.mode === 0 ? '直连' : [label(tagModeLabels, eff.mode), eff.ports === 'all' ? '全部端口' : '端口 ' + eff.ports,
				eff.udp ? 'UDP 开' : 'UDP 关', eff.blockQuic ? '屏蔽 QUIC' : '允许 QUIC'].join(' · ');
		}
		function aclChange(vm, params, title, opts) {
			opts = opts || {};
			function report(msg) {
				if (opts.onError) opts.onError(msg);
				else { devicesError = msg; u.render(); }
			}
			if (!aclIsCurrent(vm, report)) return false;
			var before = read.snapshot, rows = before.rows.slice(), defs = join(before.defaults);
			var index = params.index, at = rows.map(function (r) { return r.index; }).indexOf(index);
			var item = at >= 0 ? vm.rows[at] : null, moved = null, row = params.row;
			if (params.op === 'default') {
				defs = join(defs, {mode:row.mode, ports:row.port, format:'2', udp:row.udp, quic:row.quic});
			} else if (params.op === 'add') {
				rows.push(join(row, {index:index, id:'acl_' + index}));
			} else if (!item) { report('设备规则已变化，请重试。'); return false; }
			else if (params.op === 'edit') rows[at] = join(row, {index:index, id:item.id});
			else if (params.op === 'delete') rows.splice(at, 1);
			else {
				var other = at + (params.op === 'up' ? -1 : 1);
				moved = rows[other];
				if (!moved) return false;
				rows[other] = join(rows[at], {index:moved.index, id:moved.id});
				rows[at] = join(moved, {index:index, id:item.id});
				index = moved.index;
			}
			var next = aclModel(rows, defs);
			var changed = next.rows && next.rows.filter(function (r) { return r.index === index; })[0];
			if (!next.ok || (changed && !changed.valid)) {
				report('请检查设备地址、策略与端口设置。');
				return false;
			}
			if (next.scopeSummary.invalidRowCount) { report('请先修正其他待核对的设备记录。'); return false; }
			var overlaps = next.rows.filter(function (r) { return r.overlaps && r.overlaps.length; });
			var boundary = (vm.rows.length === 0) !== (rows.length === 0), after = next.defaultRow.effective;
			var oldPolicy = policyText(vm.defaultRow.effective), afterPolicy = policyText(after);
			var impact = [
				item ? u.line('原规则', rowTitle(item) + ' · ' + policyText(item.effective)) : null,
				changed ? u.line('新规则', rowTitle(changed) + ' · ' + policyText(changed.effective)) : null,
				moved ? u.line('调整后顺序', next.rows.map(rowTitle).join(' → ')) : null,
				overlaps.length ? u.note('条件重叠时从上往下第一条生效。', 'warn') : null,
				row && item && item.raw.mac && !row.mac ? u.note('已解除 MAC 绑定，同一 IP 的其他设备也会命中。', 'warn') : null,
				u.line('其他设备', oldPolicy === afterPolicy ? afterPolicy : oldPolicy + ' → ' + afterPolicy),
				boundary ? u.note(rows.length ? '新增首条单独设置，其余设备按默认规则处理。' : '已移除最后一条单独设置，所有设备按默认规则处理。') : null
			];
			submitNetwork('device', params, title, impact, {onSuccess:opts.onSuccess, onCancel:opts.onCancel});
			return true;
		}
		function rowTitle(r) { return r && r.name ? r.name : '设备 ' + (r ? r.index : ''); }

		function deviceEditor(vm, item, focusMatch) {
			devicesError = '';
			var row = item, raw = row && row.raw || {}, eff = row && row.effective;
			var modeOptions = [['0', '直连（不走代理）'], ['7', '按当前模式代理', String(vm.mainMode) !== '7'],
				['1', 'GFW 黑名单'], ['5', '全局代理'], ['2', '大陆白名单'], ['3', '游戏模式']];
			var start = raw.mode || String(vm.mainMode || '7');
			if (!modeOptions.some(function (o) { return o[0] === start; })) start = '1';
			var errNode = e('div', {class:'note warn ux-net-inline-error', role:'alert', hidden:true});
			function showErr(msg) { errNode.hidden = !msg; errNode.textContent = msg || ''; }

			var mode = u.select(modeOptions, start, update, fieldAttrs('acl_mode', '代理策略'));
			var match = u.select([['ip', 'IP / CIDR'], ['mac', '仅 MAC'], ['ip_mac', 'IP + MAC']],
				raw.match || (eff && eff.match) || 'ip', update, fieldAttrs('acl_match', '匹配方式'));
			var name = u.input(raw.name, null, fieldAttrs('acl_name', '设备名称', {maxlength:64}));
			var ip = u.input(raw.ip, null, fieldAttrs('acl_ip', 'IPv4 地址', {placeholder:'192.168.50.20'}));
			var mac = u.input(raw.mac, null, fieldAttrs('acl_mac', 'MAC 地址', {placeholder:'AA:BB:CC:DD:EE:FF'}));
			var port = u.input(eff && eff.ports ? eff.ports : (raw.ports || 'all'), null,
				fieldAttrs('acl_port', '代理端口', {placeholder:'all 或逗号分隔端口'}));
			if (raw.port || raw.ports) port.value = raw.port || raw.ports;
			var udp = u.select([['0', '关闭'], ['1', '开启']], eff && eff.udp ? '1' : '0', update, fieldAttrs('acl_udp', '代理 UDP'));
			var quic = u.select([['0', '允许'], ['1', '屏蔽']], eff && !eff.blockQuic ? '0' : '1', update, fieldAttrs('acl_quic', 'QUIC'));
			var clients = acl.extractLanClients({clientList:win.clientList}) || [];
			var pick = clients.length ? u.select([['', '手动填写']].concat(clients.map(function (c, i) {
				return [String(i), (c.name || c.ip || c.mac) + ' · ' + (c.ip || c.mac)];
			})), '', function (idx) {
				if (!clients[idx]) return;
				var c = clients[idx];
				name.value = c.name || '';
				ip.value = c.ip || '';
				mac.value = c.mac || '';
				match.value = c.mac ? 'mac' : 'ip';
				update();
			}, fieldAttrs('acl_client', '在线设备')) : null;

			function update() {
				var m = mode.value;
				ip.disabled = match.value === 'mac';
				mac.disabled = match.value === 'ip';
				port.disabled = m === '0' || m === '3';
				udp.disabled = (m !== '0' && m === '3') || !vm.capabilities.udp;
				if (m === '3') { udp.value = '1'; port.value = 'all'; }
				if (!vm.capabilities.udp) udp.value = '0';
				quic.disabled = m === '0' || udp.value !== '1';
				if (quic.disabled) quic.value = m === '0' ? quic.value : '1';
				if (m === '0') { quic.disabled = true; }
			}
			update();
			var title = item ? '编辑设备' : '添加设备';
			function submit() {
				update();
				var r = {mode:mode.value, port:port.value.trim(), udp:udp.value, quic:quic.value};
				if (r.mode === '3') r.port = 'all';
				if (r.mode !== '0' && r.udp !== '1') r.quic = '1';
				if (r.port !== 'all' && (!/^[1-9]\d{0,4}(,[1-9]\d{0,4}){0,14}$/.test(r.port) ||
					r.port.split(',').some(function (p) { return +p > 65535; })))
					return showErr('端口请填 all 或最多 15 个端口（1–65535，逗号分隔）。');
				r.name = name.value.trim();
				r.ip = ip.disabled ? '' : ip.value.trim();
				r.match = match.value;
				r.mac = mac.disabled ? '' : mac.value.trim().replace(/-/g, ':').toUpperCase();
				if (!/^[\w .()一-鿿-]{0,64}$/.test(r.name)) return showErr('设备名称含有不支持的字符。');
				if (!mac.disabled && (!/^[0-9A-F][02468ACE](:[0-9A-F]{2}){5}$/.test(r.mac) || r.mac === '00:00:00:00:00:00'))
					return showErr('请输入有效的单播 MAC 地址。');
				if (!ip.disabled && (!/^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}(?:\/(?:[1-9]|[12]\d|3[0-2]))?$/.test(r.ip) ||
					r.ip.split('/')[0].split('.').some(function (s) { return +s > 255; }) || (r.match === 'ip_mac' && r.ip.indexOf('/') >= 0)))
					return showErr(r.match === 'ip_mac' ? 'IP + MAC 仅支持单个 IPv4 地址。' : '请输入有效的 IPv4 地址或网段。');
				var maxIndex = 0;
				vm.rows.forEach(function (it) { if (it.index > maxIndex) maxIndex = it.index; });
				var index = item ? item.index : maxIndex + 1;
				if (index < 1 || index > 999999999 || (!item && vm.rows.length >= 256)) return showErr('设备数量已达上限。');
				aclChange(vm, {op:item ? 'edit' : 'add', index:index, row:r}, item ? '保存设备设置' : '添加设备', {
					onError:showErr,
					onSuccess:function () { devicesError = ''; u.render(); }
				});
			}
			u.modal(title, u.stack(errNode, block(
				pick ? line('在线设备', '', pick) : null,
				line('设备名称', '', name),
				line('匹配方式', '', match),
				line('IPv4 地址', '', ip),
				line('MAC 地址', '', mac),
				line('代理策略', '', mode),
				line('代理端口', 'all 或逗号分隔端口', port),
				line('代理 UDP', '', udp),
				line('QUIC', '', quic)), u.impactLine('device', {}, {})), [u.cancel(), u.btn(item ? '保存' : '添加', submit, 'primary')]);
			if (focusMatch) match.focus();
		}

		var devicesError = '', devicesHlDevice = '', devicesHlField = '';
		function devicesDefaultsFrom(vm) {
			var def = vm.defaultRow, raw = def.raw || {}, eff = def.effective || {};
			return {def:{
				mode:raw.normalizedMode === '0' ? '0' : 'follow',
				port:raw.ports || eff.ports || 'all',
				udp:raw.udp === '1' ? '1' : '0',
				quic:raw.quic === '0' ? '0' : '1'
			}};
		}
		function defaultPortsOptions(current) {
			var opts = [['all', '全部端口'], ['22,80,443,8080,8443', '常用端口（22,80,443,8080,8443）']];
			if (current && !opts.some(function (o) { return o[0] === current; })) opts.unshift([current, '端口 ' + current]);
			return opts;
		}
		function devicesPage() {
			ensureAcl();
			var p = u.params();
			if (p.device) { devicesHlDevice = p.device; delete p.device; }
			if (p.field) { devicesHlField = p.field; delete p.field; }
			var vm = preview();
			var top = u.top('设备访问控制', '', u.tools(
				goLink('路径诊断', 'diag', {device:'default'}),
				u.btn('添加设备', function () { if (vm && vm.ok) deviceEditor(vm, null); }, 'primary sm')));
			if (!vm || !vm.ok) {
				if (!acl || !vm) return u.stack(top, acl ? readStatus() : noModule());
				return u.stack(top, u.box(u.stack(u.note('设备规则读取失败', 'warn'),
					u.btn('重试', function () { ensureAcl(true); u.render(); }, 'ghost'))));
			}
			var wantDevice = devicesHlDevice, fieldParam = devicesHlField;
			devicesHlDevice = ''; devicesHlField = '';
			if (fieldParam === 'acl_match') deviceEditor(vm, null, true);
			var fs = u.formState('devices', function () { return devicesDefaultsFrom(preview() || vm); });
			var d = fs.get(), def = d.def;
			var allowZero = def.mode === '0' || vm.rows.length > 0 || vm.defaultRow.raw.normalizedMode === '0' || vm.defaultRow.raw.mode === '0';
			var modeSelect = u.select([['follow', '按当前模式代理'], ['0', '直连（不走代理）', !allowZero]], def.mode, function (v) {
				devicesError = '';
				fs.update(function (st) { st.def.mode = v; if (v === '0') st.def.quic = '0'; });
			}, fieldAttrs('ss_acl_default_mode', '默认策略'));
			var portSelect = u.select(defaultPortsOptions(def.port), def.port, function (v) {
				devicesError = '';
				fs.update(function (st) { st.def.port = v; });
			}, fieldAttrs('ss_acl_default_ports', '代理端口'));
			portSelect.disabled = def.mode === '0';
			var defaultCard = e('div', {class:'box ux-net-card' + (wantDevice === 'default' || /^ss_acl_default_/.test(fieldParam) ? ' hl' : ''), id:'ux-devices-default'},
				e('h3', {}, '默认规则'),
				e('div', {class:'grid2'},
					u.field('默认策略', modeSelect), u.field('代理端口', portSelect)),
				switchLine('代理 UDP 流量', '开启后 UDP 流量也走代理', def.udp === '1', function (checked) {
					devicesError = '';
					fs.update(function (st) {
						st.def.udp = checked ? '1' : '0';
						if (!checked && st.def.mode !== '0') st.def.quic = '1';
					});
				}, fieldAttrs('ss_acl_default_udp', '代理 UDP 流量')),
				switchLine('屏蔽 QUIC', '开启后拦截 HTTP/3（UDP 443）流量', def.quic !== '0', function (checked) {
					devicesError = '';
					fs.update(function (st) { st.def.quic = checked ? '1' : '0'; });
				}, fieldAttrs('ss_acl_default_quic', '屏蔽 QUIC')));

			function saveDefault() {
				var base = devicesDefaultsFrom(preview() || vm).def, cur = fs.get().def;
				if (sameKeys(base, cur)) { fs.clear(); u.render(); return; }
				if (cur.mode === '0' && !(vm.rows.length > 0 || vm.defaultRow.raw.mode === '0' || vm.defaultRow.raw.normalizedMode === '0')) {
					devicesError = '添加设备后才能将默认策略设为直连。';
					u.render();
					return;
				}
				aclChange(preview() || vm, {op:'default', row:{
					mode:cur.mode, port:cur.port || 'all', udp:cur.udp,
					quic:(cur.mode === '0' || cur.udp === '1') ? cur.quic : '1'
				}}, '保存默认规则', {onSuccess:function () { fs.clear(); devicesError = ''; u.render(); }});
			}

			var members = vm.rows.map(function (item, pos) {
				var eff = item.effective || {}, raw = item.raw || {};
				var title = rowTitle(item);
				var ipText = raw.ip || eff.ip || raw.mac || '—';
				var tagText = item.valid ? label(tagModeLabels, eff.mode) : '待修正';
				var rowEl = e('div', {class:'box ux-net-acl-row' + (wantDevice && (String(item.id) === wantDevice || String(item.index) === wantDevice || raw.ip === wantDevice || title === wantDevice) ? ' hl' : ''),
					id:'ux-device-row-' + item.index, tabindex:'-1', 'data-ux-field':'ss_acl_row_' + item.index},
					e('div', {class:'ux-net-device-head'},
						e('div', {}, e('strong', {}, title), ' ', e('span', {class:'sub ux-net-ip'}, ipText), ' ', u.tag(tagText, item.valid && eff.mode !== 0 ? 'ok' : '')),
						u.tools(
							u.btn('编辑', function () { deviceEditor(vm, item); }, 'sm ghost'),
							u.btn('上移', function () { aclChange(vm, {op:'up', index:item.index}, '调整匹配顺序'); }, 'sm ghost', {disabled:pos === 0, 'aria-label':'上移 ' + title}),
							u.btn('下移', function () { aclChange(vm, {op:'down', index:item.index}, '调整匹配顺序'); }, 'sm ghost', {disabled:pos === vm.rows.length - 1, 'aria-label':'下移 ' + title}),
							u.btn('删除', function () { aclChange(vm, {op:'delete', index:item.index}, '删除设备规则'); }, 'sm danger'))),
					e('details', {class:'ux-net-details'}, e('summary', {}, '生效详情'),
						u.line('IP 地址', ipText),
						u.line('代理方式', item.valid ? policyText(eff) : '待修正'),
						u.line('DNS', saved('ss_basic_dns_hijack', '1') === '1' ? '跟随 DNS 重定向' : '不强制重定向'),
						goLink('诊断此设备', 'diag', {device:item.id})));
				return rowEl;
			});
			var errorBox = devicesError ? u.note(devicesError, 'warn') : null;
			if (wantDevice) focusSoon('devices-default');
			if (/^ss_acl_default_/.test(fieldParam)) {
				var mapField = {ss_acl_default_mode:'ux-ss_acl_default_mode', ss_acl_default_ports:'ux-ss_acl_default_ports',
					ss_acl_default_port:'ux-ss_acl_default_ports', ss_acl_default_udp:'ux-ss_acl_default_udp', ss_acl_default_quic:'ux-ss_acl_default_quic'};
				focusSoon(mapField[fieldParam] || 'ux-devices-default');
			}
			return u.stack(top,
				defaultCard,
				u.row(e('h3', {class:'ux-net-sec-title'}, '单独设置的设备 · ' + vm.rows.length), small('从上往下依次匹配')),
				vm.scopeSummary.invalidRowCount ? u.note('有设备记录待修正，请点击编辑调整。', 'warn') : null,
				vm.rows.length ? e('div', {class:'stack'}, members) : u.box(small('暂无单独设置的设备，全部按默认规则处理。')),
				errorBox,
				u.saveBar(fs, {onSave:saveDefault, impact:{action:'device'}}));
		}

		var LIST_SPECS = [
			{key:'whiteIp', param:'whiteIp', raw:'ss_wan_white_ip', title:'优先直连 IP / CIDR', group:'white'},
			{key:'whiteDomain', param:'whiteDomain', raw:'ss_wan_white_domain', title:'优先直连域名', group:'white'},
			{key:'blackIp', param:'blackIp', raw:'ss_wan_black_ip', title:'强制代理 IP / CIDR', group:'black'},
			{key:'blackDomain', param:'blackDomain', raw:'ss_wan_black_domain', title:'强制代理域名', group:'black'}
		];
		var listsError = '';
		function decodeList(rawKey) {
			return lists ? lists.decodeMaybeBase64(u.saved(rawKey, '')) : String(u.saved(rawKey, ''));
		}
		function listsDefaults() {
			var d = {};
			LIST_SPECS.forEach(function (s) { d[s.key] = decodeList(s.raw); });
			return d;
		}
		function listModelFromDraft(d) {
			var m = {};
			LIST_SPECS.forEach(function (s) { m[s.raw] = d[s.key]; });
			return m;
		}
		function analyzeLists(d) {
			if (!lists) return null;
			var report = lists.validateLists(listModelFromDraft(d));
			var overlap = lists.analyzeConflictsAndBroadCoverage(report, {
				mode:saved('ss_basic_mode', '7'), ingressMode:saved(INGRESS, '2'), dnsPlan:saved(PLAN, '1')
			});
			return {report:report, overlap:overlap};
		}
		function normalizedEntries(result) {
			return result.uniqueEntries.map(function (v) {
				if (v.canonical) return v.canonical;
				var network = v.networkKey.slice(2);
				return v.isHost ? network.split('/')[0] : network;
			});
		}
		function listStatusInfo(d) {
			var info = analyzeLists(d);
			if (!info) return {ok:false, warn:true, text:'名单组件未加载。'};
			var errors = [], warnings = [], params = {}, baseParams = {};
			var baseInfo = analyzeLists(listsDefaults());
			LIST_SPECS.forEach(function (s) {
				var res = info.report.byList[s.raw], baseRes = baseInfo.report.byList[s.raw];
				var vals = normalizedEntries(res), baseVals = normalizedEntries(baseRes);
				res.errors.forEach(function (err) {
					errors.push(s.title + ' 第 ' + err.lineNumber + ' 行' + (res.kind === 'ip' ? '地址格式无效' : '域名格式无效'));
				});
				if (vals.length > 512 || vals.join('\n').length > 24576) errors.push(s.title + ' 最多 512 条、24 KB');
				if (vals.some(function (v) { return v.indexOf('.') >= 0 && v.indexOf(':') >= 0; })) errors.push(s.title + ' 请填写标准 IPv4 或 IPv6 地址');
				if (JSON.stringify(vals) !== JSON.stringify(baseVals)) {
					params[s.param] = vals;
					baseParams[s.param] = baseVals;
				}
			});
			var wDomains = {}, duplicates = [];
			String(d.whiteDomain || '').split('\n').forEach(function (lineText) {
				var v = lineText.trim().toLowerCase();
				if (v && v.charAt(0) !== '#') wDomains[v] = true;
			});
			String(d.blackDomain || '').split('\n').forEach(function (lineText) {
				var v = lineText.trim().toLowerCase();
				if (v && wDomains[v] && duplicates.indexOf(v) < 0) duplicates.push(v);
			});
			if (duplicates.length) {
				warnings.push('存在重复域名：' + duplicates.slice(0, 4).join('、') + (duplicates.length > 4 ? ' 等' : '') + '，优先直连生效');
			} else if (info.overlap.conflicts.length) {
				warnings.push('存在 ' + info.overlap.conflicts.length + ' 处重叠规则，优先直连优先生效');
			}
			if (errors.length) return {ok:false, warn:true, text:errors[0] + (errors.length > 1 ? ' 等 ' + errors.length + ' 处需修正' : ''), params:params, errors:errors};
			if (warnings.length) return {ok:true, warn:true, text:warnings[0], params:params, errors:[]};
			return {ok:true, warn:false, text:'格式检查通过', params:params, errors:[]};
		}
		function listsPage() {
			if (!lists) return u.stack(u.top('黑白名单', ''), noModule());
			var p = u.params(), kind = p.kind || '', fieldParam = p.field || '';
			delete p.kind;
			if (fieldParam) delete p.field;
			var fs = u.formState('lists', listsDefaults);
			var d = fs.get(), status = listStatusInfo(d, false);
			if (listsError && !status.errors.length) status = {ok:false, warn:true, text:listsError, params:status.params};
			var statusNode = e('div', {class:'note ' + (status.warn ? 'warn' : 'ok') + ' ux-net-list-status', id:'ux-lists-status', role:'status'}, status.text);
			function refreshStatus() {
				var st = listStatusInfo(fs.get(), false);
				listsError = '';
				statusNode.className = 'note ' + (st.warn ? 'warn' : 'ok') + ' ux-net-list-status';
				statusNode.textContent = st.text;
				fs.touch();
			}
			function editor(spec) {
				return e('div', {class:'ux-net-list-card'},
					u.field(spec.title, textArea(spec.raw, spec.title, d[spec.key], function (val) {
						listsError = '';
						fs.get()[spec.key] = val;
						refreshStatus();
					}, 8)));
			}
			var whiteCard = e('div', {class:'box ux-net-list-card' + ((kind === 'white' || /^ss_wan_white_/.test(fieldParam)) ? ' hl' : ''), id:'ux-lists-white'},
				e('h3', {}, '优先直连'), editor(LIST_SPECS[1]), editor(LIST_SPECS[0]));
			var blackCard = e('div', {class:'box ux-net-list-card' + ((kind === 'black' || /^ss_wan_black_/.test(fieldParam)) ? ' hl' : ''), id:'ux-lists-black'},
				e('h3', {}, '强制代理'), editor(LIST_SPECS[3]), editor(LIST_SPECS[2]));
			function saveLists() {
				var cur = fs.get(), st = listStatusInfo(cur);
				if (!st.ok) { listsError = st.text; u.render(); return; }
				var keys = Object.keys(st.params);
				if (!keys.length) { listsError = ''; fs.clear(); u.render(); return; }
				var summary = LIST_SPECS.filter(function (s) { return own(st.params, s.param); }).map(function (s) {
					return u.line(s.title, st.params[s.param].length + ' 条');
				});
				listsError = '';
				submitNetwork('list', st.params, '保存黑白名单', summary, {
					onSuccess:function () { fs.clear(); listsError = ''; u.render(); }
				});
				if (u.route() === 'lists') u.render();
			}
			if (kind === 'white' || /^ss_wan_white_/.test(fieldParam)) focusSoon('ux-' + (fieldParam || 'ss_wan_white_domain'));
			else if (kind === 'black' || /^ss_wan_black_/.test(fieldParam)) focusSoon('ux-' + (fieldParam || 'ss_wan_black_domain'));
			else if (fieldParam) focusSoon('ux-' + fieldParam);
			return u.stack(
				u.top('黑白名单', ''),
				u.box(small('匹配顺序：设备规则 → 黑白名单 → 分流规则')),
				statusNode,
				e('div', {class:'grid2'}, whiteCard, blackCard),
				u.saveBar(fs, {onSave:saveLists, impact:{action:'list'}})
			);
		}

		var networkError = '', networkSaving = false;
		function familyData() {
			var m = null;
			try { if (page.pathModel) m = page.pathModel(true); } catch (err) { m = null; }
			if (!m || !m.nodes) {
				try { m = null; var list = page.nodes ? page.nodes(true) : []; m = {nodes:list, mode:saved('ss_basic_mode', '7'), rules:[]}; } catch (e2) { m = {nodes:[], mode:saved('ss_basic_mode', '7'), rules:[]}; }
			}
			var nodes = (m.nodes || []).filter(function (n) { return n && n.shunt && !n.blocked && !n.temporary && n.identity && n.uid && n.source; });
			var schema2 = String(u.fss().fss_data_schema) === '2', sha = win.Fss4Dualstack;
			function binding(n) {
				if (!n) return null;
				var blob = u.fss()['fss_node_' + n.id];
				if (schema2 && (!blob || !sha)) return null;
				return {id:String(n.id), uid:n.uid, source:n.source, identity:n.identity,
					blob:schema2 ? sha.sha256Hex(blob) : ''};
			}
			var refs = Object.create(null);
			nodes.forEach(function (n) { refs[String(n.id)] = binding(n); });
			return {m:m, choices:nodes, refs:refs, unified:saved('ss_basic_mode', '7') === '7' && onSaved('ss_basic_shunt_unified')};
		}
		function familyBindingInvalid(bindKey, fdata) {
			var id = saved(bindKey, ''), ident = saved(bindKey + '_identity', '');
			if (!id && !ident) return false;
			var hit = fdata.choices.filter(function (n) { return String(n.id) === id; })[0];
			return !hit || !ident || hit.identity !== ident || !fdata.refs[id];
		}
		function networkDefaults(fdata) {
			var out = saved(OUT, 'follow');
			if (!own(outLabels, out)) out = 'follow';
			var prio = saved(PRIORITY, 'override');
			if (prio !== 'override' && prio !== 'fallback') prio = 'override';
			var action = saved(RTC + '_action', 'reject');
			if (action !== 'reject' && action !== 'proxy') action = 'reject';
			return {
				ipv6:{
					on:onSaved(V6) ? '1' : '0', outbound:out, node:saved(NODE6, ''), priority:prio
				},
				rtc:{
					on:onSaved(RTC) ? '1' : '0', action:action, node:saved(RT_NODE, ''),
					ports:saved(RTC + '_ports', 'common') === 'all' ? 'all' : 'common',
					ipv6:saved(RTC + '_ipv6', '1') === '0' ? '0' : '1'
				}
			};
		}
		function dualPayload(v6, fdata) {
			if (v6.on !== '1') return {page:'dual', enabled:'0'};
			var target = v6.outbound === 'node' ? (fdata.refs[v6.node] || '') : '';
			return {page:'dual', enabled:'1', outbound:v6.outbound,
				priority:(saved('ss_basic_mode', '7') === '7' && v6.outbound !== 'follow') ? v6.priority : '', target:target};
		}
		function rtcPayload(rtc, fdata) {
			if (rtc.on !== '1') return {page:'rtc', enabled:'0'};
			return {page:'rtc', enabled:'1', action:rtc.action, ipv6:rtc.ipv6, ports:rtc.ports,
				target:(rtc.action === 'proxy' && rtc.node) ? (fdata.refs[rtc.node] || '') : ''};
		}
		function savedRtcNeedsIpv6() {
			return onSaved(RTC) && saved(RTC + '_action', 'reject') === 'proxy' && saved(RTC + '_ipv6', '1') === '1';
		}
		function validateNetwork(d, fdata, dualChanged, rtcChanged) {
			if (d.ipv6.on === '1') {
				if (saved('ss_basic_mode', '7') === '7' && !fdata.unified) return '请先在分流规则页完成出口设置后再开启 IPv6 代理。';
				if (d.ipv6.outbound === 'node' && (!d.ipv6.node || !fdata.refs[d.ipv6.node])) return '请重新选择有效的 IPv6 出口节点。';
			}
			if (d.rtc.on === '1' && d.rtc.action === 'proxy') {
				if (!fdata.unified) return '通过节点转发需要在分流规则页完成出口设置后使用。';
				if (d.rtc.node && !fdata.refs[d.rtc.node]) return '请重新选择有效的 WebRTC 转发节点。';
				if (d.rtc.ipv6 === '1' && d.ipv6.on !== '1') return '需要先开启 IPv6 代理，或关闭同时处理 IPv6。';
			}
			if (dualChanged && d.ipv6.on !== '1' && !rtcChanged && savedRtcNeedsIpv6())
				return 'WebRTC 正在通过节点转发 IPv6 流量，请同时调整下方 WebRTC 处理方式。';
			return '';
		}
		function dualDetailLines(v6, fdata) {
			if (v6.on !== '1') return [u.line('IPv6 代理', '关闭'), small('关闭后保留当前出口设置。')];
			var targetText = v6.outbound === 'node' ? (nodeDisplayName(v6.node, fdata) || '指定节点') : outLabels[v6.outbound];
			return [u.line('IPv6 代理', '开启'), u.line('IPv6 出口', targetText)];
		}
		function rtcDetailLines(rtc, fdata) {
			if (rtc.on !== '1') return [u.line('WebRTC 防泄漏', '关闭')];
			var lines = [u.line('WebRTC 防泄漏', '开启'), u.line('处理方式', rtc.action === 'proxy' ? '通过节点转发' : '拦截连接')];
			if (rtc.action === 'proxy') lines.push(u.line('转发节点', rtc.node ? nodeDisplayName(rtc.node, fdata) : '跟随各族默认出口'));
			lines.push(u.line('地址范围', rtc.ipv6 === '1' ? 'IPv4 与 IPv6' : '仅 IPv4'));
			return lines;
		}
		function nodeDisplayName(id, fdata) {
			var hit = fdata.choices.filter(function (n) { return String(n.id) === String(id); })[0];
			return hit ? hit.name : '';
		}
		function networkPage() {
			var p = u.params(), focus = p.focus || '', fieldParam = p.field || '';
			delete p.focus;
			if (fieldParam) delete p.field;
			var fdata = familyData();
			var fs = u.formState('network', function () { return networkDefaults(familyData()); });
			var d = fs.get(), v6 = d.ipv6, rtc = d.rtc;
			var invalid6 = familyBindingInvalid(NODE6, fdata), invalidRtcNode = familyBindingInvalid(RT_NODE, fdata);
			var focusRtc = focus === 'rtc' || /^ss_basic_block_webrtc/.test(focus) || /^ss_basic_block_webrtc/.test(fieldParam);
			var focusField = fieldParam || (focus.indexOf('ss_') === 0 ? focus : '');

			function nodeOptions(includeDefault) {
				var opts = includeDefault ? [['', '跟随各族默认出口']] : [['', '请选择节点']];
				if (includeDefault ? invalidRtcNode : invalid6) opts.push(['?', '原节点待确认']);
				fdata.choices.forEach(function (n) { opts.push([String(n.id), n.name]); });
				return opts;
			}
			function upd(fn) { networkError = ''; fs.update(fn); }
			var v6Lines = [
				switchLine('启用 IPv6 代理', '关闭后保留当前出口设置', v6.on === '1', function (checked) {
					upd(function (st) { st.ipv6.on = checked ? '1' : '0'; });
				}, fieldAttrs(V6, '启用 IPv6 代理'))
			];
			if (v6.on === '1') {
				v6Lines.push(line('IPv6 出口', '', u.select([['follow', outLabels.follow], ['node', outLabels.node], ['direct', outLabels.direct], ['reject', outLabels.reject]],
					v6.outbound, function (val) { upd(function (st) { st.ipv6.outbound = val; }); }, fieldAttrs(OUT, 'IPv6 出口'))));
				if (v6.outbound === 'node') {
					v6Lines.push(line('IPv6 出口节点', '', u.select(nodeOptions(false), v6.node, function (val) {
						upd(function (st) { st.ipv6.node = val; });
					}, fieldAttrs(NODE6, 'IPv6 出口节点'))));
				}
				if (saved('ss_basic_mode', '7') === '7') {
					v6Lines.push(line('优先级方式', '', u.select([['override', '统一继承'], ['fallback', '仅兜底']], v6.priority, function (val) {
						upd(function (st) { st.ipv6.priority = val; });
					}, fieldAttrs(PRIORITY, '优先级方式'))));
				}
			} else {
				v6Lines.push(e('div', {class:'ux-net-line'}, e('span', {class:'sub'}, '当前未开启 IPv6 代理'), null));
			}
			var v6Card = e('div', {class:'box ux-net-card' + (!focusRtc && (focus || fieldParam) ? ' hl' : ''), id:'ux-network-ipv6', tabindex:'-1'},
				e('h3', {}, 'IPv6 代理'), block(v6Lines));

			var rtcLines = [
				switchLine('开启 WebRTC 防泄漏保护', '防止浏览器泄露本机真实地址', rtc.on === '1', function (checked) {
					upd(function (st) { st.rtc.on = checked ? '1' : '0'; });
				}, fieldAttrs(RTC, '开启 WebRTC 防泄漏保护'))
			];
			if (rtc.on === '1') {
				rtcLines.push(line('处理方式', '', u.select([['reject', '拦截连接'], ['proxy', '通过节点转发']], rtc.action, function (val) {
					upd(function (st) { st.rtc.action = val; });
				}, fieldAttrs(RTC + '_action', '处理方式'))));
				if (rtc.action === 'proxy') {
					rtcLines.push(line('转发节点', '', u.select(nodeOptions(true), rtc.node, function (val) {
						upd(function (st) { st.rtc.node = val; });
					}, fieldAttrs(RT_NODE, '转发节点'))));
				}
				rtcLines.push(line('端口范围', '', u.select([['common', '常用 STUN / TURN 端口'], ['all', '全部 UDP（保留 DNS、DHCP、NTP）']], rtc.ports, function (val) {
					upd(function (st) { st.rtc.ports = val; });
				}, fieldAttrs(RTC + '_ports', '端口范围'))));
				rtcLines.push(switchLine('同时处理 IPv6', '', rtc.ipv6 === '1', function (checked) {
					upd(function (st) { st.rtc.ipv6 = checked ? '1' : '0'; });
				}, fieldAttrs(RTC + '_ipv6', '同时处理 IPv6')));
			}
			var rtcChildren = [e('h3', {}, 'WebRTC 防泄漏'), block(rtcLines)];
			if (rtc.on === '1' && rtc.ipv6 === '1' && v6.on !== '1') {
				rtcChildren.push(e('div', {class:'note warn ux-net-amber-fix', id:'ux-network-ipv6-fix'},
					e('span', {}, '需要先开启 IPv6 代理'),
					u.btn('一并开启 IPv6', function () { upd(function (st) { st.ipv6.on = '1'; }); }, 'link sm')));
			}
			var rtcCard = e('div', {class:'box ux-net-card' + (focusRtc ? ' hl' : ''), id:'ux-network-rtc', tabindex:'-1'}, rtcChildren);

			function saveNetwork() {
				if (networkSaving) return;
				var cur = fs.get(), base = networkDefaults(familyData()), fd = familyData();
				var dualChanged = JSON.stringify(dualPayload(cur.ipv6, fd)) !== JSON.stringify(dualPayload(base.ipv6, fd));
				var rtcChanged = JSON.stringify(rtcPayload(cur.rtc, fd)) !== JSON.stringify(rtcPayload(base.rtc, fd));
				if (!dualChanged && !rtcChanged) { fs.clear(); u.render(); return; }
				var err = validateNetwork(cur, fd, dualChanged, rtcChanged);
				if (err) { networkError = err; u.render(); return; }
				networkError = '';
				networkSaving = true;
				var steps = [], isRun = running();
				function make(which) {
					var payload = which === 'dual' ? dualPayload(cur.ipv6, fd) : rtcPayload(cur.rtc, fd);
					return which === 'dual' ? {key:'dual', params:payload, lines:dualDetailLines(cur.ipv6, fd), name:'IPv6 代理'} :
						{key:'rtc', params:payload, lines:rtcDetailLines(cur.rtc, fd), name:'WebRTC 防泄漏'};
				}
				if (dualChanged && rtcChanged) {
					var order = (!cur.ipv6.on || cur.ipv6.on === '0') && savedRtcNeedsIpv6() ? ['rtc', 'dual'] : ['dual', 'rtc'];
					var first = make(order[0]), second = make(order[1]);
					steps.push({action:'family', params:first.params, title:'IPv6 与防泄漏', label:isRun ? '保存并生效' : '保存',
						confirm:false, details:u.stack(u.stack(first.lines.concat(second.lines)))});
					var secondDetail = make(order[1]);
					steps.push({action:'family', params:secondDetail.params, title:secondDetail.name, label:isRun ? '保存并生效' : '保存',
						confirm:false, details:u.stack(u.stack(secondDetail.lines))});
				} else if (dualChanged) {
					var one = make('dual');
					steps.push({action:'family', params:one.params, title:one.name, label:isRun ? '保存并生效' : '保存',
						confirm:false, details:u.stack(u.stack(one.lines))});
				} else {
					var oneR = make('rtc');
					steps.push({action:'family', params:oneR.params, title:oneR.name, label:isRun ? '保存并生效' : '保存',
						confirm:false, details:u.stack(u.stack(oneR.lines))});
				}
				runNativeSteps(steps, function (ok) {
					networkSaving = false;
					if (ok) { fs.clear(); networkError = ''; }
					u.render();
				});
				u.render();
			}
			var focusTarget = focusField ? 'ux-' + focusField : (focusRtc ? 'ux-' + RTC : 'ux-' + V6);
			if (focus || fieldParam) focusSoon(focusTarget);
			return u.stack(
				u.top('IPv6 与防泄漏', ''),
				v6Card,
				rtcCard,
				networkError ? u.note(networkError, 'warn') : null,
				u.saveBar(fs, {onSave:saveNetwork, impact:function () {
					var cur = fs.get(), baseNow = networkDefaults(familyData()), fd = familyData();
					var n = (JSON.stringify(dualPayload(cur.ipv6, fd)) !== JSON.stringify(dualPayload(baseNow.ipv6, fd)) ? 1 : 0) +
						(JSON.stringify(rtcPayload(cur.rtc, fd)) !== JSON.stringify(rtcPayload(baseNow.rtc, fd)) ? 1 : 0);
					if (!n) return 'none';
					return running() ? (n > 1 ? {kind:'restart', count:n} : 'restart') : 'idle';
				}, busy:function () { return networkSaving; }, disabled:function () { return networkSaving; }})
			);
		}

		var dnsViewEngine = '', dnsAdvOpen = false, dnsError = '', dnsSaving = false;
		var smartPicker = {chn:{pick:'0', net:'udp', address:''}, gfw:{pick:'0', net:'udp', address:''}};
		var smartError = {chn:'', gfw:''};
		function dnsDraftDefaults() {
			var builders = page.dnsBuilders;
			return {
				plan:saved(PLAN, '1'),
				china:builders ? builders.chinaDraftValues() : {},
				smart:builders ? builders.smartDraftValues() : {},
				common:builders ? builders.commonDraftValues() : {}
			};
		}
		function recheckDnsTransport() {
			dnsError = '';
			try {
				if (typeof page.checkTransport === 'function') page.checkTransport('dns');
				if (win.Fss4Transport && typeof win.Fss4Transport.createRouterTransport === 'function') {
					var b = win.Fss4Transport.createRouterTransport(win.FSS4_REAL_DNS_TRANSPORT_OPTS || {});
					if (b && typeof b.probe === 'function') b.probe().then(function () { u.render(); }, function () { u.render(); });
				}
			} catch (ignore) {}
			u.render();
		}
		function plainTextInput(key, title, value, onInput, placeholder) {
			return e('input', {type:'text', id:'ux-' + key, 'data-ux-field':key, 'aria-label':title,
				autocomplete:'off', placeholder:placeholder || '', value:value,
				oninput:function (ev) { onInput(ev.target.value); },
				onchange:function (ev) { onInput(ev.target.value); }});
		}
		function smartItemText(item) {
			var address = item.kind === 'isp' ? '运营商 ' + item.slot : item.proto === 'dot' ? item.host + '@' + item.host_ip : item.addr;
			return item.proto.toUpperCase() + ' · ' + address + (item.port && item.port !== (item.proto === 'dot' ? 853 : 53) ? ' · ' + item.port : '');
		}
		function dnsPage() {
			if (!dns) return u.stack(u.top('DNS 与解析', ''), noModule());
			var builders = page.dnsBuilders, catalog = dns.buildCatalog();
			var p = u.params(), engineParam = p.engine || '', fieldParam = p.field || '', focusParam = p.focus || '';
			delete p.engine;
			if (fieldParam) delete p.field;
			if (focusParam) delete p.focus;
			var fs = u.formState('dns', dnsDraftDefaults), d = fs.get(), base = dnsDraftDefaults();
			if (engineParam === 'china') dnsViewEngine = '1';
			else if (engineParam === 'smart') dnsViewEngine = '2';
			if (dnsViewEngine !== '1' && dnsViewEngine !== '2') dnsViewEngine = d.plan === '2' ? '2' : '1';
			if (!engineParam && fieldParam) {
				if (/^(ss_basic_smrt|smartdns_)/.test(fieldParam)) dnsViewEngine = '2';
				else if (/^ss_basic_chng/.test(fieldParam)) dnsViewEngine = '1';
			}
			if (/^(ss_dnsmasq|ss_basic_dns_serverx)$/.test(fieldParam)) dnsAdvOpen = true;

			var ev = u.evidence() || {}, savedPlan = saved(PLAN, '1'), canWritePlan = !!ev.canWriteDns;
			var planCh = d.plan !== base.plan, chinaCh = !sameKeys(d.china, base.china);
			var smartCh = !sameKeys(d.smart, base.smart), commonCh = !sameKeys(d.common, base.common);
			function applyRoute(route) { return builders && builders.canApply(route); }
			function saveLabel() {
				return (planCh || (chinaCh && applyRoute('china')) || (smartCh && applyRoute('smart'))) ? '保存并生效' : '保存';
			}
			function planOnlyDirty() {
				if (!planCh) return false;
				return !chinaCh && !smartCh && !commonCh;
			}
			function editChina(k, v, full) {
				dnsError = '';
				if (full) fs.update(function (st) { st.china[k] = v; });
				else { fs.get().china[k] = v; fs.touch(); }
			}
			function chinaSwitch(k, title) {
				return switchLine(title, '', d.china[k] === '1', function (checked) { editChina(k, checked ? '1' : '0', true); }, fieldAttrs(k, title));
			}
			function chinaSlotBox(group, i) {
				var s = builders.chinaSlotSpec(d.china, group, i), children = [];
				children.push(line(s.name, '', switchInput(d.china[s.check] === '1', function (checked) {
					editChina(s.check, checked ? '1' : '0', true);
				}, fieldAttrs(s.check, s.name))));
				if (s.active) {
					children.push(line('传输', '', u.select([['udp', 'UDP'], ['tcp', 'TCP'], ['dot', 'DoT']], s.net, function (val) {
						editChina(s.type, val, true);
					}, fieldAttrs(s.type, s.name + ' 传输协议'))));
					if (s.validNet) {
						var opts = catalog[group][s.net].map(function (x) { return [x.value, x.label]; });
						var curOpt = d.china[s.option];
						if (!opts.some(function (o) { return o[0] === curOpt; }) && builders.publicAddress(s.net, curOpt)) opts.unshift([curOpt, curOpt]);
						children.push(line('上游', '', u.select(opts, curOpt, function (val) {
							editChina(s.option, val, true);
						}, fieldAttrs(s.option, s.name + ' 上游'))));
						if (curOpt === '99') {
							children.push(u.field(s.net === 'dot' ? '域名@引导 IP' : 'IP 与可选端口',
								plainTextInput(s.custom, s.name + ' 自定义地址', d.china[s.custom], function (val) { editChina(s.custom, val, false); }, '223.5.5.5')));
						}
					}
				}
				return e('div', {class:'ux-net-slot'}, children);
			}
			function chinaPanel() {
				var strategy = line('解析策略', '', u.select([['1', '国内优先'], ['2', '国外优先'], ['3', '智能判断']], d.china.ss_basic_chng, function (val) {
					editChina('ss_basic_chng', val, true);
				}, fieldAttrs('ss_basic_chng', '解析策略')));
				var chinaGrid = e('div', {class:'ux-net-slot-list'}, [1, 2, 3].map(function (i) { return chinaSlotBox('china', i); }));
				var trustGrid = e('div', {class:'ux-net-slot-list'}, [1, 2, 3].map(function (i) { return chinaSlotBox('trust', i); }));
				var lock = builders.chinaLock(), dropProxy;
				if (lock.locked) dropProxy = line('过滤代理 AAAA', '', u.tag(lock.forcedValue === '1' ? '开启' : '关闭'));
				else dropProxy = chinaSwitch('ss_basic_chng_ipv6_drop_proxy', '过滤代理 AAAA');
				return u.stack(strategy,
					small('直连上游'), chinaGrid,
					small('代理上游'), trustGrid,
					block(chinaSwitch('ss_basic_chng_ipv6_drop_direc', '过滤直连 AAAA'), dropProxy));
			}
			function updateSmartGroup(group, next) {
				if (next.length < 1 || next.length > dns.SMARTDNS_GROUP_LIMIT) {
					smartError[group] = '每组需要 1–' + dns.SMARTDNS_GROUP_LIMIT + ' 个上游。';
					u.render();
					return;
				}
				var encoded = dns.encodeSmartdnsGroup(next), check = dns.parseSmartdnsGroup(encoded, group, catalog);
				if (!check.ok || check.items.length !== next.length) {
					smartError[group] = '存在重复或无效的上游。';
					u.render();
					return;
				}
				smartError[group] = '';
				dnsError = '';
				fs.update(function (st) { st.smart['ss_basic_smrt_' + group + '_dns'] = encoded; });
			}
			function smartGroupBox(group) {
				var k = 'ss_basic_smrt_' + group + '_dns', parsed = dns.parseSmartdnsGroup(d.smart[k], group, catalog), items = parsed.items || [];
				var labelText = group === 'chn' ? '国内直连组' : '代理组';
				if (!parsed.ok || items.some(function (item) { return !item.enabled; })) {
					return e('div', {class:'box ux-net-group'}, e('h3', {}, labelText),
						u.stack(u.note('上游列表待核对', 'warn'),
							u.btn('使用推荐列表', function () { updateSmartGroup(group, dns.parseSmartdnsGroup('', group, catalog).items); }, 'ghost sm')));
				}
				var opts = catalog.smartdns[group].slice();
				if (group === 'chn') ['1', '2'].forEach(function (n) { opts.unshift(dns.normalizeSmartdnsItem({proto:'udp', kind:'isp', slot:n})); });
				var picker = smartPicker[group];
				var choices = opts.map(function (item, i) { return [String(i), smartItemText(item)]; });
				choices.push(['custom', '自定义']);
				var errText = smartError[group];
				return e('div', {class:'box ux-net-group'}, e('h3', {}, labelText),
					errText ? u.note(errText, 'warn') : null,
					e('div', {class:'ux-net-smart-items'}, items.map(function (item, i) {
						return e('div', {class:'ux-net-smart-item'}, e('span', {}, smartItemText(item)),
							u.btn('移除', function () { updateSmartGroup(group, items.filter(function (_, idx) { return idx !== i; })); },
								'sm link', {disabled:items.length <= 1, 'aria-label':'移除 ' + smartItemText(item)}));
					})),
					u.field('添加上游', u.select(choices, picker.pick, function (v) { picker.pick = v; u.render(); },
						{id:'ux-smartdns_' + group + '_selector', 'data-ux-field':'smartdns_' + group + '_selector', 'aria-label':'添加上游'})),
					picker.pick === 'custom' ? u.stack(
						line('传输', '', u.select([['udp', 'UDP'], ['tcp', 'TCP'], ['dot', 'DoT']], picker.net, function (v) { picker.net = v; u.render(); })),
						u.field(picker.net === 'dot' ? '域名@引导 IP' : 'IP 与可选端口',
							plainTextInput('smartdns_' + group + '_selector-addr', '自定义上游地址', picker.address, function (v) { picker.address = v; }))
					) : null,
					u.tools(u.btn('添加上游', function () {
						var item = opts[Number(picker.pick)];
						if (picker.pick === 'custom') {
							var addr = builders.publicAddress(picker.net, picker.address);
							if (!addr) { smartError[group] = '请输入公网 IP，DoT 需填写域名和引导 IP。'; u.render(); return; }
							item = dns.normalizeSmartdnsItem({proto:picker.net, addr:addr.ip, host:addr.host, host_ip:addr.ip, port:addr.port});
						}
						if (!item) { smartError[group] = '请选择有效的上游。'; u.render(); return; }
						updateSmartGroup(group, items.concat([item]));
					}, 'ghost sm', {disabled:items.length >= dns.SMARTDNS_GROUP_LIMIT, 'aria-label':'添加 ' + labelText + ' 上游'})));
			}
			function smartPanel() {
				return u.stack(
					line('解析策略', '', u.select([['1', '国内优先'], ['2', '国外优先'], ['3', '智能判断']], d.smart.ss_basic_smrt, function (val) {
						dnsError = '';
						fs.update(function (st) { st.smart.ss_basic_smrt = val; });
					}, fieldAttrs('ss_basic_smrt', '解析策略'))),
					u.grid(smartGroupBox('chn'), smartGroupBox('gfw')));
			}
			var viewMain = dnsViewEngine === d.plan;
			var headerBtn = !viewMain ? u.btn('返回主方案设置', function () {
					dnsViewEngine = d.plan === '2' ? '2' : '1';
					u.render();
				}, 'link sm') : (dnsViewEngine === '1' ? u.btn('查看 SmartDNS 设置', function () {
					dnsViewEngine = '2';
					u.render();
				}, 'link sm') : u.btn('查看 ChinaDNS-NG 设置', function () {
					dnsViewEngine = '1';
					u.render();
				}, 'link sm'));
			var engineCard = e('div', {class:'box ux-net-card'},
				e('div', {class:'row ux-net-engine-head'},
					e('h3', {class:'ux-net-sec-title'}, dnsViewEngine === '1' ? 'ChinaDNS-NG 上游与策略' : 'SmartDNS 上游与策略'), headerBtn),
				!viewMain ? u.note('当前修改的是未启用的方案，保存后不会切换正在使用的方案。', 'warn') : null,
				dnsViewEngine === '1' ? chinaPanel() : smartPanel());

			var segBtns = plans.map(function (item) {
				return u.btn(item[1], function () {
					dnsError = '';
					dnsViewEngine = item[0];
					fs.update(function (st) { st.plan = item[0]; });
				}, 'plain' + (d.plan === item[0] ? ' on' : ''), {'data-ux-plan':item[0], 'aria-pressed':d.plan === item[0] ? 'true' : 'false'});
			});
			var segGroup = e('div', {class:'ux-seg', id:'ux-ss_basic_dns_plan', 'data-ux-field':PLAN, tabindex:'-1', role:'group', 'aria-label':'DNS 主方案'}, segBtns);
			var statusKids = planCh ? [
					e('span', {class:'ux-net-pending'}, '待保存：' + planName(d.plan)),
					e('span', {class:'sub'}, ' · 当前方案：' + planName(savedPlan))
				] : [e('span', {class:'sub'}, '当前方案：' + planName(savedPlan))];
			statusKids.push(e('span', {class:'sub ux-net-runtime-status'}, ev.dnsPlan ? ' · 运行方案：' + planName(String(ev.dnsPlan)) : ' · 运行状态待核实'));
			var planCard = e('div', {class:'box ux-net-card'},
				e('div', {class:'row'}, e('div', {}, e('h3', {class:'ux-net-sec-title'}, 'DNS 主方案'), e('div', {class:'ux-net-plan-status'}, statusKids)), segGroup),
				!canWritePlan ? u.stack(u.note('当前连接暂不能修改 DNS', 'warn'), u.btn('重新检查', recheckDnsTransport, 'ghost sm')) : null);

			function commonSwitch(k, title) {
				return switchLine(title, '', d.common[k] === '1', function (checked) {
					dnsError = '';
					fs.update(function (st) { st.common[k] = checked ? '1' : '0'; });
				}, fieldAttrs(k, title));
			}
			var commonCard = e('div', {class:'box ux-net-card'},
				e('h3', {class:'ux-net-sec-title'}, '通用解析'),
				block(commonSwitch('ss_basic_node_ipv4_only', '节点域名仅解析 IPv4'),
					commonSwitch('ss_basic_block_resov', '屏蔽 BlockList 域名解析'),
					commonSwitch('ss_basic_dns_hijack', 'DNS 重定向'),
					commonSwitch('ss_basic_proxy_newb', 'New Bing 模式')));
			var advBody = [switchLine('替换 dnsmasq（实验特性）', '', d.common.ss_basic_dns_serverx === '1', function (checked) {
				dnsError = '';
				fs.update(function (st) { st.common.ss_basic_dns_serverx = checked ? '1' : '0'; });
			}, fieldAttrs('ss_basic_dns_serverx', '替换 dnsmasq（实验特性）'))];
			if (d.common.ss_basic_dns_serverx !== '1') {
				if (builders.initialDnsmasq().ok) {
					advBody.push(u.field('自定义 dnsmasq 配置',
						textArea('ss_dnsmasq', '自定义 dnsmasq 配置', d.common.ss_dnsmasq_text, function (val) {
							dnsError = '';
							fs.get().common.ss_dnsmasq_text = val;
							fs.touch();
						}, 4), '每行一项：缓存大小、TTL、domain-needed、bogus-priv、no-negcache 或 strict-order。'));
				} else {
					advBody.push(small('现有 dnsmasq 配置已原样保留。'));
				}
			}
			var advDetails = e('details', {class:'ux-net-adv', id:'ux-dns-advanced'},
				e('summary', {onclick:function (ev2) { if (ev2 && ev2.preventDefault) ev2.preventDefault(); dnsAdvOpen = !dnsAdvOpen; u.render(); }}, '高级：dnsmasq 设置'),
				e('div', {class:'ux-net-adv-body'}, advBody));
			advDetails.open = dnsAdvOpen;

			function dnsImpact() {
				if (!builders) return 'none';
				var cur = fs.get(), baseNow = dnsDraftDefaults();
				var planDirty = cur.plan !== baseNow.plan;
				var cDirty = !sameKeys(cur.china, baseNow.china), sDirty = !sameKeys(cur.smart, baseNow.smart);
				var cb = cDirty ? builders.buildChina(cur.china) : null, sb = sDirty ? builders.buildSmart(cur.smart) : null;
				var restarts = 0;
				if (cDirty && builders.canApply('china')) restarts++;
				if (sDirty && builders.canApply('smart')) restarts++;
				if (restarts) return running() ? (restarts > 1 ? {kind:'restart', count:restarts} : 'restart') : 'idle';
				if (planDirty) return 'dns';
				return 'none';
			}
			function saveDns() {
				if (dnsSaving || !builders) return;
				var cur = fs.get(), baseNow = dnsDraftDefaults();
				var planDirty = cur.plan !== baseNow.plan;
				var cDirty = !sameKeys(cur.china, baseNow.china), sDirty = !sameKeys(cur.smart, baseNow.smart), cmDirty = !sameKeys(cur.common, baseNow.common);
				if (!planDirty && !cDirty && !sDirty && !cmDirty) { fs.clear(); u.render(); return; }
				var evNow = u.evidence() || {};
				if (planDirty && !evNow.canWriteDns) { dnsError = '当前连接暂不能修改 DNS'; u.render(); return; }
				var cBuild = cDirty ? builders.buildChina(cur.china) : {ok:true, fields:{}, names:[], empty:true};
				var sBuild = sDirty ? builders.buildSmart(cur.smart) : {ok:true, fields:{}, names:[], empty:true};
				var mBuild = cmDirty ? builders.buildCommon(cur.common) : {ok:true, fields:{}, names:[], empty:true};
				var invalidStep = [cBuild, sBuild, mBuild].filter(function (b) { return !b.ok; })[0];
				if (invalidStep) { dnsError = invalidStep.error; u.render(); return; }
				var mNeed = cmDirty && !mBuild.empty, cNeed = cDirty && !cBuild.empty, sNeed = sDirty && !sBuild.empty;
				var targetPlan = cur.plan;
				dnsError = '';
				if (planDirty && !mNeed && !cNeed && !sNeed) return u.dnsApplyDraft(targetPlan);
				var steps = [];
				function upSpec(route, fields, applyFlag, names, title) {
					var params = {route:route, fields:fields};
					if (applyFlag) params.apply = true;
					return {action:'upstreams', params:params, title:title,
						label:applyFlag ? '保存并生效' : '保存', confirm:false,
						details:u.stack(u.stack(names.map(function (n) { return e('div', {}, n); })))};
				}
				if (mNeed) steps.push(upSpec('dns', mBuild.fields, false, mBuild.names, '保存通用解析设置'));
				if (cNeed) {
					var ca = builders.canApply('china');
					steps.push(upSpec('china', cBuild.fields, ca, cBuild.names, '保存 ChinaDNS-NG 设置'));
				}
				if (sNeed) {
					var sa = builders.canApply('smart');
					steps.push(upSpec('smart', sBuild.fields, sa, sBuild.names, '保存 SmartDNS 设置'));
				}
				dnsSaving = true;
				u.render();
				runNativeSteps(steps, function (ok) {
					dnsSaving = false;
					// Keep the plan until its own receipt updates the form baseline.
					if (ok && !planDirty) fs.clear();
					u.render();
					if (ok && planDirty) u.dnsApplyDraft(targetPlan);
				});
			}
			var focusKey = fieldParam || focusParam;
			if (focusKey === 'ss_basic_smrt_chn_dns') focusKey = 'smartdns_chn_selector';
			if (focusKey === 'ss_basic_smrt_gfw_dns') focusKey = 'smartdns_gfw_selector';
			if (focusKey) focusSoon('ux-' + focusKey);
			return u.stack(
				u.top('DNS 与解析', ''),
				planCard,
				engineCard,
				commonCard,
				advDetails,
				u.tools(goLink('测试 DNS 查询', 'diag', {tab:'dns'}), goLink('路径诊断', 'diag')),
				dnsError ? u.note(dnsError, 'warn') : null,
				u.saveBar(fs, {onSave:saveDns, saveLabel:saveLabel, impact:dnsImpact, busy:function () { return dnsSaving; },
					disabled:function () { return dnsSaving || (planOnlyDirty() && !canWritePlan); }})
			);
		}

		page.familyPage = function (kind) {
			var isRtc = kind === 'rtc';
			return u.stack(u.box(u.stack(
				e('h3', {}, isRtc ? 'WebRTC 防泄漏' : 'IPv6 代理'),
				goLink('前往 IPv6 与防泄漏', 'network', isRtc ? {focus:'rtc'} : {focus:'ipv6'}))));
		};

		u.page('lists', listsPage);
		u.page('devices', devicesPage);
		u.page('network', networkPage);
		u.page('dns', dnsPage);
	});
})();
