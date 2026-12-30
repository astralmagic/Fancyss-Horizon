/* UX-C / UX-D. Read-only snapshots plus one common, in-memory draft.
 * Normalization and DNS validation stay with the existing 4.0 models.
 * No legacy forms are mounted or serialized here. */
(function() {
	'use strict';
	window.Fss4UX.register(function(u) {
		var win = u.win, e = u.el, page = u.state;
		var dns = win.Fss4DnsConfig, acl = win.Fss4AclEditor, lists = win.Fss4Wblist;
		var PLAN = 'ss_basic_dns_plan', V6 = 'ss_basic_proxy_ipv6', OUT = V6 + '_outbound';
		var INGRESS = 'ss_basic_shunt_ingress_mode', RTC = 'ss_basic_block_webrtc';
		var PORTS = '22,80,443,8080,8443';
		var plans = [['1', 'ChinaDNS-NG'], ['2', 'SmartDNS']];
		var strategies = [['1', '国内优先'], ['2', '国外优先'], ['3', '智能判断']];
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
		function noModule() { return u.note('缺少必要组件，暂时无法核对这些设置。请检查安装包。', 'warn'); }
		function saved(key, def) {
			var value = u.saved(key, def);
			return value == null || value === '' ? def : String(value);
		}
		function get(key, def) { return u.get(key, saved(key, def)); }
		function on(key, def) { return get(key, def || '0') === '1'; }
		function binary(value) { return value ? '1' : '0'; }
		function describeSwitch(value) { return value === '1' ? '开启' : '关闭'; }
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
		function set(key, next, base, title, route, describe, scope) {
			u.set(key, next, {base:base,label:title,page:route,describe:describe,scope:scope});
		}
		function check(title, key, value, cb, disabled) {
			return u.toggle(value ? '开启' : '关闭', value, cb, field(key, title, {disabled:!!disabled}));
		}

		// Build disposable readers from the current values, never a second writable DNS store.
		function dnsStore(includeDraft, target) {
			var kv = {};
			dns.FIELD_KEYS.concat([V6, OUT, V6 + '_priority', 'ss_basic_mode', 'ss_basic_enable']).forEach(function(k) {
				var value = includeDraft ? u.get(k) : u.saved(k);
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
				return {ok:false,message:'主方案读取异常，请先重新读取配置。'};
			}
			var result = dnsStore(false, String(plan)).validate();
			return {ok:result.ok, message:result.ok ? '' : '所选方案的已保存参数不可用，请先检查上游、分组和自定义设置。'};
		};
		function dnsSet(key, next, title, route, describe, base) {
			var def = dns.FIELD_META[key];
			if (base === undefined) base = saved(key, def && def.defaultValue);
			set(key, next, base, title, route, describe, key === PLAN ? 'dns.plan' : 'dns.settings');
		}
		function selectPlan(value) {
			dnsSet(PLAN, value, 'DNS 主方案', 'dns', planName, saved(PLAN, '1'));
			rerender(u.route() === 'dns' ? PLAN : '');
		}
		function dig() { return action('测试已加载方案', 'dig', {source:u.route(),target:u.params().target || ''}); }
		function planHeader(title, target, k, current) {
			var selected = get(PLAN, '1') === target;
			var key = 'ss_basic_' + k;
			return u.stack(
				u.top(title, selected ? '草稿当前选用此方案。测试只针对已加载版本。' : '参数保留，选用后才生效。', action('返回主方案', 'dns', {field:PLAN})),
				!selected ? u.row(u.tag('未选用', 'warn'), u.btn('选用此方案', function() { selectPlan(target); }, 'ghost')) : null,
				block(line('解析策略', '', u.select(strategies, current, function(v) {
					dnsSet(key, v, title + ' 策略', target === '1' ? 'china' : 'smart', function(vv) {
						return label({'1':'国内优先','2':'国外优先','3':'智能判断'}, vv);
					}, dnsStore(false).exportBaselineKv()[key]);
					rerender(key);
				}, field(key, title + ' 解析策略'))))
			);
		}
		function revision(v) { return v == null ? '' : ' v' + v; }
		function selectionRow(item, current) {
			return line(item[1], (current === item[0] ? '草稿选用' : '参数已保留') +
				(item[0] === '1' ? ' · 三路直连、三路代理及 AAAA 过滤' : ' · 国内与境外解析组'),
				action('配置', item[0] === '1' ? 'china' : 'smart', {}, {'aria-label':'配置 ' + item[1]}));
		}
		function dnsPage() {
			if (!dns) return noModule();
			var store = dnsStore(true), data = store.getViewModel(), ev = u.evidence() || {};
			var current = get(PLAN, '1'), base = saved(PLAN, '1'), invalid = !/^[12]$/.test(base);
			var custom = data.planFields, disabled = custom.dnsmasqInactive || !!custom.dnsmasqDecodeError;
			var selected = plans.slice();
			if (invalid) selected.unshift([base, '方案待核实']);
			function option(key, title, note) {
				var v = custom[key];
				return line(title, note, check(title, key, v, function(b) {
					dnsSet(key, binary(b), title, 'dns', describeSwitch);
					rerender(key);
				}));
			}
			var masq = e('textarea', field('ss_dnsmasq','自定义 dnsmasq', {
				rows:4,readOnly:disabled,spellcheck:false,value:custom.ss_dnsmasq,
				oninput:function(evt) {
					if (disabled) return;
					var text = evt.target.value;
					u.set('ss_dnsmasq', dns.base64EncodeUtf8(text), {
						base:u.saved('ss_dnsmasq', ''),label:'自定义 dnsmasq',page:'dns',scope:'dns.settings',secret:true
					});
				}
			}));
			return u.stack(
				u.top('DNS 方案', '切换方案会保留两套参数',
					u.btn('仅保存 / 仅应用 DNS', function() { u.dnsReview(); }, 'sm link')),
				block(line('选择 DNS 主方案', current !== base ? '未保存' : '',
					u.select(selected, current, selectPlan, field(PLAN, '选择 DNS 主方案', {disabled:invalid}))),
					e('div', {class:'ux-net-status','aria-live':'polite'},
						current !== base ? '草稿 ' + planName(current) + ' · ' : '', '已保存' + revision(ev.savedRevision) + ' ' + planName(base),
						ev.dnsPlan ? ' · 已加载' + revision(ev.loadedRevision) + ' ' + planName(String(ev.dnsPlan)) : ' · 暂无加载回执')),
				invalid ? u.note('无法识别已保存的主方案，已保留原值。请核对配置。','warn') : null,
				block(plans.map(function(item) { return selectionRow(item, current); })),
				block(option('ss_basic_node_ipv4_only','节点域名仅解析 IPv4',
						'只影响节点及前置域名，不影响字面地址和业务 AAAA。仅有 IPv6 地址的节点将不可用。'),
					on('ss_basic_node_ipv4_only') !== (saved('ss_basic_node_ipv4_only','0') === '1') ?
						u.note(saved('ss_basic_enable','0') === '1' ? '更改需要完整重启，本次主方案操作会排除此项。' : '服务停用，预览不会启动服务。','warn') : null,
					option('ss_basic_block_resov','屏蔽 BlockList 域名解析'),
					option('ss_basic_dns_serverx','替换 dnsmasq（实验性）','开启时自定义内容只读，关闭后恢复。'),
					option('ss_basic_dns_hijack','DNS 重定向'),
					option('ss_basic_proxy_newb','New Bing 模式')),
				u.field('自定义 dnsmasq', masq, custom.dnsmasqDecodeError ? '原配置无法读取，已保护原值。' :
					disabled ? '替换 dnsmasq 期间暂不生效。' : '每行一项，原有顺序和注释保留。'),
				u.row(action('查看业务 IPv6', 'dual'), dig())
			);
		}


		var expanded = Object.create(null), chosen = Object.create(null);
		function showInactive(route, count) {
			return u.row(small(count), u.btn(expanded[route] ? '只看适用项' : '查看未启用选项', function() {
				expanded[route] = !expanded[route];
				u.render();
			}, 'sm link', {'aria-expanded':String(!!expanded[route])}));
		}
		function renderChina() {
			if (!dns) return noModule();
			var store = dnsStore(true), vm = store.getViewModel('china'), china = vm.china, aaaa = china.aaaa;
			var baseline = dnsStore(false).exportBaselineKv(), focus = u.params().field || '';
			var protocols = [['udp','UDP'],['tcp','TCP'],['dot','DoT']];
			function change(k, v, title, describe) {
				dnsSet(k, v, title, 'china', describe, baseline[k]);
				rerender(k);
			}
			function slotView(s) {
				var labelText = groups[s.group] + ' ' + s.slot, proto = s.protocol;
				var options = s.candidates.map(function(c) {
					return [c.value, c.isCustom ? '自定义地址' : (c.provider ? c.provider + ' · ' : '') + c.label];
				});
				if (!options.some(function(o) { return o[0] === s.selectedOpt; })) {
					options.unshift([s.selectedOpt,'保留的地址 · ' + s.selectedOpt]);
				}
				var validation = e('span', {class:'warn','aria-live':'polite'});
				function validate(text) {
					var checked = dns.validateChinaUpstreamAddress(proto, text);
					validation.textContent = checked.ok ? '' : checked.message;
				}
				if (s.isCustom && s.enabled) validate(s.customValue);
				var selected = s.candidates.filter(function(c) { return c.value === s.selectedOpt; })[0];
				var held = [];
				protocols.forEach(function(pair) {
					var k = 'ss_basic_chng_' + s.group + '_' + pair[0] + '_' + s.slot;
					['opt','usr'].forEach(function(part) {
						var key = k + '_' + part;
						if (s.enabled && pair[0] === proto && (part === 'opt' || s.isCustom)) return;
						if (!expanded.china && focus !== key) return;
						held.push(e('div', field(key,labelText + ' ' + pair[1],{class:'sub ux-net-inactive',tabindex:'-1'}),
							pair[1] + (part === 'usr' ? ' 自定义' : ' 预设') + ' · ' + (s.protocols[pair[0]][part] || '未填写') +
							' · ' + (!s.enabled ? '需启用上游' : pair[0] !== proto ? '切换协议后可用' : '选择自定义后可用')));
					});
				});
				return e('div', {class:'ux-net-slot'},
					e('div', {class:'ux-net-servers'},
						check(labelText + ' 启用', s.chkKey, s.enabled, function(b) {
							var result = store.setChinaSlotEnabled(s.group, s.slot, b);
							if (!result.ok) { u.toast(result.message); rerender(s.chkKey); return; }
							change(s.chkKey, binary(b), labelText, describeSwitch);
						}),
						u.select(protocols, proto, function(v) {
							change(s.typKey,v,labelText + ' 传输协议');
						}, field(s.typKey,labelText + ' 传输协议',{disabled:!s.enabled})),
						u.select(options, s.selectedOpt, function(v) {
							change(s.optKey,v,labelText + ' ' + proto.toUpperCase() + ' 服务器');
						}, field(s.optKey,labelText + ' 服务器',{disabled:!s.enabled}))),
					s.enabled && s.isCustom ? u.input(s.customValue, null, field(s.usrKey,labelText + ' 自定义地址',{
						placeholder:proto === 'dot' ? '域名@IP 或 tls://域名' : 'IP 或 IP:端口',
						oninput:function(evt) {
							var text = evt.target.value;
							dnsSet(s.usrKey,text,labelText + ' ' + proto.toUpperCase() + ' 自定义地址','china',null,baseline[s.usrKey]);
							validate(text);
						}
					})) : null,
					s.enabled && selected && !s.isCustom ? small([labelText, selected.isIsp ? '运营商' : selected.provider,
						selected.net === 'ipv6' ? 'IPv6' : 'IPv4', selected.addr].filter(Boolean).join(' · ')) : null,
					s.preservedIpv6 ? small('当前 IPv6 不可用，已保留原值。') : null, validation, held);
			}
			function groupBlock(k) {
				var slots = china.slots[k];
				return u.stack(heading(groups[k] + ' · ' + slots.filter(function(s) { return s.enabled; }).length + ' / 3'),
					block(slots.map(slotView)), !slots.some(function(s) { return s.enabled && s.validWhenEnabled; }) ?
						u.note('至少保留一条可用上游，当前配置不可加载。','warn') : null);
			}
			var direct = 'ss_basic_chng_ipv6_drop_direc', proxy = 'ss_basic_chng_ipv6_drop_proxy';
			return u.stack(
				planHeader('ChinaDNS-NG', '1', 'chng', china.strategy),
				showInactive('china', '每组至少保留一条可用上游。切换协议时保留其他协议的值。'),
				groupBlock('china'), groupBlock('trust'),
				heading('AAAA 过滤'),
				block(line('过滤直连 AAAA', '', check('过滤直连 AAAA', direct, aaaa.dropDirect, function(b) {
					change(direct,binary(b),'过滤直连 AAAA',describeSwitch);
				})), line('过滤代理 AAAA', aaaa.proxyLocked ? aaaa.proxyLockReason : '规则显式拒绝只影响命中的域名。',
					check('过滤代理 AAAA',proxy,aaaa.dropProxy,function(b) {
						if (!aaaa.proxyLocked) change(proxy,binary(b),'过滤代理 AAAA',describeSwitch);
					}, aaaa.proxyLocked))),
				u.row(action('业务 IPv6', 'dual'), dig()));
		}
		function renderSmart() {
			if (!dns) return noModule();
			var store = dnsStore(true), data = store.getViewModel('smart').smart;
			var baseline = dnsStore(false).exportBaselineKv();
			function groupView(k) {
				var group = data[k], name = groups[k] + ' · ' + k, key = group.storageKey;
				var options = group.candidates.map(function(c) {
					return [c.id, [c.provider,c.proto.toUpperCase(),c.addr || c.host].filter(Boolean).join(' · ')];
				});
				if (!options.some(function(o) { return o[0] === chosen[k]; })) {
					chosen[k] = group.selectedCandidateId || (options.length ? options[0][0] : '');
				}
				function commit(result) {
					if (!result.ok) { u.toast(result.message || '无法更改此组，原有设置已保留。'); return; }
					dnsSet(key,store.exportDraftKv()[key],name + ' 上游','smart',function(v) {
						return dns.parseSmartdnsGroup(v,k,store.getCatalog()).items.length + ' 个上游';
					},baseline[key]);
					rerender(group.selectorId);
				}
				return u.stack(
					u.row(heading(name),u.tag(group.count + ' / ' + group.limit, group.overLimit ? 'warn' : '')),
					group.corrupt ? u.note('无法读取该组原有参数，已保护原值。请先核对备份。','warn') : null,
					group.overLimit ? u.note('超出 16 个上游。请逐项移除多余设置，原值未截断。','warn') : null,
					block(e('div',{class:'ux-net-add'},u.select(options,chosen[k],function(v) { chosen[k] = v; },
						field(group.selectorId, name + ' 候选上游', {disabled:!!group.corrupt})),
						u.btn('添加', function() { commit(store.addSmartdnsServer(k,chosen[k])); },'ghost',{
							'aria-label':'添加' + groups[k] + '上游',disabled:!!group.corrupt || !options.length || group.count >= group.limit
						})),
						e('div',{class:'tools ux-net-chips'},group.items.map(function(item) {
							var text = item.proto.toUpperCase() + ' · ' + (item.address || item.provider) + (item.port && item.port !== 53 ? ':' + item.port : '');
							return u.btn(text + ' ×',function() {
								if (group.count <= 1 || (item.enabled && group.enabledCount <= 1)) {
									u.toast('每组至少保留一个启用的上游。'); return;
								}
								commit(store.removeSmartdnsServer(k,item.id));
							},'sm ghost',{'aria-label':'移除' + groups[k] + ' ' + text,
								title:item.provider + (item.enabled ? '' : ' · 停用'),disabled:!!group.corrupt});
						}))),
					!group.enabledCount ? u.note('至少添加一个可用上游。','warn') : null);
			}
			return u.stack(planHeader('SmartDNS','2','smrt',data.strategy), small('选择候选后点「添加」。每组保留 1–16 个上游。'),
				groupView('chn'),groupView('gfw'),u.row(dig(),action('DNS 方案','dns')));
		}


		// The ACL endpoint is separate from /_api/ss. Only a complete response can
		// publish a snapshot. Never assign win.db_acl (the legacy table's cache).
		var read = {state:'idle',generation:0,snapshot:null,updated:null,pending:null};
		var newRow = 0;
		var ROW = 'network.acl.', DEFAULTS = ROW + 'defaults';
		function version() {
			var ev = u.evidence() || {};
			return JSON.stringify([ev.savedRevision, u.fss().fss_data_schema, u.saved('ss_basic_mode')]);
		}
		function dirtyAcl() { return u.items().some(function(x) { return x.key.indexOf(ROW) === 0; }); }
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
			// Malformed row keys and partial records cannot masquerade as a valid empty list.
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
			read.pending = null;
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
				else if (read.snapshot && next.signature !== read.snapshot.signature && dirtyAcl()) {
					read.pending = next;
					read.state = 'conflict';
				} else publish(next);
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
			return ({idle:'设备范围未读取',loading:'正在读取设备范围…',failed:'设备范围读取失败',invalid:'设备范围数据不完整',conflict:'设备范围发生变化'})[read.state];
		}
		function readStatus() {
			if (!acl) return noModule();
			var loading = read.state === 'loading', conflict = read.state === 'conflict';
			return u.stack(u.note(statusLabel() + (read.updated ? ' · 上次成功 ' + read.updated : ''), loading ? '' : 'warn'),
				conflict ? u.stack(small('本地编辑已保留。请比较后决定是否舍弃这些修改并读取新范围。'),
					u.line('原有例外', String(read.snapshot.rows.length)),u.line('新快照例外',String(read.pending.rows.length)),
					u.row(u.btn('查看草稿',function() { u.review(); },'ghost'),u.btn('重新核对',function() {
						var pending = read.pending;
						u.modal('重新读取设备范围',u.stack(u.note('将舍弃本地设备范围修改，其他草稿保留。','warn'),
							read.pending.rows.map(function(r) { return u.line(r.name || '指定设备',label(modeLabels,r.mode)); })),
							[u.cancel(),u.btn('舍弃设备修改并重新读取',function() {
								if (read.pending !== pending || read.state !== 'conflict') { u.close(); return; }
								u.items().slice().forEach(function(x) { if (x.key.indexOf(ROW) === 0) u.revert(x.key); });
								publish(pending); u.close(); u.render();
							},'danger')]);
					},'ghost'))) : loading ? null : u.btn('重试', function() { ensureAcl(true); u.render(); }, 'ghost'));
		}
		function rows() {
			var list = read.snapshot.rows.map(function(r) { return u.get(ROW + r.id, r); }).filter(Boolean);
			u.items().forEach(function(x) { if (x.key.indexOf(ROW + 'new_') === 0 && x.value) list.push(x.value); });
			return list;
		}
		function defaults() { return u.get(DEFAULTS,read.snapshot.defaults); }
		function aclModel(currentRows, defs, savedOnly) {
			var value = savedOnly ? saved : get;
			var kv = join(u.db(),u.fss(),{
				ss_basic_mode:value('ss_basic_mode','7'),ss_basic_proxy_ipv6:value(V6,'0'),
				ss_basic_dns_hijack:value('ss_basic_dns_hijack','1')
			});
			return acl.createAclEditor({kv:kv,aclRows:currentRows,aclDefaults:defs,
				clientList:win.clientList,edition:u.lite ? 'lite' : 'full'}).getViewModel();
		}
		function preview(savedOnly) {
			if (acl && read.state !== 'idle' && read.version !== version()) ensureAcl();
			if (!acl || read.state !== 'ready' || read.version !== version()) return null;
			return savedOnly ? aclModel(read.snapshot.rows,read.snapshot.defaults,true) : aclModel(rows(), defaults());
		}
		page.aclPreview = preview;
		page.devicePorts = function(savedOnly) {
			var vm = preview(savedOnly);
			if (!vm || !vm.ok || vm.scopeSummary.invalidRowCount) return '协议待核实';
			var eff = vm.defaultRow.effective;
			return eff.mode === 0 ? '其余设备直连' : 'TCP · UDP ' + (eff.udp ? '开' : '关');
		};
		page.deviceSummary = function(savedOnly) {
			var vm = preview(savedOnly);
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
		function shape(r) {
			if (!r) return '无指定规则';
			return label(matchLabels,r.match) + ' · ' + label(modeLabels,r.mode) + (r.mode === '0' ? '' :
				' · TCP ' + (r.port || '跟随默认') + ' · UDP ' + describeSwitch(r.udp) + ' · ' + (r.quic === '1' ? '屏蔽' : '允许') + ' QUIC');
		}
		function describeDefault(d) {
			return (d.mode === '0' ? '绕过' : '跟随主模式') + ' · ' + (d.ports || '默认端口') +
				' · UDP ' + describeSwitch(d.udp) + ' · ' + (d.quic === '0' ? '允许' : '屏蔽') + ' QUIC';
		}
		function impact(before,after,subject,extra) {
			return u.stack(extra ? u.note(extra,'warn') : null,
				u.line('指定例外',before.rows.length + ' → ' + after.rows.length),
				subject, u.line('手机等其余设备',defaultText(before) + ' → ' + defaultText(after)),
				small('其他指定设备保持各自策略。只修改草稿，尚未改变实际流量。'));
		}
		function currentSnapshot(stamp) {
			if (read.state === 'ready' && read.snapshot.signature === stamp && read.version === version()) return true;
			u.toast('设备范围已更新，请重新核对后再编辑。');
			return false;
		}
		function draftDefaults(vm, patch) {
			var d = defaults(), next = join(d, patch), stamp = read.snapshot.signature;
			// A change of the defaults materializes the currently effective legacy profile.
			var raw = vm.defaultRow, prior = raw.raw;
			if (raw.legacyFollow && prior.normalizedMode === 'follow') {
				if (!own(patch,'ports')) next.ports = raw.effective.ports;
				if (!own(patch,'udp')) next.udp = binary(raw.effective.udp);
				if (!own(patch,'quic')) next.quic = binary(raw.effective.blockQuic);
			}
			next.mode = acl.normalizeAclDefaultRawMode(next.mode);
			next.format = '2';
			if (patch.udp === '0') next.quic = '1';
			var after = aclModel(rows(), next);
			if (!after.ok || !after.defaultRow.effective) { u.toast('请先核对默认范围。'); u.render(); return; }
			function stage() {
				if (currentSnapshot(stamp)) {
					var base = read.snapshot.defaults;
					var savedVm = aclModel(rows(),base).defaultRow;
					var same = acl.normalizeAclDefaultRawMode(base.mode) === next.mode &&
						(savedVm.effective || {}).ports === after.defaultRow.effective.ports &&
						(savedVm.effective || {}).udp === after.defaultRow.effective.udp &&
						(savedVm.effective || {}).blockQuic === after.defaultRow.effective.blockQuic;
					// A bypass can conceal changes to dormant values. Preserve them until explicit undo.
					if (same && next.mode !== '0') next = base;
					set(DEFAULTS,next,base,'其余设备范围及协议','acl',describeDefault);
				}
				u.close(); u.render();
			}
			var caution = patch.quic === '0' ? '允许 QUIC 可能改变视频和浏览器的代理路径。' :
				patch.udp === '0' && prior.quic !== '1' ? '关闭 UDP 后会同时屏蔽 QUIC。' :
				own(patch,'mode') ? '更改默认范围会影响所有未单独指定的设备。' : '';
			if (!caution) { stage(); return; }
			u.render();
			u.modal('核对其余设备',impact(vm,after,u.line('更改后',describeDefault(next)),caution),
				[u.cancel(),u.btn('加入草稿',stage,'primary')]);
		}
		function reach(row, view) {
			if (!row || !row.valid || !row.effective) return u.note(row && row.errorMessage || '请核对匹配方式、地址、模式和端口。','warn');
			var eff = row.effective;
			function hijack(action) { return action === 'dnat' ? '重定向' : action === 'return' ? '直连' : '无此规则'; }
			return u.stack(
				u.line('实际匹配',label(matchLabels,eff.match)),
				u.line('IPv4', label(modeLabels,eff.mode)),
				u.line('IPv6', !view.entry6 ? '入口关闭' : eff.ipv6Applicable ? label(modeLabels,eff.mode) : '继续后续规则或默认范围'),
				u.line('DNS', 'IPv4 ' + hijack(eff.hijackAction4) + ' · IPv6 ' + hijack(eff.hijackAction6)),
				u.line('EXT',eff.extApplicable ? '满足路由标记条件' : '不满足路由标记条件'),
				row.overlaps && row.overlaps.length ? u.note('存在重叠条件，仍按原有顺序匹配。','warn') : null);
		}


		function findRow(list,id) { return list.filter(function(r) { return r.id === id; })[0]; }
		function rowDraft(vm, original, options) {
			var stamp = read.snapshot.signature, editing = !!original;
			var row = editing ? join(original) : {
				id:'new_' + (++newRow),index:Math.max.apply(null,[0].concat(rows().map(function(r) { return r.index; }))) + 1,
				name:'',ip:'',mac:'',match:'mac',mode:String(vm.mainMode),port:PORTS,udp:'0',quic:'1',hadMatchKey:true
			};
			if (!editing && !/^[012357]$/.test(row.mode)) row.mode = '7';
			var savedRow = findRow(read.snapshot.rows,row.id) || null;
			var clients = vm.lanClients || [], activeClient = '';
			var old = findRow(vm.rows,row.id), selected = options && options.focus;
			if (options && options.toggle) row.mode = old.effective.mode ? '0' : String(vm.mainMode);
			function closeWith(next) {
				if (!currentSnapshot(stamp)) { u.close(); return; }
				set(ROW + row.id, next, savedRow, '设备例外 · ' + rowTitle(row),'acl',shape);
				u.close();
				u.render();
				u.focus(next ? 'ux-net-' + row.id : 'ux-addTr');
			}
			function assess(remove) {
				var next = join(row), clearMac = next.match === 'ip' && !!next.mac;
				if (clearMac) next.mac = '';
				if (next.match !== '') next.hadMatchKey = true;
				var list = rows().map(function(r) { return r.id === row.id ? next : r; });
				if (!editing) list.push(next);
				if (remove) list = list.filter(function(r) { return r.id !== row.id; });
				var after = aclModel(list,defaults()), checkRow = findRow(after.rows,row.id);
				return {view:after,member:checkRow,next:next,clearMac:clearMac};
			}
			function confirm(remove) {
				if (!currentSnapshot(stamp)) { u.close(); return; }
				var check = assess(remove), after = check.view;
				if (!after.ok || !remove && (!check.member || !check.member.valid)) {
					u.toast('请先修正设备匹配、策略和端口。'); return;
				}
				var edge = vm.scopeSummary.hasExceptions !== after.scopeSummary.hasExceptions;
				var warning = edge ? '首条或末条例外将改变默认范围的适用条件。' : '';
				if (remove) warning += '该设备会重新匹配其他例外或其余设备策略。';
				if (check.clearMac && !remove) warning += '选择仅 IP 后将解除此条 MAC 绑定。';
				if (!remove && row.quic === '0' && (!original || original.quic !== '0')) warning += '允许 QUIC 可能改变视频和浏览器的代理路径。';
				if (check.member && check.member.overlaps && check.member.overlaps.length) warning += '匹配条件重叠，仍按原有顺序生效。';
				u.modal(remove ? '删除设备例外' : '确认设备范围',
					impact(vm,after,u.stack(u.line(rowTitle(row),shape(original) + ' → ' + (remove ? '按剩余规则匹配' : shape(check.next))),
						remove ? null : reach(check.member,after)),warning),
					[u.cancel(), !remove && !(options && options.toggle) ? u.btn('继续编辑',function() { draw(); },'link') : null,
						u.btn(remove ? '确认删除' : '加入草稿',function() { closeWith(remove ? null : check.next); },remove ? 'danger' : 'primary')]);
			}
			function draw(focus) {
				var readback = e('div', {class:'ux-net-check','aria-live':'polite'});
				var problem = e('div', {class:'warn','aria-live':'polite'});
				var modeOptions = vm.deviceModeCandidates.map(function(c) { return [c.value, label(modeLabels,c.value),c.disabled]; });
				if (!modeOptions.some(function(x) { return x[0] === row.mode; })) modeOptions.unshift([row.mode,'请选择策略',true]);
				var matchOptions = Object.keys(matchLabels).map(function(k) { return [k,matchLabels[k]]; });
				if (!own(matchLabels,row.match)) matchOptions.unshift([row.match,'请修正匹配方式',true]);
				var locked = row.mode === '0' || row.mode === '3';
				function update() {
					var result = assess(false);
					readback.textContent = '';
					readback.appendChild(reach(result.member, result.view));
					problem.textContent = result.clearMac ? '切换到仅 IP 后必须确认解除 MAC。' : '';
				}
				function changed(k,value) { row[k] = value; draw('ss_acl_' + k); }
				function entry(k,title,placeholder,dis) {
					return u.field(title,u.input(row[k],null,field('ss_acl_' + k,title,{
						placeholder:placeholder,disabled:!!dis,oninput:function(evt) { row[k] = evt.target.value; }
					})));
				}
				u.modal(editing ? '编辑 ' + rowTitle(original) : '添加设备例外',
					u.stack(u.field('从在线设备选择',u.select([['','手动输入']].concat(clients.map(function(c,i) {
						return [String(i),c.name + ' · ' + (c.ip || c.mac)];
					})), activeClient,function(i) {
						activeClient = i;
						if (i !== '' && clients[i]) {
							var client = clients[i];
							row.name = client.name; row.ip = client.ip; row.mac = client.mac;
							row.match = client.mac ? 'mac' : 'ip';
							draw('pullLANIPList');
						}
					},field('pullLANIPList','从在线设备选择')),clients.length ? '' : '当前没有可选的局域网客户，可手动输入。'),
					u.grid(entry('name','主机别名','设备名称'),
						u.field('匹配方式',u.select(matchOptions,row.match,function(v) { changed('match',v); },field('ss_acl_match','匹配方式'))),
						entry('ip','IPv4 / CIDR',row.match === 'mac' ? '可选' : '单个 IPv4 或网段'),
						entry('mac','MAC 地址','仅 MAC 或同时匹配时必填',row.match === 'ip')),
					small(label({'':'按现有规则自动判断，不主动迁移旧格式。','mac':'换 IP 仍按 MAC 匹配，IP 可以留空。',
						'ip':'仅按 IPv4 或网段匹配，IPv6 继续后续规则。','ip_mac':'必须同时满足单个 IPv4 和 MAC，IPv6 继续后续规则。'},row.match)),
					u.grid(u.field('代理策略',u.select(modeOptions,row.mode,function(v) { changed('mode',v); },field('ss_acl_mode','代理策略'))),
						entry('port','代理端口','用逗号分隔，或填 all',locked)),
					u.row(check('UDP 代理','ss_acl_udp',row.mode === '3' || !locked && row.udp === '1',function(b) {
						if (!b) row.quic = '1'; changed('udp',binary(b));
					},locked), 'UDP 代理',
						check('屏蔽 QUIC','ss_acl_quic',row.mode !== '0' && row.quic !== '0',function(b) {
							changed('quic',binary(b));
						},row.mode === '0'), '屏蔽 QUIC'),
					locked ? small(row.mode === '0' ? '绕过时不应用端口、UDP 和 QUIC。' : '游戏模式使用全部端口并开启 UDP。') : small('关闭 UDP 会同时屏蔽 QUIC。'),
					problem,u.btn('预览匹配',update,'sm link'),readback),
					[u.cancel(),u.btn('核对范围',function() { update(); confirm(false); },'primary')]);
				if (focus) u.focus('ux-' + focus);
				update();
			}
			if (options && (options.remove || options.toggle)) confirm(!!options.remove);
			else draw(selected);
		}
		function defaultUdp(vm) {
			var eff = vm.defaultRow.effective;
			return check('其余设备 UDP 代理','ss_acl_default_udp',eff.udp,function(b) {
				draftDefaults(vm,{udp:binary(b)});
			},eff.udpLocked || eff.mode === 0);
		}
		function defaultControls(vm) {
			var d = vm.defaultRow, eff = d.effective, value = d.hasExceptions ? d.raw.normalizedMode : 'follow';
			var port = eff.ports || PORTS;
			var options = d.portCandidates.map(function(p) { return [p.value,p.label]; });
			if (!options.some(function(p) { return p[0] === port; })) options.push([port,port]);
			options.push(['custom','自定义端口…']);
			var ports = u.select(options,port,function(v) {
				if (v !== 'custom') { draftDefaults(vm,{ports:v}); return; }
				var input = u.input(port,null,{'aria-label':'自定义端口'});
				var msg = e('span',{class:'warn','aria-live':'polite'});
				u.render();
				u.modal('自定义代理端口',u.stack(input,small('端口范围 1–65535，用逗号分隔，全部端口填 all。'),msg),
					[u.cancel(),u.btn('加入草稿',function() {
						if (!win.Fss4Acl || !win.Fss4Acl.validPortSpec(input.value)) { msg.textContent = '端口格式无效。'; return; }
						draftDefaults(vm,{ports:input.value});
					},'primary')]);
			},field('ss_acl_default_port','代理端口',{disabled:eff.portForced || eff.mode === 0}));
			return block(line('访问控制模式',d.hasExceptions ? '适用于未单独指定的设备' : '无例外时跟随主模式，保留原偏好。',
				u.select([['follow','跟随当前方案'],['0','绕过代理']],value,function(v) { draftDefaults(vm,{mode:v}); },
					field('ss_acl_default_mode','其余设备访问控制模式',{disabled:!d.hasExceptions}))),
				line('UDP 代理',eff.mode === 0 ? '绕过时端口和协议设置暂不生效。' : '', defaultUdp(vm)),
				line('屏蔽 QUIC','',check('屏蔽 QUIC','ss_acl_default_quic',eff.blockQuic,function(b) {
					draftDefaults(vm,{quic:binary(b)});
				},eff.quicLocked || eff.mode === 0)),
				line('代理端口','',ports));
		}
		function aclPage() {
			ensureAcl();
			var vm = preview(), focus = u.params().field;
			function add() { rowDraft(vm,null,{focus:focus}); }
			var top = u.top('访问控制','设备例外优先，未列出的设备使用默认规则。',
				u.btn('添加例外',add,'primary',field('addTr','添加例外',{disabled:!vm || !vm.ok})));
			if (!vm || !vm.ok) return u.stack(top,vm ? noModule() : readStatus());
			function member(item) {
				var raw = findRow(rows(),item.id), name = rowTitle(item);
				return e('div',{class:'ux-net-device'},
					e('div',{},e('strong',{},name),small(label(matchLabels,item.matchMode))),
					item.valid ? u.tag(label(modeLabels,item.effective.mode)) : u.tag('待修正','warn'),
					item.valid ? small(item.effective.mode === 0 ? '直连' : [item.effective.ports,
						item.effective.udp ? 'UDP 开' : 'UDP 关',item.effective.blockQuic ? '屏蔽 QUIC' : '允许 QUIC'].join(' · ')) : small('请修正匹配与范围'),
					e('div',{class:'tools'},
						u.btn('编辑',function() { rowDraft(vm,raw,{focus:focus}); },'sm ghost',{id:'ux-net-' + item.id,'aria-label':'编辑 ' + name}),
						u.btn('删除',function() { rowDraft(vm,raw,{remove:true}); },'sm danger',{'aria-label':'删除 ' + name,'data-ux-field':'delTr'})),
					e('details',{},e('summary',{},'预览 IPv4、IPv6 与 DNS'),reach(item,vm),
						action('诊断该设备','diag',{device:item.id,source:'acl',family:'4'})));
			}
			var seek = focus === 'pullLANIPList' || /^ss_acl_(ip|mac|name|match|mode|port|udp|quic)$/.test(focus);
			return u.stack(top,
				seek ? u.row('先选择要修改的设备，或新增例外。',u.btn('从在线设备选择',add,'sm link',{'data-ux-field':focus,'aria-label':'从在线设备选择'})) : null,
				vm.scopeSummary.invalidRowCount ? u.note('存在待修记录，请先核对，不能按空范围处理。','warn') :
					u.note('按列表顺序匹配。首次增加与删除最后一条例外时请核对其余设备。'),
				heading('其余设备'),vm.scopeSummary.invalidRowCount ? null : defaultControls(vm),
				u.row(heading('指定设备例外 · ' + vm.rows.length),u.btn('重新读取',function() { ensureAcl(true); u.render(); },'sm link')),
				vm.rows.length ? block(vm.rows.map(member)) : small('尚未设置例外。所有设备跟随当前主模式。'),
				u.row(action('检查流量入口','devices'),action('检查访问路径','diag',{source:'acl'})));
		}


		function devices() {
			ensureAcl();
			var vm = preview(), title = u.top('设备与网络','先确认哪些请求进入分流，再判断服务规则。',
				action('检查访问路径','diag',{source:'devices'}));
			if (!vm || !vm.ok) return u.stack(title,vm ? noModule() : readStatus());
			var eff = vm.defaultRow.effective, entry = get(INGRESS,'2'), mode = get('ss_basic_mode','7');
			var chosenDevice = findRow(vm.rows,page.selectedDevice);
			if (!chosenDevice && vm.rows.length === 1) chosenDevice = vm.rows[0];
			var raw = chosenDevice && findRow(rows(),chosenDevice.id);
			var device = chosenDevice && chosenDevice.valid ? line(rowTitle(chosenDevice),
				label(modeLabels,chosenDevice.effective.mode) + ' · ' + label(matchLabels,chosenDevice.matchMode) + ' · TCP ' + chosenDevice.effective.ports,
				u.toggle(chosenDevice.effective.mode ? '已纳入' : '绕过',!!chosenDevice.effective.mode,function() {
					u.render();
					if (String(chosenDevice.effective.mode) !== '0' && String(chosenDevice.effective.mode) !== mode) rowDraft(vm,raw);
					else rowDraft(vm,raw,{toggle:true});
				},{'aria-label':'纳入方案 ' + rowTitle(chosenDevice),id:'ux-net-' + chosenDevice.id})) : null;
			function flip(key, title, route) {
				return check(title,key,on(key),function(b) {
					set(key,binary(b),saved(key,'0'),title,route,describeSwitch); rerender(key);
				});
			}
			var connected = mode === '7';
			var summary = vm.scopeSummary.invalidRowCount ? u.note('有设备匹配条件待修正，请先检查访问控制。','warn') :
				line('其余设备 · ' + defaultText(vm),
					eff.mode === 0 ? '默认绕过，端口和协议选项保留。' :
						'TCP ' + eff.ports + ' · UDP ' + (eff.udp ? '开启' : '关闭') + ' · ' + (eff.blockQuic ? '屏蔽' : '允许') + ' QUIC',
					eff.mode === 0 ? action('访问控制','acl') : defaultUdp(vm));
			var out = get(OUT,'follow');
			var outOptions = [['follow','继承'],['reject','拒绝并回退'],['node','指定出口…']];
			if (out === 'direct') outOptions.push(['direct','直连（原设置）']);
			return u.stack(title,
				block(line('流量入口', (dirtyAcl() || u.items().some(function(i) { return i.key === INGRESS; }) ? '草稿预览' : '已保存配置') +
					' · ' + (connected ? entry === '2' ? '大陆地址通常直连。' : '仍受设备、端口和名单范围限制。' : '单节点模式下保留入口设置。'),
					u.select([['2','大陆白名单'],['5','全量引流']],entry,function(v) {
						set(INGRESS,v,saved(INGRESS,'2'),'流量入口','devices',function(x) { return x === '2' ? '大陆白名单' : '全量引流'; });
						rerender(INGRESS);
					},field(INGRESS,'流量入口',{disabled:!connected})))),
				block(summary,
					line('指定设备例外 · ' + vm.rows.length, vm.rows.length > 1 ? '先选设备，再调整范围。' : '按保存顺序匹配。',
						vm.rows.length > 1 ? u.select([['','选择设备']].concat(vm.rows.map(function(r) { return [r.id,rowTitle(r)]; })),
							chosenDevice ? chosenDevice.id : '',function(v) { page.selectedDevice = v; rerender('device'); },
							{id:'ux-device','aria-label':'选择指定设备'}) : action('管理例外','acl')),
					device),
				block(line('IPv6 代理','显式指定的分支保留独立策略。',flip(V6,'IPv6 代理','dual')),
					on(V6) ? line('全局 IPv6 策略','指定出口需要确认节点及用途。',u.select(outOptions,out,function(v) {
						if (v === 'node') { u.go('dual',{field:OUT}); return; }
						set(OUT,v,saved(OUT,'follow'),'全局 IPv6 策略','dual',function(x) {
							return label({follow:'继承',reject:'拒绝并回退',node:'指定出口',direct:'直连'},x);
						}); rerender(OUT);
					},field(OUT,'全局 IPv6 策略'))) : null,
					line('WebRTC 防泄漏','开启可能影响通话，具体范围见详情。',flip(RTC,'WebRTC 防泄漏','rtc'))),
				e('div',{class:'tools'},action('访问控制','acl'),action('优先直连与强制代理','wan'),action('DNS · ' + planName(get(PLAN,'1')),'dns'),
					action('IPv6 详情','dual'),action('WebRTC 详情','rtc')));
		}

		function wan() {
			if (!lists) return noModule();
			var fields = ['ss_wan_white_ip','ss_wan_white_domain','ss_wan_black_ip','ss_wan_black_domain'];
			var titles = ['优先直连 IP / CIDR','优先直连域名','强制代理 IP / CIDR','强制代理域名'];
			var controls = {}, stats = {}, model = {}, problems = e('div',{class:'stack','aria-live':'polite'});
			function locate(k,n) {
				var t = controls[k];
				var offset = t.value.split('\n').slice(0,n - 1).join('\n').length + (n > 1 ? 1 : 0);
				var end = t.value.indexOf('\n',offset);
				t.focus(); t.setSelectionRange(offset,end === -1 ? t.value.length : end);
			}
			function validate() {
				var report = lists.validateLists(model);
				var conflicts = lists.analyzeConflictsAndBroadCoverage(report,{
					mode:get('ss_basic_mode','7'), ingressMode:get(INGRESS,'2'), dnsPlan:get(PLAN,'1')
				});
				problems.textContent = '';
				function problem(k,n,text) {
					problems.appendChild(u.btn(titles[fields.indexOf(k)] + ' · 第 ' + n + ' 行 · ' + text,
						function() { locate(k,n); },'sm link'));
				}
				fields.forEach(function(k) {
					var result = report.byList[k], counts = result.counts;
					stats[k].textContent = '有效 ' + counts.uniqueEntries + ' · 重复 ' + counts.duplicateEntries + ' · 非法 ' + counts.invalidEntries;
					result.errors.forEach(function(err) {
						problem(k,err.lineNumber,result.kind === 'ip' ? '地址或前缀无效' : '请核对域名格式');
					});
					result.duplicates.forEach(function(r) { problem(k,r.lineNumber,'与第 ' + r.firstLineNumber + ' 行重复'); });
				});
				conflicts.conflicts.forEach(function(c) {
					problem(c.direct.listKey,c.direct.lineNumber,'与强制代理第 ' + c.proxy.lineNumber + ' 行冲突，' + c.precedence.winnerLabel);
				});
				if (conflicts.broadCount) problems.appendChild(u.note('存在 ' + conflicts.broadCount + ' 处范围重叠，请核对优先级。','warn'));
			}
			function editor(k,i) {
				var base = lists.decodeMaybeBase64(u.saved(k,''));
				model[k] = u.get(k,base);
				stats[k] = small('');
				controls[k] = e('textarea',field(k,titles[i],{
					rows:5,value:model[k],spellcheck:false,onfocus:function() { page.wanFocus = k; },
					oninput:function(evt) {
						model[k] = evt.target.value;
						set(k,model[k],base,titles[i],'wan',function(text) { return text ? text.split('\n').length + ' 行' : '空'; });
						validate();
					}
				}));
				return u.stack(u.field(i % 2 ? '域名' : 'IP / CIDR',controls[k]),stats[k]);
			}
			var editors = fields.map(editor);
			validate();
			return u.stack(u.top('黑白名单','保留原行和 # 注释。IPv4 前缀 1–32，IPv6 前缀 1–128。',action('检查入口','devices')),
				heading('优先直连（原白名单）'),u.grid(editors[0],editors[1]),
				heading('强制代理（原黑名单）'),u.grid(editors[2],editors[3]),problems,
				u.row(small('点击错误可定位原行。检查路径不修改名单。'),
					u.btn('诊断所选行',function() {
						var k = page.wanFocus, t = controls[k];
						page.wanTarget = t ? t.value.split('\n')[t.value.slice(0,t.selectionStart).split('\n').length - 1].split('#')[0].trim() : '';
						u.go('diag',{source:'wan'});
					},'sm link')));
		}

		u.page('dns',dnsPage);
		u.page('china',renderChina);
		u.page('smart',renderSmart);
		u.page('devices',devices);
		u.page('acl',aclPage);
		u.page('wan',wan);
	});
})();
