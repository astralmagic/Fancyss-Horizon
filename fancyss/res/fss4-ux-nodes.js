(function () {
	'use strict';

	// One projection serves the library, pickers, editor and speed page. A locator
	// is never sufficient to reattach an edit after a subscription refresh.
	window.Fss4UX.register(function (u) {
		var win = u.win, lib = win.Fss4Nodes, editor = win.Fss4NodeEditor;
		var sub = win.Fss4Subscribe, imp = win.Fss4Imports, edition = u.lite ? 'lite' : 'full';
		var el = u.el, btn = u.btn, stack = u.stack, row = u.row, box = u.box, tag = u.tag;
		var filters = {text: '', source: '', kind: 'all', view: '', sort: false, scroll:0, collapsed: Object.create(null)};
		var privacy = {hideName: false, hideServer: false}, serial = 0, selected = '';
		var vault = Object.create(null), editorState, profileState, importState, fileGeneration = 0;
		var cache = null, cacheKey = '', profileRead = {version: 0, status: '', kv: null};
		var profiles = [], speedSelection = '', nodeSnapshot, usageSnapshot, drag;
		var fieldList = editor.TABLE_ONLY_FIELDS.concat(editor.SYNONYM_FIELDS);

		function text(s) { return s == null ? '' : String(s); }
		function own(obj, k) { return Object.prototype.hasOwnProperty.call(obj, k); }
		function tools() { return el('div', {class: 'tools'}, Array.prototype.slice.call(arguments)); }
		function quiet(t) { return el('span', {class: 'sub'}, t); }
		function bold(t) { return el('strong', {}, t); }
		function wired(key) { return {'data-ux-field': key, id: 'ux-' + key}; }
		function flag(key, def) { return String(u.get(key, u.saved(key, def))) === '1'; }
		function hideServer() { return privacy.hideServer || flag('ss_basic_noserver', '0'); }
		function name(n) {
			if (privacy.hideName) return n.pending && !n.identityMissing && n.uid === n.locator ? '待确认节点' : '节点 ' + n.locator;
			return n.name + (n.hasDuplicateName ? ' · ' + origin(n) + ' ' + n.locator : '');
		}
		function host(n) { return hideServer() ? '' : n.server; }
		function kv() { return Object.assign({}, u.db(), u.fss()); }
		function active(k) { return u.items().filter(function (a) { return a.key === k; })[0]; }
		function subscription(n) { return n.source !== 'local' && n.source !== 'manual'; }
		function origin(n) { return subscription(n) ? '订阅节点' : '本地节点'; }
		function code(n) { return JSON.stringify([n.sessionUid || n.uid, n.source, n.identity]); }
		function same(a, b) {
			return !!a && !!b && code(a) === code(b) && a.locator === b.locator &&
				JSON.stringify(a._doc) === JSON.stringify(b._doc);
		}
		function conflict() { u.toast('节点身份或配置已变化，请重新选择。'); }
		function sessionKey(n) { return 'node.' + n.key; }
		function valid(n) { return n && n.identityState === 'valid' && !n.orphan; }
		function privateEntry(item) { return item && item.value && vault[item.value.token]; }
		u.state.purgeNodeDrafts = function () {
			var live = Object.create(null);
			u.items().forEach(function (i) {
				if (i.value && typeof i.value.token === 'string') live[i.value.token] = true;
			});
			Object.keys(vault).forEach(function (k) { if (!live[k]) delete vault[k]; });
			if (editorState && editorState.node && editorState.node.pending && !active(sessionKey(editorState.node))) editorState = null;
			if (profileState && profileState.original && profileState.original.pending && !active('profile.' + profileState.original.id)) profileState = null;
		};
		u.state.onNodePageLeave = function (from, to) {
			if (from === to) return;
			if (from === 'config') editorState = null;
			if (from === 'prefs' && active('ss_basic_node_cards')) filters.view = '';
			if (from === 'profiles') { profileState = null; profileRead.version++; profileRead.status = ''; profileRead.kv = null; profiles = []; }
			if (from === 'imports') { fileGeneration++; importState = null; }
			if (from === 'speed') speedSelection = '';
			if (from === 'rules') u.state.pendingNodeRole = null;
		};

		function savedNodes() {
			var raw = kv(), key = JSON.stringify(raw);
			if (key !== cacheKey) {
				var before = Object.create(null);
				(cache || []).forEach(function (n) {before[n.uid] = n;});
				cache = lib.parseLibraryNodes(raw, {edition: edition, anytlsUdp: raw.ss_basic_anytls_udp}).nodes;
				cache.forEach(function (n) {
					var old = before[n.uid];
					// Legacy locators are not identities. Scope anonymous projections to the
					// observed payload and retire them as soon as that payload changes.
					if (n.uidFallback) {
						n.sessionUid = old && old.uidFallback && old.source === n.source &&
							JSON.stringify(n._doc) === JSON.stringify(old._doc) ? old.sessionUid : 'anonymous-' + (++serial);
					}
					n.key = old && code(n) === code(old) ? old.key : 'record-' + (++serial);
				});
				cacheKey = key;
			}
			return cache;
		}
		function projection(saved) {
			if (nodeSnapshot && !saved) return nodeSnapshot;
			var base = savedNodes(), stale = [], list = base.slice();
			if (saved) return {list: list, stale: []};
			u.items().forEach(function (item) {
				if (item.scope !== 'node.preview') return;
				var p = privateEntry(item);
				if (!p) return;
				if (!p.original) { list.push(p.node); return; }
				var idx = list.indexOf(find(list, p.original.uid));
				if (!same(list[idx], p.original)) { stale.push(item); return; }
				if (p.node) list[idx] = p.node;
				else list.splice(idx, 1);
			});
			var group = active('nodes.remove'), bulk = privateEntry(group);
			if (bulk) {
				var candidates = list.filter(function (n) {return !bulk.subscribed || subscription(n);});
				var unchanged = candidates.length === bulk.targets.length && candidates.every(function (n,i) {
					return same(n,bulk.targets[i]);
				});
				if (unchanged) list = list.filter(function (n) {return bulk.subscribed && !subscription(n);});
				else stale.push(group);
			}
			var order = active('nodes.order');
			if (order && Array.isArray(order.value)) {
				var positions = Object.create(null);
				order.value.forEach(function (id, i) { positions[id] = i; });
				list.sort(function (a, b) {
					return (own(positions, a.key) ? positions[a.key] : Infinity) -
						(own(positions, b.key) ? positions[b.key] : Infinity);
				});
			}
			return {list: list, stale: stale};
		}
		function find(list, uid) { return list.filter(function (n) { return n.uid === uid; })[0]; }
		function current(n) {
			var fresh = find(projection(false).list, n.uid);
			if (same(fresh, n)) return true;
			conflict();
			return false;
		}
		u.state.nodes = function (saved) {
			return projection(!!saved).list.map(function (n) {
				var healthy = valid(n), badge = n.l3Badge;
				var l3 = badge && badge.isL3 ? {
					isL3: true, l3Proto: badge.l3Proto, v6Ready: badge.v6Ready === true,
					requiresUdpFront: badge.requiresUdpFront, masqueAlpn: badge.requiresUdpFront === false ? 'h2' : 'h3'
				} : null;
				return {
					id: text(n.locator), uid: n.sessionUid || n.uid, identity: n.identity || '', source: n.source,
					name: name(n), server: host(n), type: n.typeStr, blocked: !healthy, single: healthy,
					shunt: healthy && n.capabilities.shunt, front: healthy && n.capabilities.front,
					dialerId: text(n.dialerProxyRaw), dialerIdentity: text(n.dialerProxyIdentity),
					l3Meta: l3, temporary: !!n.uidFallback || !!n.pending
				};
			});
		};
		function refs(n, list) {
			var id = text(n.locator), result = typeof u.state.references === 'function' ?
				u.state.references(id,usageSnapshot).slice() : [];
			list.forEach(function (other) {
				if (text(other.dialerProxyRaw) === id) result.push(name(other) + ' 的前置');
			});
			var draft = u.get('diagnosis.backup');
			if (draft && draft.id && (text(draft.id) === id || (draft.uid && draft.uid === n.uid))) result.push('备用（草稿）');
			var backup = text(u.fss().fss_data_schema) === '2' ? 'fss_node_failover_backup' : 'ss_failover_s4_3';
			[[backup,'备用'],['ss_basic_block_webrtc_node','WebRTC']].forEach(function (pair) {
				if (text(u.get(pair[0],u.fss()[pair[0]] || u.saved(pair[0]))) === id) result.push(pair[1]);
			});
			return result.filter(function (r, i) { return result.indexOf(r) === i; });
		}
		function delay(n) {
			if (n.pending) return '待保存后测试';
			if (speedController && speedKey === cacheKey) {
				var sample = speedSamples[text(n.locator)];
				if (sample && sample.sampledAt && sample.method && sample.targetUrlDisplay) {
					return sample.displayText + ' · ' + sample.sampledAt;
				}
			}
			var d = n.latency;
			if (!d || !d.sampledAt || !d.method || !d.chainDigest || !d.target || !d.connectionDigest) return '未测';
			var when = new Date(Number(d.sampledAt) ? Number(d.sampledAt) * (Number(d.sampledAt) < 1e12 ? 1000 : 1) : d.sampledAt);
			if (!isFinite(when.getTime())) return '未测';
			var status = {waiting:'排队',running:'测试中',timeout:'超时',failed:'失败',stopped:'已停止'}[d.status];
			return (status || (d.ms != null ? d.ms + ' ms' : '未测')) + ' · ' + when.toLocaleString() +
				(Date.now() - when.getTime() > 60000 ? ' · 历史样本' : '');
		}
		function switchFilter(key, val) {
			if (key === 'source' || key === 'kind') filters.scroll = 0;
			filters[key] = val;
			u.render();
		}
		function tabs(values, currentValue, fn) {
			return el('div', {class:'tools ux-node-tabs'}, values.map(function (v) {
				return btn(v[1], function () { fn(v[0]); }, 'sm ghost', {'aria-pressed': v[0] === currentValue ? 'true' : 'false'});
			}));
		}
		function privacyBtn(secret, label) {
			var hidden = secret === 'hideServer' ? hideServer() : privacy.hideName;
			return btn((hidden ? '显示' : '隐藏') + label, function () {
				if (secret === 'hideServer' && flag('ss_basic_noserver','0')) {
					u.modal('地址已在偏好中隐藏', u.note('请先在显示与排序里关闭隐藏服务器地址。'), [u.cancel(), u.link('显示与排序','prefs')]);
					return;
				}
				privacy[secret] = !privacy[secret];
				filters.text = '';
				u.render();
			}, 'sm ghost');
		}
		function moveNode(from, to, all) {
			if (!flag('ss_basic_dragable','1') || from === to || !from || !to) return;
			var ids = all.map(function (n) {return n.key;});
			var a = all.map(code).indexOf(from), b = all.map(code).indexOf(to);
			if (a < 0 || b < 0) return;
			var original = active('nodes.order');
			var base = original ? original.base : ids.slice();
			ids.splice(b, 0, ids.splice(a, 1)[0]);
			u.set('nodes.order', ids, {base:base,label:'节点显示顺序',page:'nodes',describe:function (v) {return v.length + ' 个节点';}});
			u.render();
		}
		function sortGroup(title, key, group, all) {
			if (!group.length) return null;
			var canSort = flag('ss_basic_dragable','1');
			return box(row(bold(title + ' · ' + group.length),btn(filters.collapsed[key] ? '展开' : '收起',function () {
				filters.collapsed[key] = !filters.collapsed[key]; u.render();
			},'sm link')),filters.collapsed[key] ? null : group.map(function (n,i) {
				function shift(delta) {
					moveNode(code(n),code(group[i + delta]),all);
					u.focus('ux-order-' + n.locator);
				}
				return el('div', {class:'row ux-node-sort',draggable:canSort ? 'true':'false',tabindex:0,id:'ux-order-' + n.locator,
					ondragstart:function (e) {
						if (canSort) {drag = {group:group,node:n}; e.dataTransfer.setData('text/plain',String(i));}
					},ondragend:function () {drag = null;},
					ondragover:function (e) { if (canSort) e.preventDefault(); },
					ondrop:function (e) {
						e.preventDefault();
						if (canSort && drag && drag.group === group && current(drag.node)) moveNode(code(drag.node),code(n),all);
						drag = null;
					},
					onkeydown:function (e) {
						if (!canSort || !e.altKey) return;
						var d = e.key === 'ArrowUp' ? -1 : e.key === 'ArrowDown' ? 1 : 0;
						if (d && group[i+d]) {e.preventDefault(); shift(d);}
					}},name(n),tools(btn('上移',function () { shift(-1); },'sm',{disabled:!canSort || i === 0}),
						btn('下移',function () {shift(1);},'sm',{disabled:!canSort || i === group.length-1})));
			}));
		}
		function library() {
			var projectionNow = projection(false), all = projectionNow.list;
			var pref = flag('ss_basic_node_cards','1');
			if (filters.preference !== pref) { filters.view = ''; filters.preference = pref; }
			var cards = filters.view ? filters.view === 'cards' : pref;
			var usages = Object.create(null), sources = [['','全部来源']], known = Object.create(null);
			nodeSnapshot = projectionNow;
			try {
				usageSnapshot = u.state.pathModel ? u.state.pathModel() : null;
				all.forEach(function (n) {
					usages[n.uid] = refs(n,all);
					if (!own(known,n.source)) {
						known[n.source] = String(sources.length);
						sources.push([known[n.source],subscription(n) ? '订阅来源 ' + sources.length : '本地添加']);
					}
				});
			} finally { nodeSnapshot = usageSnapshot = null; }
			if (filters.source && !own(known,filters.source)) sources.push(['lost','原来源已失效']);
			var list = el('div',{onscroll:function (e) {filters.scroll = e.target.scrollTop;}}), count = el('span',{class:'sub','aria-live':'polite'});
			function results() {
				var query = filters.text.trim().toLowerCase();
				var matches = all.filter(function (n) {
					var search = [name(n),host(n),n.protocolName,n.shortProtocol].join(' ').toLowerCase();
					if (search.indexOf(query) < 0 || (filters.source && filters.source !== n.source)) return false;
					if (filters.kind === 'used') return !!usages[n.uid].length;
					if (filters.kind === 'free') return !usages[n.uid].length;
					if (filters.kind === 'other') return !!n.singleNodeOnly;
					return true;
				});
				count.textContent = '命中 ' + matches.length + '/' + all.length;
				list.textContent = '';
				if (!matches.length) {
					list.appendChild(all.length ? row(u.note('没有符合条件的节点。'),btn('清除筛选',function () {
						filters.text = filters.source = ''; switchFilter('kind','all');
					},'link')) : u.note('先添加一个可用的节点，服务保持当前状态。'));
					return;
				}
				if (filters.sort) {
					list.className = 'stack';
					[true,false].forEach(function (isSub) {
						var g = sortGroup(isSub ? '订阅节点' : '本地节点',String(isSub),matches.filter(function (n) {
							return subscription(n) === isSub;
						}),all);
						if (g) list.appendChild(g);
					});
					return;
				}
				list.className = 'ux-node-results ' + (cards ? 'grid' : 'stack compact');
				var max = Math.max(10,Math.min(27,Number(u.get('ss_basic_row')) || 15));
				list.style.maxHeight = (cards ? 144 * Math.ceil(max/2) : 66 * max) + 'px';
				matches.forEach(function (n) {
					var usage = usages[n.uid], title = name(n);
					var badges = usage.length ? usage.slice(0,3).map(function (t) {return tag(t,'ok');}) :
						[tag(!valid(n) ? n.identityLabel : n.singleNodeOnly ? '仅单节点' : '暂无引用',valid(n) ? '' : 'warn')];
					if (usage.length > 3) badges.push(tag('+' + (usage.length-3)));
					if (n.pending) badges.push(tag('待确认','warn'));
					if (!valid(n) && usage.length) badges.push(tag(n.identityLabel,'warn'));
					var card = btn('',function () { usageDialog(n); },'ux-node-card',{
						id:'ux-node-' + n.locator, 'aria-label':title + ' · 查看用途', 'aria-current':selected === n.uid ? 'true' : 'false'});
					[el('span',{class:'row'},bold(title),quiet('查看用途 ›')),quiet(host(n)),
						quiet(n.shortProtocol + ' · ' + origin(n) + ' · ' + delay(n)),el('span',{class:'tools'},badges)].forEach(function (v) {
						card.appendChild(v);
					});
					list.appendChild(card);
				});
			}
			var search = el('input',{type:'search',value:filters.text,placeholder:'查名称、地址或协议','aria-label':'查名称、地址或协议',
				oninput:function (e) { filters.scroll = 0; filters.text = e.target.value; results(); }});
			results();
			if (filters.scroll) win.requestAnimationFrame(function () {list.scrollTop = filters.scroll;});
			return stack(u.top('节点与订阅',all.length + ' 个节点 · ' + all.filter(function (n) {return valid(n) && n.shuntCompatible;}).length +
				' 个可用于分流。查看详情不会切换出口。',u.link('订阅变更','profiles')),
				row(tools(btn('新增节点',newEditor,'primary'),u.link('导入','imports'),u.link('订阅档案','profiles')),
					tools(privacyBtn('hideName','名称'),privacyBtn('hideServer','地址'),
						btn(filters.sort ? '完成整理':'整理分组',function () {switchFilter('sort',!filters.sort);},'sm ghost'))),
				projectionNow.stale.map(function (item) {
					return row(u.note('原节点身份已变化，旧草稿未移交给新节点。','warn'),
						btn('撤回待修项',function () {u.revert(item.key); u.render();},'link'));
				}),
				el('div',{class:'ux-node-search'},search,u.select(sources,known[filters.source] || (filters.source ? 'lost' : ''),function (v) {
					var key = Object.keys(known).filter(function (id) {return known[id] === v;})[0];
					switchFilter('source',key || '');
				},{'aria-label':'来源'}),btn(cards ? '列表' : '卡片',function () {switchFilter('view',cards ? 'list' : 'cards');},'ghost')),
				row(tabs([['all','全部'],['used','有引用'],['free','未引用'],['other','仅单节点']],filters.kind,
					function (v) {switchFilter('kind',v);}),count),
				filters.sort && !flag('ss_basic_dragable','1') ? row(quiet('排序已关闭。'),u.link('显示与排序','prefs')) : null,list);
		}

		function share(n) {
			if (!current(n)) return;
			if (!flag('ss_basic_qrcode','1') || privacy.hideName || hideServer()) {
				u.modal('二维码与分享',u.note('二维码已关闭或名称、地址处于隐藏状态。请先确认隐私偏好。'),[u.cancel(),u.link('显示与排序','prefs')]);
				return;
			}
			if (n.pending || !valid(n) || n.typeStr === '10') {
				u.toast('未保存、受限或含私钥的隧道节点不可分享。'); return;
			}
			var eligible = lib.checkShareEligibility(n,{ss_basic_qrcode:'1'},privacy);
			if (!eligible.allowed) {u.toast('当前协议或参数不支持标准分享。'); return;}
			u.modal('分享此节点？',u.note('链接和二维码包含连接凭据。仅在可信环境中展示。','warn'),[u.cancel(),btn('显示分享内容',function () {
				if (!current(n) || privacy.hideName || hideServer() || !flag('ss_basic_qrcode','1')) return;
				var share = lib.buildStandardShareUri(n);
				if (!share.ok) {u.toast('无法生成分享内容，请检查节点参数。'); return;}
				var qr = el('div',{class:'ux-node-qr'}), uri = el('textarea',{readonly:true,'aria-label':'分享链接',rows:3},share.uri);
				u.modal('二维码与分享',stack(qr,uri),[u.cancel(),btn('选择链接',function () {uri.focus(); uri.select();})]);
				function draw() {
					if (!win.document.body.contains(qr) || !win.QRCode) return;
					try { new win.QRCode(qr,{text:share.uri,width:190,height:190}); }
					catch (error) {qr.textContent = '无法生成二维码，请使用链接。';}
				}
				if (win.QRCode) draw();
				else if (typeof win.require === 'function') win.require(['/res/qrcode.js'],draw);
				else qr.textContent = '当前仅提供分享链接。';
			},'primary')]);
		}
		function stage(n, original, payload, label, page) {
			var key = sessionKey(n || original), token = 'node-edit-' + (++serial);
			var previous = privateEntry(active(key));
			vault[token] = {original:previous ? previous.original : original,node:n,editor:payload};
			u.set(key,{token:token},{base:null,label:label,page:page || 'config',scope:'node.preview',
				describe:function (v) {
					var entry = vault[token];
					if (!entry) return '已撤回';
					var visible = v ? entry.node : entry.original;
					return visible ? name(visible) + ' · ' + visible.shortProtocol : (v ? '移出节点库' : '无');
				}});
			u.state.purgeNodeDrafts();
		}
		function removeNode(n) {
			if (!current(n) || !valid(n)) return;
			var refsNow = refs(n,projection(false).list);
			u.modal('删除节点',stack(u.note(name(n) + ' · ' + origin(n),'warn'),refsNow.length ?
				u.note('请先替换以下引用。系统不会自动选择其他节点。','warn') : '本次只加入删除草稿，取消不改变节点库。',
				refsNow.map(function (s) { return tag(s); })),[u.cancel(),refsNow.length ? (refsNow.some(function(r) { return r.indexOf('备用') === 0; }) ?
				u.link('故障策略','fail') : u.link('管理规则','rules')) :
				btn('加入删除草稿',function () {
					if (!current(n) || refs(n,projection(false).list).length) return;
					var pending = privateEntry(active(sessionKey(n)));
					if (pending && !pending.original) u.revert(sessionKey(n));
					else stage(null,n,null,'删除节点','nodes');
					u.close(); u.go('nodes'); u.render();
				},'danger')]);
		}
		function bulkTargets(subscribedOnly) {
			var set = projection(false), all = set.list, reason = '', targets = [], usage = [];
			nodeSnapshot = set;
			try {
				usageSnapshot = u.state.pathModel ? u.state.pathModel() : null;
				all.forEach(function (n) {
					if (subscribedOnly && !subscription(n)) return;
					targets.push(n);
					var paths = refs(n,all);
					if (paths.length) usage.push(u.line(name(n),paths.join('、')));
					if (!valid(n)) reason = '存在受限或身份待确认的节点，请先处理。';
				});
			} finally {nodeSnapshot = usageSnapshot = null;}
			if (!targets.length) reason = '没有符合范围的节点。';
			if (usage.length) reason = '请先处理以下引用。不会自动改用其他节点。';
			if (set.stale.length) reason = '有草稿引用的节点身份已变化，请先核对。';
			if (active('nodes.remove')) reason = '已有批量删除草稿，请先查看或撤回。';
			return {targets:targets,usage:usage,reason:reason,kept:all.length-targets.length};
		}
		u.state.bulkNodes = function (subscribedOnly) {
			var title = subscribedOnly ? '删除全部订阅节点' : '删除全部节点';
			var group = bulkTargets(subscribedOnly);
			u.modal(title,stack(u.note('仅生成删除草稿。保留订阅档案，不执行清理或同步。','warn'),
				u.line('删除范围',group.targets.length + ' 个节点'),u.line('保留',group.kept + ' 个节点'),
				group.reason ? u.note(group.reason,'warn') : null,group.usage,
				el('details',{},el('summary',{},'查看节点清单'),group.targets.map(function (n) {return u.line(name(n),origin(n));}))),
				[u.cancel(),group.reason ? u.link('查看节点库','nodes') : btn('加入删除草稿',function () {
					var now = bulkTargets(subscribedOnly);
					if (now.reason || now.targets.length !== group.targets.length ||
						!now.targets.every(function (n,i) {return same(n,group.targets[i]);})) return conflict();
					var token = 'remove-' + (++serial);
					vault[token] = {targets:group.targets,subscribed:subscribedOnly};
					u.set('nodes.remove',{token:token,count:group.targets.length},{base:null,label:title,
						page:'defaults',scope:'nodes.remove',describe:function (v) {return v ? '删除 ' + v.count + ' 个节点' : '保留全部节点';}});
					u.close(); u.render();
				},'danger')]);
		};
		function usageDialog(n) {
			if (!current(n)) return;
			var a = refs(n,projection(false).list), assignable = valid(n), family = '4';
			function choose(role) {
				if (!current(n) || !assignable || (!n.shuntCompatible && role !== 'single')) return;
				u.state.pendingNodeRole = {id:text(n.locator),uid:n.sessionUid || n.uid,source:n.source,
					identity:n.identity || '',role:role,family:family};
				u.close();
				u.go('rules',{node:text(n.locator),role:role,family:family});
			}
			function action(t,r) { return btn(t,function () {choose(r);},'ghost',{disabled:!assignable || (r !== 'single' && !n.shuntCompatible)}); }
			var reason = !assignable ? (n.capabilities.unsupportedInLite ? '需要 Full 包，保留原有节点与引用。' : '节点身份冲突或来源异常，请先核对订阅。') :
				!n.shuntCompatible ? '此协议或混淆方式仅支持单节点，不能分配给分流规则。' : '';
			u.modal('节点用途',stack(row(bold(name(n)),tag(n.protocolName)),quiet([host(n),origin(n),delay(n)].filter(Boolean).join(' · ')),
				box(u.line('当前引用',a.length ? a.join('、') : '暂无引用'),
					u.line('分流与前置',reason || (n.capabilities.front ? '可用于分流和前置' : '可用于分流，不可作为前置'))),
				tools(btn('编辑节点',function () { if (current(n)) editNode(n); },'sm',{disabled:!assignable}),
					btn('二维码与分享',function () {share(n);},'sm'),btn('删除',function () {removeNode(n);},'sm danger',{disabled:!assignable}),
					btn('单独测速',function () { if (current(n)) {speedSelection = n.uid; u.go('speed');} },'sm',{disabled:!assignable || !!n.pending})),
				reason ? u.note(reason,'warn') : null,
				quiet('先查看影响，再加入草稿。选择用途不会立即切换流量。'),
				u.grid(action('设为系统代理','system'),action('设为未命中出口','fallback')),
				row(bold('仅用于指定规则'),u.select([['4','IPv4'],['6','IPv6']],family,function (v) {family = v;},{'aria-label':'地址族'})),
				u.grid(action('选择已有规则','rule'),action('新规则','new')),action('切换到单节点','single')),
				[u.cancel(),u.link('订阅档案','profiles')]);
		}

		function privateContext(from, cleared) {
			var raw = kv();
			if (!cleared || !from || from.pending) return raw;
			var doc = Object.assign({},from._doc);
			Object.keys(cleared).forEach(function (k) {
				var field = fieldInfo(k).storageKey;
				delete doc[field];
				delete raw['ssconf_basic_' + field + '_' + from.locator];
			});
			if (from.schema === 2) raw['fss_node_' + from.locator] = imp.encodeBase64Utf8(JSON.stringify(doc));
			return raw;
		}
		function startEditor(n, type) {
			var pending = n && privateEntry(active(sessionKey(n)));
			var info = pending && pending.editor, from = info && info.from || n;
			var clear = info && info.clear ? Object.assign({},info.clear) : null;
			var store = editor.createNodeEditorStore({kv:privateContext(from,clear),edition:edition});
			if (from && !from.pending) {
				if (!same(find(savedNodes(),from.uid),from)) return null;
				if (!store.openEdit({uid:from.uid,locator:from.locator}).ok) return null;
			} else store.openAdd(text(type || (n && n.typeStr) || '0'));
			var patches = Object.assign({},info && info.patches);
			if (info) {
				store.setProtocol(n.typeStr);
				Object.keys(patches).forEach(function (k) { store.setField(k,patches[k]); });
			}
			return {node:n,from:from,store:store,patches:patches,baseline:Object.assign({},patches),clear:clear,all:false,repeat:false,issue:null};
		}
		function newEditor() { editorState = startEditor(null,'0'); u.go('config'); }
		function editNode(n) {
			editorState = startEditor(n);
			if (!editorState) return conflict();
			u.close(); u.go('config',{node:text(n.locator)});
		}
		function fieldInfo(k) {return fieldList.filter(function (fd) { return fd.canonical === k; })[0];}
		function resetFocus(key) {
			u.render();
			u.focus('ux-' + key);
		}
		function nodeField(ctx, vm, fd) {
			var k = fd.canonical, store = ctx.store, label = vm.visibility.dynamicLabels[k] || fd.label;
			var control, attrs = wired(fd.basicId || fd.tableId), value = vm.fields[k];
			attrs['data-ux-field'] = fd.tableId || fd.basicId;
			var secret = vm.secretStatus[k], privacyField = (k === 'name' && privacy.hideName) || (/_?server$/.test(k) && hideServer());
			function set(v,redraw) {
				if (fd.sensitive && !v && !(ctx.clear && ctx.clear[k])) {
					// An erased replacement means keep the prior secret. Only the
					// explicit clear action may change that policy.
					if (own(ctx.baseline,k)) ctx.patches[k] = ctx.baseline[k];
					else delete ctx.patches[k];
					refreshCleared(ctx); resetFocus(attrs['data-ux-field']); return;
				}
				var result = store.setField(k,v);
				if (!result.ok) {u.toast('当前参数不可用，请检查协议和权限。'); return;}
				if (!result.maskIgnored && !result.unchanged) ctx.patches[k] = v;
				ctx.issue = null;
				if (redraw) resetFocus(attrs['data-ux-field']);
			}
			if (fd.kind === 'select') {
				var options = k === 'dialer_proxy' ? vm.frontOptions.map(function (o) {
					return [o.value,privacy.hideName && o.locator ? '节点 ' + o.locator : o.label];
				}) : (editor.OPTIONS[fd.optionsKey] || []).map(function (v) {return Array.isArray(v) ? v : [v,v];});
				if (!options.some(function (v) {return text(v[0]) === text(value);})) options.unshift([value,'原设置待确认']);
				control = u.select(options,text(value),function (v) { set(v,true); },attrs);
			} else if (fd.kind === 'checkbox') {
				return u.toggle(label,text(value) === '1',function (on) {set(on ? '1' : '',true);},attrs);
			} else {
				attrs.autocomplete = 'off';
				attrs.oninput = function (e) {set(e.target.value,false);};
				if (fd.sensitive || privacyField) {
					attrs.placeholder = privacyField ? '已隐藏，留空保持' : secret && secret.present ?
						(secret.modified ? '已修改，留空保持' : '已保存，留空保持') : '请填写';
				} else attrs.value = text(value);
				if (fd.kind === 'textarea') {
					attrs.rows = 4; attrs.spellcheck = false;
					control = el('textarea',attrs);
				} else {
					attrs.type = fd.sensitive || privacyField ? 'password' : 'text';
					control = el('input',attrs);
				}
				if (fd.sensitive && secret && secret.present) {
					control = stack(control,btn('清空' + label,function () {
						// Store treats untouched blanks as keep. Rebuild a local candidate
						// without the selected field and validate before accepting a removal.
						ctx.clear = ctx.clear || {};
						ctx.clear[k] = true;
						ctx.patches[k] = '';
						refreshCleared(ctx); resetFocus(attrs['data-ux-field']);
					},'sm link'));
				}
			}
			return u.field(label,control);
		}
		function refreshCleared(ctx) {
			var vm = ctx.store.getViewModel(), from = ctx.from;
			if (from && !from.pending && !same(find(savedNodes(),from.uid),from)) return conflict();
			var raw = privateContext(from,ctx.clear);
			var rebuilt = editor.createNodeEditorStore({kv:raw,edition:edition});
			if (from && !from.pending) {
				if (!rebuilt.openEdit({uid:from.uid,locator:from.locator}).ok) return conflict();
			} else rebuilt.openAdd(vm.typeStr);
			rebuilt.setProtocol(vm.typeStr);
			Object.keys(ctx.patches).forEach(function (k) { rebuilt.setField(k,ctx.patches[k]); });
			ctx.store = rebuilt;
		}
		function provisional(doc, source, uid) {
			var id = uid || 'draft-' + (++serial), t = text(doc.type), proto = editor.PROTOCOLS[t];
			var cap = lib.getProtocolCapability(t,edition,doc);
			return Object.assign({},source || {},{
				key:source ? source.key : id, uid:source ? source.uid : id, locator:source ? source.locator : id,
				source:source ? source.source : 'local', identity:source ? source.identity : id, identityState:'valid',
				typeStr:t,type:Number(t),name:doc.name || '新节点',server:doc[t === '6' ? 'naive_server' : t === '8' ? 'hy2_server' : t === '9' ? 'anytls_server' : 'server'] || doc.server || '',
				shortProtocol:proto ? proto.shortName : cap.shortName, protocolName:cap.protocolName,capabilities:cap,
				singleNodeOnly:cap.singleNodeOnly,shuntCompatible:cap.shunt, dialerProxyRaw:doc.dialer_proxy || '',
				dialerProxyIdentity:doc.dialer_proxy && source && source.dialerProxyRaw === doc.dialer_proxy ? source.dialerProxyIdentity : '',
				pending:true, latency:null, _doc:{rev:++serial}
			});
		}
		function commitEditor(ctx, copy) {
			if (ctx.node && !current(ctx.node)) return;
			var vm = ctx.store.getViewModel(), result = ctx.store.validate();
			if (!result.ok) {
				var issue = result.errors[0] || {}, field = fieldInfo(issue.field);
				ctx.issue = issue.message || '请先修正节点参数。';
				resetFocus(field ? (field.basicId || field.tableId) : 'node-errors');
				return;
			}
			var mustCopy = ctx.node && subscription(ctx.node) && (vm.requiresLocalCopy || ctx.clear);
			function stageEditor() {
				if (ctx.node && !current(ctx.node)) return;
				var asCopy = copy || mustCopy, doc = {type:vm.typeStr}, patch = {};
				vm.visibility.effectiveFields.forEach(function (k) {
					doc[k] = vm.fields[k];
					if (own(ctx.patches,k)) patch[k] = ctx.patches[k];
				});
				if (asCopy) patch.name = doc.name = doc.name + ' · 本地副本';
				var target = asCopy ? null : ctx.node;
				var n = provisional(doc,target);
				if (target && !vm.dirty && !ctx.clear && ctx.from && ctx.from.uid === target.uid && !ctx.from.pending) {
					u.revert(sessionKey(target));
				} else {
					stage(n,target,{from:ctx.from,patches:patch,clear:ctx.clear},asCopy ? '另存本地节点副本' : target ? '编辑节点' : '新增节点');
				}
				selected = n.uid;
				if (!target && !asCopy && ctx.repeat) {
					editorState = startEditor(null,vm.typeStr); editorState.repeat = true; u.render(); u.focus('ux-ss_node_table_name'); return;
				}
				editorState = null; u.close(); u.go('nodes');
			}
			if (copy || mustCopy) {
				u.modal('另存为本地副本',u.note('订阅或原节点与全部用途保持。新副本暂无引用，可在节点库单独分配。'),
					[u.cancel(),btn('另存为本地副本',stageEditor,'primary')]);
			} else stageEditor();
		}


		function nodeConfig() {
			var p = u.params(), field = p.field || p.focus || '';
			var requested = p.node || p.locator || '', uid = p.uid;
			if (editorState && editorState.params && editorState.params !== p) editorState = null;
			if (!editorState) {
				var target = null;
				if (requested || uid) {
					target = projection(false).list.filter(function (n) {
						return (!uid || n.uid === uid || n.sessionUid === uid) && (!requested || text(n.locator) === requested);
					})[0];
					if (!target || !valid(target)) return stack(u.note('指定节点不存在、身份待确认或当前包不支持。','warn'),u.link('返回节点库','nodes'));
				}
				var hint = fieldList.filter(function (f) {return field === f.basicId || field === f.tableId;})[0];
				var types = {v2ray:'3',xray:'4',trojan:'5',naive:'6',tuic:'7',hy2:'8',anytls:'9',ssr:'1',l3:'10'};
				var fallback = hint && types[hint.group] || '0';
				if (u.lite && editor.PROTOCOLS[fallback].fullOnly) return u.note('该协议需要 Full 包。原配置会保留。','warn');
				editorState = startEditor(target,fallback);
				if (!editorState) return u.note('节点已变化，请返回节点库重新选择。','warn');
				editorState.all = !!hint;
			}
			var ctx = editorState, node = ctx.node, vm = ctx.store.getViewModel();
			ctx.params = p;
			var hidden = [], grouped = [[],[],[],[]], names = ['基本资料','连接参数','传输与安全','高级与前置'];
			var protos = editor.FULL_TYPES.map(function (t) {
				var info = editor.PROTOCOLS[t], disabled = u.lite && info.fullOnly;
				return btn((t === 10 ? 'L3 隧道' : info.shortName) + (disabled ? ' · Full' : ''),function () {
					var res = ctx.store.setProtocol(t);
					if (!res.ok) return u.toast(res.reason);
					ctx.issue = ''; u.render();
				},'sm ghost',{disabled:disabled,'aria-pressed':vm.type === t ? 'true' : 'false'});
			});
			fieldList.forEach(function (fd) {
				var k = fd.canonical;
				if (!vm.visibility.visible[k]) {
					if (ctx.all && (!u.lite || !fd.fullOnly)) hidden.push(fd.label);
					return;
				}
				var group = /^(name|port|server|mode)$|_(port|server)$/.test(k) ? 0 :
					/dialer_proxy|mux|_tfo|_alpn|_strategy|_finalmask/.test(k) ? 3 :
					/network|grpc|kcp|fingerprint|headtype|_sni|_ai|_vcn|_pcs|_xhttp/.test(k) ? 2 : 1;
				grouped[group].push(nodeField(ctx,vm,fd));
			});
			function undo() {
				editorState = null;
				u.go('nodes');
				if (node) u.focus('ux-node-' + node.locator);
			}
			function quickImport() {
				var input = el('textarea',{rows:5,'aria-label':'隧道配置',autocomplete:'off'});
				u.modal('导入隧道参数',stack(quiet('仅填入当前编辑副本，私钥不会出现在摘要中。'),input),
					[u.cancel(),btn('填入参数',function () {
						var parsed = editor.parseL3QuickImport(input.value);
						if (!parsed.ok) return u.toast('无法解析隧道参数，请检查格式。');
						Object.assign(ctx.patches,parsed.fields,parsed.secrets);
						ctx.store.applyL3QuickImport(input.value); input.value = ''; u.close(); u.render();
					},'primary')]);
			}
			var page = stack(u.top(node ? '编辑节点' : '新增节点',node ? name(node) + ' · ' + origin(node) : '先选协议，再填写连接参数。',u.link('节点库','nodes')),
				el('div',{class:'tools ux-node-tabs'},protos),
				row(quiet(vm.visibility.effectiveFields.length + ' 项适用 · ' + (vm.capabilities.shunt ? '可分流' : '仅单节点') + (vm.capabilities.front ? ' · 可作前置' : ' · 不可作前置')),
					btn(ctx.all ? '只看适用项' : '查看未启用选项',function () {ctx.all = !ctx.all; u.render();},'sm link')),
				vm.type === 10 ? row(u.note('隧道按实际入口和角色检查。握手成功不能证明业务可用。'),btn('快速导入',quickImport,'sm')) : null,
				node && subscription(node) ? u.note('更改连接参数会创建本地副本，现有用途保持。') : null,
				ctx.issue ? el('div',{id:'ux-node-errors',role:'alert',tabindex:'-1',class:'warn'},ctx.issue) : null,
				grouped.map(function (items,i) {return items.length ? box(bold(names[i]),items) : null;}),
				hidden.length ? el('details',{},el('summary',{},'其他协议和条件项 · ' + hidden.length),quiet('选择对应协议、传输方式或安全方式后可编辑。'),
					el('p',{class:'sub'},hidden.join('、'))) : null,
				!node ? u.toggle('连续添加',ctx.repeat,function (v) {ctx.repeat = v;}) : null,
				tools(btn('撤销本次编辑',undo,'ghost'),node ? btn('另存本地副本',function () {commitEditor(ctx,true);},'ghost') : null,
					node ? btn('查看用途',function () {usageDialog(node);},'ghost') : null,
					node ? btn('删除',function () {removeNode(node);},'danger') : null,
					btn('加入草稿',function () {commitEditor(ctx,false);},'primary')));
			page.addEventListener('keydown',function (event) {
				if (event.key !== 'Escape' || event.isComposing || event.defaultPrevented) return;
				event.preventDefault(); undo();
			});
			return page;
		}

		function savedProfiles() {
			profiles = sub.extractProfilesFromKv(profileRead.kv || kv());
			return profiles;
		}
		function readProfiles() {
			var j = win.jQuery || win.$;
			if (!j || !j.ajax) {profileRead.status = 'unavailable'; return;}
			var gen = ++profileRead.version;
			profileRead.status = 'loading';
			function finish(value) {
				if (gen !== profileRead.version || u.route() !== 'profiles') return;
				var ok = value && typeof value === 'object' && !Array.isArray(value);
				profileRead.status = ok ? 'ready' : 'error';
				if (ok) profileRead.kv = value;
				u.render();
			}
			j.ajax({url:'/_api/ss_subprof_',type:'GET',dataType:'json',cache:false,timeout:10000,
				success:function (data) {finish(data && data.result && data.result[0]);},error:function () {finish(null);}});
		}
		function scheduleInfo(p) {
			var s = {};
			Object.keys(p).forEach(function (k) { if (k.indexOf('schedule_') === 0) s[k.slice(9)] = p[k]; });
			var run = sub.computeNextRun(s);
			if (!p.enabled) return '档案已停用';
			if (!s.enabled) return '未启用计划';
			if (!run.scheduled) return '请检查计划参数';
			var zone = win.timezone || win.time_zone || '';
			return run.summary + ' · ' + (zone ? '路由器时区 ' + zone : '路由器时区未读到') +
				' · 本机估算 ' + new Date(run.nextRunMs).toLocaleString();
		}
		function timestamp(t) {return t && isFinite(Number(t)) ? new Date(Number(t)*1000).toLocaleString() : '暂无记录';}
		function displayUrl(p) {return p && p.urlMasked ? p.urlMasked.replace(/\[redacted\]/g,'•••') : '';}
		function startProfile(p,noRender) {
			var defaults = {enabled:true,name:'',url:'',allow_insecure:'0',schedule_enabled:false,schedule_type:'1',schedule_interval_unit:'2',
				schedule_week:'1',schedule_day:'7',schedule_hour:'3',schedule_minute:'5',schedule_interval_value:'1',schedule_custom_hours:''};
			var pending = p && privateEntry(active('profile.' + p.id));
			if (pending && !p.pending) return u.toast('请先撤回这份档案的过期草稿。');
			profileState = {original:p,draft:Object.assign(defaults,p || {},pending && pending.draft),issue:null,
				baseline:pending ? pending.baseline : profileRevision(p)};
			if (!noRender) u.render();
		}
		function profileRevision(p) {
			if (!p) return null;
			// Compare the actual saved profile, not the node count or the editable alias.
			return JSON.stringify([p.id,p.urlDigest,p.last_input_fingerprint,p.last_content_digest,p.explicitFields,
				Object.keys(sub.PROFILE_CONTROL_MAP).map(function (field) {return field === 'url' ? null : p[field];})]);
		}
		function profileControls(ctx) {
			var draft = ctx.draft, original = ctx.original, all = [['inherit','跟随公共默认值']];
			function input(k,label,hint,secret) {
				var attrs = Object.assign(wired(sub.PROFILE_CONTROL_MAP[k]),{autocomplete:'off',
					type:secret ? 'password' : 'text',value:secret ? '' : text(draft[k]),
					oninput:function (e) {draft[k] = e.target.value;}});
				if (secret) attrs.placeholder = draft[k] ? '已填写，留空保持' : original ? '留空保留原链接' : 'https://';
				return u.field(label,el('input',attrs),hint);
			}
			function select(k,label,options) {
				var val = draft[k] == null ? 'inherit' : typeof draft[k] === 'boolean' ? (draft[k] ? '1' : '0') : text(draft[k]);
				return u.field(label,u.select(options,val,function (v) {
					draft[k] = v;resetFocus(sub.PROFILE_CONTROL_MAP[k]);
				},wired(sub.PROFILE_CONTROL_MAP[k])));
			}
			function toggle(k,label) {
				return u.toggle(label,!!draft[k],function (v) {
					draft[k] = v;resetFocus(sub.PROFILE_CONTROL_MAP[k]);
				},wired(sub.PROFILE_CONTROL_MAP[k]));
			}
			function save(sync) {
				var result = sub.validateProfileDraft(draft,{originalProfile:original});
				if (!result.ok) {ctx.issue = result.errors[0].message;resetFocus(result.errors[0].field);return;}
				var next = scheduleInfo(draft);
				u.modal(sync ? '保存并同步本档' : '仅保存本档',stack(u.note('仅预览 · 当前版本未开放档案写入，不会下载或启动计划。'),
					u.line('范围',draft.name),u.line('同步',sync ? (draft.enabled ? '本档 · 更新前核对节点与引用' : '已停用，跳过') : '不下载'),
					u.line('下次执行',next),u.line('保持', '其他档案、公共默认值和方案草稿')),
					[u.cancel(),btn('加入草稿',function () {
						var id = original ? original.id : 'pending-' + (++serial), token = 'profile-edit-' + (++serial);
						var copy = Object.assign({},draft,{id:id,pending:true});
						vault[token] = {draft:copy,baseline:ctx.baseline};
						u.set('profile.' + id,{token:token},{base:null,page:'profiles',label:sync ? '订阅档案与同步预览' : '订阅档案',scope:'profile.preview',secret:true});
						u.state.purgeNodeDrafts(); profileState = null; u.close(); u.render();
					},'primary')]);
			}
			var type = draft.schedule_type;
			return stack(row(bold(original ? '编辑档案' : '新增档案'),btn('取消编辑',function () {profileState = null;u.render();},'link')),
				ctx.issue ? u.note(ctx.issue,'warn') : null,
				box(bold('基本资料'),input('name','订阅别名'),input('url','订阅链接',displayUrl(original),true),
					toggle('enabled','启用订阅'),select('subscribe_mode','节点模式',all.concat(sub.SUBSCRIBE_MODES))),
				box(bold('请求与过滤'),select('download_policy','下载策略',all.concat(sub.DOWNLOAD_POLICIES)),select('ua_mode','UA 模式',all.concat(sub.UA_MODES)),
					draft.ua_mode === 'custom' ? input('ua_custom','自定义 UA') : draft.ua_mode === 'fixed' ? select('ua_preset','UA 预设',all.concat(sub.UA_PRESETS)) : null,
					input('include','包含关键词'),input('exclude','排除关键词')),
				box(bold('协议与证书'),select('allow_insecure','允许不安全',all.concat([['0','校验证书'],['1','跳过校验']])),
					input('hy2_up','Hy2 上行 Mbps'),input('hy2_dl','Hy2 下行 Mbps'),
					select('hy2_tfo_switch','TCP Fast Open',all.concat(sub.HY2_TFO_OPTIONS)),select('hy2_cg_opt','拥塞控制',all.concat(sub.HY2_CG_OPTIONS))),
				box(bold('定时更新'),toggle('schedule_enabled','启用定时更新'),draft.schedule_enabled ? [
					select('schedule_type','更新频率',sub.SCHEDULE_TYPES),type === '2' ? select('schedule_week','星期',sub.SCHEDULE_WEEKS) : null,
					type === '3' ? input('schedule_day','每月日期','1–31，短月跳过无效日期') : null,
					type === '4' ? [select('schedule_interval_unit','间隔单位',sub.SCHEDULE_INTERVAL_UNITS),input('schedule_interval_value','间隔数量',
						draft.schedule_interval_unit === '2' ? '1–23 小时' : '1–30')] : null,
					type === '5' ? input('schedule_custom_hours','指定小时','0–23，使用逗号分隔') :
						type !== '4' || draft.schedule_interval_unit === '3' ? input('schedule_hour','小时','0–23') : null,
					type === '4' && draft.schedule_interval_unit === '1' ? null : input('schedule_minute','分钟','0–59'),
					quiet(scheduleInfo(draft))] : null),
				tools(btn('仅保存本档',function () {save(false);},'primary'),btn('保存并同步本档',function () {save(true);},'ghost')));
		}
		function showSync(list) {
			var enabled = list.filter(function (p) {return p.enabled && !p.pending && !p.removed;});
			var nodes = savedNodes().filter(function (n) {return enabled.some(function (p) {return n.source === p.id;});});
			u.modal('订阅变更',stack(u.line('使用已保存档案',enabled.length + ' 个'),u.line('停用或未保存，跳过',list.length - enabled.length + ' 个'),
				u.line('原有节点',nodes.length + ' 个'),u.note('未下载新内容。新增、移除及身份变化尚未核对，不会替换现有引用。'),
				nodes.map(function (n) { return u.line(name(n),refs(n,savedNodes()).join('、') || '未引用'); })),
				[u.cancel(),enabled.length ? u.compat('profiles','sync_subscription_profiles') : null]);
		}
		function removeProfile(p) {
			u.modal('删除档案',stack(u.line('档案',p.name),u.note('节点和引用保留。当前仅预览，不会删除路由器上的档案。','warn')),
				[u.cancel(),btn('加入删除草稿',function () {
					var key = 'profile.' + p.id;
					if (p.pending && !profiles.some(function (r) {return r.id === p.id;})) u.revert(key);
					else {
						var token = 'profile-remove-' + (++serial), pending = privateEntry(active(key));
						vault[token] = {baseline:pending ? pending.baseline : profileRevision(p),remove:true};
						u.set(key,{token:token},{base:null,page:'profiles',label:'删除档案，保留节点',scope:'profile.preview'});
					}
					u.state.purgeNodeDrafts(); u.close(); u.render();
				},'danger')]);
		}
		function subscriptions() {
			if (!profileRead.status) readProfiles();
			if (profileRead.status === 'ready' && !profileState && /^submgr_profile_/.test(u.params().field || '') && profileRead.focus !== u.params()) {
				profileRead.focus = u.params();
				startProfile(null,true);
			}
			var list = savedProfiles().slice(), staleProfiles = [];
			u.items().forEach(function (item) {
				if (item.scope !== 'profile.preview') return;
				var v = privateEntry(item), original = profiles.filter(function (p) {return 'profile.' + p.id === item.key;})[0];
				if (!v || v.baseline !== profileRevision(original)) {staleProfiles.push(item);return;}
				list = list.filter(function (p) {return 'profile.' + p.id !== item.key;});
				if (v.draft) list.push(v.draft);
			});
			var saved = savedNodes();
			return stack(u.top('订阅档案','每份档案单独管理来源、过滤和更新时间。',btn('新增档案',function () {startProfile(null);},'primary')),
				profileRead.status === 'loading' ? u.note('正在读取已保存的订阅档案…') : null,
				profileRead.status === 'error' ? row(u.note('档案读取失败，不能确定数量。','warn'),btn('重试',readProfiles,'sm')) : null,
				staleProfiles.map(function (item) {
					return row(u.note('已保存的订阅来源或设置已变化，旧草稿未覆盖新档案。','warn'),
						btn('撤回待修档案',function () {u.revert(item.key);u.render();},'sm link'));
				}),
				profileState ? profileControls(profileState) : profileRead.status === 'loading' ? null : [
					list.map(function (p) {
						var count = saved.filter(function (n) {return n.source === p.id;}).length;
						return box(row(bold(p.name),tag(p.pending ? '待确认' : p.enabled ? '已启用' : '停用')),
							quiet((displayUrl(p) || '尚未保存') + ' · ' + count + ' 个节点'),
							u.line('最近结果',p.last_error_ts > p.last_ok_ts ? '失败 · ' + timestamp(p.last_error_ts) : timestamp(p.last_ok_ts)),
							u.line('下次执行',scheduleInfo(p)),
							tools(btn('编辑档案',function () {startProfile(p);},'ghost'),btn('单独同步',function () {showSync([p]);},'ghost',{disabled:!p.enabled || !!p.pending}),
								btn('删除',function () {removeProfile(p);},'danger')));
					}), !list.length && profileRead.status === 'ready' ? u.note('尚未添加订阅档案。') : null,
					tools(btn('全部同步',function () {showSync(list);},'ghost',{disabled:!list.length}),u.link('导入与登录','imports'),
						u.link('订阅默认值','defaults'),u.link('查看日志','logs',{source:'subscribe'}),u.compat('profiles','open_subscription_manager'))
				]);
		}


		function newImport(tab) {
			fileGeneration++;
			importState = {tab:tab,text:'',file:'',busy:false,error:'',reading:false,login:null,change:false};
		}
		function readFile(ctx,file) {
			var gen = ++fileGeneration;
			if (!file || !/\.(yaml|yml|txt)$/i.test(file.name) || file.size < 1 || file.size > imp.MAX_FILE_BYTES) {
				ctx.text = ctx.file = '';ctx.busy = false;ctx.error = '请选择不超过 4 MB 的 YAML、YML 或 TXT 文件。';u.render();return;
			}
			ctx.error = '';ctx.busy = true;ctx.file = file.name;ctx.text = '';u.render();
			var reader = new win.FileReader();
			function complete(error) {
				if (gen !== fileGeneration || ctx !== importState || u.route() !== 'imports') return;
				ctx.busy = false; ctx.text = error ? '' : text(reader.result);
				ctx.error = error ? '无法读取此文件，请重新选择。' : '';u.render();
			}
			reader.onload = function () {complete(false);}; reader.onerror = function () {complete(true);};
			reader.readAsText(file);
		}
		function parseImport(ctx) {
			savedNodes();
			var saved = imp.extractExistingNodesFromKv(kv());
			u.items().forEach(function (item) {
				var pending = privateEntry(item);
				if (item.scope === 'node.preview' && pending && !pending.original && pending.editor) saved.push(pending.editor.patches);
			});
			var options = {edition:edition,existingNodes:saved};
			if (!ctx.text.trim() || imp.utf8ByteLength(ctx.text) > imp.MAX_FILE_BYTES) {u.toast('内容为空或超过 4 MB。'); return;}
			var result = ctx.tab === 'file' ? imp.parseLocalFile({name:ctx.file,content:ctx.text},options) : imp.parseUriBlock(ctx.text,options);
			if (!result.rows || !result.rows.length) {u.toast('未找到有效的分享链接或节点配置。'); return;}
			var counts = result.summary;
			var labels = {added:'新增',duplicate:'重复',skipped:'跳过',incompatible:'版本不支持',failed:'失败',needs_fix:'待修复'};
			var preview = stack(), offset = 0, size = 40;
			function page(start) {
				offset = start;
				preview.textContent = '';
				var lines = result.rows.slice(offset,offset + size).map(function (entry) {
					return u.line('第 ' + entry.lineNo + ' 行 · ' + (labels[entry.classification] || '待修复'),
						[privacy.hideName ? '' : entry.name,entry.protocolShort,entry.classification === 'added' ? '' : entry.reason].filter(Boolean).join(' · '));
				});
				preview.appendChild(box(lines));
				if (result.rows.length > size) preview.appendChild(row(
					btn('上一页',function () {page(offset-size);},'sm',{disabled:offset === 0}),
					quiet((offset+1) + '–' + (offset+lines.length) + ' / ' + result.rows.length),
					btn('下一页',function () {page(offset+size);},'sm',{disabled:offset+size >= result.rows.length})));
			}
			page(0);
			var baseline = cacheKey;
			function confirm() {
				if (ctx !== importState || u.route() !== 'imports') return;
				savedNodes();
				if (cacheKey !== baseline) {u.toast('节点库已变化，请重新预览。'); return;}
				var yamlInput = result.rows.some(function (r) {return r.sourceFormat === 'yaml';});
				var lines = ctx.text.split(/\r\n?|\n/);
				if (!yamlInput && !/:\/\//.test(ctx.text)) {
					var decoded = imp.decodeBase64Utf8Once(ctx.text.replace(/\s+/g,''));
					if (typeof decoded === 'string') lines = decoded.split(/\r\n?|\n/);
				}
				var yaml = yamlInput ? imp.parseClashYamlProxies(ctx.text) : null;
				var docs = [];
				result.rows.forEach(function (entry) {
					if (entry.classification !== 'added') return;
					var source = yaml && yaml.proxies.filter(function (v) {return entry.lineNo === v.lineNo;})[0];
					var parsed = source ? imp.mapClashProxyToNode(source.proxy) : imp.parseSingleUriLine((lines[entry.lineNo-1] || '').trim());
					if (parsed.ok && parsed.node && text(parsed.node.type) === text(entry.protocolType)) docs.push(parsed.node);
				});
				if (!docs.length || docs.length !== counts.added) {
					u.toast('输入需重新核对。未加入任何节点，请修正后重试。');return;
				}
				docs.forEach(function (doc) {
					var n = provisional(doc,null);
					stage(n,null,{patches:doc},'导入节点','imports');
				});
				newImport('uri');u.close();u.go('nodes');
			}
			u.modal('预览导入',stack(u.note('仅加入有效项。现有引用与流量保持不变。'),
				quiet('新增 ' + counts.added + ' · 重复 ' + counts.duplicate + ' · 跳过 ' + counts.skipped + ' · 不兼容 ' +
					counts.incompatible + ' · 失败 ' + (counts.failed + counts.needsFix)),preview),
				[u.cancel(),btn('仅导入有效项',confirm,'primary',{disabled:!counts.added})]);
		}
		function account(ctx) {
			if (!ctx.reading && !ctx.change && typeof win.fetch_sslinks_login_result === 'function') {
				ctx.reading = true;
				win.fetch_sslinks_login_result(function (data) {
					if (ctx !== importState || u.route() !== 'imports' || ctx.change) return;
					if (data && data.ok && data.session_valid) {
						ctx.login = {name:imp.maskEmailForDisplay(data.email),total:Number(data.transfer_enable) || 0,
							used:Number(data.transfer_used) || 0,expiry:timestamp(data.expired_at)};
						u.render();
					}
				});
			}
			if (ctx.login && !ctx.change) {
				var ac = ctx.login;
				return box(u.line('当前账号',ac.name),u.line('流量',(ac.used / 1073741824).toFixed(1) + ' / ' +
					(ac.total / 1073741824).toFixed(1) + ' GB'),u.line('有效期',ac.expiry),
					tools(btn('切换账号',function () {ctx.change = true;u.render();}),u.link('同步订阅','profiles'),u.compat('imports','sslinks_sync_profile')));
			}
			return box(bold('ssLinks 登录'),u.note('登录会自动为此账号创建订阅档案并同步。请在独立管理页输入账号和密码，当前草稿不会传入。'),
				u.compat('imports','sslinks_login_email'),ctx.change ? btn('取消切换',function () {ctx.change = false;u.render();},'link') : null);
		}
		function imports() {
			if (!importState) {
				var key = text(u.params().field);
				newImport(/sslinks/i.test(key) || u.params().source === 'sslinks' ? 'account' : /yaml/.test(key) ? 'file' : 'uri');
			}
			var ctx = importState;
			var input = ctx.tab === 'uri' ? u.field('分享链接',el('textarea',Object.assign(wired('submgr_uri_input'),{
				value:ctx.text,rows:6,autocomplete:'off',placeholder:'粘贴一条或多条链接，每行一条',
				oninput:function (e) {ctx.text = e.target.value;}
			}))) : ctx.tab === 'file' ? el('div',{class:'ux-node-file',ondragover:function (e) {e.preventDefault();},
				ondrop:function (e) {e.preventDefault();readFile(ctx,e.dataTransfer.files[0]);}},
				bold('拖放或选择本地文件'),quiet('Clash / Mihomo 或分享链接列表 · YAML、YML、TXT · 上限 4 MB'),
				el('input',Object.assign(wired('submgr_yaml_file'),{type:'file',accept:'.yaml,.yml,.txt','aria-label':'选择本地文件',
					onchange:function (e) {readFile(ctx,e.target.files[0]);}})),quiet(ctx.busy ? '读取中…' : ctx.file),
				ctx.error ? u.note(ctx.error,'warn') : null,
				ctx.text ? u.field('核对内容',el('textarea',{value:ctx.text,rows:6,autocomplete:'off',oninput:function (e) {ctx.text = e.target.value;}})) : null) :
				account(ctx);
			return stack(u.top('导入与登录','先解析，再选择是否加入。现有节点不会被直接覆盖。',u.link('管理订阅档案','profiles')),
				tabs([['uri','分享链接'],['file','本地 YAML'],['account','ssLinks']],ctx.tab,function (t) {
					if (ctx.tab !== t) {newImport(t);u.render();}
				}),input,ctx.tab !== 'account' ? tools(btn('预览导入',function () {parseImport(ctx);},'primary',{disabled:ctx.busy}),
					btn('取消导入',function () {newImport(ctx.tab);u.render();}),u.compat('imports',ctx.tab === 'file' ? 'submgr_yaml_file' : 'submgr_uri_input')) : null);
		}

		// Reuse the latency controller's generation, sample-owner and TTL checks.
		// Never substitute a browser ping for a missing device runner.
		var speedController, speedKey = '', rendering = false, speedSamples = Object.create(null);
		function indexSamples(rows) {
			speedSamples = Object.create(null);
			rows.forEach(function (sample) {speedSamples[text(sample.locator)] = sample;});
		}
		function controller() {
			var L = win.Fss4Latency, raw = kv(), key = JSON.stringify(raw);
			if (speedController && speedKey === key) return speedController;
			if (speedController) speedController.destroy();
			speedKey = key;
			var revision = Number(raw.fss_data_saved_revision) || 0;
			var options = {kv:raw,pkgType:edition,storageSchema:lib.detectStorageSchema(raw),savedRevision:revision,
				nodes:L.extractNodesFromLegacyDbus(u.db(),u.fss(),win.confs,win.ss_nodes,edition,revision),
				pageActive:false,runner:u.state.latencyRunner};
			speedController = L.createLatencyController(options);
			speedController.subscribe(function () {
				if (rendering) return;
				indexSamples(speedController.getNodesProjection().rows);
				if (u.route() !== 'speed') return;
				rendering = true;
				try {u.render();} finally {rendering = false;}
			});
			return speedController;
		}
		function testSpeed(ctrl,n) {
			if (n && !current(n)) return;
			var vm = ctrl.getViewModel(), sample = n && vm.nodes.filter(function (x) {return text(x.locator) === text(n.locator);})[0];
			if (n && (!sample || !valid(n) || n.pending)) return u.toast('请先保存并核对节点。');
			var result = n ? ctrl.startSingleTest(sample.nodeUid) : ctrl.startBatch({triggerMode:'manual'});
			if (result.ok || result.deduplicated) {u.render();return;}
			u.modal('延迟测试',stack(u.note(result.code === 'RUNNER_UNAVAILABLE' ? '尚未连接设备测速服务。可在兼容管理中单独测速。' :
				'未能启动，请检查测速功能、节点配置与当前任务。','warn'),
				u.line('测试范围',n ? name(n) : '已保存节点'),quiet('其他草稿不会提交。没有有效样本时保持未测。')),
				[u.cancel(),u.compat('speed',n ? 'test_latency_single' : 'test_latency_now')]);
		}
		function speed() {
			var ctrl = controller(), vm = ctrl.getViewModel(), batch = vm.batch;
			var activeBatch = batch.status === 'running' || batch.status === 'stopping';
			indexSamples(vm.nodes);
			var list = savedNodes().slice();
			if (speedSelection) list.sort(function (a,b) {return Number(b.uid === speedSelection) - Number(a.uid === speedSelection);});
			return stack(u.top('延迟测试','使用已保存的节点与目标。延迟不能代替服务访问结果。',u.link('检测设置','checks')),
				row(tools(btn('开始测速',function () {testSpeed(ctrl,null);},'primary',{disabled:activeBatch || !list.length}),
					btn('停止测试',function () {ctrl.stopBatch();u.render();},'ghost',{disabled:!activeBatch}),
					btn('清空结果',function () {
						u.modal('清空测试结果',u.note('只清除当前会话的测速样本。节点和引用保持不变。'),
							[u.cancel(),btn('清空结果',function () {ctrl.clearCache();u.close();u.render();},'danger')]);
					},'ghost')),tag('进度 ' + batch.completed + '/' + batch.total)),
				typeof u.state.latencyRunner === 'function' ? null : u.note('当前仅查看设置。设备测速请使用兼容管理，测试任务不会自动发起。'),
				box(list.length ? list.map(function (n) {
					var sample = speedSamples[text(n.locator)];
					return row(stack(bold(name(n)),quiet(sample ? [sample.displayText,sample.method,sample.targetUrlDisplay,sample.sampledAt].filter(Boolean).join(' · ') : '未测')),
						btn('单独测速',function () {testSpeed(ctrl,n);},'sm',{disabled:activeBatch || !valid(n),'aria-label':'单独测速 · ' + name(n)}));
				}) : u.note('当前没有已保存的节点。')),
				u.toggle('启用批量延迟测试',flag('ss_basic_latency_val','1'),function (enabled) {
					u.set('ss_basic_latency_val',enabled ? '1' : '0',{base:text(u.saved('ss_basic_latency_val','1')),
						label:'批量延迟测试',page:'speed',describe:function (v) {return v === '1' ? '开启' : '关闭';}});
				},wired('ss_basic_latency_val')),
				u.form('speed'),
				tools(u.compat('speed','ss_basic_latency_val'),u.link('返回节点库','nodes')));
		}
		u.page('nodes',library);
		u.page('config',nodeConfig);
		u.page('profiles',subscriptions);
		u.page('imports',imports);
		u.page('speed',speed);
	});
})();
