/* UX-F · Node library, local node editing, import, subscriptions & latency. */
(function () {
	'use strict';

	window.Fss4UX.register(function (u) {
		var win = u.win, lib = win.Fss4Nodes, editor = win.Fss4NodeEditor;
		var sub = win.Fss4Subscribe, imp = win.Fss4Imports, edition = u.lite ? 'lite' : 'full';
		var el = u.el, btn = u.btn, stack = u.stack, row = u.row, box = u.box, tag = u.tag;
		var filters = {text: '', source: '', kind: 'all', view: '', scroll: 0};
		var privacy = {hideName: false, hideServer: false}, serial = 0, selected = '';
		var cache = null, cacheSig = '', profileRead = {version: 0, status: '', kv: null};
		var profiles = [], importState = null, fileGeneration = 0, usageSnapshot = null;

		function text(s) { return s == null ? '' : String(s); }
		function own(obj, k) { return Object.prototype.hasOwnProperty.call(obj, k); }
		function tools() { return el('div', {class: 'tools'}, Array.prototype.slice.call(arguments)); }
		function quiet(t) { return el('span', {class: 'sub'}, t); }
		function bold(t) { return el('strong', {}, t); }
		function wired(key) { return {'data-ux-field': key, id: 'ux-' + key}; }
		function prefFlag(key, def) { return String(u.pref ? u.pref(key, def) : u.saved(key, def)) === '1'; }
		function hideServer() { return privacy.hideServer || (prefFlag('ss_basic_noserver', '0') && !privacy.revealServer); }
		function name(n) {
			if (privacy.hideName) return n.identityMissing && n.uid === n.locator ? '待确认节点' : '节点 ' + n.locator;
			return n.name + (n.hasDuplicateName ? ' · ' + origin(n) + ' ' + n.locator : '');
		}
		function host(n) { return hideServer() ? '' : n.server; }
		function kv() { return Object.assign({}, u.db(), u.fss()); }
		function subscription(n) { return n.source !== 'local' && n.source !== 'manual'; }
		function origin(n) { return subscription(n) ? '订阅节点' : '本地节点'; }
		function code(n) { return JSON.stringify([n.sessionUid || n.uid, n.source, n.identity]); }
		function valid(n) { return n && n.identityState === 'valid' && !n.orphan; }

		// Fast signature over node-relevant keys only, avoiding full DB JSON.stringify on every render.
		function nodeSignature() {
			var db = u.db(), fss = u.fss();
			if (String(fss.fss_data_schema || db.fss_data_schema) === '2') {
				var parts = ['2', text(fss.fss_node_order), text(db.ss_basic_anytls_udp)];
				// The library also parses unlisted nodes and trims order tokens.
				Object.keys(fss).forEach(function (k) {
					if (/^fss_node_[0-9]{1,9}$/.test(k)) parts.push(k + ':' + text(fss[k]));
				});
				return parts.join('|');
			}
			var s1 = ['1', text(db.ss_basic_anytls_udp)];
			Object.keys(db).forEach(function (k) {
				if (k.indexOf('ssconf_basic_') === 0) s1.push(k + '=' + text(db[k]));
			});
			return s1.join('|');
		}
		function savedNodes() {
			var sig = nodeSignature();
			if (sig !== cacheSig) {
				var raw = kv(), before = Object.create(null);
				(cache || []).forEach(function (n) { before[n.uid] = n; });
				cache = lib.parseLibraryNodes(raw, {edition: edition, anytlsUdp: raw.ss_basic_anytls_udp}).nodes;
				cache.forEach(function (n) {
					var old = before[n.uid];
					if (n.uidFallback) {
						n.sessionUid = old && old.uidFallback && old.source === n.source &&
							JSON.stringify(n._doc) === JSON.stringify(old._doc) ? old.sessionUid : 'anonymous-' + (++serial);
					}
					n.key = old && code(n) === code(old) ? old.key : 'record-' + (++serial);
				});
				cacheSig = sig;
			}
			return cache;
		}
		u.state.onNodePageLeave = function (from, to) {
			if (from === to) return;
			privacy.revealServer = false;
			if (from === 'imports') { fileGeneration++; importState = null; }
		};
		u.state.nodes = function () {
			return savedNodes().map(function (n) {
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
					l3Meta: l3, temporary: !!n.uidFallback
				};
			});
		};
		function refs(n, list) {
			var id = text(n.locator), result = typeof u.state.references === 'function' ?
				u.state.references(id, usageSnapshot).slice() : [];
			list.forEach(function (other) {
				if (text(other.dialerProxyRaw) === id) result.push(name(other) + ' 的前置');
			});
			var draft = u.get('diagnosis.backup');
			if (draft && draft.id && (text(draft.id) === id || (draft.uid && draft.uid === n.uid))) result.push('备用（草稿）');
			var backup = text(u.fss().fss_data_schema) === '2' ? 'fss_node_failover_backup' : 'ss_failover_s4_3';
			[[backup,'备用'],['ss_basic_block_webrtc_node','WebRTC']].forEach(function (pair) {
				if (text(u.get(pair[0], u.fss()[pair[0]] || u.saved(pair[0]))) === id) result.push(pair[1]);
			});
			return result.filter(function (r, i) { return result.indexOf(r) === i; });
		}
		function delay(n) {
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
				if (secret === 'hideServer' && prefFlag('ss_basic_noserver', '0')) {
					privacy.hideServer = false;
					privacy.revealServer = hidden;
				} else privacy[secret] = !hidden;
				u.render();
			}, 'sm ghost');
		}
		// Generate only after reveal. Only the visible dialog owns the URI.
		function shareUri(n) {
			var d = n._doc || {}, t = n.typeStr, input = n, expected = d, res;
			if (!imp || d.xray_xhttp_extra || d.trojan_plugin || d.trojan_obfs === 'websocket' ||
				d.v2ray_mux_enable === '1' || d.v2ray_kcp_seed || d.v2ray_grpc_authority || d.xray_kcp_seed ||
				(t === '8' && (d.hy2_up || d.hy2_dl || (d.hy2_cg && d.hy2_cg !== 'bbr')))) return '';
			if (t === '1') {
				// The shared SSR builder expects encoded password input. Local
				// schema 2 deliberately stores the original password, including '='.
				if (d._b64_mode === 'raw') {
					input = Object.assign({},n,{_doc:Object.assign({},d,{group:'',password:imp.encodeBase64Utf8(d.password)})});
				} else input = Object.assign({},n,{_doc:Object.assign({},d,{group:''})});
			}
			res = lib.buildStandardShareUri(input);
			if (!res.ok || !res.uri) return '';
			var uri = res.uri;
			if (t === '3') {
				var decoded = JSON.parse(imp.decodeBase64Utf8Once(uri.slice(8))), alpn = [];
				decoded.scy = d.v2ray_security || 'auto';
				if (text(d.v2ray_network_security_alpn_h2) === '1') alpn.push('h2');
				if (text(d.v2ray_network_security_alpn_http) === '1') alpn.push('http/1.1');
				if (alpn.length) decoded.alpn = alpn.join(',');
				if (text(d.v2ray_network_security_ai) === '1') decoded.allowInsecure = true;
				uri = 'vmess://' + imp.encodeBase64Utf8(JSON.stringify(decoded));
			}
			if (t === '8' && (d.hy2_vcn || d.hy2_tfo === '1')) {
				var parts = uri.split('#');
				parts[0] += (parts[0].indexOf('?') === -1 ? '?' : '&') +
					[d.hy2_vcn && 'vcn=' + encodeURIComponent(d.hy2_vcn),d.hy2_tfo === '1' && 'tfo=1'].filter(Boolean).join('&');
				uri = parts.join('#');
			}
			var parsed = imp.parseSingleUriLine(uri);
			if (!parsed || !parsed.ok || !parsed.node || text(parsed.node.type) !== t || !importOptions(parsed,uri)) return '';
			if (t === '7') {
				var oldRelay = tuicRelay(d.tuic_json), outRelay = tuicRelay(parsed.node.tuic_json);
				if (!oldRelay || !outRelay || Object.keys(oldRelay).some(function (key) {
					return key === 'skip_cert_verify' ? !!oldRelay[key] !== !!outRelay[key] :
						JSON.stringify(oldRelay[key]) !== JSON.stringify(outRelay[key]);
				})) return '';
			} else if (d._b64_mode === 'raw') {
				var keys = ['name','server','port','password','method','rss_protocol_param','v2ray_uuid','v2ray_security',
					'xray_uuid','xray_xhttp_mode','xray_network_path','xray_publickey','xray_shortid','xray_pcs','xray_vcn',
					'trojan_uuid','trojan_pcs','trojan_vcn','naive_user','naive_pass','hy2_pass','hy2_obfs_pass','anytls_pass'];
				if (keys.some(function (key) {
					return own(parsed.node,key) && text(expected[key]) && text(expected[key]) !== text(parsed.node[key]);
				})) return '';
			}
			return uri;
		}
		function share(n) {
			if (!prefFlag('ss_basic_qrcode', '1')) return u.toast('已关闭二维码与分享。');
			if (!valid(n) || n.typeStr === '10') {
				u.toast('受限或含私钥的隧道节点不支持标准分享。'); return;
			}
			var eligible = lib.checkShareEligibility(n, {ss_basic_qrcode: '1'}, {hideName: false, hideServer: false});
			if (!eligible.allowed) { u.toast('当前协议或参数不支持标准分享。'); return; }
			var masked = privacy.hideName || hideServer();
			function renderQr() {
				if (!prefFlag('ss_basic_qrcode', '1') || savedNodes().indexOf(n) < 0) {
					u.close(); return u.toast('请重新核对节点和分享偏好。');
				}
				var value = '';
				try { value = shareUri(n); } catch (_) { value = ''; }
				if (!value) return u.modal('无法分享',u.note('当前参数不能完整转换为标准链接。','warn'),[u.cancel()]);
				var qr = el('div', {class: 'ux-node-qr'}), uri = el('textarea', {readOnly:true,value:value, rows:3,
					autocomplete:'off',spellcheck:'false','aria-label':'分享链接'}), message = el('span', {role:'status',class:'sub'});
				function dispose() { value = ''; uri.value = ''; qr.textContent = ''; }
				function current() {
					return !!value && win.document.body.contains(qr) && prefFlag('ss_basic_qrcode','1') && savedNodes().indexOf(n) >= 0;
				}
				function select() {
					if (!current()) { dispose(); u.close(); u.toast('节点或分享偏好已变化。'); return false; }
					uri.focus(); uri.select(); return true;
				}
				function copy() {
					if (!select()) return;
					function done() { if (current()) message.textContent = '已复制。'; }
					function manual() { if (current()) message.textContent = '请手动复制已选中的链接。'; }
					try {
						var clipboard = win.navigator && win.navigator.clipboard;
						if (clipboard && clipboard.writeText) return clipboard.writeText(value).then(done,manual);
						if (win.document.execCommand && win.document.execCommand('copy')) return done();
					} catch (_) {}
					manual();
				}
				u.modal('二维码与分享 · ' + n.name, stack(qr, uri, message),
					[u.cancel(),btn('选中链接',select),btn('复制链接',copy,'primary')],dispose);
				function draw() {
					if (!current() || !win.QRCode) return;
					try { new win.QRCode(qr, {text:value,width:190,height:190}); }
					catch (error) { qr.textContent = '无法生成二维码，请直接复制链接。'; }
				}
				if (win.QRCode) draw();
				else if (typeof win.require === 'function') win.require(['/res/qrcode.js'], draw);
				else qr.textContent = '请直接复制下方分享链接。';
			}
			if (!masked) return renderQr();
			u.modal('二维码与分享', stack(u.note('当前处于隐私隐藏状态，分享内容包含节点地址与凭据。', 'warn')),
				[u.cancel(), btn('显示二维码与链接', renderQr, 'primary')]);
		}
		function usageDialog(n) {
			selected = n.uid;
			var a = refs(n, savedNodes()), assignable = valid(n), split = text(u.saved('ss_basic_mode')) === '7';
			var reason = !assignable ? (n.capabilities.unsupportedInLite ? '需要 Full 包，原配置已保留。' : '节点身份待确认，请核对订阅。') :
				!n.shuntCompatible ? '此协议仅支持单节点模式，不可作为分流出口。' : '';
			var rules = assignable && n.shuntCompatible && u.state.retargetableRules ? u.state.retargetableRules() : [];
			var quickBox = null;
			if (rules.length && u.state.openRetarget) {
				var pickedRule = rules[0].id, pickedFamily = rules[0].v4 ? '4' : '6';
				var famSelect = u.select([['4', 'IPv4'], ['6', 'IPv6']], pickedFamily, function (v) { pickedFamily = v; }, {'aria-label': '地址族'});
				function syncFam() {
					var r = rules.filter(function (x) { return x.id === pickedRule; })[0] || rules[0];
					famSelect.hidden = !(r.v4 && r.v6);
					pickedFamily = r.v4 ? '4' : '6';
					famSelect.value = pickedFamily;
				}
				syncFam();
				quickBox = box(stack(bold('快速设为分流出口'),
					row(u.select(rules.map(function (r) { return [r.id, r.name]; }), pickedRule, function (v) {
						pickedRule = v; syncFam();
					}, {'aria-label': '选择分流规则'}), famSelect,
					btn('更换出口', function () { u.state.openRetarget(pickedRule, text(n.locator), pickedFamily); }, 'primary sm'))));
			}
			u.modal('节点详情', stack(
				row(bold(name(n)), tag(n.protocolName)),
				quiet([host(n), origin(n), delay(n)].filter(Boolean).join(' · ')),
				box(u.line('当前引用', a.length ? a.join('、') : '暂无引用'),
					u.line('分流与前置', reason || (n.capabilities.front ? '可用于分流和前置' : '可用于分流，不可作为前置'))),
				reason ? u.note(reason, 'warn') : null,
				assignable && !n.uidFallback && (!split || n.shuntCompatible) && u.state.openExit ?
					btn(split ? '设为未命中出口' : '设为当前节点', function () {
						u.state.openExit(text(n.locator), n.uid);
					}, 'primary sm') : null,
				quickBox,
				tools(
					btn('查看参数', function () { u.close(); u.go('config', {node: text(n.locator)}); }, 'sm ghost'),
					editControl(n),
					prefFlag('ss_basic_qrcode', '1') ? btn('二维码与分享', function () { share(n); }, 'sm ghost') : null,
					localWrite() ? removeControl(n) : u.compat('config', null, '在兼容管理中编辑 / 删除', 'sm ghost'))),
				[u.cancel(), u.link('订阅档案', 'profiles')]);
		}
		// Stage a permutation of the existing identities, never drag a node record or a URI.
		function editOrder() {
			var raw = kv(), before = text(raw.fss_node_order), all = savedNodes();
			var ids = all.map(function (n) { return text(n.locator); });
			var byUid = Object.create(null), hash = win.Fss4Dualstack && win.Fss4Dualstack.sha256Hex;
			if (text(raw.fss_data_schema) !== '2' || !prefFlag('ss_basic_dragable', '1') ||
				!hash || before !== ids.join(',') || all.some(function (n) {
					if (!valid(n) || !n.identity || n.uidFallback || own(byUid, n.uid)) return true;
					byUid[n.uid] = n;
					return false;
				})) return u.toast('请先核对节点身份与顺序。');
			var binding = hash(ids.map(function (id) { return hash(raw['fss_node_' + id]); }).join(','));
			raw.ss_basic_dragable = '1';
			// The candidate comparison follows the effective default after migration.
			if (text(raw.ss_basic_mode) === '7' && text(raw.ss_basic_shunt_unified) === '1') {
				raw.fss_node_current = raw.ss_basic_shunt_default_node;
			}
			var store = lib.createNodeLibraryStore({kv:raw, edition:edition});
			var order = all.map(function (n) { return n.uid; }), dragging = null;
			var panel = stack(), submit = btn('核对顺序', review, 'primary', {disabled:true});
			function move(from, to) {
				if (from == null || from === to || to < 0 || to >= order.length) return;
				var next = order.slice();
				next.splice(to, 0, next.splice(from, 1)[0]);
				var result = store.reorderPersistentOrder(next);
				if (!result.ok) return u.toast('节点顺序有冲突，请重新读取。');
				order = next;
				submit.disabled = !result.dirty;
				draw();
				u.focus('ux-order-' + to);
			}
			function draw() {
				panel.textContent = '';
				order.forEach(function (uid, idx) {
					var title = name(byUid[uid]);
					function step(label, pos) {
						return btn(label, function () { move(idx, pos); }, 'sm ghost',
							{'aria-label':label + ' ' + title, disabled:pos < 0 || pos >= order.length});
					}
					panel.appendChild(el('div', {class:'row ux-node-sort', id:'ux-order-' + idx, tabindex:'-1',
						draggable:'true', ondragstart:function (ev) {
							dragging = idx;
							ev.dataTransfer.effectAllowed = 'move';
							ev.dataTransfer.setData('text/plain', 'move');
						}, ondragend:function () { dragging = null; },
						ondragover:function (ev) { if (dragging != null) ev.preventDefault(); },
						ondrop:function (ev) { ev.preventDefault(); move(dragging, idx); dragging = null; }},
						bold((idx + 1) + '. ' + title), tools(step('上移', idx - 1), step('下移', idx + 1))));
				});
			}
			function review() {
				if (submit.disabled || !prefFlag('ss_basic_dragable', '1') || savedNodes() !== all) {
					u.close(); return u.toast('节点或偏好已变化，请重新排序。');
				}
				var staged = store.confirmOrderDraft();
				if (!staged.ok || staged.intent.before !== before || staged.intent.after === before) return u.toast('请核对排序。');
				var diff = staged.intent.nextFailoverCandidateDiff;
				function candidate(uid) { return byUid[uid] ? name(byUid[uid]) : '无可用候选'; }
				var lines = order.map(function (uid, idx) {
					return uid !== all[idx].uid ? u.line('第 ' + (idx + 1) + ' 位', name(byUid[uid])) : null;
				});
				if (diff.changed) lines.unshift(u.line('下一候选', candidate(diff.beforeCandidate) + ' → ' + candidate(diff.afterCandidate)));
				u.state.nativeAction({action:'order', params:{before:before, after:staged.intent.after, binding:binding},
					title:'路由器节点顺序', details:stack(lines), label:'确认保存顺序'});
			}
			draw();
			u.modal('调整节点顺序', panel, [u.cancel(), submit]);
		}
		u.state.orderControl = function () {
			if (!prefFlag('ss_basic_dragable', '1') || savedNodes().length < 2) return null;
			return text(u.fss().fss_data_schema) !== '2' ? quiet('旧版节点存储按编号排序。') :
				btn('调整节点顺序', editOrder, 'sm ghost', {disabled:!u.state.nativeAction});
		};
		function library() {
			var all = savedNodes();
			var pref = prefFlag('ss_basic_node_cards', '1');
			if (filters.preference !== pref) { filters.view = ''; filters.preference = pref; }
			var cards = filters.view ? filters.view === 'cards' : pref;
			var usages = Object.create(null), sources = [['', '全部来源']], known = Object.create(null);
			try {
				usageSnapshot = u.state.pathModel ? u.state.pathModel() : null;
				all.forEach(function (n) {
					usages[n.uid] = refs(n, all);
					if (!own(known, n.source)) {
						known[n.source] = String(sources.length);
						sources.push([known[n.source], subscription(n) ? '订阅来源 ' + sources.length : '本地添加']);
					}
				});
			} finally { usageSnapshot = null; }
			if (filters.source && !own(known, filters.source)) sources.push(['lost', '原来源已失效']);
			var list = el('div', {onscroll: function (e) { filters.scroll = e.target.scrollTop; }}), count = el('span', {class: 'sub', 'aria-live': 'polite'});
			function results() {
				var query = filters.text.trim().toLowerCase();
				var matches = all.filter(function (n) {
					var search = [name(n), host(n), n.protocolName, n.shortProtocol].join(' ').toLowerCase();
					if (search.indexOf(query) < 0 || (filters.source && filters.source !== n.source)) return false;
					if (filters.kind === 'used') return !!usages[n.uid].length;
					if (filters.kind === 'free') return !usages[n.uid].length;
					if (filters.kind === 'other') return !!n.singleNodeOnly;
					return true;
				});
				count.textContent = '命中 ' + matches.length + '/' + all.length;
				list.textContent = '';
				if (!matches.length) {
					list.appendChild(all.length ? row(u.note('没有符合条件的节点。'), btn('清除筛选', function () {
						filters.text = filters.source = ''; switchFilter('kind', 'all');
					}, 'link')) : u.note('暂无节点。'));
					return;
				}
				list.className = 'ux-node-results ' + (cards ? 'grid' : 'stack compact');
				var max = Math.max(10, Math.min(27, Number(u.pref ? u.pref('ss_basic_row', '15') : u.saved('ss_basic_row', '15')) || 15));
				list.style.maxHeight = (cards ? 144 * Math.ceil(max / 2) : 66 * max) + 'px';
				matches.forEach(function (n) {
					var usage = usages[n.uid], title = name(n);
					var badges = usage.length ? usage.slice(0, 3).map(function (t) { return tag(t, 'ok'); }) :
						[tag(!valid(n) ? n.identityLabel : n.singleNodeOnly ? '仅单节点' : '暂无引用', valid(n) ? '' : 'warn')];
					if (usage.length > 3) badges.push(tag('+' + (usage.length - 3)));
					if (!valid(n) && usage.length) badges.push(tag(n.identityLabel, 'warn'));
					var card = btn('', function () { usageDialog(n); }, 'ux-node-card', {
						id: 'ux-node-' + n.locator, 'aria-label': title + ' · 查看用途', 'aria-current': selected === n.uid ? 'true' : 'false'});
					[el('span', {class: 'row'}, bold(title), quiet('详情 ›')), quiet(host(n)),
						quiet(n.shortProtocol + ' · ' + origin(n) + ' · ' + delay(n)), el('span', {class: 'tools'}, badges)].forEach(function (v) {
						card.appendChild(v);
					});
					list.appendChild(card);
				});
			}
			var search = el('input', {type: 'search', value: filters.text, placeholder: '查名称、地址或协议', 'aria-label': '查名称、地址或协议',
				oninput: function (e) { filters.scroll = 0; filters.text = e.target.value; results(); }});
			results();
			if (filters.scroll) win.requestAnimationFrame(function () { list.scrollTop = filters.scroll; });
			return stack(u.top('节点与订阅', all.length + ' 个节点 · ' + all.filter(function (n) { return valid(n) && n.shuntCompatible; }).length + ' 个可用于分流',
					addControl()),
				row(tools(u.link('订阅档案', 'profiles'), u.link('导入预检', 'imports'), u.link('显示与排序', 'prefs'), u.state.orderControl()),
					tools(privacyBtn('hideName', '名称'), privacyBtn('hideServer', '地址'))),
				el('div', {class: 'ux-node-search'}, search, u.select(sources, known[filters.source] || (filters.source ? 'lost' : ''), function (v) {
					var key = Object.keys(known).filter(function (id) { return known[id] === v; })[0];
					switchFilter('source', key || '');
				}, {'aria-label': '来源'}), btn(cards ? '列表' : '卡片', function () { switchFilter('view', cards ? 'list' : 'cards'); }, 'ghost')),
				row(tabs([['all', '全部'], ['used', '有引用'], ['free', '未引用'], ['other', '仅单节点']], filters.kind,
					function (v) { switchFilter('kind', v); }), count),
				list);
		}

		// The editor owns validation, visibility and protocol defaults. Only changed
		// local fields cross the bridge on edit. Never reconstruct a node from its
		// redacted view model or store credentials in the shared draft/history.
		var localTypes = ['4', '3', '0', '1', '5', '6', '7', '8', '9'];
		function localWrite() {
			return !!(editor && u.state.nativeAction && win.Fss4Dualstack && text(u.fss().fss_data_schema) === '2');
		}
		function supported(t) {
			return localTypes.indexOf(text(t)) >= 0 && !(u.lite && editor.PROTOCOLS[t].fullOnly);
		}
		function tuicRelay(raw) {
			try {
				var obj = JSON.parse(raw), relay = obj.relay;
				if (Object.keys(obj).length !== 1 || !relay || !relay.server || !relay.uuid || !relay.password ||
					Object.keys(relay).some(function (key) {
						return !/^(server|uuid|password|alpn|congestion_control|udp_relay_mode|skip_cert_verify)$/.test(key);
					}) || (relay.alpn && !Array.isArray(relay.alpn))) return null;
				return relay;
			} catch (_) { return null; }
		}
		function editable(n) {
			if (!localWrite() || !valid(n) || n.uidFallback || subscription(n) || !supported(n.typeStr) ||
				savedNodes().indexOf(n) < 0) return false;
			var doc = n._doc || {}, id = text(n.locator);
			if (doc._b64_mode !== 'raw' || text(doc.xray_use_json) === '1' || doc.xray_xhttp_extra || doc._dialer_proxy ||
				text(doc.v2ray_use_json) === '1' || (n.typeStr === '7' && !tuicRelay(doc.tuic_json)) ||
				(doc.xray_prot && doc.xray_prot !== 'vless') ||
				doc._clash_dialer_proxy_raw || doc._profile_id || doc._source_url_hash) return false;
			return [u.fss().fss_node_current, u.saved('ssconf_basic_node'), u.saved('ss_basic_shunt_default_node'),
				u.saved('ss_basic_shunt_default_dialer_node'), u.saved('ss_basic_proxy_ipv6_node')].map(text).indexOf(id) < 0 &&
				!refs(n, savedNodes()).length;
		}
		function editControl(n) {
			return editable(n) ? btn('编辑节点', function () { localEditor(n); }, 'sm primary') : null;
		}
		function removeControl(n) {
			if (!editable(n)) return null;
			var id = text(n.locator), hash = win.Fss4Dualstack.sha256Hex;
			var before = hash(u.fss()['fss_node_' + id] || '');
			return btn('删除节点',function () {
				var raw = u.fss(), all = savedNodes();
				function blocked(reason) { u.modal('暂不能删除',u.note(reason,'warn'),[u.cancel()]); }
				if (u.items().length) return blocked('请先处理未保存的改动。');
				if (all.length < 2) return blocked('请先保留一个可用节点。');
				if (!editable(n) || !n.identity || !n.uid || hash(raw['fss_node_' + id] || '') !== before ||
					text(raw.fss_node_order) !== all.map(function (item) { return item.locator; }).join(',') ||
					all.some(function (item) { return item !== n && (item.uid === n.uid || item.identity === n.identity ||
						item.dialerProxyIdentity === n.identity); }))
					return blocked('请同步节点列表并核对引用。');
				u.state.nativeAction({action:'removeNode',params:{id:id,identity:n.identity,uid:n.uid,before:before},
					title:'确认删除节点',label:'确认删除',details:box(u.line('节点',name(n)),u.line('协议',n.protocolName),
						u.line('当前引用','无'),u.note('将从本地节点库移除。','warn')),
					onSuccess:function () { selected = ''; filters.scroll = 0; u.go('nodes'); }});
			},'ghost sm');
		}
		function addControl() {
			return localWrite() ? btn('新增节点', u.state.newNode, 'primary sm') :
				u.compat('nodes', null, '新增 / 管理节点', 'primary sm');
		}
		u.state.newNode = function () {
			if (!localWrite()) return u.go('config');
			localEditor(null);
		};
		// Retain just the import generation and line in the task callback.
		// Do not close over the editor, raw file, password fields or URL.
		function nodeSaved(batch) {
			return function (reply) {
				filters.text = filters.source = ''; filters.kind = 'all'; filters.scroll = 0;
				if (batch && (batch.gen !== fileGeneration || !importState || u.route() !== 'imports')) return;
				if (batch && batch.more) {
					importState.done[batch.line] = true;
					importState.lastId = reply.nodeId;
					return;
				}
				if (batch) newImport('uri');
				u.go('config', {node:text(reply.nodeId)});
			};
		}
		function localEditor(n, imported, batch) {
			var source = u.fss(), id = n ? text(n.locator) : text(source.fss_node_next_id);
			if (!id || id === '0') id = text(text(source.fss_node_order).split(',').reduce(function (max, s) {
				return Math.max(max, Number(s));
			}, 0) + 1);
			if (!localWrite() || !/^[1-9][0-9]{0,8}$/.test(id) || (n ? !editable(n) : own(source, 'fss_node_' + id))) {
				return u.toast('节点列表已变化，请同步配置。');
			}
			var before = n ? win.Fss4Dualstack.sha256Hex(source['fss_node_' + id]) : '';
			var fields = editor.TABLE_ONLY_FIELDS.concat(editor.SYNONYM_FIELDS).filter(function (f) {
				return /^(mode|name|server|port|method|password|ss_obfs|ss_obfs_host|(?:xray|trojan|hy2|anytls|rss|v2ray|naive)_.+)$/.test(f.canonical) &&
					!/^(xray|v2ray)_(use_json|json|show)$/.test(f.canonical);
			});
			var type = n ? n.typeStr : imported ? text(imported.type) : '4', changed = Object.create(null), store, relay;
			function rejectImport() {
				u.modal('无法完整导入', u.note('此节点包含不支持的参数，未保存。','warn'), [u.cancel()]);
			}
			function begin() {
				store = editor.createNodeEditorStore({kv:kv(), edition:edition});
				if (!supported(type) || !(n ? store.openEdit({uid:n.uid,locator:n.locator}) : store.openAdd(Number(type))).ok)
					return u.toast('无法编辑此节点。');
				if (type === '7') {
					relay = n || imported ? tuicRelay((n ? n._doc : imported).tuic_json) : {server:''};
					if (!relay) return rejectImport();
					if (imported) {
						changed.tuic_uuid = relay.uuid;
						changed.tuic_password = relay.password;
					}
				}
				if (imported) {
					var rejected = Object.keys(imported).some(function (k) {
						if (k === 'type' || !text(imported[k])) return false;
						if (type === '7' && /^(tuic_json|_tuic_uuid|_tuic_pass|server|port)$/.test(k)) return false;
						if (/^(6|8|9)$/.test(type) && /^(server|port)$/.test(k))
							return text(imported[k]) !== text(imported[({'6':'naive_', '8':'hy2_', '9':'anytls_'})[type] + k]);
						return !fields.some(function (fd) { return fd.canonical === k; }) || !set(k, text(imported[k]));
					});
					var visible = store.getViewModel().visibility.visible;
					if (rejected || Object.keys(changed).some(function (k) {
						return !/^tuic_/.test(k) && !visible[k] && !/^(0|none)$/.test(changed[k]);
					})) return rejectImport();
				}
				draw();
			}
			function set(k, value) {
				var applied = store.setField(k, value);
				if (!applied.ok || applied.maskIgnored) { delete changed[k]; return false; }
				changed[k] = applied.value == null ? value : text(applied.value);
				return true;
			}
			function tuicControls(controls) {
				function input(k, label, value, secret) {
					var attrs = wired('local-' + k);
					if (secret) {
						attrs.type = 'password'; attrs.autocomplete = 'new-password';
						attrs.placeholder = n ? '留空保留原值' : '请输入';
					}
					attrs.oninput = function (e) { changed[k] = e.target.value; };
					controls.push(u.field(label,u.input(own(changed,k) ? changed[k] : value,null,attrs)));
				}
				function select(k, label, choices) {
					var key = 'tuic_' + k;
					controls.push(u.field(label,u.select(choices,own(changed,key) ? changed[key] : relay[k] || '',
						function (v) { changed[key] = v; },wired('local-' + key))));
				}
				input('tuic_server','服务器（主机:端口）',relay.server);
				input('tuic_uuid','UUID','',true);
				input('tuic_password','密码','',true);
				input('tuic_alpn','ALPN（逗号分隔）',(relay.alpn || []).join(','));
				select('congestion_control','拥塞控制',[['','默认'],['bbr','BBR'],['cubic','CUBIC'],['new_reno','New Reno']]);
				select('udp_relay_mode','UDP 中继',[['','默认'],['native','Native'],['quic','QUIC']]);
				controls.push(u.toggle('跳过证书验证', own(changed,'tuic_skip_cert_verify') ?
					changed.tuic_skip_cert_verify === '1' : !!relay.skip_cert_verify,
					function (v) { changed.tuic_skip_cert_verify = v ? '1' : '0'; },wired('local-tuic_skip_cert_verify')));
			}
			function tuicPatch(patch) {
				['server','uuid','password','alpn','congestion_control','udp_relay_mode','skip_cert_verify'].forEach(function (k) {
					var key = 'tuic_' + k;
					if (!own(changed,key) && (n || !own(relay,k))) return;
					var value = own(changed,key) ? changed[key] : k === 'alpn' ? relay.alpn.join(',') :
						k === 'skip_cert_verify' ? (relay[k] ? '1' : '0') : relay[k];
					if (n && !value && /^(uuid|password)$/.test(k)) return;
					patch[key] = value;
				});
				if (patch.tuic_server != null || !n) {
					var parts = /^(\[[0-9a-fA-F:]+\]|[\w.-]+):([1-9]\d{0,4})$/.exec(patch.tuic_server || '');
					if (!parts || Number(parts[2]) > 65535) return '请填写主机和端口。';
				}
				if ((!n || patch.tuic_uuid) && !uuidFormat(patch.tuic_uuid)) return '请填写有效的 UUID。';
				if ((!n && !patch.tuic_password) || editor.isDisplayMask(patch.tuic_password)) return '请填写 TUIC 密码。';
				if (patch.tuic_alpn && !/^[A-Za-z0-9./_-]+(,[A-Za-z0-9./_-]+)*$/.test(patch.tuic_alpn)) return '请核对 ALPN。';
				if (!n) store.setField('tuic_json',JSON.stringify({relay:{server:patch.tuic_server,
					uuid:patch.tuic_uuid,password:patch.tuic_password}}));
			}
			function uuidFormat(value) { return /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(value || ''); }
			function draw() {
				var vm = store.getViewModel(), controls = [];
				if (!n && !imported) controls.push(u.field('协议', u.select(localTypes.filter(supported).map(function (t) {
					return [t, editor.PROTOCOLS[t].shortName];
				}), type, function (v) {
					if (Object.keys(changed).length) return u.modal('切换协议', u.note('将清空当前输入。'),
						[btn('返回编辑', draw), btn('切换协议', switchType, 'primary')], draw);
					switchType();
					function switchType() { type = v; changed = Object.create(null); begin(); }
				}, wired('local-type'))));
				fields.forEach(function (fd) {
					var k = fd.canonical;
					if (!vm.visibility.visible[k]) return;
					var attrs = wired('local-' + k), label = vm.visibility.dynamicLabels[k] || fd.label, value = vm.fields[k];
					function choose(v) {
						if (set(k,v)) {
							draw();
							u.focus(attrs.id);
						}
					}
					if (fd.kind === 'checkbox') {
						controls.push(u.toggle(label, value === '1', function (on) { choose(on ? '1' : ''); }, attrs));
					} else if (fd.kind === 'select') {
						controls.push(u.field(label, u.select(editor.OPTIONS[fd.optionsKey].map(function (o) {
							return Array.isArray(o) ? o : [o, o || '默认'];
						}), value, choose, attrs)));
					} else {
						attrs.oninput = function (e) { set(k, e.target.value); };
						if (fd.sensitive || k === 'naive_user') {
							attrs.type = 'password'; attrs.autocomplete = 'new-password';
							attrs.placeholder = fd.sensitive ? vm.secretStatus[k].displayPlaceholder : n ? '留空保留原值' : '请输入';
							value = '';
						}
						controls.push(u.field(label, u.input(own(changed,k) ? changed[k] : value, null, attrs)));
					}
				});
				if (type === '7') tuicControls(controls);
				u.modal(n ? '编辑节点' : imported ? '导入节点' : '新增节点',
					el('div', {class:'ux-node-editor'}, controls, el('div', {id:'ux-local-error', role:'alert'})),
					[u.cancel(), btn('核对节点', review, 'primary')]);
			}
			function review() {
				function error(message) { win.document.getElementById('ux-local-error').textContent = message; }
				if (batch && (batch.gen !== fileGeneration || !importState || importState.done[batch.line]))
					return error('内容已变化，请重新检查。');
				var patch = {type:type}, invalid = type === '7' && tuicPatch(patch);
				if (invalid) return error(invalid);
				var validation = store.validate(), vm = store.getViewModel();
				if (validation.errors.length) return error(validation.errors[0].message);
				if (n && (!editable(n) || win.Fss4Dualstack.sha256Hex(u.fss()['fss_node_' + id] || '') !== before))
					return error('节点已变化，请同步后重试。');
				fields.forEach(function (fd) {
					var k = fd.canonical;
					if (!vm.visibility.visible[k]) return;
					if (fd.sensitive || k === 'naive_user') {
						if (changed[k]) patch[k] = changed[k];
					} else if (fd.kind === 'checkbox') {
						// The editor also clears mutually exclusive ALPN flags.
						patch[k] = vm.fields[k] === '1' ? '1' : '0';
					} else if (own(changed,k)) patch[k] = changed[k];
					else if (!n) patch[k] = text(vm.fields[k]);
				});
				if (n && !Object.keys(changed).length) return error('没有改动。');
				if ((patch.v2ray_uuid && !uuidFormat(patch.v2ray_uuid)) || (patch.xray_uuid && !uuidFormat(patch.xray_uuid)))
					return error('请填写有效的 UUID。');
				if (type === '8' && patch.hy2_port && !/^[0-9]+$/.test(patch.hy2_port))
					return error('当前仅支持单一端口。');
				var lines = [u.line('协议', editor.PROTOCOLS[type].shortName), u.line('节点', privacy.hideName ? '已隐藏' :
					vm.fields.name), u.line('位置', n ? '更新本地节点' : '新增至节点库')];
				if (type === '4') lines.push(u.line('传输', [vm.fields.xray_network,
					vm.fields.xray_network === 'xhttp' && vm.fields.xray_xhttp_mode, vm.fields.xray_network_security,
					vm.visibility.visible.xray_network_security_alpn_h3 && vm.fields.xray_network_security_alpn_h3 === '1' && 'h3'].filter(Boolean).join(' · ')));
				if (patch.tuic_skip_cert_verify === '1' || patch.anytls_ai === '1')
					lines.push(u.note('已选择跳过证书验证，请确认服务器身份。','warn'));
				else if (Object.keys(patch).some(function (k) { return /_ai$/.test(k) && patch[k] === '1'; }))
					lines.push(u.note('内置 Xray 仍会验证证书。自签名证书请设置证书指纹。','warn'));
				u.state.nativeAction({action:'localNode', params:{id:id,before:before,at:text(Date.now()),fields:patch},
					title:n ? '确认修改节点' : '确认添加节点', details:box(lines), label:'确认保存',
					onSuccess:nodeSaved(batch)});
			}
			begin();
		}

		function nodeConfig() {
			var p = u.params(), requested = p.node || p.locator || '', uid = p.uid;
			var all = savedNodes(), target = null;
			if (requested || uid) {
				target = all.filter(function (n) {
					return (!uid || n.uid === uid || n.sessionUid === uid) && (!requested || text(n.locator) === requested);
				})[0];
			}
			if (target) {
				var store = editor.createNodeEditorStore({kv: kv(), edition: edition});
				var opened = valid(target) && store.openEdit({uid: target.uid, locator: target.locator}).ok;
				var vm = opened ? store.getViewModel() : null;
				var rows = [];
				if (vm) {
					var fieldList = editor.TABLE_ONLY_FIELDS.concat(editor.SYNONYM_FIELDS);
					fieldList.forEach(function (fd) {
						var k = fd.canonical;
						if (!vm.visibility.visible[k]) return;
						var labelText = vm.visibility.dynamicLabels[k] || fd.label;
						var privacyField = k === 'naive_user' || (k === 'name' && privacy.hideName) || (/_?server$/.test(k) && hideServer());
						var val = fd.sensitive || privacyField ? ((fd.sensitive ? vm.secretStatus[k].present : vm.fields[k]) ? '已设置（隐藏）' : '未设置') :
							(fd.kind === 'checkbox' ? (text(vm.fields[k]) === '1' ? '开启' : '关闭') : text(vm.fields[k]) || '未设置');
						rows.push(el('div', {class: 'line', 'data-ux-field': fd.tableId || fd.basicId, id: 'ux-' + (fd.basicId || fd.tableId)},
							el('span', {class: 'sub'}, labelText), el('div', {}, val)));
					});
				}
				return stack(
					u.top('节点配置 · ' + name(target), target.protocolName + ' · ' + origin(target),
						u.tools(u.link('返回节点库', 'nodes'), editControl(target) || u.compat('config', null, '在兼容管理中编辑', 'primary sm'))),
					!valid(target) ? u.note(target.capabilities.unsupportedInLite ? '该协议需要 Full 安装包。' : '节点身份待确认。', 'warn') : null,
					rows.length ? box(rows) : u.note('无法读取参数明细，请在兼容管理查看。'));
			}
			var protoCards = editor.FULL_TYPES.map(function (t) {
				var info = editor.PROTOCOLS[t], restricted = u.lite && info.fullOnly;
				return u.line(t === 10 ? 'L3 隧道 (WG / MASQUE)' : info.shortName,
					tag(restricted ? '仅 Full 支持' : '支持', restricted ? 'warn' : 'ok'));
			});
			return stack(
				u.top('节点配置', '当前安装包支持的协议概览',
					u.tools(u.link('节点库', 'nodes'), addControl())),
				box(protoCards));
		}

		function savedProfiles() {
			profiles = sub.extractProfilesFromKv(profileRead.kv || kv());
			return profiles;
		}
		function readProfiles() {
			var j = win.jQuery || win.$;
			if (!j || !j.ajax) { profileRead.status = 'unavailable'; return; }
			var gen = ++profileRead.version;
			profileRead.status = 'loading';
			function finish(value) {
				if (gen !== profileRead.version) return;
				var ok = value && typeof value === 'object' && !Array.isArray(value);
				profileRead.status = ok ? 'ready' : 'error';
				if (ok) profileRead.kv = value;
				if (u.route() === 'profiles') u.render();
			}
			j.ajax({url: '/_api/ss_subprof_', type: 'GET', dataType: 'json', cache: false, timeout: 10000,
				success: function (data) { finish(data && data.result && data.result[0]); }, error: function () { finish(null); }});
		}
		function scheduleInfo(p) {
			var s = {};
			Object.keys(p).forEach(function (k) { if (k.indexOf('schedule_') === 0) s[k.slice(9)] = p[k]; });
			var run = sub.computeNextRun(s);
			if (!p.enabled) return '档案已停用';
			if (!s.enabled) return '未启用计划';
			if (!run.scheduled) return '请检查计划参数';
			var zone = win.timezone || win.time_zone || '';
			return run.summary + ' · ' + (zone ? '路由器时区 ' + zone : '本机估算') +
				' · ' + new Date(run.nextRunMs).toLocaleString();
		}
		function timestamp(t) { return t && isFinite(Number(t)) ? new Date(Number(t) * 1000).toLocaleString() : '暂无记录'; }
		function displayUrl(p) { return p && p.urlMasked ? p.urlMasked.replace(/\[redacted\]/g, '•••') : ''; }
		function subscriptions() {
			if (!profileRead.status) readProfiles();
			var list = savedProfiles(), saved = savedNodes();
			return stack(
				u.top('订阅档案', '', u.tools(
					btn(profileRead.status === 'loading' ? '读取中…' : '刷新档案', readProfiles, 'sm ghost', {disabled: profileRead.status === 'loading'}),
					u.compat('profiles', 'open_subscription_manager', '在兼容管理中管理 / 同步', 'primary sm'))),
				profileRead.status === 'loading' && !list.length ? u.note('正在读取已保存的订阅档案…') : null,
				profileRead.status === 'error' ? row(u.note('档案读取失败。', 'warn'), btn('重试', readProfiles, 'sm')) : null,
				list.length ? list.map(function (p) {
					var count = saved.filter(function (n) { return n.source === p.id; }).length;
					return box(row(bold(p.name), tag(p.enabled ? '已启用' : '已停用', p.enabled ? 'ok' : '')),
						quiet((displayUrl(p) || '未设置链接') + ' · ' + count + ' 个节点'),
						u.line('最近同步', p.last_error_ts > p.last_ok_ts ? '失败 · ' + timestamp(p.last_error_ts) : timestamp(p.last_ok_ts)),
						u.line('定时更新', scheduleInfo(p)));
				}) : (profileRead.status === 'ready' ? u.note('尚未添加订阅档案。') : null),
				tools(u.link('导入预检', 'imports'), u.link('订阅默认值', 'defaults'), u.link('订阅日志', 'logs', {tabName: 'subscription'})));
		}

		// Local preflight, followed by one explicit confirmation per selected row.
		function newImport(tab) {
			fileGeneration++;
			importState = {tab: tab, text: '', file: '', busy: false, error: '', reading: false, login: null, done:{}};
		}
		function readFile(ctx, file) {
			var gen = ++fileGeneration;
			ctx.done = {}; ctx.lastId = '';
			if (!file || !/\.(yaml|yml|txt)$/i.test(file.name) || file.size < 1 || file.size > imp.MAX_FILE_BYTES) {
				ctx.text = ctx.file = ''; ctx.busy = false; ctx.error = '请选择不超过 4 MB 的 YAML、YML 或 TXT 文件。'; u.render(); return;
			}
			ctx.error = ''; ctx.busy = true; ctx.file = file.name; ctx.text = ''; u.render();
			var reader = new win.FileReader();
			function complete(error) {
				if (gen !== fileGeneration || ctx !== importState || u.route() !== 'imports') return;
				ctx.busy = false; ctx.text = error ? '' : text(reader.result);
				ctx.error = error ? '无法读取此文件，请重新选择。' : ''; u.render();
			}
			reader.onload = function () { complete(false); }; reader.onerror = function () { complete(true); };
			reader.readAsText(file);
		}
		// The legacy import classifier accepts extensions that the editor cannot
		// persist. Decline those records rather than silently dropping options.
		function onlyOptions(obj, keys) {
			return !obj || Object.keys(obj).every(function (k) {
				return obj[k] === '' || keys.split(' ').indexOf(k) >= 0;
			});
		}
		function importOptions(parsed, raw, yaml) {
			var n = parsed.node, t = text(n.type), opts = Object.create(null), extra, line, doc;
			var tls = ' skip-cert-verify allowInsecure', v = tls + ' uuid network ws-opts grpc-opts tls servername sni alpn';
			if (yaml) {
				extra = {
					'0':'password cipher method plugin plugin-opts',
					'1':'password cipher method protocol protocol-param obfs obfs-param',
					'3':'alterId cipher' + v,
					'4':'flow encryption xhttp-opts splithttp-opts reality-opts pcs fingerprint_sha256 pinned-peer-cert-sha256 vcn client-fingerprint' + v,
					'5':'password sni servername pcs pinned-peer-cert-sha256 vcn tfo' + tls,
					'6':'scheme protocol username user password',
					'7':'password uuid alpn congestion-controller udp-relay-mode' + tls,
					'8':'password obfs obfs-password sni tfo pcs pin-sha256 fingerprint vcn up down' + tls,
					'9':'password sni' + tls
				}[t];
				if (!onlyOptions(yaml,'type name server port ' + extra) ||
					(yaml.plugin && !/^(obfs|simple-obfs|obfs-local)$/.test(yaml.plugin)) ||
					!onlyOptions(yaml['plugin-opts'],'mode host') || !onlyOptions(yaml['grpc-opts'],'grpc-service-name') ||
					!onlyOptions(yaml['xhttp-opts'],'mode host path') || !onlyOptions(yaml['splithttp-opts'],'mode host path') ||
					!onlyOptions(yaml['reality-opts'],'public-key short-id') || !onlyOptions(yaml['ws-opts'],'headers path') ||
					(yaml['ws-opts'] && !onlyOptions(yaml['ws-opts'].headers,'Host'))) return false;
				opts.udp_relay_mode = yaml['udp-relay-mode'];
			} else {
				line = raw.split('#')[0].replace(/^[^:]+:\/\//,'');
				if (t === '3' && line.indexOf('@') < 0) {
					try { doc = JSON.parse(imp.decodeBase64Utf8Once(line)); } catch (_) { return false; }
					return onlyOptions(doc,'v ps name add server port id uuid net tls sni host alpn allowInsecure insecure aid scy security type path') &&
						(!doc.tls || /^(tls|none)$/.test(doc.tls)) && (!doc.alpn || /^(h2|http\/1\.1)(,(h2|http\/1\.1))*$/.test(doc.alpn));
				}
				if (t === '1') line = text(imp.decodeBase64Utf8Once(line));
				if (line.indexOf('?') < 0) return true;
				var duplicate = line.slice(line.indexOf('?') + 1).split('&').some(function (pair) {
					if (!pair) return false;
					var tokens = pair.split('='), k = imp.uriPercentDecodeOnce(tokens.shift()).toLowerCase();
					if (own(opts,k)) return true;
					opts[k] = imp.uriPercentDecodeOnce(tokens.join('='));
				});
				tls = ' insecure allowinsecure skip_cert_verify';
				v = 'type security encryption host path servicename sni alpn' + tls;
				extra = {
					'0':'plugin','1':'obfsparam protoparam remarks','3':v + ' alterid',
					'4':v + ' flow headertype mode authority pcs pinsha256 vcn fp pbk sid spx',
					'5':'sni peer tfo pcs vcn type security' + tls,'6':'',
					'7':'uuid id password passwd token alpn congestion_control udp_relay_mode sni allow_insecure' + tls,
					'8':'obfs obfs-password obfspassword tfo sni pinsha256 pcs vcn' + tls,
					'9':'password passwd token sni allow_insecure' + tls
				}[t];
				if (duplicate || !onlyOptions(opts,extra) ||
					(t === '0' && opts.plugin && !/^(obfs-local|simple-obfs)(;obfs(-host)?=[^;]+)+;?$/.test(opts.plugin)) ||
					(t === '5' && ((opts.type && opts.type !== 'tcp') || (opts.security && opts.security !== 'tls'))) ||
					(t === '7' && opts.sni && opts.sni !== n.server) ||
					(t === '4' && opts.mode && !/^(xhttp|grpc)$/.test(n.xray_network)) ||
					(t === '4' && opts.authority && n.xray_network !== 'grpc') ||
					(t === '3' && opts.alpn && /h3/.test(opts.alpn))) return false;
			}
			if (t === '7' && opts.udp_relay_mode) {
				if (!/^(native|quic)$/.test(opts.udp_relay_mode)) return false;
				doc = JSON.parse(n.tuic_json);
				doc.relay.udp_relay_mode = opts.udp_relay_mode;
				n.tuic_json = JSON.stringify(doc);
			}
			return true;
		}
		function parseImport(ctx) {
			var existing = imp.extractExistingNodesFromKv(kv());
			var options = {edition: edition, existingNodes: existing};
			if (!ctx.text.trim() || imp.utf8ByteLength(ctx.text) > imp.MAX_FILE_BYTES) { u.toast('内容为空或超过 4 MB。'); return; }
			var result = ctx.tab === 'file' ? imp.parseLocalFile({name: ctx.file, content: ctx.text}, options) : imp.parseUriBlock(ctx.text, options);
			if (!result.rows || !result.rows.length) { u.toast('未找到有效的分享链接或节点配置。'); return; }
			var counts = result.summary;
			var labels = {added:'可导入',duplicate:'重复',skipped:'跳过',incompatible:'版本不支持',failed:'失败',needs_fix:'待修复'};
			var preview = stack(), offset = 0, size = 40;
			// Re-parse only the chosen record. The public preflight result has
			// masked credentials and must never be used as the data to persist.
			var original = ctx.text, gen = fileGeneration;
			function selectable(entry) {
				return localWrite() && !ctx.done[entry.lineNo] && entry.classification === 'added' && supported(entry.protocolType);
			}
			function choose(entry) {
				if (ctx !== importState || gen !== fileGeneration || original !== ctx.text || ctx.busy || !selectable(entry))
					return u.toast('内容已变化，请重新检查。');
				var parsed, proxy, uri;
				if (result.sourceFormat === 'yaml') {
					var yaml = imp.parseClashYamlProxies(original);
					var match = (yaml.proxies || []).filter(function (p) { return p.lineNo === entry.lineNo; });
					if (match.length === 1) { proxy = match[0].proxy; parsed = imp.mapClashProxyToNode(proxy); }
				} else {
					var raw = original.replace(/\r\n?/g,'\n').split('\n');
					if (/base64_bundle/.test(result.sourceFormat)) {
						var b64 = raw.map(function (v) { return v.trim(); }).filter(function (v) { return v && v[0] !== '#'; }).join('');
						raw = text(imp.decodeBase64Utf8Once(b64)).replace(/\r\n?/g,'\n').split('\n');
					}
					uri = text(raw[entry.lineNo - 1]).trim();
					parsed = imp.parseSingleUriLine(uri);
				}
				if (!parsed || !parsed.ok || parsed.extraInvalid || !parsed.node || text(parsed.node.type) !== text(entry.protocolType) ||
					!importOptions(parsed, uri, proxy))
					return u.modal('无法完整导入',u.note('这条节点包含不支持的参数，未保存。','warn'),[u.cancel()]);
				localEditor(null, parsed.node, {gen:gen, line:entry.lineNo, more:result.rows.some(function (other) {
					return other.lineNo !== entry.lineNo && selectable(other);
				})});
			}
			function page(start) {
				offset = start;
				preview.textContent = '';
				var lines = result.rows.slice(offset, offset + size).map(function (entry) {
					var desc = [privacy.hideName ? '' : entry.name, entry.protocolShort, entry.classification === 'added' ? '' : entry.reason].filter(Boolean).join(' · ');
					var status = ctx.done[entry.lineNo] ? '已导入' : labels[entry.classification] || '待修复';
					return u.line('第 ' + entry.lineNo + ' 行 · ' + status, selectable(entry) ?
						tools(desc,btn('添加此节点', function () { choose(entry); }, 'primary sm', {'aria-label':'添加第 ' + entry.lineNo + ' 行'})) : desc);
				});
				preview.appendChild(box(lines));
				if (result.rows.length > size) preview.appendChild(row(
					btn('上一页', function () { page(offset - size); }, 'sm', {disabled: offset === 0}),
					quiet((offset + 1) + '–' + (offset + lines.length) + ' / ' + result.rows.length),
					btn('下一页', function () { page(offset + size); }, 'sm', {disabled: offset + size >= result.rows.length})));
			}
			page(0);
			u.modal('导入预检结果', stack(
				quiet('可导入 ' + counts.added + ' · 重复 ' + counts.duplicate + ' · 跳过 ' + counts.skipped + ' · 不兼容 ' +
					counts.incompatible + ' · 待修复 ' + counts.needsFix + ' · 失败 ' + counts.failed), preview),
				[u.cancel(), result.rows.some(function (entry) { return entry.classification === 'added' && (!localWrite() || !supported(entry.protocolType)); }) ?
					u.compat('imports', ctx.tab === 'file' ? 'submgr_yaml_file' : 'submgr_uri_input', '其他协议导入', 'ghost') : null]);
		}
		function account(ctx) {
			if (!ctx.reading && typeof win.fetch_sslinks_login_result === 'function') {
				ctx.reading = true;
				win.fetch_sslinks_login_result(function (data) {
					if (ctx !== importState || u.route() !== 'imports') return;
					if (data && data.ok && data.session_valid) {
						ctx.login = {name: imp.maskEmailForDisplay(data.email), total: Number(data.transfer_enable) || 0,
							used: Number(data.transfer_used) || 0, expiry: timestamp(data.expired_at)};
						u.render();
					}
				});
			}
			if (ctx.login) {
				var ac = ctx.login;
				return box(u.line('当前账号', ac.name), u.line('流量', (ac.used / 1073741824).toFixed(1) + ' / ' +
					(ac.total / 1073741824).toFixed(1) + ' GB'), u.line('有效期', ac.expiry),
					tools(u.link('订阅档案', 'profiles'), u.compat('imports', 'sslinks_sync_profile', '同步或切换账号', 'primary sm')));
			}
			return box(bold('ssLinks 登录'), u.note('登录与同步请在兼容管理中完成。'),
				u.compat('imports', 'sslinks_login_email', '前往兼容管理登录', 'primary'));
		}
		function imports() {
			if (!importState) {
				var key = text(u.params().field);
				newImport(/sslinks/i.test(key) || u.params().source === 'sslinks' ? 'account' : /yaml/.test(key) ? 'file' : 'uri');
			}
			var ctx = importState;
			var input = ctx.tab === 'uri' ? u.field('分享链接（本地预检）', el('textarea', Object.assign(wired('submgr_uri_input'), {
				value: ctx.text, rows: 6, autocomplete: 'off', placeholder: '粘贴一条或多条链接检查格式与重复项',
				oninput: function (e) { fileGeneration++; ctx.done = {}; ctx.lastId = ''; ctx.text = e.target.value; }
			}))) : ctx.tab === 'file' ? el('div', {class: 'ux-node-file', ondragover: function (e) { e.preventDefault(); },
				ondrop: function (e) { e.preventDefault(); readFile(ctx, e.dataTransfer.files[0]); }},
				bold('拖放或选择本地文件（预检）'), quiet('Clash / Mihomo 或分享链接列表 · YAML、YML、TXT · 上限 4 MB'),
				el('input', Object.assign(wired('submgr_yaml_file'), {type: 'file', accept: '.yaml,.yml,.txt', 'aria-label': '选择本地文件',
					onchange: function (e) { readFile(ctx, e.target.files[0]); }})), quiet(ctx.busy ? '读取中…' : ctx.file),
				ctx.error ? u.note(ctx.error, 'warn') : null) : account(ctx);
			return stack(u.top('导入与登录', '本地预检与导入入口', u.link('订阅档案', 'profiles')),
				tabs([['uri', '分享链接'], ['file', '本地 YAML'], ['account', 'ssLinks']], ctx.tab, function (t) {
					if (ctx.tab !== t) { newImport(t); u.render(); }
				}), input,
				ctx.tab !== 'account' ? tools(btn(ctx.lastId ? '继续导入' : '检查链接 / 文件', function () { parseImport(ctx); }, 'primary', {disabled: ctx.busy}),
					ctx.lastId ? u.link('查看新节点', 'config', {node:text(ctx.lastId)}) : null,
					ctx.text ? btn('清空', function () { newImport(ctx.tab); u.render(); }, 'link') : null,
					!localWrite() ? u.compat('imports', ctx.tab === 'file' ? 'submgr_yaml_file' : 'submgr_uri_input', '在兼容管理中导入', 'ghost') : null) : null);
		}
		function speed() {
			var list = savedNodes();
			return stack(u.top('延迟测试', '已保存节点延迟记录',
					u.compat('speed', 'test_latency_now', '在兼容管理中测速', 'primary sm')),
				box(list.length ? list.map(function (n) {
					return row(stack(bold(name(n)), quiet(delay(n))),
						tag(n.shortProtocol));
				}) : u.note('当前没有已保存的节点。')),
				u.readonlyForm('speed'),
				tools(u.link('检测设置', 'checks'), u.link('返回节点库', 'nodes')));
		}

		u.page('nodes', library);
		u.page('config', nodeConfig);
		u.page('profiles', subscriptions);
		u.page('imports', imports);
		u.page('speed', speed);
	});
})();
