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
			if (from === 'imports') { clearSsLinks(importState); fileGeneration++; importState = null; }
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
				var oldRelay = tuicRelay(d.tuic_json, true), outRelay = tuicRelay(parsed.node.tuic_json);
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
					localWrite() ? removeControl(n) : null)),
				[u.cancel(), subscription(n) && schemaTwo() ? null : u.link('订阅档案', 'profiles')]);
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
		var localTypes = ['4', '3', '0', '1', '5', '6', '7', '8', '9', '10'];
		function schemaTwo() { return text(u.fss().fss_data_schema) === '2'; }
		// Match ux_legacy_projection byte for byte. Hash only in memory, never in the receipt UI.
		var legacyField = /^ssconf_basic_[A-Za-z0-9_]+_([1-9][0-9]{0,8})$/;
		u.state.legacyNodeProjection = function (ss, id) {
			return Object.keys(ss).sort().map(function (k) {
				var match = legacyField.exec(k);
				return match && (!id || match[1] === id) && text(ss[k]) ? k + '=' + text(ss[k]) + '\n' : '';
			}).join('');
		};
		function nextLocalId() {
			if (!schemaTwo()) return text(Object.keys(u.db()).reduce(function (max, k) {
				var match = legacyField.exec(k);
				return match ? Math.max(max, Number(match[1])) : max;
			}, 0) + 1);
			var source = u.fss(), next = text(source.fss_node_next_id);
			if (next && next !== '0') return next;
			return text(text(source.fss_node_order).split(',').reduce(function (max, s) {
				return Math.max(max, Number(s));
			}, 0) + 1);
		}
		function localHash(id) {
			return win.Fss4Dualstack.sha256Hex(schemaTwo() ? u.fss()['fss_node_' + id] || '' :
				u.state.legacyNodeProjection(u.db(), id));
		}
		function secureWrite() {
			return !!(u.state.profileTransportSecure && u.state.profileTransportSecure() === true);
		}
		function secureNotice(prefix) {
			return stack(u.note((prefix || '') + '修改凭据需要 HTTPS 和 WSS，或已核对的 SSH 转发。','warn'),
				u.state.openSecureConnection ? btn('安全连接',u.state.openSecureConnection,'ghost sm') : null);
		}
		function localWrite() {
			var schema = text(u.fss().fss_data_schema || u.db().fss_data_schema);
			return !!(editor && u.state.nativeAction && win.Fss4Dualstack &&
				(schemaTwo() || schema === '1' || (!schema && !u.fss().fss_node_order)));
		}
		function supported(t) {
			return localTypes.indexOf(text(t)) >= 0 && !(u.lite && editor.PROTOCOLS[t].fullOnly);
		}
		function tuicRelay(raw, stored) {
			try {
				if (stored && !schemaTwo()) raw = imp.decodeBase64Utf8Once(raw);
				var obj = JSON.parse(raw), relay = obj.relay;
				if (Object.keys(obj).length !== 1 || !relay || !relay.server || !relay.uuid || !relay.password ||
					Object.keys(relay).some(function (key) {
						return !/^(server|uuid|password|alpn|congestion_control|udp_relay_mode|skip_cert_verify)$/.test(key);
					}) || (relay.alpn && !Array.isArray(relay.alpn))) return null;
				return relay;
			} catch (_) { return null; }
		}
		function copyBinding(n) {
			var doc = n._doc || {}, id = text(n.locator);
			if (!subscription(n) || !localWrite() || !valid(n) || n.uidFallback || !n.identity || !n.uid ||
					savedNodes().indexOf(n) < 0 || !supportedParameters(n) ||
					(doc.xray_show != null && doc.xray_show !== '' && doc.xray_show !== '0') ||
					!/^[1-9][0-9]{0,8}$/.test(id) || doc._dialer_proxy_name ||
					!/^(0|)$/.test(text(doc._dialer_proxy_unresolved)) || doc.xray_json || doc.v2ray_json) return null;
			if (schemaTwo()) {
				if (doc._source !== 'subscribe' || doc._source_scope === 'local' ||
						(!doc._profile_id && !doc._source_scope) ||
						(doc._profile_id && doc._source_scope && doc._source_scope !== 'profile_' + doc._profile_id) ||
						text(u.fss().fss_node_order).split(',').indexOf(id) < 0) return null;
			} else if (!doc.group || n.source !== 'group:' + doc.group || doc._source || doc._profile_id || doc._source_scope) return null;
			if ([n.uid,n.identity,n.source].some(function (v) {
				return !v || v.length>256 || /[\x00-\x1f\x7f/?#@&=]/.test(v);
			})) return null;
			return {id:id,uid:n.uid,source:n.source,identity:n.identity,blob:localHash(id)};
		}
		function supportedParameters(n) {
			var doc = n._doc || {};
			if (n.typeStr === '5' && Object.keys(doc).some(function (key) {
				return /^(trojan_plugin$|trojan_obfs)/.test(key) && doc[key] != null;
			})) return false;
			if (n.typeStr === '8' && (!/^[1-9][0-9]{0,4}$/.test(text(doc.hy2_port)) || Number(doc.hy2_port) > 65535)) return false;
			return supported(n.typeStr) && (schemaTwo() ? doc._b64_mode === 'raw' : !doc._b64_mode && !doc._uid && !doc.uid) &&
				text(doc.xray_use_json) !== '1' && !doc.xray_xhttp_extra && !doc._dialer_proxy && !doc._dialer_proxy_identity &&
				!doc._clash_dialer_proxy_raw && text(doc.v2ray_use_json) !== '1' &&
				(n.typeStr !== '7' || !!tuicRelay(doc.tuic_json, true)) && (!doc.xray_prot || doc.xray_prot === 'vless') &&
				(n.typeStr !== '10' || (!doc.l3_finalmask_json && doc.wg_fm_mode !== 'custom'));
		}
		function editRestriction(n) {
			var doc = n._doc || {}, id = text(n.locator);
			if (subscription(n) || doc._profile_id || doc._source_url_hash)
				return ['由订阅管理','订阅档案','profiles'];
			if (!localWrite()) return ['编辑组件不可用，请重新加载页面。'];
			if (!valid(n) || n.uidFallback || savedNodes().indexOf(n) < 0)
				return [n.capabilities.unsupportedInLite ? '此协议需要 Full 包。' : '节点身份待确认，请刷新节点库。'];
			if (!supportedParameters(n))
				return ['含暂不支持编辑的参数，可另建节点。','新增节点',u.state.newNode];
			var single = [u.fss().fss_node_current,u.saved('ssconf_basic_node')].map(text).indexOf(id) >= 0;
			var split = [u.saved('ss_basic_shunt_default_node'),u.saved('ss_basic_shunt_default_dialer_node')].map(text).indexOf(id) >= 0;
			if (single || split) {
				var shunt = text(u.saved('ss_basic_mode')) === '7';
				if ((shunt ? split : single) && u.state.openExit)
					return ['正在使用此出口','更换节点',function () { u.state.openExit(); }];
				return [single ? '请先更换单节点模式保留的节点。' : '请先更换分流模式保留的出口。','查看方案','home'];
			}
			if (text(u.saved('ss_basic_proxy_ipv6_node')) === id) return ['请先更换 IPv6 出口。','IPv6 设置','dual'];
			if (text(u.saved('ss_basic_block_webrtc_node')) === id) return ['请先更换 WebRTC 出口。','WebRTC 设置','rtc'];
			if ([u.fss().fss_node_failover_backup,u.saved('ss_failover_s4_3')].map(text).indexOf(id) >= 0)
				return ['请先更换备用节点。','故障切换','fail'];
			var usages = refs(n, savedNodes());
			if (usages.some(function (r) { return /的前置$/.test(r); }))
				return ['此节点正作为其他节点的前置。','查看节点库','nodes'];
			if (usages.length) return ['请先解除引用（' + usages.join('、') + '）','管理规则','rules'];
			return null;
		}
		function editable(n) { return !editRestriction(n); }
		function editControl(n) {
			var reason = editRestriction(n);
			if (!reason) return btn('编辑节点', function () { localEditor(n); }, 'sm primary');
			if (copyBinding(n)) return tools(btn('编辑本地副本',function () {
				localEditor(n,null,null,false,true);
			},'sm primary'),u.link('订阅档案','profiles'));
			var action = reason[2];
			if (typeof action === 'function') action = btn(reason[1],action,'sm link');
			else if (action) action = u.link(reason[1],action);
			else if (u.state.syncSavedState) action = btn('同步配置',function () { u.close(); u.state.syncSavedState(); },'sm link');
			return tools(quiet(reason[0]), action);
		}
		function removeControl(n) {
			if (!editable(n)) return null;
			var id = text(n.locator), before = localHash(id);
			return btn('删除节点',function () {
				var raw = u.fss(), all = savedNodes();
				function blocked(reason) { u.modal('暂不能删除',u.note(reason,'warn'),[u.cancel()]); }
				if (u.items().length) return blocked('请先处理未保存的改动。');
				if (all.length < 2) return blocked('请先保留一个可用节点。');
				if (!editable(n) || !n.identity || !n.uid || localHash(id) !== before ||
					(schemaTwo() && text(raw.fss_node_order) !== all.map(function (item) { return item.locator; }).join(',')) ||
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
			return btn('新增节点', u.state.newNode, 'primary sm');
		}
		u.state.newNode = function () {
			if (!localWrite()) return u.modal('无法新增节点',u.note('编辑组件不可用，请重新加载页面。','warn'),[u.cancel()]);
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
		// Batch imports reuse the same editor normalization, without opening or submitting a form.
		function localEditor(n, imported, batch, collect, copying) {
			if (collect && (!imported || n || !secureWrite() || !localWrite())) return null;
			if ((!n || copying) && !secureWrite()) return u.modal('新增节点需要加密连接',secureNotice(),[u.cancel()]);
			var copy = copying && copyBinding(n), editing = n && !copying;
			var id = editing ? text(n.locator) : nextLocalId();
			if (!collect && (!localWrite() || (copying && !copy) || !/^[1-9][0-9]{0,8}$/.test(id) ||
					(editing ? !editable(n) : own(u.fss(), 'fss_node_' + id)))) {
				return u.toast('节点列表已变化，请同步配置。');
			}
			var before = editing ? localHash(id) : '';
			var fields = editor.TABLE_ONLY_FIELDS.concat(editor.SYNONYM_FIELDS).filter(function (f) {
				return /^(mode|name|server|port|method|password|ss_obfs|ss_obfs_host|l3_proto|l3_remote_dns|l3_domain_strategy|(?:xray|trojan|hy2|anytls|rss|v2ray|naive|wg|masque)_.+)$/.test(f.canonical) &&
					!/^(xray|v2ray)_(use_json|json|show)$/.test(f.canonical);
			});
			var type = n ? n.typeStr : imported ? text(imported.type) : '4', changed = Object.create(null), store, relay;
			function locked(k,secret) {
				return !secureWrite() && (secret || (u.state.nodeFieldSensitive && u.state.nodeFieldSensitive(k)));
			}
			function rejectImport() {
				if (collect) return null;
				u.modal('无法完整导入', u.note('此节点包含不支持的参数，未保存。','warn'), [u.cancel()]);
			}
			function begin() {
				store = editor.createNodeEditorStore({kv:kv(), edition:edition});
				if (!supported(type) || !(n ? store.openEdit({uid:n.uid,locator:n.locator}) : store.openAdd(Number(type))).ok)
					return collect ? null : u.toast('无法编辑此节点。');
				if (copying) {
					store.setSaveAsCopyOptions({saveAsCopy:true,migrateRoles:false});
					set('name',text(n.name).slice(0,118).replace(/[\ud800-\udbff]$/,'') + ' · 本地副本');
				}
				if (type === '7') {
					relay = n || imported ? tuicRelay((n ? n._doc : imported).tuic_json, !!n) : {server:''};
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
				if (collect) return review();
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
					attrs.disabled = !!locked(k,secret);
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
						function (v) { changed[key] = v; },Object.assign(wired('local-' + key),{disabled:!!locked(key)}))));
				}
				input('tuic_server','服务器（主机:端口）',relay.server);
				input('tuic_uuid','UUID','',true);
				input('tuic_password','密码','',true);
				input('tuic_alpn','ALPN（逗号分隔）',(relay.alpn || []).join(','));
				select('congestion_control','拥塞控制',[['','默认'],['bbr','BBR'],['cubic','CUBIC'],['new_reno','New Reno']]);
				select('udp_relay_mode','UDP 中继',[['','默认'],['native','Native'],['quic','QUIC']]);
				controls.push(u.toggle('跳过证书验证', own(changed,'tuic_skip_cert_verify') ?
					changed.tuic_skip_cert_verify === '1' : !!relay.skip_cert_verify,
					function (v) { changed.tuic_skip_cert_verify = v ? '1' : '0'; },
					Object.assign(wired('local-tuic_skip_cert_verify'),{disabled:!!locked('tuic_skip_cert_verify')})));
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
				if (!secureWrite()) controls.push(secureNotice());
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
					attrs.disabled = !!locked(k,fd.sensitive || k === 'naive_user' || k === 'masque_user') ||
						!!(n && type === '10' && /^(l3_proto|masque_mode)$/.test(k));
					function choose(v) {
						if (set(k,v)) {
							draw();
							u.focus(attrs.id);
						}
					}
					if (fd.kind === 'checkbox') {
						controls.push(u.toggle(label, value === '1', function (on) { choose(on ? '1' : ''); }, attrs));
					} else if (fd.kind === 'select') {
						controls.push(u.field(label, u.select(editor.OPTIONS[fd.optionsKey].filter(function(o){
							return k !== 'wg_fm_mode' || o[0] !== 'custom';
						}).map(function (o) {
							return Array.isArray(o) ? o : [o, o || '默认'];
						}), value, choose, attrs)));
					} else {
						attrs.oninput = function (e) { set(k, e.target.value); };
						if (fd.sensitive || k === 'naive_user' || k === 'masque_user') {
							attrs.type = 'password'; attrs.autocomplete = 'new-password';
							attrs.placeholder = fd.sensitive ? vm.secretStatus[k].displayPlaceholder : n ? '留空保留原值' : '请输入';
							value = '';
						}
						controls.push(u.field(label, u.input(own(changed,k) ? changed[k] : value, null, attrs)));
					}
				});
				if (type === '7') tuicControls(controls);
				u.modal(copying ? '编辑本地副本' : n ? '编辑节点' : imported ? '导入节点' : '新增节点',
					el('div', {class:'ux-node-editor'}, controls, el('div', {id:'ux-local-error', role:'alert'})),
					[u.cancel(), btn('核对节点', review, 'primary')]);
			}
			function review() {
				function error(message) { if (!collect) win.document.getElementById('ux-local-error').textContent = message; }
				if (batch && (batch.gen !== fileGeneration || !importState || importState.done[batch.line]))
					return error('内容已变化，请重新检查。');
				var patch = {type:type}, invalid = type === '7' && tuicPatch(patch);
				if (invalid) return error(invalid);
				var validation = store.validate(), vm = store.getViewModel();
				if (validation.errors.length) return error(validation.errors[0].message);
				if (copying && (!secureWrite() || JSON.stringify(copyBinding(n)) !== JSON.stringify(copy)))
					return error('订阅节点或安全连接已变化，请同步后重试。');
				if (editing ? !editable(n) || localHash(id) !== before : id !== nextLocalId())
					return error('节点已变化，请同步后重试。');
				fields.forEach(function (fd) {
					var k = fd.canonical;
					if (!vm.visibility.visible[k]) return;
					if (fd.sensitive || k === 'naive_user' || k === 'masque_user') {
						if (changed[k]) patch[k] = changed[k];
					} else if (fd.kind === 'checkbox') {
						// The editor also clears mutually exclusive ALPN flags.
						if (!copying || (vm.fields[k] === '1') !== (text(n._doc[k]) === '1'))
							patch[k] = vm.fields[k] === '1' ? '1' : '0';
					} else if (own(changed,k)) patch[k] = changed[k];
					else if (!n) patch[k] = text(vm.fields[k]);
				});
				if (n && !Object.keys(changed).length) return error('没有改动。');
				if (copying) {
					if (!patch.name || patch.name === n.name) return error('请为本地副本设置不同的名称。');
					if (!Object.keys(patch).some(function (k) {
						return !/^(type|mode|name)$/.test(k) && patch[k] !== text(n._doc[k]);
					})) return error('请修改需要另存的连接参数。');
				}
				if ((patch.v2ray_uuid && !uuidFormat(patch.v2ray_uuid)) || (patch.xray_uuid && !uuidFormat(patch.xray_uuid)))
					return error('请填写有效的 UUID。');
				if (type === '8' && patch.hy2_port && !/^[0-9]+$/.test(patch.hy2_port))
					return error('当前仅支持单一端口。');
				if (type === '10' && vm.fields.wg_fm_mode === 'custom') return error('无法保存自定义 FinalMask。');
				if (collect) return patch;
				var lines = [u.line('协议', editor.PROTOCOLS[type].shortName), u.line('节点', privacy.hideName ? '已隐藏' :
					vm.fields.name), u.line('位置', copying ? '新增本地副本' : n ? '更新本地节点' : '新增至节点库')];
				if (copying) lines.push(u.line('原订阅节点',name(n)),u.line('当前出口与引用','保持不变'));
				if (type === '10') lines.push(u.line('隧道',vm.fields.l3_proto==='masque' ?
					'MASQUE · '+vm.fields.masque_mode+' · '+vm.fields.masque_alpn : 'WireGuard'));
				if (type === '4') lines.push(u.line('传输', [vm.fields.xray_network,
					vm.fields.xray_network === 'xhttp' && vm.fields.xray_xhttp_mode, vm.fields.xray_network_security,
					vm.visibility.visible.xray_network_security_alpn_h3 && vm.fields.xray_network_security_alpn_h3 === '1' && 'h3'].filter(Boolean).join(' · ')));
				if (patch.tuic_skip_cert_verify === '1' || patch.anytls_ai === '1')
					lines.push(u.note('已选择跳过证书验证，请确认服务器身份。','warn'));
				else if (Object.keys(patch).some(function (k) { return /_ai$/.test(k) && patch[k] === '1'; }))
					lines.push(u.note('内置 Xray 仍会验证证书。自签名证书请设置证书指纹。','warn'));
				var params = {id:id,before:before,at:text(Date.now()),fields:patch};
				if (copying) params.copyFrom = copy;
				u.state.nativeAction({action:'localNode', params:params,
					title:copying ? '确认保存本地副本' : n ? '确认修改节点' : '确认添加节点', details:box(lines), label:'确认保存',
					onSuccess:nodeSaved(batch)});
			}
			return begin();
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
						u.tools(u.link('返回节点库', 'nodes'), editControl(target))),
					rows.length ? box(rows) : u.note('无法读取参数明细，请同步后重试。'));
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
			var raw = profileRead.kv || kv(), order = text(raw.ss_subprof_ids).split(',').filter(Boolean);
			profiles = sub.extractProfilesFromKv(raw).map(function (p) {
				// Keep only masked values in the view. An edit supplies a minimal
				// patch, never an old URL or an implicit credential replacement.
				delete p._rawUrl;
				p.hasCustom = !!p.ua_custom;
				delete p.ua_custom;
				return p;
			});
			profileRead.validIndex = order.length === profiles.length && order.join(',') === text(raw.ss_subprof_ids) &&
				order.every(function (id,index) { return id === profiles[index].id && order.indexOf(id) === index; });
			return profiles;
		}
		function readProfiles(after) {
			var j = win.jQuery || win.$;
			if (!j || !j.ajax) {
				profileRead.status = 'unavailable';
				if (typeof after === 'function') after();
				return;
			}
			var gen = ++profileRead.version;
			profileRead.status = 'loading';
			function finish(value) {
				if (gen !== profileRead.version) return;
				var ok = value && typeof value === 'object' && !Array.isArray(value);
				profileRead.status = ok ? 'ready' : 'error';
				if (ok) profileRead.kv = value;
				if (u.route() === 'profiles') u.render();
				if (typeof after === 'function') after();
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
		function profileReady() {
			return !!(profileRead.status === 'ready' && profileRead.validIndex && profileRead.kv && u.state.nativeAction &&
				win.Fss4Dualstack && imp && win.crypto && win.crypto.getRandomValues);
		}
		function profileEditable(p) {
			if (!profileReady() || p.isLocalImport || !/^[A-Za-z0-9_]{1,32}$/.test(p.id) ||
				p.id === 'ids' || /_state$/.test(p.id)) return false;
			var snap = profileRead.kv;
			if (text(snap.ss_subprof_ids).split(',').indexOf(p.id) < 0) return false;
			try {
				var obj = JSON.parse(imp.decodeBase64Utf8Once(snap['ss_subprof_' + p.id]));
				return obj.version === 1 && obj.id === p.id && obj.schedule && (obj.schedule.enabled === false ||
					(obj.schedule.enabled === true && /^[1-5]$/.test(obj.schedule.type) && p.id.length <= 20));
			} catch (_) { return false; }
		}
		function profileId() {
			var bytes = new Uint8Array(6);
			win.crypto.getRandomValues(bytes);
			return Array.prototype.map.call(bytes,function (v) { return ('0' + v.toString(16)).slice(-2); }).join('');
		}
		function profileAction(p, count, op) {
			if (!profileReady() || (p && !profileEditable(p))) return u.toast('请刷新档案。');
			var secure = secureWrite();
			if (op === 'add' && !secure) return u.modal('新增档案需要加密连接',secureNotice(),[u.cancel()]);
			var raw = profileRead.kv, version = profileRead.version, id = p ? p.id : profileId();
			var key = 'ss_subprof_' + id, hash = win.Fss4Dualstack.sha256Hex;
			if (!p && (own(raw,key) || own(raw,key + '_state'))) return u.toast('档案编号重复，请重试。');
			var before = raw[key] ? hash(raw[key]) : '', stateBefore = raw[key + '_state'] ? hash(raw[key + '_state']) : '';
			var changes = Object.create(null), errors = el('div',{class:'sub',role:'alert'});
			function send(fields, title, label, lines) {
				if (!profileReady() || raw !== profileRead.kv || version !== profileRead.version ||
						(raw[key] ? hash(raw[key]) : '') !== before || (raw[key + '_state'] ? hash(raw[key + '_state']) : '') !== stateBefore)
					return u.modal('档案已变化',u.note('请刷新后重新核对。','warn'),[u.cancel()]);
				var spec = {action:'profile',params:{op:op,id:id,before:before,stateBefore:stateBefore,fields:fields},
					profileKv:raw,title:title,details:box(lines),label:label,onSuccess:readProfiles};
				if (op === 'sync') spec.previewDetails = function (r) {
					var s = r.summary;
					if (!s || s.removed !== 0 || ['added','updated','kept'].some(function (key) {
						return typeof s[key] !== 'number' || !(s[key] >= 0 && s[key] <= 512 && Math.floor(s[key]) === s[key]);
					})) return null;
					return box(lines.concat([u.line('新增',s.added + ' 个'),u.line('更新',s.updated + ' 个'),
						u.line('保留',s.kept + ' 个'),u.note('保留订阅中已消失的节点。运行出口不变。')]));
				};
				u.state.nativeAction(spec);
			}
			if (op === 'sync') return send({},'核对订阅变更','确认同步',[u.line('档案',p.name)]);
			if (op === 'remove') {
				if (count || text(u.fss().fss_data_schema) !== '2')
					return u.modal('暂不能删除',u.note(count ? '档案仍绑定节点，请先停用。' : '无法核对节点归属，请先停用。','warn'),[u.cancel()]);
				return send({},'删除订阅档案','确认删除',[
					u.line('档案',p.name),u.line('编号',id),u.line('关联节点','无'),
					u.note('将删除订阅和同步记录。','warn')]);
			}
			var defaults = {
				name:'',enabled:true,subscribe_mode:u.saved('ssr_subscribe_mode','2') || '2',
				download_policy:({1:'proxy',2:'direct'})[u.saved('ss_basic_online_links_proxy')] || 'auto',
				ua_mode:'fixed',ua_preset:['default','curl','v2rayn','v2rayng','shadowrocket'][u.saved('ss_basic_online_ua')] || 'default',
				include:u.saved('ss_basic_include',''),exclude:u.saved('ss_basic_exclude',''),
				hy2_up:u.saved('ss_basic_hy2_up_speed',''),hy2_dl:u.saved('ss_basic_hy2_dl_speed',''),
				hy2_tfo_switch:u.saved('ss_basic_hy2_tfo_switch','2') || '2',hy2_cg_opt:u.saved('ss_basic_hy2_cg_opt','bbr') || 'bbr'
			};
			if (!p) Object.keys(defaults).forEach(function (k) { changes[k] = defaults[k]; });
			function fieldValue(k) {
				if (own(changes,k)) return changes[k];
				return p && p[k] != null && (p[k] !== 'inherit' || k === 'ua_mode') ? p[k] : defaults[k];
			}
			function set(k,value) {
				if ((p && p[k] === value) || (!value && (k === 'ua_custom' || k === 'url'))) delete changes[k];
				else changes[k] = value;
			}
			function attr(k) { return wired('submgr_profile_' + k); }
			function input(k,label,secret) {
				var attrs = attr(k);
				if (secret) {
					attrs.disabled = !secure;
					attrs.type = 'password'; attrs.autocomplete = 'new-password';
					attrs.placeholder = p && (k === 'url' || p.hasCustom) ? '留空保留原值' : '请输入';
				}
				attrs.oninput = function (e) { set(k,e.target.value); };
				return u.field(label,u.input(secret ? '' : text(fieldValue(k)),null,attrs));
			}
			function choose(k,label,opts) {
				return u.field(label,u.select(opts,fieldValue(k),function (v) { set(k,v); if (k === 'ua_mode') updateUa(); },attr(k)));
			}
			var preset = choose('ua_preset','预设 UA',[['default','默认'],['curl','curl'],['v2rayn','v2rayN'],
				['v2rayng','v2rayNG'],['shadowrocket','Shadowrocket']]);
			var custom = input('ua_custom','自定义 UA',true);
			function updateUa() { preset.hidden = fieldValue('ua_mode') !== 'fixed'; custom.hidden = fieldValue('ua_mode') !== 'custom'; }
			updateUa();
			var s = {enabled:false,type:'1',week:'1',day:'7',hour:'3',minute:'5',interval_unit:'2',interval_value:'1',custom_hours:''};
			if (p) Object.keys(s).forEach(function (k) { if (p['schedule_' + k] != null) s[k] = p['schedule_' + k]; });
			var original = JSON.stringify(s), clocks = {}, group;
			function visibility() {
				var interval = s.type === '4';
				group.hidden = !s.enabled;
				clocks.week.hidden = s.type !== '2';
				clocks.day.hidden = s.type !== '3';
				clocks.interval_unit.hidden = clocks.interval_value.hidden = !interval;
				clocks.hour.hidden = s.type === '5' || (interval && s.interval_unit !== '3');
				clocks.minute.hidden = interval && s.interval_unit === '1';
				clocks.custom_hours.hidden = s.type !== '5';
			}
			function clock(k,label,options) {
				var attrs = attr('schedule_' + k);
				function change(value) { s[k] = value; visibility(); }
				attrs.oninput = function (e) { change(e.target.value); };
				return clocks[k] = u.field(label,options ? u.select(options,s[k],change,attrs) : u.input(s[k],change,attrs));
			}
			group = stack(clock('type','频率',[['1','每天'],['2','每周'],['3','每月'],['4','按间隔'],['5','指定小时']]),
				clock('week','星期',[['1','周一'],['2','周二'],['3','周三'],['4','周四'],['5','周五'],['6','周六'],['7','周日']]),
				clock('day','日期 (1–31)'),clock('interval_value','间隔'),
				clock('interval_unit','单位',[['1','分钟'],['2','小时'],['3','天']]),clock('custom_hours','指定小时 (如 3,8,12)'),
				clock('hour','小时 (0–23)'),clock('minute','分钟 (0–59)'));
			visibility();
			var migrate = p && p.schedule_enabled && JSON.parse(imp.decodeBase64Utf8Once(raw[key])).schedule.native !== true;
			function review() {
				var fields = Object.assign({},changes), mode = fieldValue('ua_mode');
				function invalid(s) { errors.textContent = s; }
				if (mode !== 'fixed') delete fields.ua_preset;
				if (mode !== 'custom') delete fields.ua_custom;
				if (own(fields,'name')) fields.name = fields.name.trim();
				if (!text(fieldValue('name')).trim() || text(fieldValue('name')).length > 80) return invalid('请填写 1–80 字的档案名。');
				if (!p && !fields.url) return invalid('请填写订阅链接。');
				if (fields.url && (!/^https?:\/\/(?:[A-Za-z0-9.-]+|\[[a-fA-F0-9:]+\])(?::[1-9]\d{0,4})?(?:[/?][^\s#<>"\\]*)?$/.test(fields.url) ||
					imp.utf8ByteLength(fields.url) > 2048 || /%(?:0a|0d|00)/i.test(fields.url)))
					return invalid('请填写有效的 HTTP 或 HTTPS 订阅链接。');
				if (mode === 'custom' && !fields.ua_custom && !(p && p.hasCustom)) return invalid('请填写自定义 UA。');
				if (fields.ua_custom && !/^[a-zA-Z0-9 ._/():+,-]{1,200}$/.test(fields.ua_custom)) return invalid('请检查 UA 字符或长度。');
				if (['hy2_up','hy2_dl'].some(function (k) { return own(fields,k) && !/^([1-9]\d{0,5})?$/.test(fields[k]); }))
					return invalid('HY2 限速请填写正整数或留空。');
				if (['name','include','exclude'].some(function (k) { return own(fields,k) &&
					(fields[k].length > 300 || /[\x00-\x1f\x7f]|:\/\/|(?:token|password|authorization|cookie)=/i.test(fields[k])); }))
					return invalid('请检查名称和过滤条件，不能包含链接或凭据。');
				if (migrate || original !== JSON.stringify(s)) {
					if (s.enabled) {
						if (id.length > 20 || text(u.fss().fss_data_schema) !== '2' || !/^https:/.test(fields.url || displayUrl(p)))
							return invalid('定时同步需要新版节点库和 HTTPS 订阅。');
						if (!sub.computeNextRun(s).scheduled || !/^(0|[1-9]\d?)$/.test(s.minute) || Number(s.minute) > 59 ||
							!/^(0|[1-9]\d?)$/.test(s.hour) || Number(s.hour) > 23 || !/^([1-9]|[12]\d|3[01])$/.test(s.day) ||
							!/^[1-7]$/.test(s.week) || !/^[1-9]\d?$/.test(s.interval_value) ||
							Number(s.interval_value) > [0,59,23,30][s.interval_unit] ||
							(s.type === '5' && (!s.custom_hours || s.custom_hours.split(',').some(function (v,i,all) {
								return !/^(0|[1-9]|1\d|2[0-3])$/.test(v) || all.indexOf(v) !== i;
							})))) return invalid('请检查更新频率和时间。');
					}
					fields.schedule = s.enabled ? Object.assign({},s,{custom_hours:s.type === '5' ? s.custom_hours : ''}) : {enabled:false};
				}
				if (!Object.keys(fields).length) return invalid('没有改动。');
				var lines = [u.line('档案',fields.name || p.name),u.line('编号',id),
					u.line('状态',fieldValue('enabled') ? '已启用' : '停用'),u.line('订阅链接',fields.url ? (p ? '替换' : '新增') : '保持原值')];
				if (p) lines.push(u.line('保留节点',count + ' 个'));
				if (fields.schedule || s.enabled) {
					lines.push(u.line('定时更新',!s.enabled ? '已关闭' : !fieldValue('enabled') ? '档案停用时暂停' : sub.computeNextRun(s).summary));
					if (s.enabled) lines.push(u.note('启用后自动同步，保留旧节点，不重启服务。'));
				}
				if (fields.url && /^http:/.test(fields.url)) lines.push(u.note('HTTP 链接传输时不加密。','warn'));
				if (p && fields.url) lines.push(u.note('替换链接会重置该档案的同步记录。','warn'));
				send(fields,p ? '确认修改订阅' : '确认新增订阅','仅保存',lines);
			}
			u.modal(p ? '编辑订阅档案' : '新增订阅档案',stack(
				!secure ? secureNotice() : null,
				u.toggle('启用档案',fieldValue('enabled'),function (on) { set('enabled',on); },attr('enabled')),
				input('name','档案名称'),p && ssLinksBound(p) ? quiet('ssLinks 账号绑定链接') : input('url','订阅链接',true),
				choose('download_policy','下载方式',[['auto','自动'],['direct','直连'],['proxy','未命中出口']]),
				choose('subscribe_mode','节点模式',[['1','GFW 黑名单'],['2','大陆白名单'],['3','游戏模式'],['5','全局代理']]),
				input('include','只保留'),input('exclude','排除'),
				choose('ua_mode','User-Agent',[['fixed','预设'],['custom','自定义',!secure && !(p && p.hasCustom)],['auto','自动'],['inherit','跟随默认']]),preset,custom,
				el('details',{},el('summary',{},'HY2 参数'),stack(input('hy2_up','上行速率 (Mbps)'),input('hy2_dl','下行速率 (Mbps)'),
					choose('hy2_tfo_switch','TCP 快速打开',[['0','关闭'],['1','开启'],['2','跟随订阅']]),
					choose('hy2_cg_opt','拥塞控制',[['bbr','BBR'],['reno','Reno'],['brutal','Brutal'],['force-brutal','Force Brutal']]))),
				u.toggle('定时更新',s.enabled,function (value) { s.enabled = value; visibility(); },attr('schedule_enabled')),group,
				errors),[u.cancel(),btn('核对档案',review,'primary')]);
		}
		function subscriptions() {
			if (!profileRead.status) readProfiles();
			var list = savedProfiles(), saved = savedNodes();
			return stack(
				u.top('订阅档案', '', u.tools(
					btn(profileRead.status === 'loading' ? '读取中…' : '刷新档案', readProfiles, 'sm ghost', {disabled: profileRead.status === 'loading'}),
					profileReady() ? btn('新增档案',function () { profileAction(null,0,'add'); },'primary sm') : null)),
				profileRead.status === 'loading' && !list.length ? u.note('正在读取已保存的订阅档案…') : null,
				profileRead.status === 'error' ? row(u.note('档案读取失败。', 'warn'), btn('重试', readProfiles, 'sm')) : null,
				profileRead.status === 'ready' && !profileRead.validIndex ? u.note('档案编号与列表不一致，已暂停修改。','warn') : null,
				list.length ? list.map(function (p) {
					var count = saved.filter(function (n) {
						var doc = n._doc || {};
						return n.source === p.id || doc._profile_id === p.id || doc._source_scope === 'profile_' + p.id;
					}).length;
					return box(row(bold(p.name), tag(p.enabled ? '已启用' : '已停用', p.enabled ? 'ok' : '')),
						quiet((displayUrl(p) || '未设置链接') + ' · ' + count + ' 个节点'),
						u.line('最近同步', p.last_error_ts > p.last_ok_ts ? '失败 · ' + timestamp(p.last_error_ts) : timestamp(p.last_ok_ts)),
						u.line('定时更新', scheduleInfo(p)),
						profileEditable(p) ? u.tools(
							p.enabled ? (text(u.fss().fss_data_schema) === '2' && /^https:/.test(displayUrl(p)) ?
								btn('立即同步',function () { profileAction(p,count,'sync'); },'primary sm') : quiet('同步需要新版节点库和 HTTPS 订阅')) : null,
							btn('编辑档案',function () { profileAction(p,count,'edit'); },'ghost sm'),
							count || text(u.fss().fss_data_schema) !== '2' ?
								quiet(count ? '仍有绑定节点，可在编辑中停用' : '无法核对节点归属') :
								btn('删除档案',function () { profileAction(p,count,'remove'); },'ghost sm')) :
							p.schedule_enabled ? quiet('已设定时更新，请先核对计划。') : null);
				}) : (profileRead.status === 'ready' ? u.note('尚未添加订阅档案。') : null),
				tools(u.link('导入预检', 'imports'), u.link('订阅默认值', 'defaults'), u.link('订阅日志', 'logs', {tabName: 'subscription'})));
		}

		// Local preflight, followed by one explicit confirmation per selected row.
		function newImport(tab) {
			clearSsLinks(importState);
			fileGeneration++;
			importState = {tab: tab, text: '', file: '', busy: false, error: '', reading: false, login: null, done:{}};
		}
		function readFile(ctx, file) {
			var gen = ++fileGeneration;
			ctx.done = {}; ctx.lastId = '';
			if (!file || !/\.(yaml|yml|txt|conf)$/i.test(file.name) || file.size < 1 || file.size > imp.MAX_FILE_BYTES) {
				ctx.text = ctx.file = ''; ctx.busy = false; ctx.error = '请选择不超过 4 MB 的 YAML、YML、TXT 或 CONF 文件。'; u.render(); return;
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
					'9':'password sni' + tls,
					'10':n.l3_proto==='wireguard' ?
						'ip ipv6 address private-key secret-key public-key pre-shared-key preshared-key reserved mtu persistent-keepalive fm-mode fm fm-pass fmpass domain-strategy dns' :
						'mode alpn ip ipv6 address private-key privkey public-key pubkey username user password pass sni servername client-fingerprint fingerprint pcs pin-sha256 vcn host path ip-stack stack domain-strategy dns'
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
					'9':'password passwd token sni allow_insecure' + tls,
					'10':n.l3_proto==='wireguard' ?
						'secretkey privatekey publickey psk presharedkey address localaddress reserved mtu keepalive fm fm_mode fmmode fmpass fm_pass ds domainstrategy dns remotedns' :
						'mode alpn sni fp fingerprint pcs vcn host path user pass stack ip_stack ipstack privkey privatekey pubkey publickey address ds domainstrategy dns remotedns'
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
			if (t==='10') {
				if (n.wg_fm_mode==='custom' || n.l3_finalmask_json || (n.wg_fm_pass && n.wg_fm_mode!=='salamander')) return false;
				var input=yaml || opts;
				if (n.l3_proto==='masque') {
					if (input.alpn && text(input.alpn).toLowerCase()!==n.masque_alpn) return false;
					if (input.mode && text(input.mode).toLowerCase()!==n.masque_mode) return false;
					var family=input['ip-stack'] || input.stack || input.ip_stack || input.ipstack;
					if (family && text(family).toLowerCase()!==n.masque_ip_stack) return false;
					if (n.masque_mode==='warp') {
						if (n.masque_user || n.masque_pass || input.username || input.user || input.password || input.pass || family) return false;
						delete n.masque_ip_stack;
					} else if (input.ip || input.ipv6 || input.address || input['public-key'] || input.pubkey || input.publickey || input.privkey) return false;
				}
			}
			return true;
		}
		// Keep only non-sensitive selection state in the pending task.
		function batchSaved(gen, lines, lastId, more) {
			return function () {
				if (gen !== fileGeneration || !importState || u.route() !== 'imports') return;
				filters.text = filters.source = ''; filters.kind = 'all'; filters.scroll = 0;
				if (more) {
					lines.forEach(function (line) { importState.done[line] = true; });
					importState.lastId = lastId;
				} else {
					newImport('uri');
					u.go('nodes');
				}
			};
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
			var original = ctx.text, gen = fileGeneration, eligible = result.rows.filter(selectable);
			var modern = schemaTwo(), canBatch = eligible.length > 0 && !u.items().length;
			var selected = Object.create(null), targets = Object.create(null), limit = modern ? 12 : 4;
			var count = quiet(''), warning = u.note('','warn'), review = btn('核对批量导入', checkBatch, 'primary');
			function selectable(entry) {
				return localWrite() && secureWrite() && !ctx.done[entry.lineNo] && entry.classification === 'added' && supported(entry.protocolType);
			}
			function stale() {
				return ctx !== importState || gen !== fileGeneration || original !== ctx.text || ctx.busy;
			}
			function reader() {
				var proxies, raw;
				if (/^(conf_wg|uri_wg_conf)$/.test(result.sourceFormat)) {
					// A tunnel node cannot represent host commands or per-peer split routes.
					var section='', seen={}, valid=original.split(/\r\n?|\n/).every(function(line){
						line=line.replace(/[#;].*$/,'').trim();
						if (!line) return true;
						if (/^\[Interface\]$/i.test(line) && !section) {section='interface';return true;}
						if (/^\[Peer\]$/i.test(line) && section) {section='peer';seen={};return true;}
						var pair=/^(\w+)\s*=\s*(.+)$/.exec(line), k=pair && pair[1].toLowerCase();
						if (!k || !section || (seen[k] && !/^(address|dns)$/.test(k))) return false;
						seen[k]=true;
						if (section==='interface') return /^(address|privatekey|dns|mtu|reserved)$/.test(k);
						if (k==='allowedips') return /^(0\.0\.0\.0\/0,::\/0|::\/0,0\.0\.0\.0\/0)$/.test(pair[2].replace(/\s/g,''));
						return /^(endpoint|publickey|presharedkey|persistentkeepalive|reserved)$/.test(k);
					});
					var peers=valid && imp.parseWireGuardConfBlock(original,ctx.file);
					return function(entry) {
						var matches=peers && peers.filter(function(p){return p.lineNo===entry.lineNo;});
						return matches && matches.length===1 && matches[0].parsed.node;
					};
				} else if (result.sourceFormat === 'yaml') {
					proxies = imp.parseClashYamlProxies(original).proxies || [];
				} else {
					raw = original.replace(/\r\n?/g,'\n').split('\n');
					if (/base64_bundle/.test(result.sourceFormat)) {
						var b64 = raw.map(function (v) { return v.trim(); }).filter(function (v) { return v && v[0] !== '#'; }).join('');
						raw = text(imp.decodeBase64Utf8Once(b64)).replace(/\r\n?/g,'\n').split('\n');
					}
				}
				return function (entry) {
					var parsed, proxy, uri;
					if (proxies) {
						var match = proxies.filter(function (p) { return p.lineNo === entry.lineNo; });
						if (match.length === 1) { proxy = match[0].proxy; parsed = imp.mapClashProxyToNode(proxy); }
					} else {
						uri = text(raw[entry.lineNo - 1]).trim();
						parsed = imp.parseSingleUriLine(uri);
					}
					if (!parsed || !parsed.ok || parsed.extraInvalid || !parsed.node || text(parsed.node.type) !== text(entry.protocolType) ||
						!importOptions(parsed, uri, proxy)) return null;
					return parsed.node;
				};
			}
			function choose(entry) {
				if (stale() || !selectable(entry)) return u.toast('内容已变化，请重新检查。');
				var node;
				try { node = reader()(entry); } catch (_) { node = null; }
				if (!node) return u.modal('无法完整导入',u.note('这条节点包含不支持的参数，未保存。','warn'),[u.cancel()]);
				localEditor(null, node, {gen:gen, line:entry.lineNo, more:result.rows.some(function (other) {
					return other.lineNo !== entry.lineNo && selectable(other);
				})});
			}
			function target(entry) {
				if (!modern || !entry.sameNameDifferentIdentity || privacy.hideName) return null;
				var matches = savedNodes().filter(function (n) { return n.name === entry.name; });
				if (matches.length !== 1) return null;
				var n = matches[0], d = n._doc || {};
				if (n.typeStr !== text(entry.protocolType) || !editable(n) || !/^(local|manual)$/.test(d._source) ||
					d._uid || d.uid || d.identity || d.group || text(d._dialer_proxy_unresolved) === '1' ||
					!n.identity || n.identity.length > 256 || !n.uid || n.uid.length > 256) return null;
				return n;
			}
			function updateSelection() {
				var total = Object.keys(selected).length;
				count.textContent = '已选 ' + total + ' / ' + limit;
				review.disabled = !total || total > limit;
				warning.textContent = total > limit ? '每批最多 ' + limit + ' 条，请减少选择。' : '';
				warning.hidden = total <= limit;
			}
			function selection(entry) {
				if (!canBatch) return null;
				var line = entry.lineNo, options = [['','不导入'],['add','新增']];
				if (!own(targets,line)) {
					var n = target(entry);
					targets[line] = n && {node:n,before:localHash(text(n.locator))};
				}
				if (targets[line]) options.push(['replace','替换本地节点 #' + targets[line].node.locator]);
				return u.select(options,selected[line] || '',function (value) {
					if (value) selected[line] = value;
					else delete selected[line];
					updateSelection();
				},{'aria-label':'第 ' + line + ' 行批量操作',id:'ux-import-action-' + line});
			}
			function selectPage() {
				result.rows.slice(offset,offset + size).forEach(function (entry) {
					if (Object.keys(selected).length < limit && !selected[entry.lineNo] && selectable(entry)) selected[entry.lineNo] = 'add';
				});
				page(offset);
			}
			function checkBatch() {
				function reject(message) { warning.textContent = message; warning.hidden = false; }
				if (stale() || !canBatch || schemaTwo() !== modern || !secureWrite() || u.items().length)
					return reject('内容或连接已变化，请重新检查。');
				var entries = eligible.filter(function (e) { return selected[e.lineNo]; });
				if (!entries.length || entries.length > limit || entries.length !== Object.keys(selected).length)
					return reject('请选 1 至 ' + limit + ' 条节点。');
				var params = {at:text(Date.now()),rows:[]}, details = [], next = Number(nextLocalId());
				var ids = Object.create(null), lines = [], unsafe = false, replacements = 0, read, line;
				try {
					read = reader();
					for (var i = 0; i < entries.length; i++) {
						var entry = entries[i];
						line = entry.lineNo;
						var node = read(entry), patch = node && localEditor(null,node,null,true);
						if (!selectable(entry) || !patch || !patch.name || patch.name.length > 128 || patch.name !== entry.name)
							return reject('第 ' + line + ' 行需单独核对，未提交本批。');
						var replace = selected[line] === 'replace', binding = targets[line], id, old;
						if (replace) {
							old = target(entry);
							if (!old || !binding || binding.node !== old || localHash(text(old.locator)) !== binding.before)
								return reject('第 ' + line + ' 行对应节点已变化，请重新检查。');
							id = text(old.locator);
							replacements++;
						} else if (selected[line] === 'add') id = text(next++);
						else return reject('请重新检查导入方式。');
						if (ids[id] || !/^[1-9][0-9]{0,8}$/.test(id) || (!replace && own(u.fss(),'fss_node_' + id)))
							return reject('第 ' + line + ' 行与其他节点冲突。');
						ids[id] = true;
						unsafe = unsafe || Object.keys(patch).some(function (k) { return /(_ai|_skip_cert_verify)$/.test(k) && patch[k] === '1'; });
						params.rows.push({id:id,before:replace ? binding.before : '',identity:replace ? old.identity : '',
							uid:replace ? old.uid : '',fields:patch});
						lines.push(line);
						details.push(u.line('第 ' + line + ' 行 · ' + entry.protocolShort, (replace ? '替换 #' + id : '新增') +
							(privacy.hideName ? '' : ' · ' + entry.name)));
					}
					if (imp.utf8ByteLength(JSON.stringify(params)) > 49152) return reject('本批内容超过 48 KB，请减少选择。');
				} catch (_) { return reject('导入内容无法完整读取，请单独核对。'); }
				if (savedNodes().length + entries.length - replacements > 512) return reject('导入后节点数超过 512。');
				if (unsafe) details.push(u.note('所选节点中包含跳过证书验证的设置。','warn'));
				if (replacements) details.push(u.note('替换会覆盖原节点的全部连接设置和凭据。','warn'));
				u.state.nativeAction({action:'batchNodes',params:params,title:'确认批量导入',label:'确认导入 ' + lines.length + ' 条',
					details:box(details),onSuccess:batchSaved(gen,lines,params.rows[params.rows.length-1].id,eligible.length > lines.length)});
			}
			function page(start) {
				offset = start;
				preview.textContent = '';
				var lines = result.rows.slice(offset, offset + size).map(function (entry) {
					var desc = [privacy.hideName ? '' : entry.name, entry.protocolShort, entry.classification === 'added' ? '' : entry.reason].filter(Boolean).join(' · ');
					var status = ctx.done[entry.lineNo] ? '已导入' : labels[entry.classification] || '待修复';
					return u.line('第 ' + entry.lineNo + ' 行 · ' + status, selectable(entry) ?
						tools(desc,selection(entry),btn('添加此节点', function () { choose(entry); }, 'primary sm', {'aria-label':'添加第 ' + entry.lineNo + ' 行'})) : desc);
				});
				preview.appendChild(box(lines));
				if (canBatch) updateSelection();
				if (result.rows.length > size) preview.appendChild(row(
					btn('上一页', function () { page(offset - size); }, 'sm', {disabled: offset === 0}),
					quiet((offset + 1) + '–' + (offset + lines.length) + ' / ' + result.rows.length),
					btn('下一页', function () { page(offset + size); }, 'sm', {disabled: offset + size >= result.rows.length})));
			}
			page(0);
			u.modal('导入预检结果', stack(
				importNotice(),
				canBatch ? tools(btn('选择本页可新增项',selectPage,'sm'),btn('清空选择',function () { selected = Object.create(null); page(offset); },'sm'),count) : null,
				canBatch ? warning : eligible.length && u.items().length ? u.note('批量导入前请先处理未保存的改动。','warn') : null,
				quiet('可导入 ' + counts.added + ' · 重复 ' + counts.duplicate + ' · 跳过 ' + counts.skipped + ' · 不兼容 ' +
					counts.incompatible + ' · 待修复 ' + counts.needsFix + ' · 失败 ' + counts.failed), preview),
				[u.cancel(), canBatch ? review : null]);
		}
		function ssLinksBound(p) {
			try {
				return !!JSON.parse(imp.decodeBase64Utf8Once(profileRead.kv['ss_subprof_' + p.id])).sslinks;
			} catch (_) { return false; }
		}
		var ssLinksOrigin = 'https://ss.mba';
		function clearSsLinks(ctx) {
			if (!ctx || ctx.tab !== 'account') return;
			if (ctx.credentials) ctx.credentials.email = ctx.credentials.password = '';
			ctx.credentials = null;
			var controller = ctx.auth;
			ctx.auth = null;
			if (controller) controller.abort();
			win.clearTimeout(ctx.timer);
			if (ctx.login) ctx.login.url = '';
			ctx.login = null;
			ctx.reading = false;
		}
		function ssLinksCurrent(ctx) {
			return ctx === importState && ctx.tab === 'account' && u.route() === 'imports';
		}
		function ssLinksSecure() {
			return win.isSecureContext === true && (win.location.protocol === 'https:' ||
				(win.location.origin === 'http://127.0.0.1:18080' && secureWrite())) && win.fetch && win.AbortController &&
				win.Fss4Dualstack && win.crypto && win.crypto.getRandomValues;
		}
		function profileSecure() {
			return ssLinksSecure() && secureWrite();
		}
		function ssLinksUrl(url) {
			return typeof url === 'string' && /^https:\/\/ss\.mba\/[A-Za-z0-9_./~-]+\?token=[A-Za-z0-9_~.=-]{8,512}$/.test(url) &&
				!/\/\.\.?\/|\/\/ss\.mba\/\/|[\x00-\x20\x7f]/.test(url);
		}
		function ssLinksLogin(ctx) {
			if (!ssLinksCurrent(ctx) || !ssLinksSecure() || !ctx.credentials || ctx.auth) return;
			var controller = new win.AbortController(), credentials = ctx.credentials, expected = credentials.email.toLowerCase();
			ctx.auth = controller;
			ctx.error = '';
			function active() { return ssLinksCurrent(ctx) && ctx.auth === controller; }
			function fail(message) {
				if (!active()) return;
				clearSsLinks(ctx); ctx.error = message; u.render();
			}
			function request(path, options) {
				var endpoint = ssLinksOrigin + path;
				if (!active()) return Promise.reject();
				return win.fetch(endpoint,Object.assign({
					mode:'cors',credentials:'omit',redirect:'error',referrerPolicy:'no-referrer',cache:'no-store',signal:controller.signal
				},options)).then(function (response) {
					if (!active() || !response.ok || response.status !== 200 || response.redirected || response.url !== endpoint ||
						!response.headers || !/^application\/json\b/i.test(response.headers.get('content-type') || '') ||
						Number(response.headers.get('content-length')) > 262144) throw new Error();
					return response.json();
				}).then(function (result) {
					if (!active() || !result || !result.data || typeof result.data !== 'object' || Array.isArray(result.data))
						throw new Error();
					return result.data;
				});
			}
			u.close(); u.render();
			ctx.timer = win.setTimeout(function () { fail('登录超时，请重试。'); },30000);
			// Each request goes directly to its fixed HTTPS endpoint. A CORS error,
			// redirect or changed account ends this attempt without a fallback.
			Promise.resolve().then(function () {
				if (!active()) throw new Error();
				var body = JSON.stringify(credentials);
				credentials.email = credentials.password = ''; ctx.credentials = null;
				return request('/api/v1/passport/auth/login',{method:'POST',body:body,
					headers:{'Content-Type':'application/json',Accept:'application/json',ua:'fancyss_sslinks'}});
			}).then(function (result) {
				if (!active() || typeof result.auth_data !== 'string' ||
					!/^[A-Za-z0-9._~+=/-]+( [A-Za-z0-9._~+=/-]+)?$/.test(result.auth_data) ||
					result.auth_data.length > 4096 || /[\x00-\x1f\x7f]/.test(result.auth_data)) throw new Error();
				return request('/api/v1/user/getSubscribe',{method:'GET',headers:{
					Accept:'application/json',ua:'fancyss_sslinks',Authorization:result.auth_data}});
			}).then(function (data) {
				if (!active()) return;
				var url = data.subscribe_url || data.sub_bak_url, now = Math.floor(Date.now()/1000);
				var expiry = Number(data.expired_at || 0);
				if (typeof data.email !== 'string' || data.email.trim().toLowerCase() !== expected)
					return fail('返回账号不匹配，未保存档案。');
				if (!ssLinksUrl(url)) return fail('服务未返回可验证的 ssLinks 订阅链接。');
				if (!isFinite(expiry) || expiry < 0 || Math.floor(expiry) !== expiry) return fail('无法核对套餐有效期。');
				if (expiry && expiry <= now) return fail('套餐已过期，未保存档案。');
				var hash = win.Fss4Dualstack.sha256Hex, accountHash = hash(expected);
				var expires = Math.min(expiry || now + 300,now + 300);
				win.clearTimeout(ctx.timer);
				ctx.auth = null;
				ctx.login = {name:imp.maskEmailForDisplay(expected),account:accountHash,binding:hash(accountHash + '\n' + url),
					total:Number(data.transfer_enable),used:Number(data.u || 0) + Number(data.d || 0),expiry:expiry,expires:expires,url:url};
				ctx.timer = win.setTimeout(function () {
					if (!ssLinksCurrent(ctx)) return;
					clearSsLinks(ctx); ctx.error = '本次登录已过期，请重新登录。'; u.render();
				},Math.max(0,expires * 1000 - Date.now()));
				u.render();
			}).catch(function () { fail('登录失败，请检查账号、密码及服务是否允许跨域访问。'); });
		}
		function ssLinksProfile(ctx) {
			var login = ctx.login;
			if (!login || ctx.reading || !ssLinksCurrent(ctx)) return;
			ctx.reading = true; ctx.error = ''; u.render();
			readProfiles(function () {
				if (!ssLinksCurrent(ctx) || ctx.login !== login) return;
				ctx.reading = false;
				function stop(message) { ctx.error = message; u.render(); }
				if (Date.now() >= login.expires * 1000) { clearSsLinks(ctx); return stop('本次登录已过期。'); }
				var all = savedProfiles(), raw = profileRead.kv, matched = [], conflict = false;
				if (!profileReady()) return stop('未能核对订阅档案，请重试。');
				all.forEach(function (p) {
					try {
						var doc = JSON.parse(imp.decodeBase64Utf8Once(raw['ss_subprof_' + p.id]));
						if (doc.id !== p.id) { conflict = true; return; }
						if (doc.sslinks && doc.sslinks.account === login.account) {
							if (doc.url === login.url && doc.sslinks.binding === login.binding) matched.push(p.id);
							else conflict = true;
						} else if (doc.url === login.url) conflict = true;
					} catch (_) { conflict = true; }
				});
				if (conflict || matched.length > 1) return stop('已有档案的归属或链接不一致，未修改。');
				if (matched.length === 1) { login.savedId = matched[0]; u.render(); return; }
				if (!profileSecure()) return stop('设备缺少安全写入通道，未发送订阅链接。');
				var id = profileId();
				if (own(raw,'ss_subprof_' + id) || own(raw,'ss_subprof_' + id + '_state')) return stop('请重新核对档案编号。');
				u.render();
				u.state.nativeAction({action:'profile',profileKv:raw,params:{id:id,op:'add',before:'',stateBefore:'',
					sslinks:{account:login.account,binding:login.binding,expires:login.expires},
					fields:{name:'ssLinks',url:login.url,enabled:false,ua_mode:'custom',ua_custom:'fancyss_sslinks'}},
					title:'新增 ssLinks 订阅',details:box(u.line('账号',login.name),u.line('状态','停用'),
						u.note('仅保存订阅链接，不下载节点。')),label:'确认保存',
					onSuccess:function () {
						if (ssLinksCurrent(ctx) && ctx.login === login) login.savedId = id;
						readProfiles();
					}});
			});
		}
		function account(ctx) {
			if (!ssLinksSecure()) return u.note('请通过 HTTPS 访问管理页，使用支持安全登录的浏览器。','warn');
			if (ctx.auth) return row(quiet('正在核对 ssLinks 账号…'),btn('取消登录',function () {
				clearSsLinks(ctx); ctx.error = '已取消登录。'; u.render();
			}));
			if (ctx.login) {
				var ac = ctx.login;
				function logout() { clearSsLinks(ctx); ctx.error = ''; u.close(); u.render(); }
				return box(u.line('当前账号',ac.name),
					isFinite(ac.total) && isFinite(ac.used) && ac.total > 0 && ac.used >= 0 ?
						u.line('流量',(ac.used/1073741824).toFixed(1) + ' / ' + (ac.total/1073741824).toFixed(1) + ' GB') : null,
					ac.expiry ? u.line('套餐到期',timestamp(ac.expiry)) : null,
					ac.savedId ? u.line('已关联档案',ac.savedId) : null,
					ctx.error ? u.note(ctx.error,'warn') : null,
					tools(ac.savedId ? u.link('查看订阅档案','profiles') :
						btn(ctx.reading ? '正在核对…' : '核对订阅档案',function () { ssLinksProfile(ctx); },'primary',{disabled:ctx.reading}),
						btn('切换账号',function () {
							u.modal('切换账号',u.note('退出当前登录，保留已有订阅和节点。'),[u.cancel(),btn('继续切换',logout,'primary')]);
						},'ghost',wired('show_sslinks_login_form')),
						btn('退出本次登录',logout,'ghost')));
			}
			var email = u.input('',null,Object.assign(wired('sslinks_login_email'),{type:'email',autocomplete:'off',spellcheck:'false'}));
			var password = u.input('',null,Object.assign(wired('sslinks_login_password'),{type:'password',autocomplete:'new-password'}));
			var error = el('div',{class:'sub',role:'alert'},ctx.error || '');
			function confirm() {
				if (!ssLinksCurrent(ctx) || ctx.auth || ctx.credentials) return;
				var address = email.value.trim();
				if (!/^[^@\s]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/.test(address) || address.length > 254 ||
					!password.value || password.value.length > 1024) { error.textContent = '请核对邮箱和密码。'; return; }
				ctx.credentials = {email:address,password:password.value}; password.value = ''; email.value = '';
				u.modal('登录 ssLinks',box(u.line('账号',imp.maskEmailForDisplay(address)),
					u.note('仅向 ss.mba 验证账号，登录后可单独保存订阅。')),
					[u.cancel(),btn('确认登录',function () { ssLinksLogin(ctx); },'primary')],
					function () { clearSsLinks(ctx); });
			}
			return box(!profileSecure() ? u.note('当前可登录，保存订阅还需同一主机的 WSS 连接。','warn') : null,
				u.field('登录邮箱',email),u.field('密码',password),error,
				btn('登录 ssLinks',confirm,'primary',wired('submit_sslinks_login')));
		}
		function importNotice() {
			if (!localWrite()) return u.note('仅可本地预检，编辑组件不可用。','warn');
			return secureWrite() ? null : secureNotice('仅可本地预检。');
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
				bold('拖放或选择本地文件'), quiet('YAML、YML、TXT、WireGuard CONF · 上限 4 MB'),
				el('input', Object.assign(wired('submgr_yaml_file'), {type: 'file', accept: '.yaml,.yml,.txt,.conf', 'aria-label': '选择本地文件',
					onchange: function (e) { readFile(ctx, e.target.files[0]); }})), quiet(ctx.busy ? '读取中…' : ctx.file),
				ctx.error ? u.note(ctx.error, 'warn') : null) : account(ctx);
			return stack(u.top('导入与登录', '本地预检与导入入口', u.link('订阅档案', 'profiles')),
				tabs([['uri', '分享链接'], ['file', '本地文件'], ['account', 'ssLinks']], ctx.tab, function (t) {
					if (ctx.tab !== t) { newImport(t); u.render(); }
				}), ctx.tab !== 'account' ? importNotice() : null, input,
				ctx.tab !== 'account' ? tools(btn(ctx.lastId ? '继续导入' : '检查链接 / 文件', function () { parseImport(ctx); }, 'primary', {disabled: ctx.busy}),
					ctx.lastId ? u.link('查看新节点', 'config', {node:text(ctx.lastId)}) : null,
					ctx.text ? btn('清空', function () { newImport(ctx.tab); u.render(); }, 'link') : null) : null);
		}
		function speedSchedule(locked) {
			var enabled=text(u.saved('ss_basic_lt_cru_opts'))==='1', interval=text(u.saved('ss_basic_lt_cru_time'));
			var live=text(u.saved('ss_basic_enable'))==='1', off=text(u.saved('ss_basic_latency_val') || '2')!=='2';
			var valid=/^([1-9]|[1-5][0-9])$/.test(interval);
			function summary(v) {
				if (!v) return '已关闭';
				if (60 % Number(v)===0) return '每 '+v+' 分钟';
				var at=[];
				for (var minute=0;minute<60;minute+=Number(v)) at.push(minute);
				return '每小时第 '+at.join('、')+' 分钟';
			}
			function edit() {
				var choices=[['','关闭']], value=enabled && valid ? interval : '';
				if (!off) {
					['5','10','15','20','30'].forEach(function(v){choices.push([v,summary(v)]);});
					if (value && !choices.some(function(opt){return opt[0]===value;})) choices.push([value,summary(value)]);
				} else value='';
				var control=u.select(choices,value,function(v){value=v;},wired('ss_basic_lt_cru_time'));
				u.modal('全节点定时测速',stack(u.field('测试频率',control),
					off ? u.note('设备已关闭批量延迟检测，只能移除计划。','warn') : null,
					!live ? u.note('插件已停用。重新启用后执行计划。') : null),
					[u.cancel(),btn('检查计划',function(){
						var params={ss_basic_lt_cru_opts:value?'1':'0'};
						if (value) params.ss_basic_lt_cru_time=value;
						u.state.nativeAction({action:'speedSchedule',params:params,title:'确认定时测速',label:'保存计划',
							details:box([u.line('测试范围','全部节点'),u.line('测试频率',summary(value)),
								u.line('执行时间',value ? (live?'从下次计划开始':'插件重新启用后') : '停止后续任务')])});
					},'primary')]);
			}
			return box(row(stack(el('b',{},'全节点定时测速'),quiet(!enabled ? '已关闭' : off ? '批量检测已停用' :
				!valid ? '间隔无效，请重新设置' : summary(interval)+(live?'':' · 待启用'))),
				btn('修改测速计划',edit,'sm ghost',Object.assign(wired('ss_basic_lt_cru_opts'),{disabled:locked || !u.state.nativeAction}))));
		}
		function speed() {
			var list = savedNodes(), D = win.Fss4Dualstack, schema = String(u.fss().fss_data_schema) === '2' ? 2 : 1;
			var ready = !!(u.state.speedRequest && D && win.crypto && win.crypto.getRandomValues);
			var s = speed.session || (speed.session={sequence:0,url:'gstatic',selection:Object.create(null),status:'idle',
				id:'',message:'',busy:'',rows:[],completed:0,total:0,loaded:false,at:0,timer:0});
			var endpoints = [['gstatic','www.gstatic.com'],['google','www.google.com'],['cloudflare','cp.cloudflare.com']];
			var status = {idle:'暂无任务',running:'测试中',done:'已完成',failed:'测试失败',stopped:'已停止',cleared:'已清空',stale:'已过期'};
			var errors = {BUSY:'设备正在执行其他任务。',PROTECTED:'当前配置受保护。',SERVICE_NOT_READY:'服务或 WAN 状态未就绪。',
				TOOL_UNAVAILABLE:'缺少独立测速组件，或节点缓存未就绪。',IDENTITY_MISMATCH:'节点已变更，请刷新后重新选择。',
				STALE_RULES:'配置已变更，请刷新。',NOT_FOUND:'未找到该任务。',INVALID_REQUEST:'该节点或目标暂不支持测速。'};
			function ref(n) {
				var doc=n._doc || {}, id=text(n.locator), blob=u.fss()['fss_node_'+id];
				if (!D || !valid(n) || n.uidFallback || !n.uid || !n.identity || !n.source || !n.capabilities.shunt ||
					!/^([03458])$/.test(n.typeStr) || n.dialerProxyRaw || n.dialerProxyIdentity || (schema===2 && !blob) ||
					['v2ray_use_json','xray_use_json','ss_obfs','_clash_dialer_proxy_raw'].some(function(k){return !/^(0|)$/.test(text(doc[k]));})) return null;
				return {id:id,uid:n.uid,source:n.source,identity:n.identity,blob:schema===2 ? D.sha256Hex(blob) : ''};
			}
			function key(n) {return n ? D.sha256Hex(JSON.stringify([n.id,n.uid,n.source,n.identity,n.blob])) : '';}
			function chosen() {
				return savedNodes().filter(function(n){return !!s.selection[key(ref(n))];});
			}
			function redraw() { if (u.route()==='speed') u.render(); }
			function schedule() {
				if (s.timer) win.clearTimeout(s.timer);
				if (s.busy || s.message || !s.rows.length) return;
				if (s.status!=='running') {
					s.timer=win.setTimeout(function(){if (u.route()==='speed' && !s.busy) request('query',{requestId:s.id});},60000);
					return;
				}
				s.timer=win.setTimeout(function() {
					s.timer=0;
					if (u.route()==='speed' && !s.busy) request('query',{requestId:s.id});
				},2200);
			}
			function request(op,data) {
				if (s.busy && (s.busy!=='query' || op==='query' || op==='start')) return;
				var seq=++s.sequence;
				s.busy=op; s.message=''; s.loaded=true;
				if (op==='start') {s.id=data.requestId;s.rows=[];s.completed=0;s.total=data.nodes.length;}
				if (op==='clear') s.rows=[];
				if (op!=='query') redraw();
				function fail(code) {
					if (seq!==s.sequence) return;
					s.busy='';
					if (code==='NOT_FOUND' || (op==='start' && own(errors,code))) {s.status='idle';s.id='';}
					s.message=errors[code] || '未收到有效回执，请查询原任务。';
					redraw();
				}
				return Promise.resolve().then(function(){return u.state.speedRequest(op,data);}).then(function(r){
					if (seq!==s.sequence) return;
					if (!r || r.error) return fail(r && r.error);
					if (!own(status,r.state) || typeof r.requestId!=='string' || (data.requestId && r.requestId!==data.requestId) ||
						(r.state!=='idle' && !/^SP_[A-Za-z0-9_-]{8,70}$/.test(r.requestId)) || !Array.isArray(r.results) ||
						!Number.isInteger(r.total) || r.total<0 || r.total>8 || !Number.isInteger(r.completed) || r.completed<0 ||
						r.completed>r.total || r.results.length>r.total || (op==='clear' && r.state!=='cleared') ||
						r.results.some(function(item,i){return !item || item.index!==i || !/^[1-9][0-9]{0,8}$/.test(item.id) ||
							!/^[a-f0-9]{64}$/.test(item.binding) || !/^(ok|failed|unavailable|waiting)$/.test(item.status) ||
							(item.status==='ok' && (!Number.isInteger(item.ms) || item.ms<=0 || item.ms>5000));})) return fail();
					s.status=r.state; s.id=r.requestId; s.rows=r.results; s.total=r.total; s.completed=r.completed;
					s.at=+r.at || 0; s.busy=''; s.resultUrl=r.url;
					redraw();
				},function(){fail();});
			}
			function start(picked) {
				if (s.busy || s.status==='running') return;
				var nodes = picked.map(ref), target=s.url;
				if (!nodes.length || nodes.length>8 || nodes.some(function(n){return !n;})) return u.toast('请选择 1–8 个可测节点。');
				var url=endpoints.filter(function(e){return e[0]===target;})[0];
				if (!url || !ready) return;
				u.modal('确认延迟测试',stack(u.line('目标',url[1]),u.line('节点',picked.map(name).join('、')),
					u.note('使用独立连接，当前出口保持不变。')), [u.cancel(),btn('开始测试',function() {
					if (s.busy || s.status==='running') return;
					var now=savedNodes().map(function(n){return key(ref(n));});
					if (nodes.some(function(n){return now.indexOf(key(n))<0;})) return u.toast('节点已变化，请重新选择。');
					var random=win.crypto.getRandomValues(new Uint8Array(16));
					var id='SP_'+Array.prototype.map.call(random,function(b){return ('0'+b.toString(16)).slice(-2);}).join('');
					u.close();request('start',{requestId:id,schema:schema,nodes:nodes,url:target});
				},'primary')]);
			}
			function clear() {
				var id=s.id;
				u.modal('清空本次测速',u.note('未完成的测试将停止，已有结果将清空。','warn'),
					[u.cancel(),btn('确认清空',function(){u.close();if (s.id===id) request('clear',{requestId:id});},'danger')]);
			}
			if (!s.bound) {
				var previousLeave=u.state.onNodePageLeave; s.bound=true;
				u.state.onNodePageLeave=function(from,to) {
					if (previousLeave) previousLeave(from,to);
					if (from==='speed' && to!==from) {
						if (s.timer) win.clearTimeout(s.timer);
						s.loaded=false;s.rows=[];s.timer=0;
					}
				};
			}
			if (ready && !s.loaded) request('query',{requestId:s.id});
			schedule();
			var active=s.status==='running', busy=s.busy && s.busy!=='query', paused=!!(s.message && s.id);
			var locked=!ready || !!s.busy || active || paused, count=chosen().length;
			var endpoint=endpoints.filter(function(opt){return opt[0]===s.resultUrl;})[0];
			function member(n) {
				var r=ref(n), k=key(r), result=s.rows.filter(function(item){return item.binding===k && item.id===text(n.locator);})[0];
				var desc=!r ? '暂不支持独立测速' : '未测';
				if (result && s.status!=='stale' && s.status!=='cleared') desc=result.status==='ok' ? result.ms+' ms' :
					result.status==='failed' ? '探测失败' : result.status==='unavailable' ? '节点不可用' : active ? '等待中' : '无样本';
				return row(u.toggle(name(n),!!s.selection[k],function(on){
					if (on && chosen().length>=8) {u.toast('每次最多选择 8 个节点。');redraw();return;}
					if (on) s.selection[k]=true; else delete s.selection[k];
					redraw();
				},{disabled:locked || !r,'aria-label':'选择 '+name(n)}),
					tools(tag(n.shortProtocol),quiet(desc),btn('测速',function(){start([n]);},'sm link',
						{disabled:locked || !r,'aria-label':'测速 '+name(n)})));
			}
			return stack(u.top('延迟测试','',tools(u.link('默认出口检测','checks'),u.link('返回节点库','nodes'))),
				!ready ? u.note('未连接测速服务。','warn') : null,
				speedSchedule(locked),
				box(stack(row(u.select(endpoints,s.url,function(v){s.url=v;},{disabled:locked,'aria-label':'测试目标'}),
					btn('批量测速 · '+count,function(){start(chosen());},'primary sm',{disabled:locked || !count})),
					row(quiet((s.busy==='start' ? '正在提交' : status[s.status])+(s.total ? ' · '+s.completed+'/'+s.total : '')+
						(endpoint && s.total ? ' · '+endpoint[1] : '')),
						tools(btn('查询任务',function(){request('query',{requestId:s.id});},'sm link',{disabled:!ready || !!s.busy}),
							active ? btn('停止测试',function(){request('stop',{requestId:s.id});},'sm ghost',{disabled:!!busy}) : null,
							s.id && s.status!=='cleared' ? btn('清空结果',clear,'sm link',{disabled:!!busy}) : null)),
					s.message ? u.note(s.message,'warn') : null)),
				box(list.length ? list.map(member) : u.note('当前没有已保存的节点。')));
		}

		u.page('nodes', library);
		u.page('config', nodeConfig);
		u.page('profiles', subscriptions);
		u.page('imports', imports);
		u.page('speed', speed);
	});
})();
