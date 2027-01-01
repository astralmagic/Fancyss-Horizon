/* UX-F · Node library, local node editing, import, subscriptions & latency. */
(function () {
	'use strict';

	window.Fss4UX.register(function (u) {
		var win = u.win, lib = win.Fss4Nodes, editor = win.Fss4NodeEditor;
		var sub = win.Fss4Subscribe, imp = win.Fss4Imports, edition = u.lite ? 'lite' : 'full';
		var el = u.el, btn = u.btn, stack = u.stack, row = u.row, box = u.box, tag = u.tag, tools = u.tools;
		var filters = {text: '', source: '', kind: 'all', view: '', scroll: 0};
		var privacy = {hideName: false, hideServer: false}, serial = 0, selected = '';
		var cache = null, cacheSig = '', profileRead = {version: 0, status: '', kv: null};
		var profiles = [], importState = null, hubOpen = false, hubSubAutoTried = false, fileGeneration = 0, usageSnapshot = null;
		var highlightProfile = '', activeDetail = null, unlockSeq = 0;

		function text(s) { return s == null ? '' : String(s); }
		function own(obj, k) { return Object.prototype.hasOwnProperty.call(obj, k); }
		function quiet(t) { return el('span', {class: 'sub'}, t); }
		function bold(t) { return el('strong', {}, t); }
		function wired(key) { return {'data-ux-field': key, id: 'ux-' + key}; }
		function prefFlag(key, def) { return String(u.pref ? u.pref(key, def) : u.saved(key, def)) === '1'; }
		function hideServer() { return privacy.hideServer || (prefFlag('ss_basic_noserver', '0') && !privacy.revealServer); }
		function toggleServerPrivacy() {
			var hidden = hideServer();
			if (prefFlag('ss_basic_noserver', '0')) {
				privacy.hideServer = false;
				privacy.revealServer = hidden;
			} else privacy.hideServer = !hidden;
		}
		function name(n) {
			if (privacy.hideName) return n.identityMissing && n.uid === n.locator ? '待确认节点' : '节点 ' + n.locator;
			return n.name + (n.hasDuplicateName ? ' · ' + origin(n) + ' ' + n.locator : '');
		}
		function host(n) { return hideServer() ? '' : n.server; }
		function serverText(n, portToo) {
			if (hideServer()) return '••••••••';
			return text(n.server || (n._doc && n._doc.server)) + (portToo !== false && (n.port || (n._doc && n._doc.port)) ? ':' + (n.port || n._doc.port) : '');
		}
		function kv() { return Object.assign({}, u.db(), u.fss()); }
		function subscription(n) { return n.source !== 'local' && n.source !== 'manual'; }
		function origin(n) { return subscription(n) ? '订阅节点' : '本地节点'; }
		function code(n) { return JSON.stringify([n.sessionUid || n.uid, n.source, n.identity]); }
		function valid(n) { return n && n.identityState === 'valid' && !n.orphan; }

		function nodeSignature() {
			var db = u.db(), fss = u.fss();
			if (String(fss.fss_data_schema || db.fss_data_schema) === '2') {
				var parts = ['2', text(fss.fss_node_order), text(db.ss_basic_anytls_udp)];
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
		function findNode(key) {
			if (!key) return null;
			var all = savedNodes(), id = typeof key === 'object' ? text(key.locator) : text(key);
			return all.filter(function (n) {
				return n === key || text(n.locator) === id || n.uid === id || n.sessionUid === id || (key && typeof key === 'object' && n.uid === key.uid);
			})[0] || null;
		}
		u.state.onNodePageLeave = function (from, to) {
			if (from === to) return;
			privacy.revealServer = false;
			if (from === 'subscriptions' || from === 'imports') {
				clearSsLinks(importState);
				fileGeneration++;
				if (from === 'subscriptions') highlightProfile = '';
			}
			if (from === 'speed' && speed.session) {
				var s = speed.session;
				if (s.timer) win.clearTimeout(s.timer);
				s.loaded = false; s.rows = []; s.timer = 0;
			}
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
			if (draft && draft.id && (text(draft.id) === id || (draft.uid && draft.uid === n.uid))) result.push('备用节点');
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
			return (status || (d.ms != null ? d.ms + ' ms' : '未测')) + ' · ' + when.toLocaleString();
		}
		function latencyInfo(n) {
			var d = n.latency || {};
			if (d.status === 'timeout') return {label:'超时', color:'#ff9ea6'};
			if (d.status === 'failed') return {label:'失败', color:'#ff9ea6'};
			if (d.status === 'running' || d.status === 'waiting') return {label:'测试中', color:'#fac57e'};
			var ms = d.ms != null && /^\d+$/.test(text(d.ms)) ? Number(d.ms) : null;
			if (ms == null) return {label:'未测速', color:'#8ea3b7'};
			return {label: ms + ' ms', color: ms < 60 ? '#64e2c2' : ms < 120 ? '#fac57e' : '#ff9ea6'};
		}
		function switchFilter(key, val) {
			if (key === 'source' || key === 'kind') filters.scroll = 0;
			filters[key] = val;
			u.render();
		}
		function tabs(values, currentValue, fn) {
			return el('div', {class:'tools ux-node-tabs', role:'tablist'}, values.map(function (v) {
				return btn(v[1], function () { fn(v[0]); }, 'sm ghost' + (v[0] === currentValue ? ' on' : ''), {'aria-pressed': v[0] === currentValue ? 'true' : 'false'});
			}));
		}

		var SVG_NS = 'http://www.w3.org/2000/svg';
		function svgNode(tagName, attrs, children) {
			var doc = win.document;
			var node = doc.createElementNS ? doc.createElementNS(SVG_NS, tagName) : doc.createElement(tagName);
			Object.keys(attrs || {}).forEach(function (k) { node.setAttribute(k, String(attrs[k])); });
			(children || []).forEach(function (c) { node.appendChild(c); });
			return node;
		}
		function svgWrap(children) {
			return svgNode('svg', {width:16, height:16, viewBox:'0 0 24 24', fill:'none', stroke:'currentColor',
				'stroke-width':2, 'stroke-linecap':'round', 'stroke-linejoin':'round', 'aria-hidden':'true'}, children);
		}
		function iconList() {
			return svgWrap([
				svgNode('line', {x1:8, y1:6, x2:21, y2:6}), svgNode('line', {x1:8, y1:12, x2:21, y2:12}),
				svgNode('line', {x1:8, y1:18, x2:21, y2:18}), svgNode('circle', {cx:3.5, cy:6, r:1, fill:'currentColor'}),
				svgNode('circle', {cx:3.5, cy:12, r:1, fill:'currentColor'}), svgNode('circle', {cx:3.5, cy:18, r:1, fill:'currentColor'})
			]);
		}
		function iconGrid() {
			return svgWrap([
				svgNode('rect', {x:3, y:3, width:7.5, height:7.5, rx:1.5}), svgNode('rect', {x:13.5, y:3, width:7.5, height:7.5, rx:1.5}),
				svgNode('rect', {x:3, y:13.5, width:7.5, height:7.5, rx:1.5}), svgNode('rect', {x:13.5, y:13.5, width:7.5, height:7.5, rx:1.5})
			]);
		}
		function iconEye(hidden) {
			var kids = [svgNode('path', {d:'M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z'}), svgNode('circle', {cx:12, cy:12, r:3})];
			if (hidden) kids.push(svgNode('line', {x1:3, y1:3, x2:21, y2:21}));
			return svgWrap(kids);
		}
		function iconBtn(label, icon, active, fn) {
			return el('button', {type:'button', class:'icon-tog' + (active ? ' on' : ''), title:label, 'aria-label':label,
				'aria-pressed': active ? 'true' : 'false', onclick:fn}, icon);
		}
		function viewSegControl() {
			var cards = prefFlag('ss_basic_node_cards', '1');
			return el('div', {class:'ux-icon-seg', role:'group', 'aria-label':'视图切换'},
				iconBtn('列表视图', iconList(), !cards, function () {
					filters.view = '';
					if (u.setPref) u.setPref('ss_basic_node_cards', '0');
					u.render();
				}),
				iconBtn('卡片视图', iconGrid(), cards, function () {
					filters.view = '';
					if (u.setPref) u.setPref('ss_basic_node_cards', '1');
					u.render();
				}),
				iconBtn(hideServer() ? '显示服务器地址' : '隐藏服务器地址', iconEye(hideServer()), hideServer(), function () {
					toggleServerPrivacy();
					u.render();
				}));
		}

		function shareUri(n) {
			var d = n._doc || {}, t = n.typeStr, input = n, expected = d, res;
			if (!imp || d.xray_xhttp_extra || d.trojan_plugin || d.trojan_obfs === 'websocket' ||
				d.v2ray_mux_enable === '1' || d.v2ray_kcp_seed || d.v2ray_grpc_authority || d.xray_kcp_seed ||
				(t === '8' && (d.hy2_up || d.hy2_dl || (d.hy2_cg && d.hy2_cg !== 'bbr')))) return '';
			if (t === '1') {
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
		function share(n, pushLayer) {
			if (!prefFlag('ss_basic_qrcode', '1')) return u.toast('已关闭二维码与分享。');
			if (!valid(n) || n.typeStr === '10') {
				u.toast('受限或含私钥的隧道节点不支持标准分享。'); return;
			}
			var eligible = lib.checkShareEligibility(n, {ss_basic_qrcode: '1'}, {hideName: false, hideServer: false});
			if (!eligible.allowed) { u.toast('当前协议或参数不支持标准分享。'); return; }
			var masked = privacy.hideName || hideServer(), opened = false;
			function show(title, content, actions, onCancel) {
				var fn = !opened && pushLayer ? u.pushModal : u.modal;
				opened = true;
				fn(title, content, actions, onCancel);
			}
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
				show('二维码与分享 · ' + n.name, stack(u.note('链接包含节点地址与密码，请仅发给信任的人。','warn'), qr, uri, message),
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
			show('二维码与分享', stack(u.note('分享内容包含节点地址与凭据，当前已隐藏服务器地址。', 'warn')),
				[u.cancel(), btn('显示二维码与链接', renderQr, 'primary')]);
		}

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
			if (text(raw.ss_basic_mode) === '7' && text(raw.ss_basic_shunt_unified) === '1') {
				raw.fss_node_current = raw.ss_basic_shunt_default_node;
			}
			var store = lib.createNodeLibraryStore({kv:raw, edition:edition});
			var order = all.map(function (n) { return n.uid; }), dragging = null;
			var panel = stack(), submit = btn('保存顺序', review, 'primary', {disabled:true});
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
				u.state.nativeAction({action:'order', params:{before:before, after:staged.intent.after, binding:binding},
					confirm:false, title:'保存节点顺序', label:'保存顺序'});
			}
			draw();
			u.modal('调整节点顺序', panel, [u.cancel(), submit]);
		}
		u.state.orderControl = function () {
			if (!prefFlag('ss_basic_dragable', '1') || savedNodes().length < 2 ||
				text(u.fss().fss_data_schema) !== '2') return null;
			return btn('调整节点顺序', editOrder, 'sm ghost', {disabled:!u.state.nativeAction});
		};

		function paramRows(n) {
			if (!editor || !editor.createNodeEditorStore) return [];
			var store = editor.createNodeEditorStore({kv: kv(), edition: edition});
			var opened = valid(n) && store.openEdit({uid: n.uid, locator: n.locator}).ok;
			var vm = opened ? store.getViewModel() : null, rows = [];
			if (vm) {
				editor.TABLE_ONLY_FIELDS.concat(editor.SYNONYM_FIELDS).forEach(function (fd) {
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
			return rows;
		}
		function protocolSummaryRows() {
			return editor.FULL_TYPES.map(function (t) {
				var info = editor.PROTOCOLS[t], restricted = u.lite && info.fullOnly;
				return u.line(t === 10 ? 'L3 隧道 (WG / MASQUE)' : info.shortName,
					tag(restricted ? '仅 Full 支持' : '支持', restricted ? 'warn' : 'ok'));
			});
		}
		function usageSummary(n, usages) {
			if (!valid(n)) return n.identityLabel;
			if (usages.indexOf('当前节点') >= 0) return '当前节点';
			if (usages.indexOf('未命中出口') >= 0) return '未命中出口';
			if (n.singleNodeOnly && !usages.length) return '仅单节点';
			return usages.length ? usages.join('、') : '未使用';
		}
		function speedNodeRef(n) {
			var D = win.Fss4Dualstack, schema = String(u.fss().fss_data_schema) === '2' ? 2 : 1, doc = n._doc || {};
			var id = text(n.locator), blob = u.fss()['fss_node_' + id];
			if (!D || !valid(n) || n.uidFallback || !n.uid || !n.identity || !n.source || !n.capabilities.shunt ||
				!/^([03458])$/.test(n.typeStr) || n.dialerProxyRaw || n.dialerProxyIdentity || (schema === 2 && !blob) ||
				['v2ray_use_json','xray_use_json','ss_obfs','_clash_dialer_proxy_raw'].some(function(k){return !/^(0|)$/.test(text(doc[k]));})) return null;
			return {id:id, uid:n.uid, source:n.source, identity:n.identity, blob:schema === 2 ? D.sha256Hex(blob) : ''};
		}
		function runDetailSpeed(n, outEl) {
			var D = win.Fss4Dualstack, ref = speedNodeRef(n);
			if (!u.state.speedRequest || !D || !win.crypto || !win.crypto.getRandomValues || !ref) return;
			var cur = speed.session;
			if (cur && (cur.busy || cur.status === 'running')) return u.toast('请先停止正在进行的测速。');
			var random = win.crypto.getRandomValues(new Uint8Array(16));
			var id = 'SP_' + Array.prototype.map.call(random, function (b) { return ('0' + b.toString(16)).slice(-2); }).join('');
			outEl.textContent = '测试中…';
			function stillHere() { return win.document.body.contains(outEl); }
			function apply(r) {
				if (!stillHere()) return;
				if (!r || r.error) { outEl.textContent = '测速失败'; return; }
				var item = (r.results || []).filter(function (x) { return x.id === ref.id; })[0];
				if (item && item.status === 'ok') { outEl.textContent = item.ms + ' ms'; return; }
				if (r.state === 'running' || (item && item.status === 'waiting')) {
					win.setTimeout(query, 1500);
					return;
				}
				outEl.textContent = item && item.status === 'unavailable' ? '节点不可用' : '未完成';
			}
			function query() {
				if (!stillHere()) return;
				u.state.speedRequest('query', {requestId:id}).then(apply, function () { if (stillHere()) outEl.textContent = '测速失败'; });
			}
			u.state.speedRequest('start', {requestId:id, schema:String(u.fss().fss_data_schema) === '2' ? 2 : 1, nodes:[ref], url:'gstatic'})
				.then(apply, function () { if (stillHere()) outEl.textContent = '测速失败'; });
		}
		function openNodeDetail(key) {
			var n = findNode(key);
			if (!n) { u.toast('未找到该节点。'); return; }
			selected = n.uid;
			var container = el('div', {class:'ux-node-detail-body'});
			var detailRef = {box: container, key: text(n.locator)};
			activeDetail = detailRef;
			paintDetail(container, n);
			function footer() {
				return [removeControl(n), u.cancel(), detailEditButton(n)];
			}
			u.modal('节点详情', container, footer(), null, function () {
				if (activeDetail === detailRef) activeDetail = null;
			});
		}
		function detailEditButton(n) {
			var reason = editRestriction(n);
			if (!reason) return btn('编辑节点', function () {
				localEditor(n, null, false, false, {push: true, onSaved: refreshDetail});
			}, 'primary');
			if (copyBinding(n)) return btn('编辑本地副本', function () {
				localEditor(n, null, false, true, {push: true, onSaved: refreshDetail});
			}, 'primary');
			return null;
		}
		function restrictionAction(reason) {
			var action = reason[2], control = null;
			if (typeof action === 'function') control = btn(reason[1], action, 'sm link');
			else if (action) control = u.link(reason[1], action);
			return row(quiet(reason[0]), control);
		}
		function refreshDetail(reply) {
			u.render();
			if (!activeDetail || !win.document.body.contains(activeDetail.box)) return;
			var fresh = findNode(activeDetail.key);
			if (fresh) paintDetail(activeDetail.box, fresh);
		}
		function paintDetail(container, n) {
			container.textContent = '';
			selected = n.uid;
			var all = savedNodes(), list = all;
			usageSnapshot = u.state.pathModel ? u.state.pathModel() : null;
			var usages;
			try { usages = refs(n, list); } finally { usageSnapshot = null; }
			var ref = speedNodeRef(n), speedOut = el('span', {class:'sub'}, ''), reason = !valid(n) ?
				(n.capabilities.unsupportedInLite ? '需要 Full 包，原配置已保留。' : '节点身份待确认，请核对订阅。') :
				!n.shuntCompatible ? '此协议仅支持单节点模式。' : '';
			var rows = paramRows(n);
			container.appendChild(stack(
				row(bold(name(n)), tag(n.shortProtocol || n.protocolName)),
				box(stack(
					u.line('来源', origin(n) + (subscription(n) && n._doc && n._doc._profile_id ? '' : '')),
					u.line('服务器', serverText(n, true)),
					u.line('最近延迟', delay(n)),
					u.line('用途', usageSummary(n, usages)))),
				!editRestriction(n) && reason ? quiet(reason) : null,
				tools(
					valid(n) && !n.uidFallback && (text(u.saved('ss_basic_mode')) !== '7' || n.shuntCompatible) && u.state.openExit ?
						btn(text(u.saved('ss_basic_mode')) === '7' ? '设为未命中出口' : '设为当前节点', function () {
							u.state.openExit(text(n.locator), n.uid);
						}, 'sm primary') : null,
					u.state.speedRequest && ref ? btn('测速', function () { runDetailSpeed(n, speedOut); }, 'sm ghost') : null,
					speedOut,
					prefFlag('ss_basic_qrcode', '1') ? btn('分享', function () { share(n, true); }, 'sm ghost') : null),
				el('details', {class:'ux-node-params'}, el('summary', {}, '协议参数'),
					rows.length ? box(rows) : quiet('暂无参数明细')),
				editRestriction(n) ? restrictionAction(editRestriction(n)) : null
			));
		}

		function library() {
			var p = u.params(), requestedNode = p && p.node;
			if (requestedNode) delete p.node;
			if (p && p.q) {
				filters.text = p.q; filters.source = ''; filters.kind = 'all'; filters.scroll = 0;
				delete p.q;
			}
			var all = savedNodes(), cards = prefFlag('ss_basic_node_cards', '1');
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
			if (filters.source && !own(known, filters.source)) sources.push(['lost', '来源已失效']);
			var list = el('div', {onscroll: function (e) { filters.scroll = e.target.scrollTop; }}), count = el('span', {class: 'sub', 'aria-live': 'polite'});
			function results() {
				var query = filters.text.trim().toLowerCase();
				var matches = all.filter(function (n) {
					var search = [name(n), host(n), n.server, n.protocolName, n.shortProtocol].join(' ').toLowerCase();
					if (search.indexOf(query) < 0 || (filters.source && filters.source !== n.source)) return false;
					if (filters.kind === 'used') return !!usages[n.uid].length;
					if (filters.kind === 'free') return !usages[n.uid].length;
					if (filters.kind === 'other') return !!n.singleNodeOnly;
					return true;
				});
				count.textContent = '命中 ' + matches.length + '/' + all.length;
				list.textContent = '';
				list.className = 'ux-node-results ' + (cards ? 'grid ux-node-grid' : 'stack compact');
				if (!matches.length) {
					list.appendChild(all.length ? row(u.note('没有符合条件的节点。'), btn('清除筛选', function () {
						filters.text = filters.source = ''; switchFilter('kind', 'all');
					}, 'link')) : quiet('暂无节点，可新增节点或导入分享链接。'));
					return;
				}
				var max = Math.max(10, Math.min(27, Number(u.pref ? u.pref('ss_basic_row', '15') : u.saved('ss_basic_row', '15')) || 15));
				list.style.maxHeight = (cards ? 144 * Math.ceil(max / 2) : 66 * max) + 'px';
				matches.forEach(function (n) {
					var usage = usages[n.uid], title = name(n), lat = latencyInfo(n);
					var badges = [];
					if (usage.length) {
						badges.push(tag(usage.length === 1 ? usage[0] : usage.length + ' 条规则引用', 'ok'));
						if (usage.length > 1 && usage.indexOf('当前节点') >= 0) badges = [tag('当前节点', 'ok')];
					} else badges.push(quiet(n.singleNodeOnly && valid(n) ? '仅单节点' : '未使用'));
					if (!valid(n)) badges.push(tag(n.identityLabel, 'warn'));
					var card = btn('', function () { openNodeDetail(n); }, 'ux-node-card', {
						id: 'ux-node-' + n.locator, 'aria-label': title, 'aria-current': selected === n.uid ? 'true' : 'false'});
					[
						row(bold(title), tag(n.shortProtocol)),
						quiet(serverText(n, true)),
						row(el('span', {class:'ux-node-lat', style:'color:' + lat.color + ';font-weight:650;font-size:13px'}, lat.label),
							el('span', {class:'tools ux-node-badges'}, badges))
					].forEach(function (v) { card.appendChild(v); });
					list.appendChild(card);
				});
			}
			var search = el('input', {type: 'search', value: filters.text, placeholder: '搜索名称、地址或协议', 'aria-label': '搜索名称、地址或协议',
				oninput: function (e) { filters.scroll = 0; filters.text = e.target.value; results(); }});
			results();
			if (filters.scroll && win.requestAnimationFrame) win.requestAnimationFrame(function () { list.scrollTop = filters.scroll; });
			var pageNode = stack(
				u.top('节点库', all.length + ' 个节点', tools(viewSegControl(),
					btn('导入', function () { u.state.openImportHub('uri'); }, 'sm ghost'),
					btn('新增节点', function () { u.state.openNodeEditor(null); }, 'primary sm'))),
				el('div', {class: 'ux-node-search'}, search, u.select(sources, known[filters.source] || (filters.source ? 'lost' : ''), function (v) {
					var key = Object.keys(known).filter(function (id) { return known[id] === v; })[0];
					switchFilter('source', key || '');
				}, {'aria-label': '来源'}), u.state.orderControl()),
				row(tabs([['all', '全部'], ['used', '有引用'], ['free', '未引用'], ['other', '仅单节点']], filters.kind,
					function (v) { switchFilter('kind', v); }), count),
				list);
			if (requestedNode) openNodeDetail(requestedNode);
			return pageNode;
		}

		var localTypes = ['4', '3', '0', '1', '5', '6', '7', '8', '9', '10'];
		function schemaTwo() { return text(u.fss().fss_data_schema) === '2'; }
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
		function sensitiveFieldKey(key) {
			if (typeof u.state.nodeFieldSensitive === 'function') return !!u.state.nodeFieldSensitive(key);
			return /pass|uuid|token|secret|key|auth|json|param|tuic|naive_user|masque_user|short_?id|seed/i.test(key) ||
				!!(editor && editor.TABLE_ONLY_FIELDS.concat(editor.SYNONYM_FIELDS).some(function (f) { return f.canonical === key && f.sensitive; }));
		}
		function startSecureUnlock(redraw) {
			var mySeq = ++unlockSeq;
			if (typeof u.state.openSecureConnection === 'function') u.state.openSecureConnection();
			else u.modal('安全连接', u.note('请使用同一主机的 HTTPS 安全连接，或建立本机 SSH 转发后重试。', 'warn'), [u.cancel()]);
			function tick() {
				if (mySeq !== unlockSeq) return;
				if (secureWrite()) {
					unlockSeq++;
					if (typeof redraw === 'function') redraw();
					return;
				}
				win.setTimeout(tick, 800);
			}
			win.setTimeout(tick, 800);
		}
		function secureInline(message, btnLabel, redraw) {
			return el('div', {class:'ux-secure-bar'},
				el('span', {class:'sub ux-secure-text'}, message || '修改密码需要先建立安全连接'),
				btn(btnLabel || '建立安全连接', function () { startSecureUnlock(redraw); }, 'sm ghost'));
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
			var id = text(n.locator);
			if (subscription(n) || n._doc._profile_id || n._doc._source_url_hash) return ['由订阅管理', '前往订阅', 'subscriptions'];
			if (!localWrite()) return ['编辑组件不可用，请刷新页面。'];
			if (!valid(n) || n.uidFallback || savedNodes().indexOf(n) < 0)
				return [n.capabilities.unsupportedInLite ? '此协议需要 Full 包。' : '节点身份待确认，请刷新节点库。'];
			if (!supportedParameters(n)) return ['含暂不支持编辑的参数，可另建节点。', '新增节点', function () { u.state.openNodeEditor(null); }];
			var single = [u.fss().fss_node_current,u.saved('ssconf_basic_node')].map(text).indexOf(id) >= 0;
			var split = [u.saved('ss_basic_shunt_default_node'),u.saved('ss_basic_shunt_default_dialer_node')].map(text).indexOf(id) >= 0;
			if (single || split) {
				var shunt = text(u.saved('ss_basic_mode')) === '7';
				if ((shunt ? split : single) && u.state.openExit)
					return ['正在使用此出口', '更换节点', function () { u.state.openExit(); }];
				return [single ? '请先更换单节点模式保留的节点。' : '请先更换分流模式保留的出口。', '查看方案', 'home'];
			}
			if (text(u.saved('ss_basic_proxy_ipv6_node')) === id) return ['请先更换 IPv6 出口。', '网络设置', 'network'];
			if (text(u.saved('ss_basic_block_webrtc_node')) === id) return ['请先更换 WebRTC 出口。', '网络设置', 'network'];
			if ([u.fss().fss_node_failover_backup,u.saved('ss_failover_s4_3')].map(text).indexOf(id) >= 0)
				return ['请先更换备用节点。', '故障切换', 'protection'];
			var usages = refs(n, savedNodes());
			if (usages.some(function (r) { return /的前置$/.test(r); }))
				return ['此节点正作为其他节点的前置。', '查看节点库', 'nodes'];
			if (usages.length) return ['请先解除引用（' + usages.join('、') + '）', '管理规则', 'rules'];
			return null;
		}
		function editable(n) { return !editRestriction(n); }
		function removeControl(n) {
			if (!editable(n)) return null;
			var id = text(n.locator), before = localHash(id);
			return btn('删除', function () {
				var raw = u.fss(), all = savedNodes();
				function blocked(reason) { u.modal('暂不能删除',u.note(reason,'warn'),[u.cancel()]); }
				if (all.length < 2) return blocked('请先保留一个可用节点。');
				if (!editable(n) || !n.identity || !n.uid || localHash(id) !== before ||
					(schemaTwo() && text(raw.fss_node_order) !== all.map(function (item) { return item.locator; }).join(',')) ||
					all.some(function (item) { return item !== n && (item.uid === n.uid || item.identity === n.identity ||
						item.dialerProxyIdentity === n.identity); }))
					return blocked('请同步节点列表并核对引用。');
				u.state.nativeAction({action:'removeNode', confirm:true, params:{id:id,identity:n.identity,uid:n.uid,before:before},
					title:'删除节点',label:'确认删除',details:box(u.line('节点',name(n)),u.line('协议',n.protocolName),
						u.line('当前引用','无'),u.note('将从本地节点库移除。','warn')),
					onSuccess:function () { selected = ''; filters.scroll = 0; u.closeAllModals(); u.render(); }});
			}, 'ghost sm danger');
		}

		function cleanEditorLabel(k, label) {
			if (k === 'password' || k === 'v2ray_uuid' || k === 'xray_uuid') return '密码 / UUID';
			return text(label).replace(/[（(][^）)]*凭据[^）)]*[）)]/g, '').replace(/\s+/g, ' ').trim();
		}
		function localEditor(n, imported, collect, copying, opts) {
			opts = opts || {};
			if (collect && (!imported || n || !secureWrite() || !localWrite())) return null;
			var pushLayer = !!opts.push;
			var copy = copying && copyBinding(n), editing = n && !copying;
			var id = editing ? text(n.locator) : nextLocalId();
			if (!collect && (!localWrite() || (copying && !copy) || !/^[1-9][0-9]{0,8}$/.test(id) ||
					(editing ? !editable(n) : own(u.fss(), 'fss_node_' + id)))) {
				return u.toast('节点列表已变化，请刷新后重试。');
			}
			var before = editing ? localHash(id) : '';
			var fields = editor.TABLE_ONLY_FIELDS.concat(editor.SYNONYM_FIELDS).filter(function (f) {
				return /^(mode|name|server|port|method|password|ss_obfs|ss_obfs_host|l3_proto|l3_remote_dns|l3_domain_strategy|(?:xray|trojan|hy2|anytls|rss|v2ray|naive|wg|masque)_.+)$/.test(f.canonical) &&
					!/^(xray|v2ray)_(use_json|json|show)$/.test(f.canonical);
			});
			var type = n ? n.typeStr : imported ? text(imported.type) : '4', changed = Object.create(null), store, relay;
			var saving = false, cancelled = false, openedOnce = false;
			++unlockSeq;
			function locked(k, secret) {
				return !secureWrite() && (secret || (u.state.nodeFieldSensitive && u.state.nodeFieldSensitive(k)));
			}
			function rejectImport() {
				if (collect) return null;
				u.modal('无法导入此节点', u.note('此节点包含不支持的参数，未保存。', 'warn'), [u.cancel()]);
			}
			function begin() {
				store = editor.createNodeEditorStore({kv: kv(), edition: edition});
				if (!supported(type) || !(n ? store.openEdit({uid:n.uid,locator:n.locator}) : store.openAdd(Number(type))).ok)
					return collect ? null : u.toast('无法编辑此节点。');
				if (copying) {
					store.setSaveAsCopyOptions({saveAsCopy:true,migrateRoles:false});
					set('name', text(n.name).slice(0,118).replace(/[\ud800-\udbff]$/,'') + ' · 本地副本');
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
				if (collect) return buildPatch();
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
					attrs.disabled = !!locked(k, secret);
					if (secret) {
						attrs.type = 'password'; attrs.autocomplete = 'new-password';
						attrs.placeholder = n ? '留空保留原值' : '请输入';
					}
					attrs.oninput = function (e) { changed[k] = e.target.value; };
					controls.push(u.field(label, u.input(own(changed, k) ? changed[k] : value, null, attrs)));
				}
				function select(k, label, choices) {
					var key = 'tuic_' + k;
					controls.push(u.field(label, u.select(choices, own(changed, key) ? changed[key] : relay[k] || '',
						function (v) { changed[key] = v; }, Object.assign(wired('local-' + key), {disabled:!!locked(key)}))));
				}
				input('tuic_server', '服务器（主机:端口）', relay.server);
				input('tuic_uuid', 'UUID', '', true);
				input('tuic_password', '密码', '', true);
				input('tuic_alpn', 'ALPN（逗号分隔）', (relay.alpn || []).join(','));
				select('congestion_control', '拥塞控制', [['','默认'],['bbr','BBR'],['cubic','CUBIC'],['new_reno','New Reno']]);
				select('udp_relay_mode', 'UDP 中继', [['','默认'],['native','Native'],['quic','QUIC']]);
				controls.push(u.toggle('跳过证书验证', own(changed,'tuic_skip_cert_verify') ?
					changed.tuic_skip_cert_verify === '1' : !!relay.skip_cert_verify,
					function (v) { changed.tuic_skip_cert_verify = v ? '1' : '0'; },
					Object.assign(wired('local-tuic_skip_cert_verify'), {disabled:!!locked('tuic_skip_cert_verify')})));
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
				if (!n) store.setField('tuic_json', JSON.stringify({relay:{server:patch.tuic_server,
					uuid:patch.tuic_uuid, password:patch.tuic_password}}));
			}
			function uuidFormat(value) { return /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(value || ''); }
			function draw(fresh) {
				var vm = store.getViewModel(), controls = [], errId = 'ux-local-error';
				if (!secureWrite()) controls.push(secureInline('修改密码需要先建立安全连接', '建立安全连接', function () {
					if (!cancelled && !saving) draw(false);
				}));
				if (!n && !imported) {
					controls.push(u.field('协议', u.select(localTypes.filter(supported).map(function (t) {
						return [t, editor.PROTOCOLS[t].shortName];
					}), type, function (v) {
						if (Object.keys(changed).length) return u.modal('切换协议', u.note('将清空当前已输入的内容。'),
							[btn('返回编辑', function () { draw(false); }), btn('切换协议', switchType, 'primary')]);
						switchType();
						function switchType() { type = v; changed = Object.create(null); begin(); }
					}, wired('local-type'))));
					controls.push(el('details', {class:'ux-proto-help'}, el('summary', {}, '协议支持说明'), box(protocolSummaryRows())));
				}
				fields.forEach(function (fd) {
					var k = fd.canonical;
					if (!vm.visibility.visible[k]) return;
					var attrs = wired('local-' + k), label = cleanEditorLabel(k, vm.visibility.dynamicLabels[k] || fd.label), value = vm.fields[k];
					attrs.disabled = !!locked(k, fd.sensitive || k === 'naive_user' || k === 'masque_user') ||
						!!(n && type === '10' && /^(l3_proto|masque_mode)$/.test(k));
					function choose(v) {
						if (set(k, v)) {
							draw(false);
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
						controls.push(u.field(label, u.input(own(changed, k) ? changed[k] : value, null, attrs)));
					}
				});
				if (type === '7') tuicControls(controls);
				var title = copying ? '编辑本地副本' : n ? '编辑节点' : imported ? '导入节点' : '新增节点';
				var body = el('div', {class:'ux-node-editor'}, controls, el('div', {id:errId, role:'alert'}));
				var actions = [btn('取消', function () { cancelled = true; u.close(); }, 'ghost'), btn('保存', buildPatch, 'primary')];
				var onCancel = function () { cancelled = true; };
				if ((!openedOnce || fresh) && pushLayer) { openedOnce = true; u.pushModal(title, body, actions, onCancel); }
				else { openedOnce = true; u.modal(title, body, actions, onCancel); }
			}
			function error(message) {
				var boxEl = win.document.getElementById('ux-local-error');
				if (boxEl) boxEl.textContent = message;
				else if (!collect) u.toast(message);
			}
			function buildPatch() {
				var patch = {type:type}, invalid = type === '7' && tuicPatch(patch);
				if (invalid) return collect ? null : error(invalid);
				var validation = store.validate(), vm = store.getViewModel();
				if (validation.errors.length) return collect ? null : error(validation.errors[0].message);
				if (copying && (!secureWrite() || JSON.stringify(copyBinding(n)) !== JSON.stringify(copy)))
					return collect ? null : error('订阅节点或安全连接已变化，请重试。');
				if (editing ? !editable(n) || localHash(id) !== before : id !== nextLocalId())
					return collect ? null : error('节点已变化，请重试。');
				fields.forEach(function (fd) {
					var k = fd.canonical;
					if (!vm.visibility.visible[k]) return;
					if (fd.sensitive || k === 'naive_user' || k === 'masque_user') {
						if (changed[k]) patch[k] = changed[k];
					} else if (fd.kind === 'checkbox') {
						if (!copying || (vm.fields[k] === '1') !== (text(n._doc[k]) === '1'))
							patch[k] = vm.fields[k] === '1' ? '1' : '0';
					} else if (own(changed, k)) patch[k] = changed[k];
					else if (!n) patch[k] = text(vm.fields[k]);
				});
				if (n && !Object.keys(changed).length && !copying) return collect ? null : error('没有改动。');
				if (copying) {
					if (!patch.name || patch.name === n.name) return collect ? null : error('请为本地副本设置不同的名称。');
					if (!Object.keys(patch).some(function (k) {
						return !/^(type|mode|name)$/.test(k) && patch[k] !== text(n._doc[k]);
					})) return collect ? null : error('请修改需要另存的连接参数。');
				}
				if ((patch.v2ray_uuid && !uuidFormat(patch.v2ray_uuid)) || (patch.xray_uuid && !uuidFormat(patch.xray_uuid)))
					return collect ? null : error('请填写有效的 UUID。');
				if (type === '8' && patch.hy2_port && !/^[0-9]+$/.test(patch.hy2_port))
					return collect ? null : error('当前仅支持单一端口。');
				if (type === '10' && vm.fields.wg_fm_mode === 'custom') return collect ? null : error('无法保存自定义 FinalMask。');
				if (collect) return patch;
				var needsSecure = !editing || copying || Object.keys(patch).some(sensitiveFieldKey);
				if (needsSecure && !secureWrite()) {
					error('修改密码需要先建立安全连接');
					return;
				}
				var params = {id:id, before:before, at:text(Date.now()), fields:patch};
				if (copying) params.copyFrom = copy;
				var detailLines = [u.line('协议', editor.PROTOCOLS[type].shortName), u.line('节点', privacy.hideName ? '已隐藏' : vm.fields.name),
					u.line('位置', copying ? '新增本地副本' : n ? '更新本地节点' : '新增至节点库')];
				if (copying) detailLines.push(u.line('原订阅节点', name(n)), u.line('当前出口与引用', '保持不变'));
				if (patch.tuic_skip_cert_verify === '1' || patch.anytls_ai === '1') detailLines.push(u.note('已选择跳过证书验证，请确认服务器身份。', 'warn'));
				saving = true;
				u.state.nativeAction({action:'localNode', params:params, confirm:false,
					title:copying ? '保存本地副本' : n ? '修改节点' : '新增节点', label:'保存', details:box(detailLines), onSuccess:function (reply) {
						filters.text = filters.source = ''; filters.kind = 'all'; filters.scroll = 0;
						u.render();
						if (typeof opts.onSaved === 'function') opts.onSaved(reply);
						else if (!n && !activeDetail && u.route() !== 'nodes') u.go('nodes');
					}});
				return patch;
			}
			return begin();
		}
		u.state.openNodeEditor = function (key) {
			if (key == null || key === '') {
				if (!localWrite()) return u.modal('无法新增节点', u.note('编辑组件不可用，请刷新页面。', 'warn'), [u.cancel()]);
				return localEditor(null);
			}
			var n = findNode(key);
			if (!n) return u.toast('未找到该节点。');
			if (!editRestriction(n)) return localEditor(n);
			if (copyBinding(n)) return localEditor(n, null, false, true);
			openNodeDetail(n.locator);
		};
		u.state.newNode = function () { u.state.openNodeEditor(null); };
		u.state.openNodeDetail = function (key) { openNodeDetail(key); };

		function savedProfiles() {
			var raw = profileRead.kv || kv(), order = text(raw.ss_subprof_ids).split(',').filter(Boolean);
			profiles = sub.extractProfilesFromKv(raw).map(function (p) {
				delete p._rawUrl;
				p.hasCustom = !!p.ua_custom;
				delete p.ua_custom;
				return p;
			});
			profileRead.validIndex = order.length === profiles.length && order.join(',') === text(raw.ss_subprof_ids) &&
				order.every(function (id, index) { return id === profiles[index].id && order.indexOf(id) === index; });
			return profiles;
		}
		function readProfiles(after) {
			var j = win.jQuery || win.$;
			if (!j || !j.ajax) {
				profileRead.status = 'unavailable';
				if (typeof after === 'function') after();
				return;
			}
			var gen = ++profileRead.version, done = false;
			profileRead.status = 'loading';
			function finish(value) {
				if (done || gen !== profileRead.version) return;
				done = true;
				var ok = value && typeof value === 'object' && !Array.isArray(value);
				profileRead.status = ok ? 'ready' : 'error';
				if (ok) profileRead.kv = value;
				if (u.route() === 'subscriptions') u.render();
				if (typeof after === 'function') after();
				else if (hubOpen && importState && importState.tab === 'sub') redrawHub();
			}
			j.ajax({url: '/_api/ss_subprof_', type: 'GET', dataType: 'json', cache: false, timeout: 10000,
				success: function (data) { finish(data && data.result && data.result[0]); }, error: function () { finish(null); }});
		}
		function scheduleShort(p) {
			if (!p.enabled) return '已停用';
			var s = {};
			Object.keys(p).forEach(function (k) { if (k.indexOf('schedule_') === 0) s[k.slice(9)] = p[k]; });
			if (!s.enabled) return '手动更新';
			var run = sub.computeNextRun(s);
			return run.scheduled ? run.summary : '计划待检查';
		}
		function scheduleInfo(p) {
			var s = {};
			Object.keys(p).forEach(function (k) { if (k.indexOf('schedule_') === 0) s[k.slice(9)] = p[k]; });
			var run = sub.computeNextRun(s);
			if (!p.enabled) return '已停用';
			if (!s.enabled) return '手动更新';
			if (!run.scheduled) return '请检查计划参数';
			return run.summary + ' · 下次 ' + new Date(run.nextRunMs).toLocaleString();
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
		function createProfileForm(p, count) {
			var raw = profileRead.kv, version = profileRead.version, id = p ? p.id : profileId();
			var key = 'ss_subprof_' + id, hash = win.Fss4Dualstack.sha256Hex;
			var before = raw[key] ? hash(raw[key]) : '', stateBefore = raw[key + '_state'] ? hash(raw[key + '_state']) : '';
			var changes = Object.create(null);
			var defaults = {
				name:'', enabled:true, subscribe_mode:u.saved('ssr_subscribe_mode','2') || '2',
				download_policy:({1:'proxy',2:'direct'})[u.saved('ss_basic_online_links_proxy')] || 'auto',
				ua_mode:'fixed', ua_preset:['default','curl','v2rayn','v2rayng','shadowrocket'][u.saved('ss_basic_online_ua')] || 'default',
				include:u.saved('ss_basic_include',''), exclude:u.saved('ss_basic_exclude',''),
				hy2_up:u.saved('ss_basic_hy2_up_speed',''), hy2_dl:u.saved('ss_basic_hy2_dl_speed',''),
				hy2_tfo_switch:u.saved('ss_basic_hy2_tfo_switch','2') || '2', hy2_cg_opt:u.saved('ss_basic_hy2_cg_opt','bbr') || 'bbr'
			};
			if (!p) Object.keys(defaults).forEach(function (k) { changes[k] = defaults[k]; });
			function fieldValue(k) {
				if (own(changes, k)) return changes[k];
				return p && p[k] != null && (p[k] !== 'inherit' || k === 'ua_mode') ? p[k] : defaults[k];
			}
			function set(k, value) {
				if ((p && p[k] === value) || (!value && (k === 'ua_custom' || k === 'url'))) delete changes[k];
				else changes[k] = value;
			}
			function attr(k) { return wired('submgr_profile_' + k); }
			var s = {enabled:false, type:'1', week:'1', day:'7', hour:'3', minute:'5', interval_unit:'2', interval_value:'1', custom_hours:''};
			if (p) Object.keys(s).forEach(function (k) { if (p['schedule_' + k] != null) s[k] = p['schedule_' + k]; });
			var original = JSON.stringify(s), clocks = {}, group, preset, custom;
			var migrate = false;
			try {
				migrate = !!(p && p.schedule_enabled && JSON.parse(imp.decodeBase64Utf8Once(raw[key])).schedule.native !== true);
			} catch (_) { migrate = false; }
			function renderFields() {
				var secure = secureWrite();
				function input(k, label, secret) {
					var attrs = attr(k);
					if (secret) {
						attrs.disabled = !secure;
						attrs.type = 'password'; attrs.autocomplete = 'new-password';
						attrs.placeholder = p && (k === 'url' || p.hasCustom) ? '留空保留原值' : '请输入';
					}
					attrs.oninput = function (e) { set(k, e.target.value); };
					return u.field(label, u.input(secret ? '' : text(fieldValue(k)), null, attrs));
				}
				function choose(k, label, opts) {
					return u.field(label, u.select(opts, fieldValue(k), function (v) { set(k, v); if (k === 'ua_mode') updateUa(); }, attr(k)));
				}
				preset = choose('ua_preset', 'User-Agent 预设', [['default','默认'],['curl','curl'],['v2rayn','v2rayN'],
					['v2rayng','v2rayNG'],['shadowrocket','Shadowrocket']]);
				custom = input('ua_custom', '自定义 User-Agent', true);
				function updateUa() { preset.hidden = fieldValue('ua_mode') !== 'fixed'; custom.hidden = fieldValue('ua_mode') !== 'custom'; }
				updateUa();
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
				function clock(k, label, options) {
					var attrs = attr('schedule_' + k);
					function change(value) { s[k] = value; visibility(); }
					attrs.oninput = function (e) { change(e.target.value); };
					return clocks[k] = u.field(label, options ? u.select(options, s[k], change, attrs) : u.input(s[k], change, attrs));
				}
				group = stack(clock('type', '更新频率', [['1','每天'],['2','每周'],['3','每月'],['4','按间隔'],['5','指定小时']]),
					clock('week', '星期', [['1','周一'],['2','周二'],['3','周三'],['4','周四'],['5','周五'],['6','周六'],['7','周日']]),
					clock('day', '日期 (1–31)'), clock('interval_value', '间隔'),
					clock('interval_unit', '单位', [['1','分钟'],['2','小时'],['3','天']]), clock('custom_hours', '指定小时 (如 3,8,12)'),
					clock('hour', '小时 (0–23)'), clock('minute', '分钟 (0–59)'));
				visibility();
				var main = [
					u.toggle('启用档案', fieldValue('enabled'), function (on) { set('enabled', on); }, attr('enabled')),
					input('name', '名称'),
					p && ssLinksBound(p) ? quiet('ssLinks 账号绑定链接') : input('url', '订阅链接', true)
				];
				var more = stack(
					choose('download_policy', '下载方式', [['auto','自动'],['direct','直连'],['proxy','未命中出口']]),
					choose('subscribe_mode', '节点模式', [['1','GFW 黑名单'],['2','大陆白名单'],['3','游戏模式'],['5','全局代理']]),
					input('include', '只保留关键词'), input('exclude', '排除关键词'),
					choose('ua_mode', 'User-Agent', [['fixed','预设'],['custom','自定义'],['auto','自动'],['inherit','跟随默认']]), preset, custom,
					el('details', {}, el('summary', {}, 'HY2 参数'), stack(input('hy2_up', '上行速率 (Mbps)'), input('hy2_dl', '下行速率 (Mbps)'),
						choose('hy2_tfo_switch', 'TCP 快速打开', [['0','关闭'],['1','开启'],['2','跟随订阅']]),
						choose('hy2_cg_opt', '拥塞控制', [['bbr','BBR'],['reno','Reno'],['brutal','Brutal'],['force-brutal','Force Brutal']]))),
					u.toggle('定时更新', s.enabled, function (value) { s.enabled = value; visibility(); }, attr('schedule_enabled')), group);
				return {main:main, more:more, full:main.concat([more])};
			}
			function stale() {
				return raw !== profileRead.kv || version !== profileRead.version ||
					(raw[key] ? hash(raw[key]) : '') !== before || (raw[key + '_state'] ? hash(raw[key + '_state']) : '') !== stateBefore;
			}
			function buildFields(op) {
				var fields = Object.assign({}, changes), mode = fieldValue('ua_mode');
				function fail(msg) { return {error:msg}; }
				if (stale() || !profileReady()) return fail('档案已变化，请刷新后重试。');
				if (op === 'add' && (own(raw, key) || own(raw, key + '_state'))) return fail('档案编号重复，请重试。');
				if (mode !== 'fixed') delete fields.ua_preset;
				if (mode !== 'custom') delete fields.ua_custom;
				if (own(fields, 'name')) fields.name = text(fields.name).trim();
				if (!text(fieldValue('name')).trim() || text(fieldValue('name')).length > 80) return fail('请填写 1–80 字的名称。');
				if (!p && !fields.url) return fail('请填写订阅链接。');
				if (fields.url && (!/^https?:\/\/(?:[A-Za-z0-9.-]+|\[[a-fA-F0-9:]+\])(?::[1-9]\d{0,4})?(?:[/?][^\s#<>"\\]*)?$/.test(fields.url) ||
					imp.utf8ByteLength(fields.url) > 2048 || /%(?:0a|0d|00)/i.test(fields.url)))
					return fail('请填写有效的 HTTP 或 HTTPS 订阅链接。');
				if (mode === 'custom' && !fields.ua_custom && !(p && p.hasCustom)) return fail('请填写自定义 User-Agent。');
				if (fields.ua_custom && !/^[a-zA-Z0-9 ._/():+,-]{1,200}$/.test(fields.ua_custom)) return fail('请检查 User-Agent 字符或长度。');
				if (['hy2_up','hy2_dl'].some(function (k) { return own(fields, k) && !/^([1-9]\d{0,5})?$/.test(fields[k]); }))
					return fail('HY2 限速请填写正整数或留空。');
				if (['name','include','exclude'].some(function (k) { return own(fields, k) &&
					(text(fields[k]).length > 300 || /[\x00-\x1f\x7f]|:\/\/|(?:token|password|authorization|cookie)=/i.test(text(fields[k]))); }))
					return fail('请检查名称和过滤条件，不能包含链接或凭据。');
				if (migrate || original !== JSON.stringify(s)) {
					if (s.enabled) {
						if (id.length > 20 || text(u.fss().fss_data_schema) !== '2' || !/^https:/.test(fields.url || displayUrl(p)))
							return fail('定时同步需要新版节点库和 HTTPS 订阅。');
						if (!sub.computeNextRun(s).scheduled || !/^(0|[1-9]\d?)$/.test(s.minute) || Number(s.minute) > 59 ||
							!/^(0|[1-9]\d?)$/.test(s.hour) || Number(s.hour) > 23 || !/^([1-9]|[12]\d|3[01])$/.test(s.day) ||
							!/^[1-7]$/.test(s.week) || !/^[1-9]\d?$/.test(s.interval_value) ||
							Number(s.interval_value) > [0,59,23,30][s.interval_unit] ||
							(s.type === '5' && (!s.custom_hours || s.custom_hours.split(',').some(function (v, i, all) {
								return !/^(0|[1-9]|1\d|2[0-3])$/.test(v) || all.indexOf(v) !== i;
							})))) return fail('请检查更新频率和时间。');
					}
					fields.schedule = s.enabled ? Object.assign({}, s, {custom_hours:s.type === '5' ? s.custom_hours : ''}) : {enabled:false};
				}
				if (op === 'edit' && !Object.keys(fields).length) return fail('没有改动。');
				if ((fields.url || fields.ua_custom) && !secureWrite()) return fail('保存订阅需要先建立安全连接。');
				var warnLines = [];
				if (fields.url && /^http:/.test(fields.url)) warnLines.push(u.note('HTTP 链接传输时不加密。', 'warn'));
				if (p && fields.url) warnLines.push(u.note('替换链接会重置该档案的同步记录。', 'warn'));
				return {fields:fields, warnLines:warnLines};
			}
			return {id:id, key:key, before:before, stateBefore:stateBefore, renderFields:renderFields, buildFields:buildFields};
		}
		function profileAction(p, count, op) {
			if (!profileReady() || (p && !profileEditable(p))) return u.toast('请刷新订阅列表。');
			var raw = profileRead.kv;
			function send(params, title, label, lines, confirmFlag, extra) {
				var spec = {action:'profile', params:params, profileKv:raw, title:title, label:label, details:box(lines),
					confirm:confirmFlag, onSuccess:function () { readProfiles(); u.render(); }};
				if (extra) Object.keys(extra).forEach(function (k) { spec[k] = extra[k]; });
				u.state.nativeAction(spec);
			}
			if (op === 'sync') {
				return send({op:'sync', id:p.id, before:win.Fss4Dualstack.sha256Hex(raw['ss_subprof_' + p.id]),
					stateBefore:raw['ss_subprof_' + p.id + '_state'] ? win.Fss4Dualstack.sha256Hex(raw['ss_subprof_' + p.id + '_state']) : '', fields:{}},
					'同步订阅', '确认同步', [u.line('档案', p.name)], true, {previewDetails:function (r) {
						var s = r && r.summary;
						if (!s || s.removed !== 0 || ['added','updated','kept'].some(function (key) {
							return typeof s[key] !== 'number' || !(s[key] >= 0 && s[key] <= 512 && Math.floor(s[key]) === s[key]);
						})) return null;
						return box([u.line('档案', p.name), u.line('新增', s.added + ' 个'), u.line('更新', s.updated + ' 个'),
							u.line('保留', s.kept + ' 个'), u.note('订阅中已消失的节点会保留，当前出口不变。')]);
					}});
			}
			if (op === 'remove') {
				if (count || text(u.fss().fss_data_schema) !== '2')
					return u.modal('暂不能删除', u.note(count ? '档案仍绑定节点，请先处理引用。' : '无法核对节点归属。', 'warn'), [u.cancel()]);
				return send({op:'remove', id:p.id, before:win.Fss4Dualstack.sha256Hex(raw['ss_subprof_' + p.id]),
					stateBefore:raw['ss_subprof_' + p.id + '_state'] ? win.Fss4Dualstack.sha256Hex(raw['ss_subprof_' + p.id + '_state']) : '', fields:{}},
					'删除订阅', '确认删除', [u.line('档案', p.name), u.line('编号', p.id), u.line('关联节点', '无'),
					u.note('将删除订阅和同步记录。', 'warn')], true);
			}
			var form = createProfileForm(p, count), errors = el('div', {class:'sub ux-profile-error', role:'alert'});
			function save() {
				var built = form.buildFields(p ? 'edit' : 'add');
				if (built.error) { errors.textContent = built.error; return; }
				var lines = [u.line('名称', built.fields.name || p.name)];
				if (built.fields.schedule) lines.push(u.line('定时更新', built.fields.schedule.enabled ? sub.computeNextRun(built.fields.schedule).summary : '已关闭'));
				send({op:p ? 'edit' : 'add', id:form.id, before:form.before, stateBefore:form.stateBefore, fields:built.fields},
					p ? '修改订阅' : '新增订阅', '保存', lines.concat(built.warnLines), false);
			}
			function draw() {
				var parts = form.renderFields();
				u.modal(p ? '编辑档案' : '新增订阅档案', stack(
					!secureWrite() ? secureInline('保存订阅需要先建立安全连接', '建立安全连接', draw) : null,
					parts.full, errors), [u.cancel(), btn('保存', save, 'primary')]);
			}
			draw();
		}
		function subscriptionsPage() {
			if (!profileRead.status) readProfiles();
			var p = u.params();
			if (p && p.profile) { highlightProfile = text(p.profile); delete p.profile; }
			var list = savedProfiles(), saved = savedNodes();
			var cards = list.map(function (prof) {
				var count = saved.filter(function (n) {
					var doc = n._doc || {};
					return n.source === prof.id || doc._profile_id === prof.id || doc._source_scope === 'profile_' + prof.id;
				}).length;
				var editable = profileEditable(prof);
				var delControl = count > 0 ? el('span', {class:'sub ux-profile-busy'}, count + ' 个节点正在使用，暂不可删除') :
					text(u.fss().fss_data_schema) === '2' && editable ?
						btn('删除', function () { profileAction(prof, count, 'remove'); }, 'sm ghost danger') : null;
				return el('div', {class:'box ux-profile-card' + (highlightProfile === prof.id ? ' hl' : ''), id:'ux-profile-' + prof.id},
					stack(
						row(el('div', {}, bold(prof.name), ' ', tag(prof.enabled ? '已启用' : '已停用', prof.enabled ? 'ok' : '')),
							quiet(scheduleShort(prof))),
						quiet((displayUrl(prof) || '未设置链接') + ' · 绑定节点 ' + count + ' 个'),
						u.line('最近同步', prof.last_error_ts > prof.last_ok_ts ? '失败 · ' + timestamp(prof.last_error_ts) : timestamp(prof.last_ok_ts)),
						prof.schedule_enabled ? u.line('定时更新', scheduleInfo(prof)) : null,
						editable ? tools(
							prof.enabled && text(u.fss().fss_data_schema) === '2' && /^https:/.test(displayUrl(prof)) ?
								btn('立即同步', function () { profileAction(prof, count, 'sync'); }, 'sm primary') : null,
							btn('编辑', function () { profileAction(prof, count, 'edit'); }, 'sm ghost'),
							delControl) : (prof.schedule_enabled ? quiet('定时同步已开启') : null)
					));
			});
			var result = stack(
				u.top('订阅与导入', '', tools(
					btn('默认设置', function () { openSubDefaults(); }, 'sm ghost'),
					btn('添加订阅 / 导入节点', function () { openImportHub('sub'); }, 'primary sm'))),
				profileRead.status === 'loading' && !list.length ? quiet('正在读取订阅…') : null,
				profileRead.status === 'error' ? row(u.note('订阅读取失败。', 'warn'), btn('重试', function () { readProfiles(); }, 'sm')) : null,
				profileRead.status === 'ready' && !profileRead.validIndex ? u.note('订阅列表有更新，请刷新后再操作。', 'warn') : null,
				cards.length ? cards : (profileRead.status === 'ready' ? quiet('尚未添加订阅档案。') : null)
			);
			if (highlightProfile && win.requestAnimationFrame) {
				win.requestAnimationFrame(function () {
					var targetEl = win.document.getElementById('ux-profile-' + highlightProfile);
					if (targetEl && targetEl.scrollIntoView) targetEl.scrollIntoView({block:'nearest'});
				});
			}
			return result;
		}

		function openSubDefaults() {
			var hasProfiles = !!text(u.saved('ss_subprof_ids', '') || (profileRead.kv && profileRead.kv.ss_subprof_ids) || '').trim();
			var scheduleKeys = ['ss_basic_node_update', 'ss_basic_node_update_day', 'ss_basic_node_update_hr'];
			var omit = ['ss_online_links', 'ss_adv_sub'].concat(hasProfiles ? scheduleKeys : []);
			var items = (u.state.catalog || []).filter(function (f) {
				return f && f.p === 'defaults' && f.k && omit.indexOf(f.raw) < 0;
			});
			var draft = Object.create(null);
			items.forEach(function (f) {
				var v = String(u.saved(f.raw, f.v == null ? '' : f.v));
				if (f.t === 'select') {
					var opts = (f.o || []).filter(function (o) { return o[0] !== 'group'; }).map(function (o) { return String(o[0]); });
					if (opts.indexOf(v) < 0) v = String(f.v);
				}
				draft[f.raw] = v;
			});
			var errorBox = el('div', {class:'sub', role:'alert'});
			function redraw() {
				var groups = Object.create(null), order = [];
				items.forEach(function (f) {
					var g = f.g || '', key = f.raw, attrs = {id:'ux-' + key, 'data-ux-field':key};
					if (!groups[g]) { groups[g] = []; order.push(g); }
					if (f.t === 'checkbox') {
						groups[g].push(u.toggle(f.n, draft[key] === '1', function (on) { draft[key] = on ? '1' : '0'; }, attrs));
					} else if (f.t === 'select') {
						var opts = (f.o || []).filter(function (o) { return o[0] !== 'group'; });
						attrs.disabled = (key === 'ss_basic_node_update_day' || key === 'ss_basic_node_update_hr') && draft.ss_basic_node_update !== '1';
						groups[g].push(u.field(f.n, u.select(opts, draft[key], function (val) {
							draft[key] = val;
							if (key === 'ss_basic_node_update') redraw();
						}, attrs)));
					} else {
						attrs.oninput = function (e) { draft[key] = e.target.value; };
						groups[g].push(u.field(f.n, u.input(draft[key], null, attrs)));
					}
				});
				u.modal('订阅默认设置', stack(order.map(function (g) {
					return box(stack(g ? el('h3', {}, g) : null, groups[g]));
				}), errorBox), [u.cancel(), btn('保存', save, 'primary')]);
			}
			function save() {
				var params = Object.create(null), invalid = '';
				items.forEach(function (f) {
					var k = f.raw, v = text(draft[k]);
					if (/^ss_basic_hy2_(up|dl)_speed$/.test(k) && !/^(?:[1-9][0-9]{0,5})?$/.test(v)) invalid = 'HY2 速率应留空或填写正整数。';
					if (/^ss_basic_(include|exclude)$/.test(k) && (v.length > 300 || /[\x00-\x1f\x7f]|:\/\//.test(v)))
						invalid = '关键词限 300 字，不能包含链接或控制符。';
					if (k === 'ss_basic_node_update_day' && !/^[0-7]$/.test(v)) invalid = '请检查更新日期。';
					if (k === 'ss_basic_node_update_hr' && !/^([0-9]|1[0-9]|2[0-3])$/.test(v)) invalid = '请检查更新时间。';
					params[k] = v;
				});
				if (hasProfiles && Object.keys(params).some(function (k) { return scheduleKeys.indexOf(k) >= 0; }))
					invalid = '已有订阅档案使用各自的定时设置。';
				if (invalid) { errorBox.textContent = invalid; return; }
				u.state.nativeAction({action:'subDefaults', params:params, confirm:false, title:'订阅默认设置', label:'保存'});
			}
			redraw();
		}
		u.state.openSubDefaults = function () { openSubDefaults(); };
		function openViewPrefs() {
			function redraw() {
				var rowOpts = [];
				for (var i = 10; i <= 27; i++) rowOpts.push([String(i), i + ' 行']);
				u.modal('显示偏好', box(stack(
					u.toggle('默认使用卡片视图', prefFlag('ss_basic_node_cards', '1'), function (on) { u.setPref('ss_basic_node_cards', on ? '1' : '0'); redraw(); }, {'id':'ux-pref-node_cards'}),
					u.toggle('隐藏服务器地址', prefFlag('ss_basic_noserver', '0'), function (on) { u.setPref('ss_basic_noserver', on ? '1' : '0'); redraw(); }, {'id':'ux-pref-noserver'}),
					u.toggle('允许二维码与分享', prefFlag('ss_basic_qrcode', '1'), function (on) { u.setPref('ss_basic_qrcode', on ? '1' : '0'); redraw(); }, {'id':'ux-pref-qrcode'}),
					u.field('节点列表显示行数', u.select(rowOpts, text(u.pref('ss_basic_row', '15')), function (v) { u.setPref('ss_basic_row', v); redraw(); }, {'id':'ux-pref-row'}))
				)), [u.cancel(), u.hasPrefs() ? btn('恢复默认偏好', function () { u.clearPrefs(); redraw(); }, 'ghost') : null]);
			}
			redraw();
		}
		u.state.openViewPrefs = function () { openViewPrefs(); };

		function newHubState(tab) {
			return {tab: tab, text: '', file: '', busy: false, error: '', reading: false, login: null,
				done: Object.create(null), selected: Object.create(null), targets: Object.create(null),
				offset: 0, result: null, resultOriginal: '', resultGen: 0, size: 30, limit: schemaTwo() ? 12 : 4};
		}
		function normalizeImportTab(tabKey) {
			var k = text(tabKey).toLowerCase();
			if (k === 'sub' || k === 'subscribe' || k === 'subscription') return 'sub';
			if (k === 'file' || k === 'yaml') return 'file';
			if (k === 'sslinks' || k === 'account') return 'sslinks';
			return 'uri';
		}
		function switchHubTab(t) {
			if (!importState || t === importState.tab) return;
			clearSsLinks(importState);
			fileGeneration++;
			importState = newHubState(t);
			redrawHub();
		}
		function hubActions() {
			var ctx = importState;
			if (ctx.tab === 'sub') return [u.cancel(), btn('保存', function () { saveHubSub(ctx); }, 'primary', {disabled:!profileReady()})];
			if (ctx.tab === 'sslinks') return [u.cancel()];
			var total = Object.keys(ctx.selected).length;
			var actions = [u.cancel()];
			if (ctx.result) actions.push(btn('导入选中的 ' + total + ' 个节点', function () { submitBatchImport(ctx); }, 'primary',
				{id:'ux-import-submit', disabled:importSubmitDisabled(ctx)}));
			return actions;
		}
		function importSubmitDisabled(ctx) {
			var total = Object.keys(ctx.selected).length;
			return !(ctx.canSelect && total > 0 && total <= ctx.limit);
		}
		function updateImportSelection(ctx) {
			if (ctx !== importState || !ctx.result) return;
			var total = Object.keys(ctx.selected).length;
			if (ctx.selCountEl) ctx.selCountEl.textContent = '已选 ' + total + ' / ' + ctx.limit;
			if (ctx.footerBtn) {
				ctx.footerBtn.textContent = '导入选中的 ' + total + ' 个节点';
				ctx.footerBtn.disabled = importSubmitDisabled(ctx);
			}
			if (ctx.warningEl) {
				ctx.warningEl.textContent = total > ctx.limit ? '每批最多 ' + ctx.limit + ' 条，请减少选择。' : '';
				ctx.warningEl.hidden = total <= ctx.limit;
			}
		}
		function redrawHub() {
			if (!importState) return;
			var ctx = importState;
			var body;
			if (ctx.tab === 'sub') body = renderHubSub(ctx);
			else if (ctx.tab === 'sslinks') body = stack(tabs([['sub','订阅链接'],['uri','分享链接'],['file','本地文件'],['sslinks','ssLinks']], ctx.tab, switchHubTab), account(ctx));
			else body = stack(tabs([['sub','订阅链接'],['uri','分享链接'],['file','本地文件'],['sslinks','ssLinks']], ctx.tab, switchHubTab),
				ctx.tab === 'uri' ? renderHubUri(ctx) : renderHubFile(ctx),
				!secureWrite() ? secureInline('导入凭据需要先建立安全连接', '建立安全连接', function () { if (ctx === importState) redrawHub(); }) : null,
				ctx.error ? u.note(ctx.error, 'warn') : null,
				ctx.result ? renderImportResults(ctx) : null);
			u.modal('添加订阅 / 导入节点', body, hubActions(), function () {
				clearSsLinks(ctx);
			}, function () {
				hubOpen = false;
				if (importState === ctx) { clearSsLinks(ctx); fileGeneration++; }
			});
			var submitBtn = win.document.getElementById('ux-import-submit');
			if (ctx.tab !== 'sub' && ctx.tab !== 'sslinks' && ctx.result) ctx.footerBtn = submitBtn;
		}
		function openImportHub(tabKey) {
			clearSsLinks(importState);
			fileGeneration++;
			hubSubAutoTried = false;
			importState = newHubState(normalizeImportTab(tabKey));
			hubOpen = true;
			redrawHub();
		}
		u.state.openImportHub = function (tabKey) { openImportHub(tabKey); };

		function renderHubSub(ctx) {
			if (!profileReady() && !hubSubAutoTried && profileRead.status !== 'loading') {
				hubSubAutoTried = true;
				readProfiles(function () { if (importState === ctx && hubOpen && ctx.tab === 'sub') redrawHub(); });
			}
			var tabBar = tabs([['sub','订阅链接'],['uri','分享链接'],['file','本地文件'],['sslinks','ssLinks']], ctx.tab, switchHubTab);
			if (!profileReady()) {
				return stack(tabBar, profileRead.status === 'error' || profileRead.status === 'unavailable' ?
					row(u.note('订阅信息读取失败，请重试。', 'warn'), btn('重试', function () {
						hubSubAutoTried = true;
						readProfiles(function () { if (importState === ctx && hubOpen && ctx.tab === 'sub') redrawHub(); });
					}, 'sm')) :
					quiet('正在读取订阅信息…'));
			}
			if (!ctx.subForm) ctx.subForm = createProfileForm(null, 0);
			var parts = ctx.subForm.renderFields(), errBox = el('div', {class:'sub', role:'alert', id:'ux-hub-sub-error'}, ctx.subError || '');
			ctx.subErrorBox = errBox;
			return stack(tabBar,
				!secureWrite() ? secureInline('保存订阅需要先建立安全连接', '建立安全连接', function () { if (ctx === importState) redrawHub(); }) : null,
				parts.main, el('details', {class:'ux-sub-more'}, el('summary', {}, '更多设置'), parts.more), errBox);
		}
		function saveHubSub(ctx) {
			if (ctx !== importState || !ctx.subForm) return;
			var built = ctx.subForm.buildFields('add');
			if (built.error) {
				ctx.subError = built.error;
				if (ctx.subErrorBox) ctx.subErrorBox.textContent = built.error;
				return;
			}
			u.state.nativeAction({action:'profile', profileKv:profileRead.kv, confirm:false,
				params:{op:'add', id:ctx.subForm.id, before:ctx.subForm.before, stateBefore:ctx.subForm.stateBefore, fields:built.fields},
				title:'添加订阅', label:'保存', details:box([u.line('名称', built.fields.name || 'ssLinks')]),
				onSuccess:function () { readProfiles(); u.render(); }});
		}
		function renderHubUri(ctx) {
			return stack(
				u.field('节点链接（每行一条）', el('textarea', Object.assign(wired('submgr_uri_input'), {
					value: ctx.text, rows: 6, autocomplete: 'off', placeholder: '粘贴一条或多条节点链接',
					oninput: function (e) { fileGeneration++; ctx.result = null; ctx.text = e.target.value; }
				}))),
				tools(btn('检查链接', function () { runImportCheck(ctx); }, 'primary sm', {disabled: ctx.busy}),
					ctx.text ? btn('清空', function () { clearHubInput(ctx); redrawHub(); }, 'link sm') : null));
		}
		function clearHubInput(ctx) {
			ctx.text = ''; ctx.file = ''; ctx.error = ''; ctx.result = null; ctx.done = Object.create(null);
			ctx.selected = Object.create(null); ctx.targets = Object.create(null);
			fileGeneration++;
		}
		function renderHubFile(ctx) {
			return stack(
				el('div', {class: 'ux-node-file', ondragover: function (e) { e.preventDefault(); },
					ondrop: function (e) { e.preventDefault(); readFile(ctx, e.dataTransfer.files[0]); }},
					bold('拖放或选择本地文件'), quiet('支持 YAML、YML、TXT、CONF，不超过 4 MB'),
					el('input', Object.assign(wired('submgr_yaml_file'), {type: 'file', accept: '.yaml,.yml,.txt,.conf', 'aria-label': '选择本地文件',
						onchange: function (e) { readFile(ctx, e.target.files[0]); }})), quiet(ctx.busy ? '读取中…' : ctx.file)),
				tools(btn('检查文件', function () { runImportCheck(ctx); }, 'primary sm', {disabled: ctx.busy}),
					ctx.text || ctx.file ? btn('清空', function () { clearHubInput(ctx); redrawHub(); }, 'link sm') : null));
		}
		function readFile(ctx, file) {
			var gen = ++fileGeneration;
			ctx.done = Object.create(null); ctx.selected = Object.create(null); ctx.result = null;
			if (!file || !/\.(yaml|yml|txt|conf)$/i.test(file.name) || file.size < 1 || file.size > imp.MAX_FILE_BYTES) {
				ctx.text = ctx.file = ''; ctx.busy = false; ctx.error = '请选择不超过 4 MB 的 YAML、YML、TXT 或 CONF 文件。'; redrawHub(); return;
			}
			ctx.error = ''; ctx.busy = true; ctx.file = file.name; ctx.text = ''; redrawHub();
			var reader = new win.FileReader();
			function complete(error) {
				if (gen !== fileGeneration || ctx !== importState || !hubOpen) return;
				ctx.busy = false; ctx.text = error ? '' : text(reader.result);
				ctx.error = error ? '无法读取此文件，请重新选择。' : '';
				redrawHub();
			}
			reader.onload = function () { complete(false); }; reader.onerror = function () { complete(true); };
			reader.readAsText(file);
		}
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
		function importSelectable(ctx, entry) {
			return localWrite() && secureWrite() && !ctx.done[entry.lineNo] && entry.classification === 'added' && supported(entry.protocolType);
		}
		function importTarget(ctx, entry, savedList, editableFn) {
			if (!schemaTwo() || !entry.sameNameDifferentIdentity || privacy.hideName) return null;
			var matches = savedList.filter(function (n) { return n.name === entry.name; });
			if (matches.length !== 1) return null;
			var n = matches[0], d = n._doc || {};
			if (n.typeStr !== text(entry.protocolType) || !editableFn(n) || !/^(local|manual)$/.test(d._source) ||
				d._uid || d.uid || d.identity || d.group || text(d._dialer_proxy_unresolved) === '1' ||
				!n.identity || n.identity.length > 256 || !n.uid || n.uid.length > 256) return null;
			return n;
		}
		function runImportCheck(ctx) {
			if (ctx !== importState) return;
			ctx.error = '';
			var existing = imp.extractExistingNodesFromKv(kv());
			var options = {edition: edition, existingNodes: existing};
			if (!ctx.text.trim() || imp.utf8ByteLength(ctx.text) > imp.MAX_FILE_BYTES) {
				ctx.error = '内容为空或超过 4 MB。'; redrawHub(); return;
			}
			var result = ctx.tab === 'file' ? imp.parseLocalFile({name: ctx.file, content: ctx.text}, options) : imp.parseUriBlock(ctx.text, options);
			if (!result.rows || !result.rows.length) {
				ctx.error = '未找到可识别的分享链接或节点配置。'; redrawHub(); return;
			}
			ctx.result = result;
			ctx.resultOriginal = ctx.text;
			ctx.resultGen = fileGeneration;
			ctx.resultSchema = schemaTwo();
			ctx.selected = Object.create(null);
			ctx.targets = Object.create(null);
			ctx.offset = 0;
			ctx.autoSelected = false;
			redrawHub();
		}
		function importReader(ctx, result, original) {
			var proxies, raw;
			if (/^(conf_wg|uri_wg_conf)$/.test(result.sourceFormat)) {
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
		function renderImportResults(ctx) {
			var result = ctx.result, counts = result.summary, size = ctx.size, eligible = result.rows.filter(function (e) { return importSelectable(ctx, e); });
			var canSelect = secureWrite() && localWrite();
			ctx.canSelect = canSelect && eligible.length > 0;
			if (!ctx.autoSelected && canSelect) {
				ctx.result.rows.forEach(function (entry) {
					if (Object.keys(ctx.selected).length < ctx.limit && !ctx.selected[entry.lineNo] && importSelectable(ctx, entry)) ctx.selected[entry.lineNo] = 'add';
				});
				ctx.autoSelected = true;
			}
			var labels = {added:'可导入', duplicate:'重复', skipped:'跳过', incompatible:'不支持', failed:'格式有误', needs_fix:'格式有误'};
			var preview = el('div', {class:'ux-import-preview'}), warning = el('div', {class:'sub ux-import-warning', style:'color:#fac57e', role:'status'});
			ctx.warningEl = warning;
			var countLabel = el('span', {class:'sub'}, '');
			ctx.selCountEl = countLabel;
			var savedList = savedNodes();
			function stale() {
				return ctx !== importState || ctx.result !== result || ctx.resultGen !== fileGeneration ||
					ctx.resultOriginal !== ctx.text || ctx.busy;
			}
			function selection(entry) {
				if (!canSelect) return null;
				var line = entry.lineNo, options = [['', '不导入'], ['add', '新增']];
				if (!own(ctx.targets, line)) {
					var n = importTarget(ctx, entry, savedList, editable);
					ctx.targets[line] = n && {node:n, before:localHash(text(n.locator))};
				}
				if (ctx.targets[line]) options.push(['replace', '替换本地节点 #' + ctx.targets[line].node.locator]);
				return u.select(options, ctx.selected[line] || '', function (value) {
					if (value) ctx.selected[line] = value;
					else delete ctx.selected[line];
					updateImportSelection(ctx);
				}, {'aria-label':'第 ' + line + ' 行导入方式', id:'ux-import-action-' + line});
			}
			function page(start) {
				ctx.offset = Math.max(0, Math.min(start, Math.max(0, result.rows.length - 1)));
				preview.textContent = '';
				var offset = ctx.offset;
				var lines = result.rows.slice(offset, offset + size).map(function (entry) {
					var desc = [privacy.hideName ? '' : entry.name, entry.protocolShort, entry.classification === 'added' ? '' : entry.reason].filter(Boolean).join(' · ');
					var status = ctx.done[entry.lineNo] ? '已导入' : labels[entry.classification] || '格式有误';
					return u.line('第 ' + entry.lineNo + ' 行 · ' + status, canSelect ?
						tools(desc, selection(entry)) : desc);
				});
				preview.appendChild(box(lines));
				if (result.rows.length > size) preview.appendChild(row(
					btn('上一页', function () { page(offset - size); }, 'sm ghost', {disabled: offset === 0}),
					quiet((offset + 1) + '–' + (offset + lines.length) + ' / ' + result.rows.length),
					btn('下一页', function () { page(offset + size); }, 'sm ghost', {disabled: offset + size >= result.rows.length})));
				updateImportSelection(ctx);
			}
			page(ctx.offset || 0);
			updateImportSelectionSoon();
			function updateImportSelectionSoon() {
				// Sync footer controls after redrawHub mounts the new buttons.
				var total = Object.keys(ctx.selected).length;
				countLabel.textContent = '已选 ' + total + ' / ' + ctx.limit;
				warning.textContent = total > ctx.limit ? '每批最多 ' + ctx.limit + ' 条，请减少选择。' : '';
				warning.hidden = total <= ctx.limit;
			}
			return box(stack(
				row(bold('检查结果'), tools(tag('可导入 ' + counts.added, 'ok'), tag('重复 ' + counts.duplicate),
					tag('格式有误 ' + (counts.failed + counts.needsFix), (counts.failed + counts.needsFix) ? 'warn' : ''),
					counts.skipped ? tag('跳过 ' + counts.skipped) : null, counts.incompatible ? tag('不支持 ' + counts.incompatible) : null)),
				canSelect ? tools(btn('选择本页可新增项', function () {
					result.rows.slice(ctx.offset, ctx.offset + size).forEach(function (entry) {
						if (Object.keys(ctx.selected).length < ctx.limit && !ctx.selected[entry.lineNo] && importSelectable(ctx, entry)) ctx.selected[entry.lineNo] = 'add';
					});
					page(ctx.offset);
				}, 'sm ghost'), btn('清空选择', function () { ctx.selected = Object.create(null); page(ctx.offset); }, 'sm ghost'), countLabel) : null,
				warning, preview));
		}
		function submitBatchImport(ctx) {
			function reject(message) {
				if (ctx.warningEl) { ctx.warningEl.textContent = message; ctx.warningEl.hidden = false; }
			}
			if (ctx !== importState || !ctx.result) return;
			var result = ctx.result, original = ctx.resultOriginal, gen = ctx.resultGen;
			if (staleNow() || !ctx.canSelect || !secureWrite()) return reject('内容或安全连接已变化，请重新检查。');
			function staleNow() { return ctx.resultOriginal !== ctx.text || ctx.resultGen !== fileGeneration || schemaTwo() !== ctx.resultSchema || ctx.busy; }
			var eligible = result.rows.filter(function (e) { return importSelectable(ctx, e); });
			var entries = eligible.filter(function (e) { return ctx.selected[e.lineNo]; });
			if (!entries.length || entries.length > ctx.limit || entries.length !== Object.keys(ctx.selected).length)
				return reject('请选 1 至 ' + ctx.limit + ' 条节点。');
			var savedList = savedNodes(), read = importReader(ctx, result, original), selectedMap = ctx.selected;
			var params = {at:text(Date.now()), rows:[]}, details = [], next = Number(nextLocalId());
			var ids = Object.create(null), lines = [], unsafe = false, replacements = 0;
			try {
				for (var i = 0; i < entries.length; i++) {
					var entry = entries[i], line = entry.lineNo;
					var node = read(entry), patch = localEditor(null, node, true, false);
					if (!importSelectable(ctx, entry) || !patch || !patch.name || patch.name.length > 128 || patch.name !== entry.name)
						return reject('第 ' + line + ' 行需单独核对，未提交本批。');
					var replace = selectedMap[line] === 'replace', binding = ctx.targets[line], id, old;
					if (replace) {
						old = importTarget(ctx, entry, savedList, editable);
						if (!old || !binding || binding.node !== old || localHash(text(old.locator)) !== binding.before)
							return reject('第 ' + line + ' 行对应节点已变化，请重新检查。');
						id = text(old.locator);
						replacements++;
					} else if (selectedMap[line] === 'add') id = text(next++);
					else return reject('请重新检查导入方式。');
					if (ids[id] || !/^[1-9][0-9]{0,8}$/.test(id) || (!replace && own(u.fss(), 'fss_node_' + id)))
						return reject('第 ' + line + ' 行与其他节点冲突。');
					ids[id] = true;
					unsafe = unsafe || Object.keys(patch).some(function (k) { return /(_ai|_skip_cert_verify)$/.test(k) && patch[k] === '1'; });
					params.rows.push({id:id, before:replace ? binding.before : '', identity:replace ? old.identity : '',
						uid:replace ? old.uid : '', fields:patch});
					lines.push(line);
					details.push(u.line('第 ' + line + ' 行 · ' + entry.protocolShort, (replace ? '替换 #' + id : '新增') +
						(privacy.hideName ? '' : ' · ' + entry.name)));
				}
				if (imp.utf8ByteLength(JSON.stringify(params)) > 49152) return reject('本批内容超过 48 KB，请减少选择。');
			} catch (_) { return reject('导入内容无法完整读取，请单独核对。'); }
			if (savedList.length + entries.length - replacements > 512) return reject('导入后节点数超过 512。');
			if (unsafe) details.push(u.note('所选节点中包含跳过证书验证的设置。', 'warn'));
			if (replacements) details.push(u.note('替换会覆盖原节点的连接设置与凭据。', 'warn'));
			u.state.nativeAction({action:'batchNodes', params:params, confirm:false, title:'导入节点', label:'确认导入',
				details:box(details), onSuccess:function () {
					filters.text = filters.source = ''; filters.kind = 'all'; filters.scroll = 0;
					clearSsLinks(ctx); importState = null; hubOpen = false;
					u.go('nodes');
				}});
		}

		function ssLinksBound(p) {
			try {
				return !!JSON.parse(imp.decodeBase64Utf8Once(profileRead.kv['ss_subprof_' + p.id])).sslinks;
			} catch (_) { return false; }
		}
		var ssLinksOrigin = 'https://ss.mba';
		function clearSsLinks(ctx) {
			if (!ctx || (ctx.tab !== 'sslinks' && ctx.tab !== 'account')) return;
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
			return ctx === importState && ctx.tab === 'sslinks' && hubOpen;
		}
		function ssLinksSecure() {
			return win.isSecureContext === true && (win.location.protocol === 'https:' ||
				(win.location.origin === 'http://127.0.0.1:18080' && secureWrite())) && win.fetch && win.AbortController &&
				win.Fss4Dualstack && win.crypto && win.crypto.getRandomValues;
		}
		function profileSecure() { return ssLinksSecure() && secureWrite(); }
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
				clearSsLinks(ctx); ctx.error = message; redrawHub();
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
			redrawHub();
			ctx.timer = win.setTimeout(function () { fail('登录超时，请重试。'); },30000);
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
					return fail('返回账号不匹配，未保存订阅。');
				if (!ssLinksUrl(url)) return fail('服务未返回可验证的 ssLinks 订阅链接。');
				if (!isFinite(expiry) || expiry < 0 || Math.floor(expiry) !== expiry) return fail('无法核对套餐有效期。');
				if (expiry && expiry <= now) return fail('套餐已过期，未保存订阅。');
				var hash = win.Fss4Dualstack.sha256Hex, accountHash = hash(expected);
				var expires = Math.min(expiry || now + 300,now + 300);
				win.clearTimeout(ctx.timer);
				ctx.auth = null;
				ctx.login = {name:imp.maskEmailForDisplay(expected),account:accountHash,binding:hash(accountHash + '\n' + url),
					total:Number(data.transfer_enable),used:Number(data.u || 0) + Number(data.d || 0),expiry:expiry,expires:expires,url:url};
				ctx.timer = win.setTimeout(function () {
					if (!ssLinksCurrent(ctx)) return;
					clearSsLinks(ctx); ctx.error = '本次登录已过期，请重新登录。'; redrawHub();
				},Math.max(0,expires * 1000 - Date.now()));
				redrawHub();
			}).catch(function () { fail('登录失败，请检查账号、密码及服务是否允许跨域访问。'); });
		}
		function ssLinksProfile(ctx) {
			var login = ctx.login;
			if (!login || ctx.reading || !ssLinksCurrent(ctx)) return;
			ctx.reading = true; ctx.error = ''; redrawHub();
			readProfiles(function () {
				if (!ssLinksCurrent(ctx) || ctx.login !== login) return;
				ctx.reading = false;
				function stop(message) { ctx.error = message; redrawHub(); }
				if (Date.now() >= login.expires * 1000) { clearSsLinks(ctx); return stop('本次登录已过期。'); }
				var all = savedProfiles(), raw = profileRead.kv, matched = [], conflict = false;
				if (!profileReady()) return stop('未能核对订阅列表，请重试。');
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
				if (conflict || matched.length > 1) return stop('已有订阅的归属或链接不一致，未修改。');
				if (matched.length === 1) { login.savedId = matched[0]; redrawHub(); return; }
				if (!profileSecure()) return stop('保存订阅需要先建立安全连接。');
				var id = profileId();
				if (own(raw,'ss_subprof_' + id) || own(raw,'ss_subprof_' + id + '_state')) return stop('请重新核对档案编号。');
				u.state.nativeAction({action:'profile', profileKv:raw, confirm:false,
					params:{id:id,op:'add',before:'',stateBefore:'',
						sslinks:{account:login.account,binding:login.binding,expires:login.expires},
						fields:{name:'ssLinks',url:login.url,enabled:false,ua_mode:'custom',ua_custom:'fancyss_sslinks'}},
					title:'保存 ssLinks 订阅', details:box(u.line('账号',login.name), u.line('状态','停用')),
					label:'保存', onSuccess:function () {
						if (ctx.login === login) login.savedId = id;
						readProfiles();
						u.render();
					}});
			});
		}
		function account(ctx) {
			if (!ssLinksSecure()) return u.note('请通过 HTTPS 访问管理页，并使用支持安全登录的浏览器。', 'warn');
			if (ctx.auth) return row(quiet('正在核对 ssLinks 账号…'), btn('取消登录', function () {
				clearSsLinks(ctx); ctx.error = '已取消登录。'; redrawHub();
			}, 'sm ghost'));
			if (ctx.login) {
				var ac = ctx.login;
				function logout() { clearSsLinks(ctx); ctx.error = ''; redrawHub(); }
				return box(u.stack(
					u.line('当前账号', ac.name),
					isFinite(ac.total) && isFinite(ac.used) && ac.total > 0 && ac.used >= 0 ?
						u.line('流量', (ac.used/1073741824).toFixed(1) + ' / ' + (ac.total/1073741824).toFixed(1) + ' GB') : null,
					ac.expiry ? u.line('套餐到期', timestamp(ac.expiry)) : null,
					ac.savedId ? u.line('已保存订阅', ac.savedId) : null,
					!ac.savedId && !profileSecure() ? secureInline('保存订阅需要先建立安全连接', '检查安全连接', function () { if (ctx === importState) redrawHub(); }) : null,
					ctx.error ? u.note(ctx.error, 'warn') : null,
					tools(ac.savedId ? u.link('查看订阅档案', 'subscriptions') :
						btn('保存为订阅档案', function () { ssLinksProfile(ctx); }, 'primary sm', {disabled:ctx.reading}),
						btn('切换账号', function () {
							u.modal('切换账号', u.note('退出当前登录，已保存的订阅不受影响。'), [
								btn('取消', function () { redrawHub(); }, 'ghost'),
								btn('继续切换', function () { logout(); }, 'primary')
							]);
						}, 'sm ghost', wired('show_sslinks_login_form')),
						btn('退出本次登录', logout, 'sm ghost'))));
			}
			var email = u.input('', null, Object.assign(wired('sslinks_login_email'), {type:'email', autocomplete:'off', spellcheck:'false'}));
			var password = u.input('', null, Object.assign(wired('sslinks_login_password'), {type:'password', autocomplete:'new-password'}));
			var error = el('div', {class:'sub', role:'alert'}, ctx.error || '');
			function confirmLogin() {
				if (!ssLinksCurrent(ctx) || ctx.auth || ctx.credentials) return;
				var address = email.value.trim();
				if (!/^[^@\s]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/.test(address) || address.length > 254 ||
					!password.value || password.value.length > 1024) { error.textContent = '请核对邮箱和密码。'; return; }
				ctx.credentials = {email:address, password:password.value}; password.value = ''; email.value = '';
				u.modal('登录 ssLinks', box(u.line('账号', imp.maskEmailForDisplay(address)), quiet('仅向 ss.mba 验证账号，登录后可单独保存订阅。')), [
					btn('取消', function () { clearSsLinks(ctx); ctx.credentials = null; redrawHub(); }, 'ghost'),
					btn('确认登录', function () { ssLinksLogin(ctx); }, 'primary')
				]);
			}
			return box(stack(
				!profileSecure() ? quiet('保存订阅时还需安全写入通道。') : null,
				u.field('登录邮箱', email), u.field('密码', password), error,
				btn('登录 ssLinks', confirmLogin, 'primary', wired('submit_sslinks_login'))));
		}

		function openSpeedScheduleModal() {
			var enabled = text(u.saved('ss_basic_lt_cru_opts')) === '1', interval = text(u.saved('ss_basic_lt_cru_time'));
			var live = text(u.saved('ss_basic_enable')) === '1', off = text(u.saved('ss_basic_latency_val') || '2') !== '2';
			var valid = /^([1-9]|[1-5][0-9])$/.test(interval);
			function summary(v) {
				if (!v) return '已关闭';
				if (60 % Number(v) === 0) return '每 ' + v + ' 分钟';
				var at = [];
				for (var minute = 0; minute < 60; minute += Number(v)) at.push(minute);
				return '每小时第 ' + at.join('、') + ' 分钟';
			}
			var choices = [['', '关闭']], value = enabled && valid ? interval : '';
			if (!off) {
				['5', '10', '15', '20', '30'].forEach(function (v) { choices.push([v, summary(v)]); });
				if (value && !choices.some(function (opt) { return opt[0] === value; })) choices.push([value, summary(value)]);
			} else value = '';
			var control = u.select(choices, value, function (v) { value = v; }, wired('ss_basic_lt_cru_time'));
			u.modal('定时测速', stack(u.field('测试频率', control),
				off ? u.note('设备已关闭批量延迟检测，只能移除计划。', 'warn') : null,
				!live ? quiet('插件已停用，重新启用后执行计划。') : null),
				[u.cancel(), btn('保存', function () {
					var params = {ss_basic_lt_cru_opts: value ? '1' : '0'};
					if (value) params.ss_basic_lt_cru_time = value;
					u.state.nativeAction({action:'speedSchedule', params:params, confirm:false, title:'定时测速', label:'保存'});
				}, 'primary')]);
		}
		function speed() {
			var list = savedNodes();
			var ready = !!(u.state.speedRequest && win.Fss4Dualstack && win.crypto && win.crypto.getRandomValues);
			var s = speed.session || (speed.session = {sequence:0, url:'gstatic', selection:Object.create(null), status:'idle',
				id:'', message:'', busy:'', rows:[], completed:0, total:0, loaded:false, at:0, timer:0, limitNote:''});
			var endpoints = [['gstatic', 'www.gstatic.com'], ['google', 'www.google.com'], ['cloudflare', 'cp.cloudflare.com']];
			var status = {idle:'暂无任务', running:'测试中', done:'已完成', failed:'测试失败', stopped:'已停止', cleared:'已清空', stale:'已过期'};
			var errors = {BUSY:'设备正在执行其他任务。', PROTECTED:'当前配置受保护。', SERVICE_NOT_READY:'服务或网络未就绪。',
				TOOL_UNAVAILABLE:'缺少独立测速组件，或节点缓存未就绪。', IDENTITY_MISMATCH:'节点已变更，请重新选择。',
				STALE_RULES:'配置已变更，请重试。', NOT_FOUND:'未找到该任务。', INVALID_REQUEST:'该节点或目标暂不支持测速。'};
			function ref(n) { return speedNodeRef(n); }
			function key(n) { return n ? win.Fss4Dualstack.sha256Hex(JSON.stringify([n.id, n.uid, n.source, n.identity, n.blob])) : ''; }
			var params = u.params();
			if (params.node) {
				var found = findNode(params.node), requested = found && ref(found);
				delete params.node;
				if (requested && s.status !== 'running') {
					s.selection = Object.create(null);
					s.selection[key(requested)] = true;
				}
			}
			function chosen() { return savedNodes().filter(function (n) { return !!s.selection[key(ref(n))]; }); }
			function redraw() { if (u.route() === 'speed') u.render(); }
			function schedule() {
				if (s.timer) win.clearTimeout(s.timer);
				if (s.busy || s.message || !s.rows.length) return;
				if (s.status !== 'running') {
					s.timer = win.setTimeout(function () { if (u.route() === 'speed' && !s.busy) request('query', {requestId:s.id}); }, 60000);
					return;
				}
				s.timer = win.setTimeout(function () {
					s.timer = 0;
					if (u.route() === 'speed' && !s.busy) request('query', {requestId:s.id});
				}, 2200);
			}
			function request(op, data) {
				if (s.busy && (s.busy !== 'query' || op === 'query' || op === 'start')) return;
				var seq = ++s.sequence;
				s.busy = op; s.message = ''; s.loaded = true;
				if (op === 'start') { s.id = data.requestId; s.rows = []; s.completed = 0; s.total = data.nodes.length; }
				if (op === 'clear') s.rows = [];
				if (op !== 'query') redraw();
				function fail(code) {
					if (seq !== s.sequence) return;
					s.busy = '';
					if (code === 'NOT_FOUND' || (op === 'start' && own(errors, code))) { s.status = 'idle'; s.id = ''; }
					s.message = errors[code] || '未收到有效回执，请查询原任务。';
					redraw();
				}
				return Promise.resolve().then(function () { return u.state.speedRequest(op, data); }).then(function (r) {
					if (seq !== s.sequence) return;
					if (!r || r.error) return fail(r && r.error);
					if (!own(status, r.state) || typeof r.requestId !== 'string' || (data.requestId && r.requestId !== data.requestId) ||
						(r.state !== 'idle' && !/^SP_[A-Za-z0-9_-]{8,70}$/.test(r.requestId)) || !Array.isArray(r.results) ||
						!Number.isInteger(r.total) || r.total < 0 || r.total > 8 || !Number.isInteger(r.completed) || r.completed < 0 ||
						r.completed > r.total || r.results.length > r.total || (op === 'clear' && r.state !== 'cleared') ||
						r.results.some(function (item, i) { return !item || item.index !== i || !/^[1-9][0-9]{0,8}$/.test(item.id) ||
							!/^[a-f0-9]{64}$/.test(item.binding) || !/^(ok|failed|unavailable|waiting)$/.test(item.status) ||
							(item.status === 'ok' && (!Number.isInteger(item.ms) || item.ms <= 0 || item.ms > 5000)); })) return fail();
					s.status = r.state; s.id = r.requestId; s.rows = r.results; s.total = r.total; s.completed = r.completed;
					s.at = +r.at || 0; s.busy = ''; s.resultUrl = r.url;
					redraw();
				}, function () { fail(); });
			}
			function start(picked) {
				if (s.busy || s.status === 'running') return;
				var nodes = picked.map(ref), target = s.url;
				if (!nodes.length || nodes.length > 8 || nodes.some(function (n) { return !n; })) return u.toast('请选择 1–8 个可测节点。');
				var url = endpoints.filter(function (e) { return e[0] === target; })[0];
				if (!url || !ready) return;
				u.modal('确认延迟测试', stack(u.line('测速网址', url[1]), u.line('节点', picked.map(name).join('、')),
					quiet('使用独立连接，当前出口保持不变。')), [u.cancel(), btn('开始测试', function () {
					if (s.busy || s.status === 'running') return;
					var now = savedNodes().map(function (n) { return key(ref(n)); });
					if (nodes.some(function (n) { return now.indexOf(key(n)) < 0; })) return u.toast('节点已变化，请重新选择。');
					var random = win.crypto.getRandomValues(new Uint8Array(16));
					var id = 'SP_' + Array.prototype.map.call(random, function (b) { return ('0' + b.toString(16)).slice(-2); }).join('');
					u.close(); request('start', {requestId:id, schema:String(u.fss().fss_data_schema) === '2' ? 2 : 1, nodes:nodes, url:target});
				}, 'primary')]);
			}
			function clear() {
				var id = s.id;
				u.modal('清空本次测速', u.note('未完成的测试将停止，已有结果将清空。', 'warn'),
					[u.cancel(), btn('确认清空', function () { u.close(); if (s.id === id) request('clear', {requestId:id}); }, 'danger')]);
			}
			if (ready && !s.loaded) request('query', {requestId:s.id});
			schedule();
			var active = s.status === 'running', busy = s.busy && s.busy !== 'query', paused = !!(s.message && s.id);
			var locked = !ready || !!s.busy || active || paused, count = chosen().length;
			var endpoint = endpoints.filter(function (opt) { return opt[0] === s.resultUrl; })[0];
			function member(n) {
				var r = ref(n), k = key(r), result = s.rows.filter(function (item) { return item.binding === k && item.id === text(n.locator); })[0];
				var desc = !r ? '暂不支持独立测速' : '未测';
				if (result && s.status !== 'stale' && s.status !== 'cleared') desc = result.status === 'ok' ? result.ms + ' ms' :
					result.status === 'failed' ? '探测失败' : result.status === 'unavailable' ? '节点不可用' : active ? '等待中' : '无样本';
				return row(u.toggle(name(n), !!s.selection[k], function (on) {
					if (on && chosen().length >= 8) {
						s.limitNote = '每次最多选 8 个节点';
						u.toast(s.limitNote);
						redraw();
						return;
					}
					s.limitNote = '';
					if (on) s.selection[k] = true; else delete s.selection[k];
					redraw();
				}, {disabled:locked || !r, 'aria-label':'选择 ' + name(n)}),
					tools(tag(n.shortProtocol), quiet(desc), btn('测速', function () { start([n]); }, 'sm link',
						{disabled:locked || !r, 'aria-label':'测速 ' + name(n)})));
			}
			var scheduleNow = text(u.saved('ss_basic_lt_cru_opts')) === '1';
			return stack(u.top('延迟测试', '测速不会影响当前上网', tools(
					btn('定时测速', openSpeedScheduleModal, 'sm ghost'),
					active ? btn('停止', function () { request('stop', {requestId:s.id}); }, 'sm danger', {disabled:!!busy}) :
						btn('批量测速', function () { start(chosen()); }, 'primary sm', {disabled:locked || !count}))),
				!ready ? u.note('未连接测速服务。', 'warn') : null,
				box(stack(
					row(u.field('测速网址', u.select(endpoints, s.url, function (v) { s.url = v; }, {disabled:locked, 'aria-label':'测速网址'})),
						quiet('已选 ' + count + ' / 8 · 每次最多选 8 个节点' + (scheduleNow ? ' · 已开启定时测速' : ''))),
					row(quiet((s.busy === 'start' ? '正在提交' : status[s.status]) + (s.total ? ' · ' + s.completed + '/' + s.total : '') +
						(endpoint && s.total ? ' · ' + endpoint[1] : '')),
						tools(btn('查询任务', function () { request('query', {requestId:s.id}); }, 'sm link', {disabled:!ready || !!s.busy}),
							active ? btn('停止测试', function () { request('stop', {requestId:s.id}); }, 'sm ghost', {disabled:!!busy}) : null,
							s.id && s.status !== 'cleared' ? btn('清空结果', clear, 'sm link', {disabled:!!busy}) : null)),
					s.limitNote ? el('div', {class:'sub', style:'color:#fac57e'}, s.limitNote) : null,
					s.message ? u.note(s.message, 'warn') : null)),
				box(list.length ? list.map(member) : quiet('当前没有已保存的节点。')));
		}

		u.page('nodes', library);
		u.page('subscriptions', subscriptionsPage);
		u.page('speed', speed);
	});
})();
