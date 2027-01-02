/* UX-E · 网络概览、分流规则、整体路径图与运行状态弹窗。
 * 规则与合集写入统一走 u.state.nativeAction 的 workspace rule / preset 动作。 */
(function () {
    'use strict';
    window.Fss4UX.register(function (u) {
        var S = u.win.Fss4ShuntRules, D = u.win.Fss4Dualstack;
        var el = u.el, btn = u.btn, row = u.row, box = u.box, line = u.line, stack = u.stack;
        var modes = [['2', '大陆白名单'], ['5', '全局代理'], ['3', '游戏模式'], ['1', 'GFW 黑名单']];
        var ingress = [['2', '大陆白名单'], ['5', '全量引流']];
        var allModes = [['7', '按规则分流']].concat(modes);
        var manifest = Array.isArray(u.win.SHUNT_PRESET_MANIFEST) ? u.win.SHUNT_PRESET_MANIFEST : [];
        var catalog = S.normalizeBuiltInManifest(manifest);
        var doc = u.win.document;
        var focused = '', pins = Object.create(null);
        var viewState = {rulesTab: 'rules', presetFilter: 'all', presetQuery: '', presetHighlight: ''};
        var menuFor = '';
        var branch4 = ['action', 'target_node_id', 'target_node_uid', 'target_node_identity',
            'dialer_node_id', 'dialer_node_uid', 'dialer_node_identity', 'front4Mode', '_hiddenIpv4Node'];
        var branch6 = ['ipv6_mode', 'ipv6_node_id', 'ipv6_node_uid', 'ipv6_node_identity',
            'ipv6_dialer_node_id', 'ipv6_dialer_node_uid', 'ipv6_dialer_node_identity', 'front6Mode'];
        var parts = {ipv4: branch4, ipv6: branch6};

        function own(o, k) { return Object.prototype.hasOwnProperty.call(o, k); }
        function str(v) { return v == null ? '' : String(v); }
        function copy(v) { return JSON.parse(JSON.stringify(v)); }
        function same(x, y) { return S.canonicalJson(x) === S.canonicalJson(y); }
        function pick(o, fields) {
            var x = {};
            fields.forEach(function (k) { if (own(o, k)) x[k] = o[k]; });
            return x;
        }
        function first(arr, test) {
            for (var i = 0; i < arr.length; i++) if (test(arr[i])) return arr[i];
            return null;
        }
        function findId(arr, id) { return first(arr, function (n) { return n.id === id; }); }
        function label(opts, value) {
            var item = first(opts, function (p) { return p[0] === value; });
            return item ? item[1] : '待确认';
        }
        function focusKey(id) { return 'ux-path-' + encodeURIComponent(id); }
        function fieldId(k) { return {'data-ux-field': k, id: 'ux-' + k}; }
        function tools() { return el('div', {class: 'tools'}, Array.prototype.slice.call(arguments)); }
        function h3() { return el('h3', {class: 'uxp-title'}, Array.prototype.slice.call(arguments)); }
        function modalOpen() { return doc.querySelectorAll('.ux4-mask').length > 0; }
        function topMask() {
            var list = doc.querySelectorAll('.ux4-mask');
            return list.length ? list[list.length - 1] : null;
        }
        function clearNode(node) { node.textContent = ''; }
        function mountInto(node, child) { clearNode(node); if (child) node.appendChild(child); }
        function openLayer(push, title, body, actions, onCancel, onAfterClose) {
            if (push) u.pushModal(title, body, actions, onCancel, onAfterClose);
            else u.modal(title, body, actions, onCancel, onAfterClose);
        }
        function dataArray(key, m) {
            var raw = u.saved(key, '');
            if (!raw) return [];
            try {
                var arr = Array.isArray(raw) ? raw : JSON.parse(S.base64DecodeUtf8(raw));
                if (Array.isArray(arr) && arr.every(function (r) { return r && typeof r === 'object' && !Array.isArray(r); })) return arr;
            } catch (ignore) {}
            m.error = '已保存规则或合集无法读取，原数据已保留。请检查备份，再重新读取。';
            return [];
        }
        function namesIndex(list) {
            var by = Object.create(null);
            list.forEach(function (item) { by[item.id] = item; });
            return by;
        }
        function ref(id, uid, identity) { return {id: str(id), uid: str(uid), identity: str(identity)}; }
        function lookup(m, r) {
            if (!r || !(r.id || r.uid || r.identity)) return null;
            var matches = m.nodes.filter(function (node) {
                if (r.source && r.source !== node.source) return false;
                if (r.uid || r.identity) return (!r.uid || r.uid === node.uid) && (!r.identity || r.identity === node.identity);
                return r.id === node.id || r.id === node.uid;
            });
            return matches.length === 1 && !matches[0].blocked ? matches[0] : null;
        }
        function bind(m, r) {
            var node = lookup(m, r);
            return node ? Object.assign(ref(node.id, node.uid, node.identity), {source: node.source}) : r;
        }
        function savedRef(m, r) {
            if (!r.id || r.uid || /^(FOLLOW|DIRECT|REJECT|NONE)$/.test(r.id)) return r;
            var key = JSON.stringify([r.id, r.identity]);
            if (pins[key]) return copy(pins[key]);
            var value = bind(m, r);
            if (value.uid) pins[key] = copy(value);
            return value;
        }
        function nodeName(m, r) {
            var n = lookup(m, r);
            return n ? n.name : (r && (r.id || r.uid || r.identity) ? '引用待修复' : '未选择');
        }
        function readRef(obj, stem) { return ref(obj[stem + '_id'], obj[stem + '_uid'], obj[stem + '_identity']); }
        function writeRef(obj, stem, r) {
            obj[stem + '_id'] = r.id;
            obj[stem + '_uid'] = r.uid;
            obj[stem + '_identity'] = r.identity;
        }
        function savedRules(m) {
            var seen = Object.create(null);
            return dataArray('ss_basic_shunt_rules', m).map(function (item, index) {
                var r = D.normalizeRule(item, index + 1);
                if (!item.id && !item.ruleId) r.id = 'old_' + S.sha256Hex(item).slice(0, 20);
                if (!r.id || seen[r.id]) m.error = '检测到重复或缺失的规则身份。请先核对原始规则。';
                seen[r.id] = true;
                ['target_node', 'dialer_node', 'ipv6_node', 'ipv6_dialer_node'].forEach(function (stem) {
                    writeRef(r, stem, savedRef(m, readRef(r, stem)));
                });
                return r;
            });
        }
        function mergeRows(m) {
            var rowKeys = {ipv4: 'paths.rule.', ipv6: 'paths.rule.'};
            return m.savedRules.map(function (r) {
                var merged = copy(r);
                Object.keys(parts).forEach(function (p) {
                    var diff = u.get(rowKeys[p] + encodeURIComponent(r.id) + '.' + p, null);
                    if (!diff) return;
                    parts[p].forEach(function (f) {
                        if (own(diff, f)) merged[f] = diff[f];
                        else delete merged[f];
                    });
                });
                return merged;
            });
        }
        function snapshot(savedOnly) {
            var m = {error: '', savedOnly: !!savedOnly};
            var db = u.db(), fss = u.fss();
            m.mode = str(u.saved('ss_basic_mode', '7'));
            m.entry = str(u.saved('ss_basic_shunt_ingress_mode', '2'));
            m.entry6 = str(u.saved('ss_basic_proxy_ipv6', '0')) === '1';
            m.policy6 = str(u.saved('ss_basic_proxy_ipv6_priority', 'fallback'));
            m.global6 = {mode: str(u.saved('ss_basic_proxy_ipv6_outbound', 'follow'))};
            m.nodes = (u.state.nodes ? u.state.nodes(true) : []).map(function (n) {
                var node = D.normalizeNode(Object.assign({}, n, {dialerRaw: n.dialerId, dialerIdent: n.dialerIdentity,
                    state: n.blocked ? 'invalid' : 'ready'}));
                node.id = str(n.id);
                node.shunt = n.shunt; node.front = n.front; node.blocked = n.blocked; node.temporary = !!n.temporary;
                node.standalone = n.single === true && !n.blocked && !n.temporary && !n.dialerId && !n.dialerIdentity &&
                    (str(n.type) === '1' || (!u.lite && /^(6|7|9)$/.test(str(n.type))));
                return node;
            });
            var schema2 = str(fss.fss_data_schema || db.fss_data_schema) === '2';
            var sys = ref(schema2 ? fss.fss_node_current || db.fss_node_current : db.ssconf_basic_node, '',
                fss.fss_node_current_identity || db.fss_node_current_identity || db.fss_current_node_identity);
            m.unified = str(db.ss_basic_shunt_unified) === '1';
            var raw = str(db.ss_basic_shunt_default_node), identity = str(db.ss_basic_shunt_default_node_identity);
            if (raw === 'FOLLOW' && (m.unified || identity)) raw = '';
            if (!raw && !m.unified && !identity) raw = 'FOLLOW';
            var fallback = savedRef(m, ref(raw, '', identity));
            fallback.front = savedRef(m, ref(db.ss_basic_shunt_default_dialer_node, '', db.ss_basic_shunt_default_dialer_node_identity));
            m.savedSystem = savedRef(m, sys);
            m.system = m.mode === '7' && m.unified ? fallback : m.savedSystem;
            m.savedFallback = fallback;
            m.fallback = fallback;
            m.global6.node = savedRef(m, ref(db.ss_basic_proxy_ipv6_node || '', '', db.ss_basic_proxy_ipv6_node_identity));
            m.savedPresets = dataArray('ss_basic_shunt_custom_presets', m).map(function (x, i) {
                return S.serializeCustomPreset(S.normalizeCustomPreset(x, i + 1));
            });
            m.customPresets = m.savedPresets;
            m.customById = namesIndex(m.customPresets.map(function (item) { return S.normalizeCustomPreset(item); }));
            m.sources = manifest.concat(Object.keys(m.customById).map(function (k) { return m.customById[k]; }));
            m.savedRules = savedRules(m);
            m.rules = savedOnly ? m.savedRules : mergeRows(m);
            return m;
        }

        function preset(m, r) { return findId(m.sources, r.preset); }
        function title(m, r) {
            var data = preset(m, r);
            return data ? data.label : r.remark || (r.custom_b64 ? '原内联规则' : '合集待修复');
        }
        function matches(m, r) {
            var p = preset(m, r);
            if (p) return p.count > 0 && (!p.customPreset || (p.domainStats.valid && p.ipStats.valid));
            if (r.preset || !r.custom_b64) return false;
            var parsed = S.parseDomainRulesText(S.base64DecodeUtf8(r.custom_b64));
            return parsed.valid && parsed.uniqueCount > 0;
        }
        function chain(m, target, front, family) {
            if (target.id === 'DIRECT') return {text: '直连'};
            if (target.id === 'REJECT' || target.id === 'BLOCK') return {text: '拒绝'};
            if (target.id === 'FOLLOW') target = m.savedSystem;
            var node = lookup(m, target);
            if (!node || !node.shunt) return {error: '落地节点不可用，请重新选择', text: '引用待修复'};
            var result = D.resolveFrontChain(m.nodes, target, front || ref(''), {family: family, edition: u.lite ? 'lite' : 'full'});
            if (!result.ok) {
                var e = result.errors[0] || {};
                var reason = e.code === 'CHAIN_CYCLE' ? '链路中存在重复节点' :
                    e.code === 'CHAIN_DEPTH' || result.hopCount > 8 ? '含落地最多 8 跳' :
                    e.hopRole === 'front' ? '前置无效或不支持当前协议' : '节点或前置不可用';
                return {error: reason + (e.nodeName ? ' · ' + e.nodeName : ''), text: '路径待修复'};
            }
            return {text: result.pathLabels.join(' → '), hops: result.hopCount};
        }
        function globalPath(m) {
            if (m.global6.mode === 'node') return chain(m, m.global6.node, null, '6');
            if (m.global6.mode === 'direct') return {text: '直连'};
            if (m.global6.mode === 'reject') return {text: '拒绝并回退 IPv4'};
            return {text: fallbackText(m, m.fallback)};
        }
        function path(m, r) {
            var four = chain(m, readRef(r, 'target_node'), readRef(r, 'dialer_node'), '4');
            var six, source;
            if (r.ipv6_mode === 'node') {
                six = chain(m, readRef(r, 'ipv6_node'), readRef(r, 'ipv6_dialer_node'), '6'); source = '规则指定';
            } else if (r.ipv6_mode === 'reject' || r.ipv6_mode === 'direct') {
                six = {text: r.ipv6_mode === 'reject' ? '拒绝' : '直连'}; source = '规则指定';
            } else if (m.policy6 === 'override' && r.action === 'proxy' && m.global6.mode !== 'follow') {
                six = globalPath(m); source = '全局 IPv6';
            } else {
                six = m.entry6 ? chain(m, readRef(r, 'target_node'), readRef(r, 'dialer_node'), '6') : four;
                source = '跟随 IPv4';
            }
            return {id: r.id, name: title(m, r), v4: four.text, v6: m.entry6 ? six.text : '未启用',
                source: source, configured6: six.text, valid: matches(m, r) && !four.error && !six.error,
                error: four.error ? 'IPv4 · ' + four.error : six.error ? 'IPv6 · ' + six.error : ''};
        }
        function fallbackText(m, fb) {
            return chain(m, fb, fb.front, '4').text;
        }
        function sourceView(m, r) {
            if (!S.ruleSourceView) return {kindLabel: '', label: title(m, r), countText: '', shortCountText: '', examples: [], examplesText: ''};
            return S.ruleSourceView(r, {manifestById: catalog.byId, customById: m.customById, rules: m.rules});
        }
        function effective(m, rules) {
            return rules.filter(function (r) { return r.enabled && path(m, r).valid; }).length;
        }
        function quota(m, rules) { return D.computeDualstackQuota(rules, m.nodes, {entry6: m.entry6}); }
        function hasProxyRule(m, rules) {
            return rules.some(function (r) {
                return r.enabled && /^[1-9][0-9]{0,8}$/.test(str(r.target_node_id)) && path(m, r).valid;
            });
        }
        function guard(m, rules) { return m.fallback.id === 'DIRECT' && !hasProxyRule(m, rules); }
        function overlaps(m, rules) {
            var result = S.analyzeOverlaps(rules, {manifestById: catalog.byId, customById: m.customById, nodes: m.nodes,
                entry6: m.entry6, policy6: m.policy6, global6: m.global6});
            return result.items.filter(function (x) { return x.active; }).slice(0, 2).map(function (x) {
                return u.note(x.earlier.label + ' 在 ' + x.later.label + ' 前面，可能优先匹配相同目标。', 'warn');
            });
        }

        function nodeIdentity(m, r, single) {
            var schema = str(u.fss().fss_data_schema) === '2' ? 2 : 1;
            var n = lookup(m, r);
            if (!n || n.temporary || (!n.shunt && !(single && n.standalone)) || !n.uid || !n.source || !n.identity || n.id !== r.id) return null;
            var blob = u.fss()['fss_node_' + n.id];
            if (schema === 2 && !blob) return null;
            return {id: n.id, uid: n.uid, source: n.source, identity: n.identity, blob: schema === 2 ? D.sha256Hex(blob) : ''};
        }
        function retargetBranches(m, r) {
            var active = str(u.saved('ss_basic_enable')) === '1' && !m.error && m.mode === '7' && r && r.enabled &&
                /^[a-zA-Z0-9_.:-]{1,96}$/.test(r.id) && !/^old_/.test(r.id);
            var v4 = active && r.action === 'proxy' && !!nodeIdentity(m, readRef(r, 'target_node'));
            var v6 = active && m.entry6 && r.ipv6_mode === 'node' && !!nodeIdentity(m, readRef(r, 'ipv6_node'));
            return {v4: v4, v6: v6, any: v4 || v6};
        }
        // Kept so the workspace review dialog can still read pre-existing session items.
        u.state.retargetDraft = function (key) {
            var it = first(u.items(), function (i) { return i.key === key; });
            if (!it || it.scope !== 'paths' || !/\.(ipv4|ipv6)$/.test(key) || !it.base || !it.value) return;
            var six = /\.ipv6$/.test(key), stem = six ? 'ipv6_node' : 'target_node';
            if (key !== 'paths.rule.' + encodeURIComponent(it.objectId) + '.' + (six ? 'ipv6' : 'ipv4')) return;
            var m = snapshot(true), old = findId(m.rules, it.objectId), schema = str(u.fss().fss_data_schema) === '2' ? 2 : 1;
            if (str(u.saved('ss_basic_enable')) !== '1' || m.error || m.mode !== '7' || !old || !old.enabled || (six && !m.entry6) ||
                !/^[a-zA-Z0-9_.:-]{1,96}$/.test(old.id) || /^old_/.test(old.id)) return;
            var changed = Object.assign({}, old, it.value), target = readRef(it.value, stem);
            var approved = pick(old, six ? branch6 : branch4);
            writeRef(approved, stem, target);
            if (!same(approved, it.value) || !same(pick(old, six ? branch6 : branch4), it.base) ||
                (six ? old.ipv6_mode !== 'node' : old.action !== 'proxy') || !path(m, changed).valid) return;
            var before = nodeIdentity(m, readRef(old, stem)), after = nodeIdentity(m, target);
            if (!before || !after || before.uid === after.uid || before.id === after.id) return;
            var a = path(m, old), b = path(m, changed), family = six ? 'v6' : 'v4';
            return {key: key, label: it.label, value: it.value, before: a[family], after: b[family],
                linked: !six && a.v6 !== b.v6 ? a.v6 + ' → ' + b.v6 : '',
                payload: {schema: schema, family: six ? 6 : 4, before: before, after: after, rule: old.id,
                    base: D.sha256Hex(str(u.saved('ss_basic_shunt_rules')))}};
        };
        function retargetableNodes(m, single) {
            return m.nodes.filter(function (n) {
                return !!nodeIdentity(m, ref(n.id, n.uid, n.identity), single);
            }).map(function (n) { return [n.id, n.name]; });
        }
        function select(opts, val, onselect, id) {
            var options = opts.slice();
            if (!first(opts, function (x) { return x[0] === val; })) options.unshift([val, val ? '原引用待确认' : '请选择']);
            return u.select(options, val, onselect, fieldId(id));
        }
        function choose(m, id) { return bind(m, ref(id)); }
        function chooseTarget(r, m, v, six) {
            if (six) writeRef(r, 'ipv6_node', choose(m, v));
            else writeRef(r, 'target_node', choose(m, v));
        }

        function exitLabel(m) { return m.mode === '7' ? '未命中出口' : '当前节点'; }
        function exitText(m) { return m.mode === '7' ? fallbackText(m, m.fallback) : nodeName(m, m.savedSystem); }
        function modeText(m) { return m.mode === '7' ? '按规则分流 · ' + label(ingress, m.entry) : label(modes, m.mode); }
        function splitTarget(m) { return m.fallback.id === 'FOLLOW' ? m.savedSystem : m.fallback; }
        function dnsText() { return str(u.saved('ss_basic_dns_plan', '1')) === '2' ? 'SmartDNS' : 'ChinaDNS-NG'; }
        function exitValue(m, target, single) {
            return target.id === 'DIRECT' ? (!target.identity && !target.uid ? 'DIRECT' : null) : nodeIdentity(m, target, single);
        }
        function frontValue(m, front) {
            if ((front.id === '' || front.id === 'NONE') && !front.identity && !front.uid) return front.id;
            var n = lookup(m, front);
            return n && n.front ? nodeIdentity(m, front) : null;
        }
        function ruleError(m, rules) {
            var list = rules || m.rules, mm = rules ? Object.assign({}, m, {rules: rules}) : m;
            if (m.error) return m.error;
            if (!quota(mm, list).ok) return '分流规则数量或出口节点数超出限制';
            var invalid = first(list, function (r) { return r.enabled && !path(mm, r).valid; });
            return invalid ? title(m, invalid) + ' 的出口配置不可用' : '';
        }
        function exitError(m, multi, target, front) {
            if (!multi && target.id === 'DIRECT') return '请选择可用节点';
            if (multi) {
                var error = ruleError(m);
                if (error) return error;
                if (target.id === 'DIRECT') {
                    if (!exitValue(m, target)) return '原引用待核实，请重选出口';
                    if (!hasProxyRule(m, m.rules)) return '未命中直连至少需要一条启用的代理规则';
                } else if (frontValue(m, front) === null) return '请重新选择前置节点';
            }
            if (!multi && nodeIdentity(m, target, true) && lookup(m, target).standalone) return '';
            if (target.id !== 'DIRECT' && !nodeIdentity(m, target)) return '请重新选择可用节点';
            var four = chain(m, target, front, '4');
            if (four.error) return four.error;
            if (m.entry6) {
                var six = m.global6.mode === 'follow' ? chain(m, target, front, '6') : globalPath(m);
                if (six.error) return 'IPv6 · ' + six.error;
            }
            return '';
        }
        function deviceSummary(saved) { return u.state.deviceSummary ? u.state.deviceSummary(saved) : '待核实'; }
        function editorBase(m) {
            return S.sha256Hex([m.mode, m.entry, m.unified, m.entry6, m.global6, m.policy6, m.savedSystem,
                m.fallback, m.rules, m.customPresets, m.nodes, str(u.saved('ss_basic_enable')), deviceSummary(true)]);
        }
        function dispatch(data) {
            if (!u.state.nativeAction) return u.modal('设备未就绪', u.note('无法连接配置服务，请刷新后重试。'), [u.cancel()]);
            return u.state.nativeAction(data);
        }
        function notify(text) {
            return u.modal('请检查设置', u.note(text, 'warn'), [u.cancel()]);
        }
        function runningNow(m) { return m.mode === '7' && str(u.saved('ss_basic_enable')) === '1'; }
        function nativeCancel(detailsNode) {
            return function () { if (detailsNode && doc.contains(detailsNode)) u.close(); };
        }

        function testRulePath(ruleId, overrides) {
            var ov = overrides || {}, m = snapshot(true), r = findId(m.rules, ruleId);
            if (!r && !ov.target) return notify('规则已变化，请重新选择。');
            var v = r ? sourceView(m, r) : null;
            var target = ov.target || (v && v.examples.length ? v.examples[0] : '') || (r ? title(m, r) : '');
            if (!target) return notify('该规则暂无可用测试域名。');
            var device = ov.device || 'default';
            var transport = ov.transport === 'udp' ? 'udp' : 'tcp';
            var rawPort = String(ov.port || '443');
            var port = /^[1-9][0-9]{0,4}$/.test(rawPort) && Number(rawPort) <= 65535 ? rawPort : '443';
            var family = ov.family === '6' ? '6' : '4';
            var rid = r ? r.id : '';
            u.state.diagContext = {target: target, ruleId: rid, preset: r ? r.preset : str(ov.preset),
                device: device, transport: transport, port: port, family: family, service: r ? title(m, r) : ''};
            u.go('diag', {q: target, source: 'rules', role: rid || undefined, preset: (r && r.preset) || undefined,
                device: device, family: family, focus: 'diag-target'});
        }
        u.state.testRulePath = testRulePath;

        /* ---- Unified rule save & editor (direct nativeAction, no session paths drafts) ---- */
        function submitRule(m, params, rows, r, extra) {
            var op = params.op;
            extra = extra || {};
            if (guard(m, rows)) return notify('请保留一条启用的代理规则，或先将未命中出口改为代理节点。');
            var problem = ruleError(m, rows);
            if (problem) return notify(problem);
            var running = runningNow(m);
            var confirm = false;
            var opLabel = ({new: '新增', edit: '修改', delete: '删除', up: '上移', down: '下移', enable: '启用', disable: '停用'})[op] || '修改';
            var before = findId(m.rules, r.id), after = findId(rows, r.id);
            var from = before && path(m, before), to = after && path(m, after);
            function delta(k) {
                if (!from || !to || from[k] === to[k]) return (to || from)[k];
                return from[k] + ' → ' + to[k];
            }
            var index = after ? rows.indexOf(after) : m.rules.indexOf(before);
            var primaryLabel = running ? '保存并生效' : (op === 'delete' ? '确认删除' : '保存');
            var details = stack(
                op === 'delete' ? null : box(
                    line('优先级', (op === 'up' || op === 'down' ? (m.rules.indexOf(before) + 1) + ' → ' : '') + (index + 1)),
                    line('IPv4', delta('v4')), line('IPv6', delta('v6')), line('未命中出口', fallbackText(m, m.fallback))),
                m.mode !== '7' ? u.note('当前不是分流模式，保存后规则备用，不影响当前上网。') : null,
                overlaps(m, rows));
            return dispatch({action: 'rule', params: params, title: opLabel + '规则 · ' + title(m, r),
                details: details, label: primaryLabel, confirm: confirm,
                impactCtx: {mode: m.mode, enable: str(u.saved('ss_basic_enable'))},
                onCancel: nativeCancel(details),
                onSuccess: function () {
                    focused = r.id;
                    if (typeof extra.onSaved === 'function') extra.onSaved();
                    if (u.route() === 'rules' || u.route() === 'home') u.render();
                }});
        }
        function changeRule(id, op) {
            var m = snapshot(true), rows = m.rules.slice(), r = findId(rows, id), index = rows.indexOf(r);
            if (!r || m.error) return notify(m.error || '规则已变化，请重新选择。');
            var next = copy(r);
            menuFor = '';
            if (op === 'delete') rows.splice(index, 1);
            else if (op === 'up' || op === 'down') {
                var offset = op === 'up' ? -1 : 1;
                if (!rows[index + offset]) return;
                rows.splice(index, 1);
                rows.splice(index + offset, 0, r);
            } else {
                next.enabled = op === 'enable';
                rows[index] = next;
            }
            submitRule(m, {op: op, id: id}, rows, op === 'delete' ? r : next);
        }

        function openRuleEditor(id, opts) {
            if (typeof opts === 'string') opts = {preset: opts};
            var spec = opts || {};
            var m = snapshot(true), orig = id && findId(m.rules, id);
            if (m.error || (id && !orig)) return notify(m.error || '规则已变化，请重新选择。');
            if (!orig && m.rules.length >= 16) return notify('最多保留 16 条规则。');
            var sources = [['', '请选择合集']].concat(m.sources.map(function (s) { return [s.id, s.label]; }));
            var selected = orig ? orig.preset : (spec.preset || '');
            var r = orig ? copy(orig) : D.normalizeRule({id: createId('u'), preset: selected, enabled: '1', ipv6_mode: 'inherit'}, 1);
            var op4 = orig ? r.action : 'proxy', op6 = orig ? r.ipv6_mode : 'inherit';
            if (['inherit', 'node', 'reject'].indexOf(op6) < 0) op6 = 'inherit';
            var nodePairs = retargetableNodes(m);
            var frontOpts = [['', '继承节点前置'], ['NONE', '不使用前置']].concat(nodePairs.filter(function (pair) {
                return lookup(m, ref(pair[0])).front;
            }));
            var target4 = orig && op4 === 'proxy' ? readRef(r, 'target_node') : ref('');
            var dialer4 = readRef(r, 'dialer_node'), target6 = readRef(r, 'ipv6_node'), dialer6 = readRef(r, 'ipv6_dialer_node');
            function pickFront(v) { return !v || v === 'NONE' ? ref(v) : choose(m, v); }
            if (spec.node) {
                if (spec.family === '6') { op6 = 'node'; chooseTarget(r, m, spec.node, true); target6 = readRef(r, 'ipv6_node'); }
                else { op4 = 'proxy'; chooseTarget(r, m, spec.node, false); target4 = readRef(r, 'target_node'); }
            }
            var changed4 = !orig || (!!spec.node && spec.family !== '6'), changed6 = !orig || (!!spec.node && spec.family === '6');
            var running = runningNow(m), usePush = !!spec.push;

            function draw(focus) {
                var candidate = copy(r), proxy = op4 === 'proxy', six = op6 === 'node';
                var f4 = proxy ? frontValue(m, dialer4) : '', f6 = six ? frontValue(m, dialer6) : '';
                var n4 = proxy ? nodeIdentity(m, target4) : op4 === 'direct' ? 'DIRECT' : 'REJECT';
                var n6 = six ? nodeIdentity(m, target6) : '';
                candidate.preset = selected;
                candidate.action = op4;
                writeRef(candidate, 'target_node', proxy ? target4 : ref(n4));
                writeRef(candidate, 'dialer_node', proxy ? dialer4 : ref(''));
                candidate.ipv6_mode = op6;
                if (six) {
                    writeRef(candidate, 'ipv6_node', target6);
                    writeRef(candidate, 'ipv6_dialer_node', dialer6);
                }
                var result = path(m, candidate);
                var error = !orig && !selected ? '请选择合集' :
                    proxy && (!n4 || f4 === null || typeof f4 === 'undefined') ? '请选择 IPv4 出口节点和前置节点' :
                    six && (!n6 || f6 === null || typeof f6 === 'undefined') ? '请选择 IPv6 出口节点和前置节点' :
                    ['proxy', 'direct', 'reject'].indexOf(op4) < 0 ? '请选择 IPv4 动作' :
                    ['inherit', 'node', 'reject'].indexOf(op6) < 0 ? '请选择 IPv6 路径' :
                    !result.valid ? (result.error || '所选合集不可用') : '';
                var sv = sourceView(m, candidate);
                function change(key, callback) {
                    return function (v) {
                        callback(v);
                        if (key.indexOf('ipv6') >= 0) changed6 = true;
                        else changed4 = true;
                        draw(key);
                    };
                }
                function submit() {
                    if (error) return;
                    if (!orig && !(u.win.crypto && u.win.crypto.getRandomValues)) return notify('请使用支持安全随机数的浏览器。');
                    var rows = m.rules.slice();
                    if (orig) rows[rows.indexOf(orig)] = candidate;
                    else rows.push(candidate);
                    var need4 = !orig || changed4, need6 = !orig || changed6;
                    var params = {id: candidate.id, op: orig ? 'edit' : 'new',
                        ipv4: need4 ? {target: n4, front: proxy ? f4 : ''} : null,
                        ipv6: need6 ? {mode: op6, target: six ? n6 : '', front: six ? f6 : ''} : null};
                    if (!orig) params.preset = selected;
                    submitRule(m, params, rows, candidate, {onSaved: spec.onSaved});
                }
                var detail = el('details', {class: 'uxp-source-detail'}, el('summary', {}, '合集详情'),
                    el('div', {class: 'uxp-detail-lines'},
                        line('匹配合集', title(m, candidate)),
                        line('来源', sv.kindLabel || '合集'), line('域名 / IP 数', sv.countText || '待核实'),
                        line('代表域名', sv.examplesText || '无可用域名示例')));
                var body = stack(
                    orig ? null : u.field('选择合集', select(sources, selected, function (v) {
                        selected = v;
                        draw('shunt_rule_source');
                    }, 'shunt_rule_source')),
                    u.field('IPv4 动作', select([['proxy', '使用节点'], ['direct', '直连'], ['reject', '拒绝']], op4,
                        change('shunt_rule_action', function (v) { op4 = v; }), 'shunt_rule_action')),
                    proxy ? u.field('IPv4 出口节点', select(nodePairs, n4 && target4.id ? target4.id : '',
                        change('shunt_rule_target', function (v) { target4 = choose(m, v); }), 'shunt_rule_target')) : null,
                    u.field('IPv6 路径', select([['inherit', '跟随默认'], ['node', '指定 IPv6 出口节点'], ['reject', '拒绝']], op6,
                        change('shunt_rule_ipv6_mode', function (v) { op6 = v; }), 'shunt_rule_ipv6_mode')),
                    six ? u.field('IPv6 出口节点', select(nodePairs, target6.id || '',
                        change('shunt_rule_ipv6_node', function (v) { target6 = choose(m, v); }), 'shunt_rule_ipv6_node')) : null,
                    proxy ? u.field('前置节点', select(frontOpts, f4 === null ? 'invalid' : dialer4.id,
                        change('shunt_rule_dialer', function (v) { dialer4 = pickFront(v); }), 'shunt_rule_dialer')) : null,
                    six ? u.field('IPv6 前置节点', select(frontOpts, f6 === null ? 'invalid' : dialer6.id,
                        change('shunt_rule_ipv6_dialer', function (v) { dialer6 = pickFront(v); }), 'shunt_rule_ipv6_dialer')) : null,
                    !m.entry6 ? el('div', {class: 'sub'}, 'IPv6 代理未开启，IPv6 设置将在开启后生效。') : null,
                    detail,
                    error ? u.note(error, 'warn') : null,
                    u.impactLine('rule', {id: candidate.id}, {mode: m.mode}));
                body.classList.add('uxp-editor');
                var actions = [u.cancel(), btn(running ? '保存并生效' : '保存', submit, 'primary', {disabled: !!(error || (orig && !changed4 && !changed6))})];
                openLayer(usePush, orig ? '编辑规则 · ' + title(m, r) : '新增分流规则', body, actions);
                usePush = false;
                if (focus) u.focus('ux-' + focus);
            }
            draw();
        }
        u.state.openRuleEditor = openRuleEditor;
        u.state.openRetarget = function (ruleId, nodeId, family) {
            openRuleEditor(ruleId, {node: nodeId, family: family, push: modalOpen()});
        };
        u.state.retargetableRules = function () {
            var saved = snapshot(true);
            return saved.rules.map(function (r) {
                var caps = retargetBranches(saved, r);
                return caps.any ? {id: r.id, name: title(saved, r), v4: caps.v4, v6: caps.v6} : null;
            }).filter(Boolean);
        };
        u.state.addRule = function (presetIdOrInfo) {
            if (presetIdOrInfo && typeof presetIdOrInfo === 'object') {
                var info = presetIdOrInfo;
                openRuleEditor(info.ruleId || null, {preset: info.preset || '', node: info.node, family: info.family,
                    push: info.push, onSaved: info.onSaved});
                return;
            }
            openRuleEditor(null, {preset: typeof presetIdOrInfo === 'string' ? presetIdOrInfo : ''});
        };

        /* ---- Rule row component ---- */
        function ruleRow(m, r, index, fullTools) {
            var p = path(m, r), name = title(m, r);
            var exitLine = 'IPv4 ' + (r.enabled ? p.v4 : '已停用') + ' · IPv6 ' + (r.enabled ? p.v6 : (m.entry6 ? '保留设置' : '未启用'));
            function opBtn(text, op, disabled, fieldKey) {
                return btn(text, function () { changeRule(r.id, op); }, 'sm ghost', {
                    disabled: !!disabled, title: text, 'data-ux-field': fieldKey + '_' + r.id});
            }
            var menuItems = null;
            if (menuFor === r.id) {
                menuItems = el('div', {class: 'uxp-menu-items', role: 'menu'},
                    btn(r.enabled ? '停用规则' : '启用规则', function () { changeRule(r.id, r.enabled ? 'disable' : 'enable'); }, 'sm link'),
                    fullTools ? null : btn('上移', function () { changeRule(r.id, 'up'); }, 'sm link', {disabled: !index}),
                    fullTools ? null : btn('下移', function () { changeRule(r.id, 'down'); }, 'sm link', {disabled: index === m.rules.length - 1}),
                    btn('查看合集', function () {
                        menuFor = '';
                        if (r.preset) u.go('rules', {tab: 'presets', preset: r.preset});
                        else u.go('rules', {tab: 'presets'});
                    }, 'sm link'),
                    btn('删除规则', function () { changeRule(r.id, 'delete'); }, 'sm link uxp-danger-text'));
            }
            var menu = el('div', {class: 'uxp-menu'},
                btn('⋯', function () { menuFor = menuFor === r.id ? '' : r.id; u.render(); }, 'sm ghost',
                    {title: '更多操作', 'aria-expanded': menuFor === r.id ? 'true' : 'false', 'data-ux-field': 'menu_' + r.id}),
                menuItems);
            var left = el('div', {class: 'uxp-rule-main'},
                el('div', {class: 'uxp-rule-name'}, el('b', {}, name),
                    !r.enabled ? el('span', {}, ' ', u.tag('已停用', 'warn')) : null,
                    ' ', u.tag('优先级 ' + (index + 1))),
                el('small', {class: 'sub uxp-rule-exit'}, exitLine));
            var right = tools(
                btn('编辑', function () { openRuleEditor(r.id); }, 'sm ghost', {'data-ux-field': 'edit_' + r.id}),
                fullTools ? opBtn('↑', 'up', !index, 'rule_up') : null,
                fullTools ? opBtn('↓', 'down', index === m.rules.length - 1, 'rule_down') : null,
                menu);
            return el('div', {class: 'box uxp-rule-row' + (focused === r.id ? ' uxp-current' : ''), id: focusKey(r.id),
                'data-rid': r.id, tabindex: '-1'}, left, right);
        }

        /* ---- Exit / Mode / Power editors ---- */
        var previousSwap = null, checkNumber = 0;
        function simpleNode(m, n) {
            if (!n || m.nodes.filter(function (x) { return x.uid === n.uid; }).length !== 1) return false;
            var docBlob;
            try { docBlob = JSON.parse(S.base64DecodeUtf8(u.fss()['fss_node_' + n.id])); } catch (ignore) { return false; }
            return docBlob && /^[03458]$/.test(str(docBlob.type)) &&
                ['_dialer_proxy', '_dialer_proxy_identity', '_clash_dialer_proxy_raw', 'ss_obfs', 'v2ray_use_json', 'xray_use_json']
                    .every(function (key) { return /^(0|)$/.test(str(docBlob[key])); });
        }
        function switchPlan(backup) {
            var m = snapshot(true), split = m.mode === '7', fss = u.fss(), db = u.db();
            if (str(fss.fss_data_schema) !== '2' || str(db.ss_basic_enable) !== '1' || m.entry6 ||
                !/^[12357]$/.test(m.mode) || (split && (!m.unified || m.system.id === 'DIRECT' ||
                    m.fallback.front.id || m.fallback.front.identity))) return null;
            var selected = choose(m, backup.id), before = nodeIdentity(m, m.system), target = nodeIdentity(m, selected);
            if (!simpleNode(m, before) || !simpleNode(m, target) || before.uid === target.uid || before.id === target.id ||
                str(split ? db.ss_basic_shunt_default_node : fss.fss_node_current) !== before.id ||
                (split ? db.ss_basic_shunt_default_node_identity : fss.fss_node_current_identity) !== before.identity ||
                str(fss.fss_node_failover_backup) !== target.id || fss.fss_node_failover_identity !== target.uid ||
                target.uid !== backup.uid || exitError(m, split, m.system, ref('')) || exitError(m, split, selected, ref(''))) return null;
            return {before: before, target: target, label: exitLabel(m), from: nodeName(m, m.system), to: nodeName(m, selected),
                base: editorBase(m), split: split};
        }
        function speedRow(result, n) {
            var age = Math.floor(Date.now() / 1000) - (result && result.at);
            if (!result || result.state !== 'done' || !/^SP_[A-Za-z0-9_-]{8,70}$/.test(result.requestId) ||
                !/^(google|gstatic|cloudflare)$/.test(result.url) || typeof result.at !== 'number' ||
                result.at !== Math.floor(result.at) || !(age >= 0 && age < 900) || !Array.isArray(result.results) ||
                result.total !== result.results.length || result.completed !== result.total) return null;
            var rows = result.results.filter(function (x) { return x && x.id === n.id; }), r = rows[0];
            var key = D.sha256Hex(JSON.stringify([n.id, n.uid, n.source, n.identity, n.blob]));
            return rows.length === 1 && r.binding === key && r.status === 'ok' && typeof r.ms === 'number' &&
                isFinite(r.ms) && r.ms === Math.floor(r.ms) && r.ms >= 0 ? r : null;
        }
        u.state.manualFailover = function (backup) {
            var state = u.state;
            function clear() {
                return u.route() === 'protection' && !u.items().length && !u.hasPrefs() &&
                    !(state.syncRequired && state.syncRequired()) && !(state.maintenancePending && state.maintenancePending()) &&
                    !(state.receipts && state.receipts().some(function (r) { return r.pending; }));
            }
            if (!clear() || !state.nativeAction || !state.speedRequest) return null;
            var plan = switchPlan(backup);
            if (!plan) return u.note('手动互换需要已启用的 IPv4 出口和两个身份已核对、无前置的测速节点。');
            var back = previousSwap && same(previousSwap.before, plan.target) && same(previousSwap.target, plan.before);
            function check() {
                var seq = ++checkNumber;
                function activeCheck() { return checkNumber === seq && u.route() === 'protection'; }
                function unchanged() { return activeCheck() && clear() && same(plan, switchPlan(backup)); }
                function unavailable() {
                    if (activeCheck()) u.modal('请先测速', u.note('请在 15 分钟内成功测试「' + plan.to + '」，再回到故障转移。'),
                        [u.cancel(), u.link('节点测速', 'speed')]);
                }
                if (!unchanged() || (state.maintenanceBlocked && state.maintenanceBlocked())) return u.toast('请先同步配置或核对任务。');
                u.modal('核对备用节点', u.note('正在读取最近一次测速…'), [u.cancel()], function () { checkNumber++; });
                return state.speedRequest('query', {requestId: ''}).then(function (r) {
                    if (!activeCheck()) return;
                    if (!unchanged()) return u.modal('配置已变化', u.note('请重新核对备用节点。'), [u.cancel()]);
                    var measured = speedRow(r, plan.target);
                    if (!measured) return unavailable();
                    return dispatch({action: 'manualFailover', title: back ? '确认切回原节点' : '确认主备互换',
                        label: back ? '切回并重启' : '切换并重启', confirm: false,
                        params: {before: plan.before, target: plan.target, front: '', sample: r.requestId},
                        canSwitch: function () { return unchanged() && !!speedRow(r, plan.target); },
                        details: stack(box(line(plan.label, plan.from + ' → ' + plan.to), line('新备用节点', plan.from),
                            line('备用测速', r.url + ' · ' + measured.ms + ' ms · ' + new Date(r.at * 1000).toLocaleString()),
                            plan.split ? line('固定分流规则', '保持不变') : null),
                            u.note('切回时需重新测速并确认。')),
                        onSuccess: function () { previousSwap = back ? null : {before: plan.before, target: plan.target}; }});
                }, unavailable);
            }
            return row(u.link('节点测速', 'speed'), btn(back ? '核对并切回原节点' : '核对并切换备用', check, 'sm ghost'));
        };

        function exitEditor(switching, selected, uid, opts) {
            opts = opts || {};
            var m = snapshot(true), baseline = editorBase(m), mode = m.mode, entry = m.entry;
            var split = splitTarget(m), single = m.savedSystem, front = m.fallback.front;
            var nodes = retargetableNodes(m);
            var fronts = [['', '继承节点前置'], ['NONE', '不使用前置']].concat(nodes.filter(function (pair) {
                return findId(m.nodes, pair[0]).front;
            }));
            if (selected != null && selected !== '') {
                var picked = choose(m, str(selected));
                if ((uid && uid !== picked.uid) || !nodeIdentity(m, picked, mode !== '7')) {
                    return openLayer(!!opts.push, '无法选择节点', u.note('节点身份已变化或不支持此模式。', 'warn'), [u.cancel()]);
                }
                if (mode === '7') split = picked;
                else single = picked;
            }
            var running = str(u.saved('ss_basic_enable')) === '1', usePush = !!opts.push;
            var saveLabel = running ? '保存并生效' : '保存';
            function draw(focus) {
                var multi = mode === '7', target = multi ? split : single;
                var direct = multi && target.id === 'DIRECT', dialer = multi && !direct ? front : ref('');
                var migration = multi && !m.unified;
                var landing = exitValue(m, target, !multi), hop = frontValue(m, dialer);
                var name = multi ? '未命中出口' : '当前节点';
                var error = exitError(m, multi, target, dialer);
                if (!first(allModes, function (o) { return o[0] === mode; }) ||
                    (multi && !first(ingress, function (o) { return o[0] === entry; }))) error = '请选择有效的使用方式';
                var changed = migration || mode !== m.mode || (multi && entry !== m.entry) ||
                    !same(landing, exitValue(m, multi ? splitTarget(m) : m.savedSystem, !multi)) ||
                    (multi && !direct && !same(hop, frontValue(m, m.fallback.front)));
                var destination = !multi && landing && lookup(m, target) && lookup(m, target).standalone ?
                    nodeName(m, target) : chain(m, target, dialer, '4').text;
                var via6 = m.entry6 ? (m.global6.mode === 'follow' ? destination : globalPath(m).text) : '未启用';
                var widened = (multi ? entry : mode) === '5' && (m.mode === '7' ? m.entry : m.mode) !== '5';
                function summary() {
                    return stack(box(
                        switching ? line('使用方式', modeText(m) + ' → ' + modeText({mode: mode, entry: entry})) : null,
                        line(name, exitText(m) + ' → ' + destination),
                        m.entry6 ? line('IPv6 出口', via6) : null,
                        switching ? line('分流规则', m.rules.length + ' 条 · ' + (multi ? '按规则匹配' : '保留设置，暂停匹配')) :
                            multi ? line('分流规则', '保持不变') : null),
                        widened ? u.note('切换后默认代理会覆盖更多设备流量。', 'warn') : null);
                }
                function preview() {
                    if (error || !changed) return;
                    if (baseline !== editorBase(snapshot(true))) return notify('配置已变化，请重新选择出口。');
                    var params = {target: landing, front: hop};
                    if (switching) { params.mode = mode; params.ingress = multi ? entry : m.entry; }
                    var details = summary();
                    dispatch({action: switching ? 'mode' : 'exit', params: params,
                        title: switching ? '切换模式' : '更换' + name, label: saveLabel, confirm: false,
                        details: details, onCancel: nativeCancel(details),
                        onSuccess: function () {
                            if (typeof opts.onSaved === 'function') opts.onSaved();
                            u.render();
                        }});
                }
                var options = multi ? nodes.concat([['DIRECT', '直连']]) : retargetableNodes(m, true);
                var key = multi ? 'shunt_default_target' : 'ssconf_basic_node';
                var body = stack(
                    switching ? u.field('使用方式', select(allModes, mode, function (v) { mode = v; draw('ss_basic_mode'); }, 'ss_basic_mode')) : null,
                    switching && multi ? u.field('分流范围', select(ingress, entry, function (v) {
                        entry = v; draw('ss_basic_shunt_ingress_mode');
                    }, 'ss_basic_shunt_ingress_mode')) : null,
                    u.field(name, select(options, landing ? target.id : '', function (v) {
                        if (multi) split = v === 'DIRECT' ? ref('DIRECT') : choose(m, v);
                        else single = choose(m, v);
                        draw(key);
                    }, key)),
                    multi && !direct ? u.field('前置节点', select(fronts, hop === null ? 'invalid' : dialer.id, function (v) {
                        front = !v || v === 'NONE' ? ref(v) : choose(m, v);
                        draw('shunt_default_dialer');
                    }, 'shunt_default_dialer')) : null,
                    error ? u.note(error, 'warn') : changed ? summary() : null,
                    changed ? u.impactLine(switching ? 'mode' : 'exit', {target: exitValue(m, target, !multi)}, {mode: mode, enable: running ? '1' : '0'}) : null);
                body.classList.add('uxp-editor');
                var actions = [u.cancel(), btn(saveLabel, preview, 'primary', {disabled: !!error || !changed})];
                openLayer(usePush, switching ? '切换模式' : name, body, actions);
                usePush = false;
                if (focus) u.focus('ux-' + focus);
            }
            draw();
        }
        u.state.openExit = function (id, uid, opts) {
            if (id && typeof id === 'object') { opts = id; id = null; uid = null; }
            else if (uid && typeof uid === 'object') { opts = uid; uid = null; }
            exitEditor(false, id, uid, opts);
        };
        u.state.openMode = function (opts) { exitEditor(true, null, null, opts); };
        u.state.openPower = function (opts) {
            opts = opts || {};
            var m = snapshot(true), enabled = str(u.saved('ss_basic_enable', '0')), stopping = enabled === '1';
            if (!stopping && enabled !== '0') return u.modal('服务状态待核实', u.note('请重新读取后再操作。'), [u.cancel()]);
            if (!stopping && !m.nodes.length) return u.modal('从添加节点开始', u.note('请先添加或导入一个节点。'),
                [u.cancel(), btn('添加节点', function () {
                    u.close();
                    if (u.state.openNodeEditor) u.state.openNodeEditor(null); else u.go('nodes');
                }, 'primary')]);
            if (!stopping && !canEnable(m)) return u.modal('启动前检查', u.note('请先确认当前出口和分流规则可用。', 'warn'),
                [u.cancel(), btn('选择出口', function () { u.state.openExit(); }, 'ghost'), btn('查看规则', function () {
                    u.close(); u.go('rules');
                }, 'primary')]);
            var powerDetails = stopping ? u.note('所有设备将不再使用代理，网络会短暂中断。', 'warn') :
                stack(box(line('使用方式', modeText(m)), line(exitLabel(m), exitText(m))),
                    u.note('启用后受管设备开始按当前设置上网。'));
            dispatch({action: 'power', params: {enable: stopping ? '0' : '1', target: stopping ? '' : exitValue(m, m.system, m.mode !== '7')},
                title: stopping ? '停用插件？' : '启用插件', label: stopping ? '停用' : '启用插件', confirm: stopping,
                buttonClass: stopping ? 'danger' : 'primary', cancelLabel: opts.cancelLabel,
                details: powerDetails,
                onSuccess: function () { if (typeof opts.onSaved === 'function') opts.onSaved(); u.render(); }});
        };
        function createId(prefix) {
            if (!u.win.crypto || !u.win.crypto.getRandomValues) return '';
            var bytes = new Uint8Array(12), hex = '';
            u.win.crypto.getRandomValues(bytes);
            for (var i = 0; i < bytes.length; i++) hex += ('0' + bytes[i].toString(16)).slice(-2);
            return prefix + hex;
        }
        function canEnable(m) {
            if (m.mode !== '7') return D.SINGLE_MODES.indexOf(m.mode) >= 0 &&
                !exitError(m, false, m.savedSystem, ref(''));
            if (['2', '5'].indexOf(m.entry) < 0 || exitError(m, true, splitTarget(m), m.fallback.front)) return false;
            return m.unified || (!!nodeIdentity(m, m.savedSystem) && !exitError(m, false, m.savedSystem, ref('')));
        }

        /* ---- Read-only device rule snapshot helpers ---- */
        function aclInfo() {
            var vm = null;
            if (u.state.aclPreview) { try { vm = u.state.aclPreview(); } catch (ignore) { vm = null; } }
            if (vm && vm.defaultRow) {
                var rawMode = vm.defaultRow.raw && vm.defaultRow.raw.mode != null ? str(vm.defaultRow.raw.mode) :
                    (vm.defaultRow.effective && vm.defaultRow.effective.mode === 0 ? '0' : 'follow');
                var effDirect = vm.defaultRow.effective ? vm.defaultRow.effective.mode === 0 : rawMode === '0';
                return {ready: true, mode: rawMode, directDefault: effDirect, rows: Array.isArray(vm.rows) ? vm.rows : []};
            }
            var db = u.db(), hasDbAcl = db.ss_acl_default_mode !== undefined || db.ss_acl_ip_1 !== undefined;
            if (!u.state.aclPreview || hasDbAcl) {
                var acl = u.win.Fss4AclEditor, parsed = null, count = 0, rows = [];
                try { if (acl && acl.extractAclRowsAndDefaults) parsed = acl.extractAclRowsAndDefaults(db); } catch (ignore) {}
                if (parsed && parsed.rows) rows = parsed.rows;
                else {
                    var seen = Object.create(null);
                    Object.keys(db).forEach(function (k) {
                        var m = /^ss_acl_(?:ip|mac)_([1-9]\d*)$/.exec(k);
                        if (m && str(db[k]).replace(/\s+/g, '')) seen[m[1]] = true;
                    });
                    Object.keys(seen).forEach(function (k) { rows.push({index: Number(k), name: '设备 ' + k, raw: {mode: ''}}); });
                }
                count = rows.length;
                return {ready: true, mode: str(u.saved('ss_acl_default_mode', 'follow')), directDefault: str(u.saved('ss_acl_default_mode', 'follow')) === '0', rows: rows, count: count};
            }
            if (u.state.ensureAcl) u.state.ensureAcl();
            return {ready: false, mode: 'follow', directDefault: false, rows: []};
        }
        function aclCount(info) { return info.count !== undefined ? info.count : info.rows.length; }
        function aclRowModeText(r) {
            var m = r.raw && r.raw.mode != null ? str(r.raw.mode) : '';
            if (m === '0') return '直连';
            if (m === '' || m === 'follow') return '按默认';
            return label([['1', 'GFW'], ['2', '大陆白名单'], ['3', '游戏'], ['5', '全局'], ['7', '分流']], m) === '待确认' ? '自定义' :
                label([['1', 'GFW'], ['2', '大陆白名单'], ['3', '游戏'], ['5', '全局'], ['7', '分流']], m);
        }
        function aclHomeBox() {
            var info = aclInfo();
            var left = info.ready ?
                el('span', {class: 'uxp-acl-line'}, '当前模式：', el('strong', {}, info.directDefault ? '默认直连' : '默认走代理'),
                    '，例外设备：', el('strong', {}, String(aclCount(info)))) :
                el('span', {class: 'uxp-acl-line sub'}, '正在读取设备规则…',
                    u.state.ensureAcl ? btn('重试', function () { u.state.ensureAcl(true); u.render(); }, 'link sm') : null);
            return el('div', {class: 'box uxp-acl-box'}, el('div', {class: 'row uxp-acl-row'}, left,
                u.link('详情', 'devices')));
        }

        /* ---- Path map modal ---- */
        function decodeListText(key) {
            var raw = str(u.db()[key] || '');
            if (!raw) return '';
            var W = u.win.Fss4Wblist;
            if (W && W.decodeMaybeBase64) return W.decodeMaybeBase64(raw);
            try { return S.base64DecodeUtf8(raw) || raw; } catch (ignore) { return raw; }
        }
        function listCount(key) {
            var t = decodeListText(key);
            if (!t) return 0;
            return t.split(/\r?\n/).filter(function (s) { s = s.replace(/^\s+|\s+$/g, ''); return !!s && s.charAt(0) !== '#'; }).length;
        }
        function mapExitTag(m, r, fam) {
            if (!r.enabled) return u.tag('已停用 · 跳过');
            if (fam !== '6') {
                if (r.action === 'direct') return u.tag('直连 DIRECT');
                if (r.action === 'reject') return u.tag('拒绝 REJECT', 'warn');
                return el('span', {class: 'uxp-exit-chip'}, path(m, r).v4);
            }
            if (r.ipv6_mode === 'node' || r.ipv6_mode === 'direct' || r.ipv6_mode === 'reject') {
                if (r.ipv6_mode === 'direct') return u.tag('直连 DIRECT');
                if (r.ipv6_mode === 'reject') return u.tag('拒绝 REJECT', 'warn');
                return el('span', {class: 'uxp-exit-chip'}, path(m, r).configured6);
            }
            if (!m.entry6) return u.tag('IPv6 未开启');
            return el('span', {class: 'uxp-exit-chip'}, path(m, r).configured6);
        }
        function openPathMap(opts) {
            opts = opts || {};
            var fam = opts.family === '6' ? '6' : '4';
            var mapBody = el('div', {class: 'uxp-pathmap', 'data-ux-field': 'path_map_body'});
            function renderMap() {
                var m = snapshot(true), info = aclInfo();
                var defText = info.directDefault ? '默认直连' : '默认走代理';
                var branches = m.rules.length ? m.rules.map(function (r, i) {
                    return el('div', {class: 'uxp-map-branch' + (r.enabled ? '' : ' is-off'), 'data-rid': r.id},
                        el('div', {class: 'uxp-map-branch-main'},
                            el('strong', {}, '优先级 ' + (i + 1) + ' · ' + title(m, r)),
                            el('div', {class: 'sub'}, '匹配合集：' + sourceView(m, r).label)),
                        el('div', {class: 'tools'}, mapExitTag(m, r, fam),
                            r.enabled ? btn('修改出口', function () {
                                openRuleEditor(r.id, {push: true, onSaved: renderMap});
                            }, 'link sm', {'data-ux-field': 'map_edit_' + r.id}) : null));
                }) : [el('div', {class: 'sub'}, '暂无服务规则，未命中流量按下方未命中出口处理。')];
                var exceptions = info.ready && aclCount(info) > 0 ?
                    el('div', {class: 'sub uxp-map-exceptions'}, '单独设置的设备例外：' + info.rows.map(function (a) {
                        return (a.name || '指定设备') + ' → ' + aclRowModeText(a);
                    }).join('；')) :
                    !info.ready ? el('div', {class: 'sub'}, '正在读取设备规则…') : null;
                var layer1 = el('div', {class: 'ux-map-layer uxp-map-layer'},
                    el('div', {class: 'uxp-map-title'}, '第 1 层 · 设备入口'),
                    el('div', {}, '默认（未单独设置的设备）：', el('strong', {}, info.ready ? defText : '正在读取…')),
                    exceptions);
                var layer2 = el('div', {class: 'ux-map-layer uxp-map-layer'},
                    el('div', {class: 'uxp-map-title'}, '第 2 层 · 黑白名单优先'),
                    el('div', {class: 'uxp-map-row'}, el('span', {}, '优先直连名单命中（' + listCount('ss_wan_white_domain') + ' 个域名等）'), u.tag('直连 DIRECT')),
                    el('div', {class: 'uxp-map-row'}, el('span', {}, '强制代理名单命中（' + listCount('ss_wan_black_domain') + ' 个域名等）'), el('span', {class: 'uxp-exit-chip'}, '走代理出口')));
                var layer3 = el('div', {class: 'ux-map-layer uxp-map-layer'},
                    el('div', {class: 'uxp-map-title'}, '第 3 层 · 服务规则' + (m.mode === '7' ? '' : '（当前非分流模式，规则备用）')),
                    branches);
                var layer4 = el('div', {class: 'uxp-map-layer uxp-map-fallback'},
                    el('div', {class: 'row'},
                        el('div', {}, el('div', {class: 'uxp-map-title'}, '第 4 层 · 未命中出口'),
                            el('div', {class: 'uxp-map-val'}, m.mode === '7' ? exitText(m) : nodeName(m, m.savedSystem))),
                        btn('更换', function () {
                            u.state.openExit({push: true, onSaved: renderMap});
                        }, 'sm ghost', {'data-ux-field': 'map_change_exit'})));
                var content = stack(
                    el('div', {class: 'row uxp-map-top'},
                        el('span', {class: 'sub'}, '从上到下依次匹配，命中即走该层出口。'),
                        el('div', {class: 'seg uxp-seg', role: 'group'},
                            btn('IPv4', function () { fam = '4'; renderMap(); }, fam === '4' ? 'on uxp-seg-on' : 'uxp-seg-btn'),
                            btn('IPv6', function () { fam = '6'; renderMap(); }, fam === '6' ? 'on uxp-seg-on' : 'uxp-seg-btn'))),
                    layer1, el('div', {class: 'uxp-map-arrow'}, '↓'), layer2,
                    el('div', {class: 'uxp-map-arrow'}, '↓'), layer3,
                    el('div', {class: 'uxp-map-arrow'}, '↓'), layer4);
                mountInto(mapBody, content);
            }
            renderMap();
            var actions = [btn('去管理规则', function () { u.closeAllModals(); u.go('rules'); }, 'link'), btn('关闭', u.close, 'primary')];
            var push = opts.push || modalOpen();
            openLayer(push, '网络路径图', mapBody, actions);
        }
        u.state.openPathMap = openPathMap;

        /* ---- Custom preset library & editor ---- */
        function presetUses(m, id) {
            return m.rules.filter(function (r) { return r.preset === id; });
        }
        function describePreset(p) {
            var n = S.normalizeCustomPreset(p);
            return n.label + ' · 域名 ' + n.site_count + ' 条 · IP ' + n.ip_count + ' 条';
        }
        function savePreset(m, params, baseline, extra) {
            extra = extra || {};
            if (baseline && baseline !== editorBase(snapshot(true))) return notify('配置已变化，请重新选择合集。');
            var uses = presetUses(m, params.id), active = uses.some(function (r) { return r.enabled; });
            if (params.op === 'delete' && uses.length) return notify('该合集正在被规则使用，暂不可删除。');
            var running = active && runningNow(m);
            var confirm = params.op === 'delete';
            var name = params.op === 'delete' ? (findId(m.customPresets, params.id) || {}).label || '' : params.label;
            var pctx = {mode: m.mode, enable: str(u.saved('ss_basic_enable')), presetUsed: active};
            var presetDetails = box(findId(m.customPresets, params.id) ? line('原内容', describePreset(findId(m.customPresets, params.id))) : null,
                params.op !== 'delete' ? line('新内容', describePreset(params)) : null,
                line('引用规则', uses.length ? uses.length + ' 条' : '无'));
            dispatch({action: 'preset', params: params,
                title: ({new: '新增', edit: '修改', delete: '删除'})[params.op] + '合集 · ' + name,
                label: running ? '保存并生效' : (params.op === 'delete' ? '确认删除' : '保存'),
                confirm: confirm, details: presetDetails, onCancel: nativeCancel(presetDetails),
                impactCtx: pctx,
                impact: (u.state.impactView ? u.state.impactView('preset', params, pctx) : ''),
                onSuccess: function () {
                    selectedPreset = params.op === 'delete' ? '' : params.id;
                    u.render();
                }});
        }
        function presetEditor(id) {
            var m = snapshot(true), original = id && findId(m.customPresets, id), baseline = editorBase(m);
            if (m.error || (id && !original)) return notify(m.error || '合集已变化，请重新选择。');
            var item = original || {id: createId('custom_'), label: '', description: '', domain_b64: '', ip_b64: '', policy: 'proxy'};
            if (!item.id) return notify('请使用支持安全随机数的浏览器。');
            selectedPreset = item.id;
            var policyValue = ['proxy', 'direct', 'neutral'].indexOf(item.policy) >= 0 ? item.policy : 'proxy';
            var name = u.input(item.label, null, Object.assign(fieldId('shunt_custom_name'), {maxlength: 64}));
            var desc = u.input(item.description, null, Object.assign(fieldId('shunt_custom_desc'), {maxlength: 256}));
            function area(value, key) {
                return el('textarea', Object.assign({value: S.base64DecodeUtf8(value), rows: 5, spellcheck: 'false'}, fieldId(key)));
            }
            var domains = area(item.domain_b64, 'shunt_custom_domain'), ips = area(item.ip_b64, 'shunt_custom_ip');
            var error = el('div', {role: 'alert', class: 'warn'});
            function issue(message) { error.textContent = message; }
            function submit() {
                var labelText = name.value.replace(/^\s+|\s+$/g, ''), description = desc.value.replace(/^\s+|\s+$/g, '');
                if (!labelText || /[\x00-\x1f|\x7f]/.test(labelText + description)) return issue('请检查名称和描述');
                if (m.customPresets.some(function (p) { return p.id !== item.id && p.label === labelText; })) return issue('合集重名，请修改名称');
                var d = S.parseDomainRulesText(domains.value), ip = S.parseIpRulesText(ips.value);
                if (!d.valid || !ip.valid) return issue((!d.valid ? '域名' : 'IP') + ' 第 ' + (!d.valid ? d : ip).invalidLines[0].line + ' 行格式有误');
                if (!d.uniqueCount && !ip.uniqueCount) return issue('至少填写一个域名或 IP');
                if (d.total !== d.uniqueCount || ip.total !== ip.uniqueCount) return issue('请先移除重复条目');
                var params = {op: original ? 'edit' : 'new', id: item.id, label: labelText, description: description,
                    policy: policyValue, domains: d.canonicalEntries, ips: ip.canonicalEntries};
                var next = m.customPresets.filter(function (p) { return p.id !== item.id; }).concat([params]);
                if (!S.verifyCustomPresetsQuota(next).ok) return issue('合集超过 24 组或编码容量限制。');
                if (original && same(S.serializeCustomPreset(original), S.serializeCustomPreset(params))) {
                    u.close();
                    return;
                }
                savePreset(m, params, baseline);
            }
            var presetUsed = !!(original && presetUses(m, item.id).some(function (r) { return r.enabled; }));
            var editorRunning = presetUsed && runningNow(m);
            u.modal(original ? '编辑合集' : '新增定制合集', stack(
                u.field('合集名称', name), u.field('描述', desc),
                u.field('域名（每行一条）', domains, 'example.org · full:example.org · keyword:example'),
                u.field('IP 或 CIDR（每行一条）', ips), error,
                u.impactLine('preset', {id: item.id}, {mode: m.mode, enable: str(u.saved('ss_basic_enable')), presetUsed: presetUsed})),
                [u.cancel(), btn(editorRunning ? '保存并生效' : '保存', submit, 'primary')]);
        }
        var selectedPreset = '';
        u.state.editPreset = function (id) { presetEditor(typeof id === 'string' && id ? id : (selectedPreset || undefined)); };

        function builtinCounts(p) {
            var mc = p.manifestCounts || {};
            return {site: mc.site != null ? mc.site : 0, ip: mc.ip != null ? mc.ip : 0};
        }
        function presetCardsNode(m) {
            var q = viewState.presetQuery.toLowerCase(), f = viewState.presetFilter, cards = [];
            if (f !== 'custom') {
                catalog.items.forEach(function (p) {
                    var hay = (p.id + ' ' + p.label + ' ' + (p.description || '') + ' ' + (p.aliases || []).join(' ')).toLowerCase();
                    if (q && hay.indexOf(q) < 0) return;
                    var uses = m.rules.filter(function (r) { return r.preset === p.id; });
                    var c = builtinCounts(p);
                    cards.push(el('div', {class: 'box uxp-preset-card' + (viewState.presetHighlight === p.id ? ' uxp-current hl' : ''),
                        'data-preset': p.id, tabindex: '-1'},
                        el('div', {class: 'row'}, el('strong', {}, p.label), u.tag('内置合集')),
                        el('div', {class: 'sub'}, '域名 ' + c.site + ' 条 · IP ' + c.ip + ' 条 · 引用 ' + uses.length + ' 次'),
                        p.examples && p.examples.length ? el('div', {class: 'sub uxp-preset-ex'}, '代表域名：' + p.examples.slice(0, 3).join('、')) : null,
                        el('div', {class: 'tools uxp-card-actions'},
                            uses.length ? btn('定位已引用规则', function () { locatePresetRule(p.id); }, 'sm ghost',
                                {'data-ux-field': 'locate_preset_' + p.id}) :
                                btn('添加规则', function () { openRuleEditor(null, {preset: p.id}); }, 'sm primary',
                                    {'data-ux-field': 'add_preset_' + p.id, disabled: m.rules.length >= 16}))));
                });
            }
            if (f !== 'builtin') {
                m.customPresets.forEach(function (cp) {
                    var n = S.normalizeCustomPreset(cp);
                    var hay = (n.id + ' ' + n.label + ' ' + (n.description || '')).toLowerCase();
                    if (q && hay.indexOf(q) < 0) return;
                    var uses = presetUses(m, cp.id);
                    cards.push(el('div', {class: 'box uxp-preset-card' + (viewState.presetHighlight === cp.id ? ' uxp-current hl' : ''),
                        'data-preset': cp.id, tabindex: '-1'},
                        el('div', {class: 'row'}, el('strong', {}, n.label), u.tag('定制合集')),
                        n.description ? el('div', {class: 'sub'}, n.description) : null,
                        el('div', {class: 'sub'}, '域名 ' + n.site_count + ' 条 · IP ' + n.ip_count + ' 条 · 引用 ' + uses.length + ' 次'),
                        el('div', {class: 'tools uxp-card-actions'},
                            btn('添加为分流规则', function () { openRuleEditor(null, {preset: cp.id}); }, 'sm primary',
                                {'data-ux-field': 'add_custom_' + cp.id, disabled: m.rules.length >= 16}),
                            btn('编辑合集', function () { presetEditor(cp.id); }, 'sm ghost',
                                {'data-ux-field': 'edit_custom_' + cp.id}),
                            uses.length ? el('span', {class: 'sub uxp-ref-note'}, '被 ' + uses.length + ' 条规则引用，暂不可删除') :
                                btn('删除', function () {
                                    savePreset(snapshot(true), {op: 'delete', id: cp.id}, null, {});
                                }, 'sm ghost', {'data-ux-field': 'delete_custom_' + cp.id}))));
                });
            }
            if (!cards.length) cards.push(el('div', {class: 'box sub'}, '没有匹配的合集。'));
            return el('div', {class: 'stack uxp-preset-cards'}, cards);
        }
        function locatePresetRule(presetId) {
            var m = snapshot(true), hit = first(m.rules, function (r) { return r.preset === presetId; });
            viewState.rulesTab = 'rules';
            menuFor = '';
            if (hit) {
                focused = hit.id;
                u.render();
                u.focus(focusKey(hit.id));
            } else u.render();
        }

        /* ---- Runtime sampling & runtime modal ---- */
        var observed = null, receivedAt = 0, reading = false, problem = '', serial = 0, refreshTimer, expiryTimer, probeTimer;
        var region = null, paint = null;
        function active() {
            return !doc.hidden && doc.visibilityState !== 'hidden' &&
                str(u.saved('ss_basic_enable')) === '1' &&
                u.route() === 'home' && region && doc.contains(region);
        }
        function probeLeft(entry) {
            var probes = entry.samples;
            if (!probes) return 0;
            var age = Math.max(0, Date.now() - entry.sampledAt * 1000, Date.now() - receivedAt);
            return ((probes.maxAge || 10) - (entry.sampledAt - probes.at)) * 1000 - age;
        }
        function sample() {
            if (!observed) return null;
            var localAge = Date.now() - receivedAt;
            var serverAge = Date.now() - observed.sampledAt * 1000;
            if (localAge >= 60000 || serverAge >= 60000 || serverAge < -15000) return null;
            if (observed.samples && probeLeft(observed) <= 0) delete observed.samples;
            return observed;
        }
        u.state.latestRuntime = sample;
        function redraw() {
            if (u.state.refreshDiagnosticRuntime) u.state.refreshDiagnosticRuntime();
            u.drawFooter();
            if (!region || !doc.contains(region)) return;
            region.textContent = '';
            region.appendChild(paint(sample()));
        }
        function clearTimers() {
            u.win.clearTimeout(refreshTimer);
            u.win.clearTimeout(expiryTimer);
            u.win.clearTimeout(probeTimer);
        }
        function armExpiry(entry) {
            u.win.clearTimeout(expiryTimer);
            u.win.clearTimeout(probeTimer);
            if (entry.samples) {
                probeTimer = u.win.setTimeout(function () {
                    if (observed !== entry) return;
                    delete entry.samples;
                    redraw();
                }, Math.max(0, probeLeft(entry)));
            }
            var clampedAge = Math.max(0, Date.now() - entry.sampledAt * 1000);
            var localLeft = Math.max(0, 60000 - (Date.now() - receivedAt));
            var left = Math.min(localLeft, Math.max(0, 60000 - clampedAge));
            expiryTimer = u.win.setTimeout(function () {
                if (observed !== entry) return;
                clearTimers();
                serial++;
                reading = false;
                observed = null;
                problem = '采样已过期';
                redraw();
            }, left);
            return left;
        }
        function loadRuntime(done) {
            var api = u.win.Fss4Transport, overview = u.win.Fss4Overview, seq = ++serial;
            u.win.clearTimeout(refreshTimer);
            problem = '';
            reading = true;
            function finishResult(result) {
                if (seq !== serial) return;
                reading = false;
                if (result && result.sampledAt) {
                    var now = Date.now(), serverAge = now - result.sampledAt * 1000;
                    if (serverAge < 60000 && serverAge >= -15000) {
                        clearTimers();
                        observed = result;
                        receivedAt = now;
                        armExpiry(result);
                        if (done) done(sample());
                        return;
                    }
                }
                problem = result ? '采样时间异常，请检查路由器时钟' : '未读到运行状态';
                if (done) done(sample());
            }
            if (!api || !api.observe || !overview || !overview.runtimeReadback) {
                finishResult(null);
                return;
            }
            try {
                api.observe('runtime-read', []).then(function (raw) {
                    if (seq !== serial) return;
                    var parsed;
                    try { parsed = overview.runtimeReadback(raw); } catch (_) { parsed = null; }
                    finishResult(parsed);
                }, function () { finishResult(null); });
            } catch (_) { finishResult(null); }
        }
        function readRuntime() {
            if (reading || !active()) return;
            redraw();
            loadRuntime(function () { redraw(); });
            if (sample() && sample().owner) refreshTimer = u.win.setTimeout(readRuntime, 30000);
        }
        function observeRoute() {
            u.win.clearTimeout(refreshTimer);
            serial++;
            reading = false;
            if (!active()) {
                clearTimers();
                return;
            }
            var fresh = sample();
            if (fresh) armExpiry(fresh);
            redraw();
            readRuntime();
        }
        u.state.observeRoute = observeRoute;
        doc.addEventListener('visibilitychange', observeRoute);

        function probes(s) {
            var a = s && s.samples, parts = [];
            if (a) [['china', '国内'], ['foreign4', '代理 IPv4'], ['foreign6', '代理 IPv6']].forEach(function (item) {
                var v = a[item[0]];
                if (v === 'ok' || v === 'failed') parts.push(item[1] + (v === 'ok' ? ' 正常' : ' 异常'));
            });
            return parts.join(' · ');
        }
        function stamp(s) { return new Date(s * 1000).toLocaleString(); }
        function size(bytes) {
            var units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'], i = 0;
            while (bytes >= 1024 && i < units.length - 1) { bytes /= 1024; i++; }
            return (i ? bytes.toFixed(1) : bytes) + ' ' + units[i];
        }
        function duration(seconds) {
            if (seconds < 60) return seconds + ' 秒';
            var h = Math.floor(seconds / 3600);
            return (h ? h + ' 小时 ' : '') + Math.floor(seconds / 60) % 60 + ' 分钟';
        }
        function openRuntimeModal() {
            var m = snapshot(true), enabled = str(u.saved('ss_basic_enable')) === '1';
            var rtBody = el('div', {class: 'uxp-runtime-body'}, paintRuntime(sample()));
            function paintRuntime(s) {
                var a = s && s.samples, metrics = s && s.metrics, traffic = s && s.traffic;
                var china = a && a.china === 'ok' ? '正常' : a && a.china === 'failed' ? '异常' : '未检测';
                var foreign = a && a.foreign4 === 'ok' ? '正常' : a && a.foreign4 === 'failed' ? '异常' : '未检测';
                var orderText = s && s.order === 'matched' ? '一致' : s && s.order === 'different' ? '不一致' : '待读取';
                return stack(
                    el('div', {class: 'grid uxp-rt-probes'},
                        el('div', {class: 'box'}, el('div', {class: 'sub'}, '国内连通'), el('strong', {class: 'uxp-rt-val'}, china)),
                        el('div', {class: 'box'}, el('div', {class: 'sub'}, '代理连通'), el('strong', {class: 'uxp-rt-val'}, foreign))),
                    box(line('服务', str(u.saved('ss_basic_enable')) === '1' ? (s && s.owner ? '运行中' : '运行状态待核对') : '服务已停用'),
                        line('使用方式', modeText(m)),
                        line(exitLabel(m), exitText(m)),
                        line('DNS 方案', dnsText()),
                        line('路由与出站顺序', s && s.order !== 'unknown' ? u.tag(orderText, s.order === 'matched' ? 'ok' : 'warn') : orderText),
                        metrics ? line('内存占用', size(metrics.rssKiB * 1024)) : null,
                        metrics ? line('运行时长', duration(metrics.uptime)) : null,
                        traffic ? line('流量合计 ↑ / ↓', size(traffic.upload) + ' / ' + size(traffic.download)) : null,
                        s && s.sampledAt ? line('最近检测', stamp(s.samples && s.samples.at || s.sampledAt)) : null),
                    enabled ? u.impactLine('restart', {}, {directRestart: true}) : null,
                    el('div', {class: 'tools uxp-rt-controls'},
                        btn('切换模式', function () { u.state.openMode({push: true, onSaved: function () { loadRuntime(function () { refreshRt(); }); } }); }, 'sm ghost'),
                        enabled ? btn('重启插件', function () { restartPlugin(); }, 'sm ghost', {title: '重启插件，网络会短暂中断'}) : null,
                        btn(enabled ? '停用插件' : '启用插件', function () {
                            u.state.openPower({cancelLabel: '取消', onSaved: function () { loadRuntime(function () { refreshRt(); }); }});
                        }, enabled ? 'sm ghost' : 'sm primary')));
            }
            function refreshRt() {
                if (!doc.contains(rtBody)) return;
                mountInto(rtBody, paintRuntime(sample()));
            }
            function restartPlugin() {
                var restartDetails = box(line('使用方式', modeText(snapshot(true))));
                dispatch({action: 'restart', params: {}, title: '重启插件', label: '重启插件', confirm: false,
                    impact: 'restart', details: restartDetails,
                    onSuccess: function () { loadRuntime(function () { refreshRt(); }); }});
            }
            openLayer(false, '运行状态', rtBody, [
                btn('刷新', function () { loadRuntime(function () { refreshRt(); }); }, 'link sm'),
                btn('关闭', u.close, 'primary')
            ]);
            if (!sample() || Date.now() - receivedAt > 15000) loadRuntime(function () { refreshRt(); });
        }
        u.state.openRuntimeModal = openRuntimeModal;

        /* ---- Pure path model helpers for diagnostics / nodes / tools ---- */
        function compiler(m, overrides, assetMaterials) {
            var inputs = overrides || (u.state.routeInputs ? u.state.routeInputs() : {});
            var sys = lookup(m, m.system), fb = m.fallback, six = m.global6.node;
            var options = {
                nodes: m.nodes, rules: m.rules, manifest: manifest, customPresets: m.customPresets,
                acl: inputs.acl, kv: Object.assign({ss_basic_shunt_ingress_mode: m.entry,
                    ss_basic_dns_hijack: u.saved('ss_basic_dns_hijack', '1')}, inputs.kv),
                edition: u.lite ? 'lite' : 'full', mode: m.mode, entry6: m.entry6, policy6: m.policy6,
                resolver: str(u.saved('ss_basic_dns_plan', '1')) === '2' ? 'smart' : 'china',
                nodeV4Only: u.saved('ss_basic_node_ipv4_only', '0') === '1',
                systemRef: sys ? {owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed',
                    uid: sys.uid, locator: sys.locator, identity: sys.identity, front: 'inherit', frontUid: null} : null,
                fallback: {binding: fb.id === 'DIRECT' ? 'direct' : fb.id === 'FOLLOW' ? 'follow' : 'fixed',
                    locator: Number(fb.id) || null, targetUid: fb.uid || null, identity: fb.identity,
                    front: fb.front.id === 'NONE' ? 'none' : fb.front.id ? 'fixed' : 'inherit',
                    frontId: fb.front.id, frontIdentity: fb.front.identity},
                global6: {mode: m.global6.mode, targetUid: six.uid || null, locator: Number(six.id) || null, identity: six.identity}
            };
            if (assetMaterials) options.assetMaterials = assetMaterials;
            return D.createDualstackManager(options);
        }
        u.state.pathModel = function (savedOnly) { return snapshot(!!savedOnly); };
        u.state.pathChanges = function (changes) {
            var m = snapshot(false), saved = snapshot(true);
            return {
                kept: line('保持不变', exitLabel(saved) + ' ' + exitText(saved)),
                branch: function (it) {
                    if (it.scope !== 'paths' || !/\.(ipv4|ipv6)$/.test(it.key)) return;
                    var old = findId(saved.rules, it.objectId), next = findId(m.rules, it.objectId);
                    if (!old || !next) return;
                    var other = /\.ipv4$/.test(it.key) ? 'ipv6' : 'ipv4';
                    if (changes.some(function (x) { return x.key === 'paths.rule.' + encodeURIComponent(it.objectId) + '.' + other; })) return;
                    var k = other === 'ipv6' ? 'v6' : 'v4', lbl = other === 'ipv6' ? 'IPv6' : 'IPv4';
                    var a = path(saved, old)[k], b = path(m, next)[k];
                    return a === b ? line(lbl + ' 保持', b) : line(lbl + ' 联动', a + ' → ' + b);
                },
                edit: function (it) {
                    if (!/^paths\.rule\./.test(it.key) || !findId(m.rules, it.objectId)) return false;
                    openRuleEditor(it.objectId);
                    return true;
                },
                linked: function () { return []; }
            };
        };
        u.state.pathSummary = function (savedOnly) {
            var m = snapshot(!!savedOnly);
            return m.rules.filter(function (r) { return r.enabled; }).map(function (r) { return path(m, r); });
        };
        u.state.pathCompiler = function (inputs, savedOnly, assetMaterials) { return compiler(snapshot(!!savedOnly), inputs, assetMaterials); };
        u.state.canEnable = function () { return canEnable(snapshot(true)); };
        u.state.references = function (id, model) {
            var m = model || snapshot(false), names = [];
            function check(reference, text) {
                var node = lookup(m, reference);
                if (node && node.id === str(id)) names.push(text);
            }
            check(m.savedSystem, m.mode === '7' ? '单节点模式（保留）' : '当前节点');
            check(splitTarget(m), m.mode === '7' ? '未命中出口' : '未命中出口（保留）');
            check(m.fallback.front, '未命中前置');
            check(m.global6.node, '全局 IPv6');
            m.rules.forEach(function (r) {
                ['target_node', 'dialer_node', 'ipv6_node', 'ipv6_dialer_node'].forEach(function (part, i) {
                    check(readRef(r, part), title(m, r) + [' IPv4', ' IPv4 前置', ' IPv6', ' IPv6 前置'][i]);
                });
            });
            return names;
        };

        /* ---- Canonical pages: home & rules ---- */
        function home() {
            menuFor = '';
            var homeField = str(u.params().field || '');
            if (homeField) {
                delete u.params().field;
                u.win.setTimeout(function () {
                    if (u.route() !== 'home') return;
                    if (/node|exit/i.test(homeField)) u.state.openExit();
                    else if (/mode|ingress/i.test(homeField)) u.state.openMode();
                    else u.focus(homeField);
                }, 0);
            }
            var saved = snapshot(true);
            if (!saved.nodes.length) {
                return stack(
                    u.top('网络概览', '', null),
                    box(stack(el('h3', {class: 'uxp-empty-title'}, '从添加节点开始'),
                        el('div', {class: 'sub'}, '还没有可用节点。添加一个节点或订阅后，即可在这里选择使用方式与分流规则。'),
                        tools(
                            btn('手动添加节点', function () {
                                if (u.state.openNodeEditor) u.state.openNodeEditor(null); else u.go('nodes');
                            }, 'primary'),
                            btn('粘贴分享链接导入', function () {
                                if (u.state.openImportHub) u.state.openImportHub('uri'); else u.go('subscriptions');
                            }, 'ghost'),
                            btn('添加订阅', function () { u.go('subscriptions'); }, 'ghost')))));
            }
            var multi = saved.mode === '7';
            function statusText() {
                var on = str(u.saved('ss_basic_enable')) === '1';
                return (on ? '服务正常' : '服务已停用') + ' · ' + modeText(saved) + ' · ' + dnsText();
            }
            var regionView = function () { return el('span', {class: 'uxp-home-status'}, statusText()); };
            region = el('div', {class: 'uxp-home-status-region', 'aria-live': 'polite'}, regionView());
            paint = regionView;
            var count = saved.rules.filter(function (r) { return r.enabled; }).length;
            var m = saved;
            return stack(
                u.top('网络概览', region, null),
                saved.error ? u.note(saved.error, 'warn') : null,
                el('div', {class: 'grid uxp-home-heroes'},
                    box(el('h3', {class: 'uxp-card-h'}, '使用方式'),
                        el('div', {class: 'uxp-hero-value'}, modeText(saved)),
                        el('div', {class: 'row uxp-hero-foot'},
                            el('span', {class: 'sub'}, multi ? label(ingress, saved.entry) + '，命中规则单独指定' : '全部流量走当前节点，规则保存备用'),
                            btn('切换模式', function () { u.state.openMode(); }, 'sm ghost', {'data-ux-field': 'home_change_mode'}))),
                    box(el('h3', {class: 'uxp-card-h'}, exitLabel(saved)),
                        el('div', {class: 'uxp-hero-value'}, exitText(saved)),
                        el('div', {class: 'row uxp-hero-foot'},
                            el('span', {class: 'sub'}, '没有命中规则的流量走这里'),
                            btn('更换', function () { u.state.openExit(); }, 'sm ghost', {'data-ux-field': 'home_change_exit'})))),
                aclHomeBox(),
                el('div', {class: 'row uxp-section-head'},
                    tools(h3('服务路径'), u.tag(count + ' 条有效', 'ok')),
                    tools(btn('路径图', function () { openPathMap(); }, 'sm ghost', {'data-ux-field': 'open_path_map'}),
                        u.link('管理规则', 'rules'))),
                m.rules.length ? el('div', {class: 'stack uxp-rule-list'}, m.rules.map(function (r, i) { return ruleRow(m, r, i, false); })) :
                    box(el('div', {class: 'sub'}, '暂无分流规则。进入分流的流量将走未命中出口。')),
                multi ? null : el('div', {class: 'sub'}, '当前不是按规则分流模式，规则保存备用。'));
        }

        var lastRulesParams = null;
        function rules() {
            var m = snapshot(true), p = u.params(), multi = m.mode === '7';
            if (p !== lastRulesParams) {
                lastRulesParams = p;
                if (p.tab === undefined) viewState.rulesTab = 'rules';
            }
            if (p.tab !== undefined) {
                viewState.rulesTab = p.tab === 'presets' ? 'presets' : 'rules';
                delete p.tab;
            }
            if (p.kind === 'custom' || p.kind === 'builtin') {
                if (p.kind === 'custom') viewState.presetFilter = 'custom';
                delete p.kind;
            }
            if (p.q !== undefined) {
                if (viewState.rulesTab === 'presets') viewState.presetQuery = str(p.q);
                delete p.q;
            }
            if (p.focus) {
                var fid = str(p.focus);
                if (fid.indexOf('ux-path-') === 0) { try { fid = decodeURIComponent(fid.slice(8)); } catch (ignoreUri) { fid = ''; } }
                if (findId(m.rules, fid)) focused = fid;
                delete p.focus;
            }
            var focusPreset = '';
            if (p.preset) {
                var pid = str(p.preset);
                delete p.preset;
                if (viewState.rulesTab === 'presets') {
                    viewState.presetFilter = 'all';
                    viewState.presetQuery = '';
                    viewState.presetHighlight = pid;
                    focusPreset = pid;
                } else {
                    var hitRule = first(m.rules, function (x) { return x.preset === pid; });
                    if (hitRule) focused = hitRule.id;
                }
            }
            if (focusPreset) {
                u.win.setTimeout(function () {
                    var list = doc.querySelectorAll('[data-preset]');
                    for (var i = 0; i < list.length; i++) {
                        if (list[i].getAttribute('data-preset') === focusPreset && u.route() === 'rules') {
                            u.focus(list[i]);
                            break;
                        }
                    }
                }, 0);
            } else if (focused && u.route() === 'rules') {
                u.win.setTimeout(function () { if (u.route() === 'rules') u.focus(focusKey(focused)); }, 0);
            }
            var tab = viewState.rulesTab;
            var warnBar = (multi && str(u.saved('ss_basic_enable')) === '1' && !m.unified) ?
                el('div', {class: 'note warn uxp-default-warn'},
                    el('div', {class: 'row'},
                        el('span', {}, '请先确认默认出口后再修改规则'),
                        btn('确认默认出口', function () { u.state.openExit(); }, 'sm primary'))) : null;
            var content;
            if (tab === 'presets') {
                var segBtns = [['all', '全部'], ['builtin', '内置合集'], ['custom', '定制合集']].map(function (pair) {
                    return btn(pair[1], function () {
                        viewState.presetFilter = pair[0];
                        u.render();
                    }, viewState.presetFilter === pair[0] ? 'on uxp-seg-on' : 'uxp-seg-btn');
                });
                var listBox = el('div', {class: 'uxp-preset-list-box'}, presetCardsNode(m));
                var search = u.input(viewState.presetQuery, null, Object.assign(fieldId('preset_search'), {
                    placeholder: '搜索合集名称或用途', class: 'uxp-preset-search',
                    oninput: function (ev) {
                        viewState.presetQuery = ev.target.value || '';
                        mountInto(listBox, presetCardsNode(snapshot(true)));
                    }
                }));
                var cap = S.verifyCustomPresetsQuota(m.customPresets);
                content = stack(
                    box(el('div', {class: 'row uxp-filter-bar'},
                        el('div', {class: 'seg uxp-seg', role: 'group'}, segBtns),
                        search)),
                    el('div', {class: 'row uxp-cap-row'},
                        el('span', {class: 'sub'}, m.customPresets.length + ' / 24 组' + (cap.warn ? ' · 接近容量上限' : '')),
                        btn('+ 新增定制合集', function () { presetEditor(); }, 'sm ghost',
                            {'data-ux-field': 'open_shunt_custom_presets_manager', disabled: m.customPresets.length >= 24})),
                    listBox);
            } else {
                content = stack(
                    warnBar,
                    multi ? null : el('div', {class: 'note uxp-nonshunt-note'},
                        el('div', {class: 'row'}, el('span', {}, '当前为单节点模式，规则保存备用'),
                            btn('切换模式', function () { u.state.openMode(); }, 'link sm'))),
                    m.rules.length ? el('div', {class: 'stack uxp-rule-list'}, m.rules.map(function (r, i) { return ruleRow(m, r, i, true); })) :
                        box(el('div', {class: 'sub'}, '暂无分流规则，进入分流的流量走未命中出口。点右上角「新增规则」添加。')),
                    multi ? overlaps(m, m.rules) : null,
                    multi && guard(m, m.rules) ? u.note('未命中直连至少需要一条启用的代理规则，请更换默认出口。', 'warn') : null,
                    el('div', {class: 'sub uxp-lists-link'}, '优先直连与强制代理：', u.link('前往黑白名单', 'lists')));
            }
            return stack(
                u.top('分流规则', '', btn('新增规则', function () { openRuleEditor(null); }, 'primary', fieldId('open_new_shunt_rule_editor'))),
                box(el('div', {class: 'row uxp-summary-bar'},
                    el('span', {class: 'uxp-summary-text'}, '当前模式：' + modeText(m) + ' · 未命中出口：' + exitText(m)),
                    tools(btn('切换模式', function () { u.state.openMode(); }, 'link sm'),
                        btn('更换默认出口', function () { u.state.openExit(); }, 'link sm')))),
                multi && tab === 'rules' ? u.impactLine('rule', {}, {mode: m.mode, enable: str(u.saved('ss_basic_enable'))}) : null,
                el('div', {class: 'seg uxp-seg uxp-rules-tabs', role: 'tablist'},
                    btn('分流规则', function () { viewState.rulesTab = 'rules'; menuFor = ''; u.render(); },
                        tab === 'rules' ? 'on uxp-seg-on' : 'uxp-seg-btn', {'aria-selected': tab === 'rules' ? 'true' : 'false', role: 'tab'}),
                    btn('合集库（内置 + 定制）', function () { viewState.rulesTab = 'presets'; menuFor = ''; u.render(); },
                        tab === 'presets' ? 'on uxp-seg-on' : 'uxp-seg-btn', {'aria-selected': tab === 'presets' ? 'true' : 'false', role: 'tab'})),
                content);
        }

        u.page('home', home);
        u.page('rules', rules);
    });
})();
