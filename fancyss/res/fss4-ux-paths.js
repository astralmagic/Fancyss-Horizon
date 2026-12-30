/* UX-E · one projection for the seven service-path pages. Never serialize a
 * rule collection into the DNS transaction, nor use node numbers as identity. */
(function () {
    'use strict';
    window.Fss4UX.register(function (u) {
        var S = u.win.Fss4ShuntRules, D = u.win.Fss4Dualstack;
        var el = u.el, btn = u.btn, row = u.row, box = u.box, line = u.line, stack = u.stack;
        var modes = [['2', '大陆白名单'], ['5', '全局代理'], ['3', '游戏模式'], ['1', 'GFW 黑名单']];
        var ingress = [['2', '大陆白名单'], ['5', '全量引流']];
        var allModes = [['7', '按规则分流']].concat(modes);
        var globalModes = [['follow', '跟随系统或规则'], ['node', '指定出口节点'], ['reject', '拒绝并回退 IPv4'], ['direct', '直连']];
        var priorities = [['override', '统一继承'], ['fallback', '仅兜底']];
        var frontOpts = [['', '继承节点设置'], ['NONE', '禁用前置']];
        var manifest = Array.isArray(u.win.SHUNT_PRESET_MANIFEST) ? u.win.SHUNT_PRESET_MANIFEST : [];
        var catalog = S.normalizeBuiltInManifest(manifest);
        var sequence = 0, focused = '', inspected = null, sampleSeq = 0;
        var pins = Object.create(null);
        var orderKey = 'paths.order', addKey = 'paths.add.', presetKey = 'paths.custom.';
        var branch4 = ['action', 'target_node_id', 'target_node_uid', 'target_node_identity',
            'dialer_node_id', 'dialer_node_uid', 'dialer_node_identity', 'front4Mode', '_hiddenIpv4Node'];
        var branch6 = ['ipv6_mode', 'ipv6_node_id', 'ipv6_node_uid', 'ipv6_node_identity',
            'ipv6_dialer_node_id', 'ipv6_dialer_node_uid', 'ipv6_dialer_node_identity', 'front6Mode'];
        var parts = {ipv4: branch4, ipv6: branch6, preset: ['source', 'preset', 'custom_b64'], enabled: ['enabled']};
        var partLabels = {ipv4: 'IPv4', ipv6: 'IPv6', preset: '规则合集', enabled: '状态'};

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
        function unique(prefix) { return prefix + Date.now().toString(36) + '_' + (++sequence); }
        function focusKey(id) { return 'ux-path-' + encodeURIComponent(id); }
        function fieldId(k) { return {'data-ux-field': k, id: 'ux-' + k}; }
        function tools() { return el('div', {class: 'tools'}, Array.prototype.slice.call(arguments)); }
        function sub(text) { return el('span', {class: 'sub'}, text); }
        function h3() { return el('h3', {class: 'uxp-title'}, Array.prototype.slice.call(arguments)); }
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
        function rowKey(id) { return 'paths.rule.' + encodeURIComponent(id) + '.'; }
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
            // Legacy rows may have only a locator. Bind once per session. A
            // later replacement of that locator must not silently inherit it.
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
                // Old rows without IDs are tied to their snapshot, never to the
                // currently displayed row position. Duplicate IDs are not editable.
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
            var result = [];
            m.savedRules.forEach(function (r) {
                var k = rowKey(r.id);
                if (u.get(k + 'remove', false)) return;
                var merged = copy(r);
                Object.keys(parts).forEach(function (p) {
                    var diff = u.get(k + p, null);
                    if (!diff) return;
                    parts[p].forEach(function (f) {
                        if (own(diff, f)) merged[f] = diff[f];
                        else delete merged[f];
                    });
                });
                result.push(merged);
            });
            u.items().forEach(function (item) {
                if (item.key.indexOf(addKey) === 0 && item.value) {
                    var pos = item.value.before, at = result.map(function (r) { return r.id; }).indexOf(pos);
                    result.splice(at === -1 ? result.length : at, 0, item.value.rule);
                }
            });
            m.initialOrder = result.map(function (r) { return r.id; });
            var order = u.get(orderKey, null);
            if (!order) return result;
            var list = order.map(function (id) { return findId(result, id); }).filter(Boolean);
            return result.map(function (r) { return order.indexOf(r.id) >= 0 ? list.shift() : r; });
        }
        function snapshot(savedOnly) {
            var m = {error: '', savedOnly: !!savedOnly};
            var db = u.db(), fss = u.fss(), get = savedOnly ? u.saved : u.get;
            m.mode = str(get('ss_basic_mode', u.saved('ss_basic_mode', '7')));
            m.entry = str(get('ss_basic_shunt_ingress_mode', u.saved('ss_basic_shunt_ingress_mode', '2')));
            m.entry6 = str(get('ss_basic_proxy_ipv6', u.saved('ss_basic_proxy_ipv6', '0'))) === '1';
            m.policy6 = str(get('ss_basic_proxy_ipv6_priority', u.saved('ss_basic_proxy_ipv6_priority', 'fallback')));
            m.global6 = {mode: str(get('ss_basic_proxy_ipv6_outbound', u.saved('ss_basic_proxy_ipv6_outbound', 'follow')))};
            m.nodes = (u.state.nodes ? u.state.nodes(!!savedOnly) : []).map(function (n) {
                var node = D.normalizeNode(Object.assign({}, n, {dialerRaw: n.dialerId, dialerIdent: n.dialerIdentity,
                    state: n.blocked ? 'invalid' : 'ready'}));
                node.id = str(n.id);
                node.shunt = n.shunt; node.front = n.front; node.blocked = n.blocked; node.temporary = !!n.temporary;
                return node;
            });
            var schema2 = str(fss.fss_data_schema || db.fss_data_schema) === '2';
            var sys = ref(schema2 ? fss.fss_node_current || db.fss_node_current : db.ssconf_basic_node, '',
                fss.fss_node_current_identity || db.fss_node_current_identity || db.fss_current_node_identity);
            var fallback = savedRef(m, ref(db.ss_basic_shunt_default_node || 'FOLLOW', '', db.ss_basic_shunt_default_node_identity));
            fallback.front = savedRef(m, ref(db.ss_basic_shunt_default_dialer_node, '', db.ss_basic_shunt_default_dialer_node_identity));
            m.savedSystem = savedRef(m, sys);
            m.system = savedOnly ? m.savedSystem : u.get('paths.system', m.savedSystem);
            m.savedFallback = fallback;
            m.fallback = savedOnly ? fallback : u.get('paths.fallback', fallback);
            var saved6 = savedRef(m, ref(db.ss_basic_proxy_ipv6_node || '', '', db.ss_basic_proxy_ipv6_node_identity));
            m.global6.node = savedOnly ? saved6 : bind(m, u.get('paths.global6', saved6));
            m.savedPresets = dataArray('ss_basic_shunt_custom_presets', m).map(function (x, i) { return S.serializeCustomPreset(S.normalizeCustomPreset(x, i + 1)); });
            m.customPresets = m.savedPresets.map(function (x) { return savedOnly ? x : u.get(presetKey + x.id, x); }).filter(Boolean);
            if (!savedOnly) u.items().forEach(function (item) {
                if (item.key.indexOf(presetKey) === 0 && item.value && !findId(m.savedPresets, item.value.id)) m.customPresets.push(item.value);
            });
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
            if (target.id === 'FOLLOW') target = m.system;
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
        function path(m, r) {
            var four = chain(m, readRef(r, 'target_node'), readRef(r, 'dialer_node'), '4');
            var six, source;
            if (r.ipv6_mode === 'node') {
                six = chain(m, readRef(r, 'ipv6_node'), readRef(r, 'ipv6_dialer_node'), '6'); source = '规则指定';
            } else if (r.ipv6_mode === 'reject' || r.ipv6_mode === 'direct') {
                six = {text: r.ipv6_mode === 'reject' ? '拒绝' : '直连'}; source = '规则指定';
            } else if (m.policy6 === 'override' && r.action === 'proxy' && m.global6.mode !== 'follow') {
                six = globalPath(m); source = '统一继承';
            } else {
                six = m.entry6 ? chain(m, readRef(r, 'target_node'), readRef(r, 'dialer_node'), '6') : four;
                source = '继承 IPv4';
            }
            return {id: r.id, name: title(m, r), v4: four.text, v6: m.entry6 ? six.text : '未启用',
                source: source, configured6: six.text, valid: matches(m, r) && !four.error && !six.error,
                error: four.error ? 'IPv4 · ' + four.error : six.error ? 'IPv6 · ' + six.error : ''};
        }
        function globalPath(m) {
            if (m.global6.mode === 'node') return chain(m, m.global6.node, null, '6');
            if (m.global6.mode === 'direct') return {text: '直连'};
            if (m.global6.mode === 'reject') return {text: '拒绝并回退 IPv4'};
            return {text: fallbackText(m, m.fallback)};
        }
        function fallbackText(m, fb) {
            return (fb.id === 'FOLLOW' ? '跟随 · ' : '') + chain(m, fb, fb.front, '4').text;
        }
        function effective(m, rules) {
            return rules.filter(function (r) { return r.enabled && path(m, r).valid; }).length;
        }
        function quota(m, rules) { return D.computeDualstackQuota(rules, m.nodes, {entry6: m.entry6}); }
        function guard(m, rules) { return m.fallback.id === 'DIRECT' && !effective(m, rules); }
        function protection() {
            u.modal('至少保留一条有效规则', u.note('未命中出口为直连。停用或删除最后一条有效规则会让所有剩余流量直连。请先调整兜底。', 'warn'),
                [btn('保留规则', u.close), btn('修改兜底', function () { fallbackEditor(snapshot()); }, 'primary')]);
        }
        function overlaps(m, rules) {
            var result = S.analyzeOverlaps(rules, {manifestById: catalog.byId, customById: m.customById, nodes: m.nodes,
                entry6: m.entry6, policy6: m.policy6, global6: m.global6});
            return result.items.filter(function (x) { return x.active; }).map(function (x) {
                return u.note(x.earlier.label + ' 在 ' + x.later.label + ' 前面，可能优先匹配相同目标。' +
                    (x.estimatedFromManifest ? '根据合集清单推断。' : '') + '可手动调整顺序。', 'warn');
            });
        }


        // Local edits own their controls. Committing a branch replaces one
        // logical intent. Changing it back to the saved state drops that intent.
        function stage(key, value, base, name, describe, page, id) {
            u.set(key, value, {base: base, label: name, page: page || 'rules', objectId: id || key,
                describe: describe, scope: 'paths'});
        }
        function partDescription(m, p, v) {
            if (p === 'enabled') return v.enabled ? '启用' : '停用';
            if (p === 'preset') return title(m, v);
            if (p === 'ipv4') return chain(m, readRef(v, 'target_node'), readRef(v, 'dialer_node'), '4').text;
            if (v.ipv6_mode === 'node') return chain(m, readRef(v, 'ipv6_node'), readRef(v, 'ipv6_dialer_node'), '6').text;
            return v.ipv6_mode === 'reject' ? '拒绝' : v.ipv6_mode === 'direct' ? '直连' : '继承';
        }
        function stageRow(m, r, before) {
            var base = findId(m.savedRules, r.id), name = title(m, r);
            if (!base) {
                var curr = u.get(addKey + r.id, null);
                stage(addKey + r.id, {rule: r, before: curr ? curr.before : before || ''}, null,
                    '新增 ' + name, function (value) { return value ? name + ' · ' + path(m, value.rule).v4 : '未添加'; }, 'rules', r.id);
                return;
            }
            Object.keys(parts).forEach(function (p) {
                var value = pick(r, parts[p]), old = pick(base, parts[p]), key = rowKey(r.id) + p;
                if (!same(value, old) || u.get(key, null)) {
                    stage(key, value, old, name + ' · ' + partLabels[p], function (v) {
                        return partDescription(snapshot(), p, v);
                    }, 'rules', r.id);
                }
            });
        }
        function showRow(id) {
            focused = id;
            u.close();
            if (u.route() === 'rules') u.render();
            else u.go('rules');
            u.focus(focusKey(id));
        }
        function moveRule(m, from, to) {
            if (from === to || to < 0 || to >= m.rules.length || from < 0 || from >= m.rules.length) return;
            var ids = m.rules.map(function (r) { return r.id; });
            ids.splice(to, 0, ids.splice(from, 1)[0]);
            stage(orderKey, ids, m.initialOrder, '规则顺序', function (value) {
                return value.map(function (id) {
                    var r = findId(m.rules, id);
                    return r ? title(m, r) : '已移除规则';
                }).join(' → ');
            });
            showRow(ids[to]);
        }
        function enableRow(m, r) {
            var updated = copy(r);
            updated.enabled = !updated.enabled;
            var next = m.rules.map(function (x) { return x.id === r.id ? updated : x; });
            if (guard(m, next)) return protection();
            if (updated.enabled && !path(m, updated).valid) return u.toast('请先编辑规则，修复合集或节点引用。');
            if (!quota(m, next).ok) return u.toast('启用后超过 8 个去重目标，请先调整出口。');
            stageRow(m, updated);
            showRow(r.id);
        }
        function removeRow(m, r, i) {
            var remaining = m.rules.filter(function (x) { return x.id !== r.id; });
            if (guard(m, remaining)) return protection();
            u.modal('删除 ' + title(m, r) + '？', stack(u.note('命中此项的流量会继续匹配后续规则或未命中出口。仅修改草稿。', 'warn'),
                line('未命中出口', fallbackText(m, m.fallback)), line('保留', '合集和节点')),
                [u.cancel(), btn('删除规则', function () {
                    if (findId(m.savedRules, r.id)) {
                        Object.keys(parts).forEach(function (p) { u.revert(rowKey(r.id) + p); });
                        stage(rowKey(r.id) + 'remove', true, false, '删除 ' + title(m, r),
                            function (v) { return v ? '删除' : '保留'; }, 'rules', r.id);
                    } else u.revert(addKey + r.id);
                    if (remaining.length < 2) u.revert(orderKey);
                    if (remaining.length) showRow(remaining[Math.min(i, remaining.length - 1)].id);
                    else { u.close(); u.render(); u.focus('ux-open_new_shunt_rule_editor'); }
                }, 'danger')]);
        }
        function nodeOptions(m, role) {
            return m.nodes.filter(function (n) { return !n.blocked && (role === 'single' || (role === 'front' ? n.front : n.shunt)); })
                .map(function (n) { return [n.id, n.name]; });
        }
        function select(opts, val, onselect, id) {
            var options = opts.slice();
            if (!first(opts, function (x) { return x[0] === val; })) options.unshift([val, val ? '原引用待确认' : '请选择']);
            return u.select(options, val, onselect, fieldId(id));
        }
        function choose(m, id) { return bind(m, ref(id)); }
        function chooseFront(r, m, v, six) {
            writeRef(r, six ? 'ipv6_dialer_node' : 'dialer_node', choose(m, v));
            r[six ? 'front6Mode' : 'front4Mode'] = v === 'NONE' ? 'none' : v ? 'fixed' : 'inherit';
        }
        function chooseTarget(r, m, v, six) {
            if (six) {
                r.ipv6_mode = v === 'INHERIT' ? 'inherit' : v === 'REJECT' ? 'reject' : 'node';
                if (r.ipv6_mode === 'node') writeRef(r, 'ipv6_node', choose(m, v));
            } else {
                if (r.action === 'proxy' && (v === 'DIRECT' || v === 'REJECT')) r._hiddenIpv4Node = readRef(r, 'target_node');
                r.action = v === 'DIRECT' ? 'direct' : v === 'REJECT' ? 'reject' : 'proxy';
                if (r.action === 'proxy') delete r._hiddenIpv4Node;
                writeRef(r, 'target_node', choose(m, v));
            }
        }
        function ruleEditor(id, choice) {
            var m = snapshot(), existing = id && findId(m.rules, id), spec = choice || {};
            if (m.error) return u.toast(m.error);
            if (m.mode !== '7' || (id && !existing)) return u.modal('检查待应用变更',
                u.note('此规则已从草稿移除，或分流已暂停。已保存路径保持不变。'),
                [u.cancel(), btn('查看差异', function () { u.close(); u.review(); }, 'primary')]);
            if (!existing && m.rules.length >= 16) return u.toast('含停用项最多 16 条，请先移除不用的规则。');
            var sources = m.sources.filter(function (source) {
                return !m.rules.some(function (x) { return x.id !== id && x.preset === source.id; });
            }).map(function (p) { return [p.id, p.label]; });
            var r = existing ? copy(existing) : D.normalizeRule({id: unique('rule_'), preset: spec.preset || '', enabled: true});
            if (existing && !r.preset && r.custom_b64) sources.unshift(['', '原内联规则']);
            var before = '';
            function recommend() {
                var p = preset(m, r);
                if (!p || spec.node) return;
                chooseTarget(r, m, p.policy === 'direct' ? 'DIRECT' : p.policy === 'reject' ? 'REJECT' : '', false);
            }
            if (!existing) recommend();
            if (spec.node) chooseTarget(r, m, spec.node, spec.family === '6');

            function draw(focus) {
                var next = existing ? m.rules.map(function (x) { return x.id === r.id ? r : x; }) : m.rules.slice();
                if (!existing) {
                    var at = before ? m.rules.map(function (x) { return x.id; }).indexOf(before) : next.length;
                    next.splice(at, 0, r);
                }
                var paths = path(m, r), limits = quota(m, next), targetOpts = nodeOptions(m, 'target');
                var fronts = frontOpts.concat(nodeOptions(m, 'front'));
                function target(six) {
                    var key = six ? 'shunt_rule_ipv6_node' : 'shunt_rule_target';
                    var opts = six ? [['INHERIT', '继承'], ['REJECT', '拒绝']] : [['DIRECT', '直连'], ['REJECT', '拒绝']];
                    var value = six ? (r.ipv6_mode === 'node' ? r.ipv6_node_id : r.ipv6_mode.toUpperCase()) : r.target_node_id;
                    return u.field((six ? 'IPv6' : 'IPv4') + ' 出口', select(opts.concat(targetOpts), value, function (v) {
                        chooseTarget(r, m, v, six); draw(key);
                    }, key));
                }
                function front(six) {
                    if (six ? r.ipv6_mode !== 'node' : r.action !== 'proxy') return null;
                    var key = six ? 'shunt_rule_ipv6_dialer' : 'shunt_rule_dialer';
                    return u.field((six ? 'IPv6' : 'IPv4') + ' 前置',
                        select(fronts, six ? r.ipv6_dialer_node_id : r.dialer_node_id, function (v) {
                            chooseFront(r, m, v, six); draw(key);
                        }, key));
                }
                var error = !preset(m, r) && !r.custom_b64 ? '请选择可用的服务合集。' :
                    !matches(m, r) ? '该合集无有效匹配内容，先检查合集。' :
                    !limits.ok ? '启用规则的双栈出口合计最多 8 个不同节点。' : paths.error;
                var body = stack(
                    u.field(existing ? '规则合集' : '服务合集', select(sources, r.preset, function (v) {
                        r.preset = v; r.source = 'builtin'; r.custom_b64 = '';
                        if (!existing) recommend();
                        draw('shunt_rule_source');
                    }, 'shunt_rule_source')),
                    row(u.toggle('启用此规则', r.enabled, function (v) { r.enabled = v; draw('rule-enabled'); }, fieldId('rule-enabled')),
                        existing ? null : u.field('插入位置', select([['', '添加到末尾']].concat(m.rules.map(function (x) {
                            return [x.id, '在 ' + title(m, x) + ' 前'];
                        })), before, function (v) { before = v; draw('rule-position'); }, 'rule-position'))),
                    u.grid(target(false), front(false)), u.grid(target(true), front(true)),
                    h3('路径预览'), box(line('IPv4', paths.v4), line('IPv6', paths.configured6 + ' · ' + paths.source + (!m.entry6 ? ' · 当前未启用' : ''))),
                    u.note('系统代理 ' + nodeName(m, m.system) + ' 和未命中出口 ' + fallbackText(m, m.fallback) + ' 保持不变。'),
                    error ? u.note(error, 'warn') : null, overlaps(m, next));
                body.classList.add('uxp-editor');
                u.modal(existing ? '编辑 ' + title(m, existing) : '新增规则', body,
                    [u.cancel(), btn('加入草稿', function () {
                        if (error) return;
                        if (guard(m, next)) return protection();
                        var fresh = snapshot();
                        if (!same(fresh.rules, m.rules) || !same(fresh.nodes, m.nodes) || !same(fresh.customPresets, m.customPresets)) {
                            return u.toast('规则或节点来源已经更新，请重新打开后核对。');
                        }
                        stageRow(m, r, before);
                        showRow(r.id);
                        u.toast('已核对草稿 · 尚未改变流量');
                    }, 'primary', {disabled: !!error})], spec.cancel);
                if (focus) u.focus('ux-' + focus);
            }
            draw();
        }

        function systemEditor(m, node, single, cancel) {
            var singleMode = single || m.mode !== '7';
            var current = node ? choose(m, node) : m.system;
            var opts = nodeOptions(m, singleMode ? 'single' : 'target');
            var strategy = m.mode === '7' ? '2' : m.mode;
            function draw() {
                var valid = lookup(m, current), error = !valid || (!singleMode && !valid.shunt);
                u.modal(single ? '切换到单节点' : '选择系统代理', stack(
                    u.field('用于系统检测、代理下载和部分 DNS 中继', select(opts, current.id, function (v) {
                        current = choose(m, v); draw(); u.focus('ux-ssconf_basic_node');
                    }, 'ssconf_basic_node')),
                    single ? u.field('单节点策略', select(modes, strategy, function (v) { strategy = v; }, 'ss_basic_mode')) : null,
                    u.note(singleMode ? '单节点出口会随之改变。保留分流规则和前置。' :
                        m.fallback.id === 'FOLLOW' ? '未命中出口明确跟随系统，会一同变化。' : '未命中出口独立配置，保持不变。'),
                    error ? u.note('请选择兼容节点并确认其身份。', 'warn') :
                        valid.temporary ? u.note('节点身份仅本次会话可核对。保存前需要确认来源和身份。', 'warn') : null),
                [u.cancel(), btn('加入草稿', function () {
                    if (error) return;
                    if (single) setMode(strategy);
                    stage('paths.system', current, m.savedSystem, '系统代理', function (v) { return nodeName(snapshot(), v); });
                    u.close(); u.render();
                }, 'primary', {disabled: !!error})], cancel);
            }
            draw();
        }
        function fallbackEditor(m, node, cancel) {
            var fb = copy(m.fallback);
            if (node) fb = Object.assign(choose(m, node), {front: fb.front});
            function draw(focus) {
                var opts = [['FOLLOW', '跟随系统代理'], ['DIRECT', '直连']].concat(nodeOptions(m, 'target'));
                var error = fb.id === 'DIRECT' ? (!effective(m, m.rules) && '未命中直连需要至少一条有效规则。') :
                    chain(m, fb, fb.front, '4').error;
                u.modal('未命中出口', stack(
                    u.field('已进入分流且没有命中规则的流量', select(opts, fb.id, function (v) {
                        fb = Object.assign(choose(m, v), {front: fb.front}); draw('shunt_default_target');
                    }, 'shunt_default_target')),
                    fb.id === 'DIRECT' ? null : u.field('前置代理', select(frontOpts.concat(nodeOptions(m, 'front')), fb.front.id,
                        function (v) { fb.front = choose(m, v); draw('shunt_default_dialer'); }, 'shunt_default_dialer')),
                    box(line('变更前', fallbackText(m, m.fallback)), line('变更后', fallbackText(m, fb))),
                    u.note('系统代理仍为 ' + nodeName(m, m.system) + '。固定到相同节点也不会跟随系统变更。'),
                    error ? u.note(error, 'warn') : null),
                [u.cancel(), btn('加入草稿', function () {
                    if (error) return;
                    stage('paths.fallback', fb, m.savedFallback, '未命中出口', function (v) { return fallbackText(snapshot(), v); });
                    u.close(); u.render();
                }, 'primary', {disabled: !!error})], cancel);
                if (focus) u.focus('ux-' + focus);
            }
            draw();
        }
        function setMode(mode) {
            stage('ss_basic_mode', mode, str(u.saved('ss_basic_mode', '7')), '使用方式', function (v) { return label(allModes, v); });
        }
        function modeEditor(m) {
            var mode = m.mode, entry = m.entry;
            function draw() {
                u.modal('选择使用方式', stack(
                    u.field('使用方式', select(allModes, mode, function (v) { mode = v; draw(); u.focus('ux-ss_basic_mode'); }, 'ss_basic_mode')),
                    mode === '7' ? u.field('分流入口', select(ingress, entry, function (v) { entry = v; }, 'ss_basic_shunt_ingress_mode')) : null,
                    u.note('切换只改变使用方式。保留分流顺序、前置、停用项和 IPv6 设置。全量引流会影响更多设备流量。')),
                [u.cancel(), btn('加入草稿', function () {
                    setMode(mode);
                    if (mode === '7') stage('ss_basic_shunt_ingress_mode', entry, str(u.saved('ss_basic_shunt_ingress_mode', '2')),
                        '分流入口', function (v) { return label(ingress, v); });
                    u.close(); u.render();
                }, 'primary')]);
            }
            draw();
        }


        function icon(key) {
            var svg = u.win.document.createElementNS('http://www.w3.org/2000/svg', 'svg');
            var shape = u.win.document.createElementNS(svg.namespaceURI, 'path');
            var icons = {netflix: 'M2 4h20v13H2z M8 20h8 M10 8l5 3-5 3z',
                youtube: 'M6 4l14 8-14 8z',
                ai: 'M9 5l2 6 6 2-6 2-2 6-2-6-6-2 6-2z M18 2v6 M15 5h6',
                folder: 'M2 6V4h8l3 3h9v13H2z', signal: 'M1 12h5l3-9 5 18 3-9h6',
                remove: 'M3 6h18 M9 6V3h6v3 M5 6l1 15h12l1-15 M10 10v7 M14 10v7'};
            svg.setAttribute('viewBox', '0 0 24 24');
            svg.setAttribute('aria-hidden', 'true');
            svg.setAttribute('class', 'uxp-icon');
            shape.setAttribute('d', own(icons, key) ? icons[key] : icons.folder);
            svg.appendChild(shape);
            return svg;
        }
        function routeTable(m, editing) {
            if (!m.rules.length) return u.note('没有分流规则。进入分流的流量将按未命中策略处理。');
            var dragId = null;
            function cell(text, six) {
                return el('div', {class: 'path uxp-path'}, el('small', {}, six ? 'IPv6' : 'IPv4'), text);
            }
            var header = el('div', {class: 'route head'});
            // Head labels must be grid children even in firmware browsers that
            // coalesce adjacent text nodes.
            (editing ? ['顺序'] : []).concat(['服务规则', 'IPv4 路径', 'IPv6 路径', '']).forEach(function (s) {
                header.appendChild(el('span', {}, s));
            });
            return el('div', {class: 'routes uxp-routes' + (editing ? ' uxp-edit' : '')}, header, m.rules.map(function (r, i) {
                var p = path(m, r), name = p.name;
                var controls = editing ? tools(
                    btn('↑', function () { moveRule(m, i, i - 1); }, 'sm', {'aria-label': '上移 ' + name, disabled: i === 0}),
                    btn('↓', function () { moveRule(m, i, i + 1); }, 'sm', {'aria-label': '下移 ' + name, disabled: i === m.rules.length - 1})
                ) : null;
                var power = editing ? btn(r.enabled ? '优先级 ' + (i + 1) + ' · 停用' : '已停用 · 启用',
                    function () { enableRow(m, r); }, 'sm link', {'aria-label': (r.enabled ? '停用 ' : '启用 ') + name}) :
                    el('small', {}, r.enabled ? '优先级 ' + (i + 1) : '已停用');
                var identity = el('div', {class: 'uxp-identity'},
                    el('span', {class: 'uxp-badge tone' + (i % 3)}, icon(r.preset)),
                    el('div', {}, el('b', {}, name), power, !p.valid && r.enabled ? el('small', {class: 'warn'}, '待修复') : null));
                var edit = btn('编辑', function () { ruleEditor(r.id); }, 'sm link', {
                    id: focusKey(r.id), 'aria-label': '编辑 ' + name, disabled: !!m.error});
                var attrs = {class: 'route' + (editing && focused === r.id ? ' uxp-current' : '')};
                if (editing) Object.assign(attrs, {
                    draggable: 'true', ondragstart: function (e) {
                        dragId = r.id;
                        e.dataTransfer.setData('text/plain', String(i));
                        e.dataTransfer.effectAllowed = 'move';
                    },
                    ondragend: function () { dragId = null; },
                    ondragover: function (e) { if (dragId) e.preventDefault(); },
                    ondrop: function (e) {
                        if (!dragId) return;
                        e.preventDefault();
                        moveRule(m, m.rules.map(function (x) { return x.id; }).indexOf(dragId), i);
                        dragId = null;
                    },
                    onkeydown: function (e) {
                        if (e.altKey && (e.key === 'ArrowUp' || e.key === 'ArrowDown')) {
                            e.preventDefault(); moveRule(m, i, i + (e.key === 'ArrowUp' ? -1 : 1));
                        }
                    }
                });
                return el('div', attrs, controls, identity, cell(r.enabled ? p.v4 : '已停用'), cell(r.enabled ? p.v6 : '保留设置', true),
                    tools(edit, editing ? btn(icon('remove'), function () { removeRow(m, r, i); }, 'sm danger', {'aria-label': '删除 ' + name}) : null));
            }));
        }
        function serviceSummary(m, edit) {
            var count = effective(m, m.rules), q = quota(m, m.rules);
            return row(h3(edit ? '规则顺序' : '服务路径', u.tag(edit ? m.rules.length + ' / 16 · 有效 ' + count : count + ' 条有效'),
                edit ? u.tag(q.configuredTargets + ' / 8 目标') : null),
            edit ? btn('新增规则', function () { ruleEditor(); }, 'primary', fieldId('open_new_shunt_rule_editor')) : u.link('管理规则', 'rules'));
        }
        function modeAction(m) {
            return btn((m.mode === '7' ? '分流' : '单节点') + ' · 切换', function () { modeEditor(m); }, 'ghost');
        }
        function deviceSummary(saved) { return u.state.deviceSummary ? u.state.deviceSummary(saved) : '待核实'; }
        function sample() {
            var age = inspected ? Date.now() / 1000 - inspected.sampledAt : -1;
            return age < 0 || age > 60 ? null : inspected;
        }
        function probeText(value) { return value === 'ok' ? '正常' : value === 'failed' ? '异常' : '未知'; }
        function home() {
            var m = snapshot(true), multi = m.mode === '7', enabled = str(u.saved('ss_basic_enable', '0')) === '1';
            if (!m.nodes.length) return welcome();
            var status = enabled ? '已保存方案，加载待核实' : '已保存配置 · 停用';
            var entry = label(multi ? ingress : modes, multi ? m.entry : m.mode);
            function hero(name, value, hint, fn) {
                return btn([el('span', {}, name), el('strong', {}, value), el('small', {}, hint)], fn, 'uxp-slot');
            }
            var observed = sample(), proxy = observed && observed.samples && observed.samples.foreign4;
            return stack(
                u.top('家庭网络方案', status + ' · ' + (multi ? '按规则分流' : '单节点') + '　/　' + entry + '　/　' + (m.entry6 ? '双栈' : 'IPv4'),
                    btn('编辑方案', function () { u.go('rules'); })),
                u.items().length ? row(sub('下方为已保存版本，草稿仅用于预览。'), btn('查看差异', u.review, 'sm link')) : null,
                m.error ? u.note(m.error, 'warn') : null,
                el('div', {class: 'hero uxp-hero'}, el('div', {class: 'hero-row'},
                    hero('系统代理', nodeName(m, m.system), '内部请求与系统检测', function () { systemEditor(snapshot()); }),
                    hero(multi ? '未命中出口' : '单节点出口', multi ? fallbackText(m, m.fallback) : nodeName(m, m.system),
                        multi ? '已进入分流的剩余流量' : '分流规则暂存', function () {
                            if (multi) fallbackEditor(snapshot()); else systemEditor(snapshot());
                        }),
                    hero('设备范围', deviceSummary(true), u.state.devicePorts ? u.state.devicePorts(true) : '协议待核实',
                        function () { u.go('devices'); }))),
                multi ? serviceSummary(m, false) : row(u.note('分流方案已保留，切换回分流后可继续编辑。'), modeAction(snapshot())),
                multi && !m.error ? routeTable(m, false) : null,
                row(tools(icon('signal'), sub((enabled ? '系统出口' + probeText(proxy) : '服务已停用') + '　·　业务需单独检测')), u.link('诊断路径', 'diag')));
        }
        function canEnable(m) {
            var n = lookup(m, m.system);
            if (m.error || !n) return false;
            if (m.mode !== '7') return D.SINGLE_MODES.indexOf(m.mode) >= 0;
            return !!(n.shunt && !chain(m, m.system, null, '4').error &&
                !chain(m, m.fallback, m.fallback.front, '4').error && !guard(m, m.rules) &&
                quota(m, m.rules).ok && m.rules.every(function (r) { return !r.enabled || path(m, r).valid; }));
        }
        function welcome() {
            var m = snapshot(), empty = !m.nodes.length;
            var multi = m.mode === '7', active = u.saved('ss_basic_enable', '0') === '1';
            function option(isMulti) {
                return btn([el('b', {}, isMulti ? '分流　推荐' : '单节点'),
                    el('small', {}, isMulti ? '按服务设置不同出口，可先只用兜底。' : '使用一个代理出口，保留分流方案。')],
                function () { setMode(isMulti ? '7' : (multi ? '2' : m.mode)); u.render(); },
                'uxp-mode', {'aria-pressed': multi === isMulti, disabled: empty});
            }
            return stack(u.top(empty ? '从添加节点开始' : '选择使用方式',
                empty ? '没有可用节点时保持停用。添加节点后再检查设备和出口。' : '选择或导入节点不会自动启用服务。'),
            box(row(el('b', {}, '添加节点'), tools(u.link('手动添加', 'config', {add: '1'}), u.link('链接或文件', 'imports'), u.link('订阅档案', 'profiles')))),
            empty ? null : u.grid(option(true), option(false)),
            empty ? null : box(
                line('系统代理', row(nodeName(m, m.system), btn('选择', function () { systemEditor(m); }, 'sm'))),
                multi ? line('未命中出口', row(fallbackText(m, m.fallback), btn('更改兜底', function () { fallbackEditor(m); }, 'sm'))) : null,
                line(multi ? '分流入口' : '单节点策略', row(label(multi ? ingress : modes, multi ? m.entry : m.mode), modeAction(m))),
                line('设备范围', row(deviceSummary(), u.link('检查端口与例外', 'devices'))),
                line('业务 IPv6', m.entry6 ? '开启' : '关闭')),
            !empty && !canEnable(m) ? u.note('请先选择兼容的系统节点，确认兜底并修复失效路径。', 'warn') : null,
            u.note('先核对设备范围、端口和例外。启用将改变这些设备的网络路径，本次仅预览。'),
            row(u.link('返回概览', 'home'), active ? u.link('检查当前方案', 'rules') : btn('启用并预览', function () {
                if (!canEnable(snapshot())) return;
                stage('ss_basic_enable', '1', '0', '启用服务', function (v) { return v === '1' ? '开启' : '停用'; }, 'welcome');
                u.review();
            }, 'primary', {disabled: empty || !canEnable(m)})));
        }
        function sourceAction(m, p) {
            if (p.preset) {
                var r = first(m.rules, function (x) { return x.preset === p.preset; });
                if (r) { showRow(r.id); return; }
                if (findId(m.sources, p.preset)) ruleEditor(null, {preset: p.preset});
                else u.toast('合集已更新，请重新选择。');
                return;
            }
            var pending = u.state.pendingNodeRole, node = findId(m.nodes, p.node), sourceParams = p;
            u.state.pendingNodeRole = null;
            if (!node || node.blocked || !pending || pending.id !== p.node || pending.uid !== node.uid ||
                str(pending.source) !== str(node.source) || str(pending.identity) !== str(node.identity) ||
                pending.role !== p.role || pending.family !== p.family) {
                return u.modal('请重新选择节点', u.note('来源、身份或用途待核实，未自动替换。', 'warn'), [u.cancel(), u.link('节点库', 'nodes')]);
            }
            function back() {
                u.win.setTimeout(function () {
                    if (u.route() === 'rules' && u.params() === sourceParams) u.go('nodes');
                }, 0);
            }
            p = Object.assign({}, p, {cancel: back});
            if (p.role === 'system' || p.role === 'single') return systemEditor(m, p.node, p.role === 'single', back);
            if (m.mode !== '7') return modeEditor(m);
            if (p.role === 'fallback') return fallbackEditor(m, p.node, back);
            if (p.role === 'new') return ruleEditor(null, p);
            if (p.role === 'rule') {
                u.modal('选择要替换的服务', stack(u.note(nodeName(m, choose(m, p.node)) + ' · IPv' + (p.family === '6' ? '6' : '4') + ' 出口'),
                    m.rules.map(function (item) {
                        return btn(title(m, item), function () { ruleEditor(item.id, p); });
                    })), [u.cancel(), btn('新增规则', function () { ruleEditor(null, p); }, 'primary')], back);
            }
        }
        var handled = null;
        function rules() {
            var m = snapshot(), p = u.params(), multi = m.mode === '7';
            if (!m.nodes.length) return welcome();
            if (m.error) return stack(u.top('分流与出口', '规则载入异常'), u.note(m.error, 'warn'), u.link('检查备份', 'backup'));
            if (p !== handled && (p.preset || p.role || p.field === 'open_new_shunt_rule_editor')) {
                handled = p;
                u.win.setTimeout(function () {
                    if (u.route() !== 'rules' || handled !== p) return;
                    if (p.field === 'open_new_shunt_rule_editor') ruleEditor();
                    else sourceAction(m, p);
                }, 0);
            }
            return stack(u.top('分流与出口', '按地址族分别匹配。下表为当前方案预览。', modeAction(m)),
                box(line('系统代理　' + nodeName(m, m.system), row(sub('内部请求、系统检测与部分 DNS 中继'),
                    btn('更改', function () { systemEditor(m); }, 'sm'))),
                multi ? line('未命中　' + fallbackText(m, m.fallback), row(sub('仅处理已进入分流且未匹配的流量'),
                    btn('更改兜底', function () { fallbackEditor(m); }, 'sm'))) : null),
                multi ? serviceSummary(m, true) : u.note('单节点策略 · ' + label(modes, m.mode) + '。分流规则和前置保留，当前未启用。'),
                multi ? routeTable(m, true) : null,
                multi ? overlaps(m, m.rules) : null,
                multi && guard(m, m.rules) ? u.note('未命中直连需至少一条有效规则，请修改兜底或修复引用。', 'warn') : null,
                tools(btn('入口策略', function () { modeEditor(m); }, 'sm link'), u.link('内置合集', 'library'), u.link('定制规则', 'custom'),
                    u.link('分流状态', 'flow'), btn('分流说明', function () {
                        u.modal('分流规则的匹配顺序', stack(u.note('先判断设备是否进入分流，再按地址族和规则顺序匹配。未匹配时才使用兜底。'),
                            u.note('拖动或使用上移、下移。键盘可在当前行按 Alt 和方向键调整。修改方案可能需要完整重启，所有经过代理的连接可能短暂中断。')),
                        [u.cancel()]);
                    }, 'sm link', fieldId('show_shunt_add_help'))));
        }


        function inspectButton() {
            return btn('核对运行状态', function (e) {
                var target = e.currentTarget, seq = ++sampleSeq, route = u.route();
                var api = u.win.Fss4Transport, overview = u.win.Fss4Overview;
                if (!api || !api.observe || !overview) return u.toast('当前环境无法核对运行数据。');
                target.disabled = true;
                target.textContent = '正在核对…';
                function accept(v) {
                    if (!target.isConnected || route !== u.route() || seq !== sampleSeq) return;
                    inspected = v;
                    u.render();
                    if (!sample()) u.toast('缺少有效样本，运行结果待核实。');
                }
                api.observe('runtime-read', []).then(function (raw) { accept(overview.runtimeReadback(raw)); }, function () { accept(null); });
            }, 'ghost', fieldId('get_proc_status'));
        }
        function stamp(s) { return s ? new Date(s * 1000).toLocaleString() : '未知'; }
        function count(v, suffix) { return typeof v === 'number' ? v + (suffix || '') : '未知'; }
        function status() {
            var evidence = u.evidence(), sampleData = sample(), samples = sampleData && sampleData.samples;
            var enabled = u.saved('ss_basic_enable', '0') === '1';
            var dnsNames = [['1', 'ChinaDNS'], ['2', 'SmartDNS']];
            return stack(u.top('运行详情', '运行证据与设置分开核对。浏览器检测只代表当前设备。', inspectButton()),
                box(line('插件版本', str(u.saved('ss_basic_version_local', '未知'))),
                    line('已保存开关', enabled ? '启用 · 服务状态待核实' : '停用'),
                    line('DNS 已保存 / 已加载', label(dnsNames, str(u.saved('ss_basic_dns_plan', ''))) + ' / ' + label(dnsNames, str(evidence.dnsPlan))),
                    line('DNS 版本', count(evidence.savedRevision) + ' / ' + count(evidence.loadedRevision)),
                    line('国内 / 代理 IPv4 / IPv6', [probeText(samples && samples.china), probeText(samples && samples.foreign4), probeText(samples && samples.foreign6)].join(' / ')),
                    line('最近采样', stamp(samples && samples.at))),
                inspected && !sampleData ? u.note('上次回读已过期，状态未知。请重新核对。', 'warn') : null,
                el('details', {class: 'box'}, el('summary', {}, '进程与分流详情'),
                    line('Xray 双端口', sampleData && sampleData.owner ? '已核对' : '未知'),
                    line('路由与出站顺序', sampleData && sampleData.order === 'matched' ? '一致' :
                        (sampleData && sampleData.order === 'different' ? '不一致' : '未知')),
                    line('规则 / 出站', count(sampleData && sampleData.rules) + ' / ' + count(sampleData && sampleData.outbounds)),
                    line('上次读取', stamp(inspected && inspected.sampledAt))),
                tools(u.link('分流状态', 'flow'), u.link('诊断路径', 'diag'),
                    el('a', {href: 'https://ip.skk.moe/', target: '_blank', rel: 'noopener noreferrer',
                        'data-ux-field': 'ip.skk.moe'}, '分流检测 ↗')));
        }
        function flow() {
            var m = snapshot(), q = quota(m, m.rules), s = sample(), traffic = s && s.traffic, metrics = s && s.metrics;
            return stack(u.top('分流状态', '当前方案预览与运行回读分开。共享出口流量不能视为单行规则命中。', inspectButton()),
                box(line('入口策略', m.mode === '7' ? label(ingress, m.entry) : '当前使用单节点'),
                    line('系统代理', nodeName(m, m.system)), line('启用规则', q.enabledRows + ' / ' + q.storedRows),
                    line('两族去重目标', q.configuredTargets + ' 个配置 · 预计活动 ' + q.runtimeTargets + ' 个'),
                    line('定制规则', u.link('定制规则 · ' + m.customPresets.length + ' 组', 'custom'))),
                box(line('证据来源', s ? 'Xray · ' + stamp(s.sampledAt) : '未核实或已过期'),
                    line('延迟', u.link('测量节点', 'speed')),
                    line('内存', count(metrics && metrics.rssKiB, ' KiB')), line('运行时长', count(metrics && metrics.uptime, ' 秒')),
                    line('累计上传 / 下载', count(traffic && traffic.upload, ' B') + ' / ' + count(traffic && traffic.download, ' B'))),
                tools(u.link('管理规则', 'rules'), u.link('路径诊断', 'diag'), u.link('运行详情', 'status')));
        }
        function compiler(m, overrides) {
            var inputs = overrides || (u.state.routeInputs ? u.state.routeInputs() : {});
            var sys = lookup(m, m.system), fb = m.fallback, six = m.global6.node;
            var options = {
                nodes: m.nodes, rules: m.rules, manifest: manifest, customPresets: m.customPresets,
                acl: inputs.acl, kv: Object.assign({ss_basic_shunt_ingress_mode: m.entry,
                    ss_basic_dns_hijack: u.get('ss_basic_dns_hijack', u.saved('ss_basic_dns_hijack', '1'))}, inputs.kv),
                edition: u.lite ? 'lite' : 'full', mode: m.mode, entry6: m.entry6, policy6: m.policy6,
                resolver: u.get('ss_basic_dns_plan') === '2' ? 'smart' : 'china',
                nodeV4Only: u.get('ss_basic_node_ipv4_only') === '1',
                systemRef: sys ? {owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed',
                    uid: sys.uid, locator: sys.locator, identity: sys.identity, front: 'inherit', frontUid: null} : null,
                fallback: {binding: fb.id === 'DIRECT' ? 'direct' : fb.id === 'FOLLOW' ? 'follow' : 'fixed',
                    locator: Number(fb.id) || null, targetUid: fb.uid || null, identity: fb.identity,
                    front: fb.front.id === 'NONE' ? 'none' : fb.front.id ? 'fixed' : 'inherit',
                    frontId: fb.front.id, frontIdentity: fb.front.identity},
                global6: {mode: m.global6.mode, targetUid: six.uid || null, locator: Number(six.id) || null, identity: six.identity}
            };
            return D.createDualstackManager(options);
        }
        function dual() {
            var m = snapshot(), global = m.global6, enabled = m.entry6;
            function update(key, value, base, name, opts) {
                stage(key, value, str(u.saved(key, base)), name, function (v) { return label(opts, v); }, 'dual');
                u.render();
            }
            function nodeSetting(value) {
                stage('paths.global6', choose(m, value), snapshot(true).global6.node, '全局 IPv6 节点',
                    function (v) { return nodeName(snapshot(), v); }, 'dual');
                u.render();
            }
            var entries = m.rules.map(function (r) {
                var p = path(m, r);
                return line(p.name, row(sub(r.enabled ? p.v6 + ' · ' + p.source : '已停用'), btn('编辑', function () {
                    ruleEditor(r.id);
                }, 'sm link', {'aria-label': '编辑 ' + p.name})));
            });
            return stack(u.top('IPv6', '仅影响业务访问。节点域名解析限制在 DNS 中单独控制。', u.link('DNS 设置', 'dns')),
                box(u.toggle('开启 IPv6 代理', enabled, function (v) {
                    update('ss_basic_proxy_ipv6', v ? '1' : '0', '0', 'IPv6 代理', [['0', '关闭'], ['1', '开启']]);
                }, fieldId('ss_basic_proxy_ipv6')),
                enabled ? u.field('全局 IPv6 出口', select(globalModes, global.mode, function (v) {
                    update('ss_basic_proxy_ipv6_outbound', v, 'follow', '全局 IPv6 出口', globalModes);
                }, 'ss_basic_proxy_ipv6_outbound')) : u.note('当前未启用。原有 IPv6 出口与前置将保留。'),
                enabled && global.mode === 'node' ? u.field('指定出口节点',
                    select(nodeOptions(m, 'target'), lookup(m, global.node) ? global.node.id : (global.node.id ? 'invalid' : ''), nodeSetting, 'ss_basic_proxy_ipv6_node')) : null,
                enabled && global.mode !== 'follow' ? u.field('继承分支的 IPv6 优先级', select(priorities, m.policy6, function (v) {
                    update('ss_basic_proxy_ipv6_priority', v, 'fallback', '继承分支的 IPv6 优先级', priorities);
                }, 'ss_basic_proxy_ipv6_priority'), '规则显式指定和拒绝始终优先。仅兜底时，其他规则沿用 IPv4 路径。') : null,
                line('节点域名仅解析 IPv4', row(u.get('ss_basic_node_ipv4_only') === '1' ? '是' : '否', u.link('前往设置', 'dns')))),
                m.error ? u.note(m.error, 'warn') : null,
                enabled && global.mode === 'node' && globalPath(m).error ? u.note(globalPath(m).error, 'warn') : null,
                row(h3('按规则预览'), u.link('管理规则', 'rules')),
                m.mode !== '7' ? u.note('分流规则已保留，当前为单节点模式。') : box(entries, line('未命中出口', enabled ? globalPath(m).text : '未启用')),
                u.note('此处只展示分支配置，同一域名可能被更早的规则匹配。配置预测不代表已加载或设备实测。'),
                tools(u.link('路径诊断', 'diag'), u.link('DNS 测试', 'dig')));
        }

        function customEditor(m, id) {
            var current = findId(m.customPresets, id), base = findId(m.savedPresets, id);
            if (!current && m.customPresets.length >= 24) return u.toast('定制合集最多 24 组。');
            var source = current || {id: unique('custom_preset_'), label: '', description: '', domain_b64: '', ip_b64: '', policy: 'proxy'};
            var name = u.input(source.label, null, fieldId('shunt_custom_name'));
            var desc = u.input(source.description, null, fieldId('shunt_custom_desc'));
            var policy = u.select([['proxy', '推荐代理'], ['direct', '推荐直连'], ['reject', '推荐屏蔽']], source.policy, null, fieldId('shunt_custom_policy'));
            var domains = el('textarea', Object.assign({rows: 5, spellcheck: 'false', value: S.base64DecodeUtf8(source.domain_b64)}, fieldId('shunt_custom_domain')));
            var ips = el('textarea', Object.assign({rows: 5, spellcheck: 'false', value: S.base64DecodeUtf8(source.ip_b64)}, fieldId('shunt_custom_ip')));
            var feedback = el('div', {role: 'status', class: 'sub', 'data-ux-field': 'get_shunt_custom_presets_payload_len'});
            var normalized, error;
            var add = btn('加入草稿', function () {
                validate();
                if (error) return;
                stage(presetKey + source.id, S.serializeCustomPreset(normalized), base, '定制合集 · ' + normalized.label, describePreset, 'custom', source.id);
                selectedPreset = source.id;
                u.close();
                u.render();
            }, 'primary');
            function validate() {
                normalized = S.normalizeCustomPreset({id: source.id, label: name.value.trim(), description: desc.value,
                    policy: policy.value, domains: domains.value, ips: ips.value});
                var candidate = m.customPresets.map(function (x) { return x.id === source.id ? normalized : x; });
                if (!current) candidate.push(normalized);
                var capacity = S.verifyCustomPresetsQuota(candidate);
                var bad = [];
                [normalized.domainStats, normalized.ipStats].forEach(function (stats, i) {
                    if (stats.invalidLines.length) bad.push((i ? 'IP' : '域名') + '第 ' +
                        stats.invalidLines.map(function (err) { return err.line; }).join('、') + ' 行无效');
                });
                error = !normalized.label ? '请填写合集名称' : bad.length ? bad.join('，') :
                    !normalized.count ? '至少填写一条有效规则' : !capacity.ok ? '超过 65,515 字节上限，请精简规则' : '';
                feedback.textContent = '域名 ' + normalized.site_count + ' 条 · IP ' + normalized.ip_count + ' 条 · 全部合集 ' +
                    capacity.payloadBytes + ' / 65,515 字节' + (error ? ' · ' + error : capacity.warn ? ' · 已达到容量预警值' : '');
                feedback.className = error || capacity.warn ? 'warn' : 'sub';
                add.disabled = !!error;
            }
            [name, desc, domains, ips, policy].forEach(function (control) { control.addEventListener('input', validate); });
            validate();
            u.modal(current ? '编辑定制合集' : '新建定制合集', stack(
                u.field('合集名称', name), u.field('描述', desc), u.field('推荐用于', policy),
                u.field('域名规则', domains, '每行一条，支持裸域名、full:、domain: 和 keyword:。'),
                u.field('IP 与 CIDR 规则', ips, '每行一条，支持 IPv4 或 IPv6。'), feedback), [u.cancel(), add]);
        }
        function describePreset(p) {
            if (!p) return '无';
            var n = S.normalizeCustomPreset(p);
            return n.label + ' · 域名 ' + n.site_count + ' 条 · IP ' + n.ip_count + ' 条';
        }
        var selectedPreset = '';
        function custom() {
            var m = snapshot(), list = m.customPresets;
            if (m.error) return stack(u.top('定制规则', '规则载入异常'), u.note(m.error, 'warn'));
            var selected = findId(list, selectedPreset) || list[0], capacity = S.verifyCustomPresetsQuota(list);
            var uses = selected ? m.rules.filter(function (r) { return r.preset === selected.id; }) : [];
            function remove() {
                if (uses.length) return u.modal('合集仍有引用', u.note('请先处理以下规则 · ' + uses.map(function (r) { return title(m, r); }).join('、'), 'warn'),
                    [u.cancel(), u.link('管理规则', 'rules', {preset: selected.id})]);
                u.modal('删除定制合集？', u.note(selected.label + ' 将从草稿移除，可在比较时撤回。', 'warn'),
                    [u.cancel(), btn('删除合集', function () {
                        stage(presetKey + selected.id, null, findId(m.savedPresets, selected.id), '删除合集 · ' + selected.label, describePreset, 'custom', selected.id);
                        u.close(); u.render();
                    }, 'danger')]);
            }
            return stack(u.top('定制规则', '同一合集可在规则表中按优先级分配出口。',
                btn('新建合集', function () { customEditor(m); }, 'primary', Object.assign(fieldId('open_shunt_custom_presets_manager'), {disabled: list.length >= 24}))),
            u.note(list.length + ' / 24 组 · 全部合集编码 ' + capacity.payloadBytes + ' / 65,515 字节' +
                (capacity.warn ? ' · 请精简规则' : ''), capacity.warn ? 'warn' : ''),
            selected ? box(
                u.field('已有规则', select(list.map(function (p) { return [p.id, p.label]; }),
                    selected.id, function (v) { selectedPreset = v; u.render(); }, 'shunt_custom_pick')),
                line('匹配内容', describePreset(selected)), line('描述', selected.description || '未填写'), line('引用规则', uses.length + ' 条'),
                tools(btn('编辑合集', function () { customEditor(m, selected.id); }),
                    btn('删除合集', remove, 'danger', fieldId('shunt_custom_delete')),
                    u.link(uses.length ? '查看分流规则' : '添加到分流', 'rules', {preset: selected.id}))) :
                u.note('还没有定制合集。新建后先检查域名与 IP，再添加到分流。'),
            u.link('管理规则', 'rules'));
        }

        u.state.pathModel = function () { return snapshot(); };
        // Compare the resolved paths as well as the literal edits. IPv6 may follow IPv4.
        u.state.pathChanges = function (changes) {
            var m = snapshot(), saved = snapshot(true), kept = [];
            function changed(key) { return changes.some(function (x) { return x.key === key; }); }
            if (!changed('paths.system')) kept.push('系统代理 ' + nodeName(saved, saved.system));
            if (!changed('paths.fallback') && !(saved.fallback.id === 'FOLLOW' && changed('paths.system'))) {
                kept.push('未命中 ' + fallbackText(saved, saved.fallback));
            }
            return {
                kept: kept.length ? line('保持不变', kept.join(' · ')) : null,
                branch: function (it) {
                    if (it.scope !== 'paths' || !/\.(ipv4|ipv6)$/.test(it.key)) return;
                    var old = findId(saved.rules, it.objectId), next = findId(m.rules, it.objectId);
                    if (!old || !next) return;
                    var other = /\.ipv4$/.test(it.key) ? 'ipv6' : 'ipv4';
                    if (changed(rowKey(it.objectId) + other)) return;
                    var k = other === 'ipv6' ? 'v6' : 'v4', label = k === 'v6' ? 'IPv6' : 'IPv4';
                    var a = path(saved, old)[k], b = path(m, next)[k];
                    return a === b ? line(label + ' 保持', b) : line(label + ' 联动', a + ' → ' + b);
                },
                edit: function (it) {
                    if (!/^paths\.(rule|add)\./.test(it.key) || !findId(m.rules, it.objectId)) return false;
                    ruleEditor(it.objectId);
                    return true;
                },
                linked: function (it) {
                    if (it.key.indexOf(presetKey) !== 0 || it.base || !it.value) return [];
                    return changes.filter(function (x) {
                        if (x.key.indexOf(addKey) === 0) return x.value.rule.preset === it.objectId;
                        return x.key.indexOf('paths.rule.') === 0 && /\.preset$/.test(x.key) && x.value.preset === it.objectId;
                    });
                }
            };
        };
        u.state.pathSummary = function () {
            var m = snapshot();
            return m.rules.filter(function (r) { return r.enabled; }).map(function (r) { return path(m, r); });
        };
        u.state.pathCompiler = function (inputs) { return compiler(snapshot(), inputs); };
        u.state.canEnable = function () { return canEnable(snapshot()); };
        u.state.references = function (id, model) {
            var m = model || snapshot(), names = [];
            function check(reference, text) {
                var node = lookup(m, reference);
                if (node && node.id === str(id)) names.push(text);
            }
            check(m.system, '系统代理');
            if (m.fallback.id === 'FOLLOW') check(m.system, '未命中跟随');
            else check(m.fallback, '固定兜底');
            check(m.fallback.front, '兜底前置');
            check(m.global6.node, '全局 IPv6');
            m.rules.forEach(function (r) {
                ['target_node', 'dialer_node', 'ipv6_node', 'ipv6_dialer_node'].forEach(function (part, i) {
                    check(readRef(r, part), title(m, r) + [' IPv4', ' IPv4 前置', ' IPv6', ' IPv6 前置'][i]);
                });
            });
            return names;
        };
        u.page('home', home);
        u.page('status', status);
        u.page('welcome', welcome);
        u.page('rules', rules);
        u.page('custom', custom);
        u.page('flow', flow);
        u.page('dual', dual);
    });
})();
