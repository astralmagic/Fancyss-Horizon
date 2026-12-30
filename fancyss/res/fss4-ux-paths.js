/* UX-E · one projection for the seven service-path pages.
 * Direct writes stay strictly scoped to existing enabled rule exits (shunt.retarget).
 * Non-writable topology edits link directly to classic management without dead-end drafts. */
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
        var manifest = Array.isArray(u.win.SHUNT_PRESET_MANIFEST) ? u.win.SHUNT_PRESET_MANIFEST : [];
        var catalog = S.normalizeBuiltInManifest(manifest);
        var focused = '', pins = Object.create(null);
        var branch4 = ['action', 'target_node_id', 'target_node_uid', 'target_node_identity',
            'dialer_node_id', 'dialer_node_uid', 'dialer_node_identity', 'front4Mode', '_hiddenIpv4Node'];
        var branch6 = ['ipv6_mode', 'ipv6_node_id', 'ipv6_node_uid', 'ipv6_node_identity',
            'ipv6_dialer_node_id', 'ipv6_dialer_node_uid', 'ipv6_dialer_node_identity', 'front6Mode'];
        var parts = {ipv4: branch4, ipv6: branch6};
        var partLabels = {ipv4: 'IPv4', ipv6: 'IPv6'};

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
            // Legacy rows may have only a locator. Bind once per session so a reused locator never steals identity.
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
            return m.savedRules.map(function (r) {
                var k = rowKey(r.id), merged = copy(r);
                Object.keys(parts).forEach(function (p) {
                    var diff = u.get(k + p, null);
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
                return node;
            });
            var schema2 = str(fss.fss_data_schema || db.fss_data_schema) === '2';
            var sys = ref(schema2 ? fss.fss_node_current || db.fss_node_current : db.ssconf_basic_node, '',
                fss.fss_node_current_identity || db.fss_node_current_identity || db.fss_current_node_identity);
            var fallback = savedRef(m, ref(db.ss_basic_shunt_default_node || 'FOLLOW', '', db.ss_basic_shunt_default_node_identity));
            fallback.front = savedRef(m, ref(db.ss_basic_shunt_default_dialer_node, '', db.ss_basic_shunt_default_dialer_node_identity));
            m.savedSystem = savedRef(m, sys);
            m.system = m.savedSystem;
            m.savedFallback = fallback;
            m.fallback = fallback;
            var saved6 = savedRef(m, ref(db.ss_basic_proxy_ipv6_node || '', '', db.ss_basic_proxy_ipv6_node_identity));
            m.global6.node = saved6;
            m.savedPresets = dataArray('ss_basic_shunt_custom_presets', m).map(function (x, i) { return S.serializeCustomPreset(S.normalizeCustomPreset(x, i + 1)); });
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
        function overlaps(m, rules) {
            var result = S.analyzeOverlaps(rules, {manifestById: catalog.byId, customById: m.customById, nodes: m.nodes,
                entry6: m.entry6, policy6: m.policy6, global6: m.global6});
            return result.items.filter(function (x) { return x.active; }).map(function (x) {
                return u.note(x.earlier.label + ' 在 ' + x.later.label + ' 前面，可能优先匹配相同目标。' +
                    (x.estimatedFromManifest ? '根据合集清单推断。' : ''), 'warn');
            });
        }

        function nodeIdentity(m, r) {
            var schema = str(u.fss().fss_data_schema) === '2' ? 2 : 1;
            var n = lookup(m, r);
            if (!n || n.temporary || !n.shunt || !n.uid || !n.source || !n.identity || n.id !== r.id) return null;
            var blob = u.fss()['fss_node_' + n.id];
            if (schema === 2 && !blob) return null;
            return {id:n.id, uid:n.uid, source:n.source, identity:n.identity, blob:schema === 2 ? D.sha256Hex(blob) : ''};
        }
        function retargetBranches(m, r) {
            var active = str(u.saved('ss_basic_enable')) === '1' && !m.error && m.mode === '7' && r && r.enabled &&
                /^[a-zA-Z0-9_.:-]{1,96}$/.test(r.id) && !/^old_/.test(r.id);
            var v4 = active && r.action === 'proxy' && !!nodeIdentity(m, readRef(r, 'target_node'));
            var v6 = active && m.entry6 && r.ipv6_mode === 'node' && !!nodeIdentity(m, readRef(r, 'ipv6_node'));
            return {v4: v4, v6: v6, any: v4 || v6};
        }
        function retargetBlockReason(m, r) {
            if (m.error) return m.error;
            if (str(u.saved('ss_basic_enable')) !== '1') return '服务未启用，修改规则请前往兼容管理。';
            if (m.mode !== '7') return '当前为单节点模式，分流规则请在兼容管理中编辑。';
            if (!r || !r.enabled) return '已停用的规则暂需在兼容管理中编辑或启用。';
            if (/^old_/.test(r.id)) return '该规则为旧格式（缺少规则 ID），请在兼容管理中保存一次。';
            if (r.action !== 'proxy' && (!m.entry6 || r.ipv6_mode !== 'node')) return '直连或拒绝规则暂需在兼容管理中调整。';
            return '当前出口节点缺少稳定身份，暂需在兼容管理中编辑。';
        }
        function stage(key, value, base, name, describe, page, id) {
            u.set(key, value, {base: base, label: name, page: page || 'rules', objectId: id || key,
                describe: describe, scope: 'paths'});
        }
        function partDescription(m, p, v) {
            if (p === 'ipv4') return chain(m, readRef(v, 'target_node'), readRef(v, 'dialer_node'), '4').text;
            if (v.ipv6_mode === 'node') return chain(m, readRef(v, 'ipv6_node'), readRef(v, 'ipv6_dialer_node'), '6').text;
            return v.ipv6_mode === 'reject' ? '拒绝' : v.ipv6_mode === 'direct' ? '直连' : '继承';
        }
        // Wire contract for shunt.preview / shunt.confirm: one enabled proxy branch -> another saved node.
        u.state.retargetDraft = function (key) {
            var it = first(u.items(), function (i) { return i.key === key; });
            if (!it || it.scope !== 'paths' || !/\.(ipv4|ipv6)$/.test(key) || !it.base || !it.value) return;
            var six = /\.ipv6$/.test(key), stem = six ? 'ipv6_node' : 'target_node';
            if (key !== rowKey(it.objectId) + (six ? 'ipv6' : 'ipv4')) return;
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
            return {key:key, label:it.label, value:it.value, before:a[family], after:b[family],
                linked:!six && a.v6 !== b.v6 ? a.v6 + ' → ' + b.v6 : '',
                payload:{schema:schema, family:six ? 6 : 4, before:before, after:after, rule:old.id,
                    base:D.sha256Hex(str(u.saved('ss_basic_shunt_rules')))}};
        };
        function stageRow(m, r) {
            var base = findId(m.savedRules, r.id), name = title(m, r), changedKeys = [];
            if (!base) return changedKeys;
            Object.keys(parts).forEach(function (p) {
                var value = pick(r, parts[p]), old = pick(base, parts[p]), key = rowKey(r.id) + p;
                if (!same(value, old)) {
                    stage(key, value, old, name + ' · ' + partLabels[p], function (v) {
                        return partDescription(snapshot(), p, v);
                    }, 'rules', r.id);
                    changedKeys.push(key);
                } else if (u.get(key, null)) {
                    u.revert(key);
                }
            });
            return changedKeys;
        }
        function retargetableNodes(m) {
            return m.nodes.filter(function (n) {
                return !!nodeIdentity(m, ref(n.id, n.uid, n.identity));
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
        // Focused exit editor: direct apply in 1 confirm step for retargetable rules;
        // honest read-only detail + 1-click classic link for non-retargetable rules.
        function ruleEditor(id, choice) {
            var m = snapshot(), saved = snapshot(true), existing = id && findId(m.rules, id), savedRule = id && findId(saved.rules, id);
            var spec = choice || {};
            if (m.error) return u.toast(m.error);
            if (!existing || !savedRule) {
                return u.modal('分流规则', u.note('请前往兼容管理新增或调整规则。'),
                    [u.cancel(), u.compat('rules', null, '在兼容管理中编辑', 'primary')]);
            }
            var caps = retargetBranches(saved, savedRule);
            if (!caps.any) {
                var p0 = path(saved, savedRule);
                return u.modal(title(saved, savedRule), stack(
                    box(line('状态', savedRule.enabled ? '已启用' : '已停用'),
                        line('IPv4 路径', p0.v4), line('IPv6 路径', p0.v6)),
                    u.note(retargetBlockReason(saved, savedRule))),
                    [u.cancel(), u.compat('rules', null, '在兼容管理中编辑', 'primary')]);
            }
            var r = copy(existing);
            if (spec.node) {
                if (spec.family === '6' && caps.v6) chooseTarget(r, m, spec.node, true);
                else if (spec.family !== '6' && caps.v4) chooseTarget(r, m, spec.node, false);
            }
            var targetOpts = retargetableNodes(saved);

            function draw(focus) {
                var next = m.rules.map(function (x) { return x.id === r.id ? r : x; });
                var paths = path(m, r), limits = quota(m, next);
                var v4Changed = caps.v4 && !same(pick(r, branch4), pick(savedRule, branch4));
                var v6Changed = caps.v6 && !same(pick(r, branch6), pick(savedRule, branch6));
                var anyChanged = v4Changed || v6Changed;
                var singleBranch = (v4Changed ? 1 : 0) + (v6Changed ? 1 : 0) === 1;
                var error = !limits.ok ? '启用规则的双栈出口合计最多 8 个不同节点。' : paths.error;
                var canDirectApply = !error && singleBranch && typeof u.state.previewRetarget === 'function';
                var body = stack(
                    caps.v4 ? u.field('IPv4 出口', select(targetOpts, r.target_node_id, function (v) {
                        chooseTarget(r, m, v, false); draw('shunt_rule_target');
                    }, 'shunt_rule_target'), r.dialer_node_id ? '当前前置：' + nodeName(saved, readRef(r, 'dialer_node')) : '') :
                        line('IPv4 出口', paths.v4),
                    caps.v6 ? u.field('IPv6 出口', select(targetOpts, r.ipv6_node_id, function (v) {
                        chooseTarget(r, m, v, true); draw('shunt_rule_ipv6_node');
                    }, 'shunt_rule_ipv6_node'), r.ipv6_dialer_node_id ? '当前前置：' + nodeName(saved, readRef(r, 'ipv6_dialer_node')) : '') : null,
                    h3('路径预览'),
                    box(line('IPv4', paths.v4),
                        line('IPv6', paths.configured6 + ' · ' + paths.source + (!m.entry6 ? ' · 未启用' : ''))),
                    error ? u.note(error, 'warn') : null,
                    v4Changed && v6Changed ? u.note('同时修改了 IPv4 和 IPv6，可先加入草稿后按地址族逐项应用。') : null,
                    overlaps(m, next));
                body.classList.add('uxp-editor');
                function commit(applyNow) {
                    if (error) return;
                    var changedKeys = stageRow(m, r);
                    focused = r.id;
                    if (applyNow && changedKeys.length === 1 && u.state.retargetDraft && u.state.retargetDraft(changedKeys[0])) {
                        u.render();
                        u.state.previewRetarget(changedKeys[0]);
                        return;
                    }
                    u.close();
                    u.render();
                    u.focus(focusKey(r.id));
                    if (changedKeys.length) u.toast('已加入待应用草稿');
                }
                var actions = [
                    u.compat('rules', null, '修改前置 / 开关', 'sm link'),
                    u.cancel(),
                    btn('加入草稿', function () { commit(false); }, canDirectApply ? 'ghost' : 'primary', {disabled: !!error}),
                    canDirectApply ? btn('立即应用', function () { commit(true); }, 'primary') : null
                ];
                u.modal('更换出口 · ' + title(m, existing), body, actions, spec.cancel);
                if (focus) u.focus('ux-' + focus);
            }
            draw();
        }
        u.state.openRetarget = function (ruleId, nodeId, family) {
            ruleEditor(ruleId, {node: nodeId, family: family});
        };
        u.state.retargetableRules = function () {
            var saved = snapshot(true);
            return saved.rules.map(function (r) {
                var caps = retargetBranches(saved, r);
                return caps.any ? {id: r.id, name: title(saved, r), v4: caps.v4, v6: caps.v6} : null;
            }).filter(Boolean);
        };

        function readOnlySlotModal(titleText, rows, field, route) {
            u.modal(titleText, stack(box(rows), u.note('该项调整暂在兼容管理中保存。')),
                [u.cancel(), u.compat(route || 'rules', field || null, '在兼容管理中修改', 'primary')]);
        }

        function icon(key) {
            var svg = u.win.document.createElementNS('http://www.w3.org/2000/svg', 'svg');
            var shape = u.win.document.createElementNS(svg.namespaceURI, 'path');
            var icons = {netflix: 'M2 4h20v13H2z M8 20h8 M10 8l5 3-5 3z',
                youtube: 'M6 4l14 8-14 8z',
                ai: 'M9 5l2 6 6 2-6 2-2 6-2-6-6-2 6-2z M18 2v6 M15 5h6',
                folder: 'M2 6V4h8l3 3h9v13H2z', signal: 'M1 12h5l3-9 5 18 3-9h6'};
            svg.setAttribute('viewBox', '0 0 24 24');
            svg.setAttribute('aria-hidden', 'true');
            svg.setAttribute('class', 'uxp-icon');
            shape.setAttribute('d', own(icons, key) ? icons[key] : icons.folder);
            svg.appendChild(shape);
            return svg;
        }
        function routeTable(m, saved) {
            if (!m.rules.length) return u.note('没有分流规则。进入分流的流量将按未命中策略处理。');
            function cell(savedText, draftText, six) {
                var changed = draftText !== savedText;
                return el('div', {class: 'path uxp-path'},
                    el('small', {}, six ? 'IPv6' : 'IPv4'),
                    changed ? el('span', {class: 'uxp-diff'}, el('s', {}, savedText), el('strong', {}, draftText)) : savedText);
            }
            var header = el('div', {class: 'route head'});
            ['服务规则', 'IPv4 路径', 'IPv6 路径', ''].forEach(function (s) {
                header.appendChild(el('span', {}, s));
            });
            return el('div', {class: 'routes uxp-routes'}, header, m.rules.map(function (r, i) {
                var sr = findId(saved.rules, r.id) || r;
                var sp = path(saved, sr), dp = path(m, r), name = sp.name;
                var dirty = sp.v4 !== dp.v4 || sp.v6 !== dp.v6;
                var caps = retargetBranches(saved, sr);
                var identity = el('div', {class: 'uxp-identity'},
                    el('span', {class: 'uxp-badge tone' + (i % 3)}, icon(r.preset)),
                    el('div', {},
                        el('b', {}, name, dirty ? ' ' : '', dirty ? u.tag('待应用', 'ok') : null),
                        el('small', {}, r.enabled ? '优先级 ' + (i + 1) : '已停用'),
                        !dp.valid && r.enabled ? el('small', {class: 'warn'}, '待修复') : null));
                var actionBtn = btn(caps.any ? '更换出口' : '查看', function () { ruleEditor(r.id); }, 'sm link', {
                    id: focusKey(r.id), 'aria-label': '编辑 ' + name, disabled: !!m.error});
                var attrs = {class: 'route' + (focused === r.id ? ' uxp-current' : '')};
                return el('div', attrs, identity,
                    cell(r.enabled ? sp.v4 : '已停用', r.enabled ? dp.v4 : '已停用', false),
                    cell(r.enabled ? sp.v6 : '保留设置', r.enabled ? dp.v6 : '保留设置', true),
                    tools(actionBtn));
            }));
        }
        function serviceSummary(m, showCompat) {
            var count = effective(m, m.rules), q = quota(m, m.rules);
            return row(h3('服务路径', u.tag(count + ' 条有效'),
                showCompat ? u.tag(q.configuredTargets + ' / 8 目标') : null),
                showCompat ? u.compat('rules', null, '新增 / 排序规则', 'ghost sm') : u.link('管理规则', 'rules'));
        }
        function deviceSummary(saved) { return u.state.deviceSummary ? u.state.deviceSummary(saved) : '待核实'; }

        // Stale-while-revalidate live observation with clock-skew tolerance (±15s).
        var observed = null, receivedAt = 0, reading = false, problem = '', serial = 0, refreshTimer, expiryTimer, probeTimer;
        var region, paint, refresh;
        function active() {
            var doc = u.win.document, page = u.route();
            return !doc.hidden && doc.visibilityState !== 'hidden' &&
                str(u.saved('ss_basic_enable')) === '1' &&
                (page === 'status' || (page === 'home' && region && u.win.document.contains(region)) ||
                (page === 'flow' && str(u.saved('ss_basic_mode')) === '7'));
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
            if (u.state.refreshDnsStatus) u.state.refreshDnsStatus();
            u.drawFooter();
            if (!region || !u.win.document.contains(region)) return;
            region.textContent = '';
            region.appendChild(paint(sample()));
            if (refresh && u.win.document.contains(refresh)) {
                refresh.disabled = reading;
                refresh.textContent = reading ? '刷新中…' : problem ? '重新读取' : '刷新状态';
            }
        }
        function runtime(view) {
            paint = view;
            region = el('div', {'aria-live':'polite'}, view(sample()));
            return region;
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
                problem = '上次采样已过期';
                redraw();
            }, left);
            return left;
        }
        function readRuntime() {
            if (reading || !active()) return;
            var api = u.win.Fss4Transport, overview = u.win.Fss4Overview, seq = ++serial;
            u.win.clearTimeout(refreshTimer);
            problem = '';
            reading = true;
            redraw();
            function accept(result) {
                if (seq !== serial || !active()) return;
                reading = false;
                if (!result) {
                    clearTimers();
                    observed = null;
                    problem = '未读到运行状态';
                    redraw();
                    return;
                }
                var now = Date.now(), serverAge = now - result.sampledAt * 1000;
                if (serverAge >= 60000 || serverAge < -15000) {
                    clearTimers();
                    observed = null;
                    problem = '采样时间异常或已过期，请检查路由器时钟';
                    redraw();
                    return;
                }
                clearTimers();
                observed = result;
                receivedAt = now;
                problem = '';
                var left = armExpiry(result);
                if (observed.owner && left > 30000) {
                    refreshTimer = u.win.setTimeout(readRuntime, 30000);
                }
                redraw();
            }
            if (!api || !api.observe || !overview || !overview.runtimeReadback) return accept(null);
            try {
                api.observe('runtime-read', []).then(function (raw) {
                    if (seq !== serial) return;
                    var parsed;
                    try { parsed = overview.runtimeReadback(raw); } catch (_) { parsed = null; }
                    accept(parsed);
                }, function () { accept(null); });
            } catch (_) { accept(null); }
        }
        function observeRoute() {
            u.win.clearTimeout(refreshTimer);
            serial++;
            reading = false;
            if (!active()) {
                if (u.win.document.hidden || u.win.document.visibilityState === 'hidden' ||
                        str(u.saved('ss_basic_enable')) !== '1' || !sample()) {
                    clearTimers();
                    observed = null;
                    problem = '';
                }
                redraw();
                return;
            }
            // Keep displaying a still-fresh sample while refreshing in the background.
            var fresh = sample();
            if (fresh) {
                armExpiry(fresh);
                redraw();
            }
            readRuntime();
        }
        u.state.observeRoute = observeRoute;
        u.win.document.addEventListener('visibilitychange', observeRoute);
        function health(s) {
            if (str(u.saved('ss_basic_enable')) !== '1') return str(u.saved('ss_basic_enable')) === '0' ? '已设为停用' : '未读取开关';
            if (!s) return problem || (reading ? '正在读取状态…' : '尚未采样');
            if (!s.owner) return '未确认 Xray 监听';
            return s.order === 'different' ? 'Xray 运行中 · 路由顺序不一致' : 'Xray 运行中';
        }
        function probes(s) {
            var a = s && s.samples, parts = [];
            if (a) [['china','国内'],['foreign4','代理 IPv4'],['foreign6','代理 IPv6']].forEach(function (item) {
                var v = a[item[0]];
                if (v === 'ok' || v === 'failed') parts.push(item[1] + (v === 'ok' ? ' 正常' : ' 异常'));
            });
            return parts.join('　');
        }
        function inspectButton(compact) {
            refresh = btn(reading ? '刷新中…' : problem ? '重新读取' : '刷新状态', readRuntime, compact ? 'sm link' : 'ghost',
                Object.assign(fieldId('get_proc_status'), {disabled: reading}));
            return refresh;
        }
        function home() {
            var saved = snapshot(true), m = snapshot(false), multi = saved.mode === '7';
            if (!saved.nodes.length) return welcome();
            var entry = label(multi ? ingress : modes, multi ? saved.entry : saved.mode);
            function hero(name, value, hint, fn) {
                return btn([el('span', {}, name), el('strong', {}, value), el('small', {}, hint)], fn, 'uxp-slot');
            }
            return stack(
                u.top('家庭网络方案', (multi ? '按规则分流' : '单节点') + ' · ' + entry + ' · ' + (saved.entry6 ? '双栈' : 'IPv4'),
                    btn('管理规则', function () { u.go('rules'); })),
                runtime(function (s) {
                    var p = probes(s);
                    return row(u.tools(icon('signal'), u.tag(health(s), s && s.order === 'different' ? 'warn' : ''),
                        p ? sub(p) : null),
                        u.tools(str(u.saved('ss_basic_enable')) === '1' ? inspectButton(true) : null,
                            u.link('运行详情', 'status'), u.link('路径诊断', 'diag')));
                }),
                saved.error ? u.note(saved.error, 'warn') : null,
                el('div', {class: 'hero uxp-hero'}, el('div', {class: 'hero-row'},
                    hero('系统代理', nodeName(saved, saved.system), '点击查看', function () {
                        readOnlySlotModal('系统代理', [
                            line('当前节点', nodeName(saved, saved.system)),
                            line('用途', '插件内部请求、连通性检测与部分 DNS 中继'),
                            line('未命中联动', saved.fallback.id === 'FOLLOW' ? '未命中出口跟随系统代理' : '未命中出口独立指定')
                        ], 'ssconf_basic_node', 'rules');
                    }),
                    hero(multi ? '未命中出口' : '单节点出口', multi ? fallbackText(saved, saved.fallback) : nodeName(saved, saved.system),
                        '点击查看', function () {
                            if (multi) readOnlySlotModal('未命中出口', [
                                line('当前出口', fallbackText(saved, saved.fallback)),
                                line('说明', '进入分流但未命中任何服务规则的流量使用此出口')
                            ], 'shunt_default_target', 'rules');
                            else readOnlySlotModal('单节点出口', [
                                line('当前策略', label(modes, saved.mode)),
                                line('当前节点', nodeName(saved, saved.system))
                            ], 'ssconf_basic_node', 'rules');
                        }),
                    hero('设备范围', deviceSummary(true), u.state.devicePorts ? u.state.devicePorts(true) : '协议待核实',
                        function () { u.go('devices'); }))),
                multi ? serviceSummary(m, false) : row(u.note('当前为单节点模式，分流规则已保留。'), u.compat('rules', 'ss_basic_mode', '切换模式', 'ghost sm')),
                multi && !saved.error ? routeTable(m, saved) : null);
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
            var m = snapshot(true), empty = !m.nodes.length;
            var multi = m.mode === '7', active = u.saved('ss_basic_enable', '0') === '1';
            return stack(u.top(empty ? '从添加节点开始' : '当前方案概览', ''),
                box(row(el('b', {}, '添加或导入节点'),
                    tools(u.compat('config', null, '新增节点', 'primary sm'),
                        u.link('导入预检', 'imports'), u.link('订阅档案', 'profiles')))),
                empty ? u.note('添加至少一个可用节点后，即可在兼容管理中启用服务。') : box(
                    line('使用方式', multi ? '按规则分流 · ' + label(ingress, m.entry) : '单节点 · ' + label(modes, m.mode)),
                    line('系统代理', nodeName(m, m.system)),
                    multi ? line('未命中出口', fallbackText(m, m.fallback)) : null,
                    line('设备范围', row(deviceSummary(true), u.link('查看入口', 'devices'))),
                    line('业务 IPv6', m.entry6 ? '开启' : '关闭')),
                !empty && !canEnable(m) ? u.note('当前方案存在待修复项，请检查系统节点或失效规则。', 'warn') : null,
                row(u.link('返回概览', 'home'),
                    active ? u.link('管理规则', 'rules') : u.compat('home', 'ss_basic_enable', '去兼容管理启用服务', 'primary')));
        }
        var handled = null;
        function rules() {
            var saved = snapshot(true), m = snapshot(false), p = u.params(), multi = saved.mode === '7';
            if (!saved.nodes.length) return welcome();
            if (saved.error) return stack(u.top('分流与出口', '规则载入异常'), u.note(saved.error, 'warn'), u.link('检查备份', 'backup'));
            if (p !== handled && p.preset) {
                handled = p;
                var hit = first(m.rules, function (x) { return x.preset === p.preset; });
                if (hit) {
                    focused = hit.id;
                    u.win.setTimeout(function () { if (u.route() === 'rules') u.focus(focusKey(hit.id)); }, 0);
                }
            }
            return stack(u.top('分流与出口', '', u.compat('rules', null, '新增 / 排序 / 高级编辑', 'ghost sm')),
                box(line('使用方式', (multi ? '按规则分流 · ' + label(ingress, saved.entry) : '单节点 · ' + label(modes, saved.mode))),
                    line('系统代理', nodeName(saved, saved.system)),
                    multi ? line('未命中出口', fallbackText(saved, saved.fallback)) : null),
                multi ? serviceSummary(m, true) : u.note('当前为单节点模式，分流规则和前置已保留。'),
                multi ? routeTable(m, saved) : null,
                multi ? overlaps(m, m.rules) : null,
                multi && guard(m, m.rules) ? u.note('未命中直连需至少一条有效规则，请在兼容管理中调整兜底。', 'warn') : null,
                tools(u.link('内置合集', 'library'), u.link('定制规则', 'custom'), u.link('运行详情', 'status')));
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
        // Unified runtime page combining Xray health, probes, traffic, metrics, quota and DNS readback.
        function status() {
            var m = snapshot(true), q = quota(m, m.rules), multi = m.mode === '7';
            var version = u.saved('ss_basic_version_local'), dns = str(u.saved('ss_basic_dns_plan'));
            function dnsName(plan) { return plan === '1' ? 'ChinaDNS-NG' : plan === '2' ? 'SmartDNS' : null; }
            return stack(u.top('运行详情', version ? '版本 ' + version : '',
                str(u.saved('ss_basic_enable')) === '1' ? inspectButton(false) : null),
                runtime(function (s) {
                    var p = probes(s), traffic = s && s.traffic, metrics = s && s.metrics;
                    var receipt = s && s.dnsReceipt;
                    if (receipt && receipt.savedPlan !== dns) receipt = null;
                    return stack(box(line('服务', health(s)),
                        s && s.owner ? line('连通性', p || '暂无近期检测') : null,
                        p ? line('最近检测', stamp(s.samples.at)) : null,
                        metrics ? line('内存占用', size(metrics.rssKiB * 1024)) : null,
                        metrics ? line('运行时长', duration(metrics.uptime)) : null,
                        traffic ? line('出口合计 ↑ / ↓', size(traffic.upload) + ' / ' + size(traffic.download)) : null,
                        s && s.order !== 'unknown' ? line('路由与出站顺序', s.order === 'matched' ? '一致' : '不一致') : null,
                        s && s.rules != null ? line('规则 / 出站', s.rules + ' / ' + s.outbounds) : null,
                        s ? line('读取时间', stamp(s.sampledAt)) : null),
                        box(line('DNS 已保存', (dnsName(dns) || '未读取') + (receipt ? ' · v' + receipt.savedRevision : '')),
                            line('DNS 加载回执', receipt ? dnsName(receipt.loadedPlan) + ' · v' + receipt.loadedRevision :
                                (reading ? '读取中…' : '暂无可核验的回执'))));
                }),
                box(line('运行模式', multi ? '按规则分流 · ' + label(ingress, m.entry) : '单节点 · ' + label(modes, m.mode)),
                    line('系统代理', nodeName(m, m.system)),
                    multi ? line('启用规则 / 去重目标', q.enabledRows + ' 条规则 · ' + q.configuredTargets + ' 个配置目标') : null),
                u.tools(u.link('管理规则', 'rules'), u.link('路径诊断', 'diag'), u.link('历史与日志', 'logs'),
                    el('a', {href: 'https://ip.skk.moe/', target: '_blank', rel: 'noopener noreferrer',
                        'data-ux-field': 'ip.skk.moe', class: 'ghost'}, '分流检测 ↗')));
        }
        function flow() {
            var m = snapshot(true), q = quota(m, m.rules), multi = m.mode === '7';
            return stack(u.top('分流状态', '已保存方案',
                multi && str(u.saved('ss_basic_enable')) === '1' ? inspectButton(false) : null),
                box(line('入口策略', multi ? label(ingress, m.entry) : '当前使用单节点'),
                    line('系统代理', nodeName(m, m.system)), line('启用规则', q.enabledRows + ' / ' + q.storedRows),
                    line('出口去重', q.configuredTargets + ' 个配置 · 预计活动 ' + q.runtimeTargets + ' 个'),
                    line('定制规则', u.link('定制规则 · ' + m.customPresets.length + ' 组', 'custom'))),
                multi ? runtime(function (s) {
                    var traffic = s && s.traffic, metrics = s && s.metrics;
                    return box(line('服务', health(s)),
                        metrics ? line('内存', size(metrics.rssKiB * 1024)) : null,
                        metrics ? line('运行时长', duration(metrics.uptime)) : null,
                        traffic ? line('出口合计 ↑ / ↓', size(traffic.upload) + ' / ' + size(traffic.download)) : null,
                        s && s.owner && !traffic ? sub('暂无可核对的出口流量') : null,
                        s ? line('读取时间', stamp(s.sampledAt)) : null);
                }) : null,
                u.tools(u.link('管理规则', 'rules'), u.link('延迟测试', 'speed'), u.link('路径诊断', 'diag'), u.link('运行详情', 'status')));
        }
        function compiler(m, overrides) {
            var inputs = overrides || (u.state.routeInputs ? u.state.routeInputs() : {});
            var sys = lookup(m, m.system), fb = m.fallback, six = m.global6.node;
            var options = {
                nodes: m.nodes, rules: m.rules, manifest: manifest, customPresets: m.customPresets,
                acl: inputs.acl, kv: Object.assign({ss_basic_shunt_ingress_mode: m.entry,
                    ss_basic_dns_hijack: u.saved('ss_basic_dns_hijack', '1')}, inputs.kv),
                edition: u.lite ? 'lite' : 'full', mode: m.mode, entry6: m.entry6, policy6: m.policy6,
                resolver: (m.savedOnly ? u.saved('ss_basic_dns_plan', '1') : u.get('ss_basic_dns_plan', u.saved('ss_basic_dns_plan', '1'))) === '2' ? 'smart' : 'china',
                nodeV4Only: u.saved('ss_basic_node_ipv4_only', '0') === '1',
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
            var saved = snapshot(true), m = snapshot(false), global = saved.global6, enabled = saved.entry6;
            var entries = m.rules.map(function (r) {
                var sr = findId(saved.rules, r.id) || r;
                var sp = path(saved, sr), dp = path(m, r);
                var caps = retargetBranches(saved, sr);
                var txt = r.enabled ? (sp.v6 !== dp.v6 ? sp.v6 + ' → ' + dp.v6 : sp.v6) + ' · ' + dp.source : '已停用';
                return line(sp.name, row(sub(txt),
                    caps.v6 ? btn('更换出口', function () { ruleEditor(r.id); }, 'sm link', {'aria-label': '编辑 ' + sp.name}) : null));
            });
            return stack(u.top('IPv6', '', u.compat('dual', null, '在兼容管理中修改 IPv6', 'ghost sm')),
                box(line('IPv6 代理', enabled ? u.tag('已开启', 'ok') : u.tag('已关闭')),
                    enabled ? line('全局 IPv6 出口', label(globalModes, global.mode) + (global.mode === 'node' ? ' · ' + nodeName(saved, global.node) : '')) : null,
                    enabled && global.mode !== 'follow' ? line('继承分支优先级', label(priorities, saved.policy6)) : null,
                    line('节点域名仅解析 IPv4', row(u.saved('ss_basic_node_ipv4_only', '0') === '1' ? '是' : '否', u.link('DNS 方案', 'dns')))),
                saved.error ? u.note(saved.error, 'warn') : null,
                enabled && global.mode === 'node' && globalPath(saved).error ? u.note(globalPath(saved).error, 'warn') : null,
                row(h3('各规则 IPv6 路径'), u.link('管理规则', 'rules')),
                saved.mode !== '7' ? u.note('分流规则已保留，当前为单节点模式。') : box(entries, line('未命中出口', enabled ? globalPath(saved).text : '未启用')),
                tools(u.link('路径诊断', 'diag'), u.link('DNS 测试', 'dig')));
        }
        function describePreset(p) {
            if (!p) return '无';
            var n = S.normalizeCustomPreset(p);
            return n.label + ' · 域名 ' + n.site_count + ' 条 · IP ' + n.ip_count + ' 条';
        }
        var selectedPreset = '';
        function custom() {
            var m = snapshot(true), list = m.customPresets;
            if (m.error) return stack(u.top('定制规则', '规则载入异常'), u.note(m.error, 'warn'));
            var selected = findId(list, selectedPreset) || list[0], capacity = S.verifyCustomPresetsQuota(list);
            var uses = selected ? m.rules.filter(function (r) { return r.preset === selected.id; }) : [];
            return stack(u.top('定制规则', '', u.compat('custom', null, '在兼容管理中编辑定制规则', 'primary sm')),
                u.note(list.length + ' / 24 组 · 编码体积 ' + capacity.payloadBytes + ' / 65,515 字节' +
                    (capacity.warn ? ' · 接近上限' : ''), capacity.warn ? 'warn' : ''),
                selected ? box(
                    u.field('查看合集', select(list.map(function (p) { return [p.id, p.label]; }),
                        selected.id, function (v) { selectedPreset = v; u.render(); }, 'shunt_custom_pick')),
                    line('匹配内容', describePreset(selected)),
                    line('描述', selected.description || '未填写'),
                    line('引用规则', uses.length + ' 条'),
                    tools(uses.length ? u.link('定位分流规则', 'rules', {preset: selected.id}) : null,
                        u.compat('custom', 'open_shunt_custom_presets_manager', '编辑或删除此合集', 'ghost sm'))) :
                    u.note('暂无定制合集'),
                u.link('返回规则与出口', 'rules'));
        }

        u.state.pathModel = function (savedOnly) { return snapshot(!!savedOnly); };
        u.state.pathChanges = function (changes) {
            var m = snapshot(false), saved = snapshot(true), kept = [];
            kept.push('系统代理 ' + nodeName(saved, saved.system));
            kept.push('未命中 ' + fallbackText(saved, saved.fallback));
            return {
                kept: kept.length ? line('保持不变', kept.join(' · ')) : null,
                branch: function (it) {
                    if (it.scope !== 'paths' || !/\.(ipv4|ipv6)$/.test(it.key)) return;
                    var old = findId(saved.rules, it.objectId), next = findId(m.rules, it.objectId);
                    if (!old || !next) return;
                    var other = /\.ipv4$/.test(it.key) ? 'ipv6' : 'ipv4';
                    if (changes.some(function (x) { return x.key === rowKey(it.objectId) + other; })) return;
                    var k = other === 'ipv6' ? 'v6' : 'v4', lbl = k === 'v6' ? 'IPv6' : 'IPv4';
                    var a = path(saved, old)[k], b = path(m, next)[k];
                    return a === b ? line(lbl + ' 保持', b) : line(lbl + ' 联动', a + ' → ' + b);
                },
                edit: function (it) {
                    if (!/^paths\.rule\./.test(it.key) || !findId(m.rules, it.objectId)) return false;
                    ruleEditor(it.objectId);
                    return true;
                },
                linked: function () { return []; }
            };
        };
        u.state.pathSummary = function (savedOnly) {
            var m = snapshot(!!savedOnly);
            return m.rules.filter(function (r) { return r.enabled; }).map(function (r) { return path(m, r); });
        };
        u.state.pathCompiler = function (inputs, savedOnly) { return compiler(snapshot(!!savedOnly), inputs); };
        u.state.canEnable = function () { return canEnable(snapshot(true)); };
        u.state.references = function (id, model) {
            var m = model || snapshot(false), names = [];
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
