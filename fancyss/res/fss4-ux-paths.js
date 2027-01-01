/* UX-E · shared path projection. Exit, mode and power have dedicated actions.
 * A rule retarget still only changes a single existing enabled branch. */
(function () {
    'use strict';
    window.Fss4UX.register(function (u) {
        var S = u.win.Fss4ShuntRules, D = u.win.Fss4Dualstack;
        var el = u.el, btn = u.btn, row = u.row, box = u.box, line = u.line, stack = u.stack;
        var modes = [['2', '大陆白名单'], ['5', '全局代理'], ['3', '游戏模式'], ['1', 'GFW 黑名单']];
        var ingress = [['2', '大陆白名单'], ['5', '全量引流']];
        var allModes = [['7', '按规则分流']].concat(modes);
        var globalModes = [['follow', '跟随 IPv4'], ['node', '指定出口节点'], ['reject', '拒绝并回退 IPv4'], ['direct', '直连']];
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
                node.standalone = n.single === true && !n.blocked && !n.temporary && !n.dialerId && !n.dialerIdentity &&
                    (str(n.type) === '1' || (!u.lite && /^(6|7|9)$/.test(str(n.type))));
                return node;
            });
            var schema2 = str(fss.fss_data_schema || db.fss_data_schema) === '2';
            var sys = ref(schema2 ? fss.fss_node_current || db.fss_node_current : db.ssconf_basic_node, '',
                fss.fss_node_current_identity || db.fss_node_current_identity || db.fss_current_node_identity);
            m.unified = str(db.ss_basic_shunt_unified) === '1';
            // Only an old, empty binding means "use the original node". A missing
            // migrated binding or an orphaned identity always needs explicit repair.
            var raw = str(db.ss_basic_shunt_default_node), identity = str(db.ss_basic_shunt_default_node_identity);
            if (raw === 'FOLLOW' && (m.unified || identity)) raw = '';
            if (!raw && !m.unified && !identity) raw = 'FOLLOW';
            var fallback = savedRef(m, ref(raw, '', identity));
            fallback.front = savedRef(m, ref(db.ss_basic_shunt_default_dialer_node, '', db.ss_basic_shunt_default_dialer_node_identity));
            m.savedSystem = savedRef(m, sys);
            m.system = m.mode === '7' && m.unified ? fallback : m.savedSystem;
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
        function sourceView(m, r) {
            if (!S.ruleSourceView) return {kindLabel:'', label:title(m, r), shortCountText:'', examples:[], examplesText:'', description:'', countText:'', referenceSource:'', referenceDetail:'', referenceCount:null};
            return S.ruleSourceView(r, {manifestById: catalog.byId, customById: m.customById, rules: m.rules});
        }
        function front4Text(m, r) {
            if (r.action !== 'proxy') return '不适用（直连或拒绝）';
            if (r.front4Mode === 'none' || r.dialer_node_id === 'NONE') return '不使用前置';
            if (r.dialer_node_id) return nodeName(m, readRef(r, 'dialer_node'));
            return '继承节点前置';
        }
        function front6Text(m, r) {
            if (r.ipv6_mode === 'node') {
                if (r.front6Mode === 'none' || r.ipv6_dialer_node_id === 'NONE') return '不使用前置';
                if (r.ipv6_dialer_node_id) return nodeName(m, readRef(r, 'ipv6_dialer_node'));
                return '继承节点前置';
            }
            if (r.ipv6_mode === 'direct' || r.ipv6_mode === 'reject') return '不适用';
            return '继承 IPv4 路径前置';
        }
        function hitStatusFor(ruleId) {
            if (!S.ruleHitStatus) return null;
            var capable = typeof u.state.ruleHitRecord === 'function', record = null;
            if (capable) { try { record = u.state.ruleHitRecord(ruleId); } catch (_) { record = null; } }
            var epoch = {};
            try {
                var tp = u.win.Fss4Transport && u.win.Fss4Transport.getLastProbe;
                var probe = tp ? tp() : null;
                if (probe && probe.epoch) epoch = Object.assign({}, probe.epoch);
            } catch (_) {}
            var ev = u.evidence ? u.evidence() : {};
            if (ev && ev.loadedRevision != null && epoch.loadedRevision == null) epoch.loadedRevision = ev.loadedRevision;
            if (u.state.ruleHitEpoch) {
                var extra = typeof u.state.ruleHitEpoch === 'function' ? u.state.ruleHitEpoch() : u.state.ruleHitEpoch;
                if (extra) epoch = Object.assign(epoch, extra);
            }
            return S.ruleHitStatus(record, {ruleId: ruleId, capable: capable, epoch: epoch, now: Date.now(), maxAgeMs: 60000});
        }
        function hitTextFor(ruleId) {
            var h = hitStatusFor(ruleId);
            if (!h) return '未观测';
            if (h.state === 'observed') {
                return h.label + (h.lastHitAt ? ' · 最近命中 ' + stamp(h.lastHitAt / 1000) : ' · 最近命中时间未记录') +
                    (h.sampledAt ? ' · 采样 ' + stamp(h.sampledAt / 1000) : '');
            }
            return h.label + ' · ' + h.reason;
        }
        function sourceModalBox(m, r) {
            var v = sourceView(m, r), p = path(m, r);
            return box(line('匹配合集', v.kindLabel + ' · ' + v.label),
                v.description ? line('说明', v.description) : null,
                line('域名 / IP 数', v.countText),
                line('代表域名', v.examplesText),
                line('引用来源', v.referenceSource + (v.referenceDetail ? ' · ' + v.referenceDetail : '')),
                v.referenceCount !== null && r.preset ? line('引用规则', v.referenceCount + ' 条规则引用此合集') : null,
                line('IPv4 路径', p.v4), line('IPv4 前置', front4Text(m, r)),
                line('IPv6 路径', p.configured6 + (m.entry6 ? '' : ' · 未启用')), line('IPv6 前置', front6Text(m, r)),
                line('命中观测', hitTextFor(r.id)));
        }
        function sourceCardDetails(m, r) {
            var v = sourceView(m, r);
            function item(label, value) { return el('small', {style: {display: 'block'}}, label + '：' + value); }
            return el('details', {class: 'uxp-source'}, el('summary', {}, '合集与来源详情'),
                el('div', {}, item('匹配合集', v.kindLabel + ' · ' + v.label),
                    v.description ? item('说明', v.description) : null,
                    item('域名 / IP 数', v.countText),
                    item('代表域名', v.examplesText),
                    item('引用来源', v.referenceSource + (v.referenceDetail ? ' · ' + v.referenceDetail : '')),
                    item('IPv4 路径', r.enabled ? path(m, r).v4 : '已停用'),
                    item('IPv4 前置', front4Text(m, r)),
                    item('IPv6 路径', m.entry6 ? path(m, r).configured6 : '未启用'),
                    item('IPv6 前置', front6Text(m, r)),
                    item('命中观测', hitTextFor(r.id))));
        }
        function testRulePath(ruleId, overrides) {
            var ov = overrides || {}, m = snapshot(true), r = findId(m.rules, ruleId);
            if (!r && !ov.target) return notify('规则已变化，请重新选择。');
            var v = r ? sourceView(m, r) : null;
            var target = ov.target || (v && v.examples.length ? v.examples[0] : '') || (r ? title(m, r) : '');
            if (!target) return notify('该规则暂无可用测试域名或服务名。');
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
        function globalPath(m) {
            if (m.global6.mode === 'node') return chain(m, m.global6.node, null, '6');
            if (m.global6.mode === 'direct') return {text: '直连'};
            if (m.global6.mode === 'reject') return {text: '拒绝并回退 IPv4'};
            return {text: fallbackText(m, m.fallback)};
        }
        function fallbackText(m, fb) {
            return chain(m, fb, fb.front, '4').text;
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
            return result.items.filter(function (x) { return x.active; }).map(function (x) {
                return u.note(x.earlier.label + ' 在 ' + x.later.label + ' 前面，可能优先匹配相同目标。' +
                    (x.estimatedFromManifest ? '根据合集清单推断。' : ''), 'warn');
            });
        }

        function nodeIdentity(m, r, single) {
            var schema = str(u.fss().fss_data_schema) === '2' ? 2 : 1;
            var n = lookup(m, r);
            if (!n || n.temporary || (!n.shunt && !(single && n.standalone)) || !n.uid || !n.source || !n.identity || n.id !== r.id) return null;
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
            if (!r || !r.enabled) return '已停用的规则可在规则管理启用。';
            if (/^old_/.test(r.id)) return '原规则缺少稳定编号。';
            if (str(u.saved('ss_basic_enable')) !== '1' || m.mode !== '7') return '当前分流未运行。';
            if (r.action !== 'proxy' && (!m.entry6 || r.ipv6_mode !== 'node')) return '当前规则未指定代理节点。';
            return '当前出口节点缺少稳定身份，请重新选择。';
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
        function ruleEditor(id, choice) {
            var m = snapshot(), saved = snapshot(true), existing = id && findId(m.rules, id), savedRule = id && findId(saved.rules, id);
            var spec = choice || {};
            if (m.error) return u.toast(m.error);
            if (!existing || !savedRule) return notify('规则已变化，请重新选择。');
            var caps = retargetBranches(saved, savedRule);
            if (!caps.any) {
                var p0 = path(saved, savedRule);
                return u.modal(title(saved, savedRule), stack(
                    box(line('状态', savedRule.enabled ? '已启用' : '已停用'),
                        line('IPv4 路径', p0.v4), line('IPv6 路径', p0.v6)),
                    u.note(retargetBlockReason(saved, savedRule))),
                    [u.cancel(), btn('编辑规则', function () { editRule(id); }, 'primary')]);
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
                    sourceModalBox(m, r),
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
                    btn('测试路径', function () { testRulePath(r.id); }, 'sm link', {'aria-label': '测试路径 ' + title(m, r)}),
                    btn('编辑规则', function () { editRule(id); }, 'sm link'),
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

        function exitLabel(m) { return m.mode === '7' ? '未命中出口' : '当前节点'; }
        function exitText(m) { return m.mode === '7' ? fallbackText(m, m.fallback) : nodeName(m, m.savedSystem); }
        function modeText(m) { return m.mode === '7' ? '按规则分流 · ' + label(ingress, m.entry) : label(modes, m.mode); }
        function splitTarget(m) { return m.fallback.id === 'FOLLOW' ? m.savedSystem : m.fallback; }
        function exitValue(m, target, single) {
            return target.id === 'DIRECT' ? (!target.identity && !target.uid ? 'DIRECT' : null) : nodeIdentity(m, target, single);
        }
        function frontValue(m, front) {
            if ((front.id === '' || front.id === 'NONE') && !front.identity && !front.uid) return front.id;
            var n = lookup(m, front);
            return n && n.front ? nodeIdentity(m, front) : null;
        }
        function ruleError(m) {
            if (m.error) return m.error;
            if (!quota(m, m.rules).ok) return '分流规则数量或目标数超出限制';
            var invalid = first(m.rules, function (r) { return r.enabled && !path(m, r).valid; });
            return invalid ? title(m, invalid) + ' 的路径待修复' : '';
        }
        function exitError(m, multi, target, front) {
            if (!multi && target.id === 'DIRECT') return '请选择可用节点';
            if (multi) {
                var error = ruleError(m);
                if (error) return error;
                if (target.id === 'DIRECT') {
                    if (!exitValue(m, target)) return '原引用待核实，请重选出口';
                    if (!hasProxyRule(m, m.rules)) return '未命中直连至少需要一条启用的 IPv4 代理规则';
                } else if (frontValue(m, front) === null) return '请重新选择前置';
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
        function editorBase(m) {
            return S.sha256Hex([m.mode, m.entry, m.unified, m.entry6, m.global6, m.policy6, m.savedSystem,
                m.fallback, m.rules, m.customPresets, m.nodes, str(u.saved('ss_basic_enable')), deviceSummary(true)]);
        }
        function dispatch(data) {
            if (!u.state.nativeAction) return u.modal('设备未就绪', u.note('无法连接配置服务，请刷新后重试。'), [u.cancel()]);
            return u.state.nativeAction(data);
        }
        // A reciprocal swap is another independent action. Keep only a label
        // hint after a verified receipt, never a grant or reusable speed result.
        var previousSwap = null, checkNumber = 0;
        function simpleNode(m, n) {
            if (!n || m.nodes.filter(function (x) { return x.uid === n.uid; }).length !== 1) return false;
            var doc;
            try { doc = JSON.parse(S.base64DecodeUtf8(u.fss()['fss_node_' + n.id])); } catch (ignore) { return false; }
            return doc && /^[03458]$/.test(str(doc.type)) &&
                ['_dialer_proxy','_dialer_proxy_identity','_clash_dialer_proxy_raw','ss_obfs','v2ray_use_json','xray_use_json']
                    .every(function (key) { return /^(0|)$/.test(str(doc[key])); });
        }
        function switchPlan(backup) {
            var m = snapshot(true), split = m.mode === '7', fss = u.fss(), db = u.db();
            if (str(fss.fss_data_schema) !== '2' || str(db.ss_basic_enable) !== '1' || m.entry6 ||
                !/^[12357]$/.test(m.mode) || (split && (!m.unified || m.system.id === 'DIRECT' ||
                    m.fallback.front.id || m.fallback.front.identity))) return null;
            var selected = choose(m,backup.id), before = nodeIdentity(m,m.system), target = nodeIdentity(m,selected);
            if (!simpleNode(m,before) || !simpleNode(m,target) || before.uid === target.uid || before.id === target.id ||
                str(split ? db.ss_basic_shunt_default_node : fss.fss_node_current) !== before.id ||
                (split ? db.ss_basic_shunt_default_node_identity : fss.fss_node_current_identity) !== before.identity ||
                str(fss.fss_node_failover_backup) !== target.id || fss.fss_node_failover_identity !== target.uid ||
                target.uid !== backup.uid || exitError(m,split,m.system,ref('')) || exitError(m,split,selected,ref(''))) return null;
            return {before:before,target:target,label:exitLabel(m),from:nodeName(m,m.system),to:nodeName(m,selected),
                base:editorBase(m),split:split};
        }
        function speedRow(result, n) {
            var age = Math.floor(Date.now()/1000) - (result && result.at);
            if (!result || result.state !== 'done' || !/^SP_[A-Za-z0-9_-]{8,70}$/.test(result.requestId) ||
                !/^(google|gstatic|cloudflare)$/.test(result.url) || typeof result.at !== 'number' ||
                result.at !== Math.floor(result.at) || !(age >= 0 && age < 900) || !Array.isArray(result.results) ||
                result.total !== result.results.length || result.completed !== result.total) return null;
            var rows = result.results.filter(function (x) { return x && x.id === n.id; }), r = rows[0];
            var key = D.sha256Hex(JSON.stringify([n.id,n.uid,n.source,n.identity,n.blob]));
            return rows.length === 1 && r.binding === key && r.status === 'ok' && typeof r.ms === 'number' &&
                isFinite(r.ms) && r.ms === Math.floor(r.ms) && r.ms >= 0 ? r : null;
        }
        u.state.manualFailover = function (backup) {
            var state = u.state;
            function clear() {
                return u.route() === 'fail' && !u.items().length && !u.hasPrefs() &&
                    !(state.syncRequired && state.syncRequired()) && !(state.maintenancePending && state.maintenancePending()) &&
                    !(state.receipts && state.receipts().some(function (r) { return r.pending; }));
            }
            if (!clear() || !state.nativeAction || !state.speedRequest) return null;
            var plan = switchPlan(backup);
            if (!plan) return u.note('手动互换需要已启用的 IPv4 出口和两个身份已核对、无前置的测速节点。');
            var back = previousSwap && same(previousSwap.before,plan.target) && same(previousSwap.target,plan.before);
            function check() {
                var seq = ++checkNumber;
                function active() { return checkNumber === seq && u.route() === 'fail'; }
                function unchanged() { return active() && clear() && same(plan,switchPlan(backup)); }
                function unavailable() {
                    if (active()) u.modal('请先测速',u.note('请在 15 分钟内成功测试「' + plan.to + '」，再回到故障转移。'),
                        [u.cancel(),u.link('节点测速','speed')]);
                }
                if (!unchanged() || (state.maintenanceBlocked && state.maintenanceBlocked())) return u.toast('请先同步配置或核对任务。');
                u.modal('核对备用节点',u.note('正在读取最近一次测速…'),[u.cancel()],function () { checkNumber++; });
                return state.speedRequest('query',{requestId:''}).then(function (r) {
                    if (!active()) return;
                    if (!unchanged()) return u.modal('配置已变化',u.note('请重新核对备用节点。'),[u.cancel()]);
                    var measured = speedRow(r,plan.target);
                    if (!measured) return unavailable();
                    return dispatch({action:'manualFailover',title:back ? '确认切回原节点' : '确认主备互换',
                        label:back ? '切回并重启' : '切换并重启',
                        params:{before:plan.before,target:plan.target,front:'',sample:r.requestId},
                        canSwitch:function () { return unchanged() && !!speedRow(r,plan.target); },
                        details:stack(box(line(plan.label,plan.from + ' → ' + plan.to),line('新备用节点',plan.from),
                            line('备用测速',r.url + ' · ' + measured.ms + ' ms · ' + new Date(r.at*1000).toLocaleString()),
                            plan.split ? line('固定分流规则','保持不变') : null),
                            u.note('插件将重启，连接会短暂中断。切回时需重新测速并确认。','warn')),
                        onSuccess:function () { previousSwap = back ? null : {before:plan.before,target:plan.target}; }});
                },unavailable);
            }
            return row(u.link('节点测速','speed'),btn(back ? '核对并切回原节点' : '核对并切换备用',check,'sm ghost'));
        };
        // Local changes stay inside this dialog. Switching modes restores the saved
        // branch for that mode. Only the chosen branch is sent to the device.
        function exitEditor(switching, selected, uid) {
            var m = snapshot(true), baseline = editorBase(m), mode = m.mode, entry = m.entry;
            var split = splitTarget(m), single = m.savedSystem, front = m.fallback.front;
            var nodes = retargetableNodes(m);
            var fronts = [['', '继承节点前置'], ['NONE', '不使用前置']].concat(nodes.filter(function (pair) {
                return findId(m.nodes, pair[0]).front;
            }));
            if (selected != null) {
                var picked = choose(m, str(selected));
                if ((uid && uid !== picked.uid) || !nodeIdentity(m, picked, mode !== '7')) {
                    return u.modal('无法选择节点', u.note('节点身份已变化或不支持此模式。', 'warn'), [u.cancel(), u.link('节点库', 'nodes')]);
                }
                if (mode === '7') split = picked;
                else single = picked;
            }
            function draw(focus) {
                var multi = mode === '7', target = multi ? split : single;
                var direct = multi && target.id === 'DIRECT', dialer = multi && !direct ? front : ref('');
                var migration = multi && !m.unified;
                var landing = exitValue(m, target, !multi), hop = frontValue(m, dialer);
                var name = multi ? '未命中出口' : '当前节点';
                var error = exitError(m, multi, target, dialer);
                if (!first(allModes, function (o) { return o[0] === mode; }) ||
                    (multi && !first(ingress, function (o) { return o[0] === entry; }))) error = '请选择有效的模式和入口';
                var changed = migration || mode !== m.mode || (multi && entry !== m.entry) ||
                    !same(landing, exitValue(m, multi ? splitTarget(m) : m.savedSystem, !multi)) ||
                    (multi && !direct && !same(hop, frontValue(m, m.fallback.front)));
                var destination = !multi && landing && lookup(m, target).standalone ? nodeName(m, target) : chain(m, target, dialer, '4').text;
                var via6 = m.entry6 ? (m.global6.mode === 'follow' ? destination : globalPath(m).text) : '未启用';
                var widened = (multi ? entry : mode) === '5' && (m.mode === '7' ? m.entry : m.mode) !== '5';
                function summary() {
                    return stack(box(
                        switching ? line('使用方式', modeText(m) + ' → ' + modeText({mode:mode,entry:entry})) : null,
                        line(name, exitText(m) + ' → ' + destination),
                        line('IPv6', via6),
                        migration ? line('内部请求', nodeName(m, m.savedSystem) + ' → ' + destination) : null,
                        switching ? line('分流规则及前置', m.rules.length + ' 条 · ' + (multi ? '保留并使用' : '保留，暂停使用')) :
                            multi ? line('固定规则', '保持不变') : null,
                        switching ? line('设备例外', deviceSummary(true) + ' · 保留') : null),
                        widened ? u.note('入口将扩大到全部流量，请核对设备范围。', 'warn') : null,
                        direct ? u.note('未命中流量将直连，必须使用代理的内部请求将不可用。', 'warn') : null);
                }
                function preview() {
                    if (error || !changed) return;
                    if (baseline !== editorBase(snapshot(true))) return u.modal('配置已变化', u.note('请重新选择出口。'), [u.cancel()]);
                    var params = {target: landing, front: hop};
                    if (switching) { params.mode = mode; params.ingress = multi ? entry : m.entry; }
                    dispatch({action:switching ? 'mode' : 'exit', params:params,
                        title:switching ? '确认切换模式' : migration ? '确认统一出口' : '确认更换' + name,
                        details:summary(), label:'确认并应用'});
                }
                // An invalid original locator must not preselect its replacement.
                var options = multi ? nodes.concat([['DIRECT', '直连']]) : retargetableNodes(m, true);
                var key = multi ? 'shunt_default_target' : 'ssconf_basic_node';
                u.modal(switching ? '切换模式' : name, stack(
                    switching ? u.field('使用方式', select(allModes, mode, function (v) { mode = v; draw('ss_basic_mode'); }, 'ss_basic_mode')) : null,
                    switching && multi ? u.field('分流入口', select(ingress, entry, function (v) { entry = v; draw('ss_basic_shunt_ingress_mode'); }, 'ss_basic_shunt_ingress_mode')) : null,
                    u.field(name, select(options, landing ? target.id : '', function (v) {
                        if (multi) split = v === 'DIRECT' ? ref('DIRECT') : choose(m, v);
                        else single = choose(m, v);
                        draw(key);
                    }, key)),
                    multi && !direct ? u.field('前置', select(fronts, hop === null ? 'invalid' : dialer.id, function (v) {
                        front = !v || v === 'NONE' ? ref(v) : choose(m, v);
                        draw('shunt_default_dialer');
                    }, 'shunt_default_dialer')) : null,
                    error ? u.note(error, 'warn') : changed ? summary() : null),
                    [u.cancel(), error ? u.link('检查节点', 'nodes') : null,
                        btn(migration ? '预检统一出口' : '预检变更', preview, 'primary', {disabled:!!error || !changed})]);
                if (focus) u.focus('ux-' + focus);
            }
            draw();
        }
        u.state.openExit = function (id, uid) { exitEditor(false, id, uid); };
        u.state.openMode = function () { exitEditor(true); };
        u.state.openPower = function () {
            var m = snapshot(true), enabled = str(u.saved('ss_basic_enable', '0')), stopping = enabled === '1';
            if (!stopping && enabled !== '0') return u.modal('服务状态待核实', u.note('请刷新配置后重试。'), [u.cancel()]);
            if (!stopping && !m.nodes.length) return u.modal('添加首个节点', u.note('请先添加或导入节点。'),
                [u.cancel(), u.link('新增节点', 'config'), u.link('导入节点', 'imports')]);
            if (!stopping && !canEnable(m)) return u.modal('启动前检查', u.note('请核对当前出口和分流规则。', 'warn'),
                [u.cancel(), u.link('查看规则', 'rules'), btn('选择出口', function () { u.state.openExit(); }, 'primary')]);
            dispatch({action:'power', params:{enable:stopping ? '0' : '1', target:stopping ? '' : exitValue(m, m.system, m.mode !== '7')},
                title:stopping ? '停用服务' : '启用服务', label:stopping ? '确认停用' : '确认启用',
                details:stack(box(line('使用方式', modeText(m)), line(exitLabel(m), exitText(m)), line('设备范围', deviceSummary(true))),
                    stopping ? u.note('受管设备会停止代理，配置和草稿保留。', 'warn') :
                    m.mode === '7' && !m.unified ? u.note('按原配置启动，内部请求尚未切换到未命中出口。') : null)});
        };

        function createId(prefix) {
            if (!u.win.crypto || !u.win.crypto.getRandomValues) return '';
            var bytes = new Uint8Array(12), hex = '';
            u.win.crypto.getRandomValues(bytes);
            for (var i = 0; i < bytes.length; i++) hex += ('0' + bytes[i].toString(16)).slice(-2);
            return prefix + hex;
        }
        function notify(text) {
            return u.modal('请检查设置', u.note(text, 'warn'), [u.cancel()]);
        }
        function needsMigration(m) {
            return m.mode === '7' && str(u.saved('ss_basic_enable')) === '1' && !m.unified;
        }
        function migrationPrompt() {
            return u.modal('统一出口', u.note('请先确认未命中出口，再调整运行中的分流规则。'),
                [u.cancel(), btn('查看出口', function () { u.state.openExit(); }, 'primary')]);
        }
        function ruleTools(m, r, index, length) {
            function act(op, label, disabled) {
                return btn(label, function () { changeRule(r.id, op); }, 'sm link',
                    {disabled:!!disabled, 'aria-label':label + ' ' + title(m, r)});
            }
            return tools(btn('编辑规则', function () { editRule(r.id); }, 'sm link'),
                act('up', '上移', !index), act('down', '下移', index === length - 1),
                r.enabled ? act('disable', '停用') : act('enable', '启用'), act('delete', '删除'));
        }
        function changeRule(id, op) {
            var m = snapshot(true), rows = m.rules.slice(), r = findId(rows, id), index = rows.indexOf(r);
            if (!r || m.error) return notify(m.error || '规则已变化，请重新选择。');
            var next = copy(r);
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
            submitRule(m, {op:op, id:id}, rows, next);
        }
        function submitRule(m, params, rows, r) {
            if (needsMigration(m)) return migrationPrompt();
            if (first(u.items(), function (it) { return it.scope === 'paths' && it.objectId === r.id; }))
                return notify('请先处理这条规则的待应用修改。');
            if (guard(m, rows)) return notify('请保留一条启用的 IPv4 代理规则，或先将未命中出口改为代理节点。');
            var problem = ruleError(Object.assign({}, m, {rules:rows}));
            if (problem) return notify(problem);
            var op = params.op, label = ({new:'新增', edit:'修改', delete:'删除', up:'上移', down:'下移', enable:'启用', disable:'停用'})[op];
            var before = findId(m.rules, r.id), after = findId(rows, r.id);
            var from = before && path(m, before), to = after && path(m, after);
            function delta(k) {
                if (!from || !to || from[k] === to[k]) return (to || from)[k];
                return from[k] + ' → ' + to[k];
            }
            var index = after ? rows.indexOf(after) : m.rules.indexOf(before);
            dispatch({action:'rule',params:params,title:label + '规则 · ' + title(m, r),
                details:stack(box(line('优先级', (op === 'up' || op === 'down' ? (m.rules.indexOf(before)+1) + ' → ' : '') + (index+1)),
                    line('IPv4',delta('v4')),line('IPv6',delta('v6')),line('未命中出口', fallbackText(m,m.fallback))),
                    m.mode !== '7' ? u.note('保存到分流方案，当前单节点模式不变。') :
                        !effective(m,rows) ? u.note('所有分流流量将使用未命中出口。', 'warn') : null,
                    overlaps(m, rows)),
                label:m.mode === '7' && str(u.saved('ss_basic_enable')) === '1' ? '确认并应用' : '确认保存',
                onSuccess:function () { focused = r.id; if (u.route() !== 'rules') u.go('rules'); }});
        }
        // Editing a branch always binds it to the complete saved identity. Null
        // means preserve the original branch byte-for-byte, including inactive IPv6.
        function editRule(id, presetId) {
            var m = snapshot(true), baseline = editorBase(m), orig = id && findId(m.rules,id);
            if (m.error || (id && !orig)) return notify(m.error || '规则已变化，请重新选择。');
            if (!orig && m.rules.length >= 16) return notify('最多保留 16 条规则。');
            var sources = m.sources.map(function (s) { return [s.id, s.label]; });
            var opts = retargetableNodes(m), fronts = [['','继承节点前置'],['NONE','不使用前置']].concat(opts.filter(function (p) {
                return findId(m.nodes,p[0]).front;
            }));
            var selected = orig ? orig.preset : presetId || '';
            var r = orig ? copy(orig) : D.normalizeRule({id:createId('u'),preset:selected,enabled:'1',ipv6_mode:'inherit'},1);
            var op4 = orig ? r.action : 'proxy', op6 = orig ? r.ipv6_mode : 'inherit';
            var target4 = orig && op4 === 'proxy' ? readRef(r,'target_node') : ref('');
            var dialer4 = readRef(r,'dialer_node'), target6 = readRef(r,'ipv6_node'), dialer6 = readRef(r,'ipv6_dialer_node');
            var changed4 = !orig, changed6 = !orig;
            function draw(focus) {
                var candidate = copy(r), proxy = op4 === 'proxy', six = op6 === 'node';
                var f4 = proxy ? frontValue(m, dialer4) : '', f6 = six ? frontValue(m, dialer6) : '';
                var n4 = proxy ? nodeIdentity(m,target4) : op4 === 'direct' ? 'DIRECT' : 'REJECT';
                var n6 = six ? nodeIdentity(m,target6) : '';
                candidate.preset = selected;
                candidate.action = op4;
                writeRef(candidate, 'target_node', proxy ? target4 : ref(n4));
                writeRef(candidate, 'dialer_node', proxy ? dialer4 : ref(''));
                candidate.ipv6_mode = op6;
                if (six) {
                    writeRef(candidate, 'ipv6_node', target6);
                    writeRef(candidate, 'ipv6_dialer_node', dialer6);
                }
                var result = path(m,candidate);
                var error = !orig && !selected ? '请选择合集' :
                    changed4 && (!n4 || f4 === null || ['proxy','direct','reject'].indexOf(op4)<0) ? '请选择 IPv4 出口及前置' :
                    changed6 && ((six && !n6) || f6 === null || ['inherit','node','reject'].indexOf(op6)<0) ? '请选择 IPv6 出口及前置' :
                    !result.valid ? result.error || '合集不可用' : '';
                function change(key, callback) {
                    return function (v) {
                        callback(v);
                        if (key.indexOf('ipv6') >= 0) changed6 = true;
                        else changed4 = true;
                        draw(key);
                    };
                }
                function submit() {
                    if (error || !(changed4 || changed6)) return;
                    if (!orig && !(u.win.crypto && u.win.crypto.getRandomValues)) return notify('请使用支持安全随机数的浏览器。');
                    if (baseline !== editorBase(snapshot(true))) return notify('配置已变化，请重新选择规则。');
                    var params = {id:candidate.id,op:orig ? 'edit' : 'new',
                        ipv4:changed4 ? {target:n4,front:f4} : null,
                        ipv6:changed6 ? {mode:op6,target:n6,front:f6} : null};
                    var rows = m.rules.slice();
                    if (orig) rows[rows.indexOf(orig)] = candidate;
                    else { params.preset = selected; rows.push(candidate); }
                    submitRule(m,params,rows,candidate);
                }
                u.modal(orig ? '编辑规则 · ' + title(m,r) : '新增分流规则', stack(
                    !orig ? u.field('选择合集',select(sources,selected,function (v) {
                        selected = v; draw('shunt_rule_source');
                    },'shunt_rule_source')) : null,
                    sourceModalBox(m, candidate),
                    u.field('IPv4 动作',select([['proxy','指定节点'],['direct','直连'],['reject','拒绝']],op4,
                        change('shunt_rule_action',function (v) {op4 = v;}),'shunt_rule_action')),
                    proxy ? u.grid(
                        u.field('IPv4 出口',select(opts,n4 ? target4.id : '',change('shunt_rule_target',function (v) {target4=choose(m,v);}), 'shunt_rule_target')),
                        u.field('IPv4 前置',select(fronts,f4===null ? 'invalid' : dialer4.id,change('shunt_rule_dialer',function (v) {dialer4=choose(m,v);}), 'shunt_rule_dialer'))) : null,
                    m.entry6 ? u.field('IPv6 动作',select([['inherit','继承'],['node','指定节点'],['reject','拒绝']],op6,
                        change('shunt_rule_ipv6_mode',function (v) {op6 = v;}),'shunt_rule_ipv6_mode')) : null,
                    m.entry6 && six ? u.grid(
                        u.field('IPv6 出口',select(opts,n6 ? target6.id : '',change('shunt_rule_ipv6_node',function (v) {target6=choose(m,v);}), 'shunt_rule_ipv6_node')),
                        u.field('IPv6 前置',select(fronts,f6===null ? 'invalid' : dialer6.id,change('shunt_rule_ipv6_dialer',function (v) {dialer6=choose(m,v);}), 'shunt_rule_ipv6_dialer'))) : null,
                    error ? u.note(error,'warn') : box(line('IPv4',result.v4),line('IPv6',result.v6))),
                    [orig ? btn('测试路径', function () { testRulePath(candidate.id); }, 'sm link', {'aria-label': '测试路径 ' + title(m, candidate)}) : null,
                        u.cancel(),btn('预检规则', submit, 'primary', {disabled:!!error || !(changed4 || changed6)})]);
                if (focus) u.focus('ux-'+focus);
            }
            draw();
        }
        u.state.addRule = function (presetId) { editRule(null, presetId); };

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
                var sv = sourceView(m, r);
                var identity = el('div', {class: 'uxp-identity'},
                    el('span', {class: 'uxp-badge tone' + (i % 3)}, icon(r.preset)),
                    el('div', {},
                        el('b', {}, name, dirty ? ' ' : '', dirty ? u.tag('待应用', 'ok') : null),
                        el('small', {}, r.enabled ? '优先级 ' + (i + 1) : '已停用'),
                        el('small', {class: 'uxp-source-summary'}, sv.kindLabel + ' · ' + sv.shortCountText),
                        el('small', {class: 'uxp-examples'}, '代表 ' + (sv.examples[0] || '无可用域名')),
                        sourceCardDetails(m, r),
                        tools(btn('测试路径', function () { testRulePath(r.id); }, 'sm link',
                            {'aria-label': '测试路径 ' + name, 'data-ux-field': 'test-path-' + r.id, disabled: !!m.error})),
                        u.route() === 'rules' ? ruleTools(saved, sr, i, m.rules.length) : null,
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
        function serviceSummary(m, editing) {
            var count = effective(m, m.rules), q = quota(m, m.rules);
            return row(h3('服务路径', u.tag(count + ' 条有效'),
                editing ? u.tag(q.configuredTargets + ' / 8 目标') : null),
                editing ? null : u.link('管理规则', 'rules'));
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
            function hero(name, value, hint, fn, key) {
                return btn([el('span', {}, name), el('strong', {}, value), el('small', {}, hint)], fn, 'uxp-slot',
                    {'aria-label': name, 'data-ux-field': key});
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
                    hero(exitLabel(saved), exitText(saved), multi && !saved.unified ? '待统一 · 查看变更' : '更换节点',
                        function () { u.state.openExit(); }, multi ? 'shunt_default_target' : 'ssconf_basic_node'),
                    hero('使用方式', modeText(saved), '切换模式', u.state.openMode, 'ss_basic_mode'),
                    hero('设备范围', deviceSummary(true), u.state.devicePorts ? u.state.devicePorts(true) : '协议待核实',
                        function () { u.go('devices'); }))),
                multi ? serviceSummary(m, false) : null,
                multi && !saved.error ? routeTable(m, saved) : null);
        }
        function canEnable(m) {
            if (m.mode !== '7') return D.SINGLE_MODES.indexOf(m.mode) >= 0 &&
                !exitError(m, false, m.savedSystem, ref(''));
            if (['2', '5'].indexOf(m.entry) < 0 || exitError(m, true, splitTarget(m), m.fallback.front)) return false;
            return m.unified || (!!nodeIdentity(m, m.savedSystem) && !exitError(m, false, m.savedSystem, ref('')));
        }
        function welcome() {
            var m = snapshot(true), empty = !m.nodes.length;
            var active = u.saved('ss_basic_enable', '0') === '1';
            return stack(u.top(empty ? '从添加节点开始' : '当前方案概览', ''),
                box(row(el('b', {}, '添加或导入节点'),
                    tools(u.link('新增节点', 'config'), u.link('导入节点', 'imports'), u.link('订阅档案', 'profiles')))),
                empty ? null : box(
                    line('使用方式', row(modeText(m), btn('切换模式', u.state.openMode, 'sm link'))),
                    line(exitLabel(m), row(exitText(m), btn('选择出口', function () { u.state.openExit(); }, 'sm link'))),
                    line('设备范围', row(deviceSummary(true), u.link('查看入口', 'devices'))),
                    line('业务 IPv6', m.entry6 ? '开启' : '关闭')),
                !empty && !canEnable(m) ? u.note('请检查当前出口和分流规则。', 'warn') : null,
                empty ? null : row(u.link('返回概览', 'home'),
                    active ? u.link('管理规则', 'rules') : btn('启用服务', u.state.openPower, 'primary')));
        }
        var handled = null;
        function rules() {
            var saved = snapshot(true), m = snapshot(false), p = u.params(), multi = saved.mode === '7';
            if (saved.error) return stack(u.top('分流与出口', '规则载入异常'), u.note(saved.error, 'warn'), u.link('检查备份', 'backup'));
            if (p !== handled && (p.preset || p.focus)) {
                handled = p;
                var focusId = '';
                if (p.focus && p.focus.indexOf('ux-path-') === 0) {
                    try { focusId = decodeURIComponent(p.focus.slice(8)); } catch (_) { focusId = ''; }
                }
                var hit = focusId ? findId(m.rules, focusId) : first(m.rules, function (x) { return x.preset === p.preset; });
                if (hit) {
                    focused = hit.id;
                    u.win.setTimeout(function () { if (u.route() === 'rules') u.focus(focusKey(hit.id)); }, 0);
                }
            }
            return stack(u.top('分流与出口', '', btn('新增规则', function () { editRule(); }, 'primary sm', fieldId('open_new_shunt_rule_editor'))),
                box(line('使用方式', row(modeText(saved), btn('切换模式', u.state.openMode, 'sm link', {'data-ux-field': 'ss_basic_mode'}))),
                    line(exitLabel(saved), row(exitText(saved),
                        btn(multi && !saved.unified ? '统一出口' : '更换节点', function () { u.state.openExit(); },
                            'sm link', {'data-ux-field':multi ? 'shunt_default_target' : 'ssconf_basic_node'})))),
                multi ? serviceSummary(m, true) : u.note('单节点模式下仅保存分流方案。'),
                routeTable(m, saved),
                multi ? overlaps(m, m.rules) : null,
                multi && guard(m, m.rules) ? u.note('未命中直连至少需要一条启用的 IPv4 代理规则，请更换出口。', 'warn') : null,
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
                    line(exitLabel(m), exitText(m)),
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
                    line(exitLabel(m), exitText(m)), line('启用规则', q.enabledRows + ' / ' + q.storedRows),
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
        function compiler(m, overrides, assetMaterials) {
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
            if (assetMaterials) options.assetMaterials = assetMaterials;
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
            return stack(u.state.familyPage ? u.state.familyPage('dual') : u.top('IPv6', '', u.compat('dual', null, '在兼容管理中修改 IPv6', 'ghost sm')),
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
        function presetUses(m,id) {
            return m.rules.filter(function (r) { return r.preset === id; });
        }
        function savePreset(m,params,baseline) {
            if (baseline !== editorBase(snapshot(true))) return notify('配置已变化，请重新选择合集。');
            var uses = presetUses(m,params.id), active = uses.some(function (r) {return r.enabled;});
            if (active && needsMigration(m)) return migrationPrompt();
            var old = findId(m.customPresets,params.id);
            if (params.op === 'delete' && uses.length) return notify('请先移除引用此合集的规则。');
            var running = active && m.mode === '7' && str(u.saved('ss_basic_enable')) === '1';
            var name = params.op === 'delete' ? old.label : params.label;
            dispatch({action:'preset',params:params,title:({new:'新增',edit:'修改',delete:'删除'})[params.op]+'合集 · '+name,
                details:stack(box(old ? line('原合集',describePreset(old)) : null,
                    params.op !== 'delete' ? line('变更后',describePreset(params)) : null,
                    line('关联规则',uses.length ? uses.map(function (r) {return title(m,r)+(r.enabled?'':'（停用）');}).join('、') : '无'),
                    running ? line('更新范围', (m.entry6 ? 'IPv4、IPv6' : 'IPv4') + ' 与 DNS') : line('运行影响','仅保存合集'))),
                label:running?'确认并应用':'确认保存',
                onSuccess:function () { selectedPreset=params.op==='delete'?'':params.id; }});
        }
        function presetEditor(id) {
            var m=snapshot(true), original=id && findId(m.customPresets,id), baseline=editorBase(m);
            if (m.error || (id && !original)) return notify(m.error || '合集已变化，请重新选择。');
            var item=original || {id:createId('custom_'),label:'',description:'',domain_b64:'',ip_b64:'',policy:'proxy'};
            var name=u.input(item.label,null,Object.assign(fieldId('shunt_custom_name'),{maxlength:64}));
            var desc=u.input(item.description,null,Object.assign(fieldId('shunt_custom_desc'),{maxlength:256}));
            var policy=select([['proxy','代理'],['direct','直连'],['neutral','手动指定']],item.policy,null,'shunt_custom_policy');
            function area(value,key) {
                return el('textarea',Object.assign({value:S.base64DecodeUtf8(value),rows:5,spellcheck:'false'},fieldId(key)));
            }
            var domains=area(item.domain_b64,'shunt_custom_domain'), ips=area(item.ip_b64,'shunt_custom_ip');
            var error=el('div',{role:'alert',class:'warn'});
            function issue(message) {error.textContent=message;}
            function submit() {
                if (!item.id) return issue('请使用支持安全随机数的浏览器。');
                var label=name.value.trim(), description=desc.value.trim();
                if (!label || /[\x00-\x1f|\x7f]/.test(label+description)) return issue('请检查名称和描述');
                if (m.customPresets.some(function (p) {return p.id!==item.id && p.label===label;})) return issue('合集重名，请修改名称');
                var d=S.parseDomainRulesText(domains.value), ip=S.parseIpRulesText(ips.value);
                if (!d.valid || !ip.valid) return issue((!d.valid?'域名':'IP')+' 第 '+(!d.valid?d:ip).invalidLines[0].line+' 行格式有误');
                if (!d.uniqueCount && !ip.uniqueCount) return issue('至少填写一个域名或 IP');
                if (d.total!==d.uniqueCount || ip.total!==ip.uniqueCount) return issue('请先移除重复条目');
                var params={op:original?'edit':'new',id:item.id,label:label,description:description,
                    policy:policy.value,domains:d.canonicalEntries,ips:ip.canonicalEntries};
                var next=m.customPresets.filter(function (p) {return p.id!==item.id;}).concat([params]);
                if (!S.verifyCustomPresetsQuota(next).ok) return issue('合集超过 24 组或编码容量限制。');
                if (same(original,S.serializeCustomPreset(params))) return issue('尚未修改');
                savePreset(m,params,baseline);
            }
            u.modal(original?'编辑合集':'新增合集', stack(
                u.grid(u.field('合集名称',name),u.field('建议动作',policy)),u.field('描述',desc),
                u.field('域名（每行一条）',domains,'example.org · full:example.org · keyword:example'),
                u.field('IP 或 CIDR（每行一条）',ips),error),
                [u.cancel(),btn('预检合集',submit,'primary')]);
        }
        u.state.editPreset = function () { presetEditor(selectedPreset || undefined); };
        var selectedPreset = '', customParams = null;
        function custom() {
            var m = snapshot(true), list = m.customPresets, cp = u.params();
            if (m.error) return stack(u.top('定制规则', '规则载入异常'), u.note(m.error, 'warn'));
            if (cp !== customParams) {
                customParams = cp;
                if (cp.preset && own(m.customById, cp.preset)) selectedPreset = cp.preset;
            }
            var selected = findId(list, selectedPreset) || list[0], capacity = S.verifyCustomPresetsQuota(list);
            var uses = selected ? presetUses(m,selected.id) : [], baseline=editorBase(m);
            selectedPreset = selected ? selected.id : '';
            return stack(u.top('定制规则', '', btn('新增合集',function () {presetEditor();},'primary sm',
                    {disabled:list.length>=24,'data-ux-field':'open_shunt_custom_presets_manager'})),
                u.note(list.length + ' / 24 组 · 编码体积 ' + capacity.payloadBytes + ' / 65,515 字节' +
                    (capacity.warn ? ' · 接近上限' : ''), capacity.warn ? 'warn' : ''),
                selected ? box(
                    u.field('查看合集', select(list.map(function (p) { return [p.id, p.label]; }),
                        selected.id, function (v) { selectedPreset = v; u.render(); }, 'shunt_custom_pick')),
                    line('匹配内容', describePreset(selected)),
                    selected.description ? line('描述', selected.description) : null,
                    line('引用规则', uses.length ? uses.length + ' 条' : '未使用'),
                    tools(uses.length ? u.link('定位分流规则','rules',{preset:selected.id}) : null,
                        btn('添加到分流',function () {u.state.addRule(selected.id);},'primary sm'),
                        btn('编辑合集',function () {presetEditor(selected.id);},'ghost sm'),
                        btn('删除合集',function () {savePreset(m,{op:'delete',id:selected.id},baseline);},'ghost sm',
                            Object.assign(fieldId('shunt_custom_delete'),{disabled:!!uses.length})))) :
                    u.note('暂无定制合集'),
                u.link('返回规则与出口', 'rules'));
        }

        u.state.pathModel = function (savedOnly) { return snapshot(!!savedOnly); };
        u.state.pathChanges = function (changes) {
            var m = snapshot(false), saved = snapshot(true), kept = [];
            kept.push(exitLabel(saved) + ' ' + exitText(saved));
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
        u.page('home', home);
        u.page('status', status);
        u.page('welcome', welcome);
        u.page('rules', rules);
        u.page('custom', custom);
        u.page('flow', flow);
        u.page('dual', dual);
    });
})();
