/* UX-G4 · honest read-only maintenance overview + client-side backup inspector.
 * All destructive/system maintenance actions link directly to classic management (no fake two-step previews). */
(function () {
    'use strict';
    window.Fss4UX.register(function (u) {
        var w = u.win, S = u.state, B = w.Fss4BackupUi, C = w.Fss4CronCore, M = w.Fss4Maintenance;
        var el = u.el, stack = u.stack, row = u.row, box = u.box, line = u.line, btn = u.btn;
        var resources = [['gfwlist', 'GFWList'], ['chnlist', 'CHNList'], ['chnroute', 'CHNRoute']];
        var exportTypes = [['legacy', '旧版兼容配置', '1'], ['json', '新版 JSON 配置', '12'], ['package', '打包插件', '2']];
        var serial = 0;
        function fieldId(key) { return {'data-ux-field': key, id: 'ux-' + key}; }
        function heading(text) { return el('h3', {}, text); }
        function muted(text) { return el('span', {class: 'sub'}, text); }
        function taskLink() { return u.link('记录与回退', 'main'); }
        function safeVersion(value) {
            return /^[a-zA-Z0-9.+_ -]{1,64}$/.test(String(value || '')) ? String(value) : '未读取';
        }
        function listTitle(kind) {
            var item = resources.filter(function (r) { return r[0] === kind; })[0];
            return item ? item[1] : '';
        }
        function count(value) {
            return /^(?:\d{1,12}|\d{1,3}(?:,\d{3}){1,3})$/.test(String(value)) ? String(value) : '';
        }
        function savedVal(key, fallback) { return String(u.saved(key, fallback)); }
        function resourceStats(key, fallback) {
            var legacy = w.fss4_legacy_rule_stats || {};
            return u.saved(key, legacy[key] == null ? fallback : legacy[key]);
        }
        function ruleInfo(kind) {
            var parts = [], version = safeVersion(resourceStats('update_' + kind));
            if (version !== '未读取') parts.push(version);
            function add(key, fallback, unit) {
                var amount = count(resourceStats(key, fallback));
                if (amount !== '') parts.push(amount + unit);
            }
            if (kind === 'chnroute') {
                add('chnroute_numbers', w.chnl, ' 段');
                add('chnroute_ips', w.chnn, ' 个 IP');
            } else add(kind + '_numbers', kind === 'gfwlist' ? w.gfwl : w.cdnn, ' 条域名');
            return parts.length ? parts.join(' · ') : '暂无统计';
        }
        function update() {
            var arch = safeVersion(w.PKG_ARCH || u.saved('ss_basic_pkg_arch', ''));
            var schedule = {}, bundled = Array.isArray(w.SHUNT_PRESET_MANIFEST) ? w.SHUNT_PRESET_MANIFEST : [];
            var bundledInfo = M.loadShuntManifestResources(bundled, {pluginVersion: u.saved('ss_basic_version_local', '')});
            var digest = bundledInfo ? bundledInfo.localDigest.slice(0, 12) : '';
            function software(name, key, source, url, field, title) {
                var version = safeVersion(u.saved(key, ''));
                return stack(row(el('b', {}, name + ' · ' + version),
                    u.compat('update', field, title, 'ghost sm')),
                row(muted(source + (arch === '未读取' ? '' : ' · ' + arch)),
                    el('a', {class: 'link sm', href: url, target: '_blank', rel: 'noopener noreferrer'}, '变更记录 ↗')));
            }
            schedule.ss_basic_rule_update = savedVal('ss_basic_rule_update', '0');
            schedule.ss_basic_rule_update_time = savedVal('ss_basic_rule_update_time', '4');
            resources.forEach(function (r) {
                var key = 'ss_basic_' + r[0] + '_update';
                schedule[key] = savedVal(key, '1');
            });
            var plan = M.extractSchedule(schedule), enabled = plan.enabled, selected = plan.selected.map(listTitle);
            return stack(u.top('版本与规则', '', u.compat('update', null, '在兼容管理中更新', 'primary sm')),
                box(stack(software('Fancyss Horizon', 'ss_basic_version_local', '本机插件',
                    'https://github.com/astralmagic/Fancyss-Horizon/blob/next/4.0/Changelog.txt', 'update_ss()', '更新插件'),
                software('Xray', 'ss_basic_xray_version', '本机核心',
                    'https://github.com/XTLS/Xray-core/releases', 'xray_binary_update', '更新 Xray'))),
                heading('规则数据'),
                box(resources.map(function (r) {
                    return line(r[1], ruleInfo(r[0]));
                }), line('内置分流清单', digest ? safeVersion(u.saved('ss_basic_version_local', '')) + ' · ' + bundledInfo.items.length + ' 组 · ' + digest + '…' : '随包更新 · 暂无清单')),
                box(line('自动更新规则', enabled ? '每天 ' + plan.hour + ' 时' : '已关闭'),
                    enabled ? line('更新范围', selected.join('、') || '未选择') : null),
                u.tools(u.compat('update', 'updatelist(2)', '立即更新规则', 'ghost'),
                    u.link('内置合集', 'library'), taskLink()));
        }

        function cronSchedule() {
            var schedule = {};
            S.catalog.forEach(function (f) {
                if (f.p !== 'cron' || !f.k) return;
                if (f.raw === 'ss_basic_custom') {
                    schedule[f.raw] = C.decodeCustomHoursField(u.saved(f.raw, ''));
                } else schedule[f.raw] = savedVal(f.raw, f.v);
            });
            var zone = S.routerTimezone || w.timezone || w.time_zone;
            var tz = typeof zone === 'string' && zone.trim() ? zone.trim() : 'unavailable';
            return {input: schedule, validation: C.validateCronSchedule(schedule), next: C.computeNextRun(Date.now(), tz, schedule)};
        }
        function cron() {
            var view = cronSchedule(), v = view.validation, n = view.next;
            return stack(u.top('定时重启', '已保存计划', u.compat('cron', 'set_cron(1)', '在兼容管理中修改', 'primary sm')),
                box(line('当前计划', v.ok ? n.humanSchedule : '时间待修正'),
                    line('路由器时区', n.tzKnown ? n.routerTimezone : '未读取路由器时区'),
                    line('下一次执行', !v.ok ? '待修正' : !n.enabled ? '不执行' : n.nextRun ? n.nextRun.formatted : '暂时无法计算'),
                    v.mode === '3' && Number(view.input.ss_basic_day) > 28 ? u.note('短月没有所选日期时跳过，不提前到月底。') : null,
                    v.errors.map(function (e) { return u.note(e.message, 'warn'); })),
                u.tools(u.compat('cron', null, '修改计划或立即重启', 'ghost'), taskLink()));
        }
        function core() {
            var m = S.pathModel ? S.pathModel(true) : null;
            var enabled = savedVal('ss_basic_shunt_hot_reload', '0') === '1';
            var skipped = C.STARTUP_SKIP_FIELDS.filter(function (key) { return savedVal(key, '0') === '1'; });
            return stack(u.top('性能与启动', '下次启动生效', u.compat('core', null, '在兼容管理中修改', 'primary sm')),
                u.readonlyForm('core'),
                box(line('分流热重载', enabled ? '已开启' : '已关闭'),
                    line('跳过启动检查', skipped.length + ' / 4'),
                    skipped.length ? u.note('跳过启动检查可能导致网络或出口异常无法及时暴露。', 'warn') : null),
                u.tools(u.link('检测设置', 'checks'), taskLink()));
        }

        function savedKv() { return Object.assign({}, u.db(), u.fss(), S.savedAclKv ? S.savedAclKv() || {} : {}); }
        function formatLabel(kind) {
            return kind === 'json' ? '新版 JSON 配置' : kind === 'legacy' ? '旧版兼容配置' : '插件安装包';
        }
        function delta(a, b) { return a + ' → ' + b; }
        function enabledText(v) { return v === '1' || v === true ? '开启' : '关闭'; }
        function binding(x) {
            var labels = {empty: '未设', follow: '跟随系统', fixed: '指定节点', inherit: '继承',
                none: '禁用', direct: '直连', reject: '拒绝'};
            return x && Object.prototype.hasOwnProperty.call(labels, x.binding) ? labels[x.binding] : '待确认';
        }
        function profile(p) { return count(p.profileCount) + ' 个档案' + (p.hasLegacyLinks ? '，含旧版订阅' : ''); }
        function plans(p) { return '重启' + enabledText(p.cronRebootEnabled) + '、更新' + enabledText(p.ruleUpdateEnabled); }
        function dnsLabel(v) { return v === '1' ? 'ChinaDNS' : v === '2' ? 'SmartDNS' : '待确认'; }
        function restoreSummary(p) {
            var d = p.diff, r = d.rolesAndRouting, ids = p.identities || {}, profiles = d.subscriptions;
            var acl = S.aclPreview && S.aclPreview(true);
            return stack(
                box(line('文件格式', formatLabel(p.format)), line('来源版本', safeVersion(p.sourceVersion)),
                    line('存储格式', '第 ' + count(p.storageSchema) + ' 版'),
                    line('目标环境', u.lite ? 'Lite · 检查受限协议' : 'Full'),
                    line('文件 SHA-256', p.fileDigest)),
                box(line('节点', delta(count(d.nodes.countBefore), count(d.nodes.countAfter))),
                    line('分流规则', delta(count(r.rulesCountBefore), count(r.rulesCountAfter))),
                    line('未命中出口', delta(binding(r.fallbackBefore), binding(r.fallbackAfter))),
                    line('兜底前置', delta(binding(r.frontBefore), binding(r.frontAfter))),
                    line('业务 IPv6', delta(enabledText(r.ipv6EnabledBefore), enabledText(r.ipv6EnabledAfter))),
                    line('设备例外', delta(acl && acl.ok ? count(acl.rows.length) : '待核实', count(d.acl.after.rowCount))),
                    line('DNS 主方案', delta(dnsLabel(d.dns.planBefore), dnsLabel(d.dns.planAfter))),
                    line('订阅', delta(profile(profiles.before), profile(profiles.after))),
                    line('计划', delta(plans(profiles.before), plans(profiles.after)))),
                line('节点身份', count(ids.missingCount) + ' 个缺失 · ' + count(ids.conflictCount) + ' 个冲突'),
                p.quarantinedNodeIds.length ? u.note('有 ' + p.quarantinedNodeIds.length + ' 个节点在目标环境受限，恢复后需核对。', 'warn') : null,
                p.losses.length ? u.note('存在 ' + p.losses.length + ' 项不可直接迁移的设置。', 'warn') : null);
        }
        function restoreInspect(p, expected) {
            if (!p || !p.ok || !p.readable || !p.diff || !p.fileDigest || !p.candidateDigest) {
                return u.modal('无法读取备份', u.note(p && p.format === 'package' ?
                    '所选文件为安装包，不能用于配置恢复。' : '格式无效或内容不完整。', 'warn'), [u.cancel()]);
            }
            if (expected && p.fileDigest.toLowerCase() !== expected) {
                return u.modal('备份摘要不一致', u.note('文件 SHA-256 与提供的校验值不匹配，请核对文件来源。', 'warn'), [u.cancel()]);
            }
            u.modal('备份文件核对结果', stack(restoreSummary(p),
                expected ? u.note('文件摘要与提供的校验值一致。') : null),
                [u.cancel(), u.compat('backup', 'upload_ss_backup', '去兼容管理执行恢复', 'primary')]);
        }
        function localFilePanel() {
            var file = u.el('input', Object.assign(fieldId('ss_file'), {type: 'file', onchange: reset}));
            var checksum = u.input('', reset, {placeholder: '可选，64 位 SHA-256', autocomplete: 'off', oninput: reset});
            var message = el('div', {role: 'status', class: 'sub'});
            var read = btn('核对备份文件', open, 'ghost', fieldId('upload_ss_backup'));
            function reset() { serial++; read.disabled = false; message.textContent = ''; }
            function open() {
                var chosen = file.files && file.files[0], expected = String(checksum.value || '').trim().toLowerCase();
                if (!chosen) { message.textContent = '请先选择本地配置备份。'; return; }
                if (!chosen.size || chosen.size > B.MAX_FILE_BYTES) { message.textContent = '仅接受非空且不超过 16 MiB 的配置备份。'; return; }
                if (expected && !/^[a-f0-9]{64}$/.test(expected)) { message.textContent = '请核对 SHA-256 格式。'; return; }
                if (!w.FileReader || !w.Uint8Array) { message.textContent = '此浏览器不支持本地读取。'; return; }
                var reader = new w.FileReader(), request = ++serial;
                function fresh() { return request === serial && u.route() === 'backup' && w.document.body.contains(file); }
                function fail() {
                    if (!fresh()) return;
                    read.disabled = false;
                    message.textContent = '读取或解析失败，请重新选择原始备份。';
                }
                reader.onload = function () {
                    if (!fresh()) return;
                    try {
                        var bytes = new w.Uint8Array(reader.result);
                        if (bytes.byteLength !== chosen.size || bytes.byteLength > B.MAX_FILE_BYTES) return fail();
                        var kv = savedKv();
                        var p = B.inspectBackupPreflight(Array.prototype.slice.call(bytes), {currentKv: kv,
                            pkgType: u.lite ? 'lite' : 'full', storeSchema: B.detectStorageSchema(kv)});
                        read.disabled = false;
                        message.textContent = '';
                        restoreInspect(p, expected);
                    } catch (ignore) { fail(); }
                };
                reader.onabort = reader.onerror = fail;
                read.disabled = true;
                message.textContent = '正在本地核对文件…';
                try { reader.readAsArrayBuffer(chosen); } catch (ignore) { fail(); }
            }
            return box(stack(u.field('本地备份文件（预检）', file),
                u.field('校验 SHA-256', checksum, '仅在浏览器本地比对差异，不会上传。'),
                message, u.tools(read, u.compat('backup', 'upload_ss_backup', '去兼容管理恢复', 'primary'))));
        }
        function backup() {
            return stack(u.top('备份与恢复', '', taskLink()),
                heading('导出与打包'), box(stack(u.tools(exportTypes.map(function (item) {
                    var field = 'download_route_file(' + item[2] + ')';
                    return u.compat('backup', field, item[1], 'ghost');
                })), muted('配置备份含节点密钥，请妥善保存。安装包不能用于恢复配置。'))),
                heading('恢复配置'), localFilePanel(),
                box(stack(heading('危险操作'), muted('清空将移除全部配置并停用服务。'),
                    u.tools(u.compat('backup', 'remove_SS_node', '在兼容管理中清空配置', 'danger')))));
        }

        u.page('update', update);
        u.page('backup', backup);
        u.page('cron', cron);
        u.page('core', core);
    });
})();
