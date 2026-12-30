/* UX-G4 · preview-only maintenance. No updater, cron, export or restore writes.
 * File contents never enter the shared draft, history, storage or a request. */
(function () {
    'use strict';
    window.Fss4UX.register(function (u) {
        var w = u.win, S = u.state, B = w.Fss4BackupUi, C = w.Fss4CronCore, M = w.Fss4Maintenance;
        var el = u.el, stack = u.stack, row = u.row, box = u.box, line = u.line, btn = u.btn;
        var resources = [['gfwlist', 'GFWList'], ['chnlist', 'CHNList'], ['chnroute', 'CHNRoute']];
        var exportTypes = [['legacy', '旧版兼容配置', '1'], ['json', '新版 JSON 配置', '12'], ['package', '打包插件', '2']];
        var restoreKey = 'maintenance.restore', restoreFile = null, serial = 0;
        function fieldId(key) { return {'data-ux-field': key, id: 'ux-' + key}; }
        function heading(text) { return el('h3', {}, text); }
        function muted(text) { return el('span', {class: 'sub'}, text); }
        function taskLink() { return u.link('记录与回退', 'main'); }
        function safeVersion(value) {
            return /^[a-zA-Z0-9.+_ -]{1,64}$/.test(String(value || '')) ? String(value) : '未读取';
        }
        function listTitle(kind) {
            var item = resources.filter(function (r) { return r[0] === kind; })[0];
            return item ? item[1] : '未知';
        }
        function count(value) {
            // Firmware's inline rule counters are formatted with thousands separators.
            return /^(?:\d{1,12}|\d{1,3}(?:,\d{3}){1,3})$/.test(String(value)) ? String(value) : '未知';
        }
        function value(key, fallback) { return String(u.get(key, u.saved(key, fallback))); }
        function exclusion(keys) {
            var others = u.items().filter(function (item) { return keys.indexOf(item.key) < 0; });
            return line('其他草稿', others.length ? others.length + ' 项保留，不随本次处理' : '无');
        }
        function detached(title, content, keys) {
            u.modal(title, stack(content, exclusion(keys || []),
                u.note('当前仅预览，未执行此操作。需要独立权限。')),
            [u.cancel(), taskLink()]);
        }
        function recoveryNotice() {
            return u.note('未取得同版本、已核验的恢复点，禁止执行。可返回检查任务记录。', 'warn');
        }
        function resourceStats(key, fallback) {
            var legacy = w.fss4_legacy_rule_stats || {};
            return u.saved(key, legacy[key] == null ? fallback : legacy[key]);
        }
        function ruleInfo(kind) {
            var parts = [], version = safeVersion(resourceStats('update_' + kind));
            if (version !== '未读取') parts.push(version);
            function add(key, fallback, unit) {
                var amount = count(resourceStats(key, fallback));
                if (amount !== '未知') parts.push(amount + unit);
            }
            if (kind === 'chnroute') {
                add('chnroute_numbers', w.chnl, ' 段');
                add('chnroute_ips', w.chnn, ' 个 IP');
            } else add(kind + '_numbers', kind === 'gfwlist' ? w.gfwl : w.cdnn, ' 条域名');
            return parts.length ? parts.join(' · ') : '暂无统计';
        }
        function impacts() {
            var model = S.pathModel ? S.pathModel() : null;
            var enabled = model ? model.rules.filter(function (r) { return r.enabled; }).length : null;
            return stack(line('当前预览', count(enabled) + ' 条启用规则'),
                u.note('入口名单与分流资源变更可能改变服务命中顺序和 DNS 结果。即使条数相同，摘要变化也需要重新比较。'),
                u.note('未取得目标版本、校验摘要或可用空间证明时，不能下载、安装或重启。更新中断应先查询原任务。', 'warn'));
        }
        function updatePreview(title, source, version, arch) {
            detached(title + ' · 影响预览', stack(line('来源', source), line('当前版本', version),
                line('目标架构', arch), line('可更新版本', '未核实'),
                line('运行影响', '可能需要重启代理，现有连接可能中断。'),
                impacts(), recoveryNotice()));
        }
        function update() {
            var arch = safeVersion(w.PKG_ARCH || u.saved('ss_basic_pkg_arch', ''));
            var schedule = {}, bundled = Array.isArray(w.SHUNT_PRESET_MANIFEST) ? w.SHUNT_PRESET_MANIFEST : [];
            var bundledInfo = M.loadShuntManifestResources(bundled, {pluginVersion: u.saved('ss_basic_version_local', '')});
            var digest = bundledInfo ? bundledInfo.localDigest.slice(0, 12) : '';
            function software(name, key, source, url, field, title) {
                var version = safeVersion(u.saved(key, ''));
                return stack(row(el('b', {}, name + ' · ' + version),
                    btn(title, function () { updatePreview(title, source, version, arch); }, 'ghost', fieldId(field))),
                row(muted(source + (arch === '未读取' ? '' : ' · ' + arch)),
                    el('a', {class: 'ghost', href: url, target: '_blank', rel: 'noopener noreferrer'}, '变更记录 ↗')));
            }
            var scheduleKeys = ['ss_basic_rule_update', 'ss_basic_rule_update_time'];
            schedule.ss_basic_rule_update = value('ss_basic_rule_update', '0');
            schedule.ss_basic_rule_update_time = value('ss_basic_rule_update_time', '4');
            resources.forEach(function (r) {
                var key = 'ss_basic_' + r[0] + '_update';
                scheduleKeys.push(key); schedule[key] = value(key, '1');
            });
            var plan = M.extractSchedule(schedule), enabled = plan.enabled, selected = plan.selected.map(listTitle);
            var invalid = !/^[01]$/.test(schedule.ss_basic_rule_update) ||
                (enabled && (!/^(?:[0-9]|1[0-9]|2[0-3])$/.test(schedule.ss_basic_rule_update_time) || !selected.length));
            function planPreview() {
                detached('保存规则更新计划', stack(line('更新频率', enabled ? '每天 ' + plan.hour + ' 时' : '关闭'),
                    line('资源范围', enabled ? selected.join('、') : '选择将保留'), u.note('仅修改更新计划，不立即更新资源。')),
                enabled ? scheduleKeys : scheduleKeys.slice(0, 1));
            }
            function manual() {
                var picked = {};
                resources.forEach(function (r) { picked[r[0]] = !enabled || plan.selected.indexOf(r[0]) >= 0; });
                var next = btn('核对本次更新', function () {
                    var names = resources.filter(function (r) { return picked[r[0]]; }).map(function (r) { return r[1]; });
                    if (names.length) detached('确认手动更新范围', stack(line('本次更新', names.join('、')),
                        line('不会修改', '定时计划、插件及 Xray 版本、内置合集'), impacts(), recoveryNotice()));
                }, 'primary');
                u.modal('立即更新规则', stack(u.note('本次单独选择资源，不改变自动更新计划。'),
                    resources.map(function (r) {
                        return u.toggle(r[1], picked[r[0]], function (on) {
                            picked[r[0]] = on;
                            next.disabled = !resources.some(function (item) { return picked[item[0]]; });
                        });
                    })), [u.cancel(), next]);
            }
            return stack(u.top('版本与规则', '插件和规则独立核对。安装或替换核心可能中断连接。', taskLink()),
                box(stack(software('Fancyss Horizon', 'ss_basic_version_local', '本机插件',
                    'https://github.com/astralmagic/Fancyss-Horizon/blob/next/4.0/Changelog.txt', 'update_ss()', '更新插件'),
                software('Xray', 'ss_basic_xray_version', '本机核心',
                    'https://github.com/XTLS/Xray-core/releases', 'xray_binary_update', '更新 Xray'))),
                row(heading('规则数据'), btn('查看影响', function () { detached('更新影响', impacts()); }, 'sm link')),
                box(resources.map(function (r) {
                    return line(r[1], ruleInfo(r[0]));
                }), line('分流资源', digest ? '随包更新 · ' + safeVersion(u.saved('ss_basic_version_local', '')) + ' · ' + bundledInfo.items.length + ' 组 · 清单摘要 ' + digest + '…' : '随包更新 · 暂无清单')),
                u.form('update'),
                invalid ? u.note('请选择 0–23 时和至少一种更新资源，或关闭自动更新。', 'warn') : null,
                u.tools(btn('保存规则更新计划', planPreview, 'ghost', Object.assign(fieldId('updatelist(1)'), {disabled: invalid})),
                    btn('立即更新规则', manual, 'ghost', fieldId('updatelist(2)')), u.link('查看内置合集', 'library'), u.compat('update')));
        }

        function cronSchedule() {
            var schedule = {};
            S.catalog.forEach(function (f) {
                if (f.p !== 'cron' || !f.k) return;
                if (f.raw === 'ss_basic_custom') {
                    schedule[f.raw] = u.get(f.raw, C.decodeCustomHoursField(u.saved(f.raw, '')));
                } else schedule[f.raw] = value(f.raw, f.v);
            });
            var zone = S.routerTimezone || w.timezone || w.time_zone;
            // Missing firmware timezone is not permission to assume the PC
            // timezone, or the old demo's default China timezone.
            var tz = typeof zone === 'string' && zone.trim() ? zone.trim() : 'unavailable';
            return {input: schedule, validation: C.validateCronSchedule(schedule), next: C.computeNextRun(Date.now(), tz, schedule)};
        }
        function summary(p) {
            var v = p.validation, n = p.next;
            return stack(line('计划预览', v.ok ? n.humanSchedule : '时间待修正'),
                line('路由器时区', n.tzKnown ? n.routerTimezone : '未读取路由器时区'),
                line('下一次执行', !v.ok ? '待修正' : !n.enabled ? '不执行' : n.nextRun ? n.nextRun.formatted : '暂时无法计算'),
                v.mode === '3' && Number(p.input.ss_basic_day) > 28 ? u.note('短月没有所选日期时跳过，不提前到月底。') : null,
                v.errors.map(function (e) { return u.note(e.message, 'warn'); }));
        }
        function cron() {
            var view = cronSchedule(), custom = view.validation.mode === '5';
            var target = box(summary(view));
            var preview = btn('仅保存重启计划', function () {
                var current = cronSchedule();
                if (!current.validation.ok) return;
                detached('核对重启计划', stack(summary(current),
                    u.note('仅保存定时计划，不会立即重启。隐藏设置保留，不计入本次范围。')),
                current.validation.visibleFields);
            }, 'ghost', Object.assign(fieldId('set_cron(1)'), {disabled: !view.validation.ok}));
            function hours() {
                var key = 'ss_basic_custom', base = C.decodeCustomHoursField(u.saved(key, ''));
                function input(e) {
                    u.set(key, e.target.value, {page: 'cron', base: base, label: '指定小时', describe: function (v) {
                        return /^[0-9,]+$/.test(v) ? v : '待修正';
                    }});
                    var revised = cronSchedule();
                    target.textContent = '';
                    target.appendChild(summary(revised));
                    preview.disabled = !revised.validation.ok;
                }
                return box(u.field('指定小时（逗号分隔）', u.input(view.input[key], null, Object.assign(fieldId(key), {
                    inputmode: 'text', oninput: input, placeholder: '例如 0,8,16'
                })), '使用 0–23 的整数。分钟取上方选择值。'));
            }
            function immediate() {
                u.modal('立即重启插件？', stack(u.note('所有经代理的网络连接可能中断，重启使用已保存设置。', 'warn'),
                    line('不会修改', '定时重启计划和未提交的方案'), exclusion([])),
                [u.cancel(), btn('再次核对影响', function () {
                    detached('确认重启影响', stack(line('本次范围', '仅重启插件，不重启路由器'), recoveryNotice()));
                }, 'danger')]);
            }
            return stack(u.top('定时重启', '按路由器时区计算。设置计划和立即重启分开处理。', taskLink()),
                u.form('cron', {omit: ['ss_basic_custom']}), custom ? hours() : null,
                target, u.tools(preview, btn('立即重启', immediate, 'danger'), u.compat('cron')));
        }
        function core() {
            var m = S.pathModel ? S.pathModel() : null;
            var enabled = value('ss_basic_shunt_hot_reload', '0') === '1';
            var skipped = C.STARTUP_SKIP_FIELDS.filter(function (key) { return value(key, '0') === '1'; });
            var estimate = C.evaluateHotReloadState({
                hotReloadPref: enabled, mode: value('ss_basic_mode', '7'), proxyIpv6: value('ss_basic_proxy_ipv6', '0'),
                ipv6Outbound: value('ss_basic_proxy_ipv6_outbound', 'follow'), rules: m ? m.rules : [],
                xrayApiReady: false
            });
            var reasons = {NON_SHUNT_MODE: '单节点配置不会进行分流热重载。',
                XRAY_API_UNAVAILABLE: '尚未核实 Xray 控制接口，不能承诺热重载。',
                DEDICATED_IPV6_INGRESS: '独立 IPv6 路径需要完整重启。'};
            return stack(u.top('性能与启动', '这些设置影响下次启动。预览不会重启插件。', u.link('检测设置', 'checks')),
                u.note('多核仅适用于 SSR。TCP Fast Open 适用于 SS、V2Ray 和 Xray，还需服务端支持。'),
                u.form('core'),
                box(line('热重载偏好', enabled ? '已选择 · 预计需完整重启' : '关闭'),
                    enabled ? u.note(reasons[estimate.downgradeCode] || '单节点、独立 IPv6 或辅助进程等场景可能降级到完整重启。', 'warn') : null,
                    line('跳过启动检查', skipped.length + ' / 4'),
                    skipped.length ? u.note('可能无法及时发现网络或出口异常。必要的安全与运行验证仍须执行。', 'warn') : null),
                u.note('内部优化缺省关闭，升级保留原配置。变更异常时先查任务和恢复点。'),
                u.tools(taskLink(), u.compat('core')));
        }


        function savedKv() { return Object.assign({}, u.db(), u.fss(), S.savedAclKv ? S.savedAclKv() || {} : {}); }
        function formatLabel(kind) {
            return kind === 'json' ? '新版 JSON 配置' : kind === 'legacy' ? '旧版兼容配置' : '插件安装包';
        }
        function exportPreview(kind, field) {
            var kv = savedKv(), view = B.buildExportPreview(kind, {savedKv: kv, schema: B.detectStorageSchema(kv)});
            var pkg = kind === 'package';
            var losses = {explicitFollow: '明确跟随关系', specialTargetBinding: '直连或拒绝绑定',
                identityMetadata: '身份信息', customNodeOrder: '节点顺序'};
            u.modal('核对导出范围', stack(line('所选格式', formatLabel(kind)),
                line('本次来源', pkg ? '当前安装的插件程序' : '仅已保存配置 · ' + count(view.nodeCount) + ' 个节点'),
                exclusion([]),
                u.note(pkg ? '安装包不能用于恢复设置。' : '配置可能含订阅地址、认证信息和节点密钥。请保存在受限位置，不要上传到公开目录。', 'warn'),
                view.losses && view.losses.length ? u.note('旧版可能丢失' + view.losses.map(function (k) {
                    return losses[k] || '新版本配置';
                }).join('、') + '。建议使用新版 JSON。', 'warn') : null,
                !view.exportAllowed && !pkg ? u.note('当前导出条件不满足。请先检查独立恢复点和格式兼容性。', 'warn') : null,
                u.note('当前仅预览导出范围，实际导出需在独立管理页确认。')),
                [u.cancel(), u.compat('backup', field)]);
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
                ids.missingCount || ids.conflictCount ? u.note('需要逐项确认身份。不会按名称或编号自动替换引用。', 'warn') : null,
                p.quarantinedNodeIds.length ? u.note('有 ' + p.quarantinedNodeIds.length + ' 个节点需要隔离和修复。', 'warn') : null,
                p.losses.length ? u.note('存在 ' + p.losses.length + ' 项不可直接迁移的设置。请检查原版本及目标包能力。', 'warn') : null);
        }
        function restoreReview(file, p, expected) {
            if (!p || !p.ok || !p.readable || !p.diff || !p.fileDigest || !p.candidateDigest) {
                return u.modal('无法读取备份', u.note(p && p.format === 'package' ?
                    '所选文件为安装包，不能用于配置恢复。' : '格式无效或内容不完整。原有配置和草稿保持不变。', 'warn'), [u.cancel()]);
            }
            if (expected && p.fileDigest.toLowerCase() !== expected) {
                return u.modal('备份摘要不一致', u.note('不创建草稿。请核对文件和原始校验值。', 'warn'), [u.cancel()]);
            }
            var others = u.items().filter(function (item) { return item.key !== restoreKey; });
            var restricted = !p.allowed || p.quarantinedNodeIds.length || p.identities.conflictCount;
            var replace = u.get(restoreKey, null);
            var frozen = JSON.stringify(others);
            var confirm = btn(replace ? '替换恢复草稿' : '仅建立恢复草稿', function () {
                if (restricted) return;
                if (JSON.stringify(u.items().filter(function (item) { return item.key !== restoreKey; })) !== frozen) {
                    return u.toast('其他草稿已变化，请重新比较文件。');
                }
                // The File handle stays private. Public rows only hold a digest
                // and totals, never the payload, file name or credentials.
                restoreFile = {handle: file, preview: p, expected: expected};
                u.set(restoreKey, {digest: p.fileDigest, candidate: p.candidateDigest, format: p.format,
                    nodes: p.diff.nodes.countAfter}, {page: 'backup', base: null, scope: 'backup.preview', label: '恢复配置',
                    describe: function (v) { return v ? formatLabel(v.format) + ' · ' + v.nodes + ' 个节点 · 仅恢复草稿' : '保持当前设置'; }});
                u.close(); u.render(); u.toast('已建立恢复草稿，原配置未变。');
            }, 'primary', {disabled: !!restricted});
            u.modal('检查恢复差异', stack(restoreSummary(p),
                expected ? u.note('文件摘要与提供的校验值一致。') : u.note('已计算摘要，尚未与独立来源核对。', 'warn'),
                others.length ? u.note('已有 ' + others.length + ' 项草稿可能冲突。将独立保留，不自动覆盖或合并。', 'warn') : null,
                replace ? u.note('确认后只替换上一份恢复草稿。', 'warn') : null,
                restricted ? u.note('存在未解决的兼容性或身份问题，请先修复。', 'warn') : null,
                recoveryNotice()), [u.cancel(), confirm]);
        }
        S.purgeBackupDraft = function () {
            var current = u.get(restoreKey, null);
            if (!current || !restoreFile || current.digest !== restoreFile.preview.fileDigest) restoreFile = null;
        };
        function localFilePanel() {
            var file = u.el('input', Object.assign(fieldId('ss_file'), {type: 'file', onchange: reset}));
            var checksum = u.input('', reset, {placeholder: '可选，64 位十六进制', autocomplete: 'off', oninput: reset});
            var message = el('div', {role: 'status', class: 'sub'});
            var read = btn('检查恢复差异', open, 'primary', fieldId('upload_ss_backup'));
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
                        restoreReview(chosen, p, expected);
                    } catch (ignore) { fail(); }
                };
                reader.onabort = reader.onerror = fail;
                read.disabled = true;
                message.textContent = '仅在当前浏览器检查文件…';
                try { reader.readAsArrayBuffer(chosen); } catch (ignore) { fail(); }
            }
            return box(stack(u.field('选择本地备份文件', file),
                u.field('原始 SHA-256', checksum, '本地解析配置，不上传文件，不运行脚本。'),
                message, u.tools(read)));
        }
        function clear() {
            var scope = B.evaluateClearProtection('all', savedKv());
            u.modal('清空配置？', stack(
                u.note('整个插件将停用，经代理的流量会中断或恢复直连。', 'warn'),
                line('范围', '全部本地与订阅节点、身份和引用、规则、设备例外、DNS、订阅、定时计划与偏好'),
                line('清空后', '按新装默认值重新配置，保留独立恢复点。'),
                exclusion([])), [u.cancel(), btn('核对清空范围', function () {
                    u.modal('再次确认清空影响', stack(
                        u.note('本次只检查完整清空的影响，不会先删节点或改动原配置。', 'warn'),
                        scope.recoveryPointVerified ? null : recoveryNotice(),
                        u.note('当前无清空执行权限，未派发任务。')), [u.cancel(), taskLink()]);
                }, 'danger')]);
        }
        function backup() {
            S.purgeBackupDraft();
            return stack(u.top('备份与恢复', '仅针对已保存配置。恢复前先比较文件和当前设置。', taskLink()),
                heading('导出与打包'), box(stack(u.tools(exportTypes.map(function (item) {
                    var field = 'download_route_file(' + item[2] + ')';
                    return btn(item[1], function () { exportPreview(item[0], field); }, 'ghost', fieldId(field));
                })), muted('配置文件可能含密钥。安装包不能作为配置恢复。'))),
                heading('恢复配置'), localFilePanel(),
                restoreFile ? row(u.note('有一份独立恢复草稿，文件内容仅在此会话中保留。'),
                    btn('查看恢复草稿', function () { restoreReview(restoreFile.handle, restoreFile.preview, restoreFile.expected); }, 'sm link')) : null,
                box(stack(heading('危险操作'), u.note('完整清空会移除全部配置并停用服务。', 'warn'),
                    u.tools(btn('清空配置', clear, 'danger', fieldId('remove_SS_node')), u.compat('backup')))));
        }

        u.page('update', update);
        u.page('backup', backup);
        u.page('cron', cron);
        u.page('core', core);
    });
})();
