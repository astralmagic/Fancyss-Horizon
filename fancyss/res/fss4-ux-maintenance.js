/* System maintenance: version/rule update, backup/restore and schedule/core
 * settings share one page-local draft. Schedule, performance and restart stay
 * independent transactions. */
(function () {
    'use strict';
    window.Fss4UX.register(function (u) {
        var w = u.win, S = u.state, B = w.Fss4BackupUi, C = w.Fss4CronCore, M = w.Fss4Maintenance;
        var el = u.el, stack = u.stack, row = u.row, box = u.box, line = u.line, btn = u.btn, muted = function (text) {
            return el('span', {class: 'sub'}, text);
        };
        var resources = [['gfwlist', 'GFWList'], ['chnlist', 'CHNList'], ['chnroute', 'CHNRoute']];
        var exportTypes = [['json', '导出 JSON 配置', '12'], ['legacy', '导出兼容格式', '1']];
        var serial = 0, currentSeg = 'update';
        function fieldId(key) { return {'data-ux-field': key, id: 'ux-' + key}; }
        function heading(text) { return el('h3', {}, text); }
        function taskButton() {
            return btn('任务与恢复', function () {
                if (S.openTasksModal) S.openTasksModal();
                else u.go('system');
            }, 'ghost');
        }
        function safeVersion(value) {
            return /^[a-zA-Z0-9.+_ -]{1,64}$/.test(String(value || '')) ? String(value) : '未读取';
        }
        function count(value) {
            return /^(?:\d{1,12}|\d{1,3}(?:,\d{3}){1,3})$/.test(String(value)) ? String(value) : '';
        }
        function savedVal(key, fallback) { return String(u.saved(key, fallback)); }
        function resourceStats(key, fallback) {
            var legacy = w.fss4_legacy_rule_stats || {};
            if (Object.prototype.hasOwnProperty.call(ruleStats, key)) return ruleStats[key];
            return u.saved(key, legacy[key] == null ? fallback : legacy[key]);
        }
        function ruleInfo(kind) {
            var parts = [], raw = resourceStats('update_' + kind);
            var version = /^\d{4}-\d\d-\d\d \d\d:\d\d$/.test(raw) ? raw : safeVersion(raw);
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

        var ruleStats = {}, ruleKey = 'fss4.ruleUpdate.request.v1', ruleId = '', ruleBusy = false, ruleResult = '';
        var ruleNames = {'gfwlist.gz': 'GFWList', 'chnlist.gz': 'CHNList', 'chnroute.txt': 'CHNRoute', 'chnroute6.txt': 'CHNRoute IPv6',
            'udplist.txt': 'UDP', 'rotlist.txt': '路由器', 'white_list.txt': '默认直连', 'black_list.txt': '默认代理',
            'block_list.txt': '默认拦截', 'apple_china.txt': 'Apple', 'google_china.txt': 'Google', 'cdn_test.txt': 'CDN'};
        try {
            var lastRule = w.sessionStorage.getItem(ruleKey);
            if (/^RU_[0-9a-f]{32}$/.test(lastRule)) ruleId = lastRule;
        } catch (ignore) {}
        function rememberRule(id) {
            ruleId = id;
            try {
                if (id) w.sessionStorage.setItem(ruleKey, id);
                else w.sessionStorage.removeItem(ruleKey);
            } catch (ignore) {}
        }
        function drawRules() { if (u.route() === 'system' && currentSeg === 'update') u.render(); }
        function ruleError(code) {
            return ({REPLAN: '更新信息已过期，请重新检查。', STALE_RULES: '规则或配置已变化，请重新检查。',
                BASE_NOT_LOADED: '当前服务或 DNS 无法核验。', DURABILITY_UNAVAILABLE: '请检查可用空间和文件权限。',
                PROTECTED: '写入保护中，请先核对原任务。', BUSY: '另一项任务正在执行，请稍后重试。',
                DOWNLOAD_FAILED: '下载或校验失败，保留原规则。', TOOL_UNAVAILABLE: '更新组件不可用。'})[code] || '未执行，请检查连接后重试。';
        }
        function ruleRequest(op, payload) {
            return Promise.resolve().then(function () { return S.ruleUpdate(op, payload); });
        }
        function checkRuleReceipt(id, op, payload) {
            if (ruleBusy || ruleId !== id) return;
            ruleBusy = true;
            ruleResult = op === 'confirm' ? '正在安装规则…' : '正在查询…';
            drawRules();
            function interrupted() {
                if (ruleId !== id) return;
                ruleBusy = false;
                if (op === 'confirm') return checkRuleReceipt(id, 'query', {requestId: id});
                ruleResult = '结果尚未核实，请查询原任务。';
                drawRules();
            }
            return ruleRequest(op, payload).then(function (r) {
                if (ruleId !== id) return;
                if (op === 'confirm' && r && r.error && r.error !== 'CONFLICT') {
                    ruleBusy = false; rememberRule(''); ruleResult = ruleError(r.error); drawRules(); return;
                }
                if (op === 'query' && r && (r.error === 'NOT_FOUND' || r.error === 'PENDING')) {
                    ruleBusy = false;
                    if (r.error === 'NOT_FOUND') {
                        rememberRule('');
                        ruleResult = '未找到安装记录，请重新检查规则。';
                    } else ruleResult = '尚未收到安装回执，请在 3 分钟后查询。';
                    drawRules(); return;
                }
                if (!r || r.requestId !== id || !/^(running|restored|protected|saved|applied)$/.test(r.state)) return interrupted();
                ruleBusy = false;
                if (r.state === 'applied' || r.state === 'saved') {
                    if (!r.stats || !resources.every(function (row) {
                        var item = r.stats[row[0]];
                        return item && /^\d{4}-\d\d-\d\d \d\d:\d\d$/.test(item.date) && count(item.count) &&
                            (row[0] !== 'chnroute' || count(item.count_ip));
                    })) return interrupted();
                    resources.forEach(function (row) {
                        var k = row[0], item = r.stats[k];
                        ruleStats['update_' + k] = item.date;
                        ruleStats[k + '_numbers'] = item.count;
                    });
                    ruleStats.chnroute_ips = r.stats.chnroute.count_ip;
                }
                ruleResult = ({running: '规则正在更新，请稍后查询。', restored: '更新失败，已恢复原规则。',
                    protected: '恢复未核实，已保护配置。原任务 ' + id,
                    saved: '已保存规则，启用插件后加载。', applied: '规则已更新'})[r.state];
                if (r.state !== 'running' && r.state !== 'protected') rememberRule('');
                drawRules();
            }, interrupted);
        }
        function manualRules() {
            if (ruleBusy || !S.ruleUpdate) return;
            if (S.maintenancePending()) return u.toast('请先核对维护任务。');
            if (ruleId) return checkRuleReceipt(ruleId, 'query', {requestId: ruleId});
            if (!w.crypto || !w.crypto.getRandomValues) return u.toast('当前浏览器不能创建安全任务。');
            var bytes = new Uint8Array(16), cancelled = false, sent = false;
            w.crypto.getRandomValues(bytes);
            var id = 'RU_' + Array.prototype.map.call(bytes, function (b) { return ('0' + b.toString(16)).slice(-2); }).join('');
            function cancel() { cancelled = true; ruleBusy = false; drawRules(); }
            ruleBusy = true; ruleResult = '';
            u.modal('更新规则数据', u.note('正在下载并校验规则…'), [u.cancel()], cancel);
            ruleRequest('preview', {requestId: id}).then(function (r) {
                if (cancelled) return;
                ruleBusy = false;
                if (u.route() !== 'system') return;
                if (!r || r.requestId !== id || r.writes !== 0 || !/^(ready|unchanged)$/.test(r.state)) {
                    return u.modal('无法更新规则', u.note(ruleError(r && r.error), 'warn'), [u.cancel()]);
                }
                if (r.state === 'unchanged') { u.close(); ruleResult = '规则已是最新。'; drawRules(); return; }
                if (typeof r.reload !== 'boolean' || !/^[a-f0-9]{64}$/.test(r.digest) || !Array.isArray(r.files) ||
                    !r.files.length || r.files.length > 12 || !r.files.every(function (name, i) {
                        return Object.prototype.hasOwnProperty.call(ruleNames, name) && r.files.indexOf(name) === i;
                    })) return u.modal('无法更新规则', u.note('无法核验规则清单。', 'warn'), [u.cancel()]);
                u.modal('更新规则数据', stack(line('更新内容', r.files.length + ' 项规则数据'),
                    box(r.files.map(function (name) { return el('div', {}, ruleNames[name]); })),
                    r.reload ? u.note('将重启插件，连接会短暂中断。', 'warn') : u.note('仅保存，启用插件后加载。')),
                    [u.cancel(), btn('确认更新', function () {
                        if (cancelled || sent || ruleBusy || ruleId || u.route() !== 'system') return;
                        sent = true; u.close(); rememberRule(id);
                        checkRuleReceipt(id, 'confirm', {requestId: id, digest: r.digest});
                    }, 'primary')], cancel);
            }, function () {
                if (cancelled) return;
                ruleBusy = false;
                if (u.route() === 'system') u.modal('无法更新规则', u.note('请检查管理连接。', 'warn'), [u.cancel()]);
            });
        }

        var pendingRepair = null, repairBusy = false, repairNotice = {}, repairKey = 'fss4.maintenance.task.v1';
        try {
            var priorRepair = w.sessionStorage.getItem(repairKey);
            if (/^(RS|XR)_[0-9a-f]{32}$/.test(priorRepair)) pendingRepair = priorRepair;
        } catch (ignore) {}
        S.maintenancePending = function () { return !!(pendingRepair || repairBusy); };
        function repairSeg(id) { return id.slice(0, 3) === 'RS_' ? 'backup' : 'update'; }
        function repairMethod(id) { return repairSeg(id) === 'backup' ? 'restore' : 'coreUpdate'; }
        function rememberRepair(id) {
            pendingRepair = id;
            try {
                if (id) w.sessionStorage.setItem(repairKey, id);
                else w.sessionStorage.removeItem(repairKey);
            } catch (ignore) {}
        }
        function repairError(code) {
            var reasons = {
                SERVICE_ACTIVE: '更新核心前需要先停用服务。', INCOMPATIBLE: '恢复点与本机、节点或计划不匹配。',
                NO_CHANGES: '设置没有变化。', NETWORK_UNVERIFIED: '未能核验管理连接或 DNS。',
                CORE_MISSING: '本机缺少核心。', CORE_UNTRUSTED: '无法确认核心路径或权限，已停止操作。',
                VERIFY_FAILED: '核心校验失败，未写入。', CORRUPT: '恢复点已损坏。',
                NOT_FOUND: '未找到记录。', PENDING: '尚未收到回执，请稍后查询。', PROTECTED: '写入已受保护，请核对原任务。',
                DOWNLOAD_FAILED: '下载未完成，请稍后重新检查。', DURABILITY_UNAVAILABLE: '空间不足或无法保存恢复点。',
                JOURNAL_SPACE: '设备空间不足，无法记录维护任务。', DOWNLOAD_SPACE: '临时目录空间不足，无法下载核心。',
                CORE_SPACE: '核心所在分区空间不足。',
                REPLAN: '操作信息已过期或配置已变化，请重新检查。', TOOL_UNAVAILABLE: '当前设备缺少所需组件。',
                BUSY: '设备正忙，请稍后再试。'
            };
            return Object.prototype.hasOwnProperty.call(reasons, code) ? reasons[code] : '无法核验，请检查管理连接。';
        }
        function repairRequest(id, op, data) {
            return Promise.resolve().then(function () { return S[repairMethod(id)](op, data); });
        }
        function repairRefresh() { if (u.route() === 'system') u.render(); }
        function repairReceipt(id, op, digest) {
            if (pendingRepair !== id || repairBusy) return;
            var seg = repairSeg(id), restore = seg === 'backup', payload = {requestId: id};
            if (op === 'confirm') payload.digest = digest;
            repairBusy = true;
            repairNotice[seg] = {text: op === 'query' ? '正在核对任务…' : op === 'recover' ? '正在回退…' : restore ? '正在还原本机设置…' : '正在安装核心…'};
            repairRefresh();
            function report(message, protectedTask, terminal) {
                repairBusy = false;
                if (terminal) rememberRepair(null);
                repairNotice[seg] = {text: message, protectedTask: protectedTask};
                repairRefresh();
            }
            function lost() {
                if (id !== pendingRepair) return;
                if (op !== 'query') { repairBusy = false; return repairReceipt(id, 'query'); }
                report('未能核对结果，请查询原任务。');
            }
            return repairRequest(id, op, payload).then(function (r) {
                if (id !== pendingRepair) return;
                if (r && r.error) {
                    if (op === 'recover' || (op === 'confirm' && r.error === 'CONFLICT')) return lost();
                    return report(repairError(r.error), false, op === 'confirm' || r.error === 'NOT_FOUND');
                }
                if (!r || r.requestId !== id) return lost();
                if (r.state === 'running') return report('任务仍在执行，请稍后查询。');
                if (r.state === 'protected') return report('未能完成核验，已暂停写入。', true);
                if (r.state === 'restored') report('本次操作已回退。', false, true);
                else if (r.state === (restore ? 'saved' : 'updated')) {
                    report(restore ? '已还原设置，插件保持停用。' :
                        r.summary && (r.summary.repair === 'missing' || r.summary.repair === 'dangling') ?
                            '已修复并核验 Xray，尚未启动。' : '已核验新核心文件和版本，尚未启动。', false, true);
                } else return lost();
                if (restore) { pointInfo = null; pointMessage = ''; }
                if (S.maintenanceReadback) S.maintenanceReadback();
            }, lost);
        }
        function serviceStopModal(title) {
            return u.modal(title, u.note('更新核心前需要先停用服务。', 'warn'),
                [u.cancel(), S.openPower ? btn('停用服务', function () {
                    u.close();
                    S.openPower();
                }, 'primary') : u.btn('知道了', u.close, 'primary')]);
        }
        function repairConflict() {
            if (fs && fs.dirty()) return '请先保存或放弃本页更改。';
            if (ruleId || ruleBusy || pointId || pointBusy || (S.maintenanceBlocked && S.maintenanceBlocked()))
                return '请先核对当前任务并同步配置。';
            return '';
        }
        function repairStatus(seg) {
            var msg = repairNotice[seg], id = pendingRepair;
            if (id && repairSeg(id) !== seg)
                return btn('核对上次维护任务', function () { currentSeg = repairSeg(id); u.render(); }, 'link sm');
            function recover() {
                if (repairBusy || id !== pendingRepair) return;
                u.modal('回退未完成的任务', stack(line('原任务', id),
                    u.note(seg === 'backup' ? '将核对并恢复本次还原前的设置。' : '将恢复操作前的核心文件和版本登记。', 'warn')),
                    [u.cancel(), btn('确认回退', function () {
                        if (repairBusy || id !== pendingRepair) return;
                        u.close(); repairReceipt(id, 'recover');
                    }, 'primary')]);
            }
            return stack(msg ? u.note(msg.text, msg.protectedTask ? 'warn' : undefined) : null,
                id ? u.tools(btn('查询维护任务', function () { repairReceipt(id, 'query'); }, 'ghost sm', {disabled: repairBusy}),
                    msg && msg.protectedTask ? btn('回退本次变更', recover, 'ghost sm', {disabled: repairBusy}) : null) : null);
        }
        function repairSummary(s, slot) {
            if (!s || typeof s !== 'object') return null;
            function num(n) { return typeof n === 'number' && n >= 0 && n <= 100000 && n === Math.floor(n); }
            if (!slot) {
                var repair = s.repair === 'missing' || s.repair === 'dangling';
                if (typeof s.arch !== 'string' || !/^hnd(_v8)?$/.test(s.arch) ||
                    typeof s.version !== 'string' || !/^\d+\.\d+\.\d+$/.test(s.version) ||
                    typeof s.current !== 'string' || (repair ? s.current !== '' : s.repair !== undefined || !/^\d+\.\d+\.\d+$/.test(s.current)) ||
                    !(s.bytes > 0 && s.bytes <= 268435456 && Math.floor(s.bytes) === s.bytes)) return null;
                return stack(repair ? line('当前状态', s.repair === 'dangling' ? '原链接指向的核心缺失' : '核心文件缺失') : null,
                    line('核心版本', repair ? s.version : s.current + ' → ' + s.version), line('架构', s.arch),
                    line('文件大小', (s.bytes / 1048576).toFixed(1) + ' MB'),
                    u.note(repair ? '修复后插件保持停用。' : '保留旧核心用于回退。插件保持停用。'));
            }
            if (s.slot !== slot || !num(s.changed) || !s.changed || !num(s.nodes) || !num(s.fields) ||
                !s.counts || typeof s.created !== 'number' || !(s.created > 0 && s.created < 1e10)) return null;
            var labels = {preferences: '显示偏好', checks: '检测', performance: '性能', devices: '设备', lists: '名单'};
            var items = [], total = 0;
            if (!Object.keys(labels).every(function (k) {
                var n = s.counts[k];
                if (!num(n)) return false;
                if (n) items.push(line(labels[k], n + ' 项'));
                total += n; return true;
            }) || total !== s.changed) return null;
            return stack(line(slot === 'latest' ? '最近一份' : '上一份', new Date(s.created * 1000).toLocaleString()),
                items, u.note('仅还原以上设置，恢复后插件保持停用。节点、出口和定时计划保持不变。', 'warn'));
        }
        function repairPreview(slot) {
            if (S.maintenancePending()) return;
            var seg = slot ? 'backup' : 'update', title = slot ? '还原本机设置' : '更新或修复 Xray';
            if (!slot && savedVal('ss_basic_enable', '0') === '1') return serviceStopModal(title);
            var conflict = repairConflict();
            if (conflict) return u.toast(conflict);
            if (!w.crypto || !w.crypto.getRandomValues) return u.toast('无法生成安全任务号。');
            var bytes = new Uint8Array(16), cancelled = false, sent = false;
            w.crypto.getRandomValues(bytes);
            var id = (slot ? 'RS_' : 'XR_') + Array.prototype.map.call(bytes, function (b) { return ('0' + b.toString(16)).slice(-2); }).join('');
            var data = {requestId: id};
            if (slot) data.slot = slot;
            function fresh() { return !cancelled && !sent && u.route() === 'system' && !pendingRepair; }
            function cancel() { cancelled = true; repairBusy = false; }
            function failed(code) {
                if (!fresh()) return;
                repairBusy = false;
                if (!slot && code === 'SERVICE_ACTIVE') return serviceStopModal(title);
                u.modal(title, u.note(repairError(code), 'warn'), [u.cancel()]);
            }
            repairBusy = true;
            u.modal(title, u.note(slot ? '正在核对本机恢复点…' : '正在核对版本和下载文件…'), [u.cancel()], cancel);
            return repairRequest(id, 'preview', data).then(function (r) {
                if (!fresh()) return;
                if (!r || r.error || r.requestId !== id || r.writes !== 0) return failed(r && r.error);
                if (!slot && r.state === 'current') {
                    repairBusy = false;
                    return u.modal(title, u.note('本机已是相同或更高版本。'), [u.cancel()]);
                }
                var summary = repairSummary(r.summary, slot);
                if (!summary || r.state !== 'ready' || !/^[0-9a-f]{64}$/.test(r.digest)) return failed();
                var repair = !slot && !!r.summary.repair;
                u.modal(repair ? '修复 Xray' : title, box(summary), [u.cancel(), btn(slot ? '确认还原设置' : repair ? '确认修复核心' : '确认替换核心', function () {
                    if (!fresh()) return;
                    var conflict = repairConflict();
                    if (conflict) { cancel(); u.close(); return u.toast(conflict); }
                    sent = true; repairBusy = false; u.close(); rememberRepair(id); repairReceipt(id, 'confirm', r.digest);
                }, 'primary')], cancel);
            }, function () { failed(); });
        }

        function submit(spec) {
            if (!S.nativeAction) return u.toast('操作组件未加载，请刷新。');
            return S.nativeAction(spec);
        }
        function restartButton() {
            if (savedVal('ss_basic_enable', '0') !== '1') return null;
            return btn('立即重启', function () {
                submit({action: 'restart', params: {}, title: '重启插件', confirm: true, label: '确认重启',
                    details: u.note('将重启插件，连接会短暂中断', 'warn')});
            }, 'ghost sm');
        }

        function ruleScheduleDefaults() {
            var hourRaw = savedVal('ss_basic_rule_update_time', '4');
            var hour = /^\d{1,2}$/.test(hourRaw) && Number(hourRaw) >= 0 && Number(hourRaw) <= 23 ? Number(hourRaw) : 4;
            var rs = {
                ss_basic_rule_update: savedVal('ss_basic_rule_update', '0') === '1' ? '1' : '0',
                ss_basic_rule_update_time: String(hour)
            };
            resources.forEach(function (r) {
                var key = 'ss_basic_' + r[0] + '_update';
                rs[key] = savedVal(key, '1') === '1' ? '1' : '0';
            });
            return rs;
        }
        function cronDefaults() {
            var defaults = C.buildFreshInstallDefaults(), sc = {};
            C.CRON_FIELDS.forEach(function (key) {
                sc[key] = key === 'ss_basic_custom' ? C.decodeCustomHoursField(u.saved(key, '')) : savedVal(key, defaults[key]);
                if (key !== 'ss_basic_custom' && /^\d+$/.test(sc[key])) sc[key] = String(Number(sc[key]));
            });
            if (sc.ss_basic_week === '0') sc.ss_basic_week = '7';
            return sc;
        }
        function perfDefaults() {
            var perf = {};
            C.CORE_PREF_FIELDS.forEach(function (k) { perf[k] = savedVal(k, '0') === '1' ? '1' : '0'; });
            return perf;
        }
        function systemDefaults() {
            return {ruleSchedule: ruleScheduleDefaults(), cron: cronDefaults(), perf: perfDefaults()};
        }
        var fs = u.formState('system', systemDefaults);
        function keysDiffer(a, b, keys) {
            return keys.some(function (k) { return a[k] !== b[k]; });
        }
        var ruleKeys = ['ss_basic_rule_update', 'ss_basic_rule_update_time', 'ss_basic_gfwlist_update', 'ss_basic_chnlist_update', 'ss_basic_chnroute_update'];
        function buildRuleParams(rs) {
            if (rs.ss_basic_rule_update !== '1') return {ss_basic_rule_update: '0'};
            return M.extractSchedule(rs).values;
        }
        function buildCronParams(sc) {
            var v = C.validateCronSchedule(sc), params = {};
            if (!v.ok) return null;
            v.visibleFields.forEach(function (k) {
                params[k] = k === 'ss_basic_custom' ?
                    C.validateCustomHours(sc[k]).hours.map(function (h) { return String(Number(h)); }).join(',') :
                    String(Number(sc[k]));
            });
            return params;
        }
        var savingGroups = false, saveRun = 0;
        function saveGroups() {
            if (savingGroups) return;
            if (!S.nativeAction) return u.toast('操作组件未加载，请刷新。');
            var d = fs.get(), base = systemDefaults(), steps = [];
            if (keysDiffer(d.ruleSchedule, base.ruleSchedule, ruleKeys)) {
                var plan = M.extractSchedule(d.ruleSchedule);
                if (plan.enabled && !plan.selected.length) return u.toast('请至少选择一项规则。');
                steps.push({action: 'ruleSchedule', params: buildRuleParams(d.ruleSchedule)});
            }
            if (keysDiffer(d.cron, base.cron, C.CRON_FIELDS)) {
                var cp = buildCronParams(d.cron);
                if (!cp) return u.toast('请先修正定时重启时间。');
                steps.push({action: 'schedule', params: cp});
            }
            if (keysDiffer(d.perf, base.perf, C.CORE_PREF_FIELDS)) {
                var pp = {};
                C.CORE_PREF_FIELDS.forEach(function (k) {
                    if (d.perf[k] !== base.perf[k]) pp[k] = d.perf[k] === '1' ? '1' : '0';
                });
                steps.push({action: 'performance', params: pp});
            }
            if (!steps.length) return;
            savingGroups = true;
            var run = ++saveRun, idx = 0;
            if (w.setTimeout) w.setTimeout(function () {
                if (savingGroups && run === saveRun) {
                    savingGroups = false;
                    if (u.route() === 'system') u.render();
                }
            }, 60000);
            function stop() {
                if (run !== saveRun) return;
                savingGroups = false;
                saveRun++;
            }
            function next() {
                if (run !== saveRun) return;
                if (idx >= steps.length) {
                    savingGroups = false;
                    fs.clear();
                    u.render();
                    return;
                }
                var st = steps[idx++];
                submit({
                    action: st.action,
                    params: st.params,
                    title: '保存设置',
                    label: '保存',
                    confirm: false,
                    onSuccess: function () {
                        Promise.resolve().then(next);
                    },
                    onCancel: function () {
                        stop();
                        if (u.route() === 'system') u.render();
                    }
                });
            }
            next();
        }
        function saveBarNode() {
            return u.saveBar(fs, {
                saveLabel: '保存',
                onSave: saveGroups,
                onDiscard: function () { savingGroups = false; saveRun++; fs.discard(); }
            });
        }

        function ruleScheduleCard() {
            var rs = fs.get().ruleSchedule, hourChoices = [], h;
            for (h = 0; h < 24; h++) hourChoices.push([String(h), ('0' + h).slice(-2) + ':00']);
            var controls = [
                u.toggle('自动更新规则', rs.ss_basic_rule_update === '1', function (v) {
                    fs.update(function (d) { d.ruleSchedule.ss_basic_rule_update = v ? '1' : '0'; });
                }, fieldId('ss_basic_rule_update'))
            ];
            if (rs.ss_basic_rule_update === '1') {
                controls.push(u.field('每天更新时间', u.select(hourChoices, rs.ss_basic_rule_update_time, function (v) {
                    fs.update(function (d) { d.ruleSchedule.ss_basic_rule_update_time = v; });
                }, fieldId('ss_basic_rule_update_time'))));
                controls.push(u.toggle('GFWList 规则', rs.ss_basic_gfwlist_update === '1', function (v) {
                    fs.update(function (d) { d.ruleSchedule.ss_basic_gfwlist_update = v ? '1' : '0'; });
                }, fieldId('ss_basic_gfwlist_update')));
                controls.push(u.toggle('国内 IP 段（CHNRoute）', rs.ss_basic_chnroute_update === '1', function (v) {
                    fs.update(function (d) { d.ruleSchedule.ss_basic_chnroute_update = v ? '1' : '0'; });
                }, fieldId('ss_basic_chnroute_update')));
                controls.push(u.toggle('国内域名（CHNList）', rs.ss_basic_chnlist_update === '1', function (v) {
                    fs.update(function (d) { d.ruleSchedule.ss_basic_chnlist_update = v ? '1' : '0'; });
                }, fieldId('ss_basic_chnlist_update')));
            }
            return el('div', {class: 'box stack'}, heading('自动更新规则'), stack(controls));
        }

        var coreLabels = {
            ss_basic_mcore: 'Xray 多核心运行', ss_basic_tfo: 'TCP Fast Open',
            ss_basic_shunt_hot_reload: '分流规则热重载', ss_basic_xray_node_hot_switch: 'Xray 节点热切换',
            ss_basic_nonetcheck: '跳过网络检测', ss_basic_nochnipcheck: '跳过国内出口检测',
            ss_basic_nofrnipcheck: '跳过代理出口检测', ss_basic_noruncheck: '跳过进程启动检测'
        };
        function coreLimit(k) {
            if (k === 'ss_basic_mcore' && String(w.PKG_TYPE).toLowerCase() === 'lite') return '仅 Full 支持';
            if ((k === 'ss_basic_mcore' || k === 'ss_basic_tfo') && w.PKG_ARCH && !/^hnd(_v8)?$/.test(w.PKG_ARCH)) return '当前设备不支持';
            if (k === 'ss_basic_shunt_hot_reload' && savedVal('ss_basic_mode', '') === '7' &&
                savedVal('ss_basic_shunt_unified', '') === '1') return '需重启插件后生效';
            return '';
        }

        function cronControl(key, sc) {
            var opts = {
                ss_reboot_check: ['重启频率', C.CRON_MODES], ss_basic_week: ['星期', C.WEEK_OPTIONS],
                ss_basic_inter_pre: ['间隔单位', C.INTER_UNITS], ss_basic_day: ['日期', 1, 31],
                ss_basic_time_hour: ['小时', 0, 23], ss_basic_time_min: ['分钟', 0, 59],
                ss_basic_inter_min: ['间隔分钟数', 1, 59], ss_basic_inter_hour: ['间隔小时数', 1, 23],
                ss_basic_inter_day: ['间隔天数', 1, 31]
            }, spec = opts[key], choices = [], i;
            if (key === 'ss_basic_custom')
                return u.field('指定小时（逗号分隔）', u.input(sc[key], function (v) {
                    fs.get().cron[key] = v;
                    fs.touch();
                }, Object.assign(fieldId(key), {maxlength: 71, placeholder: '0,8,16'})));
            if (Array.isArray(spec[1])) choices = spec[1].map(function (item) { return [item.value, item.label]; });
            else for (i = spec[1]; i <= spec[2]; i++) choices.push([String(i), String(i)]);
            if (!choices.some(function (opt) { return opt[0] === sc[key]; })) choices.unshift([sc[key], '请重新选择', true]);
            return u.field(spec[0], u.select(choices, sc[key], function (v) {
                fs.update(function (d) { d.cron[key] = v; });
            }, fieldId(key)));
        }
        function calendarNote(sc) {
            if ((sc.ss_reboot_check === '3' && Number(sc.ss_basic_day) > 28) ||
                (sc.ss_reboot_check === '4' && sc.ss_basic_inter_pre === '3' && Number(sc.ss_basic_inter_day) > 28))
                return muted('短月没有所选日期时跳过。');
            return null;
        }
        function cronCard() {
            var sc = Object.assign({}, fs.get().cron), v = C.validateCronSchedule(sc);
            var n = C.computeNextRun(Date.now(), (S.routerTimezone || w.timezone || w.time_zone || 'unavailable'), sc);
            var active = savedVal('ss_basic_enable', '0') === '1';
            var hint = '路由器时区：' + (n.tzKnown ? n.routerTimezone : '未读取');
            if (n.enabled && n.nextRun) hint += ' · 下次执行 ' + n.nextRun.formatted;
            else if (n.enabled && !active) hint += ' · 插件启用后执行';
            var controls = C.getVisibleCronFields(sc).map(function (key) { return cronControl(key, sc); });
            return el('div', {class: 'box stack', id: 'ux-system-cron', tabindex: '-1'},
                row(heading('定时重启'), restartButton()),
                el('div', {class: 'grid'}, controls),
                calendarNote(sc),
                v.ok ? null : u.note(v.errors[0].message, 'warn'),
                muted(hint));
        }
        function perfCard() {
            var perf = fs.get().perf;
            function toggleItem(k) {
                var limit = coreLimit(k), disabled = !!(limit && perf[k] !== '1');
                return stack(u.toggle(coreLabels[k], perf[k] === '1', function (value) {
                    fs.update(function (d) { d.perf[k] = value ? '1' : '0'; });
                }, Object.assign(fieldId(k), {disabled: disabled})), limit ? muted(limit) : null);
            }
            return el('div', {class: 'box stack', id: 'ux-system-core', tabindex: '-1'},
                row(heading('性能与启动'), muted('重启后生效')),
                stack(C.PERF_FIELDS.map(toggleItem)),
                heading('启动检查'),
                stack(C.STARTUP_SKIP_FIELDS.map(toggleItem)));
        }

        function archiveKv(ss, fss, acl, kind) {
            var kv = {}, allowed = {}, legacy = {}, ids = [], schema = String(fss.fss_data_schema || '1');
            var version = String(ss.ss_basic_version_local || '');
            function check(ok) { if (!ok) throw new Error('archive'); }
            function add(k, v) {
                check(typeof v === 'string' && v.indexOf('\0') < 0);
                kv[k] = v;
            }
            function decode(s) {
                var decoded = B.b64DecodeStrict(s);
                check(decoded.ok);
                return decoded.text;
            }
            check(/^[12]$/.test(schema) && /^[0-9][a-zA-Z0-9.+_-]{0,63}$/.test(version));
            check(/^[0-9]+$/.test(ss.ss_basic_mode) && fss.fss_data_migrating !== '1');
            S.catalog.forEach(function (f) {
                if (f.p !== 'config' && /^ss_basic_/.test(f.raw)) allowed[f.raw] = true;
            });
            C.CORE_PREF_FIELDS.concat(C.CRON_FIELDS, B.OPT_KEYS).forEach(function (k) { allowed[k] = true; });
            Object.keys(ss).sort().forEach(function (k) {
                if (k === 'ss_basic_enable' || k === 'ss_basic_anytls_udp' || /^ss_basic_version/.test(k)) return;
                if (/^ss_acl_/.test(k)) {
                    check(ss[k] === acl[k]);
                    return;
                }
                if (allowed[k] ||
                    /^ss_basic_(?:shunt_(?:rules|rule_backend|unified|custom_presets|ingress_mode|default_(?:dialer_)?node(?:_identity)?)|(?:block_webrtc|proxy_ipv6)_node_identity|proxy_ipv6_dialer|block_quic|chng_[a-zA-Z0-9_]+|smrt_[a-zA-Z0-9_]+|node_card_order|smartdns_rule|add_ispdns|sub_insecure|nocdnscheck|nofdnscheck|notimecheck|udp|udpall|udpgpt|udpoff)$/.test(k) ||
                    /^ss_(?:wan_(?:black|white)_(?:ip|domain)|dnsmasq(?:_cus)?|adv_sub|online_links|online_(?:hash|group)_[0-9]+|subprof_ids|failover_(?:enable|c[1-5]|s[1-5](?:_[1-3])?|node_identity))$/.test(k)) {
                    if (schema !== '2' || k !== 'ss_failover_s4_3') add(k, ss[k]);
                    return;
                }
                if (schema === '2') return;
                if (k === 'ssconf_basic_node') return add(k, ss[k]);
                var m = /^ssconf_basic_([a-zA-Z][a-zA-Z0-9_]*)_([1-9][0-9]{0,8})$/.exec(k);
                if (!m || /^(?:server_ip|latency|ping|session|token|grant)$/.test(m[1])) return;
                var val = ss[k];
                if (val && kind === 'json' && /^(?:password|naive_pass|v2ray_json|xray_json|tuic_json|l3_finalmask_json|wg_secret_key|wg_preshared_key|wg_fm_pass|masque_pass|masque_warp_privkey)$/.test(m[1]))
                    val = decode(val);
                add(k, val);
                legacy[m[2]] = true;
            });
            if (kv.ss_subprof_ids) kv.ss_subprof_ids.split(',').forEach(function (id) {
                check(/^[A-Za-z0-9_.-]{1,64}$/.test(id) && id !== 'ids' && !/_state$/.test(id));
                var k = 'ss_subprof_' + id;
                check(!!ss[k] && !Object.prototype.hasOwnProperty.call(kv, k));
                add(k, ss[k]);
            });
            Object.keys(acl).sort().forEach(function (k) {
                if (/^ss_acl_(?:default_(?:mode|mode_format|ports?|udp|quic)|(?:match|ip|mac|name|mode|port|udp|quic)_[1-9][0-9]*)$/.test(k)) add(k, acl[k]);
                else if (/^ss_acl_/.test(k) && acl[k]) check(false);
            });
            if (kv.ss_acl_default_port && !kv.ss_acl_default_ports) kv.ss_acl_default_ports = kv.ss_acl_default_port;
            delete kv.ss_acl_default_port;
            if (kind === 'legacy' && kv.ss_acl_default_ports) kv.ss_acl_default_port = kv.ss_acl_default_ports;
            var blobs = Object.keys(fss).filter(function (key) { return /^fss_node_[0-9]+$/.test(key); });
            if (schema === '2') {
                add('fss_data_schema', schema);
                add('fss_node_order', fss.fss_node_order || '');
                ids = kv.fss_node_order ? kv.fss_node_order.split(',') : [];
                check(ids.length === blobs.length && ids.length <= B.MAX_NODES);
                ['fss_node_current', 'fss_node_failover_backup', 'fss_node_next_id'].forEach(function (k) {
                    if (fss[k]) add(k, fss[k]);
                });
                ids.forEach(function (id) {
                    var k = 'fss_node_' + id;
                    check(/^[1-9][0-9]{0,8}$/.test(id) && !kv[k] && !!fss[k]);
                    var node = JSON.parse(decode(fss[k]));
                    check(String(node._id) === id && node.name && node.type != null &&
                        (node._schema == null || String(node._schema) === '2'));
                    ['server_ip', 'latency', 'ping', '_schema', '_rev', '_updated_at', '_migrated_from', '_created_at'].forEach(function (field) {
                        delete node[field];
                    });
                    check(!Object.keys(node).some(function (field) { return /^(?:__proto__|constructor|prototype|_?(?:token|session|grant|authorization))$/i.test(field); }));
                    add(k, B.b64EncodeUtf8(JSON.stringify(node)));
                });
            } else {
                ids = Object.keys(legacy);
                check(!blobs.length && ids.length <= B.MAX_NODES);
                ids.forEach(function (id) { check(!!kv['ssconf_basic_name_' + id]); });
            }
            var current = kv.fss_node_current || kv.ssconf_basic_node || '';
            var failover = kv.fss_node_failover_backup || kv.ss_failover_s4_3 || '';
            check((!ids.length && !current || ids.indexOf(current) >= 0) && (!failover || ids.indexOf(failover) >= 0));
            check(kv.ss_basic_mode && (schema === '1' || !ss.ssconf_basic_node || ss.ssconf_basic_node === current));
            return {kv: kv, version: version, count: ids.length, schema: Number(schema)};
        }
        function readArchive(kind, onReady, onFail) {
            u.readSnapshot(w, function (ss, fss) {
                w.$.ajax({type: 'GET', url: '/_api/ss_acl', dataType: 'json', cache: false, timeout: 12000, error: onFail,
                    success: function (data) {
                        try {
                            var acl = data && data.result && data.result[0];
                            if (!acl || typeof acl !== 'object' || Array.isArray(acl)) return onFail();
                            onReady(archiveKv(ss, fss, acl, kind));
                        } catch (ignore) { onFail(); }
                    }});
            }, onFail);
        }
        function exportArchive(kind) {
            var ticket = ++serial, legacy = kind === 'legacy', fileName = legacy ? 'ssconf_backup.sh' : 'ssconf_backup_v2.json';
            var progress = u.note('正在读取已保存配置…');
            function fresh() { return ticket === serial && u.route() === 'system' && w.document.body.contains(progress); }
            function cancel() { serial++; }
            function fail() {
                if (fresh()) u.modal('无法导出', u.note('配置不完整、正在变化或格式校验失败。请同步后重试。', 'warn'), [u.cancel()]);
            }
            if (!w.Blob || !w.URL || !w.URL.createObjectURL || !w.URL.revokeObjectURL || !w.$ || !w.$.ajax)
                return u.toast('浏览器或管理连接不支持下载。');
            u.modal('准备备份', progress, [u.cancel()], cancel);
            function checked(point) {
                if (!fresh()) return;
                var raw = legacy ? B.serializeLegacyShExport(point.kv) : B.serializeNativeJsonExport(point.kv, {sourceVersion: point.version});
                var p = B.inspectBackupPreflight(raw, {currentKv: point.kv, pkgType: u.lite ? 'lite' : 'full', storeSchema: point.schema});
                if (!p.ok || !p.readable || !p.summary || !p.candidateDigest || p.format !== kind ||
                    p.summary.nodeCount !== point.count || p.fileDigest !== B.sha256Hex(raw) || p.byteCount > B.MAX_FILE_BYTES) return fail();
                var preparedAt = Date.now(), sent = false;
                function download() {
                    if (sent || ticket !== serial || u.route() !== 'system') return;
                    sent = true;
                    if (Date.now() - preparedAt > 60000) return u.modal('备份已过期', u.note('请重新导出。'), [u.cancel()]);
                    var link = el('a', {download: fileName, hidden: true}), url;
                    try {
                        var blob = new w.Blob([raw], {type: 'application/octet-stream'});
                        if (blob.size !== p.byteCount) throw new Error('size');
                        url = w.URL.createObjectURL(blob);
                        link.href = url;
                        w.document.body.appendChild(link);
                        link.click();
                        u.close();
                    } catch (ignore) {
                        u.modal('下载失败', u.note('请检查浏览器的下载权限。', 'warn'), [u.cancel()]);
                    } finally {
                        if (link.parentNode) link.parentNode.removeChild(link);
                        if (url) w.setTimeout(function () { w.URL.revokeObjectURL(url); }, 1000);
                        raw = null;
                    }
                }
                u.modal('确认导出配置', stack(box(line('文件', fileName), line('来源版本', point.version),
                    line('节点', count(point.count)), line('SHA-256', p.fileDigest)),
                    legacy ? u.note('兼容格式不保留节点身份和订阅关联，跨版本迁移建议用 JSON。') : null,
                    p.allowed === false ? u.note('配置存在兼容性或引用问题，恢复前需核对。', 'warn') : null,
                    u.note('备份未加密，包含节点密钥和订阅地址。请妥善保存。', 'warn')),
                    [u.cancel(), btn('确认下载', download, 'primary')], cancel);
            }
            readArchive(kind, function (first) {
                if (!fresh()) return;
                var signature = B.sha256Hex(JSON.stringify(first));
                readArchive(kind, function (second) {
                    if (signature !== B.sha256Hex(JSON.stringify(second))) return fail();
                    checked(second);
                }, fail);
            }, fail);
        }

        var pointKey = 'fss4.checkpoint.request.v1', pointId = '', pointBusy = false, pointMessage = '', pointInfo = null;
        try {
            var pendingPoint = w.sessionStorage.getItem(pointKey);
            if (/^CK_[a-f0-9]{32}$/.test(pendingPoint)) pointId = pendingPoint;
        } catch (ignore) {}
        function rememberPoint(id) {
            pointId = id;
            try {
                if (id) w.sessionStorage.setItem(pointKey, id);
                else w.sessionStorage.removeItem(pointKey);
            } catch (ignore) {}
        }
        function pointSummary(s) {
            if (!s || !/^[0-9][a-zA-Z0-9.+_-]{0,63}$/.test(s.version) || !/^hnd(_v8)?$/.test(s.arch) ||
                !/^(full|lite)$/.test(s.edition) || [1, 2].indexOf(s.schema) < 0 || typeof s.legacySplit !== 'boolean' ||
                ![s.nodes, s.missing, s.fields].every(function (n) { return typeof n === 'number' && n >= 0 && n < 100000 && Math.floor(n) === n; }) ||
                s.nodes > 512 || s.missing > s.nodes) return null;
            return stack(line('插件', s.version + ' · ' + s.arch + ' ' + s.edition),
                line('配置', '存储格式 ' + s.schema + ' · ' + s.nodes + ' 个节点 · ' + s.fields + ' 项设置'),
                s.missing ? u.note(s.missing + ' 个节点缺少稳定身份，恢复前需核对。', 'warn') : null);
        }
        function pointError(code) {
            return ({NOT_FOUND: '未找到该恢复点。', PENDING: '尚未收到创建回执，请在 3 分钟后查询。',
                CORRUPT: '恢复点校验失败，已保留原文件。', REPLAN: '恢复点信息已过期或配置已变化，请重新检查。',
                STALE_RULES: '配置不完整或已变化，请同步后重试。', PROTECTED: '写入保护中，请先核对原任务。',
                BUSY: '另一项任务正在运行，请稍后重试。', DURABILITY_UNAVAILABLE: '请检查可用空间和文件权限。'})[code] ||
                '无法核验，请检查管理连接。';
        }
        function pointRender() { if (u.route() === 'system' && currentSeg === 'backup') u.render(); }
        function pointRequest(op, data) {
            return Promise.resolve().then(function () { return S.checkpoint(op, data); });
        }
        function checkPoint(id, digest) {
            if (pointBusy || !S.checkpoint || (pointId && id !== pointId)) return;
            pointInfo = null; pointBusy = true;
            pointMessage = digest ? '正在创建恢复点…' : '正在核验恢复点…';
            pointRender();
            function lost() {
                pointBusy = false;
                if (digest) return checkPoint(id);
                pointMessage = pointId ? '结果尚未核实，请查询原任务。' : '核验失败，请检查管理连接。';
                pointRender();
            }
            var data = digest ? {requestId: id, digest: digest} : {requestId: id};
            return pointRequest(digest ? 'confirm' : 'query', data).then(function (r) {
                if (r && r.error) {
                    if (digest && r.error === 'CONFLICT') return lost();
                    pointBusy = false;
                    if ((digest || r.error === 'NOT_FOUND') && pointId === id) rememberPoint('');
                    pointMessage = pointError(r.error); pointRender(); return;
                }
                if (!r || r.requestId !== id || r.state !== 'verified' || !pointSummary(r.summary) ||
                    typeof r.created !== 'number' || r.created < 1 || r.created > 9999999999 ||
                    [true, false, null].indexOf(r.compatible) < 0 || [true, false, null].indexOf(r.matches) < 0) return lost();
                pointBusy = false;
                if (pointId === id) rememberPoint('');
                pointMessage = (id === 'CK_previous' ? '上一份' : id === 'CK_latest' ? '最近一份' : '本机恢复点') + '已核验';
                pointInfo = r;
                pointRender();
            }, lost);
        }
        function createPoint() {
            if (pointBusy || pointId || !S.checkpoint) return;
            if (S.maintenancePending()) return u.toast('请先核对维护任务。');
            if (!w.crypto || !w.crypto.getRandomValues) return u.toast('当前浏览器不能创建安全任务。');
            var bytes = new Uint8Array(16), ticket = ++serial, sent = false;
            w.crypto.getRandomValues(bytes);
            var id = 'CK_' + Array.prototype.map.call(bytes, function (b) { return ('0' + b.toString(16)).slice(-2); }).join('');
            var progress = u.note('正在核对已保存配置…');
            function fresh() { return ticket === serial && u.route() === 'system' && w.document.body.contains(progress); }
            function cancel() { serial++; }
            function failed(code) { if (fresh()) u.modal('无法创建恢复点', u.note(pointError(code), 'warn'), [u.cancel()]); }
            u.modal('本机恢复点', progress, [u.cancel()], cancel);
            pointRequest('preview', {requestId: id}).then(function (r) {
                if (!fresh()) return;
                if (!r || r.requestId !== id || r.state !== 'ready' || r.writes !== 0 || !pointSummary(r.summary) ||
                    typeof r.rotates !== 'boolean' || !/^[0-9a-f]{64}$/.test(r.digest)) return failed(r && r.error);
                u.modal('创建本机恢复点', stack(box(pointSummary(r.summary)),
                    u.note('仅包含已保存配置，含节点密钥和订阅地址。不会切换出口。', 'warn'),
                    r.rotates ? u.note('仅保留最近两份，最早一份将被替换。', 'warn') : null),
                    [u.cancel(), btn('确认创建', function () {
                        if (sent || ticket !== serial || pointBusy || pointId || u.route() !== 'system') return;
                        sent = true; u.close(); rememberPoint(id); checkPoint(id, r.digest);
                    }, 'primary')], cancel);
            }, function () { failed(); });
        }
        function checkpointPanel() {
            var blocked = pointBusy || !S.checkpoint, p = pointInfo;
            return stack(
                u.tools(pointId ? btn('查询创建结果', function () { checkPoint(pointId); }, 'primary', {disabled: blocked}) :
                    btn('创建恢复点', createPoint, 'primary', {disabled: blocked}),
                    btn('核验最近一份', function () { checkPoint('CK_latest'); }, 'ghost', {disabled: blocked || !!pointId}),
                    btn('核验上一份', function () { checkPoint('CK_previous'); }, 'ghost', {disabled: blocked || !!pointId})),
                pointMessage ? u.note(pointMessage) : null,
                p ? stack(line('创建时间', new Date(p.created * 1000).toLocaleString()), pointSummary(p.summary),
                    line('与当前配置对比', p.compatible === false ? '版本、包型或存储格式不同' :
                        p.matches === true ? '一致' : p.matches === false ? '配置已变化' : '暂时无法比对')) : null,
                u.tools(
                    btn('还原最近一份设置', function () { repairPreview('latest'); }, 'ghost', {disabled: !S.restore || S.maintenancePending()}),
                    btn('还原上一份设置', function () { repairPreview('previous'); }, 'ghost', {disabled: !S.restore || S.maintenancePending()})),
                muted('恢复后插件保持停用，节点与出口不变。'),
                repairStatus('backup'));
        }

        function focusLater(id) {
            Promise.resolve().then(function () {
                var node = w.document.getElementById(id);
                if (node) {
                    if (node.focus) node.focus({preventScroll: true});
                    if (node.scrollIntoView) node.scrollIntoView({block: 'nearest'});
                }
            });
        }
        S.editCron = function () {
            currentSeg = 'schedule';
            if (u.route() === 'system') { u.render(); focusLater('ux-system-cron'); }
            else u.go('system', {tab: 'schedule', focus: 'cron'});
        };
        S.editCore = function () {
            currentSeg = 'schedule';
            if (u.route() === 'system') { u.render(); focusLater('ux-system-core'); }
            else u.go('system', {tab: 'schedule', focus: 'core'});
        };
        S.purgeBackupDraft = function () { serial++; };

        function segmentTabs() {
            var items = [['update', '版本与规则'], ['backup', '备份与恢复'], ['schedule', '定时与性能']];
            return el('div', {class: 'tabs', role: 'tablist'}, items.map(function (item) {
                return btn(item[1], function () {
                    if (currentSeg === item[0]) return;
                    currentSeg = item[0];
                    u.render();
                }, currentSeg === item[0] ? 'sm primary' : 'sm ghost', {
                    'aria-pressed': currentSeg === item[0] ? 'true' : 'false',
                    'data-ux-tab': item[0]
                });
            }));
        }
        function systemPage() {
            var p = u.params(), focusId = '';
            if (p) {
                if (p.tab) {
                    var tab = String(p.tab);
                    delete p.tab;
                    if (tab === 'update' || tab === 'backup' || tab === 'schedule') currentSeg = tab;
                    else if (tab === 'cron' || tab === 'core') {
                        currentSeg = 'schedule';
                        if (!p.focus) p.focus = tab;
                    }
                }
                if (p.focus) {
                    if (p.focus === 'cron' || p.focus === 'core') {
                        currentSeg = 'schedule';
                        focusId = p.focus === 'cron' ? 'ux-system-cron' : 'ux-system-core';
                    }
                    delete p.focus;
                }
            }
            if (focusId) focusLater(focusId);
            var body;
            if (currentSeg === 'backup') {
                body = stack(
                    el('div', {class: 'box stack'}, heading('本机恢复点'), checkpointPanel()),
                    el('div', {class: 'box stack'}, heading('备份文件'),
                        u.tools(exportTypes.map(function (item) {
                            return btn(item[1], function () { exportArchive(item[0]); }, item[0] === 'json' ? 'primary' : 'ghost',
                                fieldId('download_route_file(' + item[2] + ')'));
                        })),
                        muted('备份文件包含节点密钥和订阅地址，请妥善保管')));
            } else if (currentSeg === 'schedule') {
                body = stack(cronCard(), perfCard());
            } else {
                var arch = safeVersion(w.PKG_ARCH || u.saved('ss_basic_pkg_arch', ''));
                var xver = safeVersion(u.saved('ss_basic_xray_version', '')), xtext = xver;
                if (arch !== '未读取') xtext += ' · ' + arch;
                body = stack(
                    el('div', {class: 'box stack'}, heading('当前版本'),
                        line('Fancyss Horizon', safeVersion(u.saved('ss_basic_version_local', ''))),
                        line('Xray 核心', xtext),
                        u.tools(btn('立即更新规则', manualRules, 'primary', Object.assign(fieldId('updatelist(2)'), {disabled: ruleBusy || !S.ruleUpdate})),
                            btn('更新或修复 Xray', function () { repairPreview(); }, 'ghost', {disabled: !S.coreUpdate || S.maintenancePending()})),
                        u.tools(el('a', {class: 'ghost sm', href: '/Module_Softcenter.asp'}, '前往软件中心'),
                            el('a', {class: 'link sm', href: 'https://github.com/astralmagic/Fancyss-Horizon/blob/next/4.0/Changelog.txt', target: '_blank', rel: 'noopener noreferrer'}, '变更记录 ↗')),
                        repairStatus('update'),
                        ruleResult ? u.note(ruleResult) : null),
                    el('div', {class: 'box stack'}, heading('规则数据'), resources.map(function (r) { return line(r[1], ruleInfo(r[0])); })),
                    ruleScheduleCard());
            }
            return stack(u.top('系统维护', '', taskButton()), segmentTabs(), body, saveBarNode());
        }

        u.page('system', systemPage);
    });
})();
