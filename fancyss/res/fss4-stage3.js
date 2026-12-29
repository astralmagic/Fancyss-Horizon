/* Read-only stage 3 panels. State belongs to this tab, never to a DBus form. */
(function(w) {
    'use strict';
    var O = w.Fss4Overview, F = w.Fss4Failover, D = w.Fss4Diagnostics, L = w.Fss4Logs;
    var stop = null, draft = {}, preview = null, book = null, limit = null;
    var pages = ['plan-overview','first-setup','run-detail','shunt-status','failover','check-settings','diag-path','dns-test','history-logs','versions-rules'];
    var labels = {matched:'一致',different:'不一致',nxdomain:'域名不存在',tls:'TLS 失败',http:'非 204 响应',proxy:'代理失败',dns:'解析失败',
        verified:'已核对',prepared:'准备完成',files_failed:'文件失败',files_verified:'文件已核对',returned:'安装返回',
        restart_returned:'重启返回',pending:'待核对',unchanged:'未变更',repair:'待修复',enabled:'已开启',disabled:'已停用',listening:'已监听',
        yes:'是',no:'否',unknown:'未知',running:'运行中',stopped:'已停止',failed:'失败',expired:'已过期',
        not_started:'未发起',limited:'不能验证此路径',import:'请先添加节点',single:'单节点',shunt:'分流',notify:'只提醒',
        off:'关闭',auto:'自动处理',ok:'通过',success:'成功',registration:'登记',start:'开始',protected:'保护',rollback:'回退',timeout:'超时',empty:'无记录',refused:'拒绝',paused:'已暂停',live:'实时',history:'历史'};
    function show(v) {
        if (v === null || v === undefined || v === '') return '未知';
        return Object.prototype.hasOwnProperty.call(labels,v) ? labels[v] : String(v);
    }
    function element(parent, tag, text, css) {
        var e = parent.ownerDocument.createElement(tag);
        if (css) e.className = css;
        if (text !== undefined) e.textContent = text;
        parent.appendChild(e);
        return e;
    }
    function saved() {
        var kv = {};
        [w.db_ss,w.db_fss,w.db_acl].forEach(function(src) {
            Object.keys(src || {}).forEach(function(k) {
                if (/^(?:ss_|ssconf_|fss_)/.test(k)) kv[k] = src[k];
            });
        });
        return {kv:kv,edition:w.PKG_TYPE,schema:w.Fss4Network.detectStorageSchema(kv),view:'saved'};
    }
    function context(page) {
        var snapshot = saved(), kv = snapshot.kv, schema = snapshot.schema, active = null;
        var shunt = String(kv.ss_basic_mode) === '7';
        var system = schema === 2 ? kv.fss_node_current : kv.ssconf_basic_node;
        var result = {schema:schema,kv:kv,nodes:[],system:null,shunt:shunt};
        if (['first-setup','failover','check-settings','diag-path'].indexOf(page) < 0) return result;
        var records = w.Fss4Network.extractNodesFromKv(kv,snapshot);
        result.nodes = records.filter(function(n) {
            return n.state === 'ready' && n.identity && !/^local:loc[0-9]+$/.test(n.uid);
        }).map(function(n) {
            if (String(system) === String(n.locator)) active = n.uid;
            return {uid:n.uid,locator:n.locator,valid:true,run:n.capability.run,shunt:n.capability.shunt,
                compatible:shunt ? n.capability.shunt : n.capability.run};
        });
        result.system = active;
        result.refs = w.Fss4Network.buildRefsArrayForSnapshot(snapshot,records);
        var field = schema === 2 ? 'fss_node_failover_identity' : 'fss_failover_node_identity';
        var identity = kv[field] || (schema === 2 ? kv.fss_failover_node_identity : kv.ss_failover_node_identity);
        var matching = records.filter(function(n) { return n.identity === identity; });
        if (identity && matching.length === 1) kv[field] = matching[0].uid;
        return result;
    }
    function devices() {
        return w.Fss4Network.extractAclRowsAndDefaults(saved().kv).rows.filter(function(r) {
            return r.mac || (r.ip && r.ip.indexOf('/') < 0);
        }).map(function(r) {
            return {label:'设备规则 ' + r.index, source4:r.ip && r.ip.indexOf('/') < 0 ? r.ip : '',
                mac:r.mac || '', entry:'lan', dnsSource:'trusted'};
        });
    }
    // Build on demand from the saved configuration. Never infer a loaded generation.
    function prediction() {
        var net = w.Fss4Network, s = saved();
        var request = net.buildRoutesCompileRequestData(s);
        var compiled = w.Fss4Routes.computeRoutesCompileDetailed(request,net.buildRoutesSnapshot(s));
        return {table:compiled.table,epoch:request.epoch};
    }
    function render(root, page, data) {
        if (stop) { stop(); stop = null; }
        preview = null;
        if (pages.indexOf(page) < 0) return;
        data = data || {};
        var box = element(root,'section',undefined,'fss4-notice fss4-stage3');
        box.setAttribute('data-stage3',page);
        var x = data.failover || context(page);
        var shared = F.inspect(x), ov = O.overview(data.overview || {}), grid;
        function title(s) { element(box,'strong',s); grid = element(box,'div',undefined,'fss4-info-grid'); }
        function item(k,v) {
            var card = element(grid,'div',undefined,'fss4-info-card');
            element(card,'span',k,'fss4-info-label');
            element(card,'span',show(v),'fss4-info-value');
        }
        function action(label,fn) {
            var b = element(box,'button',label,'fss4-btn'); b.type = 'button'; b.onclick = fn; return b;
        }
        function select(label,pairs,key,initial,onchange) {
            var field = element(element(box,'label',label + ' '),'select');
            field.setAttribute('data-option',key);
            pairs.forEach(function(p) { element(field,'option',p[1]).value = p[0]; });
            field.value = Object.prototype.hasOwnProperty.call(draft,key) ? draft[key] : initial;
            field.onchange = function() {
                draft[key] = field.value;
                var note = box.querySelector('[role="status"]');
                if (note) note.textContent = '';
                if (onchange) onchange(field.value);
            };
            return field;
        }
        function textInput(label,key) {
            var field = element(element(box,'label',label + ' '),'input');
            field.type = 'text'; field.autocomplete = 'off'; field.value = draft[key] || '';
            field.setAttribute('data-option',key);
            field.oninput = function() {
                draft[key] = field.value;
                var note = box.querySelector('[role="status"]');
                if (note) note.textContent = '';
            };
            return field;
        }
        function output() { var p = element(box,'p',''); p.setAttribute('role','status'); return p; }
        function sampleTime(sec) { return new Date(sec*1000).toLocaleString(); }
        function readAction(label,request,describe,unavailable,fields) {
            var note = output(), serial = 0;
            function clear() { serial++; note.textContent = ''; btn.disabled = false; }
            (fields || []).forEach(function(field) {
                field.addEventListener('input',clear);
                field.addEventListener('change',clear);
            });
            var btn = action(label,function() {
                var id = ++serial;
                btn.disabled = true;
                note.textContent = '正在核对';
                Promise.resolve().then(function() {
                    if (!box.isConnected || id !== serial) return null;
                    return request(w.Fss4Transport);
                }).then(function(r) {
                    if (!box.isConnected || id !== serial) return;
                    note.textContent = r && describe(r) || unavailable;
                }).catch(function() {
                    if (box.isConnected && id === serial) note.textContent = unavailable;
                }).then(function() { if (id === serial) btn.disabled = false; });
            });
            return btn;
        }
        function settings() {
            var t = shared.interval;
            item('采样间隔',t ? t.minSec + '–' + t.maxSec + ' 秒' : null);
            item('历史上限',shared.historyLines);
            item('处理方式',shared.policy.mode);
            item('备用身份',shared.backup || (shared.reason === 'IDENTITY_MISMATCH' ? '身份不符' : '未选或待核对'));
        }
        if (page === 'versions-rules') {
            title('安装记录查询');
            var task = textInput('原安装任务号','installTask');
            task.placeholder = '时间戳-进程号';
            readAction('查询安装记录',function(api) {
                return api.queryInstall(task.value);
            },function(r) {
                if (r.requestId !== task.value) return null;
                var boot = r.bootRelation === 'same' ? '同次启动' :
                    r.bootRelation === 'changed' ? '已跨重启' : '启动关系未知';
                var next = r.interrupted ? ' · 安装阶段中断，请先核对文件与登记，勿重复安装' :
                    r.registration === 'repair' ? ' · 请先修复版本登记' :
                    r.service === 'failed' ? ' · 服务启动失败，请核对原版本恢复点' : '';
                var changed = (r.enableNow === 'enabled' && r.originalEnabled === false) ||
                    (r.enableNow === 'disabled' && r.originalEnabled === true);
                var warning = changed ? ' · 当前开关与原启停不一致，请核对变更记录' :
                    r.enableNow === 'disabled' && r.xrayNow === 'listening' ? ' · 开关已停用，仍检测到核心监听' : '';
                return boot + next + ' · 版本 ' + r.version + ' · 原服务' + (r.originalEnabled ? '开启' : '停用') +
                    ' · 阶段 ' + show(r.phase) + ' · 登记 ' + show(r.registration) +
                    ' · 服务交接 ' + show(r.service) + ' · 通信交接 ' + show(r.communication) +
                    (r.current ? ' ｜ 当前文件 ' + show(r.filesNow) + ' · 当前登记 ' + show(r.registrationNow) +
                        ' · 当前开关 ' + show(r.enableNow) + ' · Xray 双端口 ' + show(r.xrayNow) + warning +
                        ' · 803 端口 ' + show(r.websocketNow) + ' · 通信可用性待验证，未核实业务路径' : ' ｜ 历史记录，不代表当前状态');
            },'请核对原任务号或安装记录，勿重复安装',[task]);
        } else if (page === 'plan-overview' || page === 'run-detail' || page === 'shunt-status') {
            title('已加载方案与运行证据');
            item('服务',ov.state); item('保存版 / 加载版',show(ov.saved) + ' / ' + show(ov.loaded));
            item('证据来源 / 采样时间',show(ov.source) + ' / ' + show(ov.sampledAt));
            if (ov.draft || ov.pending) item('待处理',ov.draft ? '有未提交草稿' : '已保存，等待应用');
            var dnsInfo = output();
            var readDns = action('核对 DNS 加载回执',function() {
                var get = w.Fss4Transport && w.Fss4Transport.probeRouterTransport;
                if (!get) { dnsInfo.textContent = '当前环境无法读取 DNS 回执'; return; }
                readDns.disabled = true;
                dnsInfo.textContent = '正在核对 DNS 组件';
                Promise.resolve().then(function() { return get(); }).then(function(probe) {
                    var r = O.dnsReadback(probe);
                    if (!r) throw new Error('unavailable');
                    dnsInfo.textContent = 'DNS 保存版 / 加载版 ' + show(r.saved) + ' / ' + show(r.loaded) +
                        (r.plan ? ' · 方案 ' + r.plan + ' · UDP、TCP 和查询已回读' : ' · 缺少同代回执') +
                        (r.state === 'pending' ? ' · 有待应用修改' : '') + ' · 仅限 DNS 组件';
                }).catch(function() {
                    dnsInfo.textContent = '未能核对 DNS 回执，运行状态未知';
                }).then(function() { readDns.disabled = false; });
            });
            readAction('核对 Xray 进程与路由',function(api) {
                return api.observe('runtime-read',[]);
            },function(raw) {
                var v = O.runtimeReadback(raw);
                return v && 'Xray 双端口归属 ' + (v.owner ? '已核对' : '未知') +
                    ' · 路由标签与出站顺序 ' + show(v.order) + ' · 规则 ' + show(v.rules) +
                    ' · 去重出站 ' + show(v.outbounds) + ' · ' + sampleTime(v.sampledAt) +
                    (v.metrics ? ' ｜ Xray 运行 ' + v.metrics.uptime + ' 秒 · 驻留内存 ' + v.metrics.rssKiB + ' KiB' :
                        ' ｜ 核心资源未知') +
                    (v.traffic ? ' ｜ 代理出站 ' + v.traffic.targets + ' 个' +
                        (v.traffic.shared === undefined ? '' : ' · 多条规则共享 ' + v.traffic.shared + ' 个') +
                        ' · 累计上传 ' + v.traffic.upload +
                        ' B · 下载 ' + v.traffic.download + ' B' : ' ｜ 代理流量未知') +
                    (v.samples ? ' ｜ 系统检测 ' + v.samples.source + ' · ' + sampleTime(v.samples.at) +
                        ' · 核对时距采样 ' + (v.sampledAt - v.samples.at) + ' 秒' +
                        ' · 国内 ' + show(v.samples.china) + ' · 国外 IPv4 ' + show(v.samples.foreign4) +
                        ' · 国外 IPv6 ' + show(v.samples.foreign6) : ' ｜ 系统检测未知') +
                    ' · 未验证匹配条件和终端访问';
            },'无法核对 Xray 运行证据');
            if (page === 'plan-overview') {
                item('模式',ov.mode); item('入口',ov.entry); item('系统代理',ov.system); item('未命中',ov.fallback);
                item('设备数',ov.devices); item('端口',ov.ports); item('失效引用数',ov.targets === null ? null : ov.invalid);
                ov.rows.forEach(function(r) {
                    function path(leg) { return leg ? (leg.front ? leg.front + ' → ' : '') + leg.tag : '未知'; }
                    item(r.order + '. ' + r.name,(r.invalid ? '失效 · ' : '') + 'IPv4 ' + path(r.ipv4) + ' / IPv6 ' + path(r.ipv6));
                });
            } else if (page === 'run-detail') {
                item('进程',ov.process); item('DNS',ov.dns); item('国内 / 代理',show(ov.domestic) + ' / ' + show(ov.proxy));
                item('节点仅 IPv4',ov.nodeIPv4Only); item('WAN6 就绪',ov.wan6); item('业务 IPv6',ov.businessIPv6);
                item('终端验证','当前浏览器的检测仅代表本机');
            } else {
                item('去重目标',ov.targets); item('运行秒数',ov.uptime); item('内存 KiB',ov.memory);
                item('上传 / 下载字节',show(ov.upload) + ' / ' + show(ov.download)); item('定制合集',ov.bundles);
            }
        } else if (page === 'first-setup') {
            var imports = w.Fss4ImportsPage, center = imports && imports.getCenter && imports.getCenter(), first = null;
            if (center && Array.isArray(x.nodes) && !x.nodes.length && x.kv && x.kv.ss_basic_enable === '0') {
                var vm = center.getViewModel();
                if (vm.edition === w.PKG_TYPE && vm.storageSchema === x.schema) {
                    first = O.savedImport(vm,center.getSavedNodes(),w.Fss4Network.capabilityForProtocol);
                }
            }
            var c = O.choices(first ? first.nodes : x.nodes);
            title('首次配置 · 不改变当前启停');
            if (first) item('本页导入预演','仅保存，未启用。设备状态尚未核验');
            item('稳定身份已核对的可用节点',c.run.length); item('推荐方案',c.mode);
            item('出口',c.requiresSelection ? '请分别确认系统和未命中出口' : c.system || '待选择');
            item('操作顺序','解析 → 确认并仅保存 → 核对影响 → 单独启用');
        } else if (page === 'failover' || page === 'check-settings') {
            title('检测与恢复 · 已保存策略'); settings();
            if (page === 'failover') {
                var choices = [['','不指定备用']].concat((x.nodes || []).filter(function(n) {
                    return n.uid !== x.system && n.compatible;
                }).map(function(n) { return [n.uid,'节点 ' + n.locator]; }));
                var choice = select('预演备用',choices,'backup',shared.backup || '');
                var report = output();
                preview = function(fromLegacy) {
                    var kv = {}, d = box.ownerDocument;
                    Object.keys(x.kv).forEach(function(k) { kv[k] = x.kv[k]; });
                    var original = d.getElementById('ss_failover_s4_3'), uid = choice.value;
                    if (fromLegacy && original) {
                        var matches = x.nodes.filter(function(n) { return String(n.locator) === original.value; });
                        if (original.value && matches.length !== 1) { report.textContent = '备用身份待核对，不提交'; return; }
                        uid = original.value ? matches[0].uid : null;
                    }
                    var change = F.editBackup(x,uid || null);
                    if (change.error) { report.textContent = '备用不可用，请重新选择'; return; }
                    Object.keys(change.fields).forEach(function(k) { kv[k] = change.fields[k]; });
                    ['s1','s2_1','s2_2','s3_1','s3_2','s4_1','s4_2','s5','enable','c1','c2','c3'].forEach(function(key) {
                        var k = 'ss_failover_' + key, field = d.getElementById(k);
                        if (field) kv[k] = field.type === 'checkbox' ? (field.checked ? '1' : '0') : field.value;
                    });
                    var trial = {kv:kv,schema:x.schema,system:x.system,shunt:x.shunt,nodes:x.nodes,refs:x.refs};
                    var plan = F.rehearse(trial);
                    report.textContent = '仅预演，未保存 · ' + (uid || '未指定备用') + ' · ' +
                        (plan.errors.length ? '需核对 ' + plan.errors.join(' / ') :
                        '影响 ' + (plan.affects.join('、') || '待核对') + ' · 保持 ' + (plan.unchanged.join('、') || '待核对')) + ' · 手动恢复';
                };
                action('预演故障处理',function() { preview(false); });
            }
        } else if (page === 'diag-path') {
            title('指定设备的路径证据'); settings();
            var q = data.diagnostic || {};
            var result = output();
            var targets = q.devices || devices();
            var source = select('设备',targets.map(function(v,i) {return [String(i),v.label];}),'source','0');
            var target = textInput('目标域名','target'), port = textInput('端口','port');
            if (!port.value) port.value = '443';
            var family = select('地址族',[['4','IPv4'],['6','IPv6']],'family','4');
            var proto = select('协议',[['tcp','TCP'],['udp','UDP']],'protocol','tcp');
            function selection(allowSaved) {
                var dev = targets[source.value];
                var snapshot = q.table ? q : allowSaved ? prediction() : {};
                if (!dev || !snapshot.table || !target.value) return null;
                return {table:snapshot.table,query:{tableId:snapshot.table.tableId,epoch:snapshot.epoch,
                    device:{entry:dev.entry,source4:dev.source4,mac:dev.mac,transport:proto.value,port:Number(port.value),
                        family:family.value,domain:target.value,address:null,dnsSource:dev.dnsSource}}};
            }
            var probe = D.createProbe(q.probe,function() { return box.isConnected ? selection(false) : null; });
            var generation = 0;
            stop = function() {
                generation++; probe.cancel(); test.disabled = false; result.textContent = '';
                browser.cancel(); activeBrowser.disabled = false; compared.textContent = '';
            };
            box.addEventListener('input',stop);
            box.addEventListener('change',stop);
            action('解释所选路径',function() {
                stop();
                var x = selection(true);
                if (!x) { result.textContent = '缺少设备、目标或路由表，未发起检测'; return; }
                var req = x.query, snapshot = x;
                var v = D.inspect(req,snapshot.table,q.table ? q.observations : null,Date.now(),q.maxAgeMs || 60000), r = v.route;
                result.textContent = r.error ? '路径不可用 · ' + r.error : (q.table ? '预测 · 版本 ' + r.revision : '已保存配置预测') + ' · ' + r.reason +
                    (r.status === 'not_entered' ? ' · 未进入' : ' · ' + (r.rule || '无规则') + ' · ' + r.path.join(' → ')) +
                    ' ｜ 已加载路由 ' + show(v.installed) + ' ｜ 主动请求 ' + show(v.request) + ' ｜ 终端 ' + show(v.client);
            });
            action('对照 IPv4 和 IPv6 路径',function() {
                stop();
                var x = selection(true), samples = {}, observations = q.observations;
                if (observations) samples[family.value] = observations;
                var both = x && D.inspectBoth(x.query,x.table,q.byFamily || samples,Date.now(),q.maxAgeMs || 60000);
                if (!both) { result.textContent = '请核对设备、目标域名和端口，未发起检测'; return; }
                var actionNames = {proxy:'代理',direct:'直连',blocked:'已阻止',reject:'拒绝',none:'无动作'};
                var sourceNames = {fallback:'未命中兜底',ext_policy:'专用入口',next_acl:'下一条设备规则',matched:'已匹配',blocked:'受保护'};
                var repair = {acl:'设备入口',roles:'节点引用',failover:'故障转移',rules:'分流规则'};
                both.forEach(function(v) {
                    var r = v.route, line = 'IPv' + v.family + ' · ';
                    if (r.error) line += '路径不可用 · ' + r.error;
                    else {
                        line += (r.loaded ? '加载版 ' : x.table.view === 'loaded' ? '加载未核验 · ' : '保存版 ') + show(r.revision) + ' 预测 · ' + r.reason;
                        if (r.status === 'not_entered') line += ' · 未进入';
                        else if (r.status === 'pending') line += ' · 等待 WAN IPv6 就绪';
                        else line += ' · ' + (sourceNames[r.label] || r.rule || '来源未知') +
                            (r.rule && r.label === 'matched' ? ' ' + r.rule : '') + ' · ' + (actionNames[r.action] || '未知') +
                            (r.path.length ? ' · ' + r.path.join(' → ') : '');
                        line += ' · 可核对' + repair[r.repair] + ' ｜ 已加载路由 ' + show(v.installed) +
                            ' · 主动请求 ' + show(v.request) + ' · 终端 ' + show(v.client);
                    }
                    element(result,'span',line);
                    element(result,'br');
                });
            });
            var test = action('检测所选路径',function() {
                stop();
                var current = ++generation;
                test.disabled = true;
                result.textContent = '正在核对所选路径';
                probe.run().then(function(status) {
                    if (current !== generation || !box.isConnected) return;
                    test.disabled = false;
                    result.textContent = '主动请求 ' + show(status) + ' · 终端仍需独立验证';
                });
            });
            title('路由器对照请求');
            item('固定目标','www.google.com/generate_204 · HTTPS · 通过路由器 SOCKS');
            readAction('发起路由器对照请求',function(api) {
                return api.observe('router-control',[]);
            },function(raw) {
                var v = D.routerControl(raw);
                return v && '路由器对照 ' + show(v.result) + ' · ' + show(v.elapsedMs) + ' ms · ' +
                    sampleTime(v.sampledAt) + ' · 不能验证所选设备路径';
            },'无法确认路由器对照结果，请核对 Xray 归属和工具');
            var browser = D.browserControl(w);
            var compared = output(), activeBrowser = action('从当前浏览器对照',function() {
                var current = generation;
                activeBrowser.disabled = true;
                compared.textContent = '正在从当前浏览器请求固定 HTTPS 目标';
                browser.run().then(function(status) {
                    if (current !== generation || !box.isConnected) return;
                    activeBrowser.disabled = false;
                    compared.textContent = (status === 'received' ? '当前浏览器收到 HTTP 204' :
                        status === 'timeout' ? '当前浏览器请求超时' : '无法读取响应，可能受浏览器跨域策略或网络影响') +
                        ' · 未核实所选设备或出口';
                });
            });
            title('核对终端 HAR');
            item('范围','仅在本页读取最近五分钟的网络记录，文件大小上限 4 MiB。按主机、端口、协议和对端地址族匹配。');
            item('隐私','请选择已脱敏的 HAR，文件不会上传。记录无法证明来源设备或实际代理链。');
            var file = element(box,'input');
            file.type = 'file'; file.accept = '.har,.json'; file.setAttribute('aria-label','终端 HAR 文件');
            readAction('在本页核对 HAR',function() {
                var picked = file.files && file.files[0];
                if (!picked || picked.size > 4194304 || !picked.text) return null;
                var tuple = {domain:target.value,port:Number(port.value),protocol:proto.value,family:family.value};
                var reading = picked.text();
                file.value = '';
                return reading.then(function(raw) { return D.terminalSummary(raw,tuple,Date.now()); });
            },function(v) {
                return !v.latest ? '近五分钟未找到匹配的网络记录' :
                    '终端记录 ' + v.matches + ' 条 · 最近 HTTP ' + v.latest.status + ' · ' + v.latest.elapsedMs +
                    ' ms · ' + sampleTime(v.latest.at/1000) + ' · 设备和出口待核实';
            },'请核对目标条件、文件大小与 HAR 格式',[source,target,port,proto,family,file]);
        } else if (page === 'dns-test') {
            title('DNS 独立测试预检与单次查询');
            var dns = data.dns || {}, host = textInput('自定义域名','host');
            var group = select('目标',L.groups.concat('custom').map(function(k,i) {
                return [k,['CDN','Apple 中国','Google 中国','GFWList','CHNList','自定义'][i]];
            }),'group','cdn',function(k) { host.parentNode.hidden = k !== 'custom'; });
            host.parentNode.hidden = group.value !== 'custom';
            var type = select('查询类型',[['A','A'],['AAAA','AAAA']],'type','A');
            var status = output();
            action('检查测试条件',function() {
                var p = L.prepare(dns,{group:group.value,type:type.value,domain:host.value});
                status.textContent = (p.draftExcluded ? '不含未应用修改 · ' : '') + p.type + ' · ' +
                    (p.error || (p.needsConfirm ? '需确认缓存影响' : '可按已加载版本测试')) + ' · 未发送请求';
            });
            var hint = element(box,'p',''), customApi = null;
            function describeDns(raw) {
                var v = L.sample(raw,group.value,type.value,host.value);
                var trace = {cache:'本机缓存命中',loopback:'转发到本机解析器',external:'转发到外部解析器'};
                return v && v.target + ' · ' + v.type + ' · ' + show(v.result) + ' · 记录数 ' + v.count +
                    (v.aliases === null ? '' : ' · CNAME ' + v.aliases + ' 跳') +
                    ' · ' + show(v.elapsedMs) + ' ms · 方案 ' + v.plan + ' · 加载版 ' + v.revision +
                    ' · ' + (trace[v.upstream] || '上游未知') + ' · ' + sampleTime(v.sampledAt) + ' · 不含草稿，未验证业务访问';
            }
            var send = readAction('查询本组单个样本',function(api) {
                if (!L.sampleName(group.value)) return null;
                return api.observe('dig-sample',[group.value,type.value]);
            },describeDns,'结果不可用，请核对持久版 dig、服务状态和同代 DNS 回执',[group,type]);
            function closeCustom() {
                if (customApi) customApi.close();
                customApi = null;
            }
            stop = closeCustom;
            [host,group,type].forEach(function(el) {
                el.addEventListener('input',closeCustom);
                el.addEventListener('change',closeCustom);
            });
            var custom = readAction('查询自定义域名',function(api) {
                if (group.value !== 'custom' || !host.value) return null;
                var client = customApi = api.createRouterTransport();
                function finish(value) {
                    if (client === customApi) closeCustom();
                    return value;
                }
                return client.sampleDns(host.value,type.value).then(finish,function() { return finish(null); });
            },describeDns,'无法查询，请检查域名、WebSocket 会话、持久版 dig 和 DNS 加载回执',[group,type,host]);
            function targetNote() {
                var name = L.sampleName(group.value);
                send.hidden = !name;
                custom.hidden = !!name;
                hint.textContent = name ? '单次查询 ' + name + ' · 本机解析，可能命中缓存，不安装工具或清缓存' :
                    '点击查询将通过管理会话把域名发送至路由器，由本机解析。仅支持 ASCII 域名，不清缓存。';
            }
            group.addEventListener('change',targetNote);
            targetNote();
            item('dnsmasq',L.restart(dns) ? '重启将短暂中断解析，需另行确认' : '未启用、已替换或状态未知');
        } else {
            title('脱敏事件 · 仅时间、版本和事件类型');
            if (!book || limit !== shared.historyLines) { limit = shared.historyLines; book = L.logs(limit); }
            var list = output();
            var groupMenu, menu, sequence = 0;
            function paint() {
                var view = book.read();
                list.textContent = show(view.status) + (view.truncated ? ' · 已截断' : '') +
                    ' · ' + view.items.length + ' 条\n' + view.items.slice(-20).map(function(r) {
                        return [show(r.time || r.at),'版本 ' + show(r.version),show(r.event)].join(' · ');
                    }).join('\n');
                list.style.whiteSpace = 'pre-wrap';
            }
            function update(name) {
                sequence++;
                book.select(name);
                if (groupMenu) groupMenu.parentNode.hidden = name !== 'resolver';
                var token = book.poll(), rows = data.events && data.events[name];
                if (token && rows) book.accept({id:token.id,source:name,rows:rows,history:true});
                paint();
                if (token && !rows && book.read().status === 'empty') list.textContent = '点击读取当前来源的历史';
            }
            function refresh() {
                if (book.read().status === 'paused') return;
                var id = ++sequence;
                list.textContent = '正在读取脱敏历史';
                book.refresh(w.fetch && w.fetch.bind(w),groupMenu.value).then(function() {
                    if (id === sequence && box.isConnected) paint();
                });
            }
            menu = select('来源',L.sources.map(function(k,i) {
                return [k,['插件','订阅','国外','国内','DIG','解析'][i]];
            }),'log','plugin',update);
            groupMenu = select('解析分组',L.groups.map(function(k,i) {
                return [k,['CDN','Apple 中国','Google 中国','GFWList','CHNList'][i]];
            }),'resolverGroup','cdn',function() {
                sequence++;
                book.resetSource('resolver');
                update(menu.value);
            });
            update(menu.value);
            stop = function() { sequence++; book.select(menu.value); };
            action('暂停 / 恢复',function() {
                book.pause(book.read().status !== 'paused');
                update(menu.value);
            });
            action('读取当前来源的历史',refresh);
            action('下载当前来源的脱敏历史',function() {
                var file = book.download(0,9007199254740991);
                if (!file || !file.items.length) { list.textContent = '当前来源无可下载的历史'; return; }
                var a = box.ownerDocument.createElement('a');
                a.href = w.URL.createObjectURL(new w.Blob([JSON.stringify(file)],{type:'application/json'}));
                a.download = 'history-' + file.source + '.json'; a.click();
                w.setTimeout(function() { w.URL.revokeObjectURL(a.href); },1000);
            });
        }
    }
    w.Fss4Stage3 = {render:render, previewBackup:function() { if (preview) preview(true); }};
}(window));
