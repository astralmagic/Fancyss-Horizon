/* Read-only stage 3 panels. State belongs to this tab, never to a DBus form. */
(function(w) {
    'use strict';
    var O = w.Fss4Overview, F = w.Fss4Failover, D = w.Fss4Diagnostics, L = w.Fss4Logs;
    var stop = null, draft = {}, preview = null, book = null, limit = null;
    var unresolvedSave = null, savingPolicy = false;
    var pages = ['plan-overview','first-setup','run-detail','shunt-status','failover','check-settings','diag-path','dns-test','history-logs','versions-rules'];
    var labels = {matched:'一致',different:'不一致',nxdomain:'域名不存在',tls:'TLS 失败',http:'非 204 响应',proxy:'代理失败',dns:'解析失败',
        verified:'已核对',prepared:'准备完成',files_failed:'文件失败',files_verified:'文件已核对',returned:'安装返回',
        restart_returned:'重启返回',pending:'待核对',unchanged:'未变更',repair:'待修复',enabled:'已开启',disabled:'已停用',listening:'已监听',
        yes:'是',no:'否',unknown:'未知',running:'运行中',stopped:'已停止',failed:'失败',expired:'已过期',
        not_started:'未发起',limited:'不能验证此路径',import:'请先添加节点',single:'单节点',shunt:'分流',notify:'只提醒',
        off:'关闭',auto:'自动处理',ok:'通过',success:'成功',registration:'登记',start:'开始',protected:'保护',rollback:'回退',timeout:'超时',empty:'无记录',refused:'拒绝',paused:'已暂停',live:'实时',history:'历史',
        saved_only:'仅保存',loaded:'已加载',old_running:'保持旧版运行'};
    var SECRET_CORE = '(?:password|passwd|passphrase|secret|secretKey|preSharedKey|privateKey|privkey|psk|api[_-]?key|wg_secret_key|wg_preshared_key|wg_fm_pass|masque_pass|masque_warp_privkey|l3_finalmask_json|finalmask|fmpass|fm_pass|hy2_obfs_pass|hy2_pass|naive_pass|anytls_pass|xray_uuid|v2ray_uuid|trojan_uuid|token|uuid|cookie|authorization|credential)';
    var SECRET_KEY_PAT = '(?:(?:[A-Za-z0-9_.-]*_)?' + SECRET_CORE + '(?:_\\d+)?|ss_subprof_(?!ids\\b)[A-Za-z0-9_]+|fss_node_\\d+|ss_online_links|ss_base64_links)';
    var RE_PEM_FULL = /-----BEGIN [A-Z0-9 _-]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 _-]*PRIVATE KEY-----/gi;
    var RE_PEM_HEAD = /-----BEGIN [A-Z0-9 _-]*PRIVATE KEY-----[^\r\n]*/gi;
    var RE_PROXY_URI = /\b(?:ss|ssr|vmess|vless|trojan|hysteria2?|hy2|tuic|anytls|naive\+https|naive\+quic|socks5?|wg|wireguard|masque):\/\/[^\s"'<>)\]}]+/gi;
    var RE_HTTP_URI = /\bhttps?:\/\/[^\s"'<>}\]]+/gi;
    var RE_QUERY_SECRET = /([?&](?:token|key|pass|password|secret|uuid|privkey|psk|fmpass|finalmask)=)[^&#\s"'<>)\]}]+/gi;
    var RE_AUTH_HEADER = /\bAuthorization\s*:\s*(?:(?:Bearer|Basic|Token)\s+)?[^\s"',;)\]}]+/gi;
    var RE_BEARER_BASIC = /\b(Bearer|Basic)\s+(?!\[REDACTED\])[A-Za-z0-9._~+\/=-]{8,}/gi;
    var RE_STANDALONE_TOKEN = /\b(Token)\s+(?!\[REDACTED\])(?=[A-Za-z0-9._~+\/=-]*[0-9._~+\/=-])[A-Za-z0-9._~+\/=-]{12,}/gi;
    var RE_FM_OBJ_START = /(?:(["'])((?:[A-Za-z0-9_.-]*_)?(?:l3_finalmask_json|finalmask)(?:_\d+)?)\1\s*:\s*|(?:^|[^A-Za-z0-9_.-])((?:[A-Za-z0-9_.-]*_)?(?:l3_finalmask_json|finalmask)(?:_\d+)?)\s*[:=]\s*)\{/gi;
    var RE_JSON_SECRET = new RegExp('(["\'])(' + SECRET_KEY_PAT + ')\\1\\s*:\\s*(["\'])(?:\\\\.|(?!\\3)[^\\\\])*\\3', 'gi');
    var RE_KV_QUOTED = new RegExp('(^|[^A-Za-z0-9_.-])(' + SECRET_KEY_PAT + ')(\\s*[:=]\\s*)(["\'])(?:\\\\.|(?!\\4)[^\\\\])*\\4', 'gi');
    var RE_KV_PLAIN = new RegExp('(^|[^A-Za-z0-9_.-])(' + SECRET_KEY_PAT + ')(\\s*[:=]\\s*)(?!\\[REDACTED\\])[^\\s,;&"\')\\]\\}]+', 'gi');
    var IPV6_CORE = '(?:(?:[0-9a-f]{1,4}:){1,7}:(?:(?:[0-9a-f]{1,4}:)*(?:[0-9a-f]{1,4}|(?:\\d{1,3}\\.){3}\\d{1,3}))?|::(?:(?:[0-9a-f]{1,4}:)*(?:[0-9a-f]{1,4}|(?:\\d{1,3}\\.){3}\\d{1,3}))|(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}|(?:[0-9a-f]{1,4}:){6}(?:\\d{1,3}\\.){3}\\d{1,3})';
    var RE_IPV6_BRACKET = new RegExp('\\[' + IPV6_CORE + '\\]', 'gi');
    var RE_IPV6_BARE = new RegExp('(^|[^A-Za-z0-9_:])' + IPV6_CORE + '(?=$|[^A-Za-z0-9_:])', 'gi');
    var RE_IPV4 = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;

    function makeThenable(executor) {
        if (typeof Promise === 'function') return new Promise(executor);
        var state = 0, adopted = false, val, queue = [], api;
        function flush() {
            while (queue.length) {
                var item = queue.shift();
                var fn = state === 1 ? item.ok : item.err;
                if (typeof fn !== 'function') {
                    if (state === 1) item.resolve(val);
                    else item.reject(val);
                    continue;
                }
                try { item.resolve(fn(val)); } catch (e) { item.reject(e); }
            }
        }
        function settle(nextState, v) {
            if (state !== 0) return;
            if (nextState === 1 && v === api) { settle(2, new Error('self')); return; }
            if (nextState === 1 && v && (typeof v === 'object' || typeof v === 'function') && typeof v.then === 'function') {
                var called = false;
                try {
                    v.then(function(y) { if (!called) { called = true; settle(1, y); } },
                        function(r) { if (!called) { called = true; settle(2, r); } });
                } catch (e) { if (!called) { called = true; settle(2, e); } }
                return;
            }
            state = nextState;
            val = v;
            flush();
        }
        function resolve(v) { if (adopted) return; adopted = true; settle(1, v); }
        function reject(r) { if (adopted) return; adopted = true; settle(2, r); }
        api = {
            then: function(onOk, onErr) {
                return makeThenable(function(res, rej) {
                    queue.push({ok: onOk, err: onErr, resolve: res, reject: rej});
                    if (state !== 0) flush();
                });
            },
            'catch': function(onErr) { return api.then(undefined, onErr); }
        };
        try { executor(resolve, reject); } catch (e) { reject(e); }
        return api;
    }
    function resolved(val) {
        if (typeof Promise === 'function') return Promise.resolve(val);
        return makeThenable(function(resolve) { resolve(val); });
    }
    function connected(el) {
        if (!el) return false;
        if (typeof el.isConnected === 'boolean') return el.isConnected;
        var doc = el.ownerDocument;
        if (!doc) return false;
        if (doc.body && typeof doc.body.contains === 'function') return doc.body.contains(el);
        if (doc.documentElement && typeof doc.documentElement.contains === 'function') return doc.documentElement.contains(el);
        var cur = el;
        while (cur) {
            if (cur === doc) return true;
            cur = cur.parentNode;
        }
        return false;
    }
    function redactFinalmaskObjects(s) {
        if (!s || s.indexOf('{') < 0) return s;
        RE_FM_OBJ_START.lastIndex = 0;
        var out = '', pos = 0, m;
        while ((m = RE_FM_OBJ_START.exec(s)) !== null) {
            var braceIdx = RE_FM_OBJ_START.lastIndex - 1;
            var depth = 1, i = braceIdx + 1, inStr = null, esc = false;
            while (i < s.length && depth > 0) {
                var ch = s.charAt(i);
                if (inStr) {
                    if (esc) { esc = false; }
                    else if (ch === '\\') { esc = true; }
                    else if (ch === inStr) { inStr = null; }
                } else {
                    if (ch === '"' || ch === "'") inStr = ch;
                    else if (ch === '{') depth++;
                    else if (ch === '}') depth--;
                }
                i++;
            }
            var endIdx = depth === 0 ? i : s.length;
            out += s.slice(pos, braceIdx) + (m[1] ? '"[REDACTED]"' : '[REDACTED]');
            pos = endIdx;
            RE_FM_OBJ_START.lastIndex = pos;
        }
        return pos === 0 ? s : out + s.slice(pos);
    }
    function redactText(input) {
        if (input === null || input === undefined) return '';
        var s = String(input);
        if (!s) return s;
        s = s.replace(RE_PEM_FULL, '[REDACTED_KEY]');
        s = s.replace(RE_PEM_HEAD, '[REDACTED_KEY]');
        s = s.replace(RE_PROXY_URI, '[REDACTED_URI]');
        s = s.replace(RE_HTTP_URI, '[REDACTED_URI]');
        s = s.replace(RE_QUERY_SECRET, '$1[REDACTED]');
        s = s.replace(RE_AUTH_HEADER, 'Authorization: [REDACTED]');
        s = s.replace(RE_BEARER_BASIC, '$1 [REDACTED]');
        s = s.replace(RE_STANDALONE_TOKEN, '$1 [REDACTED]');
        s = redactFinalmaskObjects(s);
        s = s.replace(RE_JSON_SECRET, '$1$2$1:$3[REDACTED]$3');
        s = s.replace(RE_KV_QUOTED, '$1$2$3$4[REDACTED]$4');
        s = s.replace(RE_KV_PLAIN, '$1$2$3[REDACTED]');
        s = s.replace(RE_IPV6_BRACKET, '[REDACTED_IP]');
        s = s.replace(RE_IPV6_BARE, '$1[REDACTED_IP]');
        s = s.replace(RE_IPV4, '[REDACTED_IP]');
        return s;
    }
    function show(v) {
        if (v === null || v === undefined || v === '') return '未知';
        return Object.prototype.hasOwnProperty.call(labels,v) ? labels[v] : redactText(String(v));
    }
    function element(parent, tag, text, css) {
        var e = parent.ownerDocument.createElement(tag);
        if (css) e.className = css;
        if (text !== undefined) e.textContent = text;
        parent.appendChild(e);
        return e;
    }
    function copyFlat(obj) {
        var out = {};
        Object.keys(obj || {}).forEach(function(k) { out[k] = obj[k]; });
        return out;
    }
    function navTo(hash) {
        if (w.Fss4Nav && typeof w.Fss4Nav.navigateTo === 'function') {
            w.Fss4Nav.navigateTo(hash);
        } else if (w.Fss4Nav && typeof w.Fss4Nav.navigateHash === 'function') {
            w.Fss4Nav.navigateHash(hash);
        }
    }
    function saved() {
        var kv = {};
        [w.db_ss,w.db_fss,w.db_acl].forEach(function(src) {
            Object.keys(src || {}).forEach(function(k) {
                if (/^(?:ss_|ssconf_|fss_)/.test(k)) kv[k] = src[k];
            });
        });
        var schema = (w.Fss4Network && typeof w.Fss4Network.detectStorageSchema === 'function')
            ? w.Fss4Network.detectStorageSchema(kv)
            : (String(kv.fss_data_schema || '') === '2' ? 2 : 1);
        return {kv:kv,edition:w.PKG_TYPE,schema:schema,view:'saved'};
    }
    function context(page) {
        var snapshot = saved(), kv = snapshot.kv, schema = snapshot.schema, active = null;
        var shunt = String(kv.ss_basic_mode) === '7';
        var system = schema === 2 ? kv.fss_node_current : kv.ssconf_basic_node;
        var result = {schema:schema,kv:kv,nodes:[],system:null,shunt:shunt};
        if (['first-setup','failover','check-settings','diag-path'].indexOf(page) < 0) return result;
        if (!w.Fss4Network || typeof w.Fss4Network.extractNodesFromKv !== 'function') return result;
        var records = w.Fss4Network.extractNodesFromKv(kv,snapshot);
        var viewNodes = [], extras = {};
        records.forEach(function(n) {
            var lm = n.l3Meta && n.l3Meta.isL3 ? n.l3Meta : null;
            var entry = {
                uid:n.uid,
                locator:n.locator,
                identity:n.identity,
                state:n.state,
                valid:n.state === 'ready',
                run:n.capability.run,
                shunt:n.capability.shunt,
                compatible:shunt ? n.capability.shunt : n.capability.run,
                type:n.type,
                l3Meta:lm,
                l3Proto:lm ? lm.proto : null,
                masqueAlpn:lm ? lm.masqueAlpn : null,
                customL3Proto:lm && lm.customL3Proto ? lm.customL3Proto : null,
                l3V6Ready:lm ? lm.v6Ready : true
            };
            viewNodes.push(entry);
            var ex = {
                ssObfs:n.ssObfs || '0',
                dialerRaw:n.dialerRaw || '',
                dialerIdent:n.dialerIdent || ''
            };
            if (lm) {
                if (lm.customL3Proto) ex.customL3Proto = lm.customL3Proto;
                ex.l3Proto = lm.proto;
                if (lm.masqueMode) ex.masqueMode = lm.masqueMode;
                if (lm.masqueAlpn) ex.masqueAlpn = lm.masqueAlpn;
                ex.l3V6Ready = lm.v6Ready;
                if (lm.mtu !== null && lm.mtu !== undefined) ex.wgMtu = lm.mtu;
                if (lm.hasFinalMask) ex.l3HasFm = true;
            }
            extras[String(n.locator)] = ex;
            if (n.state === 'ready' && n.identity && !/^local:loc[0-9]+$/.test(n.uid)) {
                if (String(system) === String(n.locator)) active = n.uid;
                result.nodes.push(entry);
            }
        });
        result.system = active;
        result.refs = w.Fss4Network.buildRefsArrayForSnapshot(snapshot,records);
        result.view = {
            nodes:viewNodes,
            extras:extras,
            edition:snapshot.edition,
            kv:{
                ss_basic_mode:kv.ss_basic_mode,
                ss_basic_proxy_ipv6:kv.ss_basic_proxy_ipv6,
                ss_basic_proxy_ipv6_outbound:kv.ss_basic_proxy_ipv6_outbound
            }
        };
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
    function sanitizeFailoverField(key, raw) {
        if (raw === null || raw === undefined) return null;
        var s = String(raw).replace(/^\s+|\s+$/g, '');
        if (s === '') return null;
        if (key === 'ss_failover_enable' || key === 'ss_failover_c1' || key === 'ss_failover_c2' || key === 'ss_failover_c3') {
            if (s === '0' || s === 'false') return '0';
            if (s === '1' || s === 'true') return '1';
            return null;
        }
        if (!/^[0-9]+$/.test(s)) return null;
        var n = parseInt(s, 10);
        if (key === 'ss_failover_s1' || key === 'ss_failover_s2_1' || key === 'ss_failover_s2_2' || key === 'ss_failover_s3_1') {
            return (n >= 1 && n <= 60) ? String(n) : null;
        }
        if (key === 'ss_failover_s3_2') {
            return (n >= 100 && n <= 10000) ? String(n) : null;
        }
        if (key === 'ss_failover_s4_1') {
            return ['0','1','2'].indexOf(s) >= 0 ? s : null;
        }
        if (key === 'ss_failover_s4_2') {
            return ['1','2','3'].indexOf(s) >= 0 ? s : null;
        }
        if (key === 'ss_failover_s5') {
            return ['1000','2000','3000','4000'].indexOf(s) >= 0 ? s : null;
        }
        if (key === 'ss_basic_interval') {
            return ['1','2','3','4','5'].indexOf(s) >= 0 ? s : null;
        }
        return null;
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
                resolved().then(function() {
                    if (!connected(box) || id !== serial) return null;
                    return request(w.Fss4Transport);
                }).then(function(r) {
                    if (!connected(box) || id !== serial) return;
                    note.textContent = r && describe(r) || unavailable;
                }).catch(function() {
                    if (connected(box) && id === serial) note.textContent = unavailable;
                }).then(function() { if (id === serial) btn.disabled = false; });
            });
            return btn;
        }
        function settings() {
            var t = shared.interval;
            item('采样间隔',t ? t.minSec + '–' + t.maxSec + ' 秒' : null);
            item('历史上限',shared.historyLines);
            item('处理方式',shared.policy.mode);
            item('备用身份',shared.backup ? redactText(shared.backup) : (shared.reason === 'IDENTITY_MISMATCH' ? '身份不符' : '未选或待核对'));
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
                return boot + next + ' · 版本 ' + redactText(r.version) + ' · 原服务' + (r.originalEnabled ? '开启' : '停用') +
                    ' · 阶段 ' + show(r.phase) + ' · 登记 ' + show(r.registration) +
                    ' · 服务交接 ' + show(r.service) + ' · 通信交接 ' + show(r.communication) +
                    (r.current ? ' ｜ 当前文件 ' + show(r.filesNow) + ' · 当前登记 ' + show(r.registrationNow) +
                        ' · 当前开关 ' + show(r.enableNow) + ' · Xray 双端口 ' + show(r.xrayNow) + warning +
                        ' · 803 端口 ' + show(r.websocketNow) + ' · 通信可用性待验证，未核实业务路径' : ' ｜ 历史记录，不代表当前状态');
            },'请核对原任务号或安装记录，勿重复安装',[task]);
            var localVer = (x.kv && x.kv.ss_basic_version_local) || (w.db_ss && w.db_ss.ss_basic_version_local) || '未读取';
            title('5 段独立维护与通道隔离摘要');
            item('本地插件版本',redactText(localVer));
            item('通道隔离','4.0 内部开发/测试通道 · 禁用 LTS 插件自动更新');
            item('5 段独立更新','插件本包 / Xray 核心 / 规则集 / 订阅节点 / 状态与测速');
            item('更新前空间与备份建议','更新前请确认 /jffs 剩余空间充足，并先前往备份与恢复页导出离线备份以便必要时手动回退');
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
                resolved().then(function() { return get(); }).then(function(probe) {
                    var r = O.dnsReadback(probe);
                    if (!r) throw new Error('unavailable');
                    if (!connected(box)) return;
                    dnsInfo.textContent = 'DNS 保存版 / 加载版 ' + show(r.saved) + ' / ' + show(r.loaded) +
                        (r.plan ? ' · 方案 ' + redactText(r.plan) + ' · UDP、TCP 和查询已回读' : ' · 缺少同代回执') +
                        (r.state === 'pending' ? ' · 有待应用修改' : '') + ' · 仅限 DNS 组件';
                }).catch(function() {
                    if (connected(box)) dnsInfo.textContent = '未能核对 DNS 回执，运行状态未知';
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
                    (v.samples ? ' ｜ 系统检测 ' + redactText(v.samples.source) + ' · ' + sampleTime(v.samples.at) +
                        ' · 核对时距采样 ' + (v.sampledAt - v.samples.at) + ' 秒' +
                        ' · 国内 ' + show(v.samples.china) + ' · 国外 IPv4 ' + show(v.samples.foreign4) +
                        ' · 国外 IPv6 ' + show(v.samples.foreign6) : ' ｜ 系统检测未知') +
                    ' · 未验证匹配条件和终端访问';
            },'无法核对 Xray 运行证据');
            if (page === 'plan-overview') {
                item('模式',ov.mode); item('入口',ov.entry); item('系统代理',ov.system); item('未命中',ov.fallback);
                item('设备数',ov.devices); item('端口',ov.ports); item('失效引用数',ov.targets === null ? null : ov.invalid);
                ov.rows.forEach(function(r) {
                    function path(leg) { return leg ? (leg.front ? redactText(leg.front) + ' → ' : '') + redactText(leg.tag) : '未知'; }
                    item(r.order + '. ' + redactText(r.name),(r.invalid ? '失效 · ' : '') + 'IPv4 ' + path(r.ipv4) + ' / IPv6 ' + path(r.ipv6));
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
            var cohortBar = element(box,'div',undefined,'fss4-actions');
            cohortBar.setAttribute('data-welcome-cohorts','1');
            [
                ['从文件/链接导入','#imports'],
                ['配置订阅档案','#profiles'],
                ['手动添加节点','#config'],
                ['从离线备份恢复','#backup']
            ].forEach(function(pair) {
                var nb = element(cohortBar,'button',pair[0],'fss4-btn');
                nb.type = 'button';
                nb.setAttribute('data-welcome-target',pair[1]);
                nb.onclick = function() { navTo(pair[1]); };
            });
            title('三步显式启用引导');
            item('启用流程','仅保存节点 → 确认主/兜底出口 → 单独启用，默认不自动开机');
            item('安全边界','进入、切页与跳转入口均不写入配置，也不自动拉起服务');
        } else if (page === 'failover' || page === 'check-settings') {
            title('检测与恢复 · 已保存策略'); settings();
            item('4.0 Beta','启用检测后仅提醒。保存策略不会授权自动关闭、重启或切换出口。');
            if (page === 'failover') {
                var choices = [['','不指定备用']].concat((x.nodes || []).filter(function(n) {
                    return n.uid !== x.system && n.compatible;
                }).map(function(n) { return [n.uid,'节点 ' + n.locator]; }));
                var pendingSave = null, confirmSerial = 0, legacyBound = [];
                var choice = select('预演备用',choices,'backup',shared.backup || '',function() { invalidatePreview(); });
                var report = output();
                var confirmBtn = null, receiptNote = null;
                function invalidatePreview() {
                    confirmSerial++;
                    pendingSave = null;
                    if (confirmBtn) {
                        confirmBtn.disabled = true;
                        confirmBtn.hidden = true;
                    }
                    if (receiptNote && !unresolvedSave && !savingPolicy) receiptNote.textContent = '';
                }
                preview = function(fromLegacy) {
                    if (savingPolicy || unresolvedSave) { showPending(); return; }
                    invalidatePreview();
                    var kv = {}, d = box.ownerDocument;
                    Object.keys(x.kv || {}).forEach(function(k) { kv[k] = x.kv[k]; });
                    var original = d.getElementById('ss_failover_s4_3'), uid = choice.value;
                    if (fromLegacy && original) {
                        var matches = (x.nodes || []).filter(function(n) { return String(n.locator) === original.value; });
                        if (original.value && matches.length !== 1) { report.textContent = '备用身份待核对，不提交'; return; }
                        uid = original.value ? matches[0].uid : null;
                    }
                    var change = F.editBackup(x,uid || null);
                    if (change.error) { report.textContent = '备用不可用，请重新选择'; return; }
                    var validatedFields = {};
                    Object.keys(change.fields).forEach(function(k) {
                        kv[k] = change.fields[k];
                        validatedFields[k] = String(change.fields[k]);
                    });
                    ['s1','s2_1','s2_2','s3_1','s3_2','s4_1','s4_2','s5','enable','c1','c2','c3'].forEach(function(key) {
                        var k = 'ss_failover_' + key, field = d.getElementById(k);
                        if (field) kv[k] = field.type === 'checkbox' ? (field.checked ? '1' : '0') : field.value;
                        var clean = sanitizeFailoverField(k, kv[k]);
                        if (clean !== null) validatedFields[k] = clean;
                    });
                    var intervalEl = d.getElementById('ss_basic_interval');
                    if (intervalEl) kv.ss_basic_interval = intervalEl.value;
                    var cleanInterval = sanitizeFailoverField('ss_basic_interval', kv.ss_basic_interval);
                    if (cleanInterval !== null) validatedFields.ss_basic_interval = cleanInterval;
                    var trial = {kv:kv,schema:x.schema,system:x.system,shunt:x.shunt,nodes:x.nodes,refs:x.refs,view:x.view};
                    var plan = F.rehearse(trial);
                    report.textContent = '仅预演，未保存 · ' + redactText(uid || '未指定备用') + ' · ' +
                        (plan.errors.length ? '需核对 ' + plan.errors.map(redactText).join(' / ') :
                        '影响 ' + (plan.affects.map(redactText).join('、') || '待核对') + ' · 保持 ' + (plan.unchanged.map(redactText).join('、') || '待核对')) + ' · 手动恢复';
                    if (!plan.errors.length) {
                        pendingSave = {schema:x.schema,fields:validatedFields,backupUid:uid || null};
                        if (confirmBtn) {
                            confirmBtn.disabled = false;
                            confirmBtn.hidden = false;
                        }
                    }
                };
                action('预演故障处理',function() { preview(false); });
                confirmBtn = action('确认保存故障转移策略',function() {
                    if (!pendingSave || savingPolicy || unresolvedSave) return;
                    var payload = {
                        schema:pendingSave.schema,
                        fields:copyFlat(pendingSave.fields),
                        backupUid:pendingSave.backupUid
                    };
                    var id = ++confirmSerial;
                    if (!w.Fss4Transport || typeof w.Fss4Transport.saveFailover !== 'function') {
                        receiptNote.textContent = '受控通道未就绪（TRANSPORT_UNAVAILABLE），未写入配置';
                        return;
                    }
                    savingPolicy = true;
                    confirmBtn.disabled = true;
                    receiptNote.textContent = '正在通过受控通道保存故障转移策略';
                    resolved().then(function() {
                        if (!connected(box) || id !== confirmSerial) return null;
                        return w.Fss4Transport.saveFailover(payload);
                    }).then(function(res) {
                        if (res && res.ok !== true && res.writes === null && res.requestId) {
                            unresolvedSave = res.requestId;
                            pendingSave = null;
                            if (connected(box)) showPending();
                            return;
                        }
                        if (!connected(box) || id !== confirmSerial) return;
                        if (!res) {
                            pendingSave = null;
                            receiptNote.textContent = '受控通道未返回有效回执，请先核对已保存状态';
                            return;
                        }
                        var appliedCount = Array.isArray(res.appliedKeys) ? res.appliedKeys.length :
                            (typeof res.appliedKeys === 'number' && isFinite(res.appliedKeys) ? res.appliedKeys : null);
                        var readbackText = res.readbackVerified === true ? '回读已核对' :
                            (res.readbackVerified === false ? '回读未通过' : '');
                        var writesText = (typeof res.writes === 'number' && isFinite(res.writes)) ? ('写入 ' + res.writes + ' 项') : '';
                        if (res.ok === true) {
                            pendingSave = null;
                            confirmBtn.disabled = true;
                            confirmBtn.hidden = true;
                            receiptNote.textContent = '已保存故障转移策略' +
                                (res.requestId ? ' · 任务 ' + redactText(res.requestId) : '') +
                                (res.savedRevision !== undefined && res.savedRevision !== null ? ' · 保存版 ' + redactText(res.savedRevision) : '') +
                                (res.state ? ' · 状态 ' + show(res.state) : '') +
                                (appliedCount !== null ? ' · 生效字段 ' + appliedCount + ' 项' : '') +
                                (writesText ? ' · ' + writesText : '') +
                                (readbackText ? ' · ' + readbackText : '') +
                                (res.backupUid ? ' · 备用 ' + redactText(res.backupUid) : '') +
                                (res.message ? ' · ' + redactText(res.message) : '');
                            return;
                        }
                        if (res.writes === null) {
                            pendingSave = null;
                            receiptNote.textContent = '状态未知（写入结果未确认），请按原任务号核对' +
                                (res.requestId ? ' · 任务 ' + redactText(res.requestId) : '') +
                                (res.code ? ' · ' + redactText(res.code) : '') +
                                (res.message ? ' · ' + redactText(res.message) : '');
                            return;
                        }
                        if (res.code === 'TRANSPORT_UNAVAILABLE') {
                            receiptNote.textContent = '受控通道未就绪（TRANSPORT_UNAVAILABLE），未写入配置';
                            return;
                        }
                        receiptNote.textContent = '保存未完成 · ' + redactText(res.code || 'ERROR') +
                            (res.requestId ? ' · 任务 ' + redactText(res.requestId) : '') +
                            (appliedCount !== null ? ' · 生效字段 ' + appliedCount + ' 项' : '') +
                            (writesText ? ' · ' + writesText : '') +
                            (readbackText ? ' · ' + readbackText : '') +
                            (res.message ? ' · ' + redactText(res.message) : '') + ' · 未写入配置';
                    }).catch(function(err) {
                        pendingSave = null;
                        if (!connected(box) || id !== confirmSerial) return;
                        if (err && err.code === 'TRANSPORT_UNAVAILABLE') {
                            receiptNote.textContent = '受控通道未就绪（TRANSPORT_UNAVAILABLE），未写入配置';
                        } else {
                            receiptNote.textContent = '受控通道保存失败，请先核对状态，未回退旧写入';
                        }
                    }).then(function() {
                        savingPolicy = false;
                        if (id === confirmSerial && confirmBtn) confirmBtn.disabled = !pendingSave || !!unresolvedSave;
                    });
                });
                confirmBtn.disabled = true;
                confirmBtn.hidden = true;
                confirmBtn.setAttribute('data-failover-confirm','1');
                receiptNote = element(box,'p','','fss4-failover-receipt');
                receiptNote.setAttribute('data-failover-receipt','1');
                function showPending() {
                    confirmBtn.disabled = true;
                    confirmBtn.hidden = true;
                    if (unresolvedSave) {
                        queryBtn.hidden = false;
                        receiptNote.textContent = '状态未知（写入结果未确认），请按原任务号核对 · 任务 ' + redactText(unresolvedSave);
                    }
                }
                var queryBtn = action('查询原保存任务',function() {
                    if (!unresolvedSave || queryBtn.disabled) return;
                    var request = unresolvedSave;
                    queryBtn.disabled = true;
                    resolved().then(function() {
                        return w.Fss4Transport && typeof w.Fss4Transport.queryViaHttp === 'function' ?
                            w.Fss4Transport.queryViaHttp(request) : null;
                    }).then(function(reply) {
                        if (!connected(box) || request !== unresolvedSave) return;
                        var r = reply && reply.v === 1 && reply.kind === 'response' &&
                            reply.method === 'change.query' && reply.data;
                        var component = r && r.components && r.components.failover;
                        var saved = r && r.state === 'saved_only' && component === 'verified';
                        var restored = r && r.state === 'failed' && r.rollback === 'restored' && component === 'restored';
                        if (!r || r.requestId !== request || r.guardState !== 'unchanged' || (!saved && !restored)) {
                            showPending();
                            receiptNote.textContent += ' · 尚无可确认的终态，请在维护页核对保护与恢复状态';
                            return;
                        }
                        unresolvedSave = null;
                        queryBtn.hidden = true;
                        receiptNote.textContent = (saved ? '原任务已保存，回读已核对' : '原任务失败，已恢复原值') +
                            ' · 任务 ' + redactText(request) + ' · 请刷新配置后重新预演';
                    }).catch(function() {
                        if (connected(box)) showPending();
                    }).then(function() { queryBtn.disabled = false; });
                });
                queryBtn.setAttribute('data-failover-query','1');
                queryBtn.hidden = true;
                if (unresolvedSave) showPending();
                choice.addEventListener('input',invalidatePreview);
                choice.addEventListener('change',invalidatePreview);
                box.addEventListener('input',invalidatePreview);
                box.addEventListener('change',invalidatePreview);
                function bindLegacy(el) {
                    if (!el || typeof el.addEventListener !== 'function') return;
                    el.addEventListener('input',invalidatePreview);
                    el.addEventListener('change',invalidatePreview);
                    legacyBound.push(el);
                }
                ['s1','s2_1','s2_2','s3_1','s3_2','s4_1','s4_2','s4_3','s5','enable','c1','c2','c3'].forEach(function(k) {
                    bindLegacy(box.ownerDocument.getElementById('ss_failover_' + k));
                });
                bindLegacy(box.ownerDocument.getElementById('ss_basic_interval'));
                stop = function() {
                    invalidatePreview();
                    legacyBound.forEach(function(el) {
                        if (typeof el.removeEventListener === 'function') {
                            el.removeEventListener('input',invalidatePreview);
                            el.removeEventListener('change',invalidatePreview);
                        }
                    });
                    legacyBound = [];
                };
                title('三态策略与恢复说明');
                item('三态策略','关闭 / 仅提醒（新装默认）/ 自动处理（需明确授权）');
                item('冷却与退避','动作完成后按 60 秒 → 180 秒 → 300 秒退避并重置观测窗口，连续 3 次健康采样后清零退避');
                item('手动恢复边界','故障切换后保持手动恢复，不自动切回原主节点；固定绑定、直连、拒绝与前置链保持不变');
            }
        } else if (page === 'diag-path') {
            title('指定设备的路径证据'); settings();
            var q = data.diagnostic || {};
            var diagCtx = (x && x.view) ? x : context('diag-path');
            var result = output();
            var targets = q.devices || devices();
            var source = select('设备',targets.map(function(v,i) {return [String(i),redactText(v.label)];}),'source','0');
            var target = textInput('目标域名','target'), port = textInput('端口','port');
            if (!port.value) port.value = '443';
            var family = select('地址族',[['4','IPv4'],['6','IPv6']],'family','4');
            var proto = select('协议',[['tcp','TCP'],['udp','UDP']],'protocol','tcp');
            var hasCustomDiag = Boolean(q && (q.table || Array.isArray(q.nodes)));
            function findLandingProfile(pathArr) {
                if (!Array.isArray(pathArr) || !pathArr.length || typeof D.egressProfile !== 'function') return null;
                var landingKey = String(pathArr[pathArr.length - 1]);
                var sources = [];
                if (hasCustomDiag) {
                    if (Array.isArray(q.nodes)) {
                        sources.push({nodes:q.nodes, extras:q.extras || {}});
                    }
                } else {
                    if (diagCtx && diagCtx.view && Array.isArray(diagCtx.view.nodes)) {
                        sources.push({nodes:diagCtx.view.nodes, extras:diagCtx.view.extras || {}});
                    }
                    if (x && Array.isArray(x.nodes)) {
                        sources.push({nodes:x.nodes, extras:(x.view && x.view.extras) || {}});
                    }
                }
                for (var si = 0; si < sources.length; si++) {
                    var list = sources[si].nodes;
                    for (var ni = 0; ni < list.length; ni++) {
                        var n = list[ni];
                        if (!n) continue;
                        if (String(n.uid) === landingKey || ('loc:' + String(n.locator)) === landingKey) {
                            return D.egressProfile(n, sources[si].extras, pathArr);
                        }
                    }
                }
                return null;
            }
            function formatEgress(r) {
                if (!r || r.error || r.status !== 'matched' || r.action !== 'proxy') return '';
                var prof = findLandingProfile(r.path);
                if (!prof) return '';
                return ' ｜ 出口形态 ' + redactText(prof.summaryText) + ' · ' + redactText(prof.hardwareNote);
            }
            function selection(allowSaved) {
                var dev = targets[source.value];
                var snapshot = q.table ? q : allowSaved ? prediction() : {};
                if (!dev || !snapshot.table || !target.value) return null;
                return {table:snapshot.table,query:{tableId:snapshot.table.tableId,epoch:snapshot.epoch,
                    device:{entry:dev.entry,source4:dev.source4,mac:dev.mac,transport:proto.value,port:Number(port.value),
                        family:family.value,domain:target.value,address:null,dnsSource:dev.dnsSource}}};
            }
            var probe = D.createProbe(q.probe,function() { return connected(box) ? selection(false) : null; });
            var generation = 0;
            stop = function() {
                generation++; probe.cancel(); test.disabled = false; result.textContent = '';
                browser.cancel(); activeBrowser.disabled = false; compared.textContent = '';
            };
            box.addEventListener('input',stop);
            box.addEventListener('change',stop);
            action('解释所选路径',function() {
                stop();
                var sel = selection(true);
                if (!sel) { result.textContent = '缺少设备、目标或路由表，未发起检测'; return; }
                var req = sel.query, snapshot = sel;
                var v = D.inspect(req,snapshot.table,q.table ? q.observations : null,Date.now(),q.maxAgeMs || 60000), r = v.route;
                result.textContent = r.error ? '路径不可用 · ' + redactText(r.error) : (q.table ? '预测 · 版本 ' + redactText(r.revision) : '已保存配置预测') + ' · ' + redactText(r.reason) +
                    (r.status === 'not_entered' ? ' · 未进入' : ' · ' + redactText(r.rule || '无规则') + ' · ' + r.path.map(redactText).join(' → ')) +
                    ' ｜ 已加载路由 ' + show(v.installed) + ' ｜ 主动请求 ' + show(v.request) + ' ｜ 终端 ' + show(v.client) + formatEgress(r);
            });
            action('对照 IPv4 和 IPv6 路径',function() {
                stop();
                var sel = selection(true), samples = {}, observations = q.observations;
                if (observations) samples[family.value] = observations;
                var both = sel && D.inspectBoth(sel.query,sel.table,q.byFamily || samples,Date.now(),q.maxAgeMs || 60000);
                if (!both) { result.textContent = '请核对设备、目标域名和端口，未发起检测'; return; }
                var actionNames = {proxy:'代理',direct:'直连',blocked:'已阻止',reject:'拒绝',none:'无动作'};
                var sourceNames = {fallback:'未命中兜底',ext_policy:'专用入口',next_acl:'下一条设备规则',matched:'已匹配',blocked:'受保护'};
                var repair = {acl:'设备入口',roles:'节点引用',failover:'故障转移',rules:'分流规则'};
                both.forEach(function(v) {
                    var r = v.route, line = 'IPv' + v.family + ' · ';
                    if (r.error) line += '路径不可用 · ' + redactText(r.error);
                    else {
                        line += (r.loaded ? '加载版 ' : sel.table.view === 'loaded' ? '加载未核验 · ' : '保存版 ') + show(r.revision) + ' 预测 · ' + redactText(r.reason);
                        if (r.status === 'not_entered') line += ' · 未进入';
                        else if (r.status === 'pending') line += ' · 等待 WAN IPv6 就绪';
                        else line += ' · ' + (sourceNames[r.label] || redactText(r.rule) || '来源未知') +
                            (r.rule && r.label === 'matched' ? ' ' + redactText(r.rule) : '') + ' · ' + (actionNames[r.action] || '未知') +
                            (r.path.length ? ' · ' + r.path.map(redactText).join(' → ') : '');
                        line += ' · 可核对' + repair[r.repair] + ' ｜ 已加载路由 ' + show(v.installed) +
                            ' · 主动请求 ' + show(v.request) + ' · 终端 ' + show(v.client) + formatEgress(r);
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
                resolved(probe.run()).then(function(status) {
                    if (current !== generation || !connected(box)) return;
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
                resolved(browser.run()).then(function(status) {
                    if (current !== generation || !connected(box)) return;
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
                return resolved(reading).then(function(raw) { return D.terminalSummary(raw,tuple,Date.now()); });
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
                return v && redactText(v.target) + ' · ' + v.type + ' · ' + show(v.result) + ' · 记录数 ' + v.count +
                    (v.aliases === null ? '' : ' · CNAME ' + v.aliases + ' 跳') +
                    ' · ' + show(v.elapsedMs) + ' ms · 方案 ' + redactText(v.plan) + ' · 加载版 ' + v.revision +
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
                return resolved(client.sampleDns(host.value,type.value)).then(finish,function() { return finish(null); });
            },describeDns,'无法查询，请检查域名、WebSocket 会话、持久版 dig 和 DNS 加载回执',[group,type,host]);
            function targetNote() {
                var name = L.sampleName(group.value);
                send.hidden = !name;
                custom.hidden = !!name;
                hint.textContent = name ? '单次查询 ' + redactText(name) + ' · 本机解析，可能命中缓存，不安装工具或清缓存' :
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
                resolved(book.refresh(w.fetch && w.fetch.bind(w),groupMenu.value)).then(function() {
                    if (id === sequence && connected(box)) paint();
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
                if (!w.URL || typeof w.URL.createObjectURL !== 'function' || typeof w.Blob !== 'function') {
                    list.textContent = '当前浏览器不支持本地文件下载，请使用现代浏览器导出脱敏历史';
                    return;
                }
                var a = box.ownerDocument.createElement('a');
                a.href = w.URL.createObjectURL(new w.Blob([JSON.stringify(file)],{type:'application/json'}));
                a.download = 'history-' + file.source + '.json'; a.click();
                if (typeof w.URL.revokeObjectURL === 'function' && typeof w.setTimeout === 'function') {
                    w.setTimeout(function() { w.URL.revokeObjectURL(a.href); },1000);
                }
            });
        }
    }
    w.Fss4Stage3 = {render:render, previewBackup:function() { if (preview) preview(true); }, redactText:redactText};
}(window));
