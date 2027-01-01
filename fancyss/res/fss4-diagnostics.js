(function(root, factory) {
    if (typeof module === 'object' && module.exports) module.exports = factory(require('./fss4-routes'));
    else root.Fss4Diagnostics = factory(root.Fss4Routes);
}(this, function(Routes) {
    'use strict';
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
    function trace(req, table) {
        if (!Routes.checkTraceRequestData(req)) return {error:'INVALID_REQUEST'};
        var r = Routes.computeRoutesTraceModel(req, table);
        if (r.__fault) return {error:r.__fault.code};
        // A request for the loaded view can still compile to a prediction.
        var status = Routes.traceStatus(r), requested = table.view === 'loaded';
        var loaded = requested && r.evidence === 'loaded' && req.epoch.loadedRevision <= req.epoch.savedRevision &&
            Routes.loadedOk(table,{view:table.view,epoch:req.epoch});
        var path = r.entered ? r.path : [];
        return {status:status, reason:r.reason, label:Routes.traceResultLabel(r),
            acl:r.aclId, rule:r.entered ? r.ruleId : null, path:path, source:r.source,
            action:r.action, family:r.family, loaded:loaded, revision:requested ? req.epoch.loadedRevision : req.epoch.savedRevision,
            prediction:true, canProbe:loaded && status === 'matched' && ['proxy','direct'].indexOf(r.action) >= 0,
            repair:!r.entered ? 'acl' : r.action === 'blocked' ? 'roles' : r.source === 'system' ? 'failover' : 'rules'};
    }
    function key(req, route) {
        return Routes.canon([req,route]);
    }
    function inspect(req, table, observations, now, maxAge) {
        var r = trace(req,table);
        var view = {route:r, installed:'unknown', request:'not_started', client:'unknown', clientVerified:false, writes:0};
        if (r.error || !r.loaded) return view;
        ['installed','request','client'].forEach(function(name) {
            var s = observations && observations[name];
            if (!s) return;
            if (!s.route || !s.query || s.kind !== name || !Routes.isUint(now) || !Routes.isUint(maxAge) ||
                !Routes.isUint(s.at) || s.at > now || now - s.at >= maxAge ||
                key(s.query,s.route) !== key(req,r)) { view[name] = 'expired'; return; }
            if (name !== 'installed' && (!r.canProbe || s.samePath !== true)) { view[name] = 'limited'; return; }
            view[name] = ['ok','failed','timeout','empty'].indexOf(s.result) >= 0 ? s.result : 'unknown';
        });
        view.clientVerified = view.client === 'ok';
        return view;
    }
    // Resolve both families against one snapshot. Do not infer either leg
    // from the other, or reinterpret an IP literal as a domain.
    function inspectBoth(req,table,observations,now,maxAge) {
        if (!Routes.checkTraceRequestData(req) || !table || req.device.address !== null ||
            !req.device.domain || /^[0-9.]+$/.test(req.device.domain) || req.device.domain.indexOf(':') !== -1) return null;
        return ['4','6'].map(function(family) {
            var dev = {};
            Object.keys(req.device).forEach(function(k) { dev[k] = req.device[k]; });
            dev.family = family;
            var query = {tableId:req.tableId,epoch:req.epoch,device:dev};
            var view = inspect(query,table,observations && observations[family],now,maxAge);
            return {family:family,route:view.route,installed:view.installed,request:view.request,client:view.client};
        });
    }
    function aggregate(rows, epoch) {
        var byTag = Object.create(null), count = 0, up = 0, down = 0;
        // Never mix counters from a different run or an unbound sample.
        (Array.isArray(rows) ? rows : []).forEach(function(row) {
            if (!row || typeof row.tag !== 'string' || !row.tag.trim() || !Routes.isUint(row.at) ||
                Routes.canon(row.epoch) !== Routes.canon(epoch)) return;
            if (!byTag[row.tag]) count++;
            var prev = byTag[row.tag];
            if (!prev || row.at > prev.at) byTag[row.tag] = row;
            else if (row.at === prev.at && (row.up !== prev.up || row.down !== prev.down)) byTag[row.tag] = {at:row.at};
        });
        Object.keys(byTag).forEach(function(tag) {
            var r = byTag[tag];
            up = up !== null && Routes.isUint(r.up) && Routes.isUint(up + r.up) ? up + r.up : null;
            down = down !== null && Routes.isUint(r.down) && Routes.isUint(down + r.down) ? down + r.down : null;
        });
        return {targets:count, upload:count ? up : null, download:count ? down : null};
    }
    // No timers or transport on entry. One outstanding request per mounted view.
    function session() {
        var serial = 0, active = null, last = null;
        function leave() { serial++; active = null; last = null; }
        function expire(now) {
            if (active && now >= active.until) { last = {result:'timeout', id:active.id}; active = null; }
        }
        function begin(req, table, now) {
            if (!Routes.isUint(now)) return null;
            expire(now);
            var r = trace(req,table);
            if (active || !r.canProbe) return null;
            active = {id:++serial, binding:key(req,r), from:now, until:now+10000};
            last = null;
            return {id:serial, timeoutMs:10000, retries:0, scope:'diagnostics', writes:0};
        }
        function receive(reply, req, table, now) {
            if (!Routes.isUint(now)) return false;
            expire(now);
            if (!active || !reply || active.id !== reply.id || now < active.from) return false;
            var r = trace(req,table), expected = active.binding, from = active.from;
            if (!r.canProbe || expected !== key(req,r)) { active = null; return false; }
            if (!reply.query || !reply.route ||
                key(reply.query,reply.route) !== expected || reply.kind !== 'request' ||
                !Routes.isUint(reply.at) || reply.at < from || reply.at > now) return false;
            active = null;
            last = {id:reply.id,at:reply.at,samePath:reply.samePath === true,
                result:['ok','failed','timeout','empty'].indexOf(reply.result) < 0 ? 'unknown' : reply.result};
            return true;
        }
        return {begin:begin, receive:receive, leave:leave, read:function(now) { expire(now); return last; }};
    }
    // A trusted same-path adapter owns network I/O. A browser fetch of the
    // selected host would test the browser, not the specified LAN device.
    function createProbe(send, current, clock) {
        var flow = session(), active = null;
        clock = clock || {now:Date.now,
            set:function(fn,ms) { return setTimeout(fn,ms); },
            clear:function(id) { clearTimeout(id); }};
        function cancel() {
            if (active) active.end('cancelled',true);
            flow.leave();
        }
        function run() {
            if (active) return resolved('busy');
            if (typeof send !== 'function') return resolved('limited');
            var x = current(), started = clock.now();
            if (!x || !x.table || !x.query || x.table.view !== 'loaded') return resolved('limited');
            var token = flow.begin(x.query,x.table,started);
            if (!token) return resolved('limited');
            var query = JSON.parse(JSON.stringify(x.query));
            return makeThenable(function(resolve) {
                var op = active = {timer:null,abort:null,end:end};
                function end(status,abort) {
                    if (active !== op) return;
                    active = null;
                    flow.leave();
                    clock.clear(op.timer);
                    if (abort && op.abort) { try { op.abort(); } catch (ignore) {} }
                    resolve(status);
                }
                op.timer = clock.set(function() { end('timeout',true); },token.timeoutMs);
                function receive(reply) {
                    if (active !== op) return;
                    var live = current(), now = clock.now();
                    if (now >= started + token.timeoutMs) return end('timeout',true);
                    if (!live || !live.table || !live.query ||
                        !flow.receive(reply,live.query,live.table,now)) return end('expired');
                    var view = inspect(live.query,live.table,{request:reply},now,token.timeoutMs);
                    end(view.request);
                }
                try {
                    var job = send({id:token.id,query:query,timeoutMs:token.timeoutMs,retries:0});
                    if (job && typeof job.abort === 'function') op.abort = function() { job.abort(); };
                    resolved(job && job.promise || job).then(receive).catch(function() { end('failed'); });
                } catch (err) { end('failed'); }
            });
        }
        return {run:run,cancel:cancel};
    }
    // A control result never participates in inspect() or session.receive().
    function routerControl(p) {
        if (!p || p.kind !== 'router-socks-control' || p.schema !== 1 || p.target !== 'google204' ||
            p.writes !== 0 || p.samePath !== false || !Routes.isUint(p.sampledAt) || !p.sampledAt ||
            ['ok','timeout','tls','dns','proxy','http','failed'].indexOf(p.result) < 0 ||
            (p.elapsedMs !== null && (!Routes.isUint(p.elapsedMs) || p.elapsedMs > 10000)) ||
            (p.result === 'ok' && p.elapsedMs === null)) return null;
        return {result:p.result,elapsedMs:p.elapsedMs,sampledAt:p.sampledAt,
            samePath:false,clientVerified:false,writes:0};
    }
    // A HAR is supplied by the operator. Even an exact tuple match cannot
    // prove LAN identity, the loaded branch or the proxy's downstream address.
    function terminalSummary(raw, target, now) {
        if (typeof URL !== 'function') return null;
        if (!target || !Routes.isUint(now) || typeof raw !== 'string' || raw.length > 4194304 ||
            typeof target.domain !== 'string' || !/^[a-z0-9.-]+$/i.test(target.domain) ||
            !Routes.isUint(target.port) || target.port < 1 || target.port > 65535 ||
            ['tcp','udp'].indexOf(target.protocol) < 0 || ['4','6'].indexOf(target.family) < 0) return null;
        var entries, hits = 0, latest = null;
        try { entries = JSON.parse(raw).log.entries; } catch (ignore) { return null; }
        if (!Array.isArray(entries) || entries.length > 4096) return null;
        entries.forEach(function(row) {
            var req = row && row.request, res = row && row.response, timing = row && row.timings, url, ip;
            if (!req || !res || !timing || typeof req.url !== 'string' || req.url.length > 8192 ||
                typeof row.serverIPAddress !== 'string' || typeof row.startedDateTime !== 'string' ||
                !/(Z|[+-]\d\d:\d\d)$/.test(row.startedDateTime) || row._fromCache || row._fromServiceWorker ||
                row._fromDiskCache || row._fromMemoryCache || res._fromCache || res._fromDiskCache ||
                res._fromMemoryCache || res._fromServiceWorker || res._fetchedViaServiceWorker ||
                (res._transferSize !== undefined && (!Routes.isUint(res._transferSize) || !res._transferSize)) ||
                !Routes.isUint(res.status) || res.status < 200 || res.status > 599 ||
                (res.status >= 300 && res.status < 400) || res.redirectURL ||
                ![row.time,timing.send,timing.wait,timing.receive].every(function(n) {
                    return typeof n === 'number' && isFinite(n) && n >= 0 && n <= 300000;
                })) return;
            var at = Date.parse(row.startedDateTime);
            if (!Routes.isUint(at) || at + row.time > now || now - at >= 300000) return;
            try {
                url = new URL(req.url);
                ip = row.serverIPAddress;
                if (ip.indexOf(':') !== -1) {
                    if (target.family !== '6' || !/^[0-9a-f:.]+$/i.test(ip)) return;
                    if (/^\[::ffff:/i.test(new URL('https://[' + ip + ']/').hostname)) return;
                } else if (target.family !== '4' || !/^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$/.test(ip) ||
                    new URL('https://' + ip).hostname !== ip) return;
            } catch (ignore) { return; }
            if (['https:','http:'].indexOf(url.protocol) < 0 || url.username || url.password ||
                url.hostname !== target.domain.toLowerCase() ||
                Number(url.port || (url.protocol === 'https:' ? 443 : 80)) !== target.port) return;
            var protocol = String(res.httpVersion || '').toLowerCase();
            if (!(target.protocol === 'tcp' ? /^(?:http\/(?:1\.[01]|2(?:\.0)?)|h2)$/ :
                /^(?:http\/3(?:\.0)?|h3(?:-[0-9]+)?)$/).test(protocol)) return;
            hits++;
            if (!latest || at >= latest.at) latest = {at:at,status:res.status,elapsedMs:Math.round(row.time)};
        });
        return {matches:hits,latest:latest,samePath:false,clientVerified:false,writes:0};
    }

    // One explicit fixed control in the current browser. Opaque responses
    // reveal no HTTP status. Never reuse them as a successful device test.
    function browserControl(env) {
        var active = null;
        function run() {
            if (active) return resolved('busy');
            if (!env || !env.fetch || !env.AbortController) return resolved('limited');
            return makeThenable(function(resolve) {
                var ctrl = new env.AbortController();
                var op = active = {cancel:function() { end('cancelled',true); }};
                var timer = env.setTimeout(function() { end('timeout',true); },6000);
                function end(status,abort) {
                    if (op !== active) return;
                    active = null;
                    env.clearTimeout(timer);
                    if (abort) ctrl.abort();
                    resolve(status);
                }
                try {
                    resolved(env.fetch('https://www.google.com/generate_204',{method:'GET',mode:'cors',credentials:'omit',
                        redirect:'error',referrerPolicy:'no-referrer',cache:'no-store',signal:ctrl.signal}))
                        .then(function(r) {
                            end(r && r.type === 'opaque' ? 'opaque' : r && r.status === 204 ? 'received' : 'limited');
                        }).catch(function() { end('limited'); });
                } catch (ignore) { end('limited'); }
            });
        }
        return {run:run,cancel:function() { if (active) active.cancel(); }};
    }
    function egressProfile(node, extras, chainPath) {
        var prof = (Routes && typeof Routes.egressProfile === 'function')
            ? Routes.egressProfile(node || {type: null}, extras || {}, chainPath || [])
            : {carrier: 'l4_proxy', protocolLabel: 'L4 TCP/UDP Proxy', transportLayer: 'L4 TCP/UDP', eliminatesRttScissors: false, requiresUdpFront: false, v6Ready: true, chained: Array.isArray(chainPath) && chainPath.length > 1};
        return {
            carrier: prof.carrier,
            protocolLabel: prof.protocolLabel,
            transportLayer: prof.transportLayer,
            eliminatesRttScissors: Boolean(prof.eliminatesRttScissors),
            requiresUdpFront: Boolean(prof.requiresUdpFront),
            v6Ready: Boolean(prof.v6Ready),
            chained: Boolean(prof.chained),
            summaryText: prof.eliminatesRttScissors
                ? ('L3 IP 隧道（消除 TCP/TLS RTT 剪刀差） · ' + prof.protocolLabel)
                : ('L4 TCP/UDP 代理（存在 TCP/TLS RTT 剪刀差） · ' + prof.protocolLabel),
            hardwareNote: '实机抓包验证 RTT_TCP 与 RTT_TLS 差值需在物理路由器执行'
        };
    }
    // Static, non-sensitive failure descriptions. Raw responses and error messages
    // never enter labels, URLs or logs; no failure offers an unrelated DNS load.
    function channelFailure(code, area, reasonText) {
        area = area || 'diag';
        var label, reason, retryLabel = area === 'dig' ? '重新查询' : area === 'logs' ? '重试读取' : '重新读取';
        var repairRoute = 'status', repairLabel = '查看运行详情', repairParams = {};
        if (code === 'query_failed') {
            label = '查询失败';
            reason = area === 'dig' ? 'DNS 查询未成功（解析失败、超时或被拒绝）' : area === 'logs' ? '日志查询请求未完成或连接中断' : '查询未完成，未取得可用结果';
            if (area === 'dig') { repairRoute = 'logs'; repairLabel = '查看解析日志'; repairParams = {tabName:'resolver'}; }
            else if (area === 'logs') { repairRoute = 'main'; repairLabel = '查看任务记录'; }
            else { repairRoute = 'acl'; repairLabel = '查看访问控制'; retryLabel = '重试查询'; }
        } else if (code === 'execution_failed') {
            label = '执行失败';
            reason = area === 'dig' ? '探测执行器调用失败，未生成可核验回执' : area === 'logs' ? '日志读取任务执行异常，本次刷新未完成' : '执行器调用失败，未返回可验证结果';
            repairRoute = 'logs'; repairLabel = '查看插件日志'; repairParams = {tabName:'plugin'};
        } else if (code === 'receipt_unavailable') {
            label = '回执不可用';
            reason = area === 'dig' ? '未收到 DNS 探测回执（通道未连接、工具未就绪或运行代次已变化）' : area === 'logs' ? '日志文件未返回可用回执（读取通道或登录状态不可用）' : '设备状态回执不可用，无法核实运行证据';
        } else if (code === 'unverifiable_response') {
            label = '响应不可验证';
            reason = area === 'dig' ? '探测响应的格式、目标或代次无法核验，未采用该响应' : area === 'logs' ? '日志响应格式无法识别或已超限，原始内容未展示' : '响应内容无法核验，未作为运行证据';
            repairLabel = '核对运行详情';
        } else {
            return null;
        }
        if (typeof reasonText === 'string' && reasonText) reason = reasonText;
        return {code:code, label:label, reason:reason, message:label + '：' + reason,
            retryLabel:retryLabel, repairRoute:repairRoute, repairLabel:repairLabel, repairParams:repairParams,
            writes:0, allowLoadDns:false};
    }
    function digFailure(info) {
        info = info || {};
        if (!info.supported) return channelFailure('receipt_unavailable', 'dig', 'DNS 探测通道未就绪或未连接，未收到执行回执');
        if (info.threw || info.rejected) return channelFailure('execution_failed', 'dig');
        if (!info.rawReceived) return channelFailure('receipt_unavailable', 'dig', '未收到 DNS 探测回执（dig 工具未就绪、服务未运行或代次校验未通过）');
        if (info.expired) return channelFailure('unverifiable_response', 'dig', '采样已过期或设备时钟异常，请重新查询');
        if (info.stale) return channelFailure('unverifiable_response', 'dig', '加载方案或版本已变化，原采样不能代表当前运行');
        if (!info.validSample) return channelFailure('unverifiable_response', 'dig');
        if (info.result === 'timeout') return channelFailure('query_failed', 'dig', 'DNS 查询超时，未收到上游应答');
        if (info.result === 'refused') return channelFailure('query_failed', 'dig', 'DNS 查询被拒绝（REFUSED）');
        if (info.result === 'failed') return channelFailure('query_failed', 'dig', 'DNS 查询失败（解析失败或返回异常）');
        return null;
    }
    function logFailure(info) {
        info = info || {};
        if (info.noFetch) return channelFailure('receipt_unavailable', 'logs', '日志只读请求通道不可用，无法读取日志文件');
        if (info.rejected) return channelFailure('execution_failed', 'logs');
        if (info.threw) return channelFailure('query_failed', 'logs', '日志读取请求失败（连接中断或请求被拒绝）');
        if (info.httpBad) {
            var st = Routes.isUint(info.status) && info.status > 0 ? info.status : 0;
            return channelFailure('receipt_unavailable', 'logs', '日志接口返回异常状态（HTTP ' + (st || '未知') + '）或发生页面跳转，可能未登录或服务未发布日志');
        }
        if (info.contentFailed) return channelFailure('unverifiable_response', 'logs');
        return channelFailure('receipt_unavailable', 'logs', '日志读取未获得 HTTP 回包或未完成响应，无法核实日志内容');
    }
    return {terminalSummary:terminalSummary,browserControl:browserControl,routerControl:routerControl,createProbe:createProbe,trace:trace, inspect:inspect, inspectBoth:inspectBoth, aggregate:aggregate, session:session, egressProfile:egressProfile,
        channelFailure:channelFailure, digFailure:digFailure, logFailure:logFailure};
}));
