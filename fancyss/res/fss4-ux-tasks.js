/* A comparison is local. Only a scoped grant from the router may authorize confirmation. */
(function () {
    'use strict';
    window.Fss4UX.register(function (u) {
        var win=u.win, state=u.state, dns='ss_basic_dns_plan', bridge, probe, client, appliedPending=null;
        var busy=false, serial=0, pending=null, history=[], key='fss4.ux.pending.v1', blocked=false;
        // Explicit false is a deployment kill switch. An absent flag uses device capabilities.
        // True never substitutes for a probed, authenticated grant.
        var dnsEnabled=win.FSS4_REAL_DNS_TRANSPORT_ENABLED===undefined || win.FSS4_REAL_DNS_TRANSPORT_ENABLED===true;
        var grantUntil=0;
        function needsBridge(route) {
            return ['fail','dig','main','protection','diag'].indexOf(route)>=0 || (dnsEnabled && route==='dns');
        }
        function useProbe(p) {
            probe=p;
            grantUntil=p && p.dnsPlanAuthorized===true ? Date.now()+1000*p.sessionTtlSec : 0;
        }
        state.invalidateTransport=function(){useProbe(null);client=null;};
        function schema(){return String(u.fss().fss_data_schema)==='2'?2:1;}
        function dnsName(v){return ({1:'ChinaDNS-NG',2:'SmartDNS'})[v] || '待核实';}
        function current(){return String(u.get(dns,u.saved(dns,'1')));}
        function uxDnsBusy() { var st = state.uxDnsState && state.uxDnsState(); return Boolean(st && st.busy); }
        function uxDnsPending() { var st = state.uxDnsState && state.uxDnsState(); return Boolean(st && st.pending); }
        function uxDnsGuardActive() { var st = state.uxDnsState && state.uxDnsState(); return Boolean(st && st.guardActive); }
        function uxDnsBlocked() { var st = state.uxDnsState && state.uxDnsState(); return Boolean(st && (st.blocked || st.guardActive)); }
        function anyBusy() { return Boolean(busy || uxDnsBusy()); }
        function anyPending() { return Boolean(pending || uxDnsPending()); }
        function anyBlocked() { return Boolean(blocked || uxDnsBlocked()); }
        state.sharedDnsBridge=function(){return bridge || null;};
        function ready() {
            return !!(client && probe && probe.ok && probe.hasSessionToken && probe.guardState==='unchanged' &&
                !probe.legacyLockBusy && !probe.externalDrift && !anyPending() && !anyBusy() && !anyBlocked());
        }
        function evidence() {
            var runtime=state.latestRuntime && state.latestRuntime(), observedDns=runtime && runtime.dnsReceipt;
            var versions=client ? client.getVersions() : {};
            var savedRev=versions.savedRevision==null?null:versions.savedRevision;
            var loadedRev=versions.loadedRevision==null?null:versions.loadedRevision;
            var loadedPlan=loadedRev==null?null:(probe && probe.loadedDns);
            if (savedRev==null && observedDns && observedDns.savedPlan===String(u.saved(dns,'1'))) {
                savedRev=observedDns.savedRevision;
                loadedRev=observedDns.loadedRevision;
                loadedPlan=observedDns.loadedPlan;
            }
            var tools=probe && probe.tools || {};
            var allowed=!!(dnsEnabled && ready() && probe.dnsPlanAuthorized===true && Date.now()<grantUntil &&
                client.probeChannel().ok && probe.dnsBefore===String(u.saved(dns,'1')) &&
                probe.savedRevision===savedRev && probe.loadedRevision===loadedRev &&
                Array.isArray(probe.allowedScopes) && probe.allowedScopes.length===1 && probe.allowedScopes[0]==='dns.plan');
            return {savedRevision:savedRev,
                loadedRevision:loadedRev,
                dnsPlan:loadedPlan,
                canWriteDns:allowed,
                canLoadDns:allowed && probe.serviceEnabled===true && tools.ssconfig===true && tools.listenerCheck===true &&
                    (tools.dnsclient===true || tools.dig===true || (tools.nslookup===true && String(u.saved('ss_basic_dns_serverx'))==='1'))};
        }
        u.evidence=evidence;
        function connect() {
            if (!win.Fss4Transport || !win.Fss4Drafts || busy) return;
            busy=true;
            bridge=bridge || win.Fss4Transport.createRouterTransport(win.FSS4_REAL_DNS_TRANSPORT_OPTS || {});
            return bridge.probe().then(function(p){
                busy=false;
                useProbe(p);
                if (p && p.ok) {
                    var opts=bridge.createDraftSessionOpts({schema:schema()});
                    client=win.Fss4Drafts.createDraftSession(opts);
                } else client=null;
                u.render();
            },function(){busy=false; state.invalidateTransport(); u.render();});
        }
        function syncSavedState(silent) {
            if (anyBusy() || anyPending()) return;
            if (!win.$ || !win.$.ajax) return u.toast('同步配置失败，请稍后重试。');
            busy=true;
            u.render();
            u.readSnapshot(win, function(ss, fss) {
                if (appliedPending) {
                    settleApplied(appliedPending.change,appliedPending.hash,ss.ss_basic_shunt_rules);
                    appliedPending=null;
                }
                state.invalidateTransport();
                win.db_ss = ss;
                win.db_fss = fss;
                blocked = false;
                busy = false;
                if (state.ensureAcl) state.ensureAcl(true);
                if (state.observeRoute) state.observeRoute(u.route());
                if (bridge || needsBridge(u.route())) connect();
                u.render();
                if (!silent) u.toast('已同步最新配置');
            }, function() {
                busy = false;
                u.render();
                if (!silent) u.toast('同步配置失败，请稍后重试。');
            });
        }
        state.syncSavedState = syncSavedState;
        state.syncRequired = function(){return blocked;};
        function title(kind){return {workspace:'工作台配置',shunt:'分流出口',policy:'故障策略',dns:'DNS 主方案',reconcile:'保护状态核对'}[kind];}
        function record(task,result,status) {
            history.unshift({id:task.id,title:title(task.kind),result:result,status:status || 'failed',at:Date.now(),pending:false});
            if (history.length>30) history.pop();
        }
        // Never store tokens, configuration, node identifiers or the contents of a plan.
        function remember(task) {
            pending=task;
            try {
                if (task) win.sessionStorage.setItem(key,JSON.stringify({id:task.id,kind:task.kind,at:task.at}));
                else win.sessionStorage.removeItem(key);
            } catch (ignore) { /* The original id remains in the current session. */ }
        }
        state.checkTransport=function(next) {
            if (!anyPending() && needsBridge(next) && (!client || (next==='dns' && Date.now()>=grantUntil))) connect();
        };
        state.sampleDns=function(host,type) {
            return bridge && probe && probe.ok && probe.hasSessionToken ? bridge.sampleDns(host,type) : null;
        };
        state.startReceipts=function(){
            try {
                var p=JSON.parse(win.sessionStorage.getItem(key));
                if(p && /^[A-Za-z0-9_.:-]{1,96}$/.test(p.id) && /^(dns|policy|reconcile|shunt|workspace)$/.test(p.kind)) {
                    if (!(p.kind==='dns' && state.uxDnsOwnsDns)) pending={id:p.id,kind:p.kind,at:Number(p.at)};
                }
            } catch(ignore) {}
            if (pending && pending.kind==='workspace') return state.queryOriginal();
            if (pending && pending.kind==='shunt') return state.queryOriginal();
            if (pending || needsBridge(u.route())) connect();
        };
        state.receipts=function(){
            return pending ? [{id:pending.id,title:title(pending.kind),at:pending.at,result:busy?'正在核对':pending.protected?'配置已保护，请核对并恢复':'结果未知，请查询原任务',pending:true}].concat(history) : history.slice();
        };
        function unknown(){
            var taskRef = pending;
            busy=false;
            u.render();
            if (taskRef && taskRef.progressHook) taskRef.progressHook('连接中断，暂时未能确认结果，可查询上次操作进度。', 'unknown');
            else u.toast('连接中断，请在「任务与恢复」中查询结果。');
        }
        function finish(task,text,status) {
            if (!pending || task.id!==pending.id) return;
            busy=false;
            record(task,text,status);remember(null);
            if (task.onFailure && (status==='restored' || status==='unverified')) task.onFailure(status);
            u.render();
            if (task.progressHook) task.progressHook(text, status || 'failed');
            else u.toast(text);
        }
        function needsReconcile(task,d) {
            return d && d.requestId===task.id && d.state==='unknown' && d.nextAction==='reconcile' &&
                (d.guardState==='active' || d.guardState==='unknown');
        }
        function offerReconcile(task) {
            task.reconcile=true;
            // Refresh the guard without replacing the DNS draft session or losing the original id.
            return bridge.probe().then(function(p){
                useProbe(p); busy=false; u.render();
                u.toast(p && p.guardState==='active' ? '保护状态已触发，请先核对保护状态。' : '保护状态待核对，原任务已保留。');
            },function(){useProbe(null); unknown();});
        }
        function acceptDns(task,r,queried) {
            if (!r || task!==pending) return unknown();
            if (r.ok && (r.state==='saved_only' || (r.state==='loaded' && r.loadedVerified===true))) {
                var value=String(client.getSavedKv()[dns]);
                if (value!==task.target || !r.receipt || r.receipt.requestId!==task.id) return unknown();
                // The real adapter refreshes after confirm. Query-only recovery may need
                // a separate probe. A receipt alone cannot establish the current device value.
                var latest=bridge.getLastProbe();
                if (!latest || !latest.ok || latest.dnsBefore!==value || latest.savedRevision!==r.savedRevision ||
                    latest.loadedRevision!==r.loadedRevision || latest.externalDrift || latest.guardState!=='unchanged' ||
                    latest.bootId!==r.receipt.bootId || latest.wanEpoch!==r.receipt.wanEpoch ||
                    (r.state==='loaded' && (latest.loadedDns!==value || latest.runEpoch!==r.receipt.runEpoch))) {
                    if (!task.rechecked) {
                        task.rechecked=true;
                        return bridge.probe().then(function(){return acceptDns(task,r,true);},unknown);
                    }
                    blocked=true;
                    return finish(task,'设备状态已变化，请同步后核对 DNS。');
                }
                useProbe(latest);
                var newer=current();
                u.db()[dns]=value;
                if (!task.loadOnly) {
                    u.revert(dns);
                    // Returning to the old value while an earlier confirmation is in flight
                    // is a new intent relative to the just-saved version.
                    if (newer!==task.target) u.set(dns,newer,{base:value,label:'DNS 主方案',page:'dns',describe:dnsName});
                }
                finish(task,r.state==='loaded'?'DNS 已加载并通过运行核对':'主方案已保存，尚未加载',r.state);
            } else if (queried && needsReconcile(task,r.receipt)) {
                return offerReconcile(task);
            } else if (r.state==='protected' || r.state==='failed' || r.state==='old_running' ||
                    (!queried && r.kind==='fault' && r.method==='change.confirm' && r.requestId===task.id &&
                     r.writes===0 && r.state==='error' && r.nextAction!=='query')) {
                if (r.state==='protected') {
                    if (probe) probe.guardState='active';
                    return finish(task,'DNS 恢复未核实，已开启写入保护。');
                }
                blocked=true;
                finish(task,r.state==='old_running'?'原 DNS 仍在运行，请同步后核对。':'执行未完成，已保留未保存的更改。请同步后重试。');
            } else unknown();
        }
        state.queryOriginal=function(){
            if (!pending || busy || !win.Fss4Transport) return;
            var task=pending;
            task.reconcile=false;
            busy=true;
            if (task.kind==='workspace') return queryWorkspace(task);
            if (task.kind==='shunt') return queryRoute(task);
            if (task.kind==='dns' && task.target && client) {
                return client.queryOriginal({requestId:task.id}).then(function(r){return acceptDns(task,r,true);},unknown);
            }
            var query = bridge && bridge.queryViaHttp ? bridge.queryViaHttp(task.id) :
                win.Fss4Transport.queryViaHttp(task.id, win.FSS4_REAL_DNS_TRANSPORT_OPTS || {});
            return query.then(function(reply){
                var d=reply && reply.kind==='response' && reply.data;
                if (needsReconcile(task,d)) return offerReconcile(task);
                if (!d || d.requestId!==task.id || !/^(failed|protected|saved_only|loaded|old_running)$/.test(d.state)) return unknown();
                // A historical receipt alone cannot prove which version is loaded now.
                blocked=true;
                finish(task, d.state==='failed' || d.state==='protected'?'任务失败或受保护，请同步配置后再处理':'已收到终态回执，请同步最新配置',d.state);
            },unknown);
        };
        function plan(op,loadOnly) {
            var ev=evidence();
            if (!ev.canWriteDns || (op==='apply' && !ev.canLoadDns)) return u.dnsReview();
            var target=loadOnly ? probe.dnsBefore : current(), generation=++serial;
            var check=state.dnsCheck(target);
            if (!check.ok) return u.toast(check.message);
            if (loadOnly) client.revert(dns);
            else client.setFieldDraft(dns,target);
            busy=true;
            var action=loadOnly ? '加载已保存方案' : op==='save' ? '仅保存主方案' : '保存并加载主方案';
            var confirmBtn=u.btn('正在核对…',function(){},'primary',{disabled:true});
            var bodyBox=u.stack(u.line('本次范围',dnsName(target)),
                u.note(op==='save'?'只保存主方案，不重载服务。':'使用已保存参数重载 DNS，解析可能短暂中断。','warn'));
            u.modal(action,bodyBox,[u.cancel(),confirmBtn],function(){serial++;});
            return client.preview(op,loadOnly ? {keys:[]} : {keys:[dns]}).then(function(r){
                busy=false;
                if (generation!==serial) return;
                if (!r || !r.ok || !r.plan || !r.requestId) {
                    u.modal('需要重新核对',u.note('预览已失效或当前能力不足，已保留未保存的更改。','warn'),
                        [u.cancel(),u.btn('同步配置',function(){u.close();syncSavedState();},'primary')]);
                    return;
                }
                var task={id:r.requestId,kind:'dns',target:target,loadOnly:loadOnly,at:Date.now()};
                u.modal(action,u.stack(u.line('本次范围',dnsName(target)),
                    u.line('已保存版本','v'+String(client.getVersions().savedRevision)),
                    u.note(op==='save'?'只保存主方案，不重载服务。':'使用已保存参数重载 DNS，解析可能短暂中断。','warn')),
                    [u.cancel(),u.btn('确认'+action,function(){
                        if (generation!==serial || busy || pending) return;
                        var fresh=evidence();
                        if (!fresh.canWriteDns || (op==='apply' && !fresh.canLoadDns) || (!loadOnly && current()!==target)) {
                            serial++; return u.dnsReview();
                        }
                        serial++;
                        busy=true;remember(task);u.close();u.render();
                        // Transport already queries once on a dropped reply. Further lookups are explicit.
                        return client.confirm({confirmed:true,requestId:task.id,autoQuery:false}).then(function(result){
                            if (result && /^(accepted|saved|loading)$/.test(result.state)) {
                                return client.queryOriginal({requestId:task.id}).then(function(q){return acceptDns(task,q,true);},unknown);
                            }
                            acceptDns(task,result);
                        },unknown);
                    },'primary')]);
            },function(){
                busy=false;
                if (generation===serial) {u.close();u.toast('无法获取计划，请稍后重试。');}
            });
        }
        u.dnsReview=function(){
            var ev=evidence(), v=current(), stored=String(u.saved(dns,'1')), dirty=v!==stored;
            var check=state.dnsCheck(v), actions=[u.cancel()], enabled=ev.canLoadDns;
            if (ev.canWriteDns) {
                if (ev.savedRevision!==ev.loadedRevision && enabled && state.dnsCheck(stored).ok)
                    actions.push(u.btn('加载已保存方案',function(){plan('apply',true);}));
                if (dirty && check.ok) {
                    actions.push(u.btn('仅保存主方案',function(){plan('save',false);},enabled?'ghost':'primary'));
                    if (enabled) actions.push(u.btn('保存并加载主方案',function(){plan('apply',false);},'primary'));
                }
            }
            if (pending) actions.push(u.btn('查询原任务',function(){u.close();state.queryOriginal();},'primary'));
            if (!ev.canWriteDns && !pending && dnsEnabled && !busy && (!probe || probe.guardState!=='active')) {
                actions.push(u.btn('重新核对',function(){
                    u.close();
                    if (blocked || (probe && (probe.externalDrift || probe.dnsBefore!==stored))) syncSavedState();
                    else connect();
                },'primary'));
            }
            u.modal('DNS 主方案变更',u.stack(
                u.line('主方案',dirty?dnsName(stored)+' → '+dnsName(v):dnsName(stored)+' · 未修改'),
                u.line('当前加载',ev.dnsPlan ? dnsName(ev.dnsPlan) : '暂无加载回执'),
                !check.ok?u.note(check.message,'warn'):null,
                !ev.canWriteDns ? u.note(pending?'有未核实的任务，请先查询原任务。':'当前连接未开放直接写入。','warn') :
                    !enabled ? u.note(probe.serviceEnabled?'缺少 DNS 加载验证工具，仅支持保存。':'服务停用，仅支持保存。') : null),actions);
        };
        function requestId(prefix) {
            var bytes=new Uint32Array(3);
            win.crypto.getRandomValues(bytes);
            return prefix+'_'+Array.prototype.join.call(bytes,'_');
        }
        function routeClient(timeoutMs) {
            return win.Fss4Transport.createRouterTransport(Object.assign({}, win.FSS4_REAL_DNS_TRANSPORT_OPTS || {},
                {wsTimeoutMs:timeoutMs || 120000}));
        }
        var localUntil=0, checkGeneration=0;
        function tunnelPage() {
            var options=win.FSS4_REAL_DNS_TRANSPORT_OPTS || {};
            return !!(win.location && win.location.origin==='http://127.0.0.1:18080' && win.isSecureContext===true &&
                !options.wsFactory && !options.WebSocket && !options.httpPost && !options.wsUrl &&
                !options.allowCustomOrigin && !options.apiUrl);
        }
        state.openSecureConnection=function(){
            var generation=++checkGeneration, local=tunnelPage();
            function cancel(){if (generation===checkGeneration) ++checkGeneration;}
            function test() {
                if (!tunnelPage() || generation!==checkGeneration || !win.crypto || !win.crypto.getRandomValues ||
                    !win.Fss4Transport || !win.Fss4Transport.createRouterTransport) return;
                var c=routeClient(), id=requestId('LT');
                function result(ok){
                    c.close();
                    if (generation!==checkGeneration) return;
                    localUntil=ok && tunnelPage() ? Date.now()+600000 : 0;
                    u.close();u.render();
                    u.toast(localUntil?'本地转发已核对，可在 10 分钟内提交凭据。':'连接核对失败，请检查两条 SSH 转发和登录状态。');
                }
                u.modal('核对本地转发',u.note('正在核对路由器会话…'),[u.cancel()],cancel);
                return c.tunnelCheck(id).then(function(r){result(r && r.requestId===id && r.loopback===true && r.writes===0);},
                    function(){result(false);});
            }
            if (local && localUntil>Date.now()) return u.modal('已核对本地转发',u.note('请保持 SSH 连接，使用完毕后关闭终端。'),
                [u.cancel(),u.btn('停止提交凭据',function(){localUntil=0;u.close();u.render();})]);
            var host=win.location && win.location.hostname, port=win.location && win.location.port;
            if (local || !/^[0-9a-zA-Z.-]+$/.test(host||'')) host='ROUTER';
            if (local || win.location.protocol!=='http:' || !/^[1-9][0-9]{0,4}$/.test(port||'')) port='80';
            var command='ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:18080:127.0.0.1:'+port+
                ' -L 127.0.0.1:18083:127.0.0.1:803 -p SSH_PORT USER@'+host;
            var instructions=local ? u.note('请确认两个本机端口均由你启动的同一条 SSH 连接转发至此路由器。浏览器只能核对路由器会话和回环地址。','warn') :
                u.stack(u.note('使用同主机 HTTPS 和 WSS，或在已启用局域网 SSH 的设备上转发两个端口。'),
                    u.el('code',{style:'display:block;white-space:pre-wrap;overflow-wrap:anywhere'},command),
                    u.note('替换 SSH_PORT、USER 和路由器地址，并核对 HTTP 管理端口。确认 SSH 主机指纹后保持终端打开。'),
                    u.el('div',{},'在本机打开 http://127.0.0.1:18080/Module_shadowsocks.asp ，登录后点击右上角「?」进入「安全连接」。'));
            u.modal('安全连接',instructions,[u.cancel(),local?u.btn('已建立隧道，核对连接',test,'primary'):null]);
        };
        state.profileTransportSecure=function() {
            var opts=win.FSS4_REAL_DNS_TRANSPORT_OPTS || {};
            if (tunnelPage()) return localUntil>Date.now();
            if (!win.location || win.location.protocol!=='https:' || !win.location.hostname ||
                typeof opts.wsUrl!=='string' || !/^wss:\/\//i.test(opts.wsUrl) || opts.wsFactory || opts.WebSocket || opts.httpPost) return false;
            try {
                var socket=new win.URL(opts.wsUrl);
                return socket.protocol==='wss:' && !socket.username && !socket.password &&
                    socket.hostname.toLowerCase()===win.location.hostname.toLowerCase();
            } catch (ignore) {return false;}
        };
        // Each standalone operation authenticates anew, including receipt lookups.
        function maintenanceRequest(method) {
            return function(op,data) {
                if (!win.Fss4Transport || !win.Fss4Transport.createRouterTransport) return Promise.reject(new Error('TRANSPORT_UNAVAILABLE'));
                var c=routeClient();
                return Promise.resolve().then(function(){return c[method](op,data);}).then(
                    function(result){c.close();return result;},function(err){c.close();throw err;});
            };
        }
        state.maintenanceBlocked=function(){return !!(anyBusy() || anyPending() || anyBlocked());};
        state.maintenanceReadback=function(){blocked=true;syncSavedState(true);};
        state.restore=maintenanceRequest('restore');
        state.coreUpdate=maintenanceRequest('coreUpdate');
        state.checkpoint=maintenanceRequest('checkpoint');
        state.ruleUpdate=maintenanceRequest('ruleUpdate');
        state.speedRequest=maintenanceRequest('speed');
        var routeErrors = {
            BUSY:'设备正在处理另一项任务，请稍后重试。', REPLAN:'预览已过期，请重新应用。',
            STALE_RULES:'规则已变化，请同步配置后重试。', IDENTITY_MISMATCH:'节点已变化，请同步配置后重新选择。',
            BASE_NOT_LOADED:'当前路由与保存的规则不一致，请先检查分流状态。',
            SERVICE_NOT_READY:'请先启动分流服务。', PROTECTED:'写入受保护，请先核对保护状态。',
            DURABILITY_UNAVAILABLE:'无法保存恢复点，请检查可用空间。'
        };
        // Clear only the edit covered by the receipt. Rebase a later edit of that
        // same field only when both the submitted baseline and readback match.
        function settleApplied(d, savedHash, raw) {
            if (!d || !raw || !savedHash) return false;
            var hash=win.Fss4Dualstack.sha256Hex;
            if (hash(raw)!==savedHash || hash(u.saved('ss_basic_shunt_rules'))!==d.payload.base) return false;
            var newer=u.items().filter(function(i){return i.key===d.key;})[0];
            u.db().ss_basic_shunt_rules=raw;
            u.revert(d.key);
            if (newer) u.set(d.key,newer.value,Object.assign({},newer,{base:d.value}));
            return true;
        }
        function readApplied(task, result, attempt) {
            function stale() {
                if (!pending || pending.id!==task.id) return;
                appliedPending={change:task.change,hash:result.savedHash};
                blocked=true;
                finish(task,'设备已应用，请点击顶部「同步最新配置」。','unverified');
            }
            if (!task.change || !win.$ || !win.$.ajax || !result.savedHash) return stale();
            win.$.ajax({type:'GET', url:'/_api/ss', dataType:'json', cache:false, timeout:8000,
                success:function(data) {
                    var raw=data && data.result && data.result[0] && data.result[0].ss_basic_shunt_rules;
                    if (!pending || pending.id!==task.id) return;
                    if (!settleApplied(task.change,result.savedHash,raw)) return stale();
                    finish(task,'分流已应用','applied');
                    if (state.observeRoute) state.observeRoute(u.route());
                    if (bridge || dnsEnabled) connect();
                },error:function() {
                    if (!attempt && pending && pending.id===task.id) {
                        win.setTimeout(function(){ if (pending && pending.id===task.id) readApplied(task, result, 1); }, 1200);
                        return;
                    }
                    stale();
                }});
        }
        function routeResult(task,r) {
            if (!r || r.requestId!==task.id || !pending || task.id!==pending.id) return unknown();
            if (r.state==='applied') return readApplied(task,r,0);
            if (r.state==='restored') return finish(task,'应用失败，已自动恢复原出口。','restored');
            if (r.state==='protected') {
                blocked=true;
                return finish(task,'恢复未核实，已开启写入保护。请检查服务和规则。');
            }
            if (r.state==='running' && (task.polls || 0)<12) {
                task.polls=(task.polls || 0)+1;
                win.setTimeout(function(){if(pending===task) queryRoute(task);},4000);
                return;
            }
            unknown();
        }
        function queryRoute(task) {
            var c=routeClient();
            return c.retarget('query',{requestId:task.id}).then(function(r){
                c.close();
                return routeResult(task,r);
            },function(){c.close();unknown();});
        }
        // The server owns the same fixed projections. No field names are sent to
        // the device. Bind a tab's view before preview, then read back from HTTP
        // independently of the WS acknowledgement (including after a reload).
        var routingKeys=('ss_basic_mode ss_basic_enable ss_basic_shunt_unified ss_basic_shunt_ingress_mode '+
            'ss_basic_shunt_default_node ss_basic_shunt_default_node_identity ss_basic_shunt_default_dialer_node '+
            'ss_basic_shunt_default_dialer_node_identity ss_basic_shunt_rules ss_basic_shunt_custom_presets '+
            'ss_basic_proxy_ipv6 ss_basic_proxy_ipv6_outbound ss_basic_proxy_ipv6_node ss_basic_dns_plan ssconf_basic_node').split(' ');
        var prefKeys='row node_cards noserver qrcode tablet dragable'.split(' ').map(function(k){return 'ss_basic_'+k;});
        function projection(action,ss,fss,profileId) {
            var keys;
            switch(action) {
            case 'preferences': keys=prefKeys;break;
            case 'order': keys=['fss_node_order'];break;
            case 'speedSchedule': keys='ss_basic_lt_cru_opts ss_basic_lt_cru_time ss_basic_latency_val ss_basic_enable'.split(' ');break;
            case 'ruleSchedule': keys='ss_basic_rule_update ss_basic_rule_update_time ss_basic_gfwlist_update ss_basic_chnlist_update ss_basic_chnroute_update ss_basic_enable'.split(' ');break;
            case 'upstreams':
                if (!win.Fss4DnsConfig || !Array.isArray(win.Fss4DnsConfig.FIELD_KEYS)) return null;
                keys=win.Fss4DnsConfig.FIELD_KEYS.concat('ss_basic_mode ss_basic_shunt_unified ss_basic_shunt_default_node ss_basic_shunt_default_node_identity ss_basic_proxy_ipv6 ss_basic_proxy_ipv6_outbound'.split(' '));break;
            case 'profile':
                if (!/^[A-Za-z0-9_]{1,32}$/.test(profileId||'') || profileId==='ids' || /_state$/.test(profileId)) return null;
                keys=['ss_subprof_ids','ss_subprof_'+profileId,'ss_subprof_'+profileId+'_state'];break;
            case 'subDefaults': keys='ssr_subscribe_mode ss_basic_hy2_up_speed ss_basic_hy2_dl_speed ss_basic_hy2_tfo_switch ss_basic_hy2_cg_opt ss_basic_sub_ai ss_basic_sub_node_log ss_basic_sub_keep_info_node ss_basic_online_links_proxy ss_basic_online_ua ss_basic_exclude ss_basic_include ss_adv_sub ss_basic_node_update ss_basic_node_update_day ss_basic_node_update_hr ss_subprof_ids'.split(' ');break;
            case 'checks': keys='ss_basic_status_mode ss_basic_interval ss_failover_s5 ss_basic_furl ss_basic_curl'.split(' ');break;
            case 'schedule': keys='ss_reboot_check ss_basic_week ss_basic_day ss_basic_inter_min ss_basic_inter_hour ss_basic_inter_day ss_basic_inter_pre ss_basic_custom ss_basic_time_hour ss_basic_time_min ss_basic_enable'.split(' ');break;
            case 'performance': keys='ss_basic_mcore ss_basic_tfo ss_basic_shunt_hot_reload ss_basic_xray_node_hot_switch ss_basic_nonetcheck ss_basic_nochnipcheck ss_basic_nofrnipcheck ss_basic_noruncheck ss_basic_mode ss_basic_shunt_unified'.split(' ');break;
            case 'family':case 'device':case 'list':
                keys=routingKeys.concat(String(fss.fss_data_schema)==='2'?['fss_node_current','fss_node_current_identity','fss_node_order']:[])
                    .concat('ss_basic_udpall ss_wan_white_ip ss_wan_white_domain ss_wan_black_ip ss_wan_black_domain ss_basic_block_quic ss_basic_dns_hijack'.split(' '));
                if (action==='family') keys=keys.concat('ss_basic_proxy_ipv6_node_identity ss_basic_proxy_ipv6_priority ss_basic_block_webrtc ss_basic_block_webrtc_action ss_basic_block_webrtc_node ss_basic_block_webrtc_node_identity ss_basic_block_webrtc_ports ss_basic_block_webrtc_ipv6'.split(' '));
                break;
            case 'batchNodes':case 'localNode':case 'removeNode':
                keys=['fss_node_catalog_ts','fss_node_config_ts'];
                if (String(fss.fss_data_schema)==='2') keys=['fss_node_order','fss_node_next_id'].concat(keys);
                break;
            case 'rule':case 'preset':
                keys=routingKeys.concat(String(fss.fss_data_schema)==='2'?['fss_node_current','fss_node_current_identity','fss_node_order']:[]).concat(['ss_basic_shunt_rule_ts']);break;
            case 'manualFailover':
                if (String(fss.fss_data_schema)!=='2') return null;
                keys=routingKeys.concat('fss_node_current fss_node_current_identity fss_node_order fss_node_failover_backup fss_node_failover_identity ss_failover_enable ss_basic_block_webrtc ss_basic_block_webrtc_action ss_basic_block_webrtc_node ss_basic_block_webrtc_node_identity'.split(' '));break;
            case 'power':case 'exit':case 'mode':case 'restart':
                keys=routingKeys.concat(String(fss.fss_data_schema)==='2'?['fss_node_current','fss_node_current_identity','fss_node_order']:[]);break;
            default:return null;
            }
            var body=keys.map(function(k){
                var v=(k.indexOf('fss_')===0 ? fss : ss)[k];
                return String(v==null?'':v)+'\n';
            }).join('');
            if ((action==='localNode' || action==='removeNode' || action==='batchNodes') && String(fss.fss_data_schema)!=='2') {
                var legacy=state.legacyNodeProjection && state.legacyNodeProjection(ss);
                if (typeof legacy!=='string') return null;
                body+=legacy;
            }
            if (action==='device') Object.keys(ss).sort().forEach(function(k){
                if (/^ss_acl_(default_(mode|mode_format|ports|udp|quic)|(ip|mac|mode|match|name|port|udp|quic)_[1-9][0-9]*)$/.test(k) &&
                    ss[k]!=null && String(ss[k])!=='') body+=k+'='+ss[k]+'\n';
            });
            return win.Fss4Dualstack.sha256Hex(body);
        }
        function queryWorkspace(task) {
            if (pending!==task) return;
            var c=routeClient();
            return c.nativeAction('query',{requestId:task.id}).then(function(r){
                c.close();workspaceResult(task,r);
            },function(){c.close();if (pending===task) unknown();});
        }
        function recoverWorkspace(task) {
            if (pending!==task || !task.protected || busy) return;
            return u.pushModal('核对未完成的操作',u.note('核验原任务和备份。若写入中断，将尝试恢复之前的配置，服务可能短暂中断。','warn'),
                [u.cancel(),u.btn('核对并恢复',function(){
                    if (pending!==task || !task.protected || busy) return;
                    busy=true;u.close();u.render();
                    var c=routeClient();
                    return c.nativeAction('recover',{requestId:task.id}).then(function(r){
                        c.close();
                        if (pending!==task) return;
                        if (r && r.error) {
                            busy=false;u.render();
                            if (task.progressHook) return task.progressHook('恢复未完成，仍保留保护状态，可稍后重试。', 'protected');
                            return u.toast(r.error==='BUSY'?'设备忙，请稍后再试。':'无法安全恢复，已保留原任务。');
                        }
                        workspaceResult(task,r);
                    },function(){c.close();if (pending===task) queryWorkspace(task);});
                },'primary')]);
        }
        function workspaceResult(task,r) {
            if (pending!==task) return;
            if (!r || r.requestId!==task.id || (task.action && r.action!==task.action)) return unknown();
            if (r.state==='running' && (task.polls||0)<15) {
                task.polls=(task.polls||0)+1;
                return win.setTimeout(function(){if (pending===task) queryWorkspace(task);},4000);
            }
            if (r.state==='protected') {
                task.protected=true;busy=false;u.render();
                if (task.progressHook) task.progressHook('应用未完成，配置已进入保护状态，请核对恢复。', 'protected');
                else u.toast('写入未完成，请核对并恢复原任务。');
                return;
            }
            if (r.state==='restored') {
                blocked=true;
                return finish(task,'操作失败，已恢复原配置，请重新同步。','restored');
            }
            if ((r.state!=='saved' && r.state!=='applied') || !/^[a-f0-9]{64}$/.test(r.savedHash)) return unknown();
            function stale(){
                if (task!==pending) return;
                blocked=true;finish(task,'设备已返回结果，配置核对不一致，请同步后核对。','unverified');
            }
            if (!win.$ || !win.$.ajax) return stale();
            function verify(ss,fss){
                if (task!==pending) return;
                if (Number(fss.fss_data_schema||1)!==r.schema || projection(r.action,ss,fss,r.profileId)!==r.savedHash) return stale();
                if (r.action==='manualFailover' && r.state!=='applied') return stale();
                if (r.schema===1 && r.action==='batchNodes') {
                    if (win.Fss4Dualstack.sha256Hex(state.legacyNodeProjection(ss))!==r.nodeHash) return stale();
                } else if (r.action==='batchNodes' || (r.action==='profile' && r.nodeHash)) {
                    var nodes=Object.keys(fss).filter(function(k){
                        return /^fss_node_([1-9][0-9]*|order|next_id|catalog_ts|config_ts)$/.test(k);
                    }).sort().map(function(k){return k+'='+fss[k]+'\n';}).join('');
                    if (r.schema!==2 || win.Fss4Dualstack.sha256Hex(nodes)!==r.nodeHash) return stale();
                }
                if (r.schema===1 && (r.action==='localNode' || r.action==='removeNode')) {
                    if (!/^[1-9][0-9]{0,8}$/.test(r.nodeId)) return stale();
                    if (r.action==='localNode' ? !ss['ssconf_basic_name_'+r.nodeId] : Object.keys(ss).some(function(k){
                        return /^ssconf_basic_.+_[1-9][0-9]*$/.test(k) && k.slice(k.lastIndexOf('_')+1)===r.nodeId;
                    })) return stale();
                }
                if (r.schema===2 && r.action==='localNode' && (!/^[1-9][0-9]{0,8}$/.test(r.nodeId) ||
                    !fss['fss_node_'+r.nodeId] || win.Fss4Dualstack.sha256Hex(fss['fss_node_'+r.nodeId])!==r.nodeHash)) return stale();
                if (r.schema===2 && r.action==='removeNode' && (!/^[1-9][0-9]{0,8}$/.test(r.nodeId) ||
                    Object.prototype.hasOwnProperty.call(fss,'fss_node_'+r.nodeId) ||
                    String(fss.fss_node_order||'').split(',').indexOf(r.nodeId)!==-1)) return stale();
                win.db_ss=ss;win.db_fss=fss;
                if (state.invalidateTransport) state.invalidateTransport();
                else probe=client=null;
                if (r.action==='device' && state.ensureAcl) state.ensureAcl(true);
                finish(task,r.state==='saved'?'已保存':'已生效',r.state);
                if (state.observeRoute) state.observeRoute(u.route());
                // A chained save must start after the new session is ready.
                var refresh = needsBridge(u.route()) ? connect() : null;
                if (task.onSuccess) Promise.resolve(refresh).then(function(){task.onSuccess(r);});
            }
            u.readSnapshot(win,function(ss,fss){
                if (task!==pending) return;
                if (r.action!=='profile') return verify(ss,fss);
                win.$.ajax({url:'/_api/ss_subprof_',type:'GET',dataType:'json',cache:false,timeout:12000,error:stale,success:function(data){
                    var kv=data && data.result && data.result[0];
                    if (!kv || typeof kv!=='object' || Array.isArray(kv)) return stale();
                    Object.keys(ss).forEach(function(k){if (k.indexOf('ss_subprof_')===0) delete ss[k];});
                    Object.keys(kv).forEach(function(k){if (k.indexOf('ss_subprof_')===0) ss[k]=kv[k];});
                    verify(ss,fss);
                }});
            },stale);
        }
        state.nodeFieldSensitive=function(key) {
            var editor=win.Fss4NodeEditor;
            if (/pass|uuid|token|secret|key|auth|json|param|tuic|naive_user|masque_user|short_?id|seed/i.test(key)) return true;
            return !!(editor && (editor.TABLE_ONLY_FIELDS || []).concat(editor.SYNONYM_FIELDS || []).some(function(field){
                return field && field.canonical===key && field.sensitive;
            }));
        };
        state.taskAttention=function(){ return !!(uxDnsGuardActive() || anyBusy() || anyPending() || anyBlocked() || (probe && probe.guardState==='active')); };
        // Single source of truth for restart/DNS impact, mirroring $reload in ss_fss4_workspace.sh.
        state.impactOf=function(action,params,ctx) {
            params=params||{}; ctx=ctx||{};
            var enable=ctx.enable!=null?String(ctx.enable):String(u.saved('ss_basic_enable','0')||'0');
            var mode=ctx.mode!=null?String(ctx.mode):String(u.saved('ss_basic_mode','7')||'');
            var on=enable==='1';
            switch(action) {
                case 'power': return String(params.enable)==='0'?'off':'restart';
                case 'restart': return on?'restart':'none';
                case 'device': case 'list': case 'family': case 'exit': case 'mode': case 'manualFailover':
                    return on?'restart':'none';
                case 'rule':
                    return on&&mode==='7'?'restart':'none';
                case 'preset':
                    return on&&mode==='7'&&!!ctx.presetUsed?'restart':'none';
                case 'upstreams':
                    return params.apply===true&&on?'restart':'none';
                case 'dns': case 'dns-plan': case 'change':
                    return 'dns';
                default:
                    return 'none';
            }
        };
        state.impactView=function(action,params,ctx) {
            var kind=state.impactOf(action,params,ctx);
            if (kind!=='none') return kind;
            var enable=ctx&&ctx.enable!=null?String(ctx.enable):String(u.saved('ss_basic_enable','0'));
            if (enable!=='1' && state.impactOf(action,params,Object.assign({},ctx||{},{enable:'1'}))==='restart') return 'idle';
            return 'none';
        };
        state.impactCopy=function(kind,opts) {
            opts=opts||{};
            var count=Number(opts.count)||0;
            switch(kind) {
                case 'restart':
                    return {before:count>1?'保存后插件会重启 '+count+' 次，网络会多次短暂中断':(opts.directRestart?'重启插件，网络会短暂中断':'保存后重启插件，网络会短暂中断'),
                        task:'插件正在重启，网络可能短暂中断',tone:'warn'};
                case 'dns':
                    return {before:'保存后重载 DNS，域名解析可能短暂中断',task:'正在重载 DNS',tone:'warn'};
                case 'off':
                    return {before:'所有设备将不再使用代理，网络会短暂中断。',task:'正在停用插件，网络可能短暂中断',tone:'warn'};
                case 'idle':
                    return {before:'插件未启用，设置会在启用后生效',task:'正在保存',tone:''};
                default:
                    return {before:'',task:'正在保存',tone:''};
            }
        };
        state.nativeAction=function(spec) {
            function unavailable(message) {
                if (spec.onFailure) spec.onFailure('UNAVAILABLE');
                return u.toast(message);
            }
            if (state.maintenancePending && state.maintenancePending()) return unavailable('请先核对维护任务。');
            var params=spec.params || {}, fields=params.fields || {};
            var sensitive=spec.action==='batchNodes' || spec.action==='profile' && (params.sslinks || fields.url || fields.ua_custom) ||
                spec.action==='localNode' && (!params.before || Object.keys(fields).some(state.nodeFieldSensitive));
            if (sensitive && !state.profileTransportSecure()) return unavailable('修改密码或订阅需要先建立安全连接。');
            var hasGuard = uxDnsGuardActive(), hasBusy = anyBusy() || u.progress.active(), hasBlocked = anyBlocked(), hasPending = anyPending();
            if (hasGuard || hasBusy || hasBlocked || hasPending) {
                if (!hasGuard && !hasBlocked && !hasPending && hasBusy) {
                    if (spec.onFailure) spec.onFailure('BUSY');
                    return u.toast('正在应用其他设置，请稍候…');
                }
                if (spec.onFailure) spec.onFailure('BUSY');
                return u.pushModal('操作暂不可用',u.note(hasGuard?'写入保护已开启，请先核对保护状态。':hasPending?'请先查询上次操作结果。':hasBlocked?'请先同步配置。':'正在处理其他任务。'),
                    [u.cancel(),hasGuard?u.btn('核对保护状态',function(){u.close(); if (state.openUxProtection) state.openUxProtection(); else if (state.openTasksModal) state.openTasksModal();},'primary'):
                        hasPending?u.btn('查询上次结果',function(){u.close();state.queryOriginal();}):
                        hasBlocked?u.btn('同步配置',function(){u.close();state.syncSavedState();}):null]);
            }
            if (!win.crypto || !win.crypto.getRandomValues || !win.Fss4Transport || !win.Fss4Dualstack)
                return unavailable('当前浏览器无法建立安全的提交会话。');
            function currentProjection(){
                if (spec.action==='manualFailover' && (!spec.canSwitch || !spec.canSwitch())) return null;
                return projection(spec.action,spec.action==='profile'?(spec.profileKv||{}):u.db(),u.fss(),spec.params && spec.params.id);
            }
            var base=currentProjection();
            if (!base) return unavailable('此操作不可用。');
            var c=routeClient(), cancelled=false, sent=false;
            var showConfirm = spec.confirm === true;
            var editor = u.currentModal(), flowStacked = !!editor;
            var flowOnStack = false;
            var previewSummary = null, progressEnded = false, liveTimer = null, liveStopped = true, pollClient = null, pollInFlight = false, progressHandle = null, flowMask = null, flowPrimaryBtn = null;
            var actionLabels = {rule:'分流规则',preset:'合集预设',exit:'默认出口',mode:'使用方式',power:'插件开关',restart:'重启插件',
                manualFailover:'主备切换',order:'节点顺序',upstreams:'上游解析设置',list:'黑白名单',device:'设备规则',family:'网络防护',
                preferences:'界面偏好',profile:'订阅档案',localNode:'本地节点',removeNode:'删除节点',batchNodes:'导入节点',checks:'检测设置',
                schedule:'定时任务',performance:'性能设置',ruleSchedule:'规则更新计划',speedSchedule:'定时测速',subDefaults:'订阅默认设置'};
            var subLabel = spec.progressLabel || actionLabels[spec.action] || '';
            function stopLivePoll() {
                liveStopped = true;
                if (liveTimer) { try { win.clearTimeout(liveTimer); } catch (ignoreL) {} liveTimer = null; }
                if (pollClient) { try { pollClient.close(); } catch (ignoreP) {} pollClient = null; }
            }
            function startLivePoll(taskRef) {
                stopLivePoll();
                liveStopped = false;
                if (!win.Fss4Transport || !win.Fss4Transport.createRouterTransport) return;
                try { pollClient = routeClient(8000); } catch (ignoreC) { pollClient = null; return; }
                function tickPoll() {
                    if (liveStopped || cancelled) return;
                    liveTimer = win.setTimeout(tickPoll, 2500);
                    if (pollInFlight || !pollClient) return;
                    pollInFlight = true;
                    var qc = pollClient;
                    try {
                        Promise.resolve(qc.nativeAction('query', {requestId:taskRef.id})).then(function(r) {
                            pollInFlight = false;
                            if (liveStopped) return;
                            if (r && r.state === 'running') {
                                if (progressHandle) progressHandle.update({indeterminate:true, status:subLabel ? subLabel + '：正在写入并生效…' : '正在写入并生效…'});
                            } else if (r && (r.state === 'saved' || r.state === 'applied')) {
                                if (progressHandle) progressHandle.update({indeterminate:true, status:'设备已返回结果，正在核对…'});
                            }
                        }, function() { pollInFlight = false; }).catch(function() { pollInFlight = false; });
                    } catch (ignoreQ) { pollInFlight = false; }
                }
                liveTimer = win.setTimeout(tickPoll, 2200);
            }
            function opDisplayTitle() { return spec.title ? String(spec.title).replace(/^确认/, '').replace(/[？?]$/, '') : ''; }
            var explicitImpact = typeof spec.impact==='string' ? spec.impact : (spec.impact && spec.impact.kind ? String(spec.impact.kind) : '');
            var preImpactKind = explicitImpact || state.impactOf(spec.action, params, spec.impactCtx);
            var progressKind = state.impactView(spec.action, params, spec.impactCtx);
            if (explicitImpact) progressKind = explicitImpact;
            var stepInfo = spec.stepInfo && Number(spec.stepInfo.total)>1 ?
                {index:Number(spec.stepInfo.index)||1, total:Number(spec.stepInfo.total)} : null;
            function stepPrefix() { return stepInfo ? '第 ' + stepInfo.index + ' / ' + stepInfo.total + ' 步 · ' : ''; }
            function progressTitle() { return progressKind==='off' ? '正在停用插件' : '正在应用设置'; }
            function progressSub() { return state.impactCopy(progressKind, {count: stepInfo ? stepInfo.total : Number(spec.impactCount || 0), directRestart: !!spec.directRestart}).task; }
            function ensureProgress() {
                if (!progressHandle) progressHandle = u.progress.start({title:progressTitle(), subtitle:progressSub(),
                    steps:['校验配置','写入并应用','核对结果'], indeterminate:true, status:stepPrefix()+'正在准备设置…'});
                return progressHandle;
            }
            function taskExtraLines() {
                var lines = ['任务编号：' + task.id];
                if (subLabel) lines.push('项目：' + subLabel);
                if (opDisplayTitle() && opDisplayTitle() !== subLabel) lines.push('操作：' + opDisplayTitle());
                return lines;
            }
            function isCountNum(n) { return typeof n === 'number' && isFinite(n) && n >= 0 && Math.floor(n) === n; }
            function syncAction(label) {
                return {label:label || '同步最新配置', primary:true, fn:function() { if (progressHandle) progressHandle.dismiss(); syncSavedState(); }};
            }
            var task={id:requestId('UX'),kind:'workspace',at:Date.now(),action:spec.action,onFailure:spec.onFailure,onSuccess:function(r){
                if (editor && editor===u.currentModal()) u.close();
                if (spec.onSuccess) spec.onSuccess(r, {summary:previewSummary});
            }};
            task.progressHook = function(text, status) {
                progressEnded = true; stopLivePoll(); task.finished = true;
                var ph = ensureProgress();
                if (status === 'saved' || status === 'applied') {
                    var sum = previewSummary;
                    var detail = (sum && isCountNum(sum.added) && isCountNum(sum.updated) && isCountNum(sum.kept))
                        ? '新增 ' + sum.added + ' 个 · 更新 ' + sum.updated + ' 个 · 保留 ' + sum.kept + ' 个' + (sum.removed === undefined || sum.removed === 0 ? '（订阅中消失的节点已保留）' : '')
                        : text;
                    ph.succeed(text, detail, !!task.forceProgressShow);
                    task.forceProgressShow = false;
                    return;
                }
                if (status === 'protected') {
                    ph.fail('应用未完成，已进入保护', {message:text, extra:taskExtraLines(), actions:[
                        {label:'核对并恢复', primary:true, fn:function() { task.forceProgressShow = true; ph.show(); recoverWorkspace(task); }}
                    ]});
                    return;
                }
                var actions = [];
                if (status === 'unknown') actions.push({label:'查询上次结果', primary:true, fn:function() {
                    progressEnded = false; task.forceProgressShow = true;
                    ph.show(); ph.update({indeterminate:true, status:'正在查询上次任务结果…'});
                    state.queryOriginal();
                }});
                if (status === 'restored' || status === 'unverified') actions.push(syncAction('同步最新配置'));
                var failExtra = taskExtraLines();
                if (stepInfo) failExtra.push('已完成步骤已生效，未执行的修改仍保留在页面上。');
                ph.fail(status === 'restored' ? '设置未生效，已恢复原配置' : status === 'unverified' ? '设置结果核对不一致' :
                    stepInfo ? '已完成 ' + (stepInfo.index - 1) + ' 步，第 ' + stepInfo.index + ' 步失败' : '应用未完成',
                    {message:text, extra:failExtra, actions:actions});
            };
            var data={requestId:task.id,schema:schema(),action:spec.action,base:base,params:JSON.parse(JSON.stringify(spec.params))};
            function cancel(afterCancel){
                if (sent || cancelled) return;
                cancelled=true;c.close();busy=false;
                var fn = typeof afterCancel === 'function' ? afterCancel : spec.onCancel;
                if (fn) fn();
            }
            function closeFlow(){
                if (!flowOnStack) return;
                flowOnStack = false;
                if (u.currentModal() === flowMask) u.close();
            }
            function showFlow(title, content, actions, onCancelFn) {
                if (flowPrimaryBtn) { flowPrimaryBtn.disabled = true; flowPrimaryBtn = null; }
                if (flowOnStack && u.currentModal() !== flowMask) {
                    u.pushModal(title,content,actions,onCancelFn);
                } else if (flowStacked && !flowStackedInit) {
                    flowStackedInit=true; u.pushModal(title,content,actions,onCancelFn);
                } else {
                    u.modal(title,content,actions,onCancelFn);
                }
                flowOnStack = true;
                flowMask = u.currentModal();
            }
            var flowStackedInit = false;
            function closeCancel(){ if (cancelled || sent) return; closeFlow(); cancel(); }
            function errorText(code) {
                return routeErrors[code] || ({
                    SAMPLE_EXPIRED:'请重新测速备用节点。',
                    INVALID_REQUEST:'设备不支持此操作或参数无效。',EMPTY_RULES:'请先添加有效的分流规则。',
                    INVALID_CHAIN:'检查节点身份和前置链。',TOOL_UNAVAILABLE:'缺少必要组件，请核对安装包。'
                })[code] || '未能通过设备检查，请检查连接和服务状态。';
            }
            function fail(code) {
                if (cancelled || progressEnded) return;
                if (pending===task) remember(null);
                busy=false;c.close();
                if (/^(STALE_RULES|IDENTITY_MISMATCH|PROTECTED|REPLAN)$/.test(code)) blocked=true;
                u.render();
                if (sent) {
                    progressEnded = true; stopLivePoll(); task.finished = true;
                    var sentExtra = taskExtraLines();
                    if (stepInfo) sentExtra.push('已完成步骤已生效，未执行的修改仍保留在页面上。');
                    ensureProgress().fail(stepInfo ? '已完成 ' + (stepInfo.index - 1) + ' 步，第 ' + stepInfo.index + ' 步失败' : '设置未生效',
                        {message: errorText(code), extra: sentExtra, actions: [syncAction('同步配置')]});
                } else {
                    progressEnded = true; stopLivePoll();
                    if (flowPrimaryBtn) { flowPrimaryBtn.disabled = true; flowPrimaryBtn = null; }
                    closeFlow();
                    if (progressHandle) progressHandle.dismiss();
                    var failActions = [u.cancel(),code==='SAMPLE_EXPIRED'?u.link('节点测速','speed'):u.btn('同步配置',function(){u.close();syncSavedState();},'primary')];
                    u.pushModal('操作未执行', u.note(errorText(code),'warn'), failActions, null);
                }
                if (typeof spec.onFailure === 'function') spec.onFailure(code);
            }

            function confirm(){
                if (cancelled || sent || progressEnded || anyPending()) return;
                if (sensitive && !state.profileTransportSecure()) return fail('TRANSPORT_UNAVAILABLE');
                if (currentProjection()!==base) return fail('STALE_RULES');
                sent=true;remember(task);
                if (showConfirm) closeFlow();
                ensureProgress().update({step:1, title:progressTitle(), subtitle:progressSub(), indeterminate:true,
                    status:stepPrefix()+(subLabel ? subLabel + '：' : '')+'正在写入并应用…'});
                startLivePoll(task);
                u.render();
                return c.nativeAction('confirm',data).then(function(r){
                    stopLivePoll();
                    if (r && r.error) return fail(r.error);
                    c.close();return workspaceResult(task,r);
                },function(){
                    stopLivePoll();
                    ensureProgress().update({indeterminate:true, status:'正在按原任务查询结果…'});
                    c.close();return queryWorkspace(task);
                });
            }
            busy=true;
            if (showConfirm) showFlow(spec.title,u.note(spec.busyText || '请稍候…'),[u.btn(spec.cancelLabel || (flowStacked ? '返回修改' : '取消'),closeCancel,'ghost')],cancel);
            else ensureProgress().update({indeterminate:true, status:stepPrefix()+'正在检查设置…'});
            return c.nativeAction('preview',data).then(function(r){
                if (cancelled || progressEnded) return;
                if (!r || r.state!=='ready' || r.writes!==0 || r.requestId!==task.id || r.action!==task.action) return fail(r && r.error);
                previewSummary = (r.summary && typeof r.summary === 'object') ? r.summary : null;
                if (r.reload === 'yes' || r.reload === true || r.reload === 'no' || r.reload === false) {
                    var serverReload = r.reload === 'yes' || r.reload === true;
                    var localReload = preImpactKind === 'restart' || preImpactKind === 'off';
                    if (serverReload !== localReload && win.console && typeof win.console.warn === 'function') {
                        try { win.console.warn('workspace.preview reload differs from pre-click estimate: ' + preImpactKind + ' -> ' + String(r.reload)); } catch (ignoreWarn) {}
                    }
                    if (!serverReload) progressKind = preImpactKind === 'dns' ? 'dns' : 'none';
                    else if (progressKind !== 'off') progressKind = 'restart';
                    if (!showConfirm) ensureProgress().update({title:progressTitle(), subtitle:progressSub(), indeterminate:true});
                }
                if (!showConfirm) return confirm();
                var details=spec.details;
                if (spec.previewDetails) {
                    try {details=spec.previewDetails(r);} catch(ignore){return fail('INVALID_REQUEST');}
                    if (!details) return fail('INVALID_REQUEST');
                }
                var okClass = spec.buttonClass || (spec.action === 'power' && String(params.enable) === '0' ? 'danger' : 'primary');
                var okBtn = u.btn(spec.label || '确认并应用', confirm, okClass);
                var confirmBody = details;
                if (spec.action !== 'power' && typeof u.impactLine === 'function') {
                    var impactNode = u.impactLine(spec.action, params, spec.impactCtx);
                    if (impactNode) confirmBody = u.stack(details, impactNode);
                }
                showFlow(spec.title,confirmBody,[u.btn(spec.cancelLabel || (flowStacked ? '返回修改' : '取消'),closeCancel,'ghost'),okBtn],cancel);
                flowPrimaryBtn = okBtn;
            },function(){fail();});
        };
        // Single-modal preflight + confirm flow for shunt rule exit retargeting.
        state.previewRetarget=function(key) {
            var change=state.retargetDraft(key), c, task, submitted=false, cancelled=false;
            function needsSync(code) {
                return code==='STALE_RULES' || code==='IDENTITY_MISMATCH' || code==='PROTECTED';
            }
            function fail(text,code) {
                if (c) c.close();
                busy=false;
                if (cancelled) return;
                if (needsSync(code)) {blocked=true;u.render();}
                u.modal('暂时无法应用',u.note(text,'warn'),
                    [u.cancel(), blocked ? u.btn('同步最新配置',function(){u.close();state.syncSavedState();},'primary') :
                        u.btn('重试',function(){state.previewRetarget(key);},'ghost'),
                        u.btn('返回规则',function(){u.close();u.go('rules');},'ghost')]);
            }
            var retGuard = uxDnsGuardActive(), retBusy = anyBusy(), retPending = anyPending(), retBlocked = anyBlocked();
            if (retGuard || retBusy || retPending || retBlocked) {
                return u.modal('暂时无法应用',u.note(retGuard?'写入保护已开启，请先核对保护状态。':retPending?'有任务正在核对，请先查询上次结果。':retBlocked?'配置需要同步，请先同步最新配置。':'设备忙，请稍后重试。','warn'),
                    [u.cancel(), retGuard ? u.btn('核对保护状态',function(){u.close(); if (state.openUxProtection) state.openUxProtection();},'primary') :
                        retPending ? u.btn('查询上次结果',function(){u.close();state.queryOriginal();},'primary') :
                        retBlocked ? u.btn('同步最新配置',function(){u.close();state.syncSavedState();},'primary') : u.btn('查看记录',function(){u.close();if(state.openTasksModal)state.openTasksModal();},'sm link')]);
            }
            if (!change || !win.Fss4Transport || !win.crypto || !win.crypto.getRandomValues)
                return fail('无法连接分流服务，请稍后重试。');
            var wire=JSON.stringify(change.payload);
            task={id:requestId('RT'),at:Date.now(),kind:'shunt',change:change};
            var payload=Object.assign({requestId:task.id},change.payload);
            function cancel() { cancelled=true;busy=false;if(c)c.close(); }
            function confirm(){
                var fresh=state.retargetDraft(key);
                if (submitted || cancelled || pending) return;
                if (!fresh || JSON.stringify(fresh.payload)!==wire) return fail(routeErrors.STALE_RULES);
                submitted=true;
                remember(task);
                u.close();u.render();u.toast('正在应用分流…');
                return c.retarget('confirm',payload).then(function(r){
                    c.close();
                    if (r && needsSync(r.error)) blocked=true;
                    if (r && r.error) return finish(task,routeErrors[r.error] || '应用被拒绝，请重试。');
                    return routeResult(task,r);
                },function(){c.close();return queryRoute(task);});
            }
            var details=u.stack(
                u.line(change.label,change.before+' → '+change.after),
                change.linked ? u.line('IPv6 联动',change.linked) : null,
                u.items().length>1 ? u.note('其余未保存的更改会保留。') : null,
                u.note('将重启代理服务，网络会短暂中断。','warn'));
            busy=true;
            c=routeClient();
            u.modal('应用分流',details,[u.cancel(),u.btn('正在核对设备…',function(){},'primary',{disabled:true})],cancel);
            return c.retarget('preview',payload).then(function(r){
                if (cancelled) return;
                if (!r || r.state!=='ready' || r.requestId!==task.id || r.writes!==0)
                    return fail(routeErrors[r && r.error] || '未通过设备检查，请重试。',r && r.error);
                u.modal('应用分流',details,[u.cancel(),u.btn('确认并应用',confirm,'primary')],cancel);
            },function(){if (!cancelled) fail('未能连接设备，请重试。');});
        };
        state.canSavePolicy=function(){return ready() && client.probeChannel().ok;};
        // Re-read only the keys being confirmed. A stale tab cannot overwrite a later saved edit.
        function samePolicyBase(fields) {
            var groups={};
            Object.keys(fields).forEach(function(k){
                var prefix=k.indexOf('fss_node_')===0 ? 'fss_node_failover_' :
                    k.indexOf('fss_')===0 ? 'fss_failover_node_identity' : k==='ss_basic_interval' ? k : 'ss_failover_';
                (groups[prefix] || (groups[prefix]=[])).push(k);
            });
            return Promise.all(Object.keys(groups).map(function(prefix){
                return new Promise(function(resolve){
                    if (!win.$ || !win.$.ajax) return resolve(false);
                    win.$.ajax({type:'GET',url:'/_api/'+prefix,dataType:'json',cache:false,timeout:12000,
                        error:function(){resolve(false);},success:function(body){
                            var values=body && body.result && body.result[0];
                            resolve(!!values && typeof values==='object' && !Array.isArray(values) &&
                                groups[prefix].every(function(k){
                                    var db=k.indexOf('fss_')===0 ? u.fss() : u.db();
                                    return String(values[k] == null ? '' : values[k])===String(db[k] == null ? '' : db[k]);
                                }));
                        }});
                });
            })).then(function(results){return results.every(Boolean);},function(){return false;});
        }
        state.saveFailoverDirect=function() {
            if (!state.canSavePolicy()) return;
            var locKey = schema() === 2 ? 'fss_node_failover_backup' : 'ss_failover_s4_3';
            var fields = {}, backupUid = null;
            u.items().filter(function(it) { return it.page === 'fail' && it.scope === 'failover.settings'; }).forEach(function(it) {
                if (it.key === 'diagnosis.backup' || it.key === locKey || it.key === 'ss_failover_s4_3') {
                    var v = it.value, idv = v && typeof v === 'object' ? (v.id != null ? v.id : v.locator) : v;
                    var key = it.key === 'diagnosis.backup' ? locKey : it.key;
                    fields[key] = idv == null ? '' : String(idv);
                    if (key === locKey) backupUid = (v && typeof v === 'object' && v.uid) ? v.uid : (fields[key] || null);
                } else fields[it.key] = String(it.value);
            });
            if (fields[locKey] == null) backupUid = null;
            if (!Object.keys(fields).length) return;
            return state.confirmPolicy({schema: schema(), fields: fields, backupUid: backupUid});
        };
        state.confirmPolicy=function(payload,summary) {
            if (!state.canSavePolicy()) return;
            var data=JSON.parse(JSON.stringify(payload));
            if (!data || !data.fields || data.schema!==schema() || !Object.keys(data.fields).length || Object.keys(data.fields).some(function(k){
                return !/^(ss_failover_(enable|c[123]|s1|s[23]_[12]|s4_[123]|s5|node_identity)|ss_basic_interval|fss_failover_node_identity|fss_node_failover_(backup|identity))$/.test(k);
            })) return u.toast('策略字段范围不正确');
            var locator=data.schema===2?'fss_node_failover_backup':'ss_failover_s4_3';
            function submitted() {
                return u.items().filter(function(it){
                    return it.page==='fail' && it.scope==='failover.settings' &&
                        data.fields[it.key==='diagnosis.backup'?locator:it.key]!=null;
                });
            }
            var edits=submitted();
            if (!edits.length) return;
            var lines=edits.map(function(it){
                function show(v){return it.describe ? it.describe(v) : String(v);}
                return u.line(it.label,show(it.base)+' → '+show(it.value));
            });
            u.modal('保存故障策略',u.stack(summary ? u.note(summary) : null,lines,u.note('只保存故障监控策略，不切换出口、不重启服务。')),
                [u.cancel(),u.btn('确认保存策略',function(){
                    if(!state.canSavePolicy() || JSON.stringify(edits)!==JSON.stringify(submitted())) {
                        u.close(); return u.toast('策略已变化，请重新确认。');
                    }
                    busy=true;u.close();
                    return samePolicyBase(data.fields).then(function(same){
                        busy=false;
                        if (!same || !state.canSavePolicy() || JSON.stringify(edits)!==JSON.stringify(submitted())) {
                            u.render(); return u.toast('保存基线已变化，请同步配置后再试。');
                        }
                        return submitPolicy(data,edits);
                    });
                },'primary')]);
        };
        state.savePolicy=function(data) {
            if (!state.canSavePolicy()) return Promise.resolve(u.toast('请先核对连接及未完成的任务。'));
            busy=true;
            return samePolicyBase(data.fields).then(function(same){
                busy=false;
                if (!same || !state.canSavePolicy()) return u.toast('设备设置已变化，请核对后再保存。');
                return submitPolicy(data,[]);
            });
        };
        function submitPolicy(data,edits) {
            var task={id:requestId('FO'),kind:'policy',at:Date.now()};
            busy=true;remember(task);
            data.requestId=task.id;
            return bridge.saveFailover(data,{requestId:task.id}).then(function(r){
                if (!r || r.requestId!==task.id) return unknown();
                if (r.ok && r.readbackVerified) {
                    // Read intent against the old baseline, including an undo while saving.
                    var intent=edits.map(function(it){return u.get(it.key,it.base);});
                    Object.keys(data.fields).forEach(function(k){
                        var db=k.indexOf('fss_')===0 ? u.fss() : u.db();
                        db[k]=data.fields[k];
                    });
                    edits.forEach(function(it,i){
                        u.revert(it.key);
                        u.set(it.key,intent[i],Object.assign({},it,{base:it.value}));
                    });
                    finish(task,'故障策略已保存','saved');
                    return true;
                } else if (r.writes===0) finish(task,'保存未完成，请核对策略');
                else unknown();
            },unknown);
        }
        function openReconcile(original) {
            u.modal('核对并解除保护',u.note('将核对任务、配置与实时 DNS，全部通过后解除保护。不会重发原任务。','warn'),
                [u.cancel(),u.btn('确认核对',function(){
                    if (busy || pending!==original || (original && !original.reconcile)) return;
                    var task={id:requestId('REC'),kind:'reconcile',at:Date.now()};
                    busy=true;
                    if (!original) remember(task);
                    u.close();
                    return bridge.reconcileGuard({requestId:task.id}).then(function(r){
                        if (r && r.ok && r.requestId===task.id && r.reconciled===true && r.guardState==='unchanged' &&
                                (!original || (Array.isArray(r.clearedTasks) && r.clearedTasks.indexOf(original.id)>=0))) {
                            if (original) {
                                blocked=true;
                                record(task,'保护状态已核对','reconciled');
                                finish(original,'保护已解除，请同步最新配置','reconciled');
                                return connect();
                            } else {
                                finish(task,'已解除保护，正在刷新状态','reconciled'); connect();
                            }
                        } else if (!original && r && r.writes===0) finish(task,'未解除保护');
                        else unknown();
                    },unknown);
                },'primary')]);
        }
        state.guardButton=function(){
            if (pending && pending.protected) {
                var held=pending;
                return u.btn('核对并恢复原任务',function(){recoverWorkspace(held);},'sm primary',{disabled:busy});
            }
            if (blocked) return u.btn('同步最新配置',function(){state.syncSavedState();},'sm primary');
            if (!probe || !probe.ok) return u.btn('重新连接设备',connect,'sm',{disabled:busy});
            var original=pending;
            if (probe.guardState!=='active' || !probe.hasSessionToken || probe.legacyLockBusy ||
                    (original && !original.reconcile)) return null;
            return u.btn('核对保护状态',function(){openReconcile(original);},'sm primary');
        };
        state.guardBanner=function(){
            if (pending && pending.protected) return u.row(u.el('span',{},'上次写入未完成，配置已保护。'),state.guardButton());
            if (blocked) {
                return u.row(u.el('span',{},'配置状态已变更，请先同步最新配置。'),
                    u.btn('同步最新配置',function(){state.syncSavedState();},'sm primary',{disabled:busy}));
            }
            var original=pending;
            if (probe && probe.ok && probe.guardState==='active' && probe.hasSessionToken && !probe.legacyLockBusy &&
                    (!original || original.reconcile)) {
                return u.row(u.el('span',{},'写入保护已开启，核对恢复后方可继续写入。'),
                    u.btn('核对保护状态',function(){openReconcile(original);},'sm primary',{disabled:busy}));
            }
            return null;
        };
    });
})();
