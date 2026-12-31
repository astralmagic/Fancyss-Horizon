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
            return ['fail','dig','main'].indexOf(route)>=0 || (dnsEnabled && route==='dns');
        }
        function useProbe(p) {
            probe=p;
            grantUntil=p && p.dnsPlanAuthorized===true ? Date.now()+1000*p.sessionTtlSec : 0;
        }
        state.invalidateTransport=function(){useProbe(null);client=null;};
        function schema(){return String(u.fss().fss_data_schema)==='2'?2:1;}
        function dnsName(v){return ({1:'ChinaDNS-NG',2:'SmartDNS'})[v] || '待核实';}
        function current(){return String(u.get(dns,u.saved(dns,'1')));}
        function ready() {
            return !!(client && probe && probe.ok && probe.hasSessionToken && probe.guardState==='unchanged' &&
                !probe.legacyLockBusy && !probe.externalDrift && !pending && !busy && !blocked);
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
            if (busy || pending) return;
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
        function title(kind){return {shunt:'分流出口',policy:'故障策略',dns:'DNS 主方案',reconcile:'保护状态核对'}[kind];}
        function record(task,result) {
            history.unshift({id:task.id,title:title(task.kind),result:result,at:Date.now(),pending:false});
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
            if (!pending && needsBridge(next) && (!bridge || (next==='dns' && Date.now()>=grantUntil))) connect();
        };
        state.sampleDns=function(host,type) {
            return bridge && probe && probe.ok && probe.hasSessionToken ? bridge.sampleDns(host,type) : null;
        };
        state.startReceipts=function(){
            try {
                var p=JSON.parse(win.sessionStorage.getItem(key));
                if(p && /^[A-Za-z0-9_.:-]{1,96}$/.test(p.id) && /^(dns|policy|reconcile|shunt)$/.test(p.kind)) pending=p;
            } catch(ignore) {}
            if (pending && pending.kind==='shunt') return state.queryOriginal();
            if (pending || needsBridge(u.route())) connect();
        };
        state.receipts=function(){
            return pending ? [{id:pending.id,title:title(pending.kind),at:pending.at,result:busy?'正在核对':'结果未知，请查询原任务',pending:true}].concat(history) : history.slice();
        };
        function unknown(){
            busy=false;
            u.render();
            u.toast('连接中断，请点击底栏「查询原任务」核对结果。');
        }
        function finish(task,text) {
            if (!pending || task.id!==pending.id) return;
            busy=false;
            record(task,text);remember(null);
            u.render();u.toast(text);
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
                finish(task,r.state==='loaded'?'DNS 已加载并通过运行核对':'主方案已保存，尚未加载');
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
                finish(task,r.state==='old_running'?'原 DNS 仍在运行，请同步后核对。':'执行未完成，已保留草稿。请同步后重试。');
            } else unknown();
        }
        state.queryOriginal=function(){
            if (!pending || busy || !win.Fss4Transport) return;
            var task=pending;
            task.reconcile=false;
            busy=true;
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
                finish(task, d.state==='failed' || d.state==='protected'?'任务失败或受保护，请同步配置后再处理':'已收到终态回执，请同步最新配置');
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
                    u.modal('需要重新核对',u.note('预览已失效或当前能力不足，已保留草稿。','warn'),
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
        function routeClient() {
            return win.Fss4Transport.createRouterTransport(Object.assign({}, win.FSS4_REAL_DNS_TRANSPORT_OPTS || {},
                {wsTimeoutMs:120000}));
        }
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
                finish(task,'设备已应用，请点击顶部「同步最新配置」。');
            }
            if (!task.change || !win.$ || !win.$.ajax || !result.savedHash) return stale();
            win.$.ajax({type:'GET', url:'/_api/ss', dataType:'json', cache:false, timeout:8000,
                success:function(data) {
                    var raw=data && data.result && data.result[0] && data.result[0].ss_basic_shunt_rules;
                    if (!pending || pending.id!==task.id) return;
                    if (!settleApplied(task.change,result.savedHash,raw)) return stale();
                    finish(task,'分流已应用');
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
            if (r.state==='restored') return finish(task,'应用失败，已自动恢复原出口。');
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
                    [u.cancel(), blocked ? u.btn('同步最新配置',function(){u.close();syncSavedState();},'primary') :
                        u.btn('重试',function(){state.previewRetarget(key);},'ghost'),
                        u.compat('rules',null,'去兼容管理编辑','primary')]);
            }
            if (busy || pending || blocked) {
                return u.modal('暂时无法应用',u.note(blocked?'配置需要同步，请先同步最新配置。':pending?'有任务正在核对，请先查询原任务。':'设备忙，请稍后重试。','warn'),
                    [u.cancel(), blocked ? u.btn('同步最新配置',function(){u.close();syncSavedState();},'primary') :
                        pending ? u.btn('查询原任务',function(){u.close();state.queryOriginal();},'primary') : u.link('查看记录','main')]);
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
                u.items().length>1 ? u.note('其余草稿会保留。') : null,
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
                    k.indexOf('fss_')===0 ? 'fss_failover_node_identity' : 'ss_failover_';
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
        state.confirmPolicy=function(payload,summary) {
            if (!state.canSavePolicy()) return;
            var data=JSON.parse(JSON.stringify(payload));
            if (!data || !data.fields || data.schema!==schema() || !Object.keys(data.fields).length || Object.keys(data.fields).some(function(k){
                return !/^(ss_failover_(enable|c[123]|s1|s[23]_[12]|s4_[123]|node_identity)|fss_failover_node_identity|fss_node_failover_(backup|identity))$/.test(k);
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
                        return submit();
                    });
                },'primary')]);
            function submit(){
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
                        finish(task,'故障策略已保存');
                    } else if (r.writes===0) finish(task,'保存未完成，请核对策略');
                    else unknown();
                },unknown);
            }
        };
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
                                record(task,'保护状态已核对');
                                finish(original,'保护已解除，请同步最新配置');
                                return connect();
                            } else {
                                finish(task,'已解除保护，正在刷新状态'); connect();
                            }
                        } else if (!original && r && r.writes===0) finish(task,'未解除保护');
                        else unknown();
                    },unknown);
                },'primary')]);
        }
        state.guardButton=function(){
            if (blocked) return u.btn('同步最新配置',function(){syncSavedState();},'sm primary');
            if (!probe || !probe.ok) return u.btn('重新连接设备',connect,'sm',{disabled:busy});
            var original=pending;
            if (probe.guardState!=='active' || !probe.hasSessionToken || probe.legacyLockBusy ||
                    (original && !original.reconcile)) return null;
            return u.btn('核对保护状态',function(){openReconcile(original);},'sm primary');
        };
        state.guardBanner=function(){
            if (blocked) {
                return u.row(u.el('span',{},'配置状态已变更，请先同步最新配置。'),
                    u.btn('同步最新配置',function(){syncSavedState();},'sm primary',{disabled:busy}));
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
