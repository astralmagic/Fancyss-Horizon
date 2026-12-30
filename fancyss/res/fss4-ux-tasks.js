/* A comparison is always local. Only an explicitly enabled, probed transport may confirm. */
(function () {
    'use strict';
    window.Fss4UX.register(function (u) {
        var win=u.win, state=u.state, dns='ss_basic_dns_plan', bridge, probe, client;
        var busy=false, serial=0, pending=null, history=[], key='fss4.ux.pending.v1', blocked=false;
        var dnsEnabled=win.FSS4_REAL_DNS_TRANSPORT_ENABLED===true;
        function schema(){return String(u.fss().fss_data_schema)==='2'?2:1;}
        function dnsName(v){return ({1:'ChinaDNS-NG',2:'SmartDNS'})[v] || '待核实';}
        function current(){return String(u.get(dns,u.saved(dns,'1')));}
        function ready() {
            return !!(client && probe && probe.ok && probe.hasSessionToken && probe.guardState==='unchanged' &&
                !probe.legacyLockBusy && !probe.externalDrift && !pending && !busy && !blocked);
        }
        function evidence() {
            var versions=client ? client.getVersions() : {};
            return {savedRevision:versions.savedRevision==null?null:versions.savedRevision,
                loadedRevision:versions.loadedRevision==null?null:versions.loadedRevision,
                dnsPlan:versions.loadedRevision==null?null:(probe && probe.loadedDns),
                canWriteDns:!!(ready() && dnsEnabled && client.probeChannel().ok &&
                    probe.dnsBefore===String(u.saved(dns,'1')) && probe.allowedScopes.indexOf('dns.plan')>=0)};
        }
        u.evidence=evidence;
        function connect() {
            if (!win.Fss4Transport || !win.Fss4Drafts || busy) return;
            busy=true;
            bridge=bridge || win.Fss4Transport.createRouterTransport(win.FSS4_REAL_DNS_TRANSPORT_OPTS || {});
            return bridge.probe().then(function(p){
                busy=false;
                probe=p;
                if (p && p.ok) {
                    var opts=bridge.createDraftSessionOpts({schema:schema()});
                    client=win.Fss4Drafts.createDraftSession(opts);
                } else client=null;
                u.render();
            },function(){busy=false; probe=client=null; u.render();});
        }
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
            if (!bridge && ['fail','dig','main'].indexOf(next)>=0) connect();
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
            if (pending || dnsEnabled || ['fail','dig','main'].indexOf(u.route())>=0) connect();
        };
        state.receipts=function(){
            return pending ? [{id:pending.id,title:title(pending.kind),at:pending.at,result:busy?'正在核对':'结果未知，查询原任务',pending:true}].concat(history) : history.slice();
        };
        function unknown(){
            busy=false;
            u.render();
            u.toast('结果尚未核实，请在记录与回退中查询原任务。');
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
                probe=p; busy=false; u.render();
                u.toast(p && p.guardState==='active' ? '原任务要求核对保护状态，请确认后再执行。' : '保护状态待核对，原任务已保留。');
            },function(){probe=null; unknown();});
        }
        function acceptDns(task,r,queried) {
            if (!r || task!==pending) return unknown();
            if (r.ok && (r.state==='saved_only' || (r.state==='loaded' && r.loadedVerified===true))) {
                var value=String(client.getSavedKv()[dns]);
                if (value!==task.target) return unknown();
                probe.dnsBefore=value;
                if (r.state==='loaded') probe.loadedDns=value;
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
                if (r.state==='protected') probe.guardState='active';
                if (r.state==='old_running') blocked=true;
                finish(task,'执行未完成，保留草稿。请重新核对已保存与运行状态。');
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
                finish(task, d.state==='failed' || d.state==='protected'?'任务失败或受保护，重新读取后再处理':'已收到终态回执，刷新核对当前配置和运行证据');
            },unknown);
        };
        function plan(op,loadOnly) {
            if (!evidence().canWriteDns) return;
            var target=loadOnly ? probe.dnsBefore : current(), generation=++serial;
            var check=state.dnsCheck(target);
            if (!check.ok) return u.toast(check.message);
            if (loadOnly) client.revert(dns);
            else client.setFieldDraft(dns,target);
            busy=true;
            u.modal('核对主方案',u.note('正在核对权限、当前版本与变更范围…'),[u.cancel()],function(){serial++;});
            return client.preview(op,loadOnly ? {keys:[]} : {keys:[dns]}).then(function(r){
                busy=false;
                if (generation!==serial) return;
                if (!r || !r.ok || !r.plan || !r.requestId) {
                    u.modal('需要重新比较',u.note('预览已失效或当前能力不足。保留所有草稿，请重新读取配置后再试。','warn'),[u.cancel()]);
                    return;
                }
                var task={id:r.requestId,kind:'dns',target:target,loadOnly:loadOnly,at:Date.now()};
                var action=loadOnly ? '加载已保存方案' : op==='save' ? '仅保存主方案' : '保存并加载主方案';
                u.modal(action,u.stack(u.line('本次范围',dnsName(target)),
                    u.line('已保存版本',String(client.getVersions().savedRevision)),
                    u.line('保持不变','其他草稿、节点域名限制、上游与分组设置'),
                    u.note(op==='save'?'只保存主方案，不重载服务。':'使用已保存参数重载 DNS，解析可能短暂中断。','warn')),
                    [u.cancel(),u.btn('确认'+action,function(){
                        if (!evidence().canWriteDns || generation!==serial || (!loadOnly && current()!==target)) return;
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
                if (generation===serial) {u.close();u.toast('无法获取计划，请稍后重新比较。');}
            });
        }
        u.dnsReview=function(){
            var ev=evidence(), v=current(), stored=String(u.saved(dns,'1')), dirty=v!==stored;
            var left=u.items().filter(function(i){return i.key!==dns;});
            var check=state.dnsCheck(v), actions=[u.cancel()], enabled=probe && probe.serviceEnabled;
            if (ev.canWriteDns) {
                if (ev.savedRevision!==ev.loadedRevision && enabled) actions.push(u.btn('加载已保存方案',function(){plan('apply',true);}));
                if (dirty && check.ok) {
                    actions.push(u.btn('仅保存主方案',function(){plan('save',false);},enabled?'ghost':'primary'));
                    if (enabled) actions.push(u.btn('保存并加载主方案',function(){plan('apply',false);},'primary'));
                }
            }
            if (pending) actions.push(u.link('查看原任务','main'));
            u.modal('DNS 变更范围',u.stack(
                u.line('主方案',dirty?dnsName(stored)+' → '+dnsName(v):dnsName(stored)+' · 未修改'),
                u.line('运行状态',ev.dnsPlan ? dnsName(ev.dnsPlan) : '加载待核实'),
                u.line('仍保留 '+left.length+' 项',left.map(function(i){return i.label;}).join('、') || '没有其他草稿'),
                u.note('仅处理主方案。加载使用已保存的上游与分组，不包含其他参数，不重启整个插件。'),
                !check.ok?u.note(check.message,'warn'):null,
                !ev.canWriteDns ? u.note(pending?'有未核实的任务，请先查询。':'仅预览 · 未获得可验证的主方案写入权限。','warn') :
                    !enabled ? u.note('服务停用，只能保存。') : null),actions);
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
            BUSY:'设备正在处理另一项任务，请稍后重试。', REPLAN:'预览已过期，请重新预览。',
            STALE_RULES:'规则已变化，请刷新后重试。', IDENTITY_MISMATCH:'节点已变化，请刷新后重新选择。',
            BASE_NOT_LOADED:'当前路由与保存的规则不一致，请先检查分流状态。',
            SERVICE_NOT_READY:'请先启动分流服务。', PROTECTED:'写入受保护，请检查运行记录。',
            DURABILITY_UNAVAILABLE:'无法保存恢复点，请检查可用空间。'
        };
        function readApplied(task, result) {
            function stale() {
                blocked=true;
                finish(task,'设备已应用，请刷新核对最新规则。');
            }
            if (!task.change || !win.$ || !win.$.ajax || !result.savedHash) return stale();
            win.$.ajax({type:'GET', url:'/_api/ss', dataType:'json', cache:false, timeout:8000,
                success:function(data) {
                    var raw=data && data.result && data.result[0] && data.result[0].ss_basic_shunt_rules;
                    var d=task.change, hash=win.Fss4Dualstack.sha256Hex;
                    if (!pending || pending.id!==task.id) return;
                    if (!raw || hash(raw)!==result.savedHash || hash(u.saved('ss_basic_shunt_rules'))!==d.payload.base) return stale();
                    var newer=u.items().filter(function(i){return i.key===d.key;})[0];
                    u.db().ss_basic_shunt_rules=raw;
                    u.revert(d.key);
                    if (newer) u.set(d.key,newer.value,Object.assign({},newer,{base:d.value}));
                    finish(task,'分流已应用');
                    if (state.observeRoute) state.observeRoute(u.route());
                    connect();
                },error:stale});
        }
        function routeResult(task,r) {
            if (!r || r.requestId!==task.id || !pending || task.id!==pending.id) return unknown();
            if (r.state==='applied') return readApplied(task,r);
            if (r.state==='restored') return finish(task,'应用失败，已恢复原出口。');
            if (r.state==='protected') {
                blocked=true;
                return finish(task,'恢复未核实，写入已锁定。请检查服务和规则。');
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
        state.previewRetarget=function(key) {
            var change=state.retargetDraft(key), c, task, submitted=false, cancelled=false;
            function fail(text) {
                if (c) c.close();
                busy=false;
                if (!cancelled) u.modal('暂时无法应用',u.note(text,'warn'),
                    [u.btn('返回',u.review),u.compat('rules',null,'去兼容管理编辑')]);
            }
            if (busy || pending || blocked) {
                return u.modal('暂时无法应用',u.note(blocked?'请刷新核对运行状态。':pending?'请先核对原任务。':'设备忙，请稍后重试。'),
                    [u.btn('返回',u.review),u.link('查看记录','main')]);
            }
            if (!change || !win.Fss4Transport || !win.crypto || !win.crypto.getRandomValues)
                return fail('无法连接分流服务，请刷新后重试。');
            var wire=JSON.stringify(change.payload);
            task={id:requestId('RT'),at:Date.now(),kind:'shunt',change:change};
            var payload=Object.assign({requestId:task.id},change.payload);
            function cancel() { cancelled=true;busy=false;c.close(); }
            function confirm(){
                var fresh=state.retargetDraft(key);
                if (submitted || cancelled || pending) return;
                if (!fresh || JSON.stringify(fresh.payload)!==wire) return fail(routeErrors.STALE_RULES);
                submitted=true;
                remember(task);
                u.close();u.render();u.toast('正在应用分流…');
                return c.retarget('confirm',payload).then(function(r){
                    c.close();
                    if (r.error) return finish(task,routeErrors[r.error] || '应用被拒绝，请重新预览。');
                    return routeResult(task,r);
                },function(){c.close();return queryRoute(task);});
            }
            busy=true;
            c=routeClient();
            u.modal('核对分流',u.note('正在核对当前出口…'),[u.cancel()],cancel);
            return c.retarget('preview',payload).then(function(r){
                if (cancelled) return;
                if (!r || r.state!=='ready' || r.requestId!==task.id || r.writes!==0)
                    return fail(routeErrors[r && r.error] || '未通过设备检查，请刷新后重试。');
                u.modal('应用分流',u.stack(u.line(change.label,change.before+' → '+change.after),
                    change.linked ? u.line('IPv6 联动',change.linked) : null,
                    u.items().length>1 ? u.note('其他草稿保留。') : null,
                    u.note('将重启代理服务，网络会短暂中断。','warn')),
                    [u.cancel(),u.btn('确认并应用',confirm,'primary')],cancel);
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
            u.modal('确认保存故障策略',u.stack(u.note(summary),lines,u.note('只保存本页策略，不执行自动切换，不提交其他草稿。')),
                [u.cancel(),u.btn('确认保存策略',function(){
                    if(!state.canSavePolicy() || JSON.stringify(edits)!==JSON.stringify(submitted())) {
                        u.close(); return u.toast('策略已变化，请重新预演。');
                    }
                    busy=true;u.close();
                    return samePolicyBase(data.fields).then(function(same){
                        busy=false;
                        if (!same || !state.canSavePolicy() || JSON.stringify(edits)!==JSON.stringify(submitted())) {
                            u.render(); return u.toast('无法确认保存基线或策略已有变化，请重新读取后再预演。');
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
                        finish(task,'策略已保存，未切换出口');
                    } else if (r.writes===0) finish(task,'保存未完成，请核对策略');
                    else unknown();
                },unknown);
            }
        };
        state.guardButton=function(){
            if (blocked) return u.btn('刷新并核对已保存配置',function(){win.location.reload();},'sm');
            if (!probe || !probe.ok) return u.btn('重新核对能力',connect,'sm',{disabled:busy});
            var original=pending;
            if (probe.guardState!=='active' || !probe.hasSessionToken || probe.legacyLockBusy ||
                    (original && !original.reconcile)) return null;
            return u.btn('核对保护状态',function(){
                u.modal('确认核对保护状态',u.note('核对任务、配置与实时 DNS，全部通过后才允许解除保护。不重发原任务。','warn'),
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
                                    finish(original,'已核对保护状态，原任务结果待刷新确认');
                                    return connect();
                                } else {
                                    finish(task,'已核对，正在刷新保护状态'); connect();
                                }
                            } else if (!original && r && r.writes===0) finish(task,'未解除保护');
                            else unknown();
                        },unknown);
                    },'primary')]);
            },'sm');
        };
    });
})();
