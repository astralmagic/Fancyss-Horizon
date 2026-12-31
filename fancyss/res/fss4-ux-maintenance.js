/* Maintenance. Schedule, performance and immediate restart are independent
 * workspace transactions. Never fold a page draft into a restart. */
(function () {
    'use strict';
    window.Fss4UX.register(function (u) {
        var w = u.win, S = u.state, B = w.Fss4BackupUi, C = w.Fss4CronCore, M = w.Fss4Maintenance;
        var el = u.el, stack = u.stack, row = u.row, box = u.box, line = u.line, btn = u.btn;
        var resources = [['gfwlist', 'GFWList'], ['chnlist', 'CHNList'], ['chnroute', 'CHNRoute']];
        var exportTypes = [['json', '导出 JSON 配置', '12'], ['legacy', '导出旧版配置', '1']];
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
            if (Object.prototype.hasOwnProperty.call(ruleStats,key)) return ruleStats[key];
            return u.saved(key, legacy[key] == null ? fallback : legacy[key]);
        }
        var ruleStats={}, ruleKey='fss4.ruleUpdate.request.v1', ruleId='', ruleBusy=false, ruleResult='';
        var ruleNames={'gfwlist.gz':'GFWList','chnlist.gz':'CHNList','chnroute.txt':'CHNRoute','chnroute6.txt':'CHNRoute IPv6',
            'udplist.txt':'UDP','rotlist.txt':'路由器','white_list.txt':'默认直连','black_list.txt':'默认代理',
            'block_list.txt':'默认拦截','apple_china.txt':'Apple','google_china.txt':'Google','cdn_test.txt':'CDN'};
        try {
            var lastRule=w.sessionStorage.getItem(ruleKey);
            if (/^RU_[0-9a-f]{32}$/.test(lastRule)) ruleId=lastRule;
        } catch (ignore) {}
        function rememberRule(id) {
            ruleId=id;
            try {
                if (id) w.sessionStorage.setItem(ruleKey,id);
                else w.sessionStorage.removeItem(ruleKey);
            } catch (ignore) {}
        }
        function drawRules() { if (u.route()==='update') u.render(); }
        function ruleError(code) {
            return ({REPLAN:'预检已过期，请重新检查。',STALE_RULES:'规则或配置已变化，请重新检查。',
                BASE_NOT_LOADED:'当前服务或 DNS 无法核验。',DURABILITY_UNAVAILABLE:'请检查可用空间和文件权限。',
                PROTECTED:'写入保护中，请先核对原任务。',BUSY:'另一项任务正在执行，请稍后重试。',
                DOWNLOAD_FAILED:'下载或校验失败，保留原规则。',TOOL_UNAVAILABLE:'更新组件不可用。'})[code] || '未执行，请检查连接后重试。';
        }
        function ruleRequest(op,payload) {
            return Promise.resolve().then(function(){return S.ruleUpdate(op,payload);});
        }
        function checkRuleReceipt(id,op,payload) {
            if (ruleBusy || ruleId!==id) return;
            ruleBusy=true;
            ruleResult=op==='confirm'?'正在安装规则…':'正在查询…';
            drawRules();
            function interrupted() {
                if (ruleId!==id) return;
                ruleBusy=false;
                if (op==='confirm') return checkRuleReceipt(id,'query',{requestId:id});
                ruleResult='结果尚未核实，请查询原任务。';
                drawRules();
            }
            return ruleRequest(op,payload).then(function(r){
                if (ruleId!==id) return;
                if (op==='confirm' && r && r.error && r.error!=='CONFLICT') {
                    ruleBusy=false;rememberRule('');ruleResult=ruleError(r.error);drawRules();return;
                }
                if (op==='query' && r && (r.error==='NOT_FOUND' || r.error==='PENDING')) {
                    ruleBusy=false;
                    if (r.error==='NOT_FOUND') {
                        rememberRule('');
                        ruleResult='未找到安装记录，请重新检查规则。';
                    } else ruleResult='尚未收到安装回执，请在 3 分钟后查询。';
                    drawRules();return;
                }
                if (!r || r.requestId!==id || !/^(running|restored|protected|saved|applied)$/.test(r.state)) return interrupted();
                ruleBusy=false;
                if (r.state==='applied' || r.state==='saved') {
                    if (!r.stats || !resources.every(function(row){
                        var item=r.stats[row[0]];
                        return item && /^\d{4}-\d\d-\d\d \d\d:\d\d$/.test(item.date) && count(item.count) &&
                            (row[0]!=='chnroute' || count(item.count_ip));
                    })) return interrupted();
                    resources.forEach(function(row){
                        var k=row[0], item=r.stats[k];
                        ruleStats['update_'+k]=item.date;
                        ruleStats[k+'_numbers']=item.count;
                    });
                    ruleStats.chnroute_ips=r.stats.chnroute.count_ip;
                }
                ruleResult=({running:'规则正在更新，请稍后查询。',restored:'更新失败，已恢复原规则。',
                    protected:'恢复未核实，已保护配置。原任务 '+id,
                    saved:'已保存规则，启用插件后加载。',applied:'规则已更新，服务和 DNS 已核验。'})[r.state];
                if (r.state!=='running' && r.state!=='protected') rememberRule('');
                drawRules();
            },interrupted);
        }
        function manualRules() {
            if (ruleBusy || !S.ruleUpdate) return;
            if (S.maintenancePending()) return u.toast('请先核对维护任务。');
            if (ruleId) return checkRuleReceipt(ruleId,'query',{requestId:ruleId});
            if (!w.crypto || !w.crypto.getRandomValues) return u.toast('当前浏览器不能创建安全任务。');
            var bytes=new Uint8Array(16), cancelled=false, sent=false;
            w.crypto.getRandomValues(bytes);
            var id='RU_'+Array.prototype.map.call(bytes,function(b){return ('0'+b.toString(16)).slice(-2);}).join('');
            function cancel(){cancelled=true;ruleBusy=false;drawRules();}
            ruleBusy=true;ruleResult='';
            u.modal('检查规则更新',u.note('正在下载并校验规则…'),[u.cancel()],cancel);
            ruleRequest('preview',{requestId:id}).then(function(r){
                if (cancelled) return;
                ruleBusy=false;
                if (u.route()!=='update') return;
                if (!r || r.requestId!==id || r.writes!==0 || !/^(ready|unchanged)$/.test(r.state)) {
                    return u.modal('检查失败',u.note(ruleError(r && r.error),'warn'),[u.cancel()]);
                }
                if (r.state==='unchanged') { u.close();ruleResult='规则已是最新。';drawRules();return; }
                if (typeof r.reload!=='boolean' || !/^[a-f0-9]{64}$/.test(r.digest) || !Array.isArray(r.files) ||
                    !r.files.length || r.files.length>12 || !r.files.every(function(name,i){
                        return Object.prototype.hasOwnProperty.call(ruleNames,name) && r.files.indexOf(name)===i;
                    })) return u.modal('检查失败',u.note('无法核验规则清单。','warn'),[u.cancel()]);
                u.modal('确认更新 '+r.files.length+' 项规则',stack(box(r.files.map(function(name){return el('div',{},ruleNames[name]);})),
                    r.reload?u.note('将重启插件，连接会短暂中断。','warn'):u.note('仅保存，启用插件后加载。')),
                    [u.cancel(),btn('确认更新',function(){
                        if (cancelled || sent || ruleBusy || ruleId || u.route()!=='update') return;
                        sent=true;u.close();rememberRule(id);
                        checkRuleReceipt(id,'confirm',{requestId:id,digest:r.digest});
                    },'primary')],cancel);
            },function(){
                if (cancelled) return;
                ruleBusy=false;
                if (u.route()==='update') u.modal('检查失败',u.note('请检查管理连接。','warn'),[u.cancel()]);
            });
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
        // Only task identifiers survive a page reload. A missing or malformed
        // confirmation reply can lead to a query, never another installation.
        var pendingRepair=null, repairBusy=false, repairNotice={}, repairKey='fss4.maintenance.task.v1';
        try {
            var priorRepair=w.sessionStorage.getItem(repairKey);
            if (/^(RS|XR)_[0-9a-f]{32}$/.test(priorRepair)) pendingRepair=priorRepair;
        } catch (ignore) {}
        S.maintenancePending=function(){return !!(pendingRepair || repairBusy);};
        function repairPage(id) {return id.slice(0,3)==='RS_'?'backup':'update';}
        function repairMethod(id) {return repairPage(id)==='backup'?'restore':'coreUpdate';}
        function rememberRepair(id) {
            pendingRepair=id;
            try {
                if (id) w.sessionStorage.setItem(repairKey,id);
                else w.sessionStorage.removeItem(repairKey);
            } catch (ignore) {}
        }
        function repairError(code) {
            var reasons={
                SERVICE_ACTIVE:'请先停用插件，再重新检查。',INCOMPATIBLE:'恢复点与本机、节点或计划不匹配。',
                NO_CHANGES:'设置没有变化。',NETWORK_UNVERIFIED:'未能核验管理连接或 DNS。',
                CORE_MISSING:'本机缺少核心。',CORE_UNTRUSTED:'无法确认核心路径或权限，已停止操作。',
                VERIFY_FAILED:'核心校验失败，未写入。',CORRUPT:'恢复点已损坏。',
                NOT_FOUND:'未找到记录。',PENDING:'尚未收到回执，请稍后查询。',PROTECTED:'写入已受保护，请核对原任务。',
                DOWNLOAD_FAILED:'下载未完成，请稍后重新检查。',DURABILITY_UNAVAILABLE:'空间不足或无法保存恢复点。',
                JOURNAL_SPACE:'设备空间不足，无法记录维护任务。',DOWNLOAD_SPACE:'临时目录空间不足，无法下载核心。',
                CORE_SPACE:'核心所在分区空间不足。',
                REPLAN:'预检过期或配置已变化，请重新检查。',TOOL_UNAVAILABLE:'当前设备缺少所需组件。',
                BUSY:'设备正忙，请稍后再试。'
            };
            return Object.prototype.hasOwnProperty.call(reasons,code)?reasons[code]:'无法核验，请检查管理连接。';
        }
        function repairRequest(id,op,data) {
            return Promise.resolve().then(function(){return S[repairMethod(id)](op,data);});
        }
        function repairRefresh(page) {if (u.route()===page) u.render();}
        function repairReceipt(id,op,digest) {
            if (pendingRepair!==id || repairBusy) return;
            var page=repairPage(id), restore=page==='backup', payload={requestId:id};
            if (op==='confirm') payload.digest=digest;
            repairBusy=true;
            repairNotice[page]={text:op==='query'?'正在核对任务…':op==='recover'?'正在回退…':restore?'正在还原本机设置…':'正在安装核心…'};
            repairRefresh(page);
            function report(message,protectedTask,terminal) {
                repairBusy=false;
                if (terminal) rememberRepair(null);
                repairNotice[page]={text:message,protectedTask:protectedTask};
                repairRefresh(page);
            }
            function lost() {
                if (id!==pendingRepair) return;
                if (op!=='query') {repairBusy=false;return repairReceipt(id,'query');}
                report('未能核对结果，请查询原任务。');
            }
            return repairRequest(id,op,payload).then(function(r){
                if (id!==pendingRepair) return;
                if (r && r.error) {
                    if (op==='recover' || (op==='confirm' && r.error==='CONFLICT')) return lost();
                    // The transport only exposes an error code for zero-write faults.
                    return report(repairError(r.error),false,op==='confirm' || r.error==='NOT_FOUND');
                }
                if (!r || r.requestId!==id) return lost();
                if (r.state==='running') return report('任务仍在执行，请稍后查询。');
                if (r.state==='protected') return report('未能完成核验，已暂停写入。',true);
                if (r.state==='restored') report('本次操作已回退。',false,true);
                else if (r.state===(restore?'saved':'updated')) {
                    report(restore?'已还原设置，插件保持停用。':
                        r.summary && (r.summary.repair==='missing' || r.summary.repair==='dangling')?
                            '已修复并核验 Xray，尚未启动。':'已核验新核心文件和版本，尚未启动。',false,true);
                } else return lost();
                if (restore) {pointInfo=null;pointMessage='';}
                if (S.maintenanceReadback) S.maintenanceReadback();
            },lost);
        }
        function repairConflict() {
            if (u.items().length) return '请先处理未提交的更改。';
            if (ruleId || ruleBusy || pointId || pointBusy || (S.maintenanceBlocked && S.maintenanceBlocked()))
                return '请先核对当前任务并同步配置。';
            return '';
        }
        function repairStatus(page) {
            var msg=repairNotice[page], id=pendingRepair;
            if (id && repairPage(id)!==page)
                return u.link('核对上次维护任务',repairPage(id));
            function recover() {
                if (repairBusy || id!==pendingRepair) return;
                if (u.items().length) return u.toast('请先处理未提交的更改。');
                u.modal('回退未完成的任务',stack(line('原任务',id),
                    u.note(page==='backup'?'将核对并恢复本次还原前的设置。':'将恢复操作前的核心文件和版本登记。','warn')),
                    [u.cancel(),btn('确认回退',function(){
                        if (repairBusy || id!==pendingRepair || u.items().length) return;
                        u.close();repairReceipt(id,'recover');
                    },'primary')]);
            }
            return stack(msg?u.note(msg.text,msg.protectedTask?'warn':undefined):null,
                id?u.tools(btn('查询维护任务',function(){repairReceipt(id,'query');},'ghost sm',{disabled:repairBusy}),
                    msg && msg.protectedTask?btn('回退本次变更',recover,'ghost sm',{disabled:repairBusy}):null):null);
        }
        function repairSummary(s,slot) {
            if (!s || typeof s!=='object') return null;
            function count(n){return typeof n==='number' && n>=0 && n<=100000 && n===Math.floor(n);}
            if (!slot) {
                var repair=s.repair==='missing' || s.repair==='dangling';
                if (typeof s.arch!=='string' || !/^hnd(_v8)?$/.test(s.arch) ||
                    typeof s.version!=='string' || !/^\d+\.\d+\.\d+$/.test(s.version) ||
                    typeof s.current!=='string' || (repair?s.current!=='':s.repair!==undefined || !/^\d+\.\d+\.\d+$/.test(s.current)) ||
                    !(s.bytes>0 && s.bytes<=268435456 && Math.floor(s.bytes)===s.bytes)) return null;
                return stack(repair?line('当前状态',s.repair==='dangling'?'原链接指向的核心缺失':'核心文件缺失'):null,
                    line('核心版本',repair?s.version:s.current+' → '+s.version),line('架构',s.arch),
                    line('文件大小',(s.bytes/1048576).toFixed(1)+' MB'),
                    u.note(repair?'修复后插件保持停用。':'保留旧核心用于回退。插件保持停用。'));
            }
            if (s.slot!==slot || !count(s.changed) || !s.changed || !count(s.nodes) || !count(s.fields) ||
                !s.counts || typeof s.created!=='number' || !(s.created>0 && s.created<1e10)) return null;
            var labels={preferences:'显示偏好',checks:'检测',performance:'性能',devices:'设备',lists:'名单'};
            var items=[], total=0;
            if (!Object.keys(labels).every(function(k){
                var n=s.counts[k];
                if (!count(n)) return false;
                if (n) items.push(line(labels[k],n+' 项'));
                total+=n;return true;
            }) || total!==s.changed) return null;
            return stack(line(slot==='latest'?'最近一份':'上一份',new Date(s.created*1000).toLocaleString()),
                items,u.note('仅还原以上设置。节点、出口和定时计划保持不变。','warn'));
        }
        function repairPreview(slot) {
            if (S.maintenancePending()) return;
            var conflict=repairConflict();
            if (conflict) return u.toast(conflict);
            var page=slot?'backup':'update', title=slot?'还原本机设置':'更新 Xray';
            if (!w.crypto || !w.crypto.getRandomValues) return u.toast('无法生成安全任务号。');
            var bytes=new Uint8Array(16), cancelled=false, sent=false;
            w.crypto.getRandomValues(bytes);
            var id=(slot?'RS_':'XR_')+Array.prototype.map.call(bytes,function(b){return ('0'+b.toString(16)).slice(-2);}).join('');
            var data={requestId:id};
            if (slot) data.slot=slot;
            function fresh(){return !cancelled && !sent && page===u.route() && !pendingRepair;}
            function cancel(){cancelled=true;repairBusy=false;}
            function failed(code){
                if (!fresh()) return;
                repairBusy=false;
                u.modal(title,u.note(repairError(code),'warn'),[u.cancel(),
                    code==='SERVICE_ACTIVE' && S.openPower && String(u.saved('ss_basic_enable',''))==='1'?
                        btn('管理启停',function(){u.close();S.openPower();},'primary'):null]);
            }
            repairBusy=true;
            u.modal(title,u.note(slot?'正在核对本机恢复点…':'正在核对版本和下载文件…'),[u.cancel()],cancel);
            return repairRequest(id,'preview',data).then(function(r){
                if (!fresh()) return;
                if (!r || r.error || r.requestId!==id || r.writes!==0) return failed(r && r.error);
                if (!slot && r.state==='current') {
                    repairBusy=false;
                    return u.modal(title,u.note('本机已是相同或更高版本。'),[u.cancel()]);
                }
                var summary=repairSummary(r.summary,slot);
                if (!summary || r.state!=='ready' || !/^[0-9a-f]{64}$/.test(r.digest)) return failed();
                var repair=!slot && !!r.summary.repair;
                u.modal(repair?'修复 Xray':title,box(summary),[u.cancel(),btn(slot?'确认还原设置':repair?'确认修复核心':'确认替换核心',function(){
                    if (!fresh()) return;
                    var conflict=repairConflict();
                    if (conflict){cancel();u.close();return u.toast(conflict);}
                    sent=true;repairBusy=false;u.close();rememberRepair(id);repairReceipt(id,'confirm',r.digest);
                },'primary')],cancel);
            },function(){failed();});
        }
        // Only the standalone HND Full channel has an SSH launcher. Never
        // call the legacy LTS updater, or take a command or a URL from JSON.
        function checkBeta() {
            var local=/^4\.0\.0-dev\.([1-9]\d{0,6})$/.exec(savedVal('ss_basic_version_local',''));
            if (!local || w.PKG_ARCH!=='hnd' || w.PKG_TYPE!=='full') return u.toast('当前包不适用 HND Full 独立 Beta。');
            if (!w.fetch || !w.AbortController) return u.toast('当前浏览器无法检查独立 Beta。');
            var repo='astralmagic/Fancyss-Horizon', progress=muted('正在检查 GitHub 预发布版本…');
            var ctl=new w.AbortController(), timer, done=false;
            function stop() {done=true;w.clearTimeout(timer);ctl.abort();}
            function finish(content) {
                if (done) return;
                stop();
                if (u.route()==='update' && w.document.body.contains(progress))
                    u.modal('独立 Beta',content,[btn('关闭',u.close,'ghost')]);
            }
            function unavailable() {finish(muted('无法核验发布信息，请稍后重试。'));}
            function release(rows) {
                if (!Array.isArray(rows) || rows.length>100) return unavailable();
                var builds=[];
                rows.forEach(function(r){
                    var tag=r && r.tag_name, m=typeof tag==='string' && /^beta-4\.0\.0-dev\.([1-9]\d{0,6})-hnd-full-[a-z0-9]{1,20}$/.exec(tag);
                    if (m && r.prerelease===true && r.draft===false) builds.push({n:Number(m[1]),tag:tag,assets:r.assets});
                });
                builds.sort(function(a,b){return b.n-a.n;});
                var top=builds[0];
                if (!top || (builds[1] && top.n===builds[1].n) || !Array.isArray(top.assets)) return unavailable();
                var base='https://github.com/'+repo+'/releases/download/'+top.tag+'/';
                function asset(name) {
                    var list=top.assets.filter(function(a){return a && a.name===name;});
                    var a=list[0];
                    if (list.length!==1 || a.state!=='uploaded' || !Number.isSafeInteger(a.size) || a.size<1 ||
                        a.browser_download_url!==base+name || typeof a.digest!=='string' || !/^sha256:[a-f0-9]{64}$/.test(a.digest)) return null;
                    return {name:name,hash:a.digest.slice(7)};
                }
                var pkg=asset('fancyss_hnd_full.tar.gz'), launcher=asset('upgrade-hnd-full.sh');
                if (!pkg || !launcher || w.PKG_ARCH!=='hnd' || w.PKG_TYPE!=='full' ||
                    savedVal('ss_basic_version_local','')!==local[0]) return unavailable();
                if (top.n<=Number(local[1])) return finish(muted('未发现更新的 HND Full 独立 Beta。'));
                function link(label,a) {
                    return el('a',{class:'link sm',href:base+a.name,target:'_blank',rel:'noopener noreferrer'},label+' ↗');
                }
                var verify=[launcher,pkg].map(function(a){return a.hash+'  '+a.name;}).join('\n');
                finish(stack(line('HND Full',local[0]+' → 4.0.0-dev.'+top.n),
                    row(link('安装包',pkg),link('升级脚本',launcher),link('升级说明',{name:'README.md'})),
                    muted('先核对升级说明。将两份文件放入同一私有目录，在该目录通过 SSH 预检。'),
                    el('pre',{class:'ux-beta-check'},"printf '%s\\n' '"+verify+"' | sha256sum -c - &&\n"+
                        '/bin/sh ./upgrade-hnd-full.sh check "$PWD/fancyss_hnd_full.tar.gz"')));
            }
            u.modal('独立 Beta',progress,[u.cancel()],stop);
            timer=w.setTimeout(unavailable,15000);
            return Promise.resolve().then(function(){
                if (!done) return w.fetch('https://api.github.com/repos/'+repo+'/releases?per_page=100',
                    {credentials:'omit',referrerPolicy:'no-referrer',cache:'no-store',redirect:'error',signal:ctl.signal});
            }).then(function(r){
                if (!r || !r.ok) throw new Error('unavailable');
                return r.json();
            }).then(release).catch(unavailable);
        }
        function update() {
            var arch = safeVersion(w.PKG_ARCH || u.saved('ss_basic_pkg_arch', ''));
            var schedule = {}, bundled = Array.isArray(w.SHUNT_PRESET_MANIFEST) ? w.SHUNT_PRESET_MANIFEST : [];
            var bundledInfo = M.loadShuntManifestResources(bundled, {pluginVersion: u.saved('ss_basic_version_local', '')});
            var digest = bundledInfo ? bundledInfo.localDigest.slice(0, 12) : '';
            function software(name, key, source, url, field, title) {
                var version = safeVersion(u.saved(key, ''));
                return stack(row(el('b', {}, name + ' · ' + version),
                    field==='xray_binary_update'?btn(title,function(){repairPreview();},'ghost sm',
                        Object.assign(fieldId(field),{disabled:!S.coreUpdate || S.maintenancePending()})):
                        btn(title,checkBeta,'ghost sm',Object.assign(fieldId(field),{title:'从 GitHub 检查独立 Beta，仅支持 SSH 升级'}))),
                row(muted(source + (arch === '未读取' ? '' : ' · ' + arch)),
                    el('a', {class: 'link sm', href: url, target: '_blank', rel: 'noopener noreferrer'}, '变更记录 ↗')));
            }
            schedule.ss_basic_rule_update = savedVal('ss_basic_rule_update', '0');
            schedule.ss_basic_rule_update_time = savedVal('ss_basic_rule_update_time', '4');
            resources.forEach(function (r) {
                var key = 'ss_basic_' + r[0] + '_update';
                schedule[key] = savedVal(key, '1');
            });
            var keys=Object.keys(schedule), selected={}, dirty=false;
            keys.forEach(function(k) {
                selected[k]=String(u.get(k,schedule[k]));
                if (selected[k]!==schedule[k]) dirty=true;
            });
            var plan=M.extractSchedule(selected), dormant=savedVal('ss_basic_enable','0')!=='1';
            function saveSchedule() {
                if (plan.enabled && !plan.selected.length) return u.toast('请至少选择一项规则。');
                var fields=plan.enabled?selected:{ss_basic_rule_update:'0'};
                return submit({action:'ruleSchedule',params:fields,title:'保存规则更新计划',label:'确认保存',
                    details:stack(line('自动更新',plan.enabled?'每天 '+plan.hour+' 时':'关闭'),
                        plan.enabled?line('规则',plan.selected.map(listTitle).join('、')):null,
                        plan.enabled && dormant?u.note('下次启动插件时启用。'):null),
                    onSuccess:function(){keys.forEach(function(k){if(u.get(k)===selected[k])u.revert(k);});}});
            }
            return stack(u.top('版本与规则'),
                box(stack(software('Fancyss Horizon', 'ss_basic_version_local', '本机插件',
                    'https://github.com/astralmagic/Fancyss-Horizon/blob/next/4.0/Changelog.txt', 'update_ss()', '检查独立 Beta'),
                software('Xray', 'ss_basic_xray_version', '本机核心',
                    'https://github.com/XTLS/Xray-core/releases', 'xray_binary_update', '更新 Xray 或修复'),
                repairStatus('update'))),
                heading('规则数据'),
                box(resources.map(function (r) {
                    return line(r[1], ruleInfo(r[0]));
                }), line('内置分流清单', digest ? safeVersion(u.saved('ss_basic_version_local', '')) + ' · ' + bundledInfo.items.length + ' 组 · ' + digest + '…' : '随包更新 · 暂无清单')),
                u.form('update',{only:keys}),
                row(btn('撤销修改',function(){keys.forEach(u.revert);u.render();},'ghost',{disabled:!dirty}),
                    btn('保存规则计划',saveSchedule,'primary',{disabled:!S.nativeAction || !dirty})),
                ruleResult ? u.note(ruleResult) : null,
                u.tools(btn(ruleId?'查询规则更新':'立即更新规则',manualRules,'ghost',
                    Object.assign(fieldId('updatelist(2)'),{disabled:ruleBusy || !S.ruleUpdate})),
                    u.link('内置合集', 'library'), taskLink()));
        }

        function submit(spec) {
            if (!S.nativeAction) return u.toast('操作组件未加载，请刷新。');
            return S.nativeAction(spec);
        }
        function restart() {
            if (savedVal('ss_basic_enable', '0') !== '1') return null;
            return btn('立即重启插件', function () {
                submit({action: 'restart', params: {}, title: '重启插件？', label: '确认重启',
                    details: u.note('使用已保存的配置重新启动，连接会短暂中断。', 'warn')});
            });
        }
        function snapshot(keys) {
            return JSON.stringify(keys.map(function (key) { return savedVal(key, ''); }));
        }
        function cronSchedule() {
            var schedule = {}, defaults = C.buildFreshInstallDefaults();
            C.CRON_FIELDS.forEach(function (key) {
                schedule[key] = key === 'ss_basic_custom' ? C.decodeCustomHoursField(u.saved(key, '')) : savedVal(key, defaults[key]);
            });
            var zone = S.routerTimezone || w.timezone || w.time_zone;
            var tz = typeof zone === 'string' && zone.trim() ? zone.trim() : 'unavailable';
            return {input: schedule, validation: C.validateCronSchedule(schedule), next: C.computeNextRun(Date.now(), tz, schedule)};
        }
        function calendarNote(sc) {
            if ((sc.ss_reboot_check === '3' && Number(sc.ss_basic_day) > 28) ||
                (sc.ss_reboot_check === '4' && sc.ss_basic_inter_pre === '3' && Number(sc.ss_basic_inter_day) > 28))
                return u.note('短月没有所选日期时跳过。');
            return null;
        }
        function planText(plan) { return plan.enabled ? plan.humanSchedule : '已关闭'; }
        function editCron() {
            var keys = C.CRON_FIELDS.concat('ss_basic_enable'), base = snapshot(keys), view = cronSchedule();
            var sc = Object.assign({}, view.input);
            var opts = {
                ss_reboot_check: ['频率', C.CRON_MODES], ss_basic_week: ['星期', C.WEEK_OPTIONS],
                ss_basic_inter_pre: ['间隔单位', C.INTER_UNITS], ss_basic_day: ['日期', 1, 31],
                ss_basic_time_hour: ['小时', 0, 23], ss_basic_time_min: ['分钟', 0, 59],
                ss_basic_inter_min: ['间隔分钟数', 1, 59], ss_basic_inter_hour: ['间隔小时数', 1, 23],
                ss_basic_inter_day: ['间隔天数', 1, 31]
            };
            if (sc.ss_basic_week === '0') sc.ss_basic_week = '7';
            function control(key) {
                var spec = opts[key], choices = [], i;
                function change(v) {
                    sc[key] = v;
                    if (key === 'ss_reboot_check' || key === 'ss_basic_inter_pre') draw();
                }
                if (key === 'ss_basic_custom')
                    return u.field('指定小时', u.input(sc[key], change, Object.assign(fieldId(key), {maxlength: 71, placeholder: '0,8,16'})));
                if (Array.isArray(spec[1])) choices = spec[1].map(function (item) { return [item.value, item.label]; });
                else {
                    if (/^0[0-9]$/.test(sc[key])) sc[key] = String(Number(sc[key]));
                    for (i = spec[1]; i <= spec[2]; i++) choices.push([String(i), String(i)]);
                }
                if (!choices.some(function (opt) { return opt[0] === sc[key]; })) choices.unshift([sc[key], '请重新选择', true]);
                return u.field(spec[0], u.select(choices, sc[key], change, fieldId(key)));
            }
            function save() {
                if (snapshot(keys) !== base) return draw('配置已变化，请重新打开。');
                var v = C.validateCronSchedule(sc), params = {};
                if (!v.ok) return draw(v.errors[0].message);
                v.visibleFields.forEach(function (k) {
                    params[k] = k === 'ss_basic_custom' ? C.validateCustomHours(sc[k]).hours.join(',') : sc[k];
                });
                var plan = C.buildCronExpression(params);
                submit({action: 'schedule', params: params, title: '确认定时重启', label: '确认保存',
                    details: stack(box(line('原计划', view.validation.ok ? planText(view.next) : '时间待修正'),
                        line('新计划', planText(plan))), calendarNote(params),
                    plan.enabled && savedVal('ss_basic_enable', '0') !== '1' ? u.note('插件启用后按计划执行。') : null)});
            }
            function draw(error) {
                u.modal('修改定时重启', stack(C.getVisibleCronFields(sc).map(control), error ? u.note(error, 'warn') : null),
                    [u.cancel(), btn('保存计划', save, 'primary')]);
            }
            draw();
        }
        function cron() {
            var view = cronSchedule(), v = view.validation, n = view.next, active = savedVal('ss_basic_enable', '0') === '1';
            return stack(u.top('定时重启', '', btn('修改计划', editCron, 'primary sm')),
                box(line('当前计划', v.ok ? planText(n) : '时间待修正'),
                    line('路由器时区', n.tzKnown ? n.routerTimezone : '未读取路由器时区'),
                    line('预计下次执行', !v.ok ? '待修正' : !n.enabled ? '不执行' : !active ? '等待插件启用' :
                        n.nextRun ? n.nextRun.formatted : '暂时无法计算'),
                    calendarNote(view.input), v.errors.map(function (e) { return u.note(e.message, 'warn'); })),
                u.tools(restart(), taskLink()));
        }

        var coreLabels = {
            ss_basic_mcore: 'SSR 多核心', ss_basic_tfo: 'TCP Fast Open',
            ss_basic_shunt_hot_reload: '分流规则热重载', ss_basic_xray_node_hot_switch: '非分流节点热切换',
            ss_basic_nonetcheck: '跳过网络检测', ss_basic_nochnipcheck: '跳过国内出口检测',
            ss_basic_nofrnipcheck: '跳过代理出口检测', ss_basic_noruncheck: '跳过进程启动检测'
        };
        function coreLimit(k) {
            if (k === 'ss_basic_mcore' && String(w.PKG_TYPE).toLowerCase() === 'lite') return '仅 Full 支持';
            if ((k === 'ss_basic_mcore' || k === 'ss_basic_tfo') && w.PKG_ARCH && !/^hnd(_v8)?$/.test(w.PKG_ARCH)) return '当前平台不支持';
            if (k === 'ss_basic_shunt_hot_reload' && savedVal('ss_basic_mode', '') === '7' &&
                savedVal('ss_basic_shunt_unified', '') === '1') return '统一出口需完整重启';
            return '';
        }
        function editCore() {
            var keys = C.CORE_PREF_FIELDS.concat('ss_basic_mode', 'ss_basic_shunt_unified'), base = snapshot(keys), params = {};
            function control(k) {
                var enabled = savedVal(k, '0') === '1', limit = coreLimit(k);
                if (limit && !enabled) return line(coreLabels[k], limit);
                return u.toggle(coreLabels[k] + (limit ? '（' + limit + '）' : ''), enabled, function (value) {
                    if (value === enabled) delete params[k];
                    else params[k] = value ? '1' : '0';
                }, fieldId(k));
            }
            function save() {
                if (snapshot(keys) !== base) return u.toast('配置已变化，请重新打开。');
                var changes = Object.keys(params);
                if (!changes.length) return u.toast('未修改任何选项。');
                var skip = changes.some(function (key) { return C.STARTUP_SKIP_FIELDS.indexOf(key) >= 0 && params[key] === '1'; });
                submit({action: 'performance', params: params, title: '确认性能与启动设置', label: '仅保存',
                    details: stack(box(changes.map(function (k) { return line(coreLabels[k], params[k] === '1' ? '开启' : '关闭'); })),
                        skip ? u.note('跳过检查可能延迟发现启动异常。', 'warn') : null, u.note('下次启动生效。'))});
            }
            u.modal('修改性能与启动', stack(box(C.PERF_FIELDS.map(control)), heading('启动检查'), box(C.STARTUP_SKIP_FIELDS.map(control))),
                [u.cancel(), btn('保存设置', save, 'primary')]);
        }
        function core() {
            return stack(u.top('性能与启动', '下次启动生效', btn('修改设置', editCore, 'primary sm')),
                box(C.PERF_FIELDS.map(function (k) { return line(coreLabels[k], coreLimit(k) || (savedVal(k, '0') === '1' ? '已开启' : '已关闭')); })),
                heading('启动检查'), box(C.STARTUP_SKIP_FIELDS.map(function (k) {
                    return line(coreLabels[k].slice(2), savedVal(k, '0') === '1' ? '跳过' : '执行');
                })), u.tools(restart(), u.link('检测设置', 'checks'), taskLink()));
        }

        function savedKv() { return Object.assign({}, u.db(), u.fss(), S.savedAclKv ? S.savedAclKv() || {} : {}); }
        function formatLabel(kind) {
            return kind === 'json' ? '新版 JSON 配置' : kind === 'legacy' ? '旧版兼容配置' : '插件安装包';
        }
        function delta(a, b) { return a + ' → ' + b; }
        function enabledText(v) { return v === '1' || v === true ? '开启' : '关闭'; }
        function binding(x) {
            var labels = {empty: '未设', follow: '旧版跟随', fixed: '指定节点', inherit: '继承',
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
                p.summary && p.summary.mode === '7' ? u.note(r.fallbackAfter.binding === 'direct' ?
                    '未命中流量直连，仅限代理的内部请求会被阻止。' : r.fallbackAfter.binding === 'fixed' ?
                    (p.summary.current !== p.summary.fallback ? '旧版插件出口与未命中出口不同，迁移后统一使用未命中出口。' :
                        '迁移后插件请求跟随未命中出口。') : '迁移前需确认未命中出口。') : null,
                p.issues && p.issues.some(function (item) { return item.severity === 'error'; }) ?
                    u.note('存在无效设置或节点引用，请先修复备份。', 'warn') : null,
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
                expected ? u.note('文件摘要与提供的校验值一致。') : null,
                u.note('仅本地预检。设备空间、服务恢复和回滚尚未核实。')), [u.cancel()]);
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
                message, u.tools(read)));
        }
        // Restrict the export to persistent plugin settings. /_api/ss also
        // contains transient forms, runtime values and unrelated SSID keys.
        function archiveKv(ss, fss, acl, kind) {
            var kv = {}, allowed = {}, legacy = {}, ids = [], schema = String(fss.fss_data_schema || '1');
            var version = String(ss.ss_basic_version_local || '');
            function check(ok) { if (!ok) throw new Error('snapshot'); }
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
                ['fss_node_current','fss_node_failover_backup','fss_node_next_id'].forEach(function (k) {
                    if (fss[k]) add(k, fss[k]);
                });
                ids.forEach(function (id) {
                    var k = 'fss_node_' + id;
                    check(/^[1-9][0-9]{0,8}$/.test(id) && !kv[k] && !!fss[k]);
                    var node = JSON.parse(decode(fss[k]));
                    check(String(node._id) === id && node.name && node.type != null &&
                        (node._schema == null || String(node._schema) === '2'));
                    ['server_ip','latency','ping','_schema','_rev','_updated_at','_migrated_from','_created_at'].forEach(function (field) {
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
            function fresh() { return ticket === serial && u.route() === 'backup' && w.document.body.contains(progress); }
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
                    if (sent || ticket !== serial || u.route() !== 'backup') return;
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
                    legacy ? u.note('旧版格式不保留节点身份和订阅关联，跨版本迁移建议用 JSON。') : null,
                    p.allowed === false ? u.note('配置存在兼容性或引用问题，恢复前需核对。', 'warn') : null,
                    u.note('备份未加密，包含节点密钥和订阅地址。请妥善保存。', 'warn')),
                    [u.cancel(), btn('确认下载', download, 'primary')], cancel);
            }
            // The API reads separate DBus groups. Never publish a point that
            // changed across reads, or leave private bytes in a public path.
            readArchive(kind, function (first) {
                if (!fresh()) return;
                var signature = B.sha256Hex(JSON.stringify(first));
                readArchive(kind, function (second) {
                    if (signature !== B.sha256Hex(JSON.stringify(second))) return fail();
                    checked(second);
                }, fail);
            }, fail);
        }
        var pointKey='fss4.checkpoint.request.v1', pointId='', pointBusy=false, pointMessage='', pointInfo=null;
        try {
            var pendingPoint=w.sessionStorage.getItem(pointKey);
            if (/^CK_[a-f0-9]{32}$/.test(pendingPoint)) pointId=pendingPoint;
        } catch (ignore) {}
        function rememberPoint(id) {
            pointId=id;
            try {
                if (id) w.sessionStorage.setItem(pointKey,id);
                else w.sessionStorage.removeItem(pointKey);
            } catch (ignore) {}
        }
        function pointSummary(s) {
            if (!s || !/^[0-9][a-zA-Z0-9.+_-]{0,63}$/.test(s.version) || !/^hnd(_v8)?$/.test(s.arch) ||
                !/^(full|lite)$/.test(s.edition) || [1,2].indexOf(s.schema)<0 || typeof s.legacySplit!=='boolean' ||
                ![s.nodes,s.missing,s.fields].every(function(n){return typeof n==='number' && n>=0 && n<100000 && Math.floor(n)===n;}) ||
                s.nodes>512 || s.missing>s.nodes) return null;
            return stack(line('插件',s.version+' · '+s.arch+' '+s.edition),
                line('配置','存储格式 '+s.schema+' · '+s.nodes+' 个节点 · '+s.fields+' 项设置'),
                s.legacySplit?u.note('旧版插件出口与未命中出口不同。迁移后统一使用未命中出口。'):null,
                s.missing?u.note(s.missing+' 个节点缺少稳定身份，恢复前需核对。','warn'):null);
        }
        function pointError(code) {
            return ({NOT_FOUND:'未找到该恢复点。',PENDING:'尚未收到创建回执，请在 3 分钟后查询。',
                CORRUPT:'恢复点校验失败，已保留原文件。',REPLAN:'预检已过期或配置已变化，请重新检查。',
                STALE_RULES:'配置不完整或已变化，请同步后重试。',PROTECTED:'写入保护中，请先核对原任务。',
                BUSY:'另一项任务正在运行，请稍后重试。',DURABILITY_UNAVAILABLE:'请检查可用空间和文件权限。'})[code] ||
                '无法核验，请检查管理连接。';
        }
        function pointRender() { if (u.route()==='backup') u.render(); }
        function pointRequest(op,data) {
            return Promise.resolve().then(function(){return S.checkpoint(op,data);});
        }
        function checkPoint(id,digest) {
            if (pointBusy || !S.checkpoint || (pointId && id!==pointId)) return;
            pointInfo=null;pointBusy=true;
            pointMessage=digest?'正在创建恢复点…':'正在核验恢复点…';
            pointRender();
            function lost() {
                pointBusy=false;
                if (digest) return checkPoint(id);
                pointMessage=pointId?'结果尚未核实，请查询原任务。':'核验失败，请检查管理连接。';
                pointRender();
            }
            var data=digest?{requestId:id,digest:digest}:{requestId:id};
            return pointRequest(digest?'confirm':'query',data).then(function(r){
                if (r && r.error) {
                    if (digest && r.error==='CONFLICT') return lost();
                    pointBusy=false;
                    if ((digest || r.error==='NOT_FOUND') && pointId===id) rememberPoint('');
                    pointMessage=pointError(r.error);pointRender();return;
                }
                if (!r || r.requestId!==id || r.state!=='verified' || !pointSummary(r.summary) ||
                    typeof r.created!=='number' || r.created<1 || r.created>9999999999 ||
                    [true,false,null].indexOf(r.compatible)<0 || [true,false,null].indexOf(r.matches)<0) return lost();
                pointBusy=false;
                if (pointId===id) rememberPoint('');
                pointMessage=(id==='CK_previous'?'上一恢复点':id==='CK_latest'?'最近恢复点':'本机恢复点')+'已核验';
                pointInfo=r;
                pointRender();
            },lost);
        }
        function createPoint() {
            if (pointBusy || pointId || !S.checkpoint) return;
            if (S.maintenancePending()) return u.toast('请先核对维护任务。');
            if (!w.crypto || !w.crypto.getRandomValues) return u.toast('当前浏览器不能创建安全任务。');
            var bytes=new Uint8Array(16), ticket=++serial, sent=false;
            w.crypto.getRandomValues(bytes);
            var id='CK_'+Array.prototype.map.call(bytes,function(b){return ('0'+b.toString(16)).slice(-2);}).join('');
            var progress=u.note('正在核对已保存配置…');
            function fresh(){return ticket===serial && u.route()==='backup' && w.document.body.contains(progress);}
            function cancel(){serial++;}
            function failed(code){if(fresh())u.modal('无法创建恢复点',u.note(pointError(code),'warn'),[u.cancel()]);}
            u.modal('本机恢复点',progress,[u.cancel()],cancel);
            pointRequest('preview',{requestId:id}).then(function(r){
                if (!fresh()) return;
                if (!r || r.requestId!==id || r.state!=='ready' || r.writes!==0 || !pointSummary(r.summary) ||
                    typeof r.rotates!=='boolean' || !/^[0-9a-f]{64}$/.test(r.digest)) return failed(r && r.error);
                u.modal('创建本机恢复点',stack(box(pointSummary(r.summary)),
                    u.note('仅核验已保存配置，含节点密钥和订阅地址。不会切换出口。','warn'),
                    r.rotates?u.note('仅保留最近两份，最早一份将被替换。','warn'):null),
                    [u.cancel(),btn('确认创建',function(){
                        if (sent || ticket!==serial || pointBusy || pointId || u.route()!=='backup') return;
                        sent=true;u.close();rememberPoint(id);checkPoint(id,r.digest);
                    },'primary')],cancel);
            },function(){failed();});
        }
        function checkpointPanel() {
            var blocked=pointBusy || !S.checkpoint, p=pointInfo;
            return box(stack(
                u.tools(pointId?btn('查询创建结果',function(){checkPoint(pointId);},'primary',{disabled:blocked}):
                    btn('创建恢复点',createPoint,'primary',{disabled:blocked}),
                    btn('核验最近一份',function(){checkPoint('CK_latest');},'ghost',{disabled:blocked || !!pointId}),
                    btn('核验上一份',function(){checkPoint('CK_previous');},'ghost',{disabled:blocked || !!pointId})),
                pointMessage?u.note(pointMessage):null,
                p?stack(line('创建时间',new Date(p.created*1000).toLocaleString()),pointSummary(p.summary),
                    line('与当前配置对比',p.compatible===false?'版本、包型或存储格式不同':
                        p.matches===true?'一致':p.matches===false?'配置已变化':'暂时无法比对')):null));
        }
        function backup() {
            return stack(u.top('备份与恢复', '', taskLink()),
                heading('本机恢复点'), checkpointPanel(),
                box(stack(heading('还原本机设置'),u.tools(
                    btn('还原最近一份',function(){repairPreview('latest');},'ghost',{disabled:!S.restore || S.maintenancePending()}),
                    btn('还原上一份',function(){repairPreview('previous');},'ghost',{disabled:!S.restore || S.maintenancePending()})),
                    repairStatus('backup'))),
                heading('导出已保存配置'), box(stack(u.tools(exportTypes.map(function (item) {
                    var field = 'download_route_file(' + item[2] + ')';
                    return btn(item[1], function () { exportArchive(item[0]); }, item[0] === 'json' ? 'primary' : 'ghost', fieldId(field));
                })), muted('包含节点、订阅、访问控制和插件设置。'))),
                heading('恢复预检'), localFilePanel(),
                muted('外部文件仅支持预检。'));
        }

        u.state.editCron = editCron;
        u.state.editCore = editCore;
        u.page('update', update);
        u.page('backup', backup);
        u.page('cron', cron);
        u.page('core', core);
    });
})();
