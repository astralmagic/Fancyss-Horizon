'use strict';
const stage3 = ['b32-overview','b32-setup','b32-flow','b32-failover','b32-shared','b32-diag','b32-dns','b32-history','b32-update','b33-component','b33-probe','b33-logs','b34-install','b34-runtime','b34-control','b34-dig',
    'b35-reboot','b35-traffic','b35-terminal','b35-browser','b35-custom',
    'b36-install','b36-fresh','b36-metrics','b36-dual','b36-alias'];

async function exerciseStage3(id) {
    const ok = (v, label) => { if (!v) throw new Error(id + ' ' + label); };
    const root = document.createElement('section');
    document.body.appendChild(root);
    const nodes = ['A','B','C'].map((uid,i)=>({uid,locator:i+1,compatible:true,valid:true,run:true,shunt:true}));
    const sample = {failover:{schema:2,nodes,system:'A',shunt:true,
        kv:{fss_node_failover_backup:'2',ss_failover_s4_3:'3',ss_failover_enable:'1',ss_failover_c1:'1',
            ss_failover_s1:'3',ss_failover_s4_1:'2',ss_failover_s4_2:'1',ss_failover_s5:'3000'},
        refs:[{owner:'primary',role:'system',family:'4'},{owner:'fix',role:'service',binding:'fixed',family:'4'}]},
        overview:{running:true,savedRevision:6,draft:true,loaded:{system:'current',revision:5,wan6:false,
            services:[{name:'A',ipv4:{tag:'X'},ipv6:{tag:'X'}}]}},
        dns:{online:true,toolReady:true,spaceReady:true,draft:true,loadedRevision:5},
        events:{foreign:[{seq:2,at:3,event:'success',version:5,raw:'hidden.invalid'}],domestic:[]}};
    const before = JSON.stringify([db_ss,db_fss,sample]);
    function page(name) {
        root.replaceChildren();
        Fss4Stage3.render(root,name,sample);
        ok(root.querySelector('[data-stage3="'+name+'"]'),'panel');
        return root.textContent;
    }
    const set = (key,value) => {
        const e = root.querySelector('[data-option="'+key+'"]');
        e.value = value; e.dispatchEvent(new Event(e.tagName==='INPUT'?'input':'change'));
    };
    const click = () => root.querySelector('button').click();
    const flush = () => new Promise(resolve=>setTimeout(resolve,0));
    const button = name=>Array.from(root.querySelectorAll('button')).find(b=>b.textContent===name);
    if (id === 'b36-install') {
        const query=Fss4Transport.queryInstall;
        let count=0;
        window.Fss4Transport={queryInstall:requestId=>query(requestId,{httpPost:async()=>({
            v:1,method:'install.query',kind:'response',data:{requestId,originalEnabled:false,phase:'returned',
            registration:'verified',communication:'pending',service:'disabled',version:'3.6.10',writes:0,
            current:++count===1,nextAction:'reconcile',enableNow:'enabled',xrayNow:'listening',websocketNow:'listening'}})})};
        page('versions-rules'); set('installTask','1024-14'); click(); await flush();
        ok(root.textContent.includes('当前开关与原启停不一致') && root.textContent.includes('Xray 双端口 已监听') &&
            root.textContent.includes('未核实业务路径'),root.textContent);
        page('run-detail'); page('versions-rules'); click(); await flush();
        ok(root.textContent.includes('历史记录') && !root.textContent.includes('已监听') && count===2,'history');
    } else if (id === 'b36-fresh' || id === 'b36-metrics') {
        let calls=0;
        window.Fss4Transport={observe:async()=>({schema:1,kind:'xray-observation',writes:0,
            sampledAt:++calls===1?200:201,listenerOwner:true,order:'matched',rules:4,outbounds:3,
            metrics:calls===1?{uptime:0,rssKiB:8192}:{uptime:-1,rssKiB:8192},
            traffic:{upload:0,download:0,targets:2,shared:calls===1?1:3},
            samples:{source:'serve',at:191,china:'ok',foreign4:'failed',foreign6:'ok'}})};
        page('plan-overview');
        ok(!calls,'no automatic sample');
        button('核对 Xray 进程与路由').click(); await flush();
        const metric=id==='b36-metrics';
        ok(metric ? root.textContent.includes('多条规则共享 1 个') && root.textContent.includes('运行 0 秒 · 驻留内存 8192 KiB') :
            root.textContent.includes('核对时距采样 9 秒') && root.textContent.includes('国外 IPv4 失败'),root.textContent);
        page(metric?'shunt-status':'run-detail');
        ok(calls===1 && !root.textContent.includes('驻留内存 8192'),'no retained observation');
        button('核对 Xray 进程与路由').click(); await flush();
        ok(metric ? root.textContent.includes('核心资源未知') && !root.textContent.includes('多条规则共享') :
            root.textContent.includes('系统检测未知') && !root.textContent.includes('国外 IPv4 失败'),root.textContent);
    } else if (id === 'b36-dual') {
        const R=Fss4Routes, epoch=R.makeEpoch();
        const snapshot={epoch,loadedEvidence:{...epoch,verified:true,readback:true},snapshotId:'R12',schema:2,nodes:[{locator:1,uid:'N:1',identity:'n1',source:'N',type:4,state:'ready'}],
            refs:['system','fallback'].map(role=>({owner:role==='system'?'sys':'def',role,family:'both',binding:'fixed',
                uid:'N:1',locator:1,active:true,front:'inherit',frontUid:null})),
            rules:[],kv:{ss_basic_mode:'7'},acl:{mainMode:7,rows:[]},capabilities:{udp:true,ext:true,mangle:true}};
        const table=R.computeRoutesCompileDetailed(R.makeCompileData({view:'loaded'}),snapshot).table;
        let calls=0;
        sample.diagnostic={devices:[{...R.makeDevice(),label:'test'}],epoch,table,probe:()=>{calls++;}};
        page('diag-path'); set('target','sample.invalid'); button('对照 IPv4 和 IPv6 路径').click();
        ok(!calls && root.textContent.includes('IPv4 · 加载版') && root.textContent.includes('IPv6 · 加载版') &&
            root.textContent.includes('终端 未知'),root.textContent);
        set('port','8443'); ok(!root.textContent.includes('IPv4 · 加载版'),'invalidate port');
        page('check-settings'); page('diag-path');
        ok(!calls && !root.textContent.includes('IPv6 · 加载版'),'no replay on reentry');
        delete sample.diagnostic;
    } else if (id === 'b36-alias') {
        const pending=[];
        window.Fss4Transport={observe:(method,[group,type])=>new Promise(resolve=>{
            pending.push(aliases=>resolve({schema:1,kind:'dns-sample',group,type,writes:0,loadedRevision:3,plan:'1',
                result:'ok',count:1,sampledAt:88,elapsedMs:4,upstream:null,aliases}));
        })};
        page('dns-test');
        const run=button('查询本组单个样本');
        run.click(); await flush(); set('type','AAAA'); run.click(); await flush();
        ok(pending.length===2,'new request after changing family');
        pending[0](1); await flush();
        ok(run.disabled && !root.textContent.includes('CNAME 1 跳'),'old response cannot release new flight');
        pending[1](2); await flush();
        ok(!run.disabled && root.textContent.includes('AAAA · 通过') && root.textContent.includes('CNAME 2 跳'),root.textContent);
        page('history-logs'); page('dns-test');
        ok(!root.textContent.includes('CNAME 2 跳') && pending.length===2,'no automatic replay');
    } else if (id === 'b35-reboot') {
        let calls=0;
        window.Fss4Transport={queryInstall:async requestId=>({requestId,version:'4.0',phase:'prepared',
            bootRelation:++calls===1?'changed':'unknown',interrupted:calls===1,current:true,registration:'pending'})};
        page('versions-rules'); set('installTask','801-77'); click(); await flush();
        ok(root.textContent.includes('已跨重启') && root.textContent.includes('勿重复安装'),'interrupted');
        page('history-logs'); page('versions-rules');
        ok(calls===1 && !root.textContent.includes('已跨重启'),'no automatic replay');
        click(); await flush();
        ok(root.textContent.includes('启动关系未知') && !root.textContent.includes('安装阶段中断'),'legacy receipt');
    } else if (id === 'b35-traffic') {
        let n=0;
        window.Fss4Transport={observe:async()=>({schema:1,kind:'xray-observation',writes:0,listenerOwner:true,
            order:++n===1?'matched':'different',rules:3,outbounds:2,sampledAt:20,traffic:{targets:1,upload:0,download:200},
            samples:{source:'daemon',at:n===1?19:8,china:'ok',foreign4:'failed',foreign6:'unknown'}})};
        page('shunt-status'); button('核对 Xray 进程与路由').click(); await flush();
        ok(root.textContent.includes('上传 0 B · 下载 200 B') && root.textContent.includes('国外 IPv4 失败') &&
            root.textContent.includes('国外 IPv6 未知'),'separate samples');
        page('run-detail'); button('核对 Xray 进程与路由').click(); await flush();
        ok(root.textContent.includes('代理流量未知') && root.textContent.includes('系统检测未知'),'discard stale');
    } else if (id === 'b35-terminal') {
        page('diag-path'); set('target','demo.invalid');
        const file=root.querySelector('input[type=file]');
        let reads=0;
        Object.defineProperty(file,'files',{value:[{size:320,text:async()=>{
            reads++;
            return JSON.stringify({log:{entries:[{request:{url:'https://demo.invalid/secret'},
                response:{status:403,httpVersion:'h2'},timings:{send:0,wait:5,receive:1},
                startedDateTime:new Date(Date.now()-1000).toISOString(),time:6,serverIPAddress:'192.0.2.17'}]}});
        }}]});
        ok(!reads,'explicit read');
        button('在本页核对 HAR').click(); await flush();
        ok(reads===1 && root.textContent.includes('最近 HTTP 403') && !/secret|192\.0\.2\.17/.test(root.textContent),'redacted tuple');
        set('family','6');
        ok(!root.textContent.includes('最近 HTTP 403'),'invalidate target');
        page('history-logs'); page('diag-path');
        ok(root.querySelector('input[type=file]').files.length===0,'no retained file');
    } else if (id === 'b35-browser') {
        let active,complete;
        window.fetch=(url,opts)=>{
            ok(url==='https://www.google.com/generate_204' && opts.credentials==='omit','fixed control');
            active=opts.signal;
            return new Promise(resolve=>{complete=resolve;});
        };
        page('diag-path'); ok(!active,'no implicit network');
        button('从当前浏览器对照').click();
        page('plan-overview'); ok(active.aborted,'abort');
        complete({status:204}); await flush();
        page('diag-path'); button('从当前浏览器对照').click();
        complete({status:204}); await flush();
        ok(root.textContent.includes('当前浏览器收到 HTTP 204') && root.textContent.includes('未核实所选设备或出口'),'no attribution');
    } else if (id === 'b35-custom') {
        let close=0,calls=0,complete;
        window.Fss4Transport={createRouterTransport:()=>({close(){close++;},sampleDns:(name,type)=>{
            calls++;
            ok(name==='sample.invalid','local input');
            return new Promise(resolve=>{complete=()=>resolve({schema:1,kind:'dns-sample',writes:0,loadedRevision:11,
                group:'custom',plan:'2',type,count:1,result:'ok',elapsedMs:6,sampledAt:19,upstream:'cache'});});
        }})};
        page('dns-test'); set('group','custom'); set('host','sample.invalid');
        ok(!calls,'no preflight traffic');
        const run=button('查询自定义域名');
        run.click(); await flush(); set('type','AAAA'); complete(); await flush();
        ok(close===1 && !root.textContent.includes('本机缓存命中'),'discard old family');
        run.click(); await flush(); complete(); await flush();
        ok(close===2 && root.textContent.includes('AAAA · 通过') && root.textContent.includes('本机缓存命中'),'current answer');
        page('history-logs'); page('dns-test');
        ok(!root.textContent.includes('本机缓存命中') && calls===2,'no replay');
    } else if (id === 'b34-install') {
        let calls=0,finish;
        window.Fss4Transport={queryInstall:task=>{
            calls++;
            return new Promise(resolve=>{ finish=()=>resolve({requestId:task,version:task,phase:'returned',
                registration:'verified',service:'disabled',communication:'pending',current:false}); });
        }};
        page('versions-rules');
        ok(!calls,'no automatic lookup');
        set('installTask','100-1'); click(); click(); await flush();
        ok(calls===1,'single query');
        set('installTask','100-2'); finish(); await flush();
        ok(!root.textContent.includes('100-1'),'stale task');
        page('history-logs'); page('versions-rules'); click(); await flush(); finish(); await flush();
        ok(root.textContent.includes('版本 100-2') && root.textContent.includes('历史记录') &&
            !root.textContent.includes('当前文件'),'historical receipt');
    } else if (id === 'b34-runtime') {
        let calls=0;
        window.Fss4Transport={observe:async(method,args)=>{
            ok(method==='runtime-read' && !args.length,'fixed observation');
            calls++;
            return {schema:1,writes:0,kind:'xray-observation',sampledAt:12,listenerOwner:true,order:'different',rules:9,outbounds:3};
        }};
        page('run-detail');
        ok(!calls,'no automatic checks');
        button('核对 Xray 进程与路由').click(); await flush();
        ok(calls===1 && root.textContent.includes('顺序 不一致') && root.textContent.includes('去重出站 3') &&
            root.textContent.includes('未验证匹配条件和终端访问'),'limited comparison');
        ok(!page('shunt-status').includes('顺序 不一致'),'no implicit reuse');
    } else if (id === 'b34-control') {
        let calls=0,finish;
        window.Fss4Transport={observe:(method,args)=>{
            ok(method==='router-control' && !args.length,'no device or target in request');
            calls++;
            return new Promise(resolve=>{ finish=()=>resolve({schema:1,writes:0,kind:'router-socks-control',target:'google204',
                result:'ok',sampledAt:12,elapsedMs:32,samePath:false}); });
        }};
        page('diag-path'); set('target','example.invalid');
        button('发起路由器对照请求').click(); await flush();
        page('plan-overview'); finish(); await flush();
        ok(!root.textContent.includes('32 ms'),'late reply');
        page('diag-path'); button('发起路由器对照请求').click(); await flush(); finish(); await flush();
        ok(calls===2 && root.textContent.includes('路由器对照 通过') && root.textContent.includes('不能验证所选设备路径') &&
            !root.textContent.includes('主动请求 通过'),'control separated');
    } else if (id === 'b34-dig') {
        let calls=0,finish;
        window.Fss4Transport={observe:(method,[group,type])=>{
            ok(method==='dig-sample' && group==='cdn','preset only'); calls++;
            return new Promise(resolve=>{ finish=()=>resolve({schema:1,writes:0,kind:'dns-sample',group,type,
                plan:'1',loadedRevision:8,upstream:null,result:'empty',count:0,sampledAt:12,elapsedMs:4}); });
        }};
        page('dns-test');
        const run=button('查询本组单个样本');
        run.click(); await flush(); set('type','AAAA'); finish(); await flush();
        ok(!root.textContent.includes('加载版 8'),'late answer');
        run.click(); await flush(); finish(); await flush();
        ok(root.textContent.includes('AAAA · 无记录') && root.textContent.includes('加载版 8') &&
            root.textContent.includes('上游未知'),'family and receipt');
        set('group','custom'); set('host','example.invalid'); run.click(); await flush();
        ok(run.hidden && calls===2 && !root.textContent.includes('加载版 8'),'no arbitrary requests');
        page('history-logs'); page('dns-test');
        ok(root.querySelector('[data-option=type]').value==='AAAA','family retained');
    } else if (id === 'b33-component') {
        let calls=0;
        const epoch=Fss4Routes.makeEpoch();
        const runtimeEvidence={...epoch,schema:1,kind:'fss4-real-dns-runtime',source:'real_dns_executor',
            dnsPlan:'2',udp:'verified',tcp:'verified',query:'verified',verified:true,
            tcpVerified:true,udpVerified:true,queryVerified:true,lastRequestId:'R12'};
        window.Fss4Transport={probeRouterTransport:async()=>{
            calls++;
            return {...epoch,epoch,ok:true,realWriteScope:'dns.plan',writes:0,runtimeEvidence,
                guardState:'unchanged',externalDrift:false,serviceEnabled:true,loadedDns:'2'};
        }};
        page('run-detail');
        ok(!calls,'no read on entry');
        button('核对 DNS 加载回执').click(); await flush();
        ok(calls===1 && root.textContent.includes('12 / 12') && root.textContent.includes('6 / 5'),'isolated readback');
        runtimeEvidence.runEpoch++;
        button('核对 DNS 加载回执').click(); await flush();
        ok(root.textContent.includes('缺少同代回执') && !root.textContent.includes('12 / 12'),'discard stale');
    } else if (id === 'b33-probe') {
        const R=Fss4Routes, epoch=R.makeEpoch();
        const snapshot={epoch,loadedEvidence:{...epoch,verified:true,readback:true},snapshotId:'R12',schema:2,nodes:[{locator:1,uid:'N:1',identity:'n1',source:'N',type:4,state:'ready'}],
            refs:['system','fallback'].map(role=>({owner:role==='system'?'sys':'def',role,family:'both',binding:'fixed',
                uid:'N:1',locator:1,active:true,front:'inherit',frontUid:null})),
            rules:[],kv:{ss_basic_mode:'7'},acl:{mainMode:7,rows:[]},capabilities:{udp:true,ext:true,mangle:true}};
        const table=R.computeRoutesCompileDetailed(R.makeCompileData({view:'loaded'}),snapshot).table;
        let calls=0,abort=0;
        sample.diagnostic={devices:[{...R.makeDevice(),label:'test'}],epoch,table,probe:task=>{
            calls++;
            if (calls===1) return {promise:new Promise(()=>{}),abort:()=>abort++};
            return {kind:'request',id:task.id,query:task.query,route:Fss4Diagnostics.trace(task.query,table),
                at:Date.now(),samePath:true,result:'ok'};
        }};
        page('diag-path'); set('target','sample.invalid'); click();
        ok(!calls && root.textContent.includes('预测 · 版本'),root.textContent);
        button('检测所选路径').click(); button('检测所选路径').click();
        ok(calls===1,'single flight ' + calls + root.textContent);
        page('dns-test'); ok(abort===1,'leave abort');
        page('diag-path'); button('检测所选路径').click(); await flush();
        ok(root.textContent.includes('主动请求 通过') && root.textContent.includes('终端仍需独立验证'),'same path');
        delete sample.diagnostic;
    } else if (id === 'b33-logs') {
        let calls=0;
        window.fetch=async url=>{
            calls++;
            ok(url==='/_temp/dns_cdn.txt','fixed source');
            return {status:200,text:async()=>'1 192.0.2.3 mainland_ip! private.invalid'};
        };
        page('history-logs'); set('log','resolver');
        ok(!calls,'manual refresh');
        button('读取当前来源的历史').click(); await flush();
        ok(calls===1 && root.textContent.includes('版本 未知') && root.textContent.includes('成功'),'legacy event');
        ok(!/private|192\.0/.test(root.textContent),'redaction');
        set('resolverGroup','chnlist');
        ok(!root.textContent.includes('版本 未知'),'separate group');
    } else if (id === 'b32-overview') {
        ok(page('plan-overview').includes('current') && root.textContent.includes('6 / 5'),'revision');
        ok(page('run-detail').includes('业务 IPv6未知'),'WAN6');
    } else if (id === 'b32-setup') {
        ok(page('first-setup').includes('分别确认'),'explicit exits');
        root.replaceChildren();
        Fss4Stage3.render(root,'first-setup');
        ok(root.textContent.includes('可用节点6'),root.textContent);
        sample.failover.nodes=[];
        ok(page('first-setup').includes('请先添加'),'empty');
        const previous=window.Fss4ImportsPage;
        try {
            const center=Fss4Imports.createImportsCenter({kv:{ss_basic_enable:'0'},schema:2,edition:window.PKG_TYPE});
            window.Fss4ImportsPage={getCenter:()=>center};
            sample.failover.kv.ss_basic_enable='0';
            const content='vless://'+[8,4,4,4,12].map(n=>'a'.repeat(n)).join('-')+'@fixture.invalid:443?security=tls&type=tcp#test';
            center.ingestFile({name:'first.txt',content,size:content.length});
            const v=center.getViewModel().file;
            ok(page('first-setup').includes('请先添加'),'parsing does not save');
            ok(center.confirmImport({source:'file',planId:v.pendingPlanId,inputGeneration:v.inputGeneration,inputDigest:v.inputDigest}).ok,'save');
            ok(page('first-setup').includes('仅保存，未启用') && root.textContent.includes('可用节点1') &&
                !root.textContent.includes('fixture.invalid'),root.textContent);
            sample.failover.kv.ss_basic_enable='1';
            ok(!page('first-setup').includes('仅保存，未启用'),'stale disabled state');
        } finally {
            window.Fss4ImportsPage=previous;
            delete sample.failover.kv.ss_basic_enable;
        }
        sample.failover.nodes=nodes;
    } else if (id === 'b32-flow') {
        ok(page('shunt-status').includes('去重目标1'),'tag');
        sample.overview.running=false;
        ok(!page('plan-overview').includes('current'),'stopped');
        sample.overview.running=true;
    } else if (id === 'b32-failover') {
        page('failover');
        set('backup','C'); click();
        ok(root.textContent.includes('仅预演，未保存 · C') && root.textContent.includes('fix.4'),'binding');
        page('diag-path'); page('failover'); click();
        ok(root.textContent.includes('仅预演，未保存 · C'),'draft retained');
    } else if (id === 'b32-shared') {
        for (const name of ['diag-path','check-settings','failover']) {
            ok(page(name).includes('3000') && root.textContent.includes('备用身份B'),'same policy');
        }
    } else if (id === 'b32-diag') {
        page('diag-path'); set('target','sample.invalid'); set('family','6'); click();
        ok(root.textContent.includes('已保存配置预测') && root.textContent.includes('终端 未知'),root.textContent);
        page('dns-test'); page('diag-path');
        ok(root.querySelector('[data-option=target]').value==='sample.invalid','target');
        ok(root.querySelector('[data-option=family]').value==='6','family');
    } else if (id === 'b32-dns') {
        page('dns-test'); set('group','custom'); click();
        ok(root.textContent.includes('INVALID_TARGET'),'empty domain');
        set('host','demo.invalid'); set('type','AAAA'); click();
        ok(root.textContent.includes('不含未应用修改 · AAAA'),'draft isolation');
    } else if (id === 'b32-history') {
        page('history-logs'); set('log','foreign'); click();
        ok(root.textContent.includes('已暂停') && !root.textContent.includes('hidden.invalid'),'frozen');
        set('log','domestic'); ok(root.textContent.includes('无记录'),'domestic');
        page('failover'); page('history-logs'); set('log','foreign');
        ok(root.textContent.includes('已暂停'),'per-source pause');
    } else {
        const c=Fss4Maintenance.createMaintenanceCenter({updateEvidence:{requestId:'U-99'}});
        ok(c.getViewModel('update').updateProgress.next==='query','query only');
        page('history-logs');
        ok(c.getViewModel('update').updateProgress.requestId==='U-99','same task');
    }
    ok(JSON.stringify([db_ss,db_fss,sample])===before && !window.writeCount,'no writes');
}
module.exports = {stage3,exerciseStage3};
