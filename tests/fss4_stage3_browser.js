'use strict';
const stage3 = ['b32-overview','b32-setup','b32-flow','b32-failover','b32-shared','b32-diag','b32-dns','b32-history','b32-update','b33-component','b33-probe','b33-logs'];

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
    if (id === 'b33-component') {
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
        const snapshot={epoch,snapshotId:'R12',schema:2,nodes:[{locator:1,uid:'N:1',identity:'n1',source:'N',type:4,state:'ready'}],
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
