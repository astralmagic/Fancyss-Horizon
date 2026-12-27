'use strict';
const stage3 = ['b32-overview','b32-setup','b32-flow','b32-failover','b32-shared','b32-diag','b32-dns','b32-history','b32-update'];

function exerciseStage3(id) {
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
    if (id === 'b32-overview') {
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
