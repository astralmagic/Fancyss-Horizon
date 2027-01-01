'use strict';
const assert=require('node:assert/strict');
const fs=require('node:fs');
const vm=require('node:vm');
const {createMiniWindow}=require('./fss4_dom_harness');
const shell=require('../fancyss/res/fss4-ux');
const D=require('../fancyss/res/fss4-dualstack');
for (const name of ['fields','nodes']) vm.runInNewContext(fs.readFileSync(require.resolve('../fancyss/res/fss4-ux-'+name),'utf8'),{window:{Fss4UX:shell}});
const b64=v=>Buffer.from(JSON.stringify(v)).toString('base64');
const detail=(id,name)=>({_schema:2,_id:id,_identity:'n'+id,type:'0',_b64_mode:'raw',name,
    server:'fixture.invalid',port:'443',password:'hidden-credential',method:'aes-256-gcm'});
const binding=n=>D.sha256Hex(JSON.stringify([n.id,n.uid,n.source,n.identity,n.blob]));
const flush=()=>new Promise(resolve=>setImmediate(resolve));
function open() {
    const {win,doc}=createMiniWindow({hash:'#speed'});
    const calls=[];let counter=0,task=null,interrupt=false,delayed;
    Object.assign(win,{
        Fss4Nav:require('../fancyss/res/fss4-nav'),Fss4Nodes:require('../fancyss/res/fss4-nodes'),
        Fss4NodeEditor:require('../fancyss/res/fss4-node-editor'),Fss4Dualstack:D,
        Fss4Subscribe:require('../fancyss/res/fss4-subscribe'),Fss4Imports:require('../fancyss/res/fss4-imports'),
        db_ss:{ss_basic_mode:'7',ssconf_basic_node:'2',ss_basic_enable:'1'},
        db_fss:{fss_data_schema:'2',fss_node_order:'2,8',fss_node_2:b64(detail('2','Tokyo')),fss_node_8:b64(detail('8','Seoul'))},
        PKG_TYPE:'full',crypto:{getRandomValues(a){return a.fill(++counter);}},requestAnimationFrame(f){f();}
    });
    doc.contains=n=>doc.body.contains(n);
    const root=doc.createElement('div');doc.body.appendChild(root);
    const u=shell.create(win,root);
    u.state.speedRequest=(op,data)=>{
        calls.push({op,data});
        if(op==='start'){
            task={requestId:data.requestId,total:data.nodes.length,completed:0,state:'running',url:data.url,
                results:data.nodes.map((n,index)=>({index,id:n.id,binding:binding(n),ms:null,status:'waiting'}))};
            if(interrupt){interrupt=false;return Promise.reject(new Error('offline'));}
        }
        if (op==='query' && delayed) return delayed;
        if(op==='stop')task={...task,state:'stopped'};
        if(op==='clear')task={...task,total:0,completed:0,state:'cleared',results:[]};
        return Promise.resolve(task || {requestId:'',state:'idle',total:0,completed:0,results:[]});
    };
    u.render();
    function click(label) {
        const b=Array.from(doc.querySelectorAll('button')).find(n=>n.getAttribute('aria-label')===label || n.textContent===label);
        assert(b && !b.disabled,'missing '+label+': '+doc.body.textContent);b.click();
    }
    function choose(label) {
        const c=Array.from(doc.querySelectorAll('input')).find(n=>n.getAttribute('aria-label')==='选择 '+label);
        assert(c && !c.disabled,'missing selection '+label);c.checked=true;
        for(const l of c._listeners)if(l.type==='change')l.fn({target:c});
    }
    return {u,win,doc,calls,click,choose,body:()=>doc.body.textContent,fail(){interrupt=true;},
        delay(next){delayed=next;},getTask(){return task;},
        finish(){task={...task,state:'done',completed:task.total,results:task.results.map(r=>({...r,status:'ok',ms:27}))};}};
}
(async ()=>{
    {
        const x=open();
        x.u.go('speed',{node:'8'});
        assert.equal(x.doc.querySelector('[aria-label="选择 Seoul"]').checked,true);
        assert.ok(!x.doc.querySelector('[aria-label="选择 Tokyo"]').checked);
    }
    const p=open();await flush();
    let schedule;
    p.u.state.nativeAction=spec=>{schedule=spec;};
    p.u.render();
    p.click('定时测速');p.click('取消');
    assert.equal(schedule,undefined);
    p.click('定时测速');
    const interval=p.doc.getElementById('ux-ss_basic_lt_cru_time');
    assert.ok(interval);interval.value='20';
    for(const l of interval._listeners)if(l.type==='change')l.fn({target:interval});
    p.click('保存');
    assert.equal(schedule.action,'speedSchedule');
    assert.equal(schedule.confirm,false);
    assert.deepEqual({...schedule.params},{ss_basic_lt_cru_opts:'1',ss_basic_lt_cru_time:'20'});
    assert.equal(p.win.db_ss.ss_basic_lt_cru_opts,undefined);
    assert.deepEqual(p.calls.map(c=>c.op),['query']);
    p.u.close();
    Object.assign(p.win.db_ss,{ss_basic_lt_cru_opts:'1',ss_basic_lt_cru_time:'60',ss_basic_enable:'0'});
    p.u.render();
    p.click('定时测速');assert.match(p.body(),/测试频率/);p.click('保存');
    assert.deepEqual({...schedule.params},{ss_basic_lt_cru_opts:'0'});
    assert.equal(p.win.db_ss.ss_basic_lt_cru_time,'60');
    const a=open();await flush();assert.deepEqual(a.calls.map(c=>c.op),['query']);
    a.click('测速 Tokyo');a.click('取消');await flush();assert.equal(a.calls.length,1);
    a.choose('Tokyo');a.choose('Seoul');assert.doesNotMatch(a.body(),/默认出口检测/);a.click('批量测速');
    assert.match(a.body(),/Tokyo、Seoul/);assert.doesNotMatch(a.body(),/hidden-credential|fixture\.invalid/);
    a.click('开始测试');await flush();assert.equal(a.calls[1].data.nodes.length,2);
    assert.equal(a.calls[1].data.nodes[0].id,'2');assert.ok(a.calls[1].data.nodes[0].identity);
    assert.doesNotMatch(JSON.stringify(a.calls),/hidden-credential|fixture\.invalid/);
    a.click('停止测试');await flush();assert.match(a.body(),/已停止/);
    a.click('清空结果');a.click('确认清空');await flush();assert.match(a.body(),/已清空/);
    a.fail();a.click('测速 Tokyo');a.click('开始测试');await flush();
    assert.match(a.body(),/查询原任务/);
    const original=a.calls.at(-1).data.requestId;
    a.click('查询任务');await flush();assert.equal(a.calls.at(-1).data.requestId,original);
    a.finish();a.click('查询任务');await flush();assert.match(a.body(),/27 ms/);
    a.win.db_fss.fss_node_2=b64({...detail('2','Tokyo'),_identity:'different'});a.u.render();
    assert.doesNotMatch(a.body(),/27 ms/);
    const b=open();await flush();b.click('测速 Tokyo');b.click('开始测试');await flush();
    const late={...b.getTask(),state:'done',completed:1,results:b.getTask().results.map(r=>({...r,status:'ok',ms:88}))};
    let resume;b.delay(new Promise(resolve=>{resume=resolve;}));
    b.click('查询任务');await flush();b.click('清空结果');b.click('确认清空');await flush();
    resume(late);await flush();assert.match(b.body(),/已清空/);assert.doesNotMatch(b.body(),/88 ms/);
    assert.doesNotMatch(b.body(),/默认出口检测/);assert.equal(b.win.db_ss.ssconf_basic_node,'2');assert.equal(b.u.items().length,0);
    {
        const {win,doc}=createMiniWindow({hash:'#speed'});
        const docs={};
        for(let i=1;i<=9;i++){
            const id=String(i+10);
            docs[id]=detail(id,'Node'+i);
        }
        const fss={fss_data_schema:'2',fss_node_order:Object.keys(docs).join(',')};
        for(const id of Object.keys(docs)) fss['fss_node_'+id]=b64(docs[id]);
        Object.assign(win,{Fss4Nav:require('../fancyss/res/fss4-nav'),Fss4Nodes:require('../fancyss/res/fss4-nodes'),
            Fss4NodeEditor:require('../fancyss/res/fss4-node-editor'),Fss4Dualstack:D,
            Fss4Subscribe:require('../fancyss/res/fss4-subscribe'),Fss4Imports:require('../fancyss/res/fss4-imports'),
            db_ss:{ss_basic_mode:'7',ssconf_basic_node:'11',ss_basic_enable:'1'},db_fss:fss,
            PKG_TYPE:'full',crypto:{getRandomValues(a){return a.fill(3);}},requestAnimationFrame(f){f();}});
        doc.contains=n=>doc.body.contains(n);
        const root=doc.createElement('div');doc.body.appendChild(root);
        const u=shell.create(win,root);
        u.state.speedRequest=()=>Promise.resolve({requestId:'',state:'idle',total:0,completed:0,results:[]});
        u.render();
        await flush();
        const boxes=()=>Array.from(doc.querySelectorAll('input')).filter(n=>(n.getAttribute('aria-label')||'').startsWith('选择 '));
        for(const c of boxes().slice(0,8)){c.checked=true;for(const l of c._listeners)if(l.type==='change')l.fn({target:c});}
        const ninth=boxes()[8];
        ninth.checked=true;for(const l of ninth._listeners)if(l.type==='change')l.fn({target:ninth});
        assert.equal(boxes()[8].checked,false);
        assert.match(doc.body.textContent,/每次最多选 8 个节点/);
    }
    console.log('PASS #294 explicit start, cancellation, stop, clear, original query, UID reuse and 8-node limit');
})().catch(err=>{console.error(err);process.exitCode=1;});
