'use strict';
const assert=require('node:assert/strict');
const vm=require('node:vm'),fs=require('node:fs'),crypto=require('node:crypto');
const {createMiniWindow}=require('./fss4_dom_harness');
const UX=require('../fancyss/res/fss4-ux');
for(const part of ['fields','maintenance']) vm.runInNewContext(
    fs.readFileSync(require.resolve('../fancyss/res/fss4-ux-'+part+'.js'),'utf8'),{window:{Fss4UX:UX}});
const tick=()=>new Promise(done=>setImmediate(done));
const digest='a'.repeat(64);
function fixture(route,handler,store=new Map()) {
    const {doc,win}=createMiniWindow({hash:'#'+route});
    Object.assign(win,{Fss4BackupUi:require('../fancyss/res/fss4-backup-ui'),
        Fss4CronCore:require('../fancyss/res/fss4-cron-core'),Fss4Maintenance:require('../fancyss/res/fss4-maintenance'),
        Fss4Nav:require('../fancyss/res/fss4-nav'),crypto:crypto.webcrypto,
        sessionStorage:{getItem:k=>store.get(k),setItem:(k,v)=>store.set(k,v),removeItem:k=>store.delete(k)},
        db_ss:{ss_basic_enable:'0',ss_basic_version_local:'4.0.0-dev.41'},db_fss:{fss_data_schema:'2'},
        scrollTo(){},requestAnimationFrame(fn){fn();}});
    const root=doc.createElement('div'),calls=[];
    doc.body.appendChild(root);
    const u=UX.create(win,root);
    let readback=0;
    for(const method of ['restore','coreUpdate']) u.state[method]=async(op,data)=>{
        calls.push({method,op,data:{...data}});
        return handler(method,op,data);
    };
    u.state.maintenanceReadback=()=>{readback++;};
    u.render();
    const button=label=>doc.body.getElementsByTagName('button').find(b=>b.textContent===label);
    return {u,win,doc,store,button,calls,readback:()=>readback,text:()=>doc.body.textContent,
        click(label){const b=button(label);assert.ok(b,label+' unavailable');assert.ok(!b.disabled);b.click();}};
}
const preview=(id,slot)=>({requestId:id,digest,state:'ready',writes:0,summary:slot?
    {slot,changed:3,fields:20,nodes:4,created:1798615902,counts:{preferences:1,performance:0,checks:0,devices:2,lists:0}}:
    {version:'26.11.9',current:'26.9.1',arch:'hnd_v8',bytes:123456}});
async function beta() {
    const check='检查独立 Beta';
    function build(n) {
        const tag_name='beta-4.0.0-dev.'+n+'-hnd-full-m4';
        return {tag_name,draft:false,prerelease:true,assets:['upgrade-hnd-full.sh','fancyss_hnd_full.tar.gz','README.md'].map(name=>({
            name,state:'uploaded',digest:'sha256:'+digest,size:1000,
            browser_download_url:'https://github.com/astralmagic/Fancyss-Horizon/releases/download/'+tag_name+'/'+name}))};
    }
    const invalid=build(44),foreign=build(44);
    invalid.assets[0].digest='sha256:bad';
    foreign.assets[1].browser_download_url='https://example.invalid/package';
    for(const [rows,match] of [
        [[build(41),{...build(50),draft:true},{...build(51),prerelease:false},
            {...build(52),tag_name:'beta-4.0.0-dev.52-hnd-lite-m4'}],/未发现更新/],
        [[build(42),build(41)],/4\.0\.0-dev\.42/],
        [[invalid,build(42)],/无法核验/],[[foreign],/无法核验/],[[build(44),build(44)],/无法核验/],
        [[],/无法核验/],[null,/无法核验/]]) {
        const t=fixture('update'), requests=[];
        Object.assign(t.win,{PKG_ARCH:'hnd',PKG_TYPE:'full',AbortController,
            fetch:async(url,options)=>{requests.push({url,options});return {ok:true,json:()=>rows};}});
        t.click(check);await tick();
        assert.equal(requests.length,1);
        assert.equal(requests[0].url,'https://api.github.com/repos/astralmagic/Fancyss-Horizon/releases?per_page=100');
        assert.equal(requests[0].options.credentials,'omit');
        assert.equal(requests[0].options.referrerPolicy,'no-referrer');
        assert.equal(requests[0].options.redirect,'error');
        assert.match(t.text(),match);
        assert.equal(t.calls.length,0);
        if(rows && rows[0]?.tag_name===build(42).tag_name) {
            assert.match(t.text(),/sha256sum -c - &&\n\/bin\/sh \.\/upgrade-hnd-full\.sh check/);
            assert.doesNotMatch(t.text(),/\.sh install/);
        } else assert.doesNotMatch(t.text(),/sha256sum/);
    }
    const t=fixture('update');
    let resolve,signal;
    Object.assign(t.win,{PKG_ARCH:'hnd_v8',PKG_TYPE:'full',AbortController,fetch:(url,o)=>{
        signal=o.signal;return new Promise(ok=>{resolve=ok;});
    }});
    t.click(check);await tick();assert.equal(signal,undefined);
    t.win.PKG_ARCH='hnd';t.click(check);await tick();t.click('取消');
    assert.ok(signal.aborted);
    resolve({ok:true,json:()=>[build(42)]});await tick();
    assert.doesNotMatch(t.text(),/sha256sum|无法核验/);
}
async function run() {
    await beta();
    const core='更新 Xray 或修复';
    for(const [error,label] of [['JOURNAL_SPACE','无法记录维护任务'],['DOWNLOAD_SPACE','临时目录空间不足'],['CORE_SPACE','核心所在分区空间不足'],
        ['CORE_UNTRUSTED','无法确认核心路径或权限']]) {
        const t=fixture('update',async()=>({error}));
        t.click(core);await tick();
        assert.ok(t.text().includes(label));
        assert.ok(!t.button('确认替换核心'));
        assert.ok(!t.button('确认修复核心'));
        assert.deepEqual(t.calls.map(c=>c.op),['preview']);
    }
    for(const [repair,label] of [['missing','核心文件缺失'],['dangling','原链接指向的核心缺失']]) {
        const t=fixture('update',async(m,op,d)=>{
            const plan=preview(d.requestId);
            Object.assign(plan.summary,{current:'',repair});
            if (op==='confirm') throw new Error('no reply');
            return op==='query'?{requestId:d.requestId,state:'updated',summary:plan.summary}:plan;
        });
        t.click(core);await tick();
        assert.ok(t.text().includes(label));
        assert.doesNotMatch(t.text(),/保留旧核心/);
        assert.ok(!t.button('确认替换核心'));
        t.click('取消');assert.equal(t.calls.length,1);
        t.click(core);await tick();t.click('确认修复核心');await tick();
        assert.deepEqual(t.calls.map(c=>c.op),['preview','preview','confirm','query']);
        const id=t.calls[1].data.requestId;
        assert.deepEqual(t.calls[1].data,{requestId:id});
        assert.deepEqual(t.calls[2].data,{requestId:id,digest});
        assert.deepEqual(t.calls[3].data,{requestId:id});
        assert.match(t.text(),/已修复并核验 Xray，尚未启动/);
        assert.equal(t.readback(),1);
    }
    for(const patch of [{current:''},{repair:'other',current:''},{repair:'missing'},{repair:'dangling',current:null}]) {
        const t=fixture('update',async(m,op,d)=>{
            const plan=preview(d.requestId);
            Object.assign(plan.summary,patch);return plan;
        });
        t.click(core);await tick();
        assert.ok(!t.button('确认修复核心') && !t.button('确认替换核心'));
        assert.deepEqual(t.calls.map(c=>c.op),['preview']);
    }
    for(const [route,method,button,ok,slot] of [
        ['update','coreUpdate',core,'确认替换核心',null],
        ['backup','restore','还原最近一份','确认还原设置','latest'],
        ['backup','restore','还原上一份','确认还原设置','previous']]) {
        const t=fixture(route,async(m,op,d)=>{
            if (op==='preview') return preview(d.requestId,slot);
            if (op==='confirm') throw new Error('no reply');
            if (op==='query') return {requestId:d.requestId,state:'protected'};
            return {requestId:d.requestId,state:'restored'};
        });
        t.u.set('draft','x',{page:'rules',base:'old'});
        t.click(button);await tick();
        assert.equal(t.calls.length,0);
        t.u.revert('draft');
        t.click(button);await tick();
        t.click('取消');assert.equal(t.calls.length,1);
        t.click(button);await tick();
        const send=t.button(ok);assert.ok(send);
        send.click();send.click();await tick();
        assert.deepEqual(t.calls.map(c=>c.op),['preview','preview','confirm','query']);
        const id=t.calls[1].data.requestId;
        assert.match(id,slot?/^RS_[a-f0-9]{32}$/:/^XR_[a-f0-9]{32}$/);
        assert.ok(t.calls.every(c=>c.method===method));
        assert.deepEqual(t.calls[1].data,slot?{requestId:id,slot}:{requestId:id});
        assert.deepEqual(t.calls[2].data,{requestId:id,digest});
        assert.deepEqual(t.calls[3].data,{requestId:id});
        assert.deepEqual([...t.store.values()].filter(x=>String(x).includes(id)),[id]);
        assert.equal(t.readback(),0);
        t.click('回退本次变更');t.click('取消');assert.equal(t.calls.length,4);
        t.click('回退本次变更');t.click('确认回退');await tick();
        assert.deepEqual(t.calls.at(-1),{method,op:'recover',data:{requestId:id}});
        assert.equal(t.readback(),1);
        assert.ok(!t.u.state.maintenancePending());
        assert.match(t.text(),/已回退/);
    }
    let release;
    const stale=fixture('update',async(m,op,d)=>new Promise(resolve=>{release=()=>resolve(preview(d.requestId));}));
    stale.click(core);await tick();stale.click('取消');release();await tick();
    assert.ok(!stale.button('确认替换核心'));
    const bad=fixture('backup',async(m,op,d)=>preview(d.requestId,'previous'));
    bad.click('还原最近一份');await tick();assert.ok(!bad.button('确认还原设置'));
    const current=fixture('update',async(m,op,d)=>({requestId:d.requestId,state:'current',writes:0}));
    current.click(core);await tick();
    assert.match(current.text(),/相同或更高/);
    const interrupted=fixture('update',async(m,op,d)=>{
        if (op==='preview') return preview(d.requestId);
        throw new Error('offline');
    });
    interrupted.click(core);await tick();interrupted.click('确认替换核心');await tick();
    const resume=fixture('update',async(m,op,d)=>({requestId:d.requestId,state:'updated'}),interrupted.store);
    resume.click('查询维护任务');await tick();
    assert.deepEqual(resume.calls.map(c=>c.op),['query']);
    assert.equal(resume.readback(),1);
    assert.match(resume.text(),/尚未启动/);
    console.log('PASS native core update and local restore confirmations, guarded recovery and query-only reconnect');
}
run().catch(e=>{console.error(e);process.exitCode=1;});
