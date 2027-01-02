// The real transport, bridge and websocket operate on the repository's isolated fake router.
'use strict';
const assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm');
const {makeRouterEnv}=require('./fss4_transport');
const {createMiniWindow}=require('./fss4_dom_harness');
const UX=require('../fancyss/res/fss4-ux');
for(const name of ['tasks','fields','tools','network']){
    vm.runInNewContext(fs.readFileSync(require.resolve('../fancyss/res/fss4-ux-'+name),'utf8'),{window:{Fss4UX:UX}});
}
async function readStatus(env) {
    const transport=require('../fancyss/res/fss4-transport'),overview=require('../fancyss/res/fss4-overview');
    env.env.FSS4_TEST_ROOT=env.dir;
    const files=fs.readdirSync(env.txn+'/sessions').sort();
    const before=env.dbusSets(), reloads=env.reloads();
    const raw=await transport.observe('runtime-read',[],{httpPost:env.httpPost});
    assert.ok(raw && raw.writes===0);
    assert.deepEqual(fs.readdirSync(env.txn+'/sessions').sort(),files);
    assert.deepEqual(env.dbusSets(),before);assert.deepEqual(env.reloads(),reloads);
    const view=overview.runtimeReadback(raw);
    assert.ok(view);
    if (raw.dnsReceipt) assert.deepEqual(Object.keys(raw.dnsReceipt).sort(),
        ['loadedPlan','loadedRevision','savedPlan','savedRevision']);
    return view.dnsReceipt;
}
async function until(check){
    const start=Date.now();
    while(!check()){
        if (Date.now()-start>12000) throw new Error('Timed out waiting for '+String(check));
        await new Promise(resolve=>setImmediate(resolve));
    }
}
function fixture(name,enabled,settings={}) {
    const env=makeRouterEnv(name,settings);
    let drop=settings.dropQueryOnce;
    const {win,doc}=createMiniWindow({hash:'#dns'});
    const storage=new Map();
    Object.assign(win,{
        db_ss:{ss_basic_mode:'7',ss_basic_dns_plan:'1',ss_basic_chng:'3',ss_basic_smrt:'1',ss_basic_enable:'1'},
        db_fss:{fss_data_schema:'2'},
        Fss4Nav:require('../fancyss/res/fss4-nav'),
        Fss4Transport:require('../fancyss/res/fss4-transport'),
        Fss4Drafts:require('../fancyss/res/fss4-drafts'),
        Fss4DnsConfig:require('../fancyss/res/fss4-dns-config'),
        FSS4_REAL_DNS_TRANSPORT_ENABLED:enabled,
        FSS4_UX_FLOW_POLL_OPTS:{pollIntervalMs:25,maxPolls:40,maxDurationMs:8000},
        FSS4_REAL_DNS_TRANSPORT_OPTS:{httpPost(url,body){
            if (drop && body.params[0]==='query'){
                drop=false;
                throw new Error('Fixture lost the fallback query');
            }
            return env.httpPost(url,body);
        },wsFactory:env.wsFactory},
        requestAnimationFrame(fn){fn();},scrollTo(){},crypto:require('node:crypto').webcrypto,
        sessionStorage:{getItem:k=>storage.get(k),setItem:(k,v)=>storage.set(k,v),removeItem:k=>storage.delete(k)}
    });
    doc.contains=n=>doc.body.contains(n);
    const mount=doc.createElement('div');doc.body.appendChild(mount);
    const u=UX.create(win,mount);
    function button(text){return doc.querySelectorAll('button').find(n=>n.textContent===text);}
    function click(text){const c=button(text);assert(c && !c.disabled,'missing '+text+' in '+doc.body.textContent.slice(-400));c.click();}
    function pickPlan(value){
        const b=doc.querySelector('[data-ux-plan="'+value+'"]');
        assert(b,'plan button for '+value);
        b.click();
    }
    function savePage(){
        const bar=doc.querySelector('[data-ux-savebar]');
        assert(bar,'page save bar exists');
        const b=Array.from(bar.querySelectorAll('button')).find(x=>!x.disabled&&/保存并生效|保存$/.test(x.textContent));
        assert(b,'enabled save bar primary button');
        b.click();
    }
    return {u,win,doc,click,button,pickPlan,savePage,env,storage};
}
async function directSave() {
    const {fixture:workspace}=require('./fss4_retarget');
    const {env,opts}=workspace('ux-direct-editor');
    const {win,doc}=createMiniWindow({hash:'#home'});
    Object.assign(win,{
        db_ss:env.readDbus(), db_fss:env.readDbus(),
        Fss4Nav:require('../fancyss/res/fss4-nav'), Fss4Dualstack:require('../fancyss/res/fss4-dualstack'),
        Fss4Transport:require('../fancyss/res/fss4-transport'), FSS4_REAL_DNS_TRANSPORT_OPTS:opts,
        requestAnimationFrame(fn){fn();}, scrollTo(){}, crypto:require('node:crypto').webcrypto
    });
    doc.contains=n=>doc.body.contains(n);
    const mount=doc.createElement('div');doc.body.appendChild(mount);
    const u=UX.create(win,mount);
    win.$={ajax(){}};
    u.readSnapshot=(w,ok)=>ok(env.readDbus(),env.readDbus());
    u.modal('显示偏好',u.note('编辑中'),[u.cancel()]);
    const editor=u.currentModal();
    let saved=0,failed=0;
    const spec={action:'preferences',confirm:false,
        params:{row:'16',node_cards:'1',qrcode:'0',tablet:'1',noserver:'1',dragable:'0'},
        onSuccess(){saved++;},onFailure(){failed++;}};
    await u.state.nativeAction({...spec,params:{...spec.params,ss_basic_enable:'0'}});
    assert.equal(failed,1);
    assert.equal(env.dbusSets().length,0);
    assert.equal(u.modalDepth(),2);
    u.close();
    assert.equal(u.currentModal()===editor,true,'preview failure preserves the editor');
    await u.state.nativeAction(spec);
    assert.deepEqual(env.wsCalls.map(w=>w.header),['fss4_rpc workspace.preview','fss4_rpc workspace.preview','fss4_rpc workspace.confirm']);
    assert.equal(env.readDbus().ss_basic_row,'16');
    assert.equal(saved,1);
    assert.equal(u.modalDepth(),0);
    assert.equal(u.state.receipts()[0].status,'saved');
}

async function run(){
    await directSave();
    {
        const {u,env,pickPlan,button,doc}=fixture('ux_disabled',false);
        pickPlan('2');
        assert.match(doc.body.textContent,/当前连接暂不能修改 DNS/);
        const sb=doc.querySelector('[data-ux-savebar]');
        const sbSave=sb && Array.from(sb.querySelectorAll('button')).find(x=>x.textContent==='保存并生效');
        assert(sbSave && sbSave.disabled,'page plan save disabled while transport not writable');
        u.dnsReview({targetValue:'2'});
        assert.match(doc.body.textContent,/当前连接未开放直接写入/);
        assert.equal(doc.querySelector('.ux-dialog a.ux-compat'), null);
        assert.equal(button('确认仅保存'),undefined);assert.equal(button('确认并生效'),undefined);
        assert.equal(env.wsCalls.length+env.httpCalls.length,0);
        assert.equal(u.items().length,0,'no global session draft created by page form');
    }
    // Explicit save-only review -> apply-saved via result modal button (now auto pure apply) on real router.
    const {u,env,savePage,pickPlan,click,button,doc,storage}=fixture('ux_partial');
    await until(()=>u.evidence().canWriteDns);
    u.dnsReview({op:'save',targetValue:'2',auto:false});
    await until(()=>button('确认仅保存'));
    assert.match(doc.querySelector('.ux-dialog').textContent,/仅保存/);
    click('取消');
    assert.equal(u.items().length,0,'cancel writes no global session item');
    assert.deepEqual(env.dbusSets(),[]);

    u.dnsReview({targetValue:'2',auto:false});
    await until(()=>button('确认并生效'));
    click('仅保存（不应用到运行）');
    await until(()=>button('确认仅保存'));
    click('确认仅保存');
    await until(()=>u.state.receipts()[0] && !u.state.receipts()[0].pending && u.evidence().savedRevision===1);
    assert.deepEqual(env.dbusSets(),['set ss_basic_dns_plan=2']);
    assert.deepEqual(env.reloads(),[]);
    assert.equal(u.evidence().savedRevision,1);
    assert.equal(u.evidence().loadedRevision,null);
    assert.equal(await readStatus(env),undefined);
    assert.equal(u.saved('ss_basic_dns_plan'),'2');
    assert.equal(u.items().length,0);
    assert.equal(storage.size,0);
    click('应用已保存版本');
    await until(()=>u.state.receipts().length===2 && !u.state.receipts()[0].pending && u.evidence().loadedRevision===1);
    assert.equal(button('确认并生效'),undefined,'apply-saved from result button runs auto without preview card');
    assert.equal(u.evidence().loadedRevision,1);
    assert.equal(u.evidence().savedRevision,1);
    assert.equal(u.evidence().dnsPlan,'2');
    assert.equal(u.items().length,0);
    assert.deepEqual(env.dbusSets(),['set ss_basic_dns_plan=2'],'pure apply writes no business value');
    assert.equal(env.reloads().length,1);
    assert.equal(storage.size,0);
    assert.equal(u.progress.state(),'success','apply-saved auto flow ends in non-blocking progress success card');
    assert.deepEqual(await readStatus(env),{savedPlan:'2',loadedPlan:'2',savedRevision:1,loadedRevision:1});
    env.env.FSS4_WAN_EPOCH='5';
    assert.equal(await readStatus(env),undefined);
    env.env.FSS4_WAN_EPOCH='4';
    fs.writeFileSync(env.txn+'/guard.json','{"state":"active"}');
    assert.equal(await readStatus(env),undefined);

    // Page save button directly applies without preview confirm card, non-blocking progress card, single write.
    const once=fixture('ux_direct_apply',true);
    await until(()=>once.u.evidence().canWriteDns);
    once.pickPlan('2');
    once.savePage();
    assert.equal(once.button('确认并生效'),undefined,'page save never opens preview confirm card');
    assert.equal(once.u.modalDepth(),0,'page auto apply opens zero modals');
    await until(()=>once.u.state.receipts()[0] && !once.u.state.receipts()[0].pending && once.u.evidence().loadedRevision===1);
    assert.deepEqual(once.env.dbusSets(),['set ss_basic_dns_plan=2']);
    assert.equal(once.env.reloads().length,1);
    assert.equal(once.u.items().length,0);
    assert.equal(once.u.evidence().loadedRevision,1);
    assert.equal(once.u.progress.state(),'success');
    assert.equal(once.env.wsCalls.filter(w=>w.header==='fss4_rpc change.confirm').length,1);

    // Lost confirm reply AND first fallback query reply both recover by bounded auto-query on the original id,
    // never re-sending change.confirm and never requiring a manual click.
    const lost=fixture('ux_lost_confirm',true,{dropConfirmReplyOnce:true,dropQueryOnce:true});
    await until(()=>lost.u.evidence().canWriteDns);
    lost.pickPlan('2');
    lost.savePage();
    await until(()=>lost.u.evidence().loadedRevision===1 && lost.u.items().length===0 && lost.storage.size===0);
    assert.equal(lost.u.evidence().canWriteDns,true);
    assert.equal(lost.env.reloads().length,1);
    assert.deepEqual(lost.env.dbusSets(),['set ss_basic_dns_plan=2']);
    assert.equal(lost.env.wsCalls.filter(w=>w.header==='fss4_rpc change.confirm').length,1);
    const record={id:lost.u.state.receipts()[0].id,kind:'dns',at:Date.now()};

    // A persisted unresolved original task on remount remains pending until queried, with only {id,kind,at} in storage.
    lost.storage.set('fss4.ux.pending.v1',JSON.stringify(record));
    const remount=lost.doc.createElement('div');
    lost.doc.body.appendChild(remount);
    const refreshed=UX.create(lost.win,remount);
    await until(()=>refreshed.state.receipts()[0] && refreshed.state.receipts()[0].result.includes('结果未知'));
    assert.equal(refreshed.evidence().canWriteDns,false);
    assert.deepEqual(Object.keys(JSON.parse([...lost.storage.values()][0])).sort(),['at','id','kind']);
    await refreshed.state.queryOriginal();
    assert.equal(refreshed.state.receipts()[0].pending,false);
    assert.equal(refreshed.state.receipts()[0].id,record.id);
    assert.equal(refreshed.evidence().canWriteDns,false);
    assert.equal(lost.env.reloads().length,1);
    assert.equal(lost.storage.size,0);
    assert.equal(lost.env.wsCalls.filter(w=>w.header==='fss4_rpc change.confirm').length,1);
    console.log('UX-B/C PASS direct save, auto apply without preview card, save-only, apply-saved, lost confirm recovery');
}
run().then(()=>{
    require("node:child_process").execFileSync(process.execPath,[require.resolve("./fss4_ux_dns_live")],{stdio:"inherit"});
}).catch(e=>{console.error(e);process.exitCode=1;});
