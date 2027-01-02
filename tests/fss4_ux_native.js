'use strict';
const assert=require('node:assert/strict'),vm=require('node:vm'),fs=require('node:fs'),crypto=require('node:crypto');
const {createMiniWindow}=require('./fss4_dom_harness');
const UX=require('../fancyss/res/fss4-ux');
const D=require('../fancyss/res/fss4-dualstack');
const source=require.resolve('../fancyss/res/fss4-ux-tasks');
vm.runInNewContext(fs.readFileSync(source,'utf8'),{window:{Fss4UX:UX}},{filename:source});
const tick=()=>new Promise(r=>setImmediate(r));
async function exercise(behavior) {
    const {win,doc}=createMiniWindow({hash:'#home'});
    const storage=new Map(),calls=[];
    const form={row:'15',node_cards:'1',noserver:'0',qrcode:'0',tablet:'1',dragable:'1'};
    const hash=D.sha256Hex(Object.values(form).join('\n')+'\n');
    let saved={},success=0,reads=0;
    Object.assign(win,{Fss4Nav:require('../fancyss/res/fss4-nav'),Fss4Dualstack:D,db_ss:{},db_fss:{fss_data_schema:'2'},
        crypto:crypto.webcrypto,scrollTo(){},requestAnimationFrame(f){f();},
        sessionStorage:{getItem:k=>storage.get(k),setItem:(k,v)=>storage.set(k,v),removeItem:k=>storage.delete(k)},
        $:{ajax(opt){assert.equal(opt.type,'GET');reads++;
            const db=opt.url==='/_api/ss'?saved:{fss_data_schema:'2'};
            opt.success({result:[db]});}},
        Fss4Transport:{createRouterTransport:()=>({close(){},async nativeAction(verb,v){
            calls.push(verb);
            const rec={requestId:v.requestId,action:'preferences',schema:2};
            if(verb==='preview') {
                assert.equal(v.base,D.sha256Hex('\n'.repeat(6)));
                return {...rec,state:'ready',writes:0};
            }
            if(verb==='confirm'){
                assert.equal(storage.size,1);
                assert.doesNotMatch([...storage.values()][0],/row|qrcode|tablet|params/);
                if(behavior==='stale')return {error:'STALE_RULES'};
                if(behavior==='recover')return {...rec,state:'protected'};
                if(behavior!=='drift')saved=Object.fromEntries(Object.entries(v.params).map(([k,x])=>['ss_basic_'+k,x]));
                if(behavior==='lost')throw Error('lost');
            }else {
                assert.deepEqual(Object.keys(v),['requestId']);
                if(verb==='recover')return {...rec,state:'restored'};
            }
            return {...rec,state:'saved',savedHash:hash};
        }})}});
    doc.contains=n=>doc.body.contains(n);
    const mount=doc.createElement('div');doc.body.appendChild(mount);
    const u=UX.create(win,mount);
    const location=win.location;
    win.URL=URL;
    win.location={protocol:'https:',hostname:'router.invalid'};
    assert.equal(u.state.profileTransportSecure(),false);
    for (const [wsUrl,ok] of [['ws://router.invalid:803',false],['wss://foreign.invalid',false],['wss://router.invalid/ws',true]]) {
        win.FSS4_REAL_DNS_TRANSPORT_OPTS={wsUrl};
        assert.equal(u.state.profileTransportSecure(),ok);
    }
    win.location=location;
    delete win.FSS4_REAL_DNS_TRANSPORT_OPTS;
    for(const field of ['naive_pass','naive_user','xray_shortid','v2ray_seed','rss_protocol_param','tuic_password'])
        assert.equal(u.state.nodeFieldSensitive(field),true,field);
    assert.equal(u.state.nodeFieldSensitive('name'),false);
    for(const spec of [
        {action:'localNode',params:{fields:{password:'test'}}},
        {action:'localNode',params:{before:'old',fields:{xray_uuid:'test'}}},
        {action:'profile',params:{fields:{url:'https://example.invalid'}}},
        {action:'profile',params:{fields:{ua_custom:'test'}}}
    ])await u.state.nativeAction(spec);
    assert.deepEqual(calls,[]);
    assert.equal(storage.size,0);
    u.set('ss_basic_dns_plan','2',{base:'1',page:'dns',label:'DNS'});
    const isModalMode = behavior === 'cancel';
    u.state.nativeAction({action:'preferences',params:form,title:'保存显示设置',details:u.note('显示设置'),label:'确认保存',confirm:isModalMode,onSuccess(){success++;}});
    if (isModalMode) {
        await tick(); await tick();
        const cancelBtn = doc.querySelectorAll('button').find(b=>b.textContent==='取消');
        assert.ok(cancelBtn, 'explicit confirm:true renders cancel button');
        cancelBtn.click();
        await tick();
        assert.deepEqual(calls,['preview'],'cancel on explicit confirm card sends zero confirm');
        assert.equal(u.progress.active(),false,'cancel leaves no running progress card');
        assert.equal(storage.size,0); assert.equal(u.items().length,1);
        assert.equal(success,0);
        assert.equal(u.state.syncRequired(),false);
        return;
    }
    await tick(); await tick(); await tick();
    if(behavior==='recover'){
        assert.equal(storage.size,1);
        assert.equal(u.state.receipts()[0].pending,true);
        assert.equal(u.progress.state(),'error','protected terminal stays visible on non-blocking progress card');
        const card = u.progress.node();
        const recBtn = Array.from(card.querySelectorAll('button')).find(b=>b.textContent==='核对并恢复');
        assert.ok(recBtn,'protected progress card offers 核对并恢复');
        recBtn.click();
        await tick();
        const dlgBtns = Array.from(doc.querySelectorAll('.ux-dialog button')).filter(b=>b.textContent==='核对并恢复');
        assert.ok(dlgBtns.length,'recovery modal asks explicit confirmation before recover RPC');
        dlgBtns[dlgBtns.length-1].click();
        await tick(); await tick(); await tick();
        assert.deepEqual(calls,['preview','confirm','recover']);
        assert.equal(storage.size,0);
        assert.equal(u.state.syncRequired(),true);
        assert.equal(u.items().length,1);
        assert.equal(u.progress.state(),'error','restored recovery reports on progress card');
        return;
    }
    assert.deepEqual(calls,behavior==='lost'?['preview','confirm','query']:['preview','confirm']);
    assert.equal(storage.size,0); assert.equal(u.items().length,1);
    assert.equal(success,['lost','saved'].includes(behavior)?1:0);
    assert.equal(reads,['lost','saved','drift'].includes(behavior)?3:0);
    assert.equal(u.state.syncRequired(),['drift','stale'].includes(behavior));
    assert.equal(u.progress.state(),['lost','saved'].includes(behavior)?'success':'error','silent auto flow progress card matches outcome');
}
(async()=>{for(const x of ['cancel','lost','saved','drift','stale','recover'])await exercise(x);
    console.log('PASS workspace cancel, query after disconnect, double-click, drift and unrelated drafts');
})().catch(e=>{console.error(e);process.exitCode=1;});
