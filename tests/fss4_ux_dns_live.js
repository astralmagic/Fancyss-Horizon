// #290. Real workbench, transport, draft and receipt validation. Only the device is simulated.
'use strict';
const assert=require('node:assert/strict'), vm=require('node:vm'), fs=require('node:fs');
const {createMiniWindow}=require('./fss4_dom_harness');
const UX=require('../fancyss/res/fss4-ux');
const transport=require('../fancyss/res/fss4-transport');
const field='ss_basic_dns_plan';
for (const name of ['fields','tasks','network']) {
    const filename=require.resolve('../fancyss/res/fss4-ux-'+name);
    vm.runInNewContext(fs.readFileSync(filename,'utf8'),{window:{Fss4UX:UX}},{filename});
}
const tick=()=>new Promise(resolve=>setImmediate(resolve));
function live() {
    const epoch={savedRevision:12,loadedRevision:12,bootId:'B1',wanEpoch:4,runEpoch:7,
        capabilityDigest:'dns.plan-v1',resourceDigest:'dns-v1'};
    return {...epoch,epoch,transport:'ws',fallbackQueryTransport:'http',wsAvailable:true,durabilityOk:true,
        legacyLockBusy:false,externalDrift:false,serviceEnabled:true,guardState:'unchanged',
        capabilities:{authenticated:true,sameOrigin:true,opaqueHandle:true,queryableResponse:true,prewriteIsolated:true},
        sessionToken:'S'+'a'.repeat(64),sessionTtlSec:300,allowedScopes:['dns.plan'],realWriteScope:'dns.plan',
        field,dnsBefore:'1',loadedDns:'1',tools:{ssconfig:true,listenerCheck:true,dnsclient:true},
        runtimeEvidence:{...epoch,verified:true,dnsPlan:'1',udp:'verified',tcp:'verified',query:'verified',lastRequestId:'older'}};
}
function response(method,data) {return {v:1,kind:'response',method,data:structuredClone(data)};}
async function mount({pkg='full',schema='2',mutate=()=>{},flag,badProof=false,conflict=false,protectedTask=false,failReceipt=false,deferConfirm=false,httpQuery=null,rejectPreview=null}={}) {
    const device=live(), calls=[], writes=[], loads=[], previews=[], httpQueries=[];
    mutate(device);
    let planned, pendingConfirm=null;
    const {win,doc}=createMiniWindow({hash:'#dns'});
    function httpPost(url,body) {
        assert.equal(body.method,'ss_fss4_bridge.sh');
        assert.equal(body.fields,'');
        assert.deepEqual(body.params,['probe']);
        return response('transport.probe',device);
    }
    let lastTask=null;
    function wsFactory() {
        let header;
        return {readyState:1,close(){},send(frame) {
            if (!header) {header=frame;return;}
            const {method,data}=JSON.parse(frame).envelope;
            assert.equal(header,'fss4_rpc '+method);
            header=null;
            calls.push(method);
            let result;
            if (method==='change.preview') {
                if (rejectPreview && rejectPreview()) throw new Error('simulated preview transport drop');
                assert.deepEqual(data.scope,['dns.plan']);
                assert.ok(data.changes.length<=1 && data.changes.every(c=>c.field===field));
                previews.push({op:data.op,scope:Array.from(data.scope),changes:data.changes.map(c=>({field:c.field,after:c.after}))});
                planned={...data,planId:'P'+'a'.repeat(64),inputDigest:'a'.repeat(64),
                    effects:data.op==='apply'?['reload_dns','verify_udp_tcp','verify_query']:[],
                    untouched:['nodes','fallback','profiles','businessIPv6'],snapshotId:'R'+device.savedRevision,
                    expiresAt:null,ttlSec:300};
                delete planned.grantId;
                delete planned.inputHandle;
                result=response(method,planned);
            } else if (method==='change.confirm') {
                const completeConfirm=()=>{
                    const requestId=data.requestId, load=planned.op==='apply';
                    if (conflict) {
                        result={v:1,kind:'error',method,data:{requestId,code:'CONFLICT',path:'baseRevision',
                            retry:'preview',writes:0,expected:12,observed:13}};
                    } else {
                        if (planned.changes.length) {
                            device.dnsBefore=planned.changes[0].after;
                            writes.push(device.dnsBefore);
                            device.epoch.savedRevision=++device.savedRevision;
                        }
                        if (load) {
                            loads.push(device.dnsBefore);
                            device.epoch.loadedRevision=device.loadedRevision=device.savedRevision;
                            device.loadedDns=device.dnsBefore;
                            device.epoch.runEpoch=++device.runEpoch;
                            Object.assign(device.runtimeEvidence,device.epoch,{lastRequestId:requestId,dnsPlan:device.loadedDns,
                                query:badProof?'failed':'verified'});
                        }
                        const checked=load?'verified':'skipped';
                        const c={dns:checked,udp:checked,tcp:checked,query:checked};
                        result=response(method,{requestId,state:protectedTask?'protected':(failReceipt && load)?'failed':load?'loaded':'saved_only',
                            savedRevision:device.savedRevision,loadedRevision:device.loadedRevision,bootId:'B1',wanEpoch:4,
                            runEpoch:device.runEpoch,components:c,guardState:protectedTask?'active':'unchanged',
                            rollback:protectedTask?'failed':'not_required',nextAction:protectedTask?'reconcile':load?'none':'apply',
                            failure:protectedTask?{code:'DNS_QUERY_FAILED',path:'query'}:null});
                        lastTask=result.data;
                    }
                    return result;
                };
                if (deferConfirm) {
                    const sock=this;
                    pendingConfirm=()=>{
                        const reply=completeConfirm();
                        sock.onmessage({data:transport.RPC_FRAME_BEGIN+JSON.stringify(reply)+transport.RPC_FRAME_END});
                    };
                    return;
                }
                result=completeConfirm();
            } else if (method==='change.query') {
                if (!lastTask || data.requestId!==lastTask.requestId) {
                    result={v:1,kind:'error',method,data:{requestId:data.requestId,code:'RECEIPT_UNAVAILABLE',
                        path:'requestId',retry:'query',writes:0,expected:null,observed:null}};
                } else {
                    result=response(method,structuredClone(lastTask));
                }
            } else throw Error('Unexpected '+method);
            this.onmessage({data:transport.RPC_FRAME_BEGIN+JSON.stringify(result)+transport.RPC_FRAME_END});
        }};
    }
    Object.assign(win,{Fss4Nav:require('../fancyss/res/fss4-nav'),
        Fss4Transport:Object.assign({},transport,httpQuery?{queryViaHttp(requestId,opts){
            httpQueries.push(requestId);
            return Promise.resolve(httpQuery(requestId,opts));
        }}:{}),
        Fss4Drafts:require('../fancyss/res/fss4-drafts'),Fss4DnsConfig:require('../fancyss/res/fss4-dns-config'),
        FSS4_REAL_DNS_TRANSPORT_OPTS:{httpPost,wsFactory},db_fss:{fss_data_schema:schema},PKG_TYPE:pkg,
        db_ss:{ss_basic_mode:'7',ss_basic_dns_plan:'1',ss_basic_chng:'3',ss_basic_smrt:'1',ss_basic_enable:'1'},
        requestAnimationFrame(fn){fn();}});
    if (flag!==undefined) win.FSS4_REAL_DNS_TRANSPORT_ENABLED=flag;
    doc.contains=n=>doc.body.contains(n);
    const root=doc.createElement('div');doc.body.appendChild(root);
    const u=UX.create(win,root);
    await tick();
    const button=label=>doc.querySelectorAll('button').find(b=>b.textContent===label);
    function click(label) { const b=button(label); assert.ok(b && !b.disabled,label+' · '+doc.body.textContent.slice(-380)); b.click(); }
    function select(value) {
        u.set(field,String(value),{scope:'dns.plan'});
    }
    async function untilBtn(label, enabled=true) {
        const start=Date.now();
        while (Date.now()-start < 8000) {
            const b=button(label);
            if (b && (!enabled || !b.disabled)) return b;
            await new Promise(r=>setTimeout(r,15));
        }
        throw new Error('Timed out waiting for button '+label+' in '+doc.body.textContent.slice(-500));
    }
    async function run(action) {
        if (action==='仅保存主方案') {
            u.dnsReview({op:'save'});
            (await untilBtn('确认仅保存')).click();
        } else if (action==='加载已保存方案') {
            u.dnsReview({op:'apply',keys:[]});
            (await untilBtn('确认并生效')).click();
        } else {
            u.dnsReview({op:'apply'});
            (await untilBtn('确认并生效')).click();
        }
        await untilBtn('关闭');
        await tick();
    }
    async function until(pred,message,timeoutMs=8000) {
        const start=Date.now();
        while (Date.now()-start<timeoutMs) {
            if (pred()) return;
            await new Promise(r=>setTimeout(r,10));
        }
        throw new Error('Timed out waiting for '+message+' · '+doc.body.textContent.slice(-500));
    }
    function releaseConfirm() {
        assert.ok(pendingConfirm,'a deferred change.confirm is awaiting release');
        const fn=pendingConfirm;
        pendingConfirm=null;
        fn();
    }
    return {u,device,calls,writes,loads,previews,httpQueries,click,select,run,button,untilBtn,until,releaseConfirm,
        hasPendingConfirm:()=>!!pendingConfirm,scheduler:win.scheduler,doc};
}
async function test() {
    for (const pkg of ['full','lite']) for (const schema of ['1','2']) {
        const t=await mount({pkg,schema});
        assert.equal(t.u.evidence().canWriteDns,true);
        assert.equal(t.u.evidence().canLoadDns,true);
        assert.equal(t.button('保存 / 应用 DNS'),undefined);
        t.u.set('other','1',{base:'0',page:'rules',label:'其他草稿'});
        t.select('2'); await t.run('仅保存主方案');
        assert.deepEqual(t.writes,['2']);assert.deepEqual(t.loads,[]);
        assert.equal(t.u.evidence().savedRevision,13);assert.equal(t.u.evidence().loadedRevision,12);
        assert.equal(t.u.evidence().dnsPlan,'1');
        t.select('1'); await t.run('加载已保存方案');
        assert.deepEqual(t.writes,['2']);assert.deepEqual(t.loads,['2']);
        assert.equal(t.u.evidence().loadedRevision,13);assert.equal(t.u.get(field),'1');
        assert.equal(t.u.items().length,2);assert.equal(t.u.evidence().dnsPlan,'2');
        const d=await mount({pkg,schema});d.select('2');await d.run('保存并加载主方案');
        assert.equal(d.u.items().length,0);
        assert.equal(d.u.evidence().loadedRevision,13);assert.equal(d.u.evidence().savedRevision,13);
        assert.equal(d.calls.filter(c=>c==='change.preview').length,1,'single server preview in normal flow');
        assert.equal(d.calls.filter(c=>c==='change.confirm').length,1,'single confirm dispatch');
        assert.equal(d.calls[0],'change.preview');assert.equal(d.calls[1],'change.confirm');
        assert.ok(d.calls.slice(2).every(c=>c==='change.query') && d.calls.includes('change.query'),'post-confirm queries verify runtime state');
    }
    for (const mutate of [
        p=>delete p.realWriteScope,p=>delete p.field,p=>delete p.allowedScopes,p=>delete p.sessionToken,
        p=>delete p.epoch,p=>delete p.legacyLockBusy,p=>p.sessionTtlSec=0,p=>p.epoch.savedRevision=11,
        p=>p.allowedScopes.push('shunt.apply'),p=>p.capabilities.authenticated=false,p=>p.capabilities.sameOrigin=false,
        p=>p.externalDrift=true,p=>p.legacyLockBusy=true,p=>p.durabilityOk=false,p=>p.guardState='active',
        p=>p.wsAvailable=false,p=>p.dnsBefore='3',p=>p.runtimeEvidence.tcp='failed'
    ]) {
        const t=await mount({mutate,flag:true});
        assert.equal(t.u.evidence().canWriteDns,false,String(mutate));
        t.select('2');t.u.dnsReview({op:'apply'});
        assert.equal(t.button('确认仅保存'),undefined);assert.equal(t.button('仅保存（不应用到运行）'),undefined);
        assert.equal(t.doc.querySelector('.ux-dialog a.ux-compat'),null);assert.deepEqual(t.calls,[]);
    }
    const reset=await mount({});
    assert.equal(reset.u.evidence().canWriteDns,true);
    reset.u.state.invalidateTransport();
    assert.equal(reset.u.evidence().canWriteDns,false);
    assert.deepEqual(reset.calls,[]);
    const off=await mount({flag:false});
    assert.equal(off.u.evidence().canWriteDns,false);
    for (const mutate of [p=>p.serviceEnabled=false,p=>p.tools.ssconfig=false,p=>p.tools.listenerCheck=false,p=>p.tools.dnsclient=false]) {
        const t=await mount({mutate});
        assert.equal(t.u.evidence().canLoadDns,false);
        t.select('2');t.u.dnsReview({op:'apply'});
        await t.untilBtn('确认并生效',false);
        const dlgs=t.doc.querySelectorAll('.ux-dialog'),dlg=dlgs[dlgs.length-1];
        const applyBtn=Array.from(dlg.querySelectorAll('button')).find(b=>b.textContent==='确认并生效');
        const saveBtn=Array.from(dlg.querySelectorAll('button')).find(b=>b.textContent==='仅保存（不应用到运行）');
        assert.ok(applyBtn && applyBtn.disabled,'apply confirm disabled without load verification tools');
        assert.ok(saveBtn && !saveBtn.disabled,'save-only remains available when runtime reload is unavailable');
    }
    const failed=await mount({badProof:true});failed.select('2');await failed.run('保存并加载主方案');
    assert.equal(failed.u.state.receipts()[0].pending,true);
    assert.notEqual(failed.u.evidence().loadedRevision,13);
    assert.equal(failed.u.items().length,1);
    const stale=await mount({conflict:true});stale.select('2');await stale.run('仅保存主方案');
    assert.equal(stale.u.evidence().canWriteDns,false);assert.deepEqual(stale.writes,[]);assert.equal(stale.u.items().length,1);
    const guard=await mount({protectedTask:true});guard.select('2');await guard.run('保存并加载主方案');
    assert.equal(guard.u.evidence().canWriteDns,false);assert.ok(guard.button('核对保护状态'));
    assert.notEqual(guard.u.evidence().loadedRevision,13);
    // Real DOM click chain: SmartDNS segment button -> savebar primary -> silent preview/confirm + floating progress card.
    const domClick=await mount({});
    const planGroup=domClick.doc.getElementById('ux-ss_basic_dns_plan');
    assert.ok(planGroup,'DNS plan group missing');
    const smartBtn=Array.from(planGroup.querySelectorAll('button')).find(b=>b.textContent==='SmartDNS');
    assert.ok(smartBtn && !smartBtn.disabled,'SmartDNS button missing or disabled');
    smartBtn.click();
    const saveBar=domClick.doc.querySelector('[data-ux-savebar] .ux-savebar');
    assert.ok(saveBar,'savebar missing after SmartDNS DOM click');
    const savePrimary=saveBar.querySelector('button.primary');
    assert.ok(savePrimary && !savePrimary.disabled && savePrimary.textContent==='保存并生效',
        'unexpected savebar primary: '+(savePrimary && savePrimary.textContent));
    savePrimary.click();
    const card=domClick.doc.querySelector('[data-ux-task-float]');
    assert.ok(card && card.parentNode===domClick.doc.body,'auto chain mounts progress card directly on document.body');
    assert.equal(card.getAttribute('data-task-state'),'running');
    assert.ok(!card.hasAttribute('role') || card.getAttribute('role')!=='dialog','progress card is not a dialog');
    assert.equal(domClick.doc.querySelectorAll('.ux4-mask').length,0,'progress card opens no modal mask');
    assert.equal(domClick.u.modalDepth(),0,'auto chain opens zero modal layers');
    assert.equal(domClick.button('确认并生效'),undefined,'no preview confirmation modal in auto chain');
    assert.deepEqual(Array.from(card.querySelectorAll('.ux-tf-step')).map(n=>n.textContent),
        ['校验与备份','写入配置','重载与验证']);
    await domClick.until(()=>{
        assert.equal(domClick.doc.querySelectorAll('.ux4-mask').length,0,'never opens modal mask during apply');
        assert.equal(domClick.button('确认并生效'),undefined,'never shows confirm dialog during auto apply');
        return card.getAttribute('data-task-state')==='success';
    },'progress card success');
    await new Promise(r=>setTimeout(r,30));
    assert.equal(card.getAttribute('data-task-state'),'success');
    assert.equal(card.querySelector('.ux-tf-title').textContent,'设置已生效');
    assert.equal(card.querySelector('.ux-tf-bar').style.width,'100%');
    assert.equal(card.querySelector('[role="progressbar"]').getAttribute('aria-valuenow'),'100');
    assert.equal(domClick.doc.querySelectorAll('.ux4-mask').length,0);
    assert.equal(domClick.doc.querySelectorAll('.ux-dialog').length,0);
    assert.deepEqual(domClick.previews,[{op:'apply',scope:['dns.plan'],changes:[{field,after:'2'}]}]);
    assert.equal(domClick.calls.filter(c=>c==='change.preview').length,1);
    assert.equal(domClick.calls.filter(c=>c==='change.confirm').length,1);
    assert.deepEqual(domClick.writes,['2']);
    assert.deepEqual(domClick.loads,['2']);
    assert.equal(domClick.u.evidence().savedRevision,13);
    assert.equal(domClick.u.evidence().loadedRevision,13);
    assert.equal(domClick.u.evidence().dnsPlan,'2');
    assert.equal(domClick.u.items().length,0);
    assert.equal(domClick.u.get(field),'2');
    assert.equal(domClick.doc.querySelector('[data-ux-savebar] .ux-savebar'),null,'page draft cleared after auto apply');
    assert.ok(!domClick.doc.body.textContent.includes('待保存：SmartDNS'),'no unsaved plan marker remains');

    // Auto chain stage polling: controlled slow confirm + queryViaHttp intermediate receipts drive real percentages.
    let httpStage='accepted';
    const polled=await mount({deferConfirm:true,httpQuery:requestId=>({kind:'response',data:{requestId,state:httpStage}})});
    const polledPlanBtn=Array.from(polled.doc.getElementById('ux-ss_basic_dns_plan').querySelectorAll('button'))
        .find(b=>b.textContent==='SmartDNS');
    polledPlanBtn.click();
    polled.doc.querySelector('[data-ux-savebar] .ux-savebar button.primary').click();
    await polled.until(()=>polled.hasPendingConfirm() && polled.calls.filter(c=>c==='change.confirm').length===1,
        'deferred confirm dispatched');
    const pcard=polled.doc.querySelector('[data-ux-task-float]');
    assert.ok(pcard && polled.u.progress.active(),'progress card active while confirm is in flight');
    assert.equal(polled.doc.querySelectorAll('.ux4-mask').length,0);
    assert.equal(polled.button('确认并生效'),undefined);

    const pollBar=pcard.querySelector('[role="progressbar"]'), pollFill=pcard.querySelector('.ux-tf-bar');
    async function advanceStage(deltaMs,stage,expectedPct,expectedStep,statusPart) {
        httpStage=stage;
        polled.scheduler.advance(deltaMs);
        await new Promise(r=>setTimeout(r,15));
        assert.equal(pollBar.getAttribute('aria-valuenow'),String(expectedPct),'aria-valuenow reflects '+stage);
        assert.equal(pollFill.style.width,expectedPct+'%','bar width reflects '+stage);
        const onStep=pcard.querySelectorAll('[data-step-state="on"]');
        assert.equal(onStep.length,1,'exactly one active step');
        assert.equal(onStep[0].textContent,expectedStep);
        assert.ok(pcard.querySelector('.ux-tf-status').textContent.includes(statusPart),'status text reflects '+stage);
        assert.equal(polled.doc.querySelectorAll('.ux4-mask').length,0,'no blocking modal during stage poll');
        assert.equal(polled.button('确认并生效'),undefined);
    }
    await advanceStage(350,'accepted',22,'写入配置','已受理');
    await advanceStage(1200,'saved',50,'写入配置','配置已保存');
    await advanceStage(1200,'loading',75,'重载与验证','正在重载 DNS');
    assert.deepEqual(polled.writes,[],'no device write applied before controlled confirm completes');
    assert.ok(polled.httpQueries.length>=3,'stage poll queried HTTP status repeatedly');
    assert.ok(polled.httpQueries.every(id=>id && id===polled.httpQueries[0]),'stage poll queries the original task requestId');

    polled.releaseConfirm();
    await polled.until(()=>pcard.getAttribute('data-task-state')==='success','polled apply reaches success');
    assert.equal(pcard.querySelector('.ux-tf-title').textContent,'设置已生效');
    assert.equal(pollBar.getAttribute('aria-valuenow'),'100');
    assert.equal(pollFill.style.width,'100%');
    assert.equal(polled.doc.querySelectorAll('.ux4-mask').length,0);
    assert.equal(polled.doc.querySelectorAll('.ux-dialog').length,0);
    assert.equal(polled.calls.filter(c=>c==='change.preview').length,1);
    assert.equal(polled.calls.filter(c=>c==='change.confirm').length,1,'slow confirm never re-dispatched');
    assert.deepEqual(polled.writes,['2']);
    assert.deepEqual(polled.loads,['2']);
    assert.equal(polled.u.evidence().savedRevision,13);
    assert.equal(polled.u.evidence().loadedRevision,13);
    assert.equal(polled.u.items().length,0);
    // Auto chain failed receipt: error card offers sync action + close and stays out of modal stack.
    const failAuto=await mount({failReceipt:true});
    const faBtn=Array.from(failAuto.doc.getElementById('ux-ss_basic_dns_plan').querySelectorAll('button'))
        .find(b=>b.textContent==='SmartDNS');
    faBtn.click();
    failAuto.doc.querySelector('[data-ux-savebar] .ux-savebar button.primary').click();
    await failAuto.until(()=>{
        const c=failAuto.doc.querySelector('[data-ux-task-float]');
        return c && c.getAttribute('data-task-state')==='error';
    },'auto failed receipt renders error progress card');
    const faCard=failAuto.doc.querySelector('[data-ux-task-float]');
    assert.equal(failAuto.u.progress.active(),false);
    assert.equal(failAuto.u.modalDepth(),0);
    assert.ok(faCard.querySelector('.ux-tf-actions').textContent.includes('同步最新配置'),'failed card offers sync action');
    assert.ok(Array.from(faCard.querySelectorAll('button')).some(b=>b.textContent==='关闭'),'failed card also has close action');

    // Auto preview CONFLICT while user modal already open: stacks on top via pushModal, dismisses card, preserves user modal.
    const autoConf=await mount({conflict:true});
    autoConf.u.modal('用户另一弹窗',autoConf.u.note('底层用户内容QWERTY'),[autoConf.u.cancel()]);
    const confDepth=autoConf.u.modalDepth();
    autoConf.u.dnsReview({op:'apply',keys:['ss_basic_dns_plan'],targetValue:'2',auto:true});
    await autoConf.untilBtn('重新预览');
    assert.equal(autoConf.u.modalDepth(),confDepth+1,'auto preview conflict pushes modal above user modal');
    assert.ok(autoConf.doc.body.textContent.includes('底层用户内容QWERTY'),'user modal remains mounted under stacked conflict');
    assert.equal(autoConf.u.progress.active(),false,'auto preview conflict dismisses progress card');
    autoConf.button('重新预览').click();
    const confTopBtn=await autoConf.untilBtn('确认并生效');
    const dialogs=autoConf.doc.querySelectorAll('.ux-dialog');
    assert.ok(dialogs[dialogs.length-1].textContent.includes('确认并生效') && dialogs[dialogs.length-1].contains(confTopBtn),
        'repreview confirm card is stacked on top');
    assert.ok(autoConf.doc.body.textContent.includes('底层用户内容QWERTY'),
        'conflict repreview never overwrites the user modal underneath');

    // Auto preview Promise rejection: no stuck running card or dead deduped promise; retry on card works.
    let dropNext=true;
    const rej=await mount({rejectPreview:()=>dropNext});
    Array.from(rej.doc.getElementById('ux-ss_basic_dns_plan').querySelectorAll('button')).find(b=>b.textContent==='SmartDNS').click();
    rej.doc.querySelector('[data-ux-savebar] .ux-savebar button.primary').click();
    await rej.until(()=>{
        const c=rej.doc.querySelector('[data-ux-task-float]');
        return c && c.getAttribute('data-task-state')==='error';
    },'rejected preview renders error card');
    assert.equal(rej.u.progress.active(),false,'rejected preview never leaves progress stuck running');
    assert.equal(rej.u.modalDepth(),0,'rejected preview stays non-blocking on card');
    assert.equal(rej.calls.filter(c=>c==='change.confirm').length,0,'rejected preview sends zero confirm');
    dropNext=false;
    const retryBtn=Array.from(rej.doc.querySelector('[data-ux-task-float]').querySelectorAll('button'))
        .find(b=>b.textContent==='重新应用');
    assert.ok(retryBtn,'error card offers retry button');
    retryBtn.click();
    await rej.until(()=>{
        const c=rej.doc.querySelector('[data-ux-task-float]');
        return c && c.getAttribute('data-task-state')==='success';
    },'retry after rejected preview reaches success instead of stale autoChain');
    assert.equal(rej.calls.filter(c=>c==='change.preview').length,2);
    assert.equal(rej.calls.filter(c=>c==='change.confirm').length,1);

    console.log('PASS #290 R12 DNS workbench, scoped grant, save/load, evidence failures, conflict and protection');
}
test().catch(e=>{console.error(e);process.exitCode=1;});

{
    const read=require('node:fs').readFileSync;
    const src=read(require.resolve('../fancyss/scripts/ss_fss4_bridge.sh'),'utf8');
    const probe=src.slice(src.indexOf('fss4_br_probe() ('),src.indexOf('rm -f "${tok_json}"',src.indexOf('($live[0]) as $s | {',src.indexOf('fss4_br_probe() ('))));
    assert.match(probe,/--argjson hasDig "\$\{has_dig\}" \\[\r\n]+\s*--argjson hasNs/);
    assert.match(probe,/dnsclient: \$hasDc,\s*dig: \$hasDig,\s*nslookup: \$hasNs,/);
}
