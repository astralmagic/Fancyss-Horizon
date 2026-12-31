'use strict';
// Only synthetic credentials and the loopback endpoints reserved for SSH forwarding.
const assert = require('node:assert/strict');
const fs = require('node:fs'), vm = require('node:vm'), crypto = require('node:crypto');
const UX = require('../fancyss/res/fss4-ux');
const {createMiniWindow} = require('./fss4_dom_harness');
const origin='http://127.0.0.1:18080';
const tick=()=>new Promise(r=>setImmediate(r));
vm.runInNewContext(fs.readFileSync('fancyss/res/fss4-ux-tasks.js','utf8'),{window:{Fss4UX:UX}});
async function ui() {
    const {win,doc}=createMiniWindow({hash:'#home'});
    let approve=false, count=0, later;
    Object.assign(win,{Fss4Nav:require('../fancyss/res/fss4-nav'),crypto:crypto.webcrypto,db_ss:{},db_fss:{},
        scrollTo(){},requestAnimationFrame(f){f();},isSecureContext:true,URL,
        Fss4Transport:{createRouterTransport:()=>({close(){},async tunnelCheck(id){
            count++;assert.match(id,/^LT_/);
            if(later)await later;
            return {requestId:id,writes:0,loopback:approve};
        }})}});
    const mount=doc.createElement('div');doc.body.appendChild(mount);
    const u=UX.create(win,mount),s=u.state;
    function btn(t){return doc.querySelectorAll('button').find(b=>b.textContent===t);}
    const label='已建立隧道，核对连接';
    for(const bad of ['http://127.0.0.1:18081','http://localhost:18080','http://127.0.0.1.example.invalid:18080','http://router.invalid']){
        win.location=new URL(bad);
        s.openSecureConnection();
        assert.equal(btn(label),undefined);
        assert.match(doc.body.textContent,/ExitOnForwardFailure=yes/);
        assert.equal(s.profileTransportSecure(),false);u.close();
    }
    win.location=new URL(origin);
    assert.equal(s.profileTransportSecure(),false);
    s.openSecureConnection();btn(label).click();await tick();
    assert.equal(s.profileTransportSecure(),false);
    let release;
    approve=true;later=new Promise(r=>{release=r;});
    s.openSecureConnection();btn(label).click();btn('取消').click();release();await tick();
    assert.equal(s.profileTransportSecure(),false);
    s.openSecureConnection();btn(label).click();await tick();
    assert.equal(count,3);assert.equal(s.profileTransportSecure(),true);
    for(const k of ['wsFactory','httpPost','WebSocket','apiUrl','wsUrl','allowCustomOrigin']){
        win.FSS4_REAL_DNS_TRANSPORT_OPTS={[k]:'override'};assert.equal(s.profileTransportSecure(),false,k);
    }
    delete win.FSS4_REAL_DNS_TRANSPORT_OPTS;
    win.isSecureContext=false;assert.equal(s.profileTransportSecure(),false);win.isSecureContext=true;
    s.openSecureConnection();btn('停止提交凭据').click();assert.equal(s.profileTransportSecure(),false);
    console.log('PASS local forwarding is opt-in, expires with page scope and rejects alternate hosts and transports');
}
async function router() {
    const {makeRouterEnv}=require('./fss4_transport');
    const T=require('../fancyss/res/fss4-transport');
    const env=makeRouterEnv('tunnel');
    const id='LT_fixture_01827';
    for(const [addr,from,ok] of [['127.0.0.1',origin,true],['::ffff:127.0.0.1',origin,true],
        ['127.0.0.1','http://127.0.0.1:8080',false],['192.168.50.10',origin,false]]){
        env.env.REMOTE_ADDR=addr;env.env.HTTP_ORIGIN=from;
        const c=T.createRouterTransport({httpPost:env.httpPost,wsFactory:env.wsFactory,wsTimeoutMs:30000});
        const r=await c.tunnelCheck(id);
        assert.equal(r.loopback,ok);assert.equal(r.requestId,id);assert.equal(r.writes,0);
        c.close();
    }
    assert.deepEqual(env.dbusSets(),[]);
    console.log('PASS real bridge checks forwarded endpoint and authenticated origin without writing');
}
(async()=>{await ui();if(process.platform==='linux')await router();})().catch(e=>{console.error(e);process.exitCode=1;});
