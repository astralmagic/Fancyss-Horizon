'use strict';
const assert=require('node:assert/strict');
const T=require('../fancyss/res/fss4-transport');
const L=require('../fancyss/res/fss4-logs');
let calls=0, ws=true, wrong=false;
const token='S'+'c'.repeat(64);
const tr=T.createRouterTransport({httpPost:(_,body)=>{
    calls++;
    assert.equal(body.fields,'');
    assert.deepEqual(body.params,['probe']);
    return {v:1,method:'transport.probe',kind:'response',data:{transport:'ws',wsAvailable:ws,
        capabilities:{authenticated:true,sameOrigin:true,prewriteIsolated:true,opaqueHandle:true,queryableResponse:true},
        sessionToken:token,epoch:{loadedRevision:11}}};
},wsFactory:()=>({readyState:1,close(){},send(msg){
    if (msg==='fss4_rpc dns.sample') return;
    const frame=JSON.parse(msg),d=frame.envelope.data;
    assert.equal(frame.sessionToken,token);
    assert.equal(frame.envelope.method,'dns.sample');
    assert.equal(d.domain,'sample.invalid');
    const reply={v:1,kind:'response',method:'dns.sample',data:{schema:1,kind:'dns-sample',loadedRevision:11,
        requestId:wrong?'D0':d.requestId,type:d.type,group:'custom',plan:'1',count:1,sampledAt:1,result:'ok',elapsedMs:4,
        upstream:'loopback',writes:0}};
    this.onmessage({data:T.RPC_FRAME_BEGIN+JSON.stringify(reply)+T.RPC_FRAME_END});
}})});
async function test(){
    for(const name of ['','bad','a..b','-x.test','a.123','+trace.invalid','a.b\n','a.b/path','x'.repeat(64)+'.test'])
        assert.equal(await tr.sampleDns(name,'A'),null);
    assert.equal(calls,0);
    const r=await tr.sampleDns('Sample.Invalid','AAAA');
    assert.equal(L.sample(r,'custom','AAAA','sample.invalid').upstream,'loopback');
    assert.equal(L.sample(r,'custom','A','sample.invalid'),null);
    assert.doesNotMatch(JSON.stringify([r,tr.getStats(),tr.getLastProbe()]),/sample\.invalid|S[c]{64}/);
    wrong=true;
    assert.equal(await tr.sampleDns('sample.invalid','AAAA'),null);
    ws=false;
    assert.equal(await tr.sampleDns('sample.invalid','A'),null);
    assert.equal(calls,3);
    tr.close();
}
test().then(()=>console.log('PASS #103 custom DNS restricted frames')).catch(e=>{console.error(e);process.exitCode=1;});
