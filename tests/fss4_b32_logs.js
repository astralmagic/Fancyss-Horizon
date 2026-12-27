'use strict';
const assert = require('node:assert/strict');
const M = require('../fancyss/res/fss4-logs');
const x={online:true,spaceReady:true,toolReady:true,loadedRevision:5,runEpoch:7,draft:true};
const q=M.dns(), p={group:'custom',domain:'demo.invalid',type:'A'};
for(const group of [...M.groups,'custom']) for(const state of ['ok','timeout','empty','refused']) {
    const a=q.begin(x,{...p,group}), b=q.begin(x,{...p,group,type:'AAAA'});
    assert.ok(q.accept({...b,state}));
    assert.ok(q.accept({...a,state}));
    assert.ok(!q.accept({...a,state}));
    assert.equal(q.read().AAAA.upstream,'unknown');
    assert.equal(q.read().A.businessVerified,false);
}
const old=q.begin(x,p);
q.begin(x,{...p,domain:'other.invalid'});
assert.equal(q.accept({...old,state:'ok'}),false);
for(const bad of ['','a..b','https://demo.invalid','@example.org','localhost']) assert.equal(q.begin(x,{...p,domain:bad}),null);
for(const blocked of [{online:false},{spaceReady:false},{toolReady:false},{cacheRequired:true}]) assert.equal(q.begin({...x,...blocked},p),null);
assert.equal(M.restart({...x,running:true,dnsmasq:'replaced'}),null);
assert.equal(M.restart({...x,running:true,dnsmasq:'active'}).revision,5);
const log=M.logs(1000);
for(const [i,source] of M.sources.entries()) {
    log.select(source);
    const stale=log.poll(), r=log.poll();
    const row={seq:1,at:10,version:5,event:'success',raw:'private.invalid',client:'hidden'};
    assert.ok(!log.accept({...stale,rows:[row]}));
    assert.ok(log.accept({...r,rows:[row,row,{...row,seq:2,event:'unknown raw'}]}));
    assert.equal(log.read().items.length,1);
    assert.equal(log.download(0,10)?.action,[undefined,undefined,6,7,10,11][i]);
    assert.doesNotMatch(JSON.stringify(log.read())+JSON.stringify(log.download(0,11)),/private|hidden/);
    log.pause(true);assert.equal(log.poll(),null);
}
log.select('foreign');assert.equal(log.read().status,'paused');
log.pause(false);assert.equal(log.poll().cursor,1);
log.accept(log.poll());assert.equal(log.download(0,10),null);
console.log('PASS #103 logs');
