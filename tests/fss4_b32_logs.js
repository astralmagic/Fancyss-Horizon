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
async function history() {
    const book=M.logs(1000);
    const mock = text=>({status:200,text:()=>Promise.resolve(text)});
    for (const name of M.sources) {
        book.select(name);
        let path;
        const get = (url,options)=>{
            path=url;
            assert.equal(options.method,'GET');
            assert.equal(options.redirect,'error');
            return mock(({foreign:'⌚12:23:34 ➡️ hidden.invalid ⏱ 0 ms 🌎 204 OK ✈️ node',
                domestic:'⌚12:23:34 ➡️ hidden.invalid ⏱ --- ms 🌎 0 failed',
                dig:';; ->>HEADER<<- status: REFUSED, id: 9',resolver:'1 192.0.2.2 mainland_ip! hidden.invalid'})[name] ||
                '【20261227 20:01:02】: 开始检查 hidden.invalid\nXU6J03M6');
        };
        assert.ok(await book.refresh(get,'apple-cn'));
        assert.match(path,/^\/_temp\/[a-z_]+\.txt$/);
        assert.ok(await book.refresh(get,'apple-cn'));
        const view=book.read();
        assert.equal(view.items.length,1);
        assert.equal(view.items[0].version,null);
        assert.doesNotMatch(JSON.stringify([view,book.download(0,Number.MAX_SAFE_INTEGER)]),/hidden|192\.0|node/);
        assert.ok(!await book.refresh(()=>mock('<html>login</html>'),'apple-cn'));
        assert.equal(book.read().status,'failed');
        assert.equal(book.download(0,Number.MAX_SAFE_INTEGER),null);
    }
    book.select('resolver');
    assert.equal(await book.refresh(()=>assert.fail(),'../other'),false);
    book.select('foreign');
    let settle;
    const late=book.refresh(()=>new Promise(r=>{settle=r;}));
    await Promise.resolve();
    book.pause(true); settle(mock(''));
    assert.ok(!await late);
    book.pause(false);
    assert.ok(await book.refresh(()=>mock('')));
    assert.equal(book.read().items.length,0);
}
history().then(()=>console.log('PASS #103 fixed history sources')).catch(e=>{console.error(e);process.exitCode=1;});

const live={...x,bootId:'boot',wanEpoch:3,cacheRequired:true};
const approval=JSON.stringify(M.prepare(live,p));
const tasks=M.dns();
for(const delta of [{runEpoch:8},{bootId:'restart'},{wanEpoch:4},{loadedRevision:8},{bootId:''}])
    assert.equal(tasks.begin({...live,...delta},p,approval),null);
const accepted=tasks.begin(live,p,approval);
assert.ok(accepted);
for(const type of ['constructor','__proto__','toString',['A'],undefined])
    assert.equal(tasks.accept({type,state:'ok'}),false);
for(const delta of [{bootId:'old'},{wanEpoch:4},{group:'cdn'},{type:'AAAA'}])
    assert.equal(tasks.accept({...accepted,...delta,state:'ok'}),false);
assert.ok(tasks.accept({...accepted,state:'ok'}));
const delayed=tasks.begin(live,p,approval);
assert.equal(tasks.begin({...live,online:false},p,approval),null);
assert.equal(tasks.accept({...delayed,state:'ok'}),false);
assert.deepEqual(tasks.read(),{});
async function isolation(){
    const history=M.logs(1000), all=()=>history.download(0,Number.MAX_SAFE_INTEGER);
    history.select('resolver');
    assert.equal(history.accept({id:1,source:'resolver',rows:[]}),false);
    const get=async()=>({status:200,text:async()=>'1 192.0.2.1 mainland_ip! private.invalid'});
    assert.ok(await history.refresh(get,'cdn'));
    assert.equal(all().group,'cdn');
    const next=history.refresh(get,'chnlist');
    assert.equal(history.read().items.length,0);
    assert.equal(all().items.length,0);
    assert.ok(await next);
    assert.equal(all().group,'chnlist');
    assert.equal(await history.refresh(get,'not-a-group'),false);
    assert.equal(all(),null);
    history.select('dig');
    assert.equal(await history.refresh(()=>({status:200,text:async()=>'【20261227 20:01:02】: 更新成功'})),false);
    assert.equal(all(),null);
}
isolation().then(()=>console.log('PASS #103 confirmation, resolver groups and late results')).catch(e=>{console.error(e);process.exitCode=1;});
