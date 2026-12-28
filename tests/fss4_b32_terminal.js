'use strict';
const assert=require('node:assert/strict');
const D=require('../fancyss/res/fss4-diagnostics');
const now=Date.UTC(2026,9,1), target={domain:'example.invalid',port:443,protocol:'tcp',family:'4'};
const row={request:{url:'https://example.invalid/private?q=confidential',cookies:['hidden']},
    startedDateTime:new Date(now-5000).toISOString(),time:80.2,serverIPAddress:'192.0.2.17',
    response:{status:403,httpVersion:'h2'},timings:{send:0,wait:54,receive:21}};
const read=(entries,t=target)=>D.terminalSummary(JSON.stringify({log:{entries}}),t,now);
const result=read([row,{...row,response:{...row.response,status:200},startedDateTime:new Date(now-7000).toISOString()}]);
assert.deepEqual(result,{matches:2,latest:{at:now-5000,status:403,elapsedMs:80},samePath:false,clientVerified:false,writes:0});
assert.doesNotMatch(JSON.stringify(result),/private|confidential|192\.0|hidden/);
for(const patch of [{domain:'invalid'},{family:'6'},{port:80},{protocol:'udp'}]) {
    assert.equal(read([row],{...target,...patch}).matches,0);
}
for(const patch of [{startedDateTime:new Date(now-300000).toISOString()},{time:5001},{serverIPAddress:'192.0.2.999'},
    {request:{url:'https://example.invalid.example.invalid/'}},{_fromCache:true},{timings:null},
    {response:{...row.response,status:304}},{response:{...row.response,_fetchedViaServiceWorker:true}}]) {
    assert.equal(read([{...row,...patch}]).matches,0);
}
assert.equal(read([{...row,serverIPAddress:'2001:db8::7',response:{status:204,httpVersion:'h3'}}],
    {...target,family:'6',protocol:'udp'}).matches,1);
for (const res of [{_fromMemoryCache:true},{_fromDiskCache:true},{_fromServiceWorker:true},{_transferSize:-1}]) {
    assert.equal(read([{...row,response:{...row.response,...res}}]).matches,0);
}
assert.equal(read([{...row,serverIPAddress:'::ffff:192.0.2.17'}],{...target,family:'6'}).matches,0);
assert.equal(D.terminalSummary('{',target,now),null);
assert.equal(read(Array(4097).fill(null)),null);
async function main(){
    let request,deadline,complete;
    const probe=D.browserControl({AbortController,setTimeout(fn){deadline=fn;},clearTimeout(){},
        fetch(url,opts){request={url,opts};return new Promise(resolve=>{complete=resolve;});}});
    const reply=probe.run();
    assert.equal(request.url,'https://www.google.com/generate_204');
    assert.equal(request.opts.credentials,'omit');
    assert.equal(request.opts.referrerPolicy,'no-referrer');
    assert.equal(request.opts.redirect,'error');
    assert.equal(await probe.run(),'busy');
    complete({type:'opaque',status:0});
    assert.equal(await reply,'opaque');
    const late=probe.run();
    deadline();
    assert.equal(await late,'timeout');
    assert(request.opts.signal.aborted);
    complete({status:204});
    const stopped=probe.run();
    probe.cancel();
    assert.equal(await stopped,'cancelled');
}
main().then(()=>console.log('PASS #91 terminal evidence')).catch(e=>{console.error(e);process.exitCode=1;});
