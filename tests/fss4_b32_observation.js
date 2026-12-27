'use strict';
const assert = require('node:assert/strict');
const cp = require('node:child_process');
const fs = require('node:fs');
const T = require('../fancyss/res/fss4-transport');
const O = require('../fancyss/res/fss4-overview');

async function main() {
    let calls=0;
    const opts={httpPost:(_,body)=>{
        calls++;
        assert.equal(body.fields,'');
        assert.deepEqual(body.params,['dig-sample','google-cn','AAAA']);
        return {v:1,kind:'response',method:'dig-sample',data:{schema:1,writes:0,group:'google-cn'}};
    }};
    for (const [method,args] of [['query',[]],['router-control',['example.invalid']],['runtime-read',['1']],
        ['dig-sample',['custom','A']],['dig-sample',['cdn','TXT']],['dig-sample',['cdn','A','x']]])
        assert.equal(await T.observe(method,args,opts),null);
    assert.equal(calls,0);
    assert.equal((await T.observe('dig-sample',['google-cn','AAAA'],opts)).group,'google-cn');
    for (const patch of [{method:'router-control'},{kind:'error'},{data:{writes:1,schema:1}}]) {
        assert.equal(await T.observe('runtime-read',[],{httpPost:()=>({v:1,kind:'response',method:'runtime-read',
            data:{schema:1,writes:0},...patch})}),null);
    }
    if (process.platform!=='linux') return;
    for (const name of ['bridge','runtime','control','dig','health','update','update_read']) {
        const path='fancyss/scripts/ss_fss4_'+name+'.sh';
        cp.execFileSync('sh',['-n',path]);
        cp.execFileSync('busybox',['ash','-n',path]);
    }
    const root=fs.mkdtempSync('/tmp/fss4-obs-');
    try {
        const bridge=(...args)=>cp.execFileSync('busybox',['ash','fancyss/scripts/ss_fss4_bridge.sh','456',...args],
            {encoding:'utf8',env:{...process.env,FSS4_TEST_MODE:'1',FSS4_TEST_ROOT:root,FSS4_SKIP_BASE_SH:'1'}}).trim();
        const httpPost=(_,body)=>({result:bridge(...body.params)});
        const view=O.runtimeReadback(await T.observe('runtime-read',[],{httpPost}));
        assert.ok(view && view.owner===null && view.order==='unknown');
        for (const args of [['runtime-read','extra'],['router-control'],['dig-sample','custom','A'],['dig-sample','cdn','AAAA']]) {
            const fault=JSON.parse(Buffer.from(bridge(...args),'base64url'));
            assert.equal(fault.kind,'error');
            assert.equal(fault.data.writes,0);
        }
        assert.deepEqual(fs.readdirSync(root),[]);
    } finally { fs.rmSync(root,{recursive:true,force:true}); }
}
main().then(()=>console.log('PASS #93 fixed bridge commands')).catch(e=>{console.error(e);process.exitCode=1;});
