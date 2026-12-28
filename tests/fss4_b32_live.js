'use strict';
const assert=require('node:assert/strict');
const fs=require('node:fs');
const cp=require('node:child_process');
const O=require('../fancyss/res/fss4-overview');
const T=require('../fancyss/res/fss4-transport');

async function run(){
    const task={requestId:'101-1',originalEnabled:true,version:'4.0',phase:'prepared',registration:'pending',
        service:'pending',communication:'pending',current:true,bootRelation:'changed',interrupted:true,writes:0,nextAction:'reconcile'};
    const read=()=>T.queryInstall(task.requestId,{httpPost:()=>({v:1,kind:'response',method:'install.query',data:task})});
    assert.equal((await read()).interrupted,true);
    task.phase='returned';
    assert.equal((await read()).interrupted,false);
    delete task.bootRelation;
    assert.equal((await read()).bootRelation,'unknown');
    if(process.platform!=='linux') return;
    for(const script of ['fancyss/ss/websocket','fancyss/scripts/ss_fss4_status_read.sh','fancyss/install.sh']){
        cp.execFileSync('sh',['-n',script]);
        cp.execFileSync('busybox',['ash','-n',script]);
    }
    const root=fs.mkdtempSync('/tmp/fss4-live-');
    try{
        function put(file,body){
            fs.mkdirSync(require('node:path').dirname(root+file),{recursive:true});
            fs.writeFileSync(root+file,body,{mode:0o600});
        }
        put('/var/run/status-tool.pid','81');
        put('/proc/stat','btime '+(Math.floor(Date.now()/1000)-100)+'\n');
        put('/proc/81/stat','81 (status-tool) '+'1 '.repeat(20));
        fs.symlinkSync('/jffs/.koolshare/bin/status-tool',root+'/proc/81/exe');
        put('/proc/81/cmdline',['status-tool','daemon','--state-file','/tmp/upload/ss_status_daemon.json',
            '--foreign-proxy','socks5://127.0.0.1:23456',''].join('\0'));
        const state='/tmp/upload/ss_status_daemon.json';
        const good={name:'foreign4',ok:true,status_code:204,elapsed_ms:80,url:'private'};
        const readSamples=()=>{
            const out=cp.execFileSync('busybox',['ash','-c',[
                '. fancyss/scripts/ss_fss4_runtime.sh',
                '. fancyss/scripts/ss_fss4_status_read.sh',
                'fss4_rt_owner() { echo "proc 1 11 22"; }',
                'fss4_rt_compare() { return 1; }',
                'fss4_runtime_read jq "$FSS4_TEST_ROOT"'
            ].join('\n')],{encoding:'utf8',env:{...process.env,FSS4_TEST_MODE:'1',FSS4_TEST_ROOT:root}});
            assert.doesNotMatch(out,/private|127\.0|status-tool/);
            return O.runtimeReadback(JSON.parse(out)).samples;
        };
        put(state,JSON.stringify({updated_at_ms:Date.now(),results:[good,{name:'china',ok:false,status_code:0}]}));
        let view=readSamples();
        assert.equal(view.source,'daemon');
        assert.equal(view.china,'failed');
        assert.equal(view.foreign4,'ok');
        assert.equal(view.foreign6,'unknown');
        put(state,JSON.stringify({updated_at_ms:Date.now(),results:[good,good]}));
        assert.equal(readSamples().foreign4,'unknown');
        put(state,JSON.stringify({updated_at_ms:Date.now()-11000,results:[good]}));
        assert.equal(readSamples(),undefined);
        fs.utimesSync(root+state,1,1);
        assert.equal(readSamples(),undefined);
    }finally{ fs.rmSync(root,{recursive:true,force:true}); }
}
run().then(()=>console.log('PASS #93 reboot and current status integration')).catch(e=>{console.error(e);process.exitCode=1;});
