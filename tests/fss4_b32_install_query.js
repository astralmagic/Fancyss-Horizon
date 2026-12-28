'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const cp = require('node:child_process');
const T = require('../fancyss/res/fss4-transport');
const {createHash} = require('node:crypto');

async function main() {
    const id='123-456', version='4.0';
    let response={v:1,method:'install.query',kind:'response',data:{requestId:id,version,
        originalEnabled:false,phase:'returned',registration:'verified',service:'disabled',communication:'pending',
        current:false,filesNow:'verified',registrationNow:'verified',websocketNow:'listening',writes:0,nextAction:'reconcile'}};
    let calls=0;
    const opts={httpPost:(_url,body)=>{
        calls++;
        assert.equal(body.fields,'');
        assert.deepEqual(body.params,['install-query',id]);
        return response;
    }};
    assert.equal(await T.queryInstall('../last',opts),null);
    assert.equal(calls,0);
    assert.equal((await T.queryInstall(id,opts)).websocketNow,'unknown');
    response.data.requestId='456-789';
    assert.equal(await T.queryInstall(id,opts),null);
    if (process.platform !== 'linux') return;

    const root=fs.mkdtempSync('/tmp/fss4-install-');
    try {
        const ks=root+'/jffs/.koolshare', dir=ks+'/configs/fancyss/install-v1';
        const put=(file,value,mode=0o600)=>{
            fs.mkdirSync(require('node:path').dirname(file),{recursive:true,mode:0o700});
            fs.writeFileSync(file,value,{mode});
        };
        const sum=createHash('md5').update('config').digest('hex');
        const installer=fs.readFileSync('fancyss/install.sh','utf8');
        const fn=installer.match(/^install_checkpoint\(\)\{[\s\S]*?^\}/m)[0].replaceAll('/koolshare',ks);
        const run=(task,stage)=>cp.spawnSync('sh',['-c',fn+'\ninstall_id='+task+' PLVER=4.0 ENABLE=0 payload_sum='+sum+
            '\ninstall_checkpoint '+stage+' verified disabled pending'],{encoding:'utf8'});
        assert.equal(run(id,'prepared').status,0);
        assert.notEqual(run(id,'prepared').status,0);
        assert.equal(run(id,'returned').status,0);
        put(ks+'/ss/ssconfig.sh','config');
        put(ks+'/ss/version',version);
        put(root+'/bin/dbus','#!/bin/sh\n[ "$1" = get ] || exit 1\ncase "$2" in ss_basic_enable) cat "$FSS4_TEST_ROOT/intent";; *version*) echo 4.0;; *_install) echo 4;; *_name) echo shadowsocks;; esac\n',0o700);
        const env={...process.env,FSS4_SKIP_BASE_SH:'1',FSS4_TEST_MODE:'1',FSS4_TEST_ROOT:root,
            PATH:root+'/bin:'+process.env.PATH};
        function query(key=id) {
            const out=cp.execFileSync('busybox',['ash','fancyss/scripts/ss_fss4_bridge.sh','123','install-query',key],{env,encoding:'utf8'});
            return JSON.parse(Buffer.from(out.trim(),'base64url').toString());
        }
        const boot='/proc/sys/kernel/random/boot_id';
        put(root+boot,fs.readFileSync(boot));
        put(root+'/intent','0');
        const first=query().data;
        assert.equal(first.bootRelation,'same');
        put(root+boot,'00000000-1111-2222-3333-444444444444');
        assert.equal(query().data.bootRelation,'changed');
        assert.equal(query().data.interrupted,false);
        assert.ok(!JSON.stringify(query()).includes('1111-2222'));
        assert.equal(first.current,true);
        assert.equal(first.enableNow,'disabled');
        assert.equal(first.xrayNow,'unknown');
        assert.equal(first.filesNow,'verified');
        assert.equal(first.registrationNow,'verified');
        assert.equal(first.websocketNow,'unknown');
        put(ks+'/bin/websocketd','ws',0o700);
        put(root+'/var/run/fancyss-websocketd.pid','88');
        put(root+'/proc/net/tcp','0: 00000000:0323 0 0A 0 0 0 0 0 1234\n');
        put(root+'/proc/88/stat','88 (websocketd) '+Array(20).fill('1').join(' '));
        fs.symlinkSync(ks+'/bin/websocketd',root+'/proc/88/exe');
        fs.mkdirSync(root+'/proc/88/fd');
        fs.symlinkSync('socket:[9999]',root+'/proc/88/fd/3');
        assert.equal(query().data.websocketNow,'unknown');
        fs.symlinkSync('socket:[1234]',root+'/proc/88/fd/4');
        assert.equal(query().data.websocketNow,'listening');
        const tcp=root+'/proc/net/tcp', tcp6=root+'/proc/net/tcp6';
        put(tcp6,'1: 00000000:0323 0 0A 0 0 0 0 0 3123\n');
        assert.equal(query().data.websocketNow,'unknown');
        put(tcp6,'');
        put(root+'/proc/92/comm','xray\n');
        put(root+'/proc/92/stat','92 (xray) '+'2 '.repeat(20));
        fs.mkdirSync(root+'/proc/92/fd');
        fs.symlinkSync('/data/xray',root+'/proc/92/exe');
        fs.symlinkSync('socket:[301]',root+'/proc/92/fd/3');
        fs.symlinkSync('socket:[302]',root+'/proc/92/fd/4');
        fs.appendFileSync(tcp,'2: 0100007F:2765 0 0A 0 0 0 0 0 301\n3: 0100007F:5BA0 0 0A 0 0 0 0 0 302\n');
        put(root+'/intent','1');
        const drift=query().data;
        assert.equal(drift.enableNow,'enabled');
        assert.equal(drift.originalEnabled,false);
        assert.equal(drift.xrayNow,'listening');
        assert.doesNotMatch(JSON.stringify(drift),/socket:|\/data|\/proc/);
        fs.unlinkSync(root+'/proc/92/fd/4');
        assert.equal(query().data.xrayNow,'unknown');
        put(root+'/bin/sleep','#!/bin/sh\necho 0 > "$FSS4_TEST_ROOT/intent"\n',0o700);
        assert.notEqual(query().kind,'response');
        put(ks+'/ss/ssconfig.sh','changed');
        assert.equal(query().data.filesNow,'unknown');
        assert.equal(run('999-2','prepared').status,0);
        assert.equal(query('999-2').data.interrupted,true);
        put(dir+'/777-8','777-8 4.0 0 '+sum+' prepared pending pending pending');
        assert.equal(query('777-8').data.bootRelation,'unknown');
        const prev=query().data;
        assert.equal(prev.requestId,id);
        assert.equal(prev.current,false);
        assert.equal(prev.enableNow,'unknown');
        assert.equal(prev.xrayNow,'unknown');
        assert.equal(prev.websocketNow,'unknown');
        fs.unlinkSync(dir+'/'+id);
        fs.symlinkSync(dir+'/latest',dir+'/'+id);
        assert.notEqual(query().kind,'response');
    } finally { fs.rmSync(root,{recursive:true,force:true}); }
}
main().then(()=>console.log('PASS #126 install receipt readback')).catch(e=>{console.error(e);process.exitCode=1;});
