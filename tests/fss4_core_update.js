'use strict';
// Real WS transport, writer lock, disk, symlinks, and bundled ARM files.
// Only the firmware API, HTTPS endpoint and ARM version output are fixtures.
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const script=fs.readFileSync(require.resolve('../fancyss/scripts/ss_fss4_core_update.sh'),'utf8');
const digest=b=>crypto.createHash('sha256').update(b).digest('hex');
const release='26.11.9', folder='v'+release+'-676eaf6';
const revision='34e5969e8f4149a5ad87b90bdadb8061cfa67a62';
const oldVersion='26.2.6';
assert.ok(script.includes('revision='+revision));
assert.match(script,/--proto '=https'/);
assert.match(script,/--continue-at -/);
assert.doesNotMatch(script,/--insecure|--location|curl -k|killall|ssconfig\.sh|mktemp|command -v|\bid -u\b|\/lts\//);
assert.match(script,/xr_verified "\$stage\/new" && chmod 755/);
assert.match(script,/fss4_br_guard_blocks/);
assert.match(script,/ln "\$stage\/xray" "\$dir\/" && xr_linked/);
assert.match(script,/xr_verified "\$target" && xr_linked &&\s*rm -f "\$target"/);
assert.doesNotMatch(script,/ln -s/);
const bundles={};
for (const [arch,cpu] of [['hnd','armv7'],['hnd_v8','arm64']]) {
    const file=path.join(__dirname,'../binaries/xray',folder,'xray_'+cpu);
    if (!fs.existsSync(file) && process.platform!=='linux') continue;
    const bytes=fs.readFileSync(file), sha=digest(bytes);
    assert.ok(script.includes('cpu='+cpu+'; bytes='+bytes.length+'; expected='+sha),arch+' pinned catalog drift');
    bundles[arch]={file,cpu,sha,bytes};
}
if (process.platform!=='linux') {
    console.log('Core update static boundary passed, Linux required for WS and ARM catalog checks.');
    process.exit(0);
}
const {fixture}=require('./fss4_retarget');
const request=()=>({requestId:'XR_'+crypto.randomBytes(16).toString('hex')});
function setup(name,arch='hnd'){
    const x=fixture('core-'+name), root=x.env.dir;
    const {cpu,sha,file,bytes}=bundles[arch];
    const pkg='4.0.0-dev.41', bin='/koolshare/bin/xray', useData=arch==='hnd_v8';
    fs.mkdirSync(root+'/tmp',{recursive:true});
    fs.mkdirSync(root+'/data',{recursive:true});
    x.put('/proc/mounts','ubi:data /data ubifs rw,relatime 0 0\n');
    x.put('/koolshare/ss/version',pkg+'\n');
    x.put('/koolshare/webs/Module_shadowsocks.asp','var PKG_TYPE="'+(useData?'lite':'full')+'"\nvar PKG_ARCH="'+arch+'"\n');
    x.put('/proc/net/tcp','');
    x.put('/proc/22/comm','other\n');
    x.target=root+(useData?'/data/xray':bin);
    if(useData)fs.symlinkSync('/data/xray',root+bin);
    const old='fixture-older-core\n';
    fs.writeFileSync(x.target,old,{mode:0o755});
    x.env.writeDbus({...x.env.readDbus(),ss_basic_version_local:pkg,ss_basic_enable:'0',ss_basic_status:'0',
        ss_basic_xray_version:oldVersion});
    x.put('/bin/pidof','#!/bin/sh\ncase "$1" in websocketd) exit 0;; xray) [ -f "$FSS4_TEST_ROOT/live" ] || exit 1; echo 22;; *) exit 1;; esac\n');
    // Keep SHA verification real, emulate only -version for known ARM bytes.
    x.put('/bin/env',[
        '#!/bin/sh',
        'if [ "$1" = "-i" ] && [ "$4" = "-version" ]; then',
        '  sum=$(sha256sum "$3") || exit 1',
        '  case "$sum" in',
        '    '+digest(old)+'*) echo "Xray '+oldVersion+' (fixture)";;',
        '    '+sha+'*) echo "Xray '+release+' (fixture)";;',
        '    *) exit 1;;',
        '  esac',
        'else exec /usr/bin/env "$@"; fi',''
    ].join('\n'));
    fs.copyFileSync(file,root+'/source');
    x.put('/koolshare/bin/curl-fancyss',[
        '#!/bin/sh','set -eu','cd "${0%/*}/../.."',
        'out=;resume=0; [ "$1" = -q ]',
        'while [ "$#" -gt 1 ]; do case "$1" in --output) shift; out=$1;; --continue-at) shift; [ "$1" = - ]; resume=1;; esac;shift;done',
        '[ "$1" = "https://raw.githubusercontent.com/astralmagic/Fancyss-Horizon/'+revision+'/binaries/xray/'+folder+'/xray_'+cpu+'" ]',
        'echo "$resume" >> attempts',
        'if [ -e corrupt ];then echo mismatch > "$out"; printf 200; exit; fi',
        'if [ -e timeout ];then head -c 777 source > "$out"; printf 200; exit 28;fi',
        'if [ "$resume" = 1 ];then',
        '  [ ! -e unsupported ] || exit 33',
        '  tail -c +778 source >> "$out";printf 206',
        'else cp source "$out";printf 200;fi',''
    ].join('\n'));
    x.meta={arch,current:oldVersion,version:release,bytes:bytes.length};
    x.active=x.env.txn+'/core-update.active';
    x.staged=root+'/tmp/fss4-core-update-v1/xray-'+cpu;
    x.id=request();
    x.preview=()=>x.client.coreUpdate('preview',x.id);
    x.confirm=p=>x.client.coreUpdate('confirm',{...x.id,digest:p.digest});
    x.query=()=>x.client.coreUpdate('query',x.id);
    x.recover=()=>x.client.coreUpdate('recover',x.id);
    x.attempts=()=>fs.readFileSync(root+'/attempts','utf8').trim().split('\n');
    x.intact=()=>{
        assert.equal(fs.readFileSync(x.target,'utf8'),old);
        assert.equal(x.env.readDbus().ss_basic_xray_version,oldVersion);
        assert.ok(!fs.existsSync(root+'/restarts'));
    };
    return x;
}
async function run(){
    for(const arch of ['hnd','hnd_v8']){
        const x=setup(arch,arch);
        try{
            const before=x.env.readDbus(), root=x.env.dir;
            assert.deepEqual(await x.query(),{error:'NOT_FOUND'});
            assert.deepEqual(await x.client.coreUpdate('preview',{...x.id,url:'forbidden'}),{error:'INVALID_REQUEST'});
            x.env.writeDbus({...before,ss_basic_enable:'1'});
            assert.deepEqual(await x.preview(),{error:'SERVICE_ACTIVE'});
            x.env.writeDbus(before);
            x.put('/live','1');
            assert.deepEqual(await x.preview(),{error:'SERVICE_ACTIVE'});
            fs.unlinkSync(root+'/live');
            x.put('/timeout','1');
            assert.deepEqual(await x.preview(),{error:'DOWNLOAD_FAILED'});
            fs.unlinkSync(root+'/timeout');
            if(arch==='hnd_v8')x.put('/unsupported','1');
            const plan=await x.preview();
            assert.equal(plan.state,'ready',JSON.stringify(plan));
            assert.equal(plan.writes,0);
            assert.deepEqual(plan.summary,x.meta);
            assert.deepEqual(await x.query(),{error:'PENDING'});
            assert.deepEqual(await x.confirm({digest:'0'.repeat(64)}),{error:'REPLAN'});
            x.intact();assert.deepEqual(x.env.dbusSets(),[]);
            const ok=await x.confirm(plan);
            assert.equal(ok.state,'updated',JSON.stringify(ok));
            assert.equal(digest(fs.readFileSync(x.target)),bundles[arch].sha);
            assert.equal(x.env.readDbus().ss_basic_xray_version,release);
            if(arch==='hnd_v8')assert.equal(fs.readlinkSync(root+'/koolshare/bin/xray'),'/data/xray');
            assert.deepEqual(await x.query(),ok);
            assert.deepEqual(await x.confirm(plan),ok);
            assert.deepEqual(await x.confirm({digest:'0'.repeat(64)}),{error:'CONFLICT'});
            assert.equal(x.env.dbusSets().length,1);
            assert.ok(!fs.existsSync(x.active));
            assert.ok(!fs.existsSync(root+'/restarts'));
            x.id=request();
            assert.equal((await x.preview()).state,'current');
            assert.deepEqual(x.attempts(),arch==='hnd'?['0','1']:['0','1','0']);
        }finally{x.client.close();}
    }
    {
        const x=setup('refuse'), root=x.env.dir;
        try{
            x.put('/corrupt','1');
            assert.deepEqual(await x.preview(),{error:'DOWNLOAD_FAILED'});
            fs.unlinkSync(root+'/corrupt');
            const ready=await x.preview();
            assert.equal(ready.state,'ready');
            fs.appendFileSync(x.staged,'changed');
            assert.deepEqual(await x.confirm(ready),{error:'VERIFY_FAILED'});
            x.env.env.FSS4_NOW_EPOCH=String(Number(x.env.env.FSS4_NOW_EPOCH)+181);
            assert.deepEqual(await x.confirm(ready),{error:'REPLAN'});
            x.env.env.FSS4_FREE_BYTES='1';
            assert.deepEqual(await x.preview(),{error:'JOURNAL_SPACE'});
            x.env.env.FSS4_FREE_BYTES='25000000';
            const attempts=x.attempts();
            x.put('/bin/df','#!/bin/sh\nprintf "disk 100 99 1 99%% /tmp\\n"\n');
            assert.deepEqual(await x.preview(),{error:'DOWNLOAD_SPACE'});
            x.put('/bin/df','#!/bin/sh\ncase "$2" in "$FSS4_TEST_ROOT/tmp/fss4-core-update-v1") free=50000;; *) free=1;; esac\necho "disk 60000 1 $free 1% /"\n');
            assert.deepEqual(await x.preview(),{error:'CORE_SPACE'});
            assert.deepEqual(x.attempts(),attempts);
            fs.unlinkSync(root+'/bin/df');
            fs.mkdirSync(root+'/tmp/fancyss_xray_install.lock');
            assert.deepEqual(await x.preview(),{error:'BUSY'});
            fs.rmdirSync(root+'/tmp/fancyss_xray_install.lock');
            x.intact();assert.deepEqual(x.env.dbusSets(),[]);
            fs.unlinkSync(x.target);
            for(const target of [root+'/source','/data/xray\n','../data/xray','/data/elsewhere']){
                fs.symlinkSync(target,x.target);
                assert.deepEqual(await x.preview(),{error:'CORE_UNTRUSTED'});
                assert.equal(fs.readlinkSync(x.target),target);
                fs.unlinkSync(x.target);
            }
            fs.mkdirSync(x.target);
            assert.deepEqual(await x.preview(),{error:'CORE_UNTRUSTED'});
            fs.rmdirSync(x.target);
            fs.writeFileSync(x.target,'',{mode:0o755});
            assert.deepEqual(await x.preview(),{error:'CORE_UNTRUSTED'});
            assert.deepEqual(x.attempts(),attempts);
        }finally{x.client.close();}
    }
    for(const [arch,repair] of [['hnd','missing'],['hnd_v8','dangling']]){
        const x=setup('repair-'+arch,arch), root=x.env.dir, bin=root+'/koolshare/bin/xray';
        try{
            fs.unlinkSync(x.target);
            const before=x.env.readDbus();
            const data=root+'/data/xray';
            let link;
            if (repair==='missing') {
                delete before.ss_basic_xray_version;
                x.env.writeDbus(before);
                x.put('/data/xray','unrelated');
            } else {
                link=fs.lstatSync(bin).ino;
                x.put('/proc/mounts','rootfs / rootfs rw 0 0\n');
                assert.deepEqual(await x.preview(),{error:'CORE_UNTRUSTED'});
                x.put('/proc/mounts','ubi:data /data ubifs rw,relatime 0 0\n');
                fs.symlinkSync(root+'/source',data);
                assert.deepEqual(await x.preview(),{error:'CORE_UNTRUSTED'});
                fs.unlinkSync(data);
            }
            assert.deepEqual(await x.client.coreUpdate('preview',{...x.id,path:'/data/xray'}),{error:'INVALID_REQUEST'});
            assert.ok(!fs.existsSync(root+'/attempts'));
            const plan=await x.preview();
            assert.equal(plan.state,'ready',JSON.stringify(plan));
            assert.deepEqual(plan.summary,{...x.meta,current:'',repair});
            assert.equal(plan.writes,0);
            assert.ok(!fs.existsSync(x.target));
            assert.deepEqual(x.env.readDbus(),before);
            assert.deepEqual(x.env.dbusSets(),[]);
            // The missing target must remain absent until user confirmation.
            assert.deepEqual(await x.confirm({digest:'a'.repeat(64)}),{error:'REPLAN'});
            assert.ok(!fs.existsSync(x.target));
            const reply=await x.confirm(plan);
            assert.equal(reply.state,'updated',JSON.stringify(reply));
            assert.deepEqual(reply.summary,plan.summary);
            assert.deepEqual(await x.query(),reply);
            assert.deepEqual(await x.confirm(plan),reply);
            assert.equal(x.env.dbusSets().length,1);
            assert.equal(digest(fs.readFileSync(x.target)),bundles[arch].sha);
            assert.equal(fs.statSync(x.target).nlink,1);
            assert.ok(!fs.existsSync(x.active));
            assert.deepEqual(x.env.readDbus(),{...before,ss_basic_xray_version:release});
            if (repair==='missing') assert.equal(fs.readFileSync(data,'utf8'),'unrelated');
            else {
                assert.equal(fs.readlinkSync(bin),'/data/xray');
                assert.equal(fs.lstatSync(bin).ino,link);
            }
            assert.deepEqual(x.attempts(),['0']);
            assert.ok(!fs.existsSync(root+'/restarts'));
        }finally{x.client.close();}
    }
    {
        const x=setup('drift'),root=x.env.dir;
        try{
            fs.unlinkSync(x.target);
            const plan=await x.preview();
            assert.equal(plan.state,'ready');
            fs.symlinkSync('/data/xray',x.target);
            assert.deepEqual(await x.confirm(plan),{error:'REPLAN'});
            assert.equal(fs.readlinkSync(x.target),'/data/xray');
            assert.ok(!fs.existsSync(root+'/data/xray'));
            fs.unlinkSync(x.target);
            fs.copyFileSync(root+'/source',x.target);
            fs.chmodSync(x.target,0o755);
            assert.deepEqual(await x.confirm(plan),{error:'REPLAN'});
            assert.equal(digest(fs.readFileSync(x.target)),bundles.hnd.sha);
            assert.deepEqual(x.env.dbusSets(),[]);
            assert.ok(!fs.existsSync(x.active));
        }finally{x.client.close();}
    }
    for(const scenario of ['missing','dangling','foreign','interrupted']){
        const x=setup('rollback-'+scenario,scenario==='dangling'?'hnd_v8':'hnd'),root=x.env.dir;
        try{
            fs.unlinkSync(x.target);
            const before=x.env.readDbus();
            if (scenario==='missing') {
                delete before.ss_basic_xray_version;
                x.env.writeDbus(before);
            }
            // Return an error after registration, with two additional faults:
            // another installer publishes identical bytes, or the service starts.
            fs.appendFileSync(root+'/bin/dbus',[
                "if(args[0]==='set' && args[1]==='ss_basic_xray_version="+release+"'){",
                "  const target="+JSON.stringify(x.target)+";",
                scenario==='foreign'?"  fs.copyFileSync(target,target+'.other');fs.renameSync(target+'.other',target);":"",
                scenario==='interrupted'?"  fs.writeFileSync("+JSON.stringify(root+'/live')+",'1');":"",
                "  process.exit(1);","}",""
            ].join('\n'));
            const plan=await x.preview();
            assert.equal(plan.state,'ready');
            const reply=await x.confirm(plan);
            const held=scenario==='foreign'||scenario==='interrupted';
            assert.equal(reply.state,held?'protected':'restored',JSON.stringify(reply));
            assert.deepEqual(await x.query(),reply);
            assert.equal(fs.existsSync(x.active),held);
            if (scenario==='foreign') {
                const inode=fs.statSync(x.target).ino;
                assert.equal((await x.recover()).state,'protected');
                assert.equal(fs.statSync(x.target).ino,inode);
                assert.equal(x.env.readDbus().ss_basic_xray_version,release);
                assert.ok(fs.existsSync(x.active));
                continue;
            }
            if (scenario==='interrupted') {
                assert.deepEqual(await x.recover(),{error:'SERVICE_ACTIVE'});
                fs.unlinkSync(root+'/live');
                assert.equal((await x.recover()).state,'restored');
                assert.equal((await x.query()).state,'restored');
            }
            if (scenario==='dangling') assert.equal(fs.readlinkSync(root+'/koolshare/bin/xray'),'/data/xray');
            assert.equal(fs.lstatSync(x.target,{throwIfNoEntry:false}),undefined);
            assert.deepEqual(x.env.readDbus(),before);
            assert.ok(!fs.existsSync(x.active));
            assert.ok(!fs.existsSync(root+'/restarts'));
        }finally{x.client.close();}
    }
    for (const changed of [false,true]){
        const x=setup('compensate-'+changed), root=x.env.dir;
        try{
            // Lose the registration acknowledgement after the file swap.
            fs.appendFileSync(root+'/bin/dbus',[
                "if(args[0]==='set' && args[1]==='ss_basic_xray_version="+release+"'){",
                changed?"  st.ss_basic_xray_version='external';fs.writeFileSync("+JSON.stringify(root+'/dbus.json')+",JSON.stringify(st));":"",
                "  process.exit(1);","}",""
            ].join('\n'));
            const plan=await x.preview();
            assert.equal(plan.state,'ready');
            const reply=await x.confirm(plan);
            assert.equal(reply.state,changed?'protected':'restored',JSON.stringify(reply));
            assert.equal(fs.existsSync(x.active),changed);
            assert.deepEqual(await x.query(),reply);
            if(changed){
                assert.deepEqual(await x.client.coreUpdate('preview',request()),{error:'PROTECTED'});
                assert.deepEqual(await x.client.coreUpdate('recover',request()),{error:'PROTECTED'});
                const guard=x.env.txn+'/restore.active';
                fs.writeFileSync(guard,'{}');
                assert.deepEqual(await x.recover(),{error:'PROTECTED'});
                fs.unlinkSync(guard);
                x.env.writeDbus({...x.env.readDbus(),ss_basic_xray_version:release});
                const done=await x.recover();
                assert.equal(done.state,'restored',JSON.stringify(done));
                assert.deepEqual(await x.query(),done);
                assert.ok(!fs.existsSync(x.active));
            }
            x.intact();
        }finally{x.client.close();}
    }
}
run().then(()=>console.log('PASS authenticated core update, pinned ARM bytes, resume, symlink, drift, readback and compensation'),
    e=>{console.error(e);process.exitCode=1;});
