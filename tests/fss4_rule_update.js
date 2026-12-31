'use strict';
const assert=require('node:assert/strict'), fs=require('node:fs'), crypto=require('node:crypto');
const {gzipSync}=require('node:zlib');
const script=fs.readFileSync(require.resolve('../fancyss/scripts/ss_fss4_rule_update.sh'),'utf8');
assert.match(script,/--proto '=https'/);
assert.doesNotMatch(script,/--insecure|--location|curl -k|command -v|\bid -u\b|mktemp|dbus (set|remove)/);
assert.match(script,/\/bin\/sh "\$service" restart/);
assert.match(script,/fss4_br_guard_blocks/);
if(process.platform!=='linux'){
    console.log('ruleUpdate static checks passed. Linux is required for router WS tests.');
    process.exit(0);
}

const {fixture,singleService}=require('./fss4_retarget');
const md5=data=>crypto.createHash('md5').update(data).digest('hex');
const id=()=>({requestId:'RU_'+crypto.randomBytes(16).toString('hex')});
const live='/koolshare/ss/rules/', online='/online/', marker='/rule-update.active';
function setup(name){
    const x=fixture('rule-update-'+name), root=x.env.dir;
    for(const d of [live,online,'/tmp'])fs.mkdirSync(root+d,{recursive:true});
    x.put('/koolshare/bin/curl-fancyss', [
        '#!/bin/sh','set -eu','out=',
        'while [ "$#" -gt 1 ];do if [ "$1" = --output ];then shift;out=$1;fi;shift;done',
        'case "$1" in https://raw.githubusercontent.com/astralmagic/Fancyss-Horizon/lts/rules_ng/*) ;; *) exit 1;;esac',
        'name="${1##*/}"','cd "$FSS4_TEST_ROOT"','echo "$name" >> downloads',
        'cp "online/$name" "$out"','printf 200',''
    ].join('\n'));
    x.put('/koolshare/ss/ssconfig.sh', [
        '#!/bin/sh','set -e','[ "$1" = restart ]','cd "$FSS4_TEST_ROOT"','echo restart >> restarts',
        '[ ! -f fail-both ]','if [ -f fail-first ];then rm fail-first;exit 1;fi',
        'if [ -f stale-first ];then rm stale-first;exit 0;fi',
        "awk '{$22=$22+1;print}' proc/22/stat > proc/22/next",'mv proc/22/next proc/22/stat',''
    ].join('\n'));
    for (const dir of [live,online]){
        const data={};
        for(const key of 'gfwlist chnlist chnroute chnroute6 udplist rotlist white_list black_list block_list apple_china google_china cdn_test adslist'.split(' ')){
            const gz=['gfwlist','chnlist','adslist'].includes(key), file=key+(gz?'.gz':'.txt');
            const changed=dir===online && ['gfwlist','chnroute','adslist'].includes(key);
            const body=gz?gzipSync((changed?'new':'old')+'.invalid\n'):Buffer.from(changed?'10.2.0.0/16\n':'10.1.0.0/16\n');
            data[key]={name:file,md5:md5(body),date:'2026-12-'+(changed?'30':'27')+' 06:18',count:'1'};
            if(key==='chnroute')data[key].count_ip='65536';
            x.put(dir+file,body);
        }
        x.put(dir+'rules.json.js',JSON.stringify(data,null,2));
    }
    x.read=file=>fs.readFileSync(root+file);
    x.calls=file=>fs.existsSync(root+file)?x.read(file).toString().trim().split('\n'):[];
    x.request=id();
    x.preview=()=>x.client.ruleUpdate('preview',x.request);
    x.confirm=entry=>x.client.ruleUpdate('confirm',{...x.request,digest:entry.digest});
    x.query=()=>x.client.ruleUpdate('query',x.request);
    x.active=()=>fs.existsSync(x.env.txn+marker);
    x.noWrites=()=>{
        assert.deepEqual(x.env.dbusSets(),[]);
        assert.deepEqual(x.calls('/restarts'),[]);
        assert.equal(x.read(live+'chnroute.txt').toString(),'10.1.0.0/16\n');
        assert.ok(!x.active());
    };
    return x;
}

async function run(){
    for (const kind of ['plain','hot','ssr','rollback']) {
        const t=setup('single-'+kind);
        singleService(t,kind);
        // An otherwise valid manifest between the old 32 KiB and intended 64 KiB limits.
        if(kind==='plain') t.put(online+'rules.json.js',t.read(online+'rules.json.js').toString().padEnd(40960));
        if(kind==='rollback') t.put('/fail-first','1');
        const plan=await t.preview();
        assert.equal(plan.state,'ready',kind+': '+JSON.stringify(plan));
        t.noWrites();
        const result=await t.confirm(plan);
        assert.equal(result.state,kind==='rollback'?'restored':'applied',kind+': '+JSON.stringify(result));
        assert.equal(t.calls('/restarts').length,kind==='rollback'?2:1);
        assert.equal(t.active(),false);
        assert.deepEqual(await t.query(),result);
        assert.deepEqual(t.env.dbusSets(),[]);
        t.client.close();
    }
    console.log('PASS single-node rule updates, hot switch, SSR, manifest size and rollback');
    const x=setup('enabled');
    assert.deepEqual(await x.client.ruleUpdate('preview',{...x.request,url:'not-allowed'}),{error:'INVALID_REQUEST'});
    x.noWrites();
    assert.deepEqual(x.calls('/downloads'),[]);
    const plan=await x.preview();
    assert.equal(plan.state,'ready',JSON.stringify(plan));
    assert.equal(plan.writes,0);
    assert.deepEqual(plan.files,['gfwlist.gz','chnroute.txt']);
    assert.equal(plan.reload,true);
    assert.match(plan.digest,/^[a-f0-9]{64}$/);
    x.noWrites();
    assert.deepEqual(await x.confirm({digest:'0'.repeat(64)}),{error:'REPLAN'});
    assert.deepEqual(await x.query(),{error:'PENDING'});
    const original=x.read(live+'rules.json.js'), candidate=x.read(online+'gfwlist.gz');
    x.put(online+'gfwlist.gz','changed after preview');
    const applied=await x.confirm(plan);
    assert.equal(applied.state,'applied',JSON.stringify(applied));
    assert.equal(applied.stats.gfwlist.date,'2026-12-30 06:18');
    assert.deepEqual(await x.query(),applied);
    assert.deepEqual(await x.confirm(plan),applied);
    assert.deepEqual(x.calls('/downloads'),['rules.json.js','gfwlist.gz','chnroute.txt']);
    assert.deepEqual(x.calls('/restarts'),['restart']);
    assert.deepEqual(x.env.dbusSets(),[]);
    assert.deepEqual(x.read(live+'gfwlist.gz'),candidate);
    assert.deepEqual(fs.readFileSync(x.env.txn+'/recovery/rules-v1/rules.json.js'),original);
    assert.deepEqual(JSON.parse(x.read(live+'rules.json.js')).adslist,JSON.parse(original).adslist);
    assert.ok(!x.active());
    assert.equal((await x.client.ruleUpdate('preview',id())).state,'unchanged');
    assert.doesNotMatch(JSON.stringify(x.env.wsCalls),/hidden\.invalid|lab-1|rules_ng/);
    x.client.close();

    const y=setup('invalid');
    const remote=y.read(online+'gfwlist.gz');
    y.put(online+'gfwlist.gz','wrong');
    assert.deepEqual(await y.preview(),{error:'DOWNLOAD_FAILED'});
    y.put(online+'gfwlist.gz',remote);
    const ready=await y.preview();
    assert.equal(ready.state,'ready');
    y.put('/tmp/fss4-rule-update-v1/stage/gfwlist.gz','tampered');
    assert.deepEqual(await y.confirm(ready),{error:'STALE_RULES'});
    y.env.env.FSS4_NOW_EPOCH=String(Number(y.env.env.FSS4_NOW_EPOCH)+181);
    assert.deepEqual(await y.query(),{error:'NOT_FOUND'});
    assert.deepEqual(await y.confirm(ready),{error:'REPLAN'});
    y.noWrites();
    y.client.close();

    const z=setup('off');
    z.env.writeDbus({...z.env.readDbus(),ss_basic_enable:'0',ss_basic_status:'0'});
    z.put('/proc/net/tcp','');
    const disabled=await z.preview();
    assert.equal(disabled.reload,false);
    assert.equal((await z.confirm(disabled)).state,'saved');
    assert.deepEqual(z.calls('/restarts'),[]);
    assert.equal(z.read(live+'chnroute.txt').toString(),'10.2.0.0/16\n');
    z.client.close();

    for(const failure of ['fail-first','stale-first','fail-both']){
        const t=setup(failure);
        const manifest=t.read(live+'rules.json.js'), before=t.read(live+'gfwlist.gz');
        const preview=await t.preview();
        assert.equal(preview.state,'ready');
        t.put('/'+failure,'1');
        const result=await t.confirm(preview);
        assert.equal(result.state,failure==='fail-both'?'protected':'restored',JSON.stringify(result));
        assert.equal(t.active(),failure==='fail-both');
        assert.deepEqual(await t.query(),result);
        assert.deepEqual(t.calls('/restarts'),['restart','restart']);
        assert.deepEqual(t.read(live+'rules.json.js'),manifest);
        assert.deepEqual(t.read(live+'gfwlist.gz'),before);
        assert.equal(t.read(live+'chnroute.txt').toString(),'10.1.0.0/16\n');
        if(t.active())assert.deepEqual(await t.client.ruleUpdate('preview',id()),{error:'PROTECTED'});
        assert.deepEqual(t.env.dbusSets(),[]);
        t.client.close();
    }
}
run().then(()=>console.log('ruleUpdate WS bridge, HTTPS staging, confirmation, restart verification, rollback and query passed'),
    err=>{console.error(err);process.exitCode=1;});
