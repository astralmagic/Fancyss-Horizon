// #298. Read the real snapshot and backup codecs through an isolated browser.
'use strict';
const assert=require('node:assert/strict');
const fs=require('node:fs');
const vm=require('node:vm');
const crypto=require('node:crypto');
const {createMiniWindow}=require('./fss4_dom_harness.js');
const UX=require('../fancyss/res/fss4-ux.js');
const B=require('../fancyss/res/fss4-backup-ui.js');
for (const section of ['fields','maintenance']) {
    vm.runInNewContext(fs.readFileSync(require.resolve('../fancyss/res/fss4-ux-'+section+'.js'),'utf8'),{window:{Fss4UX:UX}});
}
const secret="fixture'$(echo not-executed) 密钥";
const ephemeral='ephemeral-not-for-backup';
function fixture({schema=2,edit,hold=false}={}) {
    const {win,doc}=createMiniWindow({hash:'#backup'});
    const ss={ss_basic_enable:'1',ss_basic_version_local:'4.0.0-dev.41',ss_basic_mode:'7',ss_basic_shunt_default_node:'2',
        ss_reboot_check:'1',ss_basic_time_min:'5',ss_basic_time_hour:'4',ss_online_links:'secret-subscription',
        ss_subprof_ids:'abc,old.v1-2','ss_subprof_old.v1-2':B.b64EncodeUtf8('{"id":"old.v1-2"}'),ss_subprof_abc:B.b64EncodeUtf8('{"id":"abc"}'),ss_subprof_abc_state:ephemeral,
        ss_acl_default_port:'80,443',ssconf_basic_node:'1',ss_basic_action:ephemeral,ss_basic_status:ephemeral,
        ss_basic_password:ephemeral,ss_node_table_password:ephemeral,ss_subscribe_profile_payload:ephemeral,
        ss_fss4_token:ephemeral,ssid_wireless:ephemeral,ss_basic_token:ephemeral};
    const fss={fss_data_schema:String(schema),fss_data_legacy_snapshot:ephemeral};
    if (schema===2) {
        Object.assign(fss,{fss_node_current:'1',fss_node_order:'2,1',fss_node_next_id:'3'});
        for (const id of ['1','2']) fss['fss_node_'+id]=B.b64EncodeUtf8(JSON.stringify({_schema:'2',_id:id,_uid:'u'+id,
            _identity:'i'+id,name:'node-'+id,type:'0',password:secret,server:'node.invalid',port:'443',latency:ephemeral,_rev:ephemeral}));
    } else {
        for (const id of ['1','2']) {
            ss['ssconf_basic_name_'+id]='node-'+id;
            ss['ssconf_basic_type_'+id]='0';
            ss['ssconf_basic_password_'+id]=B.b64EncodeUtf8(secret);
        }
    }
    const requests=[],downloads=[],revoked=[];
    let blob,waiting;
    Object.assign(win,{Fss4BackupUi:B,Fss4Nav:require('../fancyss/res/fss4-nav.js'),Fss4CronCore:require('../fancyss/res/fss4-cron-core.js'),
        Fss4Maintenance:require('../fancyss/res/fss4-maintenance.js'),db_ss:{...ss},db_fss:{...fss},
        requestAnimationFrame:fn=>fn(),scrollTo:()=>{},Uint8Array,Blob,
        URL:{createObjectURL(b){blob=b;return 'blob:temporary';},revokeObjectURL(u){revoked.push(u);}},
        FileReader:class {readAsArrayBuffer(file){this.result=Uint8Array.from(file.bytes).buffer;this.onload();}},
        $:{ajax(r) {
            requests.push([r.type,r.url]);
            if (edit) edit(ss,fss,r,requests.length);
            const data=r.url==='/_api/ss'?ss:r.url==='/_api/fss_data'?{fss_data_schema:String(schema)}:r.url==='/_api/fss_node'?fss:
                r.url==='/_api/ss_acl'?{ss_acl_default_port:'80,443'}:null;
            const resume=()=>data?r.success({result:[{...data}]}):r.error();
            if (hold && requests.length===1) waiting=resume;
            else resume();
        }}});
    const make=doc.createElement.bind(doc);
    doc.createElement=function(tag) {
        const e=make(tag);
        if (tag==='a') e.click=()=>downloads.push([e.getAttribute('download'),e.href]);
        return e;
    };
    const host=doc.createElement('div');
    doc.body.appendChild(host);
    const u=UX.create(win,host);
    u.set('ss_basic_mode','2',{base:'7',page:'rules'});
    win.setTimeout=fn=>fn();
    function click(label) {
        const el=doc.body.getElementsByTagName('button').find(b=>b.textContent===label);
        assert.ok(el,label+' missing on '+doc.body.textContent.slice(-220));
        el.click();
    }
    function inspect(text,opts) {
        return B.inspectBackupPreflight(text,{currentKv:{...ss,...fss},pkgType:'full',storeSchema:schema,...opts});
    }
    function safe() {
        assert.equal(u.get('ss_basic_mode'),'2');
        assert.doesNotMatch(doc.body.textContent+JSON.stringify(u.items()),/fixture|secret-subscription|not-for-backup|not-executed/);
        assert.ok(requests.every(([method,url])=>method==='GET' && /^\/_api\/(ss|fss_data|fss_node|ss_acl)$/.test(url)));
    }
    return {click,inspect,safe,requests,downloads,revoked,text:()=>doc.body.textContent,blob:()=>blob,resume:()=>waiting(),win,u};
}
async function points(){
    const t=fixture(), calls=[], storage=new Map(), digest='b'.repeat(64);
    const summary={version:'4.0.0-dev.41',schema:2,edition:'full',arch:'hnd',nodes:2,fields:27,missing:0,legacySplit:true};
    const tick=()=>new Promise(resolve=>setImmediate(resolve));
    t.win.crypto=crypto.webcrypto;
    t.win.sessionStorage={getItem:k=>storage.get(k),setItem:(k,v)=>storage.set(k,v),removeItem:k=>storage.delete(k)};
    t.u.state.checkpoint=async (op,payload)=>{
        calls.push([op,{...payload}]);
        const {requestId}=payload;
        if(op==='preview')return {requestId,state:'ready',writes:0,summary,digest,rotates:true};
        if(op==='confirm')throw Error('lost');
        return {requestId,state:'verified',summary,created:1790000000,compatible:true,matches:requestId!=='CK_previous'};
    };
    t.u.render();
    assert.equal(calls.length,0);
    t.click('创建恢复点');await tick();
    assert.match(t.text(),/仅保留最近两份/);
    assert.match(t.text(),/仅包含已保存配置，含节点密钥和订阅地址。不会切换出口/);
    t.click('取消');
    assert.deepEqual(calls.map(c=>c[0]),['preview']);
    t.click('创建恢复点');await tick();
    t.click('确认创建');
    assert.equal([...storage.values()][0],calls[1][1].requestId);
    await tick();
    assert.deepEqual(calls.map(c=>c[0]),['preview','preview','confirm','query']);
    assert.deepEqual(calls[2][1],{...calls[1][1],digest});
    assert.deepEqual(calls[3][1],calls[1][1]);
    assert.match(t.text(),/本机恢复点已核验/);
    assert.equal(storage.size,0);
    t.click('核验上一份');await tick();
    assert.deepEqual(calls.at(-1),['query',{requestId:'CK_previous'}]);
    assert.match(t.text(),/配置已变化/);
    t.u.state.checkpoint=async ()=>({error:'CORRUPT'});
    t.click('核验最近一份');await tick();
    assert.match(t.text(),/恢复点校验失败/);
    assert.doesNotMatch(t.text(),/配置已变化/);
    assert.equal(t.requests.length,0);
    assert.equal(t.downloads.length,0);
    assert.doesNotMatch(JSON.stringify(calls),/secret|fixture|node-1|ss_basic/);
    t.safe();
}
async function run() {
    await points();
    for (const schema of [1,2]) for (const json of [true,false]) {
        const t=fixture({schema});
        const button=json?'导出 JSON 配置':'导出兼容格式';
        assert.equal(t.requests.length,0);
        t.click(button);
        assert.equal(t.requests.length,8);
        assert.match(t.text(),/未加密/);
        assert.ok(!t.blob());
        t.safe();
        t.click('取消');
        assert.ok(!t.blob());
        t.click(button);
        const summary=t.text();
        t.click('确认下载');
        assert.deepEqual(t.downloads,[[json?'ssconf_backup_v2.json':'ssconf_backup.sh','blob:temporary']]);
        assert.deepEqual(t.revoked,['blob:temporary']);
        const raw=await t.blob().text();
        assert.ok(summary.includes(crypto.createHash('sha256').update(raw).digest('hex')));
        assert.ok(raw.includes('secret-subscription'));
        assert.ok(!raw.includes(ephemeral));
        assert.doesNotMatch(raw,/ss_basic_enable|ss_subscribe_profile_payload/);
        const parsed=B.inspectBackupPreflight(raw,{currentKv:{},pkgType:'full',storeSchema:schema});
        assert.ok(parsed.readable);
        assert.equal(parsed.summary.nodeCount,2);
        assert.equal(parsed.summary.current,'1');
        assert.equal(parsed.summary.fallback,'2');
        assert.match(raw,/ss_subprof_old\.v1-2/);
        if (json) {
            const doc=JSON.parse(raw);
            assert.equal(doc.nodes[0].password,secret);
            assert.equal(doc.global.ss_basic_mode,'7');
            assert.equal(doc.global.ss_basic_time_min,'5');
            assert.ok(doc.global.ss_subprof_abc);
            assert.ok(doc.global['ss_subprof_old.v1-2']);
            assert.equal(doc.acl.ss_acl_default_ports,'80,443');
            if (schema===2) {
                assert.equal(doc.nodes[0]._identity,'i2');
                assert.deepEqual(doc.node_order,['2','1']);
            }
        } else {
            assert.ok(raw.includes(B.b64EncodeUtf8(secret)));
            assert.match(raw,/dbus set ss_acl_default_port='80,443'/);
        }
        const pf=t.inspect(raw);
        assert.ok(pf.ok && pf.readable && pf.allowed);
        assert.equal(pf.businessWrites,0);
        assert.equal(pf.writes,0);
        assert.equal(pf.fileDigest,crypto.createHash('sha256').update(raw).digest('hex'));
        assert.equal(pf.summary.nodeCount,2);
        assert.equal(t.requests.length,16);
        t.safe();
    }
    for (const edit of [
        (ss,fss,r,n)=>{if(n>4) ss.ss_basic_time_min='6';},
        (ss,fss)=>{fss.fss_node_1='malformed';},
        (ss,fss)=>{delete fss.fss_node_2;},
        (ss,fss)=>{fss.fss_node_1=fss.fss_node_2;},
        (ss,fss)=>{fss.fss_node_current='9';},
        (ss)=>{ss.ss_acl_default_port='53';},
        (ss)=>{ss.ss_subprof_ids='abc,abc';},
        (ss)=>{ss.ss_subprof_ids='bad;key';ss['ss_subprof_bad;key']='x';},
        (ss)=>{delete ss.ss_subprof_abc;}
    ]) {
        const t=fixture({edit});
        t.click('导出 JSON 配置');
        assert.match(t.text(),/无法导出/);
        assert.ok(!t.blob());
        t.safe();
    }
    const stop=fixture({hold:true});
    stop.click('导出 JSON 配置');
    stop.click('取消');
    stop.resume();
    assert.doesNotMatch(stop.text(),/确认下载/);
    assert.ok(!stop.blob());
    stop.safe();
    const invalid=fixture();
    const bad=invalid.inspect('#!/bin/sh\ndbus set ss_basic_mode=7\necho not-executed');
    assert.equal(bad.ok,false);
    assert.equal(bad.readable,false);
    assert.equal(bad.allowed,false);
    assert.equal(bad.writes,0);
    assert.equal(invalid.requests.length,0);
    invalid.safe();
    console.log('native private backup download, preflight and cancellation passed');
}
run().catch(error=>{console.error(error);process.exitCode=1;});
