'use strict';
const assert=require('node:assert/strict'),fs=require('node:fs'),crypto=require('node:crypto');
const {makeRouterEnv}=require('./fss4_transport');
const T=require('../fancyss/res/fss4-transport');
const encode=v=>Buffer.from(JSON.stringify(v)).toString('base64');
const hash=s=>crypto.createHash('sha256').update(s).digest('hex');
function fixture(name, schema=2) {
    const rules=[{id:'netflix',target_node_id:'1',target_node_identity:'a',preset:'netflix',enabled:'1',
        ipv6_mode:'node',ipv6_node_id:'3',hidden:'kept'}, {id:'ai',preset:'ai',target_node_id:'2'}];
    const kv={ss_basic_mode:'7',ss_basic_shunt_rules:encode(rules),fss_data_schema:String(schema),
        ss_basic_proxy_ipv6:'1',ssconf_basic_node:'1',fss_node_current:'1',fss_node_order:'1,2,3'};
    function node(id,identity){
        const blob=encode({_schema:2,_id:id,_identity:identity,type:'4',_b64_mode:'raw',port:'443',xray_network:'ws',xray_uuid:'lab-'+id,name:'Lab '+id,server:'hidden.invalid',password:'secret'});
        if(schema===2)kv['fss_node_'+id]=blob;
        else {kv['ssconf_basic__identity_'+id]=identity;kv['ssconf_basic_type_'+id]='4';kv['ssconf_basic_name_'+id]='Lab '+id;}
        return {id,uid:'local:'+identity,identity,source:'local',blob:schema===2?hash(blob):''};
    }
    const before=node('1','a'),after=node('2','b'),six=node('3','c');
    const payload={requestId:'RT_'+name+'_01234567',rule:'netflix',base:hash(kv.ss_basic_shunt_rules),schema,family:4,before,after};
    const env=makeRouterEnv('target-'+name,{kv});
    const root=env.dir;
    env.env.FSS4_TEST_ROOT=root;
    const put=(p,v)=>fs.writeFileSync(root+p,v,{mode:0o700});
    for(const p of ['/proc/22/fd','/proc/net','/koolshare/bin','/koolshare/ss','/koolshare/webs'])fs.mkdirSync(root+p,{recursive:true});
    put('/proc/22/comm','xray\n');
    put('/proc/22/stat',['22','(xray)',...Array(19).fill(1),123].join(' ')+'\n');
    fs.symlinkSync('/data/xray',root+'/proc/22/exe');
    for(const i of [1,2])fs.symlinkSync('socket:['+i+']',root+'/proc/22/fd/'+i);
    put('/proc/net/tcp','0: 0100007F:2765 0:0 0A 0 0 0 0 0 1\n1: 0100007F:5BA0 0:0 0A 0 0 0 0 0 2\n');
    put('/proc/net/tcp6','');
    put('/koolshare/webs/Module_shadowsocks.asp','var PKG_TYPE="full"\n');
    put('/koolshare/ss/xray.json',JSON.stringify({outbounds:[1,2,3].map(i=>({tag:'proxy'+i})),
        routing:{rules:[{ruleTag:'fss_netflix_domain',outboundTag:'proxy1'},{ruleTag:'fss_ai_domain',outboundTag:'proxy2'},{ruleTag:'fss_netflix_domain_v6',outboundTag:'proxy3'}]}}));
    put('/koolshare/bin/xapi-tool',`#!/bin/sh
[ "$1" = routing-list-rule ] || exit 1
jq '{rules:[.routing.rules[]|{rule_tag:.ruleTag,tag:.outboundTag}]}' "$FSS4_TEST_ROOT/koolshare/ss/xray.json"
`);
    put('/koolshare/ss/ssconfig.sh',`#!/bin/sh
set -e
[ "$1" = restart ]
cd "$FSS4_TEST_ROOT"
echo restart >> restarts
[ ! -e fail-both ]
to="$(dbus get ss_basic_shunt_rules|base64 -d|jq -r '.[0].target_node_id')"
[ "$to" != 2 ] || [ ! -e fail-next ]
v6="$(dbus get ss_basic_shunt_rules|base64 -d|jq -r '.[0].ipv6_node_id')"
jq --arg target "proxy$to" --arg v6 "proxy$v6" '.routing.rules[0].outboundTag=$target | .routing.rules[2].outboundTag=$v6' koolshare/ss/xray.json > updated
mv updated koolshare/ss/xray.json
`);
    const opts={httpPost:env.httpPost,wsFactory:env.wsFactory,wsTimeoutMs:30000};
    const client=T.createRouterTransport(opts);
    const call=(action,v=payload)=>client.retarget(action,v);
    const query=()=>call('query',{requestId:payload.requestId});
    return {env,client,opts,kv,call,put,query,payload,rules,six};
}
// The standard fixture models a shunt. Single-node Xray need not expose the API,
// and SSR gives its transparent listener to a separate process.
function singleService(x, kind) {
    const {env,put}=x, hot=kind==='hot', ssr=kind==='ssr';
    const db=env.readDbus(), sock='0: 0100007F:5BA0 0:0 0A 0 0 0 0 0 2\n';
    const node=JSON.parse(Buffer.from(db.fss_node_1,'base64'));
    if (ssr) node.type='1';
    env.writeDbus({...db,ss_basic_mode:'2',ss_basic_status:'1',ss_basic_enable:'1',
        ss_basic_xray_node_hot_switch:hot?'1':'0',fss_node_1:encode(node)});
    put('/proc/net/tcp',sock+'1: 00000000:0D05 0:0 0A 0 0 0 0 0 3\n'+
        (hot?'2: 0100007F:2765 0:0 0A 0 0 0 0 0 1\n':''));
    if (!hot) fs.unlinkSync(env.dir+'/koolshare/bin/xapi-tool');
    if (ssr) {
        fs.mkdirSync(env.dir+'/proc/23/fd',{recursive:true});
        fs.unlinkSync(env.dir+'/proc/22/exe');
        for (const [pid,name] of [[22,'rss-local'],[23,'rss-redir']]) {
            put('/proc/'+pid+'/comm',name+'\n');
            put('/proc/'+pid+'/stat',[pid,'('+name+')',...Array(19).fill(1),123].join(' ')+'\n');
            fs.symlinkSync('/data/'+name,env.dir+'/proc/'+pid+'/exe');
        }
        fs.unlinkSync(env.dir+'/koolshare/ss/xray.json');
        put('/koolshare/ss/ssr.json',JSON.stringify({server:node.server,server_port:443,local_port:3333}));
    } else {
        const config={inbounds:[{port:23456,protocol:'socks',listen:'127.0.0.1'},{port:3333,protocol:'dokodemo-door'}],
            outbounds:[{protocol:'vless',tag:hot?'proxy1':'proxy',settings:{vnext:[{address:node.server,port:443}]}}]};
        if (hot) {
            config.inbounds.push({port:10085,tag:'api-in',listen:'127.0.0.1'});
            config.routing={rules:[{ruleTag:'fss_default',outboundTag:'proxy1'}]};
        }
        put('/koolshare/ss/xray.json',JSON.stringify(config));
    }
    fs.symlinkSync('socket:[3]',env.dir+(ssr?'/proc/23':'/proc/22')+'/fd/3');
}
let uxLoaded=false;
function loadUx() {
    const vm=require('node:vm'), UX=require('../fancyss/res/fss4-ux');
    if (!uxLoaded) {
        uxLoaded=true;
        for(const name of ['fields','nodes','paths','tasks']) {
            const file=require.resolve('../fancyss/res/fss4-ux-'+name);
            vm.runInNewContext(fs.readFileSync(file,'utf8'),{window:{Fss4UX:UX}},{filename:file});
        }
    }
    return {vm, UX};
}
async function journey() {
    const {vm, UX}=loadUx();
    const {createMiniWindow}=require('./fss4_dom_harness');
    const {win,doc}=createMiniWindow({hash:'#rules'}), x=fixture('ui'), saved=new Map(), ops=[];
    const manifest={};
    vm.runInNewContext(fs.readFileSync(require.resolve('../fancyss/res/shunt_manifest.json.js'),'utf8'),manifest);
    Object.assign(win,{
        Fss4Nav:require('../fancyss/res/fss4-nav'), Fss4Nodes:require('../fancyss/res/fss4-nodes'),
        Fss4NodeEditor:require('../fancyss/res/fss4-node-editor'), Fss4Latency:require('../fancyss/res/fss4-latency'),
        Fss4Imports:require('../fancyss/res/fss4-imports'), Fss4Subscribe:require('../fancyss/res/fss4-subscribe'),
        Fss4ShuntRules:require('../fancyss/res/fss4-shunt-rules'), Fss4Dualstack:require('../fancyss/res/fss4-dualstack'),
        SHUNT_PRESET_MANIFEST:manifest.SHUNT_PRESET_MANIFEST, FSS4_REAL_DNS_TRANSPORT_OPTS:x.opts,
        db_ss:x.env.readDbus(),db_fss:x.kv,PKG_TYPE:'full',requestAnimationFrame(fn) {fn();},scrollTo(){},
        crypto:crypto.webcrypto,sessionStorage:{getItem:k=>saved.get(k),setItem:(k,v)=>saved.set(k,v),removeItem:k=>saved.delete(k)},
        $:{ajax(req){assert.equal(req.type,'GET');assert.equal(req.url,'/_api/ss');req.success({result:[x.env.readDbus()]});}},
        Fss4Transport:{createRouterTransport(opts) {
            const c=T.createRouterTransport(opts);
            return {...c,async retarget(action,input) {
                ops.push(action);
                const result=await c.retarget(action,input);
                if(action==='confirm') throw Error('lost confirmation');
                return result;
            }};
        }}
    });
    doc.contains=n=>doc.body.contains(n);
    doc.createElementNS=(ns,tag)=>doc.createElement(tag);
    const root=doc.createElement('div');doc.body.appendChild(root);
    const u=UX.create(win,root);
    const button=name=>doc.body.getElementsByTagName('button').find(b=>(b.getAttribute('aria-label')||b.textContent)===name);
    async function until(f) {
        for(let i=0;i<1200;i++) {if(f())return;await new Promise(resolve=>setTimeout(resolve,50));}
        throw Error('Timed out: '+doc.body.textContent.slice(-340));
    }
    button('编辑 Netflix').click();
    const field=doc.getElementById('ux-shunt_rule_target');
    field.value='2';field._listeners.find(l=>l.type==='change').fn({target:field,currentTarget:field});
    button('加入草稿').click();
    assert.equal(u.items().length,1);
    button('查看变更').click();
    assert.ok(button('应用分流'),doc.body.textContent.slice(-300));
    button('应用分流').click();
    await until(()=>button('确认并应用'));
    button('取消').click();
    assert.deepEqual(x.env.dbusSets(),[]);
    u.set('ss_basic_dns_plan','2',{base:'1',label:'DNS 主方案'});
    button('查看变更').click();
    button('应用此项').click();
    await until(()=>button('确认并应用'));
    const submit=button('确认并应用');
    submit.click();submit.click();
    await until(()=>u.state.receipts().some(t=>!t.pending));
    assert.deepEqual(ops,['preview','preview','confirm','query']);
    assert.equal(x.env.dbusSets().length,1);
    assert.equal(u.state.receipts()[0].result,'分流已应用');
    assert.equal(u.db().ss_basic_shunt_rules,x.env.readDbus().ss_basic_shunt_rules);
    assert.equal(u.items().length,1);
    assert.equal(u.items()[0].key,'ss_basic_dns_plan');
    assert.equal(saved.size,0);
    console.log('PASS editor → cancel → mixed draft → confirm → lost response → query → readback');
}
async function directApplyJourney() {
    const {vm, UX}=loadUx();
    const {createMiniWindow}=require('./fss4_dom_harness');
    const {win,doc}=createMiniWindow({hash:'#home'}), x=fixture('direct'), saved=new Map(), ops=[];
    const manifest={};
    vm.runInNewContext(fs.readFileSync(require.resolve('../fancyss/res/shunt_manifest.json.js'),'utf8'),manifest);
    Object.assign(win,{
        Fss4Nav:require('../fancyss/res/fss4-nav'), Fss4Nodes:require('../fancyss/res/fss4-nodes'),
        Fss4NodeEditor:require('../fancyss/res/fss4-node-editor'), Fss4Latency:require('../fancyss/res/fss4-latency'),
        Fss4Imports:require('../fancyss/res/fss4-imports'), Fss4Subscribe:require('../fancyss/res/fss4-subscribe'),
        Fss4ShuntRules:require('../fancyss/res/fss4-shunt-rules'), Fss4Dualstack:require('../fancyss/res/fss4-dualstack'),
        SHUNT_PRESET_MANIFEST:manifest.SHUNT_PRESET_MANIFEST, FSS4_REAL_DNS_TRANSPORT_OPTS:x.opts,
        db_ss:x.env.readDbus(),db_fss:x.kv,PKG_TYPE:'full',requestAnimationFrame(fn) {fn();},scrollTo(){},
        crypto:crypto.webcrypto,sessionStorage:{getItem:k=>saved.get(k),setItem:(k,v)=>saved.set(k,v),removeItem:k=>saved.delete(k)},
        $:{ajax(req){assert.equal(req.type,'GET');assert.equal(req.url,'/_api/ss');req.success({result:[x.env.readDbus()]});}},
        Fss4Transport:{createRouterTransport(opts) {
            const c=T.createRouterTransport(opts);
            return {...c,async retarget(action,input) { ops.push(action); return c.retarget(action,input); }};
        }}
    });
    doc.contains=n=>doc.body.contains(n);
    doc.createElementNS=(ns,tag)=>doc.createElement(tag);
    const root=doc.createElement('div');doc.body.appendChild(root);
    const u=UX.create(win,root);
    const button=name=>doc.body.getElementsByTagName('button').find(b=>(b.getAttribute('aria-label')||b.textContent)===name);
    async function until(f) {
        for(let i=0;i<600;i++) {if(f())return;await new Promise(resolve=>setTimeout(resolve,50));}
        throw Error('Timed out: '+doc.body.textContent.slice(-340));
    }
    button('编辑 Netflix').click();
    const field=doc.getElementById('ux-shunt_rule_target');
    field.value='2';field._listeners.find(l=>l.type==='change').fn({target:field,currentTarget:field});
    button('立即应用').click();
    await until(()=>button('确认并应用'));
    assert.equal(u.route(),'home','direct apply must keep user on #home');
    button('确认并应用').click();
    await until(()=>u.state.receipts().some(t=>!t.pending));
    assert.deepEqual(ops,['preview','confirm']);
    assert.equal(u.state.receipts()[0].result,'分流已应用');
    assert.equal(u.items().length,0);
    assert.equal(u.route(),'home');
    console.log('PASS direct apply on #home → single modal → confirm → readback');
}
async function run(){
    await journey();
    await directApplyJourney();
    for(const schema of [2,1]){
        const {env,call,query,payload,rules}=fixture('netflix'+schema,schema);
        assert.equal((await call('preview')).state,'ready');
        assert.deepEqual(env.dbusSets(),[]);
        assert.equal((await call('confirm')).state,'applied');
        const actual=JSON.parse(Buffer.from(env.readDbus().ss_basic_shunt_rules,'base64'));
        assert.deepEqual(actual,[{...rules[0],target_node_id:'2',target_node_identity:'b'},rules[1]]);
        assert.equal((await call('confirm')).state,'applied');
        assert.equal((await query()).state,'applied');
        assert.equal(env.dbusSets().length,1);
        assert.equal(fs.readFileSync(env.dir+'/restarts','utf8'),'restart\n');
        assert.equal(fs.statSync(env.txn+'/recovery/retarget.json').mode&511,384);
        for(const op of env.wsCalls)assert.doesNotMatch(op.payload,/hidden.invalid|secret|ss_basic_shunt_rules/);
        assert.equal(env.httpCalls.every(c=>c.fields===''),true);
    }
    {
        const {call,payload,six,env,rules}=fixture('ipv6');
        const v6={...payload,before:six,family:6};
        assert.equal((await call('preview',v6)).state,'ready');
        assert.equal((await call('confirm',v6)).state,'applied');
        assert.deepEqual(JSON.parse(Buffer.from(env.readDbus().ss_basic_shunt_rules,'base64')),
            [{...rules[0],ipv6_node_id:'2',ipv6_node_identity:'b'},rules[1]]);
    }
    for(const bad of ['stale','reused','fault','rollback']){
        const {call,put,env,query,kv}=fixture(bad);
        assert.equal((await call('preview')).state,'ready');
        if(bad==='stale')env.writeDbus({...env.readDbus(),ss_basic_shunt_rules:encode([])});
        if(bad==='reused')env.writeDbus({...env.readDbus(),fss_node_2:kv.fss_node_3});
        if(bad==='fault')put('/fail-next','1');
        if(bad==='rollback')put('/fail-both','1');
        const r=await call('confirm');
        if(['stale','reused'].includes(bad)){
            assert.equal(r.error,bad==='stale'?'STALE_RULES':'IDENTITY_MISMATCH');
            assert.deepEqual(env.dbusSets(),[]);
        }else{
            assert.equal(r.state,bad==='fault'?'restored':'protected');
            assert.equal((await query()).state,r.state);
            assert.equal(env.readDbus().ss_basic_shunt_rules,kv.ss_basic_shunt_rules);
            assert.equal(fs.existsSync(env.txn+'/guard.json'),bad==='rollback');
        }
    }
    console.log('PASS scoped retarget, identity, CAS, duplicate, readback, restore, guard');
}
if(require.main===module)run().then(()=>{
    // Run each suite in a clean Node process so that DOM factories and test
    // router environment overrides cannot leak into another workspace.
    const {execFileSync}=require('node:child_process');
    const failures=[];
    function check(cmd,args){
        try {execFileSync(cmd,args,{stdio:'inherit'});}
        catch(err){failures.push(args.join(' '));console.error(err.message);}
    }
    for (const name of ['fss4_ux_native','fss4_workspace','fss4_rule_edit','fss4_ux_preferences','fss4_ux_parity_audit',
        'fss4_schedule','fss4_ux_archive','fss4_devices','fss4_ux_devices','fss4_family','fss4_ux_local_node','fss4_ux_share',
        'fss4_upstreams','fss4_ux_profiles','fss4_ux_sslinks','fss4_ux_speed','fss4_speed','fss4_tunnel','fss4_rule_update','fss4_sync','fss4_checkpoint','fss4_batch','fss4_core_update','fss4_manual_failover','fss4_ux_repair']) {
        check(process.execPath,[require.resolve('./'+name)]);
    }
    for (const component of ['workspace','rule_edit','local_node','schedule','devices','family','upstreams','profiles','sslinks','speed','runtime','rule_update','sync','checkpoint','restore','core_update','manual_failover']) {
        const script='fancyss/scripts/ss_fss4_'+component+'.sh';
        check('sh',['-n',script]);
        check('busybox',['ash','-n',script]);
    }
    check('sh',['tests/fss4_ux_local_node.sh']);
    assert.deepEqual(failures,[], 'workspace suites failed: '+failures.join(', '));
}).catch(e=>{console.error(e);process.exitCode=1;});
module.exports={fixture,journey,singleService};
