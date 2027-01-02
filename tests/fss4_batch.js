'use strict';
// Exercise real authenticated WS preview / confirm / query / recovery against
// the private Linux router fixture. No service on a real device is contacted.
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const hash = s => crypto.createHash('sha256').update(s).digest('hex');
const encode = node => Buffer.from(JSON.stringify(node)).toString('base64');
const decode = blob => JSON.parse(Buffer.from(blob,'base64').toString());
const stamp = '1798615902000';
const fields = (name,server,password) => ({type:'5',mode:'2',name,server,port:'443',trojan_uuid:password});
const add = (id,name,server,password) => ({id,before:'',identity:'',uid:'',fields:fields(name,server,password)});
const projection = db => hash(['order','next_id','catalog_ts','config_ts'].map(k=>(db['fss_node_'+k]||'')+'\n').join(''));
const proof = db => hash(Object.keys(db).filter(k=>/^fss_node_([1-9][0-9]*|order|next_id|catalog_ts|config_ts)$/.test(k))
    .sort().map(k=>k+'='+db[k]+'\n').join(''));

function setup(name) {
    const x=require('./fss4_retarget').fixture('batch-'+name);
    const {env}=x;
    const existing={_schema:2,_id:'4',_source:'manual',_source_scope:'local',_b64_mode:'raw',
        _identity:'fixture-four',_rev:4,_created_at:1720000000000,
        ...fields('Existing','old.invalid','old-fixture'),trojan_sni:'previous.invalid'};
    env.writeDbus({...env.readDbus(),fss_node_order:'1,2,3,4',fss_node_next_id:'7',fss_node_4:encode(existing),
        fss_node_catalog_ts:'100',fss_node_config_ts:'201'});
    // Extend only this fixture's DBus adapter. The real workspace must use
    // dbus save KEY, exporting a single node field privately (never argv).
    fs.appendFileSync(env.dir+'/bin/dbus',`
if (args[0]==='save') {
    const key=args[1];
    if (args.length!==2 || !/^fss_node_[1-9][0-9]*$/.test(key) || !process.env[key] ||
        Object.keys(process.env).filter(k=>k.startsWith('fss_node_')).length!==1) process.exit(1);
    const fail=${JSON.stringify(env.dir+'/fail-second')};
    if (key==='fss_node_7' && fs.existsSync(fail)) {fs.unlinkSync(fail);process.exit(1);}
    st[key]=process.env[key];
    fs.writeFileSync(${JSON.stringify(env.dir+'/dbus.json')},JSON.stringify(st));
}
`);
    const rows=[
        {id:'4',before:hash(encode(existing)),identity:'fixture-four',uid:'local:fixture-four',
            fields:fields('Existing','changed.invalid','new-fixture=')},
        add('7','Seven','next.invalid','next-fixture')
    ];
    return {...x,rows,existing};
}
const legacyRows=db=>Object.keys(db).filter(k=>/^ssconf_basic_.+_[1-9][0-9]*$/.test(k) && db[k])
    .sort().map(k=>k+'='+db[k]+'\n').join('');
const legacyProjection=db=>hash([db.fss_node_catalog_ts,db.fss_node_config_ts,legacyRows(db)].join('\n'));
function op(x,rows=x.rows,schema=2) {
    const requestId='UX_'+crypto.randomBytes(12).toString('hex');
    const data={requestId,schema,action:'batchNodes',base:(schema===1?legacyProjection:projection)(x.env.readDbus()),params:{at:stamp,rows}};
    const call=verb=>x.client.nativeAction(verb,verb==='query'||verb==='recover'?{requestId}:data);
    return {requestId,call,async preview() {
        const db=x.env.readDbus();
        const response=await call('preview');
        assert.deepEqual(response,{requestId,action:'batchNodes',state:'ready',writes:0,reload:'no'});
        assert.deepEqual(x.env.readDbus(),db);
    }};
}
function privateResult(env,r) {
    assert.doesNotMatch(JSON.stringify(r),/new-fixture|next-fixture|old-fixture|trojan|\.invalid/);
    assert.doesNotMatch(fs.readFileSync(env.dir+'/dbus.log','utf8'),/set fss_node_[0-9]|new-fixture|next-fixture|old-fixture|eyJ/);
    assert.deepEqual(env.reloads(),[]);
    assert.equal(fs.existsSync(env.dir+'/restarts'),false);
}
async function legacy() {
    const x=require('./fss4_retarget').fixture('batch-legacy',1), {env}=x;
    env.writeDbus({...env.readDbus(),fss_node_catalog_ts:'10',fss_node_config_ts:'20'});
    const original=env.readDbus();
    fs.appendFileSync(env.dir+'/bin/dbus',`
if (args[0]==='save') {
    const key=args[1];
    if (args.length!==2 || !/^ssconf_basic_[A-Za-z0-9_]+_[45]$/.test(key) || !process.env[key] ||
        Object.keys(process.env).filter(k=>k.startsWith('ssconf_basic_')).length!==1) process.exit(1);
    const fail=${JSON.stringify(env.dir+'/fail-second')};
    if (key==='ssconf_basic_name_5' && fs.existsSync(fail)) {fs.unlinkSync(fail);process.exit(1);}
    st[key]=process.env[key];
    fs.writeFileSync(${JSON.stringify(env.dir+'/dbus.json')},JSON.stringify(st));
}
`);
    const rows=[add('4','Four','four.invalid','next-fixture='),add('5','Five','five.invalid','new-fixture')];
    const open=list=>op(x,list||rows,1);
    for(const list of [[rows[1]],[rows[0],{...rows[0],id:'5'}],
        [{...rows[0],before:hash('other'),identity:'other',uid:'local:other'}],
        Array.from({length:5},(_,i)=>add(String(i+4),'Test '+i,'host'+i+'.invalid','key'))]) {
        assert.equal((await open(list).call('preview')).error,'INVALID_REQUEST');
        assert.deepEqual(env.readDbus(),original);
    }
    const race=open();
    await race.preview();
    const changed={...original,ssconf_basic_name_2:'Edited'};
    env.writeDbus(changed);
    assert.equal((await race.call('confirm')).error,'STALE_RULES');
    assert.deepEqual(env.readDbus(),changed);
    env.writeDbus(original);
    const failed=open();
    await failed.preview();x.put('/fail-second','1');
    const undo=await failed.call('confirm');
    assert.equal(undo.state,'restored',JSON.stringify(undo));
    assert.deepEqual(env.readDbus(),original);
    const req=open();
    await req.preview();
    const saved=await req.call('confirm'), db=env.readDbus();
    assert.equal(saved.state,'saved',JSON.stringify(saved));
    assert.equal(saved.nodeHash,hash(legacyRows(db)));
    assert.equal(saved.savedHash,legacyProjection(db));
    assert.equal(db.ssconf_basic_name_4,'Four');
    assert.equal(db.ssconf_basic_trojan_uuid_4,'next-fixture=');
    assert.equal(db.ssconf_basic_name_5,'Five');
    assert.equal(db.fss_node_catalog_ts,'11');
    assert.equal(db.fss_node_config_ts,'21');
    assert.equal(db.ss_basic_shunt_rules,original.ss_basic_shunt_rules);
    assert.deepEqual(await req.call('confirm'),saved);
    assert.deepEqual(await req.call('query'),saved);
    assert.deepEqual(env.readDbus(),db);
    const active=env.txn+'/workspace.active', task=env.txn+'/recovery/ux-'+hash(req.requestId)+'.receipt';
    const marker={...JSON.parse(fs.readFileSync(task,'utf8')),state:'running',savedHash:'',nodeHash:''};
    fs.writeFileSync(active,JSON.stringify(marker),{mode:0o600});
    fs.copyFileSync(active,task);
    env.writeDbus({...original,ssconf_basic_name_4:'Four'});
    const recovered=await req.call('recover');
    assert.equal(recovered.state,'restored',JSON.stringify(recovered));
    assert.deepEqual(env.readDbus(),original);
    privateResult(env,recovered);
    await subscriptionCopy(x,1);
    x.client.close();
    console.log('PASS schema 1 authenticated batch additions, conflicts, readback, recovery and rollback');
}
async function subscriptionCopy(x,schema) {
    const {env}=x, sourceId='1', id=schema===1?'4':'7';
    const profile=schema===1?'group:travel':'travel';
    const raw={type:'4',name:'Original',mode:'2',server:'travel.invalid',port:'443',xray_network:'xhttp',xray_show:'0',
        xray_xhttp_mode:'stream-one',xray_network_security:'tls',xray_network_security_alpn_h3:'1',
        xray_network_path:'/original',xray_uuid:'32670453-c6ed-4028-8389-4194126a5118'};
    const original={...env.readDbus(),ss_basic_shunt_default_node:'1',ss_basic_shunt_default_node_identity:'a'};
    if(schema===1){
        for(const [key,v] of Object.entries({...raw,group:'travel'}))original['ssconf_basic_'+key+'_1']=v;
    }else{
        original.fss_node_1=encode({...raw,_id:'1',_schema:2,_identity:'a',_profile_id:profile,_b64_mode:'raw',
            _source:'subscribe',_source_scope:'profile_travel',_source_url_hash:'private-hash',_rev:13});
    }
    env.writeDbus(original);
    const blob=hash(schema===1?legacyRows(original).split('\n').filter(v=>/_1=/.test(v)).join('\n')+'\n':original.fss_node_1);
    function request(target=id) {
        const requestId='UX_'+crypto.randomBytes(12).toString('hex');
        const data={requestId,schema,action:'localNode',base:(schema===1?legacyProjection:projection)(env.readDbus()),
            params:{id:target,at:stamp,before:'',copyFrom:{id:sourceId,source:profile,identity:'a',uid:profile+':a',blob},
                fields:{type:'4',name:'Copy',xray_network_path:'/changed'}}};
        return verb=>x.client.nativeAction(verb,verb==='query'?{requestId}:data);
    }
    const race=request(), writes=env.dbusSets();
    const initial=await race('preview');
    assert.equal(initial.state,'ready','copy schema '+schema+' '+JSON.stringify(initial));
    const other=schema===1?{...original,ssconf_basic_group_1:'other'}:
        {...original,fss_node_1:encode({...decode(original.fss_node_1),xray_network_path:'/drift'})};
    env.writeDbus(other);
    assert.ok(['INVALID_REQUEST','STALE_RULES'].includes((await race('confirm')).error));
    assert.deepEqual(env.dbusSets(),writes);
    assert.deepEqual(env.readDbus(),other);
    env.writeDbus(original);
    const call=request(), ready=await call('preview');
    assert.equal(ready.state,'ready',JSON.stringify(ready));
    assert.equal(ready.writes,0);
    assert.deepEqual(env.readDbus(),original);
    const saved=await call('confirm');
    assert.equal(saved.state,'saved',JSON.stringify(saved));
    assert.equal(saved.nodeId,id);
    const db=env.readDbus();
    assert.equal(saved.savedHash,(schema===1?legacyProjection:projection)(db));
    if(schema===2){
        const copy=decode(db.fss_node_7);
        assert.equal(saved.nodeHash,hash(db.fss_node_7));
        assert.equal(copy._source,'manual');
        assert.equal(copy._source_scope,'local');
        assert.equal(copy._profile_id,'');
        assert.equal(copy._source_url_hash,'');
        assert.equal(copy._airport_identity,'local');
        assert.equal(copy._uid,undefined);
        assert.equal(copy.group,undefined);
        assert.notEqual(copy._identity,'a');
        assert.equal(copy._rev,1);
        assert.equal(copy.xray_uuid,raw.xray_uuid);
        assert.equal(copy.xray_network_path,'/changed');
        assert.equal(copy.xray_network_security_alpn_h3,'1');
        assert.equal(db.fss_node_order,original.fss_node_order+',7');
    } else {
        assert.equal(db.ssconf_basic_group_4,undefined);
        assert.notEqual(db.ssconf_basic__identity_4,'a');
        assert.equal(db.ssconf_basic_xray_uuid_4,raw.xray_uuid);
        assert.equal(db.ssconf_basic_xray_network_path_4,'/changed');
    }
    for(const key of Object.keys(original))if(!/^fss_node_(order|next_id|config_ts|catalog_ts)$/.test(key))
        assert.equal(db[key],original[key],key);
    assert.deepEqual(await call('query'),saved);
    assert.deepEqual(await call('confirm'),saved);
    assert.equal((await request(String(Number(id)+1))('preview')).error,'INVALID_REQUEST');
    assert.deepEqual(env.readDbus(),db);
    // A path-only copy shares host and credentials with the subscription.
    // Reopening and editing it must not hit the ordinary endpoint collision.
    const before=hash(schema===1?legacyRows(db).split('\n').filter(v=>/_4=/.test(v)).join('\n')+'\n':db.fss_node_7);
    const edit={requestId:'UX_'+crypto.randomBytes(12).toString('hex'),schema,action:'localNode',base:saved.savedHash,
        params:{id,before,at:stamp,fields:{type:'4',name:'Renamed copy'}}};
    const reopened=await x.client.nativeAction('preview',edit);
    assert.equal(reopened.state,'ready','reopen schema '+schema+' '+JSON.stringify(reopened));
    console.log('PASS authenticated subscription copy and reopen, schema',schema);
    assert.deepEqual(env.readDbus(),db);
    assert.doesNotMatch(JSON.stringify([env.wsCalls,env.httpCalls,ready,saved])+fs.readFileSync(env.dir+'/dbus.log','utf8'),
        /32670453|private-hash|travel\.invalid/);
    privateResult(env,saved);
}
async function opaquePeers(schema) {
    const x=schema===1?require('./fss4_retarget').fixture('legacy-opaque',1):setup('opaque');
    const {env}=x, db={...env.readDbus(),fss_node_catalog_ts:'10',fss_node_config_ts:'20'};
    const peers=[
        {type:'4',xray_use_json:'1',xray_json:'{}'},
        {type:'3',v2ray_use_json:'1',v2ray_json:'{}'},
        {type:'7',tuic_json:'{broken'}
    ];
    peers.forEach((p,i)=>{
        const id=String(i+1);
        if(schema===2) db['fss_node_'+id]=encode({...p,_id:id,_schema:2,_identity:'opaque-'+id,_b64_mode:'raw',name:'Custom '+id});
        else for(const [k,v] of Object.entries(p)) db['ssconf_basic_'+k+'_'+id]=k==='tuic_json'?Buffer.from(v).toString('base64'):v;
    });
    const uuid='32670453-c6ed-4028-8389-4194126a5118';
    const rows=[
        {type:'4',server:'one.invalid',port:'443',xray_uuid:uuid,xray_network:'ws',xray_network_security:'tls'},
        {type:'3',server:'two.invalid',port:'443',v2ray_uuid:uuid,v2ray_network:'ws',v2ray_network_security:'tls',v2ray_security:'auto'},
        {type:'7',tuic_server:'three.invalid:443',tuic_uuid:uuid,tuic_password:'fixture',tuic_alpn:'h3'}
    ].map((fields,i)=>({id:String((schema===1?4:7)+i),before:'',identity:'',uid:'',fields:{...fields,mode:'2',name:'New '+i}}));
    env.writeDbus(db);
    await op(x,rows,schema).preview();
    const key=schema===1?'ssconf_basic__dialer_proxy_3':'fss_node_3';
    env.writeDbus({...db,[key]:schema===1?rows[2].id:encode({...decode(db[key]),_dialer_proxy:rows[2].id})});
    assert.equal((await op(x,rows,schema).call('preview')).error,'INVALID_REQUEST');
    assert.deepEqual(env.dbusSets(),[]);
    x.client.close();
}
async function run() {
    const copy=setup('copy-subscription');
    await subscriptionCopy(copy,2);
    copy.client.close();
    for(const schema of [1,2]) await opaquePeers(schema);
    const x=setup('mixed'), {env,rows,existing}=x;
    const original=env.readDbus(), request=op(x);
    await request.preview();
    const saved=await request.call('confirm');
    assert.equal(saved.state,'saved',JSON.stringify(saved));
    const db=env.readDbus(), changed=decode(db.fss_node_4), next=decode(db.fss_node_7);
    assert.equal(saved.nodeHash,proof(db));
    assert.equal(saved.savedHash,projection(db));
    assert.equal(db.fss_node_order,'1,2,3,4,7');
    assert.equal(db.fss_node_next_id,'8');
    assert.equal(db.fss_node_catalog_ts,'101');
    assert.equal(db.fss_node_config_ts,'202');
    assert.equal(db.ss_basic_shunt_rules,original.ss_basic_shunt_rules);
    assert.equal(db.fss_node_current,original.fss_node_current);
    assert.equal(db.fss_node_1,original.fss_node_1);
    assert.equal(changed._created_at,existing._created_at);
    assert.equal(changed._rev,5);
    assert.equal(changed.trojan_uuid,'new-fixture=');
    assert.equal(changed.trojan_sni,undefined);
    assert.equal(next.trojan_uuid,'next-fixture');
    assert.notEqual(changed._identity,existing._identity);
    assert.notEqual(next._identity,changed._identity);
    privateResult(env,saved);
    const writes=env.dbusSets();
    assert.deepEqual(await request.call('confirm'),saved);
    assert.deepEqual(await request.call('query'),saved);
    assert.deepEqual(env.dbusSets(),writes);
    // Simulate interrupted publication after the first node was replaced.
    const active=env.txn+'/workspace.active';
    const task=env.txn+'/recovery/ux-'+hash(request.requestId)+'.receipt';
    const marker={...JSON.parse(fs.readFileSync(task,'utf8')),state:'running',savedHash:'',nodeHash:''};
    fs.writeFileSync(active,JSON.stringify(marker),{mode:0o600});
    fs.copyFileSync(active,task);
    env.writeDbus({...original,fss_node_4:db.fss_node_4});
    const recovered=await request.call('recover');
    assert.equal(recovered.state,'restored',JSON.stringify(recovered));
    assert.deepEqual(env.readDbus(),original);
    assert.deepEqual(await request.call('query'),recovered);
    privateResult(env,recovered);
    x.client.close();

    const y=setup('failed'), orig=y.env.readDbus();
    const failure=op(y);
    await failure.preview();
    y.put('/fail-second','1');
    const undo=await failure.call('confirm');
    assert.equal(undo.state,'restored',JSON.stringify(undo));
    assert.deepEqual(y.env.readDbus(),orig);
    assert.deepEqual(await failure.call('query'),undo);
    privateResult(y.env,undo);
    y.client.close();

    const z=setup('rejected'), before=z.env.readDbus();
    const reject=async (list,why)=>{
        assert.equal((await op(z,list).call('preview')).error,'INVALID_REQUEST',why);
        assert.deepEqual(z.env.readDbus(),before);
        assert.deepEqual(z.env.dbusSets(),[]);
    };
    await reject([...rows,rows[1]],'duplicate id');
    await reject([{...rows[0],uid:'local:other'}],'stale uid');
    await reject([{...rows[1],id:'8'}],'wrong allocation');
    await reject([rows[1],{...rows[1],id:'8'}],'duplicate candidate');
    await reject([{...rows[1],fields:{...rows[1].fields,_source:'subscribe'}}],'metadata');
    await reject(Array.from({length:13},(_,i)=>add(String(i+7),'Test '+i,'host'+i+'.invalid','key')),'too many rows');
    z.env.writeDbus({...before,ss_failover_s4_3:'4'});
    const used=await op(z).call('preview');
    assert.equal(used.error,'INVALID_REQUEST');
    z.env.writeDbus(before);
    const race=op(z);
    await race.preview();
    const external={...before,fss_node_4:encode({...existing,_identity:'changed-elsewhere'})};
    z.env.writeDbus(external);
    assert.equal((await race.call('confirm')).error,'INVALID_REQUEST');
    assert.deepEqual(z.env.readDbus(),external);
    assert.deepEqual(z.env.dbusSets(),[]);
    z.client.close();
    await legacy();
    console.log('PASS #282/#283 authenticated batch WS, mixed additions and replacement, conflicts, idempotency, recovery and rollback');
}
if (require.main===module) run().catch(e=>{console.error(e);process.exitCode=1;});
