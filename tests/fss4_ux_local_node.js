// Local node editor + URI/YAML batch import validation, security transport and identity guards.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs'), vm = require('node:vm');
const {createHash} = require('node:crypto');
const {createMiniWindow} = require('./fss4_dom_harness');
const UX = require('../fancyss/res/fss4-ux');
for (const part of ['fields','nodes']) {
    const filename = require.resolve('../fancyss/res/fss4-ux-' + part);
    vm.runInNewContext(fs.readFileSync(filename,'utf8'), {window:{Fss4UX:UX}}, {filename});
}
const uuid = '32670453-c6ed-4028-8389-4194126a5118';
const vless = {type:'4',mode:'2',name:'Fixture',server:'demo.invalid',port:'443',xray_uuid:uuid,
    xray_network:'xhttp',xray_xhttp_mode:'stream-one',xray_network_security:'tls',xray_network_security_alpn_h3:'1',
    xray_network_path:'/test',xray_network_security_sni:'example.invalid',xray_encryption:'none'};
const b64 = value=>Buffer.from(value).toString('base64');
function open({route='nodes',node,active=false,lite=false,schema='2'}={}) {
    const hash = route==='imports' ? '#subscriptions' : '#'+route;
    const {win,doc,scheduler} = createMiniWindow({hash}), calls=[], stored=[];
    const ss = {ss_basic_mode:'7'}, fss = {fss_data_schema:schema};
    if (schema==='1') {
        if (node) for (const [key,val] of Object.entries({_identity:'fixture-8',...node}))
            ss['ssconf_basic_'+key+'_8']=['password','naive_pass','tuic_json'].includes(key)?b64(val):val;
        if (active) ss.ssconf_basic_node='8';
    } else {
        fss.fss_node_order=node?'8':'';
        if (node) fss.fss_node_8=b64(JSON.stringify({_id:'8',_schema:2,_b64_mode:'raw',_identity:'fixture-8',
            _source:'manual',_source_scope:'local',...node}));
        if (active) fss.fss_node_current='8';
    }
    Object.assign(win,{Fss4Nav:require('../fancyss/res/fss4-nav'), Fss4Nodes:require('../fancyss/res/fss4-nodes'),
        Fss4NodeEditor:require('../fancyss/res/fss4-node-editor'), Fss4Imports:require('../fancyss/res/fss4-imports'),
        Fss4Dualstack:require('../fancyss/res/fss4-dualstack'), Fss4Subscribe:require('../fancyss/res/fss4-subscribe'),
        db_ss:ss, db_fss:fss, requestAnimationFrame(fn){fn();}, PKG_TYPE:lite?'lite':'full',
        localStorage:{getItem(){},setItem(k,v){stored.push([k,v]);}},
        FileReader:class {readAsText(file) {this.result=file.contents; this.onload({target:this});}}});
    doc.contains = node=>doc.body.contains(node);
    const root = doc.createElement('div');
    doc.body.appendChild(root);
    const u = UX.create(win,root);
    u.state.nativeAction=spec=>calls.push(spec);
    u.state.profileTransportSecure=()=>true;
    u.render();
    if (route === 'imports') u.state.openImportHub('uri');
    function control(label) {
        return Array.from(doc.querySelectorAll('button')).find(b=>b.textContent===label || b.getAttribute('aria-label')===label);
    }
    function click(label) {
        const b = control(label);
        assert.ok(b&&!b.disabled,'missing '+label+' in '+doc.body.textContent.slice(-300));
        b.click();
    }
    function field(k) {return doc.getElementById('ux-local-'+k);}
    function set(k,v,event='input') {
        const input = typeof k==='string' ? (k.startsWith('ux-') ? doc.getElementById(k) : (doc.getElementById('ux-local-'+k) || doc.getElementById('ux-'+k))) : k;
        assert.ok(input,'missing '+k);
        if (typeof v==='boolean') input.checked=v;
        else input.value=v;
        input._listeners.find(l=>l.type===event).fn({target:input});
    }
    function preview() {
        click('保存');
        assert.equal(calls.length,1,doc.body.textContent.slice(-260));
        const spec=calls[0];
        assert.equal(spec.action,'localNode');
        assert.equal(spec.confirm,false);
        assert.match(spec.params.at,/^\d{13}$/);
        assert.doesNotMatch(doc.body.textContent+spec.details.textContent+win.location.hash+
            JSON.stringify(stored)+JSON.stringify(u.items()),/32670453|secret-sample|:\/\//);
        return spec.params;
    }
    function importBtn() { return doc.getElementById('ux-import-submit'); }
    function runBatch(lines) {
        click('清空选择');
        for (const line of lines) set('ux-import-action-'+line,'add','change');
        const b = importBtn();
        assert.ok(b && !b.disabled,'batch submit disabled: '+doc.body.textContent.slice(-240));
        b.click();
        assert.equal(calls.length,1,doc.body.textContent.slice(-240));
        assert.equal(calls[0].action,'batchNodes');
        assert.equal(calls[0].confirm,false);
        return calls[0].params;
    }
    return {u,doc,win,scheduler,calls,control,field,click,set,preview,fss,importBtn,runBatch};
}
{
    const {u,click,doc,field,calls,control}=open({node:vless});
    u.state.profileTransportSecure=()=>false;
    click('新增节点');
    assert.match(doc.body.textContent,/修改密码需要先建立安全连接/);
    assert.ok(field('name') && !field('name').disabled);
    assert.ok(field('xray_uuid').disabled);
    click('保存');
    assert.equal(calls.length,0);
    assert.ok(doc.getElementById('ux-local-error').textContent);
    click('取消');
    doc.getElementById('ux-node-8').click();
    assert.equal(u.route(),'nodes');
    assert.ok(!control('查看参数'));
    click('编辑节点');
    assert.ok(field('xray_uuid').disabled && !field('name').disabled);
    assert.match(doc.body.textContent,/修改密码需要先建立安全连接/);
}
{
    // Unlock flow keeps the in-progress editor draft and unlocks secret fields.
    const {u,click,doc,field,set,scheduler,win}=open({node:vless});
    let profileTransportSecure=false;
    u.state.profileTransportSecure=()=>profileTransportSecure;
    let openedSecure=0;
    u.state.openSecureConnection=()=>{openedSecure++;};
    click('新增节点');
    set('name','Draft node');set('server','draft.invalid');
    click('建立安全连接');
    assert.equal(openedSecure,1);
    profileTransportSecure=true;
    scheduler.advance(1000);
    assert.equal(field('name').value,'Draft node');
    assert.equal(field('server').value,'draft.invalid');
    assert.ok(!field('xray_uuid').disabled);
    assert.equal(u.items().length,0);
    assert.ok(win);
    click('取消');
}
{
    const {u,doc,set,click,calls,importBtn}=open({route:'imports'});
    u.state.profileTransportSecure=()=>false;
    u.state.openImportHub('uri');
    assert.match(doc.body.textContent,/需要先建立安全连接/);
    assert.doesNotMatch(doc.body.textContent,/预检|仅可本地预检/);
    set('submgr_uri_input','ss://'+b64('aes-256-gcm:secret-sample')+'@host.invalid:443#Fixture');
    click('检查链接');
    assert.match(doc.body.textContent,/可导入 1/);
    assert.ok(importBtn().disabled);
    assert.equal(calls.length,0);
    assert.equal(doc.querySelector('a.ux-compat'),null);
}
for (const schema of ['1','2']) {
    const {click,set,preview,calls,doc} = open({schema});
    click('新增节点');
    click('保存');
    assert.ok(doc.getElementById('ux-local-error').textContent);
    assert.equal(calls.length,0);
    for (const k of ['name','server','port','xray_uuid']) set(k,vless[k]);
    for (const k of ['xray_network','xray_xhttp_mode','xray_network_security']) set(k,vless[k],'change');
    set('xray_network_security_alpn_h2',true,'change');
    set('xray_network_security_alpn_h3',true,'change');
    for (const k of ['xray_network_path','xray_network_security_sni']) set(k,vless[k]);
    const {fields,id,before}=preview();
    assert.equal(id,'1');
    assert.equal(before,'');
    for (const [k,v] of Object.entries(vless)) assert.equal(fields[k],v,k);
    assert.equal(fields.xray_network_security_alpn_h2,'0');
}
{
    const {doc,click,set,preview,field,fss,u} = open({node:vless});
    doc.getElementById('ux-node-8').click();
    assert.match(doc.querySelector('.ux-dialog').textContent,/协议参数/);
    click('编辑节点');
    assert.equal(field('xray_uuid').value,'');
    assert.equal(field('xray_xhttp_mode').value,'stream-one');
    assert.equal(field('xray_network_security_alpn_h3').checked,true);
    set('name','Updated');
    const p=preview();
    assert.equal(p.id,'8');
    assert.equal(p.before,createHash('sha256').update(fss.fss_node_8).digest('hex'));
    assert.equal(p.fields.name,'Updated');
    for (const k of ['_identity','_source','xray_uuid','xray_network_path','xray_xhttp_mode']) assert.ok(!(k in p.fields));
    assert.equal(u.route(),'nodes');
}
{
    // Detail stays mounted below pushed editor; cancel pops editor only.
    const {doc,click,field}=open({node:vless});
    doc.getElementById('ux-node-8').click();
    click('编辑节点');
    assert.ok(field('name'));
    click('取消');
    assert.ok(Array.from(doc.querySelectorAll('button')).some(b=>b.textContent==='编辑节点'),'detail modal still visible after closing editor');
}
const subscribed={...vless,xray_show:'0',_source:'subscribe',_source_scope:'profile_p1',_profile_id:'p1',_source_url_hash:'private-hash'};
for (const unsupported of [{xray_show:'1'},{type:'5',trojan_plugin:'ws'},{type:'5',trojan_obfs_host:'cdn.invalid'},
        {type:'8',hy2_port:'20000-30000'},{type:'8',hy2_port:'443,8443'}]) {
    const {doc,control,calls}=open({node:{...subscribed,...unsupported}});
    doc.getElementById('ux-node-8').click();
    assert.ok(!control('编辑本地副本'));
    assert.equal(calls.length,0);
}
for (const schema of ['1','2']) {
    const {doc,win,click,set,field,control,preview,calls,u,fss}=open({schema,active:true,node:
        schema==='2'?subscribed:{...vless,group:'travel'}});
    const source=schema==='2'?'p1':'group:travel';
    const blob=schema==='2'?fss.fss_node_8:u.state.legacyNodeProjection(win.db_ss,'8');
    doc.getElementById('ux-node-8').click();
    assert.ok(!control('编辑节点'));
    click('编辑本地副本');
    assert.equal(field('xray_uuid').value,'');
    assert.match(field('name').value,/本地副本/);
    click('保存');
    assert.match(doc.getElementById('ux-local-error').textContent,/连接参数/);
    assert.equal(calls.length,0);
    set('xray_network_path','/copied');
    const p=preview();
    assert.equal(p.before,'');
    assert.equal(p.id,'9');
    assert.deepEqual({...p.copyFrom},{id:'8',source,uid:source+':fixture-8',identity:'fixture-8',
        blob:createHash('sha256').update(blob).digest('hex')});
    assert.deepEqual({...p.fields},{type:'4',name:'Fixture · 本地副本',xray_network_path:'/copied'});
    assert.equal(calls[0].title,'保存本地副本');
    assert.equal(calls[0].confirm,false);
    assert.match(calls[0].details.textContent,/当前出口与引用.*保持不变/);
    assert.doesNotMatch(JSON.stringify(p),/private-hash|32670453|demo\.invalid/);
    assert.equal(schema==='2'?fss.fss_node_8:u.state.legacyNodeProjection(win.db_ss,'8'),blob);
    calls[0].onSuccess({nodeId:'9'});
    assert.equal(u.route(),'nodes');
    assert.doesNotMatch(win.location.hash,/config/);
}
for(const scenario of ['unsafe','stale','cancel','reconnect']){
    const {doc,click,set,fss,calls,u}=open({node:subscribed});
    if(scenario==='unsafe')u.state.profileTransportSecure=()=>false;
    doc.getElementById('ux-node-8').click();
    click('编辑本地副本');
    if(scenario==='cancel')click('取消');
    else {
        set('server','different.invalid');
        if(scenario==='stale')fss.fss_node_8=b64(JSON.stringify({...subscribed,server:'changed.invalid'}));
        if(scenario==='reconnect'||scenario==='unsafe')u.state.profileTransportSecure=()=>false;
        click('保存');
        assert.match(doc.getElementById('ux-local-error').textContent,/已变化/);
    }
    assert.equal(calls.length,0);
}
for (const opts of [{node:vless,active:true},{node:{...vless,_profile_id:'profile',_source:'subscribe'}},
    {node:{...vless,xray_use_json:'1'}},{node:vless,schema:'1',active:true},{node:{...vless,_identity:''},schema:'1'}]) {
    const {doc,control,calls,click,u}=open(opts);
    assert.ok(control('新增节点'));
    doc.getElementById('ux-node-8').click();
    assert.ok(!control('编辑节点'));
    assert.ok(!control('查看参数'));
    assert.equal(u.route(),'nodes');
    assert.equal(doc.querySelector('a.ux-compat'),null);
    if (opts.active) assert.ok(control('查看方案'));
    if (opts.node._profile_id) assert.ok(control('前往订阅'));
    if (opts.node.xray_use_json) assert.ok(control('新增节点'));
    assert.equal(calls.length,0);
}
const uri='vless://'+uuid+'@demo.invalid:443?type=xhttp&mode=stream-one&security=tls&alpn=h3&path=%2Ftest&sni=example.invalid#Fixture';
for (const schema of ['1','2']) for (const input of [uri,b64(uri),uri+'\n'+uri]) {
    const {doc,click,set,runBatch}=open({route:'imports',schema});
    set('ux-submgr_uri_input',input);click('检查链接');
    const params=runBatch([1]);
    assert.equal(params.rows.length,1);
    const fields=params.rows[0].fields;
    for (const [k,v] of Object.entries(vless)) assert.equal(fields[k],v,k);
}
const vmess='vmess://'+b64(JSON.stringify({v:'2',ps:'Fixture',add:'demo.invalid',port:'443',id:uuid,
    aid:'0',scy:'auto',net:'ws',type:'none',host:'host.invalid',path:'/test',tls:'tls',sni:'peer.invalid'}));
const ssr='ssr://'+b64('demo.invalid:443:origin:aes-256-cfb:plain:'+b64('secret-sample')+'/?remarks='+b64('Fixture'));
const tuic='tuic://'+uuid+':secret-sample@demo.invalid:443?congestion_control=bbr&alpn=h3#Fixture';
for (const schema of ['1','2']) for (const [type,values] of [
    ['0',{server:'host.invalid',port:'443',password:'secret-sample'}],
    ['1',{server:'host.invalid',port:'443',password:'secret-sample',rss_protocol_param:'secret-sample'}],
    ['3',{server:'host.invalid',port:'443',v2ray_uuid:uuid}],
    ['5',{server:'host.invalid',port:'443',trojan_uuid:'secret-sample'}],
    ['6',{naive_server:'host.invalid',naive_user:'tester',naive_pass:'secret-sample'}],
    ['7',{tuic_server:'host.invalid:443',tuic_uuid:uuid,tuic_password:'secret-sample'}],
    ['8',{hy2_server:'host.invalid',hy2_pass:'secret-sample'}],
    ['9',{anytls_server:'host.invalid',anytls_pass:'secret-sample'}]
]) {
    const {click,set,preview}=open({schema});
    click('新增节点');
    set('type',type,'change');
    set('name','Manual');
    for (const [k,v] of Object.entries(values)) set(k,v);
    const {fields}=preview();
    assert.equal(fields.type,type);
    for (const [k,v] of Object.entries(values)) assert.equal(fields[k],v,k);
}
for (const schema of ['1','2']) for (const [type,input,secret] of [
    ['0','ss://'+b64('aes-256-gcm:secret-sample')+'@host.invalid:443#Fixture','password'],
    ['1',ssr,'password'],
    ['3',vmess,'v2ray_uuid'],
    ['5','trojan://secret-sample@host.invalid:443#Fixture','trojan_uuid'],
    ['6','naive+https://fixture:secret-sample@demo.invalid:443#Fixture','naive_pass'],
    ['7',tuic.replace('&alpn=','&udp_relay_mode=quic&alpn='),'tuic_password'],
    ['8','hysteria2://secret-sample@host.invalid:443#Fixture','hy2_pass'],
    ['9','anytls://secret-sample@host.invalid:443#Fixture','anytls_pass']
]) {
    const {doc,click,set,runBatch}=open({route:'imports',schema});
    set('ux-submgr_uri_input',input); click('检查链接');
    const fields=runBatch([1]).rows[0].fields;
    assert.equal(fields.type,type);
    assert.equal(fields[secret],type==='3'?uuid:'secret-sample');
    if (type==='3') assert.equal(fields.v2ray_network_path,'/test');
    if (type==='7') {
        assert.equal(fields.tuic_server,'demo.invalid:443');
        assert.equal(fields.tuic_alpn,'h3');
        assert.equal(fields.tuic_congestion_control,'bbr');
        assert.equal(fields.tuic_udp_relay_mode,'quic');
        assert.ok(!fields.tuic_json);
    }
}
for (const raw of [uri.replace('#Fixture','&unknown=ignored#Fixture'),tuic.replace('#Fixture','&udp_relay_mode=invalid#Fixture')]) {
    const {doc,click,set,calls,importBtn}=open({route:'imports'});
    set('ux-submgr_uri_input',raw); click('检查链接');
    const b=importBtn();
    if (b && !b.disabled) b.click();
    assert.equal(calls.length,0);
    assert.doesNotMatch(doc.body.textContent,/仅可本地预检/);
}
{
    const {doc,click,set,control,calls,fss}=open({node:vless});
    doc.getElementById('ux-node-8').click();
    click('编辑节点');
    set('name','New');
    const originalButton=control('保存');
    fss.fss_node_8=b64(JSON.stringify({...vless,_id:'8',_identity:'replacement',_schema:2,_b64_mode:'raw'}));
    originalButton.click();
    assert.match(doc.getElementById('ux-local-error').textContent,/节点已变化/);
    assert.equal(calls.length,0);
}
for (const schema of ['1','2']) {
    const {doc,click,set,preview,field}=open({schema,node:{name:'Fixture',type:'7',mode:'2',
        tuic_json:JSON.stringify({relay:{server:'demo.invalid:443',uuid,password:'secret-sample',alpn:['h3']}})}});
    doc.getElementById('ux-node-8').click();
    click('编辑节点');
    assert.equal(field('tuic_password').value,'');
    assert.equal(field('tuic_uuid').value,'');
    set('tuic_server','alternate.invalid:8443');
    const {fields}=preview();
    assert.equal(fields.tuic_server,'alternate.invalid:8443');
    assert.ok(!fields.tuic_json && !fields.tuic_password && !fields.tuic_uuid);
}
{
    const {doc,click,set,importBtn}=open({route:'imports',lite:true});
    set('ux-submgr_uri_input','anytls://secret-sample@host.invalid:443#Fixture');
    click('检查链接');
    assert.ok(!importBtn() || importBtn().disabled);
    assert.doesNotMatch(doc.body.textContent,/可导入 [1-9]/);
}
{
    const {doc,click,set,runBatch}=open({route:'imports'});
    click('本地文件');
    const file=doc.getElementById('ux-submgr_yaml_file');
    const contents='proxies:\n  - name: Fixture\n    type: trojan\n    server: test.invalid\n    port: 443\n    password: secret-sample\n';
    file.files=[{name:'local.yml',size:contents.length,contents}];
    set(file,'','change');
    click('检查文件');
    const fields=runBatch([2]).rows[0].fields;
    assert.equal(fields.trojan_uuid,'secret-sample');
}
{
    const {u,win,doc,click,set,preview,field}=open({schema:'1',node:vless});
    const ss=win.db_ss;
    assert.equal(u.state.legacyNodeProjection({ssconf_basic_name_1:'例子',ssconf_basic_node:'2',ssconf_basic_mode_1:'',
        ssconf_basic__identity_1:'a=b=',ssconf_basic_name_2:'Other'}, '1'),
        'ssconf_basic__identity_1=a=b=\nssconf_basic_name_1=例子\n');
    doc.getElementById('ux-node-8').click(); click('编辑节点');
    assert.equal(field('xray_uuid').value,'');
    set('name','Updated');
    const p=preview();
    const raw=Object.keys(ss).filter(k=>k.startsWith('ssconf_basic_')).sort().map(k=>k+'='+ss[k]+'\n').join('');
    assert.equal(p.before,createHash('sha256').update(raw).digest('hex'));
    assert.equal(p.id,'8');
    assert.ok(!p.fields.xray_uuid);
}
{
    const {u,win,click,set,preview}=open({schema:'1',node:vless});
    win.db_ss.ssconf_basic_name_14='Other';
    win.db_ss.ssconf_basic_type_14='0';
    u.render();
    click('新增节点');
    for (const k of ['name','server','port','xray_uuid']) set(k,vless[k]);
    assert.equal(preview().id,'15');
}
{
    const {doc,click,win,u,calls}=open({schema:'1',node:vless});
    Object.assign(win.db_ss,{ssconf_basic_name_12:'Other',ssconf_basic_type_12:'0',ssconf_basic__identity_12:'other'});
    u.render();
    doc.getElementById('ux-node-8').click(); click('删除');
    assert.equal(calls.length,1);
    assert.equal(calls[0].action,'removeNode');
    assert.equal(calls[0].confirm,true);
    const p=calls[0].params;
    assert.equal(p.uid,'local:fixture-8');
    assert.equal(p.identity,'fixture-8');
    assert.equal(p.id,'8');
    assert.equal(p.before,createHash('sha256').update(u.state.legacyNodeProjection(win.db_ss,'8')).digest('hex'));
    assert.doesNotMatch(JSON.stringify(p),/32670453|secret-sample/);
}
{
    const {doc,click,set,win,calls}=open({schema:'1',node:vless});
    doc.getElementById('ux-node-8').click(); click('编辑节点'); set('name','Updated');
    win.db_ss.ssconf_basic__identity_8='replacement';
    click('保存');
    assert.match(doc.getElementById('ux-local-error').textContent,/节点已变化/);
    assert.equal(calls.length,0);
}
console.log('PASS #281 local editor, secure unlock draft, credential retention, identity guards, 9-protocol batch imports');
const wgKey = Buffer.alloc(32,1).toString('base64'), peerKey = Buffer.alloc(32,2).toString('base64');
const wgUri = 'wg://'+encodeURIComponent(wgKey)+'@wire.invalid:51820?publickey='+encodeURIComponent(peerKey)+'&address=10.4.0.2%2F32#Lab';
const mqUri = 'masque://account:secret-sample@mesh.invalid:443?alpn=h2&sni=mesh.invalid#Mesh';
const conf='[Interface]\nPrivateKey = '+wgKey+'\nAddress = 10.4.0.2/32\n[Peer]\nPublicKey = '+peerKey+
    '\nEndpoint = wire.invalid:51820\nAllowedIPs = 0.0.0.0/0, ::/0\n';
for (const schema of ['1','2']) for (const lite of [true,false]) {
    for (const data of [wgUri,mqUri,conf]) {
        const {doc,set,click,runBatch}=open({route:'imports',schema,lite});
        if (data===conf) {
            click('本地文件');
            const input=doc.getElementById('ux-submgr_yaml_file');
            input.files=[{name:'lab.conf',size:conf.length,contents:conf}];
            set(input,'','change');
            click('检查文件');
        } else { set('ux-submgr_uri_input',data); click('检查链接'); }
        assert.equal(doc.querySelector('a.ux-compat'),null);
        const {fields}=runBatch(data===conf?[4]:[1]).rows[0];
        assert.equal(fields.type,'10');
        if (data===mqUri) {
            assert.equal(fields.masque_alpn,'h2');assert.equal(fields.masque_user,'account');
            assert.equal(fields.masque_pass,'secret-sample');
            assert.ok(!fields.wg_secret_key);
        } else {
            assert.equal(fields.wg_secret_key,wgKey);
            assert.equal(fields.wg_public_key,peerKey);
            assert.equal(fields.wg_local_addr,'10.4.0.2/32');
            assert.ok(!fields.masque_user);
        }
        assert.ok(!doc.body.textContent.includes(wgKey));
    }
}
for (const text of [conf.replace('0.0.0.0/0, ::/0','10.0.0.0/8'),conf+'PostUp = unsupported\n',
    mqUri.replace('alpn=h2','alpn=invalid'),wgUri.replace('#Lab','&unknown=1#Lab')]) {
    const {doc,set,click,calls,importBtn}=open({route:'imports'});
    set('ux-submgr_uri_input',text);
    click('检查链接');
    const b=importBtn();
    if (b && !b.disabled) {
        const first=Array.from(doc.querySelectorAll('select')).find(x=>x.id&&x.id.indexOf('ux-import-action-')===0);
        if (first) set(first,'add','change');
        if (!importBtn().disabled) importBtn().click();
    }
    assert.equal(calls.length,0);
}
console.log('PASS native WireGuard, CONF and MASQUE imports, no implicit split route or unknown option loss');

const batchText=uri+'\n'+ssr+'\n'+tuic;
for (const schema of ['1','2']) for (const input of [batchText,b64(batchText)]) {
    const {doc,click,set,calls,control,u,importBtn}=open({schema,route:'imports'});
    set('ux-submgr_uri_input', input); click('检查链接');
    assert.ok(importBtn().disabled===false);
    click('选择本页可新增项'); importBtn().click();
    assert.equal(calls.length,1,doc.body.textContent.slice(-300));
    const spec=calls[0];
    assert.equal(spec.action,'batchNodes');
    assert.equal(spec.confirm,false);
    assert.equal(spec.params.rows.map(x=>x.id).join(','),'1,2,3');
    assert.equal(spec.params.rows.map(x=>x.fields.type).join(','),'4,1,7');
    assert.ok(spec.params.rows.every(x=>!x.before&&!x.identity&&!x.uid));
    assert.equal(spec.params.rows[0].fields.xray_xhttp_mode,'stream-one');
    assert.equal(spec.params.rows[1].fields.password,'secret-sample');
    assert.equal(spec.params.rows[2].fields.tuic_password,'secret-sample');
    assert.doesNotMatch(doc.body.textContent+spec.details.textContent+JSON.stringify(u.items()),/32670453|secret-sample|:\/\//);
}
for (const [fileName,contents] of [
    ['source.txt',uri+'\n'+ssr],
    ['source.yaml','proxies:\n  - name: First\n    type: trojan\n    server: first.invalid\n    port: 443\n    password: secret-sample\n  - name: Second\n    type: trojan\n    server: second.invalid\n    port: 443\n    password: test\n']
]) {
    const {doc,click,set,calls,importBtn}=open({route:'imports'});
    click('本地文件');
    const file=doc.getElementById('ux-submgr_yaml_file');
    file.files=[{name:fileName,size:contents.length,contents}];
    set(file,'','change'); click('检查文件'); click('选择本页可新增项'); importBtn().click();
    assert.equal(calls.length,1,doc.body.textContent.slice(-250));
    assert.equal(calls[0].params.rows.length,2);
    assert.equal(calls[0].params.rows[1].fields.type,fileName.endsWith('yaml')?'5':'1');
}
for (const scenario of ['new','replace','active','stale','subscription']) {
    const node=scenario==='subscription'?{...vless,_source:'subscribe',_profile_id:'test'}:vless;
    const {doc,click,set,calls,fss,importBtn}=open({route:'imports',node,active:scenario==='active'});
    set('ux-submgr_uri_input',uri.replace('demo.invalid','other.invalid'));
    click('检查链接');
    const choice=doc.getElementById('ux-import-action-1');
    assert.ok(choice,doc.body.textContent.slice(-280));
    if (scenario==='subscription'||scenario==='active') {
        assert.doesNotMatch(choice.textContent,/替换/);
        assert.equal(calls.length,0);
        continue;
    }
    assert.match(choice.textContent,/替换本地节点/);
    click('清空选择');
    if (scenario!=='new') set(choice,'replace','change');
    else set(choice,'add','change');
    if (scenario==='stale') fss.fss_node_8=b64(JSON.stringify({...vless,_id:'8',_identity:'changed',_source:'manual',_schema:2,_b64_mode:'raw'}));
    importBtn().click();
    if (scenario==='stale') {assert.equal(calls.length,0);continue;}
    assert.equal(calls.length,1,doc.body.textContent.slice(-280));
    const p=calls[0].params.rows[0];
    assert.equal(p.id,scenario==='new'?'9':'8');
    assert.equal(p.before,scenario==='new'?'':createHash('sha256').update(fss.fss_node_8).digest('hex'));
    assert.equal(p.uid,scenario==='new'?'':'local:fixture-8');
    assert.equal(p.fields.server,'other.invalid');
    if (scenario==='replace') assert.match(calls[0].details.textContent,/替换 #8/);
}
{
    const {doc,click,set,calls,importBtn}=open({schema:'1',route:'imports'});
    const text=Array.from({length:5},(_,i)=>uri.replace('demo.invalid','legacy'+i+'.invalid')).join('\n');
    set('ux-submgr_uri_input',text);click('检查链接');
    assert.equal(doc.getElementById('ux-import-action-5').value,'');
    click('选择本页可新增项');
    assert.equal(doc.getElementById('ux-import-action-5').value,'');
    set('ux-import-action-5','add','change');
    assert.ok(importBtn().disabled);
    set('ux-import-action-5','','change');
    winSchemaSwap();
    importBtn().click();
    assert.equal(calls.length,0);
    function winSchemaSwap(){ doc.defaultView.db_fss.fss_data_schema='2'; }
}
for(const scenario of ['schema1','insecure','changed','unsupported','duplicate','overflow']) {
    const {doc,click,set,calls,importBtn,u}=open({schema:scenario==='schema1'?'1':'2',route:'imports'});
    if (scenario==='insecure') u.state.profileTransportSecure=()=>false;
    const content=scenario==='overflow'?Array.from({length:13},(_,i)=>uri.replace('demo.invalid','test'+i+'.invalid')).join('\n'):
        uri+'\n'+(scenario==='unsupported'?ssr+'\n'+uri.replace('demo.invalid','other.invalid').replace('#Fixture','&unknown=1#Fixture'):uri);
    set('ux-submgr_uri_input',content); click('检查链接');
    if (scenario==='insecure') {
        assert.ok(importBtn().disabled);
        assert.match(doc.body.textContent,/建立安全连接/);
        assert.equal(calls.length,0);
        continue;
    }
    if (scenario==='unsupported') click('选择本页可新增项');
    if(scenario==='changed') u.state.profileTransportSecure=()=>false;
    if(scenario==='overflow') {
        set('ux-import-action-13','add','change');
        assert.ok(importBtn().disabled);
        continue;
    }
    importBtn().click();
    if(scenario==='duplicate'||scenario==='schema1') assert.equal(calls[0].params.rows.length,1);
    else assert.equal(calls.length,0);
}
console.log('PASS #282/#283 multi-row native import, explicit replacement, guarded selection and credential isolation');
