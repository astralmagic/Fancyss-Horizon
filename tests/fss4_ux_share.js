// #283. Exercise native share, guard and removal previews in the mounted shell.
'use strict';
const assert = require('node:assert/strict');
const {createHash} = require('node:crypto'), vm=require('node:vm'), fs=require('node:fs');
const {createMiniWindow} = require('./fss4_dom_harness');
const UX=require('../fancyss/res/fss4-ux'), imp=require('../fancyss/res/fss4-imports');
for (const part of ['fields','nodes']) {
    const filename=require.resolve('../fancyss/res/fss4-ux-'+part);
    vm.runInNewContext(fs.readFileSync(filename,'utf8'),{window:{Fss4UX:UX}},{filename});
}
const uuid='32670453-c6ed-4028-8389-4194126a5118', password='secret-测试#@:+=';
const base={type:'4',server:'demo.invalid',port:'443',xray_uuid:uuid, xray_prot:'vless',
    xray_network:'xhttp',xray_xhttp_mode:'stream-one',xray_network_security:'tls',xray_network_security_alpn_h3:'1',
    xray_network_path:'/test',xray_network_security_sni:'peer.invalid',xray_encryption:'none'};
function encode(id,doc) {
    return Buffer.from(JSON.stringify({_id:id,_schema:2,_identity:'fixture-'+id,_b64_mode:'raw',_source:'manual',
        _source_scope:'local',mode:'2',name:'Same name',...doc})).toString('base64');
}
function open(node=base,opts={}) {
    const {win,doc}=createMiniWindow({hash:'#nodes'});
    const fss={fss_data_schema:'2',fss_node_current:'2',fss_node_order:'2,8',fss_node_next_id:'9',
        fss_node_2:encode('2',{...base,server:'active.invalid',...opts.active}),
        fss_node_8:encode('8',node),...opts.fss};
    const ss={ss_basic_mode:'7',ss_basic_enable:'1',ss_basic_qrcode:'1',...opts.ss};
    const calls=[],copies=[],qrs=[],persisted=[];
    Object.assign(win,{db_fss:fss,db_ss:ss,PKG_TYPE:'full',Fss4Nav:require('../fancyss/res/fss4-nav'),
        Fss4Nodes:require('../fancyss/res/fss4-nodes'),Fss4NodeEditor:require('../fancyss/res/fss4-node-editor'),
        Fss4Imports:imp,Fss4Dualstack:require('../fancyss/res/fss4-dualstack'),
        requestAnimationFrame(fn){fn();},localStorage:{getItem(){},setItem(k,v){persisted.push([k,v]);}},
        navigator:{clipboard:{writeText(value) {copies.push(value);return Promise.resolve();}}},
        QRCode:function(qr,data){qrs.push(data.text);}});
    doc.contains=n=>doc.body.contains(n);
    const mount=doc.createElement('div');doc.body.appendChild(mount);
    const u=UX.create(win,mount);
    u.state.nativeAction=spec=>calls.push(spec);
    u.state.references=id=>id==='2'?['当前节点']:opts.refs||[];
    u.render();
    function control(label) {return Array.from(doc.querySelectorAll('button')).find(b=>b.textContent===label || b.getAttribute('aria-label')===label);}
    function click(label) {
        const b=control(label);
        assert.ok(b&&!b.disabled,'missing '+label+' in '+doc.body.textContent.slice(-230));
        b.click();
    }
    function view(id='8') {doc.getElementById('ux-node-'+id).click();}
    function privateState() {
        assert.doesNotMatch(JSON.stringify([persisted,u.items(),win.location.hash]),/secret-|32670453|:\/\//);
    }
    return {u,doc,ss,fss,calls,copies,qrs,view,control,click,privateState};
}
const docs=[
    [base,'xray_uuid',uuid],
    [{type:'0',server:'demo.invalid',port:'443',method:'aes-256-gcm',password},'password',password],
    [{type:'1',server:'demo.invalid',port:'443',method:'aes-256-cfb',password,rss_protocol:'origin',rss_obfs:'plain'},'password',password],
    [{type:'3',server:'demo.invalid',port:'443',v2ray_uuid:uuid,v2ray_network:'ws',v2ray_network_path:'/abc',
        v2ray_security:'aes-128-gcm',v2ray_network_security:'tls',v2ray_network_security_alpn_h2:'1'},'v2ray_uuid',uuid],
    [{type:'5',server:'demo.invalid',port:'443',trojan_uuid:password},'trojan_uuid',password],
    [{type:'6',naive_server:'demo.invalid',naive_port:'443',naive_user:'tester',naive_pass:password,naive_prot:'https'},'naive_pass',password],
    [{type:'7',tuic_json:JSON.stringify({relay:{server:'demo.invalid:443',uuid,password,alpn:['h3'],udp_relay_mode:'quic'}})},'_tuic_pass',password],
    [{type:'8',hy2_server:'demo.invalid',hy2_port:'443',hy2_pass:password,hy2_tfo:'1'},'hy2_pass',password],
    [{type:'9',anytls_server:'demo.invalid',anytls_port:'443',anytls_pass:password},'anytls_pass',password]
];
for (const [record,k,value] of docs) {
    const {doc,calls,copies,qrs,view,click,privateState}=open(record);
    click('隐藏服务器地址');view();
    click('分享');
    assert.equal(qrs.length,0);
    assert.doesNotMatch(doc.body.textContent,/secret-|32670453|:\/\//);
    click('显示二维码与链接');
    assert.equal(qrs.length,1,record.type+': '+doc.body.textContent.slice(-90));
    const parsed=imp.parseSingleUriLine(qrs[0]);
    assert.ok(parsed.ok && parsed.node[k]===value,'credential roundtrip '+record.type);
    if (record.type==='4') {
        assert.equal(parsed.node.xray_xhttp_mode,'stream-one');
        assert.equal(parsed.node.xray_network_security_alpn_h3,'1');
    }
    if (record.type==='3') assert.equal(parsed.node.v2ray_security,'aes-128-gcm');
    if (record.type==='7') assert.match(qrs[0],/udp_relay_mode=quic/);
    assert.equal(copies.length,0);
    const area=doc.querySelector('.ux-dialog textarea');
    assert.ok(area.readOnly&&area.value===qrs[0]);area.select=()=>{};
    click('复制链接');assert.ok(copies.length===1&&copies[0]===qrs[0]);
    click('取消');assert.equal(area.value,'');privateState();
    assert.equal(calls.length,0);
}
{
    const {view,click,qrs,fss,copies}=open();
    click('隐藏服务器地址');view();click('分享');
    fss.fss_node_8=encode('8',{...base,_identity:'changed'});
    click('显示二维码与链接');
    assert.equal(qrs.length+copies.length,0);
}
{
    const {view,click,calls,fss,privateState}=open();
    const before=JSON.stringify(fss);
    view();click('取消');assert.equal(calls.length,0);
    view();click('删除');assert.equal(calls.length,1);
    const spec=calls[0];
    assert.equal(spec.action,'removeNode');
    assert.equal(spec.confirm,true);
    assert.deepEqual(JSON.parse(JSON.stringify(spec.params)),{id:'8',identity:'fixture-8',uid:'local:fixture-8',
        before:createHash('sha256').update(fss.fss_node_8).digest('hex')});
    assert.equal(JSON.stringify(fss),before);
    assert.doesNotMatch(spec.details.textContent,/secret-|32670453|:\/\//);
    privateState();
}
for (const opts of [{active:{_dialer_proxy:'8'}},{refs:['Netflix IPv6（保留）']},
    {fss:{fss_node_failover_backup:'8'}},{ss:{ss_basic_block_webrtc_node:'8'}},{ss:{ss_basic_shunt_default_node:'8'}},
    {node:{_source:'subscribe',_profile_id:'provider'}},{node:{_identity:''}},{current:true}]) {
    const {view,control,calls}=open({...base,...opts.node},opts);
    view(opts.current?'2':'8');
    assert.ok(!control('删除'));
    assert.equal(calls.length,0);
}
for (const action of ['draft','replaced','orphan']) {
    const {view,click,calls,u,fss}=open();
    if (action==='draft') u.set('test.draft','8',{base:'2'});
    view();
    if (action==='replaced') fss.fss_node_8=encode('8',{...base,_identity:'changed'});
    if (action==='orphan') fss.fss_node_order='2';
    click('删除');
    assert.equal(calls.length,action==='draft'?1:0);
}
console.log('PASS #283 explicit reveal, nine link roundtrips, clipboard, stale identities and removal guards');
