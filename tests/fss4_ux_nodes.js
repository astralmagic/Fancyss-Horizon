// UX-F tests real shell events and schema readers. No firmware or write transport.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const {createMiniWindow} = require('./fss4_dom_harness');
const shell = require('../fancyss/res/fss4-ux');
for (const name of ['fields','nodes']) {
    const filename = require.resolve('../fancyss/res/fss4-ux-'+name);
    vm.runInNewContext(fs.readFileSync(filename,'utf8'), {window:{Fss4UX:shell}}, {filename});
}
const b64 = value => Buffer.from(JSON.stringify(value)).toString('base64');
const source = {
    _schema:2, _id:'2', _identity:'a', _b64_mode:'raw', type:'0',
    name:'香港 02', server:'hk.example.invalid', port:'443', password:'test-only-value', method:'aes-256-gcm'
};
const standby = Object.assign({},source,{_id:'8', _identity:'b', name:'SS-08', server:'ss8.example.invalid', _profile_id:'p1'});
const sample = 'ss://YWVzLTI1Ni1nY206Zm9v@example.invalid:443#Foo';
function open(route='nodes', schema=2, lite=false, second=standby) {
    const {win,doc,scheduler} = createMiniWindow({hash:'#'+route});
    const requests = [];
    const ss = {ss_basic_mode:'7',ss_basic_enable:'1',ssconf_basic_node:'2',ss_basic_latency_val:'1',ss_basic_qrcode:'1'};
    const fss = {fss_data_schema:String(schema)};
    if (schema === 1) {
        for (const n of [source,second]) for (const [k,v] of Object.entries(n)) {
            if (!k.startsWith('_')) ss['ssconf_basic_'+k+'_'+n._id] = (k==='password' ? Buffer.from(v).toString('base64') : v);
        }
    } else Object.assign(fss,{fss_node_order:'2,8',fss_node_2:b64(source),fss_node_8:b64(second)});
    Object.assign(win,{
        Fss4Nav:require('../fancyss/res/fss4-nav'), Fss4Nodes:require('../fancyss/res/fss4-nodes'),
        Fss4NodeEditor:require('../fancyss/res/fss4-node-editor'), Fss4Latency:require('../fancyss/res/fss4-latency'),
        Fss4Imports:require('../fancyss/res/fss4-imports'), Fss4Subscribe:require('../fancyss/res/fss4-subscribe'),
        db_ss:ss,db_fss:fss,PKG_TYPE:lite?'lite':'full',requestAnimationFrame(fn) {fn();},
        jQuery:{ajax(req){assert.equal(req.type,'GET');assert.equal(req.url,'/_api/ss_subprof_');requests.push(req);}}
    });
    doc.contains = node => doc.body.contains(node);
    doc.createElementNS = (ns,tag)=>doc.createElement(tag);
    win.Fss4ShuntRules = require('../fancyss/res/fss4-shunt-rules');
    win.Fss4Dualstack = require('../fancyss/res/fss4-dualstack');
    const manifest = {};
    vm.runInNewContext(fs.readFileSync(require.resolve('../fancyss/res/shunt_manifest.json.js'),'utf8'),manifest);
    win.SHUNT_PRESET_MANIFEST = manifest.SHUNT_PRESET_MANIFEST;
    const root = doc.createElement('div');doc.body.appendChild(root);
    const u = shell.create(win,root);
    u.state.references = id => id === '2' ? ['系统代理'] : [];
    u.render();
    const label = name => Array.from(doc.querySelectorAll('button')).filter(b=>b.textContent===name || b.getAttribute('aria-label')===name);
    function button(name,index=0) {
        const control=label(name)[index];assert(control,'missing button '+name+' on '+u.route()+' · '+doc.body.textContent.slice(-380));return control;
    }
    function click(name,index) {const n=button(name,index);assert(!n.disabled,name+' disabled');n.click();}
    function set(id,value,type='input') {
        const n = typeof id === 'string' ? doc.getElementById('ux-'+id) : id;
        assert(n,'missing '+id+' on '+u.route()+' · '+doc.body.textContent.slice(-400));
        if (typeof value==='boolean') n.checked=value; else n.value=value;
        const event = n._listeners.find(x=>x.type===type);
        assert(event,'no '+type+' listener for '+id);
        event.fn.call(n,{target:n,type});
    }
    function checkPrivate() {
        assert.doesNotMatch(JSON.stringify(u.items())+win.location.hash+doc.body.textContent,/test-only-value|ss:\/\/|example.invalid\/token|inline-secret/);
    }
    return {win,u,doc,scheduler,requests,label,button,click,set,checkPrivate,ss,fss};
}

for (const schema of [1,2]) for (const lite of [false,true]) {
    const {u,doc,click,set,checkPrivate,win} = open('nodes',schema,lite);
    assert.equal(u.state.nodes().length,2);
    assert.equal(u.state.nodes()[1].name,'SS-08');
    set(doc.querySelector('input[type="search"]'),'SS-08');
    assert.match(doc.body.textContent,/命中 1\/2/);
    click('列表');click('SS-08 · 查看用途');
    assert.match(doc.body.textContent,/节点用途/);
    click('取消');assert.equal(u.items().length,0);
    assert.match(doc.body.textContent,/命中 1\/2/);
    click('卡片');click('有引用');assert.match(doc.body.textContent,/命中 0\/2/);
    click('清除筛选');assert.match(doc.body.textContent,/命中 2\/2/);
    click('隐藏名称');click('隐藏地址');
    assert.doesNotMatch(doc.body.textContent,/SS-08|香港 02|example.invalid/);
    click('节点 8 · 查看用途');click('二维码与分享');
    assert.doesNotMatch(doc.body.textContent,/SS-08|香港 02|example.invalid/);
    click('取消');click('显示名称');click('显示地址');
    click('香港 02 · 查看用途');click('删除');
    assert.match(doc.body.textContent,/先替换/);click('取消');
    click('香港 02 · 查看用途');click('编辑节点');
    assert.equal(u.route(),'config');
    checkPrivate();
    set('ss_node_table_name','别名');click('加入草稿');
    assert.equal(u.items().length,1);
    assert.equal(u.state.nodes()[0].name,'别名');
    assert.equal(u.state.nodes(true)[0].name,'香港 02');
    u.revert(u.items()[0].key);
    assert.equal(u.state.nodes()[0].name,'香港 02');
    u.go('speed');click('开始测速');
    assert.match(doc.body.textContent,/尚未连接设备测速服务|无法启动|未能启动/);
    click('取消');
    assert.equal(u.items().length,0);
    checkPrivate();
    assert.equal(win.db_ss.ssconf_basic_node,'2');
}
{
    const {u,fss,click,set,checkPrivate,doc} = open();
    click('SS-08 · 查看用途');click('编辑节点');
    set('ss_basic_server','draft.example.invalid');
    click('加入草稿');assert.match(doc.body.textContent,/现有用途保持|全部用途保持/);
    click('另存为本地副本');
    assert.equal(u.state.nodes().length,3);
    assert.equal(u.state.nodes()[1].server,'ss8.example.invalid');
    assert.equal(u.state.nodes()[2].server,'draft.example.invalid');
    assert.notEqual(u.state.nodes()[1].uid,u.state.nodes()[2].uid);
    click('香港 02 · 查看用途');click('编辑节点');
    set('ss_node_table_name','临时');click('加入草稿');
    fss.fss_node_2=b64(Object.assign({},source,{_identity:'recycled',name:'Other'}));
    u.render();
    assert.equal(u.state.nodes()[0].name,'Other');
    assert.match(doc.body.textContent,/原节点身份已变化/);
    checkPrivate();
}
{
    const {u,click,doc,set,checkPrivate} = open('imports');
    set('submgr_uri_input',sample+'\nmalformed\n'+sample);
    click('预览导入');
    assert.match(doc.body.textContent,/新增 1 · 重复 1/);assert.match(doc.body.textContent,/失败 1/);
    click('仅导入有效项');
    assert.equal(u.state.nodes().length,3);
    assert.equal(u.state.nodes()[2].name,'Foo');
    checkPrivate();u.go('imports');
    set('submgr_uri_input',sample);click('预览导入');
    assert.match(doc.body.textContent,/新增 0 · 重复 1/);
}
{
    const {u,click,requests,doc,set,checkPrivate} = open('profiles');
    assert.equal(requests.length,1);
    requests[0].success({result:[{ss_subprof_p1:b64({name:'Source',enabled:false,url:'https://example.invalid/token'})}]});
    click('全部同步');assert.match(doc.body.textContent,/停用或未保存，跳过1 个/);click('取消');
    click('编辑档案');set('submgr_profile_enabled',true,'change');
    set('submgr_profile_schedule_enabled',true,'change');
    set('submgr_profile_schedule_type','4','change');
    set('submgr_profile_schedule_interval_value','24');
    click('仅保存本档');assert.match(doc.body.textContent,/23/);
    set('submgr_profile_schedule_interval_value','23');click('仅保存本档');click('加入草稿');
    assert.equal(u.items().length,1);assert.equal(requests.length,1);
    checkPrivate();
}



{
    const {u,doc,click,set,checkPrivate} = open('config');
    set('ss_node_table_name','New');
    set('ss_basic_server','new.example.invalid');
    set('ss_basic_port','443');
    set('ss_basic_password','inline-secret');
    set('ss_basic_method','aes-256-gcm','change');
    click('VLESS');
    assert.equal(doc.getElementById('ux-ss_basic_server').value,'new.example.invalid');
    set('ss_basic_xray_network','grpc','change');
    assert(doc.getElementById('ux-ss_basic_xray_grpc_authority'));
    set('ss_basic_xray_network_security','tls','change');
    assert(doc.getElementById('ux-ss_basic_xray_network_security_sni'));
    set('ss_basic_xray_use_json',true,'change');
    assert(!doc.getElementById('ux-ss_basic_server'));
    assert(doc.getElementById('ux-ss_basic_xray_json'));
    click('SS');click('加入草稿');
    assert.equal(u.state.nodes().length,3);
    assert.equal(u.state.nodes()[2].name,'New');
    assert.equal(u.state.nodes()[2].type,'0');
    assert.equal(u.state.nodes(true).length,2);
    click('New · 查看用途');click('编辑节点');
    assert.equal(doc.getElementById('ux-ss_basic_password').value,'');
    assert.match(doc.getElementById('ux-ss_basic_password').getAttribute('placeholder'),/已修改|已保存/);
    click('撤销本次编辑');checkPrivate();
}
{
    const {u,doc,click,button,checkPrivate} = open('config',2,true);
    for (const t of ['Naïve','TUIC','AnyTLS']) assert(button(t+' · Full').disabled);
    click('L3 隧道');
    assert(doc.getElementById('ux-ss_basic_wg_secret_key'));
    click('HY2');
    assert(!doc.getElementById('ux-ss_basic_hy2_ai').checked);
    assert.equal(u.items().length,0);checkPrivate();
}
{
    const {u,doc,click,ss} = open('nodes',1);
    const old=u.state.nodes()[0];
    click('香港 02 · 查看用途');click('编辑节点');
    ss.ssconf_basic_server_2='changed.example.invalid';
    click('加入草稿');
    assert.equal(u.items().length,0);
    assert.notEqual(u.state.nodes()[0].uid,old.uid);
    assert.match(doc.body.textContent,/节点身份或配置已变化/);
}
{
    const {u,click} = open('nodes',1);
    click('整理分组');click('下移');
    assert.deepEqual(u.state.nodes().map(x=>x.id).join(','),'8,2');
    click('上移',1);
    assert.equal(u.items().length,0);
}
{
    const {u,doc,click,set} = open('imports');
    click('本地 YAML');
    const reader = [];
    u.win.FileReader = class {
        readAsText(file) {reader.push(this);this.result=file.content;}
    };
    const input = () => doc.getElementById('ux-submgr_yaml_file');
    function choose(file) {
        const element = input();
        element.files = [file];
        set(element,file.name,'change');
    }
    choose({name:'too-big.yaml',size:4194305});
    assert.equal(reader.length,0);assert.match(doc.body.textContent,/不超过 4 MB/);
    choose({name:'first.txt',size:100,content:sample});
    const yaml = 'proxies:\n  - {name: Test, type: ss, server: aa.invalid, port: 443, cipher: aes-256-gcm, password: foo}';
    choose({name:'second.yml',size:yaml.length,content:yaml});
    reader[1].onload();reader[0].onload();
    click('预览导入');click('仅导入有效项');
    assert.equal(u.state.nodes()[2].name,'Test');
}
{
    const {u,doc,click,set} = open('imports');
    set('submgr_uri_input',Buffer.from(sample).toString('base64'));click('预览导入');click('仅导入有效项');
    assert.equal(u.state.nodes()[2].name,'Foo');
    assert.equal(doc.querySelectorAll('textarea').length,0);
}
{
    const {u,requests,doc} = open('profiles');
    u.go('nodes');u.go('profiles');
    assert.equal(requests.length,2);
    requests[1].success({result:[{ss_subprof_1:b64({name:'最新档案'})}]});
    requests[0].success({result:[{ss_subprof_1:b64({name:'旧档案'})}]});
    assert.match(doc.body.textContent,/最新档案/);
    assert.doesNotMatch(doc.body.textContent,/旧档案/);
}
{
    const {u,doc,click} = open();
    u.state.bulkNodes(false);
    assert.match(doc.body.textContent,/请先处理以下引用/);
    click('取消');assert.equal(u.items().length,0);
    u.state.bulkNodes(true);click('加入删除草稿');
    assert.equal(u.items().length,1);
    assert.equal(u.state.nodes().length,1);
    assert.equal(u.state.nodes()[0].name,'香港 02');
    assert.equal(u.state.nodes(true).length,2);
    u.revert('nodes.remove');
    assert.equal(u.state.nodes().length,2);
    u.state.references = () => [];
    u.state.bulkNodes(false);click('加入删除草稿');
    assert.equal(u.state.nodes().length,0);
    u.revert('nodes.remove');
    assert.equal(u.state.nodes().length,2);
}
{
    const {u,requests,doc,click,set,checkPrivate} = open('profiles');
    requests[0].success({result:[{ss_subprof_p1:b64({name:'Original',url:'https://example.invalid/token-a'})}]});
    click('编辑档案');set('submgr_profile_name','Changed');click('仅保存本档');click('加入草稿');
    u.go('nodes');u.go('profiles');
    requests[1].success({result:[{ss_subprof_p1:b64({name:'Replacement',url:'https://example.invalid/token-b'})}]});
    assert.match(doc.body.textContent,/旧草稿未覆盖新档案/);
    assert.match(doc.body.textContent,/Replacement/);
    assert.doesNotMatch(doc.body.textContent,/Changed/);
    click('撤回待修档案');
    assert.equal(u.items().length,0);
    checkPrivate();
}
for (const alias of ['ss_node_table_xray_network_security','ss_basic_xray_network_security']) {
    const {u,doc}=open('config?field='+alias);
    assert.equal(u.route(),'config');
    assert(doc.getElementById('ux-ss_basic_xray_network_security'));
    assert.equal(doc.querySelectorAll('[data-ux-field="ss_node_table_xray_network_security"]').length,1);
    assert.equal(u.items().length,0);
}
{
    const {u,doc,click,set,checkPrivate}=open('nodes');
    click('香港 02 · 查看用途');click('编辑节点');
    set('ss_basic_password','inline-secret');
    set('ss_basic_password','');
    click('加入草稿');
    assert.equal(u.items().length,0);
    click('香港 02 · 查看用途');click('编辑节点');
    click('清空密码');click('加入草稿');
    assert.equal(u.route(),'config');
    assert.equal(u.items().length,0);
    assert.match(doc.body.textContent,/密码/);
    checkPrivate();
}
// The real UX-E consumer validates the handoff against identity rather than row order.
vm.runInNewContext(fs.readFileSync(require.resolve('../fancyss/res/fss4-ux-paths'),'utf8'),{window:{Fss4UX:shell}});
for (const schema of [1,2]) {
    const {u,doc,click,set,scheduler,win} = open('nodes',schema);
    set(doc.querySelector('input[type="search"]'),'SS-08');
    click('SS-08 · 查看用途');click('设为未命中出口');
    scheduler.advance(0);
    assert.equal(u.route(),'rules');
    assert.equal(doc.getElementById('ux-shunt_default_target').value,'8');
    click('取消');scheduler.advance(0);
    assert.equal(u.route(),'nodes');
    assert.match(doc.body.textContent,/命中 1\/2/);
    assert.equal(u.items().length,0);
    click('SS-08 · 查看用途');click('设为未命中出口');scheduler.advance(0);
    click('加入草稿');
    assert.equal(u.get('paths.fallback').uid,u.state.nodes()[1].uid);
    assert.equal(win.db_ss.ssconf_basic_node,'2');
}
console.log('UX-F library, privacy, editor, identity, profiles, imports and latency tests passed');
