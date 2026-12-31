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
    u.state.references = id => id === '2' ? ['未命中出口'] : [];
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
    assert.match(doc.body.textContent,/节点详情/);
    assert.equal(doc.querySelector('.ux-dialog a.ux-compat'),null);
    if (schema===2) assert.match(doc.body.textContent,/由订阅管理/);
    click('取消');assert.equal(u.items().length,0);
    assert.match(doc.body.textContent,/命中 1\/2/);
    click('卡片');click('有引用');assert.match(doc.body.textContent,/命中 0\/2/);
    click('清除筛选');assert.match(doc.body.textContent,/命中 2\/2/);
    click('隐藏名称');click('隐藏地址');
    assert.doesNotMatch(doc.body.textContent,/SS-08|香港 02|example.invalid/);
    click('节点 8 · 查看用途');click('二维码与分享');
    assert.doesNotMatch(doc.body.textContent,/SS-08|香港 02|example.invalid/);
    click('取消');click('显示名称');click('显示地址');
    click('香港 02 · 查看用途');
    assert.match(doc.body.textContent,/未命中出口/);
    click('查看参数');
    assert.equal(u.route(),'config');
    assert.match(doc.body.textContent,/香港 02/);
    checkPrivate();
    u.go('speed');
    assert.equal(doc.querySelector('a.ux-compat'),null);
    assert.equal(u.items().length,0);
    checkPrivate();
    assert.equal(win.db_ss.ssconf_basic_node,'2');
}
{
    const {u,click,doc,set,checkPrivate} = open('imports');
    set('submgr_uri_input',sample+'\nmalformed\n'+sample);
    click('检查链接 / 文件');
    assert.match(doc.body.textContent,/可导入 1 · 重复 1/);assert.match(doc.body.textContent,/失败 1/);
    assert.equal(u.items().length,0,'preflight import check must not create fake un-saveable drafts');
    assert.equal(doc.querySelector('a.ux-compat'),null);
    assert.match(doc.body.textContent,/仅可本地预检/);
    checkPrivate();
}
{
    const {u,click,requests,doc,checkPrivate} = open('profiles');
    assert.equal(requests.length,1);
    requests[0].success({result:[{ss_subprof_p1:b64({name:'Source',enabled:false,url:'https://example.invalid/token'})}]});
    assert.match(doc.body.textContent,/Source/);
    assert.equal(doc.querySelector('a.ux-compat'),null);
    // Profiles stay cached across route switches; manual refresh triggers a new GET with race protection.
    u.go('nodes');u.go('profiles');
    assert.equal(requests.length,1,'profiles cache should survive route switch');
    click('刷新档案');
    assert.equal(requests.length,2);
    click('刷新档案');
    assert.equal(requests.length,3);
    requests[2].success({result:[{ss_subprof_1:b64({name:'最新档案'})}]});
    requests[1].success({result:[{ss_subprof_1:b64({name:'旧档案'})}]});
    assert.match(doc.body.textContent,/最新档案/);
    assert.doesNotMatch(doc.body.textContent,/旧档案/);
    assert.equal(u.items().length,0);
    checkPrivate();
}
{
    const {u,doc,click,set,checkPrivate} = open('imports');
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
    click('检查链接 / 文件');
    assert.match(doc.body.textContent,/可导入 1/);
    assert.match(doc.body.textContent,/Test/);
    assert.equal(u.items().length,0);
    checkPrivate();
}
{
    const {u,doc,click,set} = open('imports');
    set('submgr_uri_input',Buffer.from(sample).toString('base64'));click('检查链接 / 文件');
    assert.match(doc.body.textContent,/可导入 1/);
    assert.equal(u.items().length,0);
}
for (const alias of ['ss_node_table_xray_network_security','ss_basic_xray_network_security']) {
    const {u,doc}=open('config?field='+alias);
    assert.equal(u.route(),'config');
    assert.match(doc.body.textContent,/节点配置/);
    assert.equal(u.items().length,0);
}
// Direct handoff from node detail modal into real shunt exit retargeting.
vm.runInNewContext(fs.readFileSync(require.resolve('../fancyss/res/fss4-ux-paths'),'utf8'),{window:{Fss4UX:shell}});
{
    const {u,doc,click,set,win} = open('nodes',2);
    win.db_ss.ss_basic_shunt_rules = b64([{id:'netflix',preset:'netflix',target_node_id:'2',enabled:'1'}]);
    u.render();
    set(doc.querySelector('input[type="search"]'),'SS-08');
    click('SS-08 · 查看用途');
    click('更换出口');
    assert.equal(doc.getElementById('ux-shunt_rule_target').value,'8');
    click('加入草稿');
    assert.equal(u.items().length,1);
    assert.equal(u.items()[0].objectId,'netflix');
    assert.equal(win.db_ss.ssconf_basic_node,'2');
}
console.log('UX-F library, privacy, read-only detail, import preflight, cached profiles and retarget handoff passed');
