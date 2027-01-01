// UX-E · real shared workspace and path controls, with a read-only fixture.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const {createMiniWindow} = require('./fss4_dom_harness.js');
const UX = require('../fancyss/res/fss4-ux.js');
const S = require('../fancyss/res/fss4-shunt-rules.js');
const D = require('../fancyss/res/fss4-dualstack.js');
const Nav = require('../fancyss/res/fss4-nav.js');
const manifest = {};
vm.runInNewContext(fs.readFileSync(require.resolve('../fancyss/res/shunt_manifest.json.js'),'utf8'),manifest);
const encoded = a => S.base64EncodeUtf8(JSON.stringify(a));
const mainNodes = Array.from({length:10}, (_,i)=>({id:String(i+1),uid:'N:u'+(i+1), identity:'i'+(i+1), source:'local',
    name:['香港','东京','新加坡','洛杉矶','台北','伦敦','台中','大阪','纽约','新西兰'][i],
    type:'4',shunt:true,front:true}));
const defaults = [
    {id:'net',preset:'netflix',target_node_id:'2',dialer_node_id:'3',ipv6_mode:'node',ipv6_node_id:'4'},
    {id:'ai',preset:'ai',target_node_id:'4',ipv6_mode:'inherit'},
    {id:'yt',preset:'youtube',target_node_id:'3',ipv6_mode:'inherit'}
];
UX.register(u => {
    u.state.nodes = () => u.win.fixtureNodes;
    u.state.deviceSummary = () => '跟随主模式';
});
vm.runInNewContext(fs.readFileSync(require.resolve('../fancyss/res/fss4-ux-paths.js'),'utf8'),{window:{Fss4UX:UX}});
function setup({nodes=mainNodes,rules=defaults,overrides={},observe,hash='#home'}={}) {
    const {win,doc,scheduler} = createMiniWindow({hash});
    if (observe) {
        win.Fss4Transport={observe};
        win.Fss4Overview=require('../fancyss/res/fss4-overview');
    }
    win.crypto=require('node:crypto').webcrypto;
    win.Fss4Nav=Nav;
    win.Fss4ShuntRules=S;
    win.Fss4Dualstack=D;
    win.SHUNT_PRESET_MANIFEST=manifest.SHUNT_PRESET_MANIFEST;
    win.db_ss={ss_basic_mode:'7',ss_basic_enable:'1', ssconf_basic_node:'1',ss_basic_shunt_default_node:'1',
        ss_basic_shunt_rules:encoded(rules),ss_basic_proxy_ipv6:'1',ss_basic_shunt_ingress_mode:'2',
        ss_basic_proxy_ipv6_priority:'override',ss_basic_dns_plan:'1', ...overrides};
    win.fixtureNodes=nodes;
    const saved=JSON.stringify(win.db_ss);
    doc.createElementNS=(ns,tag)=>doc.createElement(tag);
    win.requestAnimationFrame=fn=>fn();
    win.scrollTo=()=>{};
    const mount=doc.createElement('div');
    doc.body.appendChild(mount);
    const u=UX.create(win,mount);
    function byName(name) {
        const found=doc.body.getElementsByTagName('button').find(b=>(b.getAttribute('aria-label')||b.textContent)===name);
        assert.ok(found,'Missing control '+name+' in '+doc.body.textContent.slice(-350));
        return found;
    }
    function field(key) {
        const f=doc.getElementById('ux-'+key);
        assert.ok(f,'Missing field '+key);
        return f;
    }
    function set(key,val,event='change') {
        const f=field(key);
        if(f.type==='checkbox') f.checked=val;
        else f.value=val;
        const l=f._listeners.find(x=>x.type===event);
        assert.ok(l, key+' listener');
        l.fn({target:f,currentTarget:f});
    }
    return {u,doc,win,mount,byName,field,set,click:name=>byName(name).click(),
        go:(page,options)=>{
            u.go(page,options);
            scheduler.advance(0);
        },
        check:()=>assert.equal(JSON.stringify(win.db_ss),saved)};
}

{
    const {u,doc,mount,click,field,set,go,check}=setup();
    assert.match(mount.textContent,/家庭网络方案/);
    assert.match(mount.textContent,/新加坡 → 东京/);
    assert.equal(u.items().length,0);
    click('编辑 Netflix');
    assert.equal(field('shunt_rule_target').value,'2');
    assert.equal(field('shunt_rule_ipv6_node').value,'4');
    set('shunt_rule_target','5');
    click('加入草稿');
    // Stays on #home and displays inline diff without forced jump to #rules.
    assert.equal(u.route(),'home');
    assert.equal(u.items().length,1);
    assert.equal(u.state.pathSummary()[0].v4,'新加坡 → 台北');
    assert.equal(u.state.pathSummary()[0].v6,'洛杉矶');
    assert.match(mount.textContent,/新加坡 → 东京/);
    assert.match(mount.textContent,/新加坡 → 台北/);
    assert.match(mount.textContent,/待应用/);
    click('编辑 Netflix');
    assert.equal(field('shunt_rule_target').value,'5');
    set('shunt_rule_target','1');
    click('取消');
    assert.equal(u.items().length,1);
    click('编辑 YouTube');
    set('shunt_rule_target','6');
    click('加入草稿');
    assert.equal(u.items().length,2);
    click('查看变更');
    assert.match(doc.body.textContent,/新加坡 → 台北/);
    click('撤回此项 · Netflix · IPv4');
    assert.equal(u.items().length,1);
    assert.equal(u.state.pathSummary()[0].v4,'新加坡 → 东京');
    assert.equal(u.state.pathSummary()[2].v4,'伦敦');
    click('返回');
    click('编辑 YouTube');
    set('shunt_rule_target','3');
    click('加入草稿');
    assert.equal(u.items().length,0);
    for (const page of ['status','flow','custom','welcome','dual','rules','home']) {
        go(page); assert.equal(u.route(),page);
    }
    check();
}

{
    const {u,click,byName,go,check}=setup();
    // Direct IPv6 retarget handoff from #nodes -> openRetarget.
    u.state.openRetarget('net','5','6');
    click('加入草稿');
    assert.equal(u.state.pathSummary()[0].v4,'新加坡 → 东京');
    assert.equal(u.state.pathSummary()[0].v6,'台北');
    assert.equal(u.items().length,1);
    assert.ok(u.state.references('5').includes('Netflix IPv6'));
    u.set('ss_basic_dns_plan','2',{base:'1',page:'dns'});
    assert.equal(u.state.pathCompiler(null,true).getViewModel('dual').resolver,'china');
    assert.equal(u.state.pathCompiler(null,false).getViewModel('dual').resolver,'smart');
    u.revert('ss_basic_dns_plan');
    const matrix = u.state.pathCompiler().getServicePathMatrix();
    assert.equal(matrix.evidence,'predicted');
    assert.equal(matrix.loadedVerified,false);
    go('rules',{preset:'netflix'});
    assert.ok(byName('编辑 Netflix'));
    check();
}
{
    // Non-retargetable rules still expose the native editor.
    const {doc,click,go,check}=setup({rules:[{id:'off',preset:'netflix',target_node_id:'2',enabled:'0'}]});
    go('rules');
    click('编辑 Netflix');
    assert.match(doc.body.textContent,/已停用的规则/);
    assert.ok(!doc.querySelector('.ux-dialog a.ux-compat'));
    click('编辑规则');
    assert.match(doc.body.textContent,/IPv4 动作/);
    click('取消');
    check();
}
for (const length of [8,9]) {
    const nodes=mainNodes.map((n,i)=>({...n,dialerId:i<length-1 ? String(i+2) : ''}));
    const {click,byName,check}=setup({nodes,rules:[{id:'n',preset:'netflix',target_node_id:'1'}]});
    click('编辑 Netflix');
    assert.equal(!!byName('加入草稿').disabled,length===9);
    check();
}
{
    // Quota guard: 8 unique configured targets across enabled rules.
    const rules=manifest.SHUNT_PRESET_MANIFEST.slice(0,16).map((s,i)=>({
        id:'id'+i,preset:s.id,target_node_id:String((i%8)+1),enabled:i<8?'1':'0',ipv6_mode:'node',ipv6_node_id:String((i%8)+1)
    }));
    const {u,go,click,byName,set,check}=setup({rules,overrides:{ss_basic_proxy_ipv6:'1'}});
    go('rules');
    click('编辑 AI');
    set('shunt_rule_ipv6_node','9');
    assert.equal(byName('加入草稿').disabled,true);
    set('shunt_rule_ipv6_node','8');
    assert.equal(!!byName('加入草稿').disabled,false);
    click('加入草稿');
    assert.equal(u.state.pathModel().rules[0].ipv6_node_id,'8');
    check();
}
{
    // Native collections and read-only dual-stack settings.
    const existing=Array.from({length:2},(_,i)=>({id:'custom_'+i,label:'自定'+i,domains:'example.org'}));
    const {u,go,doc,check}=setup({overrides:{ss_basic_shunt_custom_presets:encoded(existing)}});
    go('custom');
    assert.match(doc.body.textContent,/2 \/ 24 组/);
    assert.ok(!doc.querySelector('a.ux-compat'));
    go('dual');
    assert.ok(doc.querySelector('a.ux-compat'));
    assert.equal(u.items().length,0);
    check();
}
{
    const {u,go,doc,check}=setup({nodes:[],rules:[],overrides:{ss_basic_enable:'0',ssconf_basic_node:''}});
    go('welcome');
    assert.equal(u.state.canEnable(),false);
    assert.ok(!doc.querySelector('a.ux-compat'));
    u.state.openPower();
    assert.match(doc.body.textContent,/添加首个节点/);
    assert.ok(!doc.querySelector('.ux-dialog a.ux-compat'));
    check();
}
{
    const {u,go,win,doc,check}=setup();
    // A reused locator cannot take over the saved path in this session.
    win.fixtureNodes=mainNodes.map(n=>n.id==='2' ? {...n,uid:'replacement',identity:'new'} : n);
    go('rules');
    assert.equal(u.state.pathSummary()[0].valid,false);
    assert.match(doc.body.textContent,/引用待修复/);
    assert.equal(u.items().length,0);
    check();
}
// #275 · the same editor must serve the home page, the rule list and node details.
// Only the dedicated action is handed to the preview layer, never a DBus patch.
function actions(u) {
    const calls=[];
    u.state.nativeAction=({action,params,title,details})=>{
        calls.push({action,params:JSON.parse(JSON.stringify(params)),title,details:details.textContent});
        u.close();
    };
    return calls;
}
for (const type of ['1','6','7','9']) {
    const solo={...mainNodes[1],shunt:false,front:false,type,single:true};
    const {win,doc,u,go,click}=setup({nodes:[mainNodes[0],solo],overrides:{
        ss_basic_mode:'2',ss_basic_proxy_ipv6:'0',ss_basic_enable:'0'}});
    const calls=actions(u);
    go('home');
    u.state.openExit('2',solo.uid);
    click('预检变更');
    assert.equal(calls[0].params.target.id,'2');
    win.db_ss.ssconf_basic_node='2';
    u.state.openPower();
    assert.equal(calls[1].params.target.uid,solo.uid);
    win.db_ss.ss_basic_mode='7';
    u.state.openExit('2',solo.uid);
    assert.match(doc.body.textContent,/无法选择节点/);
    u.close();
    win.db_ss.ss_basic_mode='2';
    win.fixtureNodes=[mainNodes[0],{...solo,dialerId:'1'}];
    u.state.openExit('2',solo.uid);
    assert.match(doc.body.textContent,/无法选择节点/);
    assert.equal(calls.length,2);
}
for (const schema of [1,2]) {
    const {u,doc,win,go,click,set,field,check}=setup({overrides:{
        ss_basic_shunt_default_node:'2',ss_basic_shunt_default_node_identity:'i2',
        ss_basic_shunt_default_dialer_node:'3',ss_basic_shunt_default_dialer_node_identity:'i3'}});
    if (schema===2) {
        win.db_fss={fss_data_schema:'2',fss_node_current:'1',fss_node_current_identity:'i1'};
        for (const n of mainNodes) win.db_fss['fss_node_'+n.id]=encoded({id:n.id,identity:n.identity});
        u.render();
    }
    const calls=actions(u);
    const target=id=>({id,identity:'i'+id,uid:'N:u'+id,source:'local',
        blob:schema===1?'':D.sha256Hex(win.db_fss['fss_node_'+id])});
    assert.doesNotMatch(doc.body.textContent,/系统代理/);
    assert.match(doc.body.textContent,/待统一/);
    assert.equal(u.state.pathModel(true).system.id,'1');
    click('未命中出口');
    assert.equal(field('shunt_default_target').value,'2');
    assert.equal(field('shunt_default_dialer').value,'3');
    assert.match(doc.body.textContent,/内部请求香港 → 新加坡 → 东京/);
    assert.ok(!doc.querySelector('.ux-dialog a.ux-compat'));
    click('取消');
    assert.equal(calls.length,0);
    go('rules');
    click('统一出口');
    click('预检统一出口');
    assert.deepEqual(calls[0].params,{target:target('2'),front:target('3')});
    assert.equal(calls[0].action,'exit');
    assert.match(calls[0].details,/固定规则保持不变/);
    u.state.openExit('5','N:u5');
    assert.equal(field('shunt_default_target').value,'5');
    set('shunt_default_dialer','NONE');
    click('预检统一出口');
    assert.deepEqual(calls[1].params,{target:target('5'),front:'NONE'});
    assert.equal(u.items().length,0);
    check();
    win.db_ss.ss_basic_shunt_unified='1';
    go('home');
    assert.doesNotMatch(doc.body.textContent,/系统代理|待统一/);
    assert.equal(u.state.pathModel(true).system.id,'2');
    assert.ok(u.state.references('2').includes('未命中出口'));
    assert.ok(u.state.references('1').includes('单节点模式（保留）'));
    click('未命中出口');
    set('shunt_default_target','5');
    set('shunt_default_dialer','');
    click('预检变更');
    assert.deepEqual(calls[2].params,{target:target('5'),front:''});
    u.set('ss_basic_dns_plan','2',{base:'1',page:'dns'});
    click('使用方式');
    set('ss_basic_mode','2');
    click('预检变更');
    assert.equal(calls[3].action,'mode');
    assert.deepEqual(calls[3].params,{mode:'2',ingress:'2',target:target('1'),front:''});
    assert.match(calls[3].details,/暂停使用/);
    win.db_ss.ss_basic_mode='2';
    go('home');
    assert.doesNotMatch(doc.body.textContent,/未命中出口|系统代理/);
    click('当前节点');
    assert.equal(field('ssconf_basic_node').value,'1');
    set('ssconf_basic_node','4');
    click('预检变更');
    assert.deepEqual(calls[4].params,{target:target('4'),front:''});
    click('使用方式');
    set('ss_basic_mode','7');
    set('ss_basic_shunt_ingress_mode','5');
    click('预检变更');
    assert.deepEqual(calls[5].params,{mode:'7',ingress:'5',target:target('2'),front:target('3')});
    assert.match(calls[5].details,/入口将扩大/);
    u.state.openPower();
    assert.equal(calls[6].action,'power');
    assert.deepEqual(calls[6].params,{enable:'0',target:''});
    win.db_ss.ss_basic_enable='0';
    win.db_ss.ss_basic_mode='7';
    u.state.openPower();
    assert.deepEqual(calls[7].params,{enable:'1',target:target('2')});
    assert.equal(u.items().length,1);
    assert.equal(u.get('ss_basic_dns_plan'),'2');
}
{
    const {u,win,click,field,byName,doc,set,check}=setup({overrides:{ss_basic_shunt_default_node:''}});
    const calls=actions(u);
    click('未命中出口');
    assert.equal(field('shunt_default_target').value,'1');
    set('shunt_default_dialer','1');
    assert.equal(byName('预检统一出口').disabled,true);
    set('shunt_default_dialer','');
    click('预检统一出口');
    assert.equal(calls[0].params.target.uid,'N:u1');
    check();
    win.db_ss.ss_basic_shunt_unified='1';
    assert.equal(u.state.canEnable(),false);
    click('未命中出口');
    assert.equal(field('shunt_default_target').value,'');
    assert.equal(byName('预检变更').disabled,true);
    set('shunt_default_target','DIRECT');
    assert.match(doc.body.textContent,/必须使用代理的内部请求将不可用/);
    click('预检变更');
    assert.deepEqual(calls[1].params,{target:'DIRECT',front:''});
    win.db_ss.ss_basic_shunt_default_node='2';
    win.db_ss.ss_basic_shunt_default_node_identity='different';
    click('未命中出口');
    assert.equal(field('shunt_default_target').value,'');
    assert.equal(byName('预检变更').disabled,true);
    set('shunt_default_target','5');
    win.db_ss.ss_basic_shunt_default_node='3';
    click('预检变更');
    assert.match(doc.body.textContent,/配置已变化/);
    assert.equal(calls.length,2);
}
{
    const {u,click,set,byName,doc,check}=setup({rules:[]});
    click('未命中出口');
    set('shunt_default_target','DIRECT');
    assert.match(doc.body.textContent,/至少需要一条启用的 IPv4 代理规则/);
    assert.equal(byName('预检统一出口').disabled,true);
    click('取消');
    u.state.openExit('2','stale-uid');
    assert.match(doc.body.textContent,/无法选择节点/);
    check();
}
// #285/#286. Exercise rendered buttons and the exact action parameters.
{
    const {u,doc,click,go,set,field,byName,check}=setup({overrides:{ss_basic_shunt_unified:'1'}});
    const sent=actions(u);
    go('rules');
    assert.ok(!doc.querySelector('a.ux-compat'));
    click('新增规则');
    set('shunt_rule_source','netflix');
    set('shunt_rule_target','5');
    set('shunt_rule_dialer','5');
    assert.equal(byName('预检规则').disabled,true);
    set('shunt_rule_dialer','6');
    set('shunt_rule_ipv6_mode','node');
    set('shunt_rule_ipv6_node','4');
    set('shunt_rule_ipv6_dialer','NONE');
    click('预检规则');
    assert.equal(sent.length,1);
    assert.match(sent[0].params.id,/^u[0-9a-f]{24}$/);
    assert.equal(sent[0].params.ipv4.front.id,'6');
    assert.equal(sent[0].params.ipv6.front,'NONE');
    click('编辑规则');
    set('shunt_rule_action','direct');
    click('预检规则');
    assert.deepEqual(sent[1].params,{id:'net',op:'edit',ipv4:{target:'DIRECT',front:''},ipv6:null});
    click('上移 AI');
    click('停用 YouTube');
    click('删除 Netflix');
    assert.deepEqual(sent.slice(2).map(v=>v.params),[{op:'up',id:'ai'},{op:'disable',id:'yt'},{op:'delete',id:'net'}]);
    for(const p of manifest.SHUNT_PRESET_MANIFEST) {
        u.state.addRule(p.id);
        assert.equal(field('shunt_rule_source').value,p.id);
        click('取消');
    }
    assert.equal(sent.length,5);
    check();
}
{
    const {u,doc,go,click,set,field,check}=setup({rules:[],overrides:{ss_basic_mode:'2'}});
    const sent=actions(u);
    go('custom');
    click('新增合集');
    field('shunt_custom_name').value='Synthetic';
    field('shunt_custom_domain').value='sample.invalid\nfull:login.sample.invalid';
    field('shunt_custom_ip').value='255.255.255.256';
    click('预检合集');
    assert.match(doc.body.textContent,/第 1 行格式有误/);
    field('shunt_custom_ip').value='2001:db8::/32\n192.0.2.1';
    click('预检合集');
    assert.equal(sent[0].action,'preset');
    assert.deepEqual(sent[0].params.domains,['domain:sample.invalid','full:login.sample.invalid']);
    assert.deepEqual(sent[0].params.ips,['2001:db8::/32','192.0.2.1/32']);
    assert.match(sent[0].params.id,/^custom_[0-9a-f]{24}$/);
    assert.match(sent[0].details,/仅保存合集/);
    go('rules');
    click('新增规则');
    set('shunt_rule_source','netflix');
    set('shunt_rule_target','1');
    click('预检规则');
    assert.match(sent[1].details,/单节点模式不变/);
    check();
}
{
    const id='custom_tv', preset=S.serializeCustomPreset({id,label:'电视',domains:'sample.invalid'});
    const {u,click,field,byName,go,doc,check}=setup({rules:[{id:'tv',preset:id,target_node_id:'1'}],
        overrides:{ss_basic_shunt_unified:'1',ss_basic_shunt_default_node:'DIRECT',ss_basic_shunt_custom_presets:encoded([preset])}});
    const sent=actions(u);
    go('custom');
    assert.equal(byName('删除合集').disabled,true);
    click('编辑合集');
    field('shunt_custom_name').value='TV';
    click('预检合集');
    assert.equal(sent[0].params.id,id);
    assert.equal(sent[0].params.op,'edit');
    assert.match(sent[0].details,/IPv4、IPv6 与 DNS/);
    go('rules');
    click('删除 电视');
    assert.match(doc.body.textContent,/请保留一条启用的 IPv4 代理规则/);
    assert.equal(sent.length,1);
    check();
}
{
    const rules=[{...defaults[0],target_node_id:'DIRECT',dialer_node_id:''},
        {...defaults[1],target_node_id:'REJECT'},{...defaults[2],enabled:'0'}];
    const {click,set,doc,byName,check}=setup({rules});
    click('未命中出口');
    set('shunt_default_target','DIRECT');
    assert.match(doc.body.textContent,/至少需要一条启用的 IPv4 代理规则/);
    assert.equal(byName('预检统一出口').disabled,true);
    check();
}
{
    const {u,click,set,go,doc,check}=setup({
        rules:[defaults[0],{...defaults[1],target_node_id:'DIRECT'}],
        overrides:{ss_basic_shunt_unified:'1',ss_basic_shunt_default_node:'DIRECT'}});
    const sent=actions(u);
    go('rules');
    click('停用 Netflix');
    assert.match(doc.body.textContent,/请保留一条启用的 IPv4 代理规则/);
    click('取消');
    click('编辑规则');
    set('shunt_rule_action','reject');
    click('预检规则');
    assert.match(doc.body.textContent,/请保留一条启用的 IPv4 代理规则/);
    assert.equal(sent.length,0);
    check();
}
// #310 PR4 · rule cards and editor show source context; test-path carries context without writes.
{
    const {u,doc,go,click,check}=setup();
    go('rules');
    const text=doc.body.textContent;
    assert.match(text,/域名 36|域名36/);
    assert.match(text,/IP 122/);
    assert.match(text,/netflix\.com/);
    assert.match(text,/前置/);
    assert.match(text,/未观测/);
    assert.doesNotMatch(text,/命中\s*0\s*次|0\s*次命中/);
    const tv=u.items().length;
    u.close();
    const btnTest=doc.querySelectorAll('button').find(b=>b.getAttribute('aria-label')==='测试路径 Netflix');
    assert.ok(btnTest,'rule row exposes 测试路径');
    btnTest.click();
    assert.equal(u.route(),'diag');
    assert.equal(u.params().q,'netflix.com');
    assert.equal(u.params().source,'rules');
    assert.equal(u.items().length,tv);
    check();
}
{
    const preset=S.serializeCustomPreset({id:'custom_src',label:'来源样例',description:'自定义合集说明',domains:'domain:sample.example\nfull:full.sample.example'});
    const {doc,go,click,check}=setup({rules:[{id:'r1',preset:'custom_src',target_node_id:'1'}],
        overrides:{ss_basic_shunt_custom_presets:encoded([preset])}});
    go('rules');
    assert.match(doc.body.textContent,/来源样例/);
    assert.match(doc.body.textContent,/sample\.example/);
    click('编辑 来源样例');
    const firstModal=doc.querySelector('.ux-dialog');
    assert.ok(firstModal);
    firstModal.getElementsByTagName('button').find(b=>b.textContent==='编辑规则').click();
    const modal=doc.querySelector('.ux-dialog');
    assert.ok(modal);
    assert.match(modal.textContent,/内置|定制/);
    assert.match(modal.textContent,/自定义合集说明/);
    assert.match(modal.textContent,/sample\.example/);
    assert.match(modal.textContent,/引用来源/);
    assert.match(modal.textContent,/IPv4 前置/);
    assert.ok(modal.getElementsByTagName('select').some(n=>n.id==='ux-shunt_rule_action'),'original action editor field preserved');
    click('取消');
    check();
}
async function manualFailover() {
    const {u,win,doc,click}=setup({hash:'#fail',overrides:{ss_basic_shunt_unified:'1',
        ss_basic_shunt_default_node_identity:'i1',ss_basic_proxy_ipv6:'0'}});
    const backup={id:'2',uid:'N:u2'}, ss=win.db_ss, fss=win.db_fss={fss_data_schema:'2',
        fss_node_failover_backup:'2',fss_node_failover_identity:backup.uid,fss_node_order:'1,2,3,4'};
    for(const n of mainNodes)fss['fss_node_'+n.id]=encoded({_id:n.id,_schema:2,_identity:n.identity,type:n.type});
    const next=()=>new Promise(resolve=>setImmediate(resolve));
    const requests=[],sent=[];
    let answer;
    u.state.speedRequest=(verb,payload)=>{
        requests.push([verb,payload.requestId]);
        return Promise.resolve(answer);
    };
    u.state.nativeAction=spec=>{sent.push(spec);u.close();};
    function sample(id) {
        const binding=D.sha256Hex(JSON.stringify([id,'N:u'+id,'local','i'+id,D.sha256Hex(fss['fss_node_'+id])]));
        return {requestId:'SP_case0000'+id,state:'done',at:Math.floor(Date.now()/1000),url:'gstatic',
            completed:1,total:1,results:[{id,status:'ok',ms:33,binding}]};
    }
    function controls(b=backup) {return u.state.manualFailover(b);}
    function verifyButton(b=backup) {
        const node=controls(b);
        assert.ok(node && /核对并切/.test(node.textContent),node && node.textContent);
        return node.getElementsByTagName('button').find(x=>/核对并切/.test(x.textContent));
    }
    function reject(k,v,db=ss) {
        const saved=db[k];db[k]=v;
        assert.doesNotMatch((controls()||{}).textContent||'',/核对并切/,k);
        if(saved===undefined)delete db[k];else db[k]=saved;
    }
    verifyButton();
    assert.equal(requests.length,0);
    reject('ss_basic_enable','0'); reject('ss_basic_shunt_unified','0'); reject('ss_basic_proxy_ipv6','1');
    reject('ss_basic_shunt_default_node','DIRECT');reject('ss_basic_shunt_default_node_identity','gone');
    reject('ss_basic_shunt_default_dialer_node','NONE');reject('ss_basic_shunt_default_dialer_node','4');
    reject('fss_data_schema','1',fss);reject('fss_node_failover_identity','local:other',fss);
    reject('fss_node_2',encoded({type:'4',_dialer_proxy:'3'}),fss);
    reject('fss_node_1',encoded({type:'4',xray_use_json:'1'}),fss);
    u.state.receipts=()=>[{pending:true}];assert.equal(controls(),null);u.state.receipts=()=>[];
    u.state.syncRequired=()=>true;assert.equal(controls(),null);u.state.syncRequired=()=>false;
    u.set('unrelated','x',{base:'',page:'fail'});assert.equal(controls(),null);u.revert('unrelated');
    const ok=sample('2');
    for(const bad of [null,{state:'idle'},sample('1'),{...ok,at:ok.at-900},{...ok,at:ok.at+200},
        {...ok,state:'stale'},{...ok,completed:0},{...ok,results:[{...ok.results[0],binding:'stale'}]},
        {...ok,results:[{...ok.results[0],status:'failed'}]}]) {
        answer=bad;verifyButton().click();await next();
        assert.match(doc.body.textContent,/请先测速/);
        assert.equal(sent.length,0);click('取消');
    }
    answer=ok;verifyButton().click();click('取消');await next();assert.equal(sent.length,0);
    verifyButton().click();ss.ss_basic_shunt_default_node_identity='other';await next();
    assert.equal(sent.length,0);click('取消');ss.ss_basic_shunt_default_node_identity='i1';
    verifyButton().click();await next();
    assert.ok(requests.every(([op,id])=>op==='query' && id===''));
    assert.equal(sent.length,1);
    const spec=sent[0];
    assert.equal(spec.action,'manualFailover');assert.equal(spec.params.before.id,'1');assert.equal(spec.params.target.id,'2');
    assert.equal(spec.params.sample,ok.requestId);assert.equal(spec.params.front,'');
    assert.match(spec.details.textContent,/香港 → 东京.*新备用节点香港.*33 ms.*固定分流规则保持不变/);
    assert.ok(spec.canSwitch());
    u.state.receipts=()=>[{pending:true}];assert.ok(!spec.canSwitch());u.state.receipts=()=>[];
    spec.onSuccess();
    Object.assign(ss,{ss_basic_shunt_default_node:'2',ss_basic_shunt_default_node_identity:'i2'});
    Object.assign(fss,{fss_node_failover_backup:'1',fss_node_failover_identity:'N:u1'});
    assert.ok(!spec.canSwitch());
    const reverse={id:'1',uid:'N:u1'};
    assert.match(verifyButton(reverse).textContent,/切回原节点/);
    verifyButton(reverse).click();await next();assert.equal(sent.length,1);click('取消');
    answer=sample('1');verifyButton(reverse).click();await next();
    assert.equal(sent[1].label,'切回并重启');assert.equal(sent[1].params.target.id,'1');
}
// Only the controlled observation may run automatically. Exercise the actual API
// envelope parser, stale-while-revalidate, clock-skew tolerance, dynamic maxAge, and race protection.
async function runtime() {
    const transport=require('../fancyss/res/fss4-transport'), requests=[];
    function observe(method,args) {
        return transport.observe(method,args,{httpPost:(url,body)=>new Promise(resolve=>{
            requests.push({url,body,reply:data=>resolve({id:body.id,result:Buffer.from(JSON.stringify({
                v:1,kind:'response',method,data
            })).toString('base64url')})});
        })});
    }
    const next=()=>new Promise(resolve=>setImmediate(resolve));
    const current=()=>Math.floor(Date.now()/1000);
    const data=()=>({schema:1,kind:'xray-observation',writes:0,sampledAt:current(),listenerOwner:true,
        order:'matched',rules:5,outbounds:3,traffic:{targets:1,upload:0,download:1048576},
        metrics:{rssKiB:8192,uptime:3600},samples:{at:current()-1,source:'serve',china:'ok',foreign4:'failed'}});
    const {u,win,doc,go,click,field,set,check}=setup({observe,overrides:{ss_basic_version_local:'4.0.0-dev.39'}});
    const content=()=>doc.body.textContent;
    assert.equal(requests.length,1);
    assert.match(content(),/4\.0\.0-dev\.39/);
    assert.doesNotMatch(content(),/Xray 运行中|加载待核实|未知/);
    u.render(); // e.g. the asynchronous ACL read completed
    click('编辑 Netflix');
    set('shunt_rule_target','5');
    requests[0].reply(data());await next();
    assert.match(content(),/Xray 运行中/);
    assert.match(content(),/国内 正常.*代理 IPv4 异常/);
    assert.equal(field('shunt_rule_target').value,'5');
    click('加入草稿');click('查看变更');
    assert.match(content(),/待应用修改（1 项）/);
    assert.doesNotMatch(content(),/应用分流/);
    assert.doesNotMatch(content(),/确认 1 项变更|预计动作|DNS 主方案单独确认/);
    const compatInModal=doc.body.getElementsByTagName('a').find(x=>x.className.includes('ux-compat'));
    assert.equal(compatInModal,undefined);
    assert.match(content(),/返回编辑/);
    click('返回');assert.equal(u.items().length,1);
    // Stale-while-revalidate keeps fresh sample visible while navigating, and rejects stale late replies.
    go('status');assert.equal(requests.length,2);
    assert.match(content(),/Xray 运行中/);
    assert.match(content(),/8\.0 MiB/);
    assert.match(content(),/0 B \/ 1\.0 MiB/);
    go('flow');assert.equal(requests.length,3);
    requests[1].reply({...data(),metrics:{rssKiB:99999,uptime:60}});await next();
    assert.doesNotMatch(content(),/97\.7 MiB/);
    requests[2].reply(data());await next();
    assert.match(content(),/8\.0 MiB/);
    assert.match(content(),/0 B \/ 1\.0 MiB/);
    assert.match(content(),/1 小时/);
    win.scheduler.advance(30000);
    assert.equal(requests.length,4);
    doc.hidden=true;doc.dispatchEvent({type:'visibilitychange'});
    requests[3].reply(data());await next();win.scheduler.advance(90000);
    assert.equal(requests.length,4);assert.doesNotMatch(content(),/Xray 运行中/);
    doc.hidden=false;doc.dispatchEvent({type:'visibilitychange'});
    assert.equal(requests.length,5);
    requests[4].reply({...data(),sampledAt:current()-90});await next();
    assert.match(content(),/已过期/);assert.doesNotMatch(content(),/Xray 运行中/);
    click('重新读取');requests[5].reply({...data(),writes:1});await next();
    assert.match(content(),/未读到运行状态/);
    click('重新读取');requests[6].reply({...data(),order:'different'});await next();
    assert.match(content(),/路由顺序不一致/);assert.doesNotMatch(content(),/1\.0 MiB/);
    // Clock skew tolerance: +10s ahead is accepted; +30s ahead is rejected.
    go('status');
    requests[7].reply({...data(),sampledAt:current()+10});await next();
    assert.match(content(),/Xray 运行中/);
    click('刷新状态');
    requests[8].reply({...data(),sampledAt:current()+30});await next();
    assert.match(content(),/采样时间异常或已过期/);
    click('重新读取');
    requests[9].reply({...data(),listenerOwner:null,order:'unknown',rules:null,outbounds:null});await next();
    assert.match(content(),/未确认 Xray 监听/);
    assert.doesNotMatch(content(),/国内 正常|已加载ChinaDNS|未知/);
    // Dynamic maxAge in overview: 22s fails default 10s TTL, while 35s succeeds under maxAge=70.
    click('刷新状态');
    requests[10].reply({...data(),dnsReceipt:{savedRevision:2,loadedRevision:1,savedPlan:'1',loadedPlan:'2'},samples:{...data().samples,at:current()-22}});await next();
    assert.match(content(),/暂无近期检测/);
    assert.match(content(),/DNS 已保存ChinaDNS-NG · v2/);
    assert.match(content(),/DNS 加载回执SmartDNS · v1/);
    assert.equal(u.evidence().canWriteDns,false);
    click('刷新状态');
    requests[11].reply({...data(),samples:{...data().samples,at:current()-35,maxAge:70}});await next();
    assert.match(content(),/国内 正常/);
    const result=require('../fancyss/res/fss4-overview').runtimeReadback({...data(),
        dnsReceipt:{savedRevision:1,loadedRevision:1,savedPlan:'1',loadedPlan:'2'}});
    assert.equal(result.dnsReceipt,undefined);
    // Even if a 30s background refresh on #home never resolves, the 60s expiry timer still clears stale data.
    go('home');requests[12].reply({...data(),dnsReceipt:{savedRevision:2,loadedRevision:1,savedPlan:'1',loadedPlan:'2'}});await next();
    assert.equal(u.state.latestRuntime().dnsReceipt.loadedPlan,'2');
    win.scheduler.advance(11000);
    assert.doesNotMatch(content(),/国内 正常|代理 IPv4 异常/);
    assert.match(content(),/Xray 运行中/);
    win.scheduler.advance(50000);
    assert.equal(u.state.latestRuntime(),null);
    assert.match(content(),/重新读取/);
    requests[13].reply(data());await next();
    assert.match(content(),/上次采样已过期/);
    assert.doesNotMatch(content(),/Xray 运行中/);
    go('rules');win.scheduler.advance(90000);
    const totalReq=requests.length;
    assert.equal(u.items().length,1);check();
    for(const {url,body} of requests) {
        assert.equal(url,'/_api/');assert.equal(body.method,'ss_fss4_bridge.sh');
        assert.deepEqual(body.params,['runtime-read']);assert.equal(body.fields,'');
    }
    for(const hash of ['#home','#status','#flow']) {
        const off=setup({hash,observe,overrides:{ss_basic_enable:'0'}});
        assert.doesNotMatch(off.doc.body.textContent,/Xray 运行中/);
        off.check();
    }
    setup({hash:'#flow',observe,overrides:{ss_basic_mode:'2'}}).check();
    assert.equal(requests.length,totalReq);
}
manualFailover().then(runtime).then(()=>console.log('UX-E · manual failover, paths, runtime reads, clock skew, dynamic TTL, races and preview isolation passed'),
    error=>{ console.error(error);process.exitCode=1; });
