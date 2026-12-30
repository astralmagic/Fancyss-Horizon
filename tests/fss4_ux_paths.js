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
const mainNodes = Array.from({length:10}, (_,i)=>({id:String(i+1),uid:'N:u'+(i+1), identity:'i'+(i+1),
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
            if (page === 'rules' && options && options.node) {
                const source=nodes.find(n=>n.id===options.node);
                options={family:'4',...options};
                u.state.pendingNodeRole={...source,...options};
            }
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
    set('shunt_rule_target','5');
    assert.equal(field('shunt_rule_dialer').value,'3');
    assert.equal(field('shunt_rule_ipv6_node').value,'4');
    click('加入草稿');
    assert.equal(u.route(),'rules');
    assert.equal(u.items().length,1);
    assert.equal(u.state.pathSummary()[0].v4,'新加坡 → 台北');
    assert.equal(u.state.pathSummary()[0].v6,'洛杉矶');
    go('home');
    assert.match(mount.textContent,/新加坡 → 东京/);
    assert.doesNotMatch(mount.textContent,/新加坡 → 台北/);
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
    click('下移 Netflix');
    assert.equal(u.state.pathModel().rules[0].id,'ai');
    click('上移 Netflix');
    assert.equal(u.items().length,0);
    for (const page of ['status','flow','custom','welcome','dual','rules','home']) {
        go(page); assert.equal(u.route(),page);
    }
    check();
}


{
    const {u,click,set,go,byName,check}=setup();
    go('rules',{node:'5',role:'rule',family:'6'});
    click('Netflix');
    click('加入草稿');
    assert.equal(u.state.pathSummary()[0].v4,'新加坡 → 东京');
    assert.equal(u.state.pathSummary()[0].v6,'台北');
    assert.equal(u.items().length,1);
    assert.ok(u.state.references('5').includes('Netflix IPv6'));
    go('dual');
    set('ss_basic_proxy_ipv6',false);
    assert.equal(u.state.pathSummary()[0].v6,'未启用');
    assert.equal(u.state.pathModel().rules[0].ipv6_node_id,'5');
    set('ss_basic_proxy_ipv6',true);
    assert.equal(u.state.pathSummary()[0].v6,'台北');
    set('ss_basic_proxy_ipv6_outbound','node');
    set('ss_basic_proxy_ipv6_node','6');
    assert.equal(u.state.pathSummary()[1].v6,'伦敦');
    assert.equal(u.state.pathSummary()[0].v6,'台北');
    set('ss_basic_proxy_ipv6_priority','fallback');
    assert.equal(u.state.pathSummary()[1].v6,'洛杉矶');
    const matrix = u.state.pathCompiler().getServicePathMatrix();
    assert.equal(matrix.evidence,'predicted');
    assert.equal(matrix.loadedVerified,false);
    go('rules',{node:'5',role:'fallback'});
    click('取消');
    assert.equal(u.state.pathModel().fallback.id,'1');
    go('rules',{node:'5',role:'system'});
    click('加入草稿');
    assert.equal(u.state.pathModel().system.id,'5');
    assert.equal(u.state.pathModel().fallback.id,'1');
    go('rules',{preset:'netflix'});
    assert.ok(byName('编辑 Netflix'));
    check();
}
{
    const {u,click,set,byName,doc,go,check}=setup({rules:[defaults[0]],overrides:{ss_basic_shunt_default_node:'DIRECT'}});
    go('rules');
    click('删除 Netflix');
    assert.match(doc.body.textContent,/至少保留一条有效规则/);
    click('保留规则');
    click('停用 Netflix');
    click('修改兜底');
    set('shunt_default_target','FOLLOW');
    click('加入草稿');
    assert.equal(u.state.pathModel().fallback.id,'FOLLOW');
    click('删除 Netflix');
    click('删除规则');
    assert.equal(u.state.pathModel().rules.length,0);
    assert.equal(u.items().length,2);
    u.revert(u.items().find(i=>i.label==='删除 Netflix').key);
    u.render();
    click('编辑 Netflix');
    set('shunt_rule_dialer','2');
    assert.equal(byName('加入草稿').disabled,true);
    assert.match(doc.body.textContent,/重复节点/);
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
    const rules=manifest.SHUNT_PRESET_MANIFEST.slice(0,16).map((s,i)=>({
        id:'id'+i,preset:s.id,target_node_id:String(i+1),enabled:i<8?'1':'0'
    }));
    const {u,go,click,byName,set,doc,check}=setup({rules,overrides:{ss_basic_proxy_ipv6:'0'}});
    go('rules');
    click('新增规则');
    assert.match(doc.body.textContent,/最多 16 条/);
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
    const {u,go,click,byName,set,doc,check}=setup();
    go('custom');
    click('新建合集');
    set('shunt_custom_name','家庭服务','input');
    set('shunt_custom_domain','home.example\nbad@','input');
    assert.match(doc.body.textContent,/域名第 2 行无效/);
    assert.equal(byName('加入草稿').disabled,true);
    set('shunt_custom_domain','domain:lab.example\nfull:test.example\nkeyword:media','input');
    set('shunt_custom_ip','192.0.2.0/24','input');
    set('shunt_custom_desc','宽'.repeat(15600),'input');
    assert.match(doc.body.textContent,/容量预警/);
    set('shunt_custom_desc','宽'.repeat(16500),'input');
    assert.equal(byName('加入草稿').disabled,true);
    set('shunt_custom_desc','测试','input');
    click('加入草稿');
    const preset=u.state.pathModel().customPresets[0].id;
    go('rules',{preset});
    set('shunt_rule_target','2');
    click('加入草稿');
    assert.equal(u.state.pathModel().rules[3].preset,preset);
    go('custom');
    click('删除合集');
    assert.match(doc.body.textContent,/合集仍有引用/);
    click('取消');
    assert.equal(u.items().length,2);
    const first='撤回此项 · '+u.items()[0].label;
    u.review();click(first);click('返回');
    assert.equal(u.items().length,2);
    click(first);click('一起撤回');
    assert.equal(u.items().length,0);
    assert.equal(u.state.pathModel().rules.length,3);
    assert.equal(u.state.pathModel().customPresets.length,0);
    check();
}
{
    const existing=Array.from({length:24},(_,i)=>({id:'custom_'+i,label:'自定'+i,domains:'example.org'}));
    const {go,byName,check}=setup({overrides:{ss_basic_shunt_custom_presets:encoded(existing)}});
    go('custom');
    assert.equal(byName('新建合集').disabled,true);
    check();
}
{
    const {u,go,byName,check}=setup({nodes:[],rules:[],overrides:{ss_basic_enable:'0',ssconf_basic_node:''}});
    go('welcome');
    assert.ok(byName('启用并预览').disabled);
    assert.equal(u.state.canEnable(),false);
    check();
}
{
    const {u,click,set,go,check}=setup({nodes:[{...mainNodes[0],id:'draft-1',uid:'new:1'}],rules:[],
        overrides:{ss_basic_enable:'0',ssconf_basic_node:'',ss_basic_shunt_default_node:''}});
    go('welcome');
    click('选择');
    set('ssconf_basic_node','draft-1');
    click('加入草稿');
    assert.equal(u.state.canEnable(),true);
    click('启用并预览');
    assert.equal(u.get('ss_basic_enable'),'1');
    check();
}
{
    const {u,go,win,doc,check}=setup();
    // A reused locator cannot take over the saved path in this session.
    win.fixtureNodes=mainNodes.map(n=>n.id==='2' ? {...n,uid:'replacement',identity:'new'} : n);
    go('rules');
    assert.equal(u.state.pathSummary()[0].valid,false);
    assert.match(doc.body.textContent,/引用待修复/);
    u.go('rules',{role:'system',node:'2',family:'4'});
    win.scheduler.advance(0);
    assert.match(doc.body.textContent,/请重新选择节点/);
    assert.equal(u.items().length,0);
    check();
}
// Only the controlled observation may run automatically. Exercise the actual API
// envelope parser and keep the replies pending across re-render and navigation.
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
    assert.doesNotMatch(content(),/运行中|加载待核实|未知/);
    u.render(); // e.g. the asynchronous ACL read completed
    click('编辑 Netflix');
    set('shunt_rule_target','5');
    requests[0].reply(data());await next();
    assert.match(content(),/Xray 运行中/);
    assert.match(content(),/国内 正常.*代理 IPv4 异常/);
    assert.equal(field('shunt_rule_target').value,'5');
    click('加入草稿');click('查看变更');
    assert.match(content(),/1 项草稿/);
    assert.match(content(),/请在兼容管理中编辑/);
    assert.doesNotMatch(content(),/应用分流/);
    assert.doesNotMatch(content(),/确认 1 项变更|预计动作|DNS 主方案单独确认/);
    click('去兼容管理编辑');
    const target=doc.body.getElementsByTagName('a').find(x=>x.textContent==='继续打开');
    assert.equal(target.getAttribute('href'),'/Module_shadowsocks.asp?view=classic#rules');
    assert.equal(target.getAttribute('target'),'_blank');
    assert.match(target.getAttribute('rel'),/noopener/);
    assert.match(content(),/草稿不会传入/);
    click('取消');assert.equal(u.items().length,1);
    go('status');assert.equal(requests.length,2);
    go('flow');assert.equal(requests.length,3);
    requests[1].reply(data());await next();
    assert.doesNotMatch(content(),/Xray 运行中/);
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
    go('status');
    requests[7].reply({...data(),listenerOwner:null,order:'unknown',rules:null,outbounds:null});await next();
    assert.match(content(),/未确认 Xray 监听/);
    assert.doesNotMatch(content(),/国内 正常|已加载ChinaDNS|未知/);
    click('核对运行状态');
    requests[8].reply({...data(),dnsReceipt:{savedRevision:2,loadedRevision:1,savedPlan:'1',loadedPlan:'2'},samples:{...data().samples,at:current()-22}});await next();
    assert.match(content(),/暂无近期检测/);
    assert.match(content(),/DNS 已保存ChinaDNS-NG · v2/);
    assert.match(content(),/DNS 加载回执SmartDNS · v1/);
    assert.equal(u.evidence().canWriteDns,false);
    const result=require('../fancyss/res/fss4-overview').runtimeReadback({...data(),
        dnsReceipt:{savedRevision:1,loadedRevision:1,savedPlan:'1',loadedPlan:'2'}});
    assert.equal(result.dnsReceipt,undefined);
    go('home');requests[9].reply(data());await next();
    win.scheduler.advance(61000);
    assert.match(content(),/上次采样已过期/);
    assert.doesNotMatch(content(),/Xray 运行中/);
    go('rules');win.scheduler.advance(90000);
    assert.equal(requests.length,10);assert.equal(u.items().length,1);check();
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
    assert.equal(requests.length,10);
}
runtime().then(()=>console.log('UX-E · paths, runtime reads, expiry, races and preview isolation passed'),
    error=>{ console.error(error);process.exitCode=1; });
