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
    // Disabled / non-retargetable rules show honest read-only detail + direct classic link.
    const {doc,click,go,check}=setup({rules:[{id:'off',preset:'netflix',target_node_id:'2',enabled:'0'}]});
    go('rules');
    click('编辑 Netflix');
    assert.match(doc.body.textContent,/已停用的规则/);
    assert.ok(doc.querySelector('.ux-dialog a.ux-compat'));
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
    // Read-only Scheme A views: #custom, #dual, #welcome expose direct classic links without fake drafts.
    const existing=Array.from({length:2},(_,i)=>({id:'custom_'+i,label:'自定'+i,domains:'example.org'}));
    const {u,go,doc,check}=setup({overrides:{ss_basic_shunt_custom_presets:encoded(existing)}});
    go('custom');
    assert.match(doc.body.textContent,/2 \/ 24 组/);
    assert.ok(doc.querySelector('a.ux-compat'));
    go('dual');
    assert.ok(doc.querySelector('a.ux-compat'));
    assert.equal(u.items().length,0);
    check();
}
{
    const {u,go,doc,check}=setup({nodes:[],rules:[],overrides:{ss_basic_enable:'0',ssconf_basic_node:''}});
    go('welcome');
    assert.equal(u.state.canEnable(),false);
    assert.ok(doc.querySelector('a.ux-compat'));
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
    assert.equal(compatInModal.getAttribute('href'),'/Module_shadowsocks.asp?view=classic#rules');
    assert.equal(compatInModal.getAttribute('target'),'_blank');
    assert.match(compatInModal.getAttribute('rel'),/noopener/);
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
runtime().then(()=>console.log('UX-E · paths, runtime reads, clock skew, dynamic TTL, races and preview isolation passed'),
    error=>{ console.error(error);process.exitCode=1; });
