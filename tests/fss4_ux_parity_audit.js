// Offline inventory, not a release gate. Run node tests/fss4_ux_parity_audit.js [--json].
// Count anchors actually present in the DOM (not CSS visibility or successful tasks).
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const {createMiniWindow} = require('./fss4_dom_harness');
const res = path.resolve(__dirname,'../fancyss/res');
const lib = name => require(path.join(res,'fss4-'+name+'.js'));
const UX = lib('ux');
const text = name => fs.readFileSync(path.join(res,name),'utf8');
const manifest = {};
vm.runInNewContext(text('shunt_manifest.json.js'),manifest);
const plugins = ['fields','tasks','tools','maintenance','diagnostics','paths','network','nodes'];
for (const key of plugins) {
    const filename = 'fss4-ux-'+key+'.js';
    vm.runInNewContext(text(filename),{window:{Fss4UX:UX}},{filename});
}
const services = {
    Nav:'nav', Health:'health', Network:'network', Logs:'logs', Failover:'failover', Wblist:'wblist',
    Acl:'acl', AclEditor:'acl-editor', DnsConfig:'dns-config', ShuntRules:'shunt-rules', Dualstack:'dualstack',
    Routes:'routes', Nodes:'nodes', NodeEditor:'node-editor', Latency:'latency', Imports:'imports',
    Subscribe:'subscribe', BackupUi:'backup-ui', CronCore:'cron-core', Maintenance:'maintenance', Overview:'overview'
};
const encode = x => Buffer.from(JSON.stringify(x)).toString('base64');
const tick = () => new Promise(resolve=>setImmediate(resolve));
function setup(edition,schema,scene) {
    const {win,doc}=createMiniWindow({hash:'#home'});
    const multi=scene==='multi', filled=scene!=='empty';
    const ss={ss_basic_mode:multi?'7':'1', ss_basic_enable:filled?'1':'0', ss_basic_dns_plan:'1', ss_basic_chng:'3',
        ss_basic_smrt:'1',ss_basic_proxy_ipv6:multi?'1':'0',ss_basic_proxy_ipv6_outbound:'follow',
        ss_basic_proxy_ipv6_priority:'fallback',ss_basic_shunt_ingress_mode:'2',ss_basic_shunt_custom_presets:encode([]),
        ss_basic_shunt_rules:encode(multi?[{id:'tv',preset:'netflix',target_node_id:'2',ipv6_mode:'node',ipv6_node_id:'3'}]:[])};
    const meta={fss_data_schema:String(schema)};
    const ids=multi?['1','2','3']:filled?['1']:[];
    if (schema===2) meta.fss_node_order=ids.join(',');
    if (filled) {
        if (schema===2) meta.fss_node_current='1';
        else ss.ssconf_basic_node='1';
        ss.ss_basic_shunt_default_node=multi?'3':'1';
    }
    for (const id of ids) {
        const n={type:'4',name:'Lab '+id,server:'example.invalid',port:'443',xray_network:'ws',xray_uuid:'test-'+id};
        if (schema===1) for(const [k,v] of Object.entries(n)) ss['ssconf_basic_'+k+'_'+id]=v;
        else meta['fss_node_'+id]=encode({...n,_id:id,_schema:2,_identity:'id'+id,_b64_mode:'raw'});
    }
    Object.assign(win,{db_ss:ss,db_fss:meta,PKG_TYPE:edition,SHUNT_PRESET_MANIFEST:manifest.SHUNT_PRESET_MANIFEST,
        requestAnimationFrame(fn){fn();}, scrollTo(){}, sessionStorage:{getItem(){return null;},setItem(){},removeItem(){}},
        XMLHttpRequest:class {
            open(method,url){assert.equal(method,'GET');assert.equal(url,'/_api/ss_acl');}
            setRequestHeader(){}
            send(){this.status=200;this.responseText='{"result":[{}]}';this.onload();}
        },
        $:{ajax(req){assert.equal(req.type,'GET');assert.equal(req.url,'/_api/ss_subprof_');req.success({result:[{}]});}}
    });
    for (const [id,name] of Object.entries(services)) win['Fss4'+id]=lib(name);
    doc.contains=n=>doc.body.contains(n);
    doc.createElementNS=(_,name)=>doc.createElement(name);
    const root=doc.createElement('div');
    doc.body.appendChild(root);
    const before=JSON.stringify([ss,meta]);
    const u=UX.create(win,root);
    assert.equal(u.lite,edition==='lite');
    return {u,doc,check(){
        assert.equal(JSON.stringify([ss,meta]),before);
        assert.equal(u.items().length,0);
    }};
}
function links(doc) {
    return doc.body.getElementsByTagName('a').filter(a=>(a.getAttribute('href')||'').includes('view=classic'))
        .map(a=>({label:a.textContent.trim(),target:a.getAttribute('href').split('#').pop()}));
}
async function inspect(edition,schema,scene) {
    const {u,doc,check}=setup(edition,schema,scene);
    const catalog=u.state.catalog;
    const routes=[];
    const Nav=lib('nav');
    for (const page of Nav.PAGES) {
        u.go(page.hash);
        await tick();
        assert.equal(u.route(),page.hash);
        assert.doesNotMatch(doc.body.textContent,/当前安装缺少页面组件/);
        const records=catalog.filter(f=>f.p===page.hash && (!u.lite||!f.full));
        assert.deepEqual(links(doc),[],page.hash+' must have zero classic links');
        if (['home','rules','diag'].includes(page.hash)) assert.doesNotMatch(doc.body.textContent,/独立系统代理|选择系统代理/);
        routes.push({hash:page.hash,title:page.title,records:records.length,links:links(doc)});
        check();
    }
    for (const legacy of Object.keys(Nav.LEGACY_ROUTE_MAP)) {
        const resolved=Nav.resolveRoute('#'+legacy);
        assert.ok(Nav.PAGE_BY_ID[resolved.pageId] && Nav.PAGE_BY_HASH[Nav.PAGE_BY_ID[resolved.pageId].hash] && !resolved.unknown, 'legacy '+legacy+' resolves to canonical page');
        u.go(legacy);
        await tick();
        assert.ok(Nav.PAGE_BY_HASH[u.route()],'legacy route lands on canonical page: '+legacy+' -> '+u.route());
        assert.deepEqual(links(doc),[],'legacy '+legacy+' has zero classic links');
        u.close();
        check();
    }
    u.go('home');
    const modals={};
    for(const label of ['运行状态与服务控制','搜索功能与帮助']){
        const button=doc.body.getElementsByTagName('button').find(b=>b.getAttribute('aria-label')===label||
            b.textContent.startsWith(label));
        assert.ok(button,label);
        const initial=links(doc).length;
        button.click();
        assert.ok(doc.querySelectorAll('.ux-dialog').length>0,label+' opens a dialog');
        modals[label]=links(doc).slice(initial);
        assert.deepEqual(modals[label],[],label);
        u.close();
        check();
    }
    u.go('help');
    assert.ok(doc.querySelectorAll('.ux-dialog').length>0,'legacy #help opens help dialog');
    assert.deepEqual(links(doc),[],'help dialog has zero classic links');
    u.close();
    assert.equal(catalog.length,379);
    const applicable=catalog.filter(f=>!u.lite||!f.full);
    return {edition,schema,scene,catalog:applicable.length,uniqueRaw:new Set(applicable.map(f=>f.raw)).size,
        pages:routes.length,linkedPages:routes.filter(x=>x.links.length).length,anchors:routes.flatMap(x=>x.links).length,
        routes,modals};
}
(async()=>{
    const rows=[];
    for (const edition of ['full','lite']) for(const schema of [1,2]) for (const scene of ['empty','single','multi'])
        rows.push(await inspect(edition,schema,scene));
    if(process.argv.includes('--json')) return console.log(JSON.stringify(rows,null,2));
    for(const {edition,schema,scene,catalog,uniqueRaw,pages,linkedPages,anchors} of rows)
        console.log(edition,schema,scene,'catalog',catalog,'raw',uniqueRaw,'pages',pages,'with classic',linkedPages,'links',anchors);
    const sample=rows.find(x=>x.edition==='full'&&x.schema===2&&x.scene==='multi');
    for(const r of sample.routes) console.log(r.hash,r.title,r.records,r.links.length);
    console.log(sample.modals);
})().catch(err=>{console.error(err);process.exitCode=1;});
