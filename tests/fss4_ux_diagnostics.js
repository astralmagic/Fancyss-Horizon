// UX-H exercises the real workspace, H page modules, health calculations and published-log parser.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const {createMiniWindow} = require('./fss4_dom_harness');
const shell = require('../fancyss/res/fss4-ux');
function load(file) {
    vm.runInNewContext(fs.readFileSync(require.resolve('../fancyss/res/' + file), 'utf8'),{window:{Fss4UX:shell}});
}
load('fss4-ux-fields');
load('fss4-ux-diagnostics');
const turns = () => new Promise(resolve => setImmediate(resolve));
function fixture(route,db={},schema='2') {
    const {win,doc}=createMiniWindow({hash:'#'+route});
    Object.assign(win,{
        requestAnimationFrame(fn) {fn();},
        db_ss:{ss_basic_mode:'7',ss_basic_enable:'1',ss_basic_dns_plan:'1',...db},
        db_fss:{fss_data_schema:schema},
        Fss4Nav:require('../fancyss/res/fss4-nav'),
        Fss4Health:require('../fancyss/res/fss4-health'),
        Fss4Network:require('../fancyss/res/fss4-network'),
        Fss4Logs:require('../fancyss/res/fss4-logs'),
        Fss4Failover:require('../fancyss/res/fss4-failover'),
        Fss4Wblist:require('../fancyss/res/fss4-wblist'),
        Fss4Diagnostics:require('../fancyss/res/fss4-diagnostics')
    });
    doc.contains = node => doc.body.contains(node);
    const mount=doc.createElement('div');
    doc.body.appendChild(mount);
    win.Fss4AclEditor=require('../fancyss/res/fss4-acl-editor');
    win.Fss4Acl=require('../fancyss/res/fss4-acl');
    win.Fss4ShuntRules=require('../fancyss/res/fss4-shunt-rules');
    win.Fss4Dualstack=require('../fancyss/res/fss4-dualstack');
    win.Fss4Routes=require('../fancyss/res/fss4-routes');
    const manifest={};
    vm.runInNewContext(fs.readFileSync(require.resolve('../fancyss/res/shunt_manifest.json.js'),'utf8'),manifest);
    win.SHUNT_PRESET_MANIFEST=manifest.SHUNT_PRESET_MANIFEST;
    win.XMLHttpRequest=class {
        open(method,path){ assert.equal(method,'GET');assert.equal(path,'/_api/ss_acl'); }
        setRequestHeader(){}
        send(){ win.aclRequest=this; }
    };
    const u=shell.create(win,mount);
    function click(text) {
        const node=Array.from(doc.querySelectorAll('button')).find(n=>n.textContent===text);
        assert(node,'missing '+text+' on '+u.route());
        assert(!node.disabled,text);
        node.click();
    }
    function control(id,v,type='change') {
        const node=doc.getElementById('ux-'+id) || doc.querySelector('[aria-label="'+id+'"]');
        assert(node,id);
        if (typeof v==='boolean') node.checked=v; else node.value=v;
        const listeners=node._listeners.filter(l=>l.type===type);
        assert(listeners.length,id+' listener');
        for(const l of listeners) l.fn.call(node,{target:node});
    }
    return {win,doc,u,click,control,html:()=>doc.body.textContent};
}
async function test() {
    {
        const {u,click,control,html}=fixture('diag');
        const acl={ok:true,entry6:true,mainMode:7,scopeSummary:{invalidRowCount:0},
            defaultRow:{id:'default',valid:true,raw:{},effective:{mode:7,ports:'all',udp:true,ipv6Applicable:true}},
            rows:[
                {id:'tv',name:'TV',valid:true,raw:{},effective:{mode:0}},
                {id:'phone',name:'Phone',valid:true,raw:{},overlaps:['tv'],effective:{mode:7,ports:'443',udp:false,ipv6Applicable:true}}
            ]};
        let hits=0;
        u.state.aclPreview=()=>acl;
        u.state.nodes=()=>[{uid:'A',name:'东京'}];
        u.state.pathSummary=()=>[{id:'movie',name:'电影',v4:'东京',v6:'拒绝',valid:true}];
        u.state.latestRuntime=()=>({owner:true,order:'matched',sampledAt:Math.floor(Date.now()/1000)});
        u.state.pathCompiler=()=>({traceDualstackDomain(q) {
            hits++;
            assert.equal(q.domain,'video.example');
            assert.equal(q.port,443);
            return {ipv4:{family:'4',entered:true,ruleId:'movie',path:['A'],action:'proxy'},
                ipv6:{family:'4',entered:true,ruleId:'movie',path:['A'],action:'proxy'}};
        }});
        // Unrelated draft must NOT block saved-path diagnosis.
        u.set('unrelated','1',{base:'0',page:'fail',label:'策略'});
        u.go('diag',{device:'tv',q:'video.example'});
        click('检查路径');
        assert.match(html(),/已绕过，未进入分流/);
        assert.equal(hits,0);
        // Overlapping ACL warns but still produces prediction instead of aborting.
        control('diag-device','phone');
        click('检查路径');
        assert.equal(hits,1);
        assert.match(html(),/存在重叠设备例外/);
        assert.match(html(),/东京/);
        assert.match(html(),/Xray 运行中 · 路由顺序一致/);
        const priorRuntime=u.state.latestRuntime;
        u.state.latestRuntime=()=>({...priorRuntime(),order:'unknown'});
        u.state.refreshDiagnosticRuntime();
        assert.match(html(),/路由未核实/);
        assert.doesNotMatch(html(),/路由顺序一致/);
        u.state.latestRuntime=priorRuntime;
        u.state.refreshDiagnosticRuntime();
        assert.match(html(),/60 秒内有效/);
        u.state.latestRuntime=()=>({...priorRuntime(),sampledAt:Math.floor(Date.now()/1000)-61});
        u.state.refreshDiagnosticRuntime();
        assert.match(html(),/采样已过期/);
        assert.doesNotMatch(html(),/路由顺序一致/);
        u.state.latestRuntime=priorRuntime;
        // Default device synthesizes non-matching LAN host without forcing manual IP/MAC.
        control('diag-device','default');
        click('检查路径');
        assert.equal(hits,2);
        assert.match(html(),/东京/);
        u.go('main'); u.go('diag');
        assert.match(html(),/video\.example/);
        control('diag-family','6');
        click('检查路径');
        assert.match(html(),/同一地址族/);
        assert.doesNotMatch(html(),/东京/);
        control('diag-target','电影','input');
        click('检查路径');
        assert.match(html(),/拒绝/);
        control('diag-family','4');
        control('diag-target','unmatched.example','input');
        u.state.pathCompiler=()=>({traceDualstackDomain:()=>({ipv4:{family:'4',entered:true,ruleId:'def',
            source:'fallback',reason:'NO_SERVICE_MATCH',path:['A'],action:'proxy'}})});
        click('检查路径');
        assert.match(html(),/未命中，使用默认出口/);
        assert.match(html(),/出口路径东京/);
        control('diag-target','changed.example','input');
        assert.doesNotMatch(html(),/出口路径东京/);
        u.revert('unrelated');
        assert.equal(u.items().length,0);
    }
    for(const schema of ['1','2']) {
        const {u,doc,click,control,html}=fixture('fail',{ss_failover_enable:'1'},schema);
        assert.doesNotMatch(html(),/自动处理 · 仅演练/);
        control('演练样本','失败 失败');
        click('计算触发条件');
        assert.match(html(),/样本不足/);
        control('演练样本','失败 失败 失败');
        click('计算触发条件');
        assert.match(html(),/命中：连续失败/);
        u.state.canSavePolicy=()=>true;
        let calls=0;
        u.state.confirmPolicy=p=>{
            calls++;
            assert.equal(p.schema,Number(schema));
            assert.equal(p.backupUid,null);
            assert.equal(p.fields.ss_failover_s1,'4');
            assert.deepEqual(Object.keys(p.fields),['ss_failover_s1']);
            assert(!('ss_basic_dns_plan' in p.fields));
            assert(!('ss_basic_curl' in p.fields));
            assert(!('ss_failover_s4_3' in p.fields));
            assert(!('fss_node_failover_backup' in p.fields));
        };
        control('ss_failover_s1','4');
        u.go('checks');
        assert.ok(doc.getElementById('ux-ss_basic_interval'));
        assert.equal(doc.querySelector('a.ux-compat'),null);
        let check;
        u.state.nativeAction=s=>{check=s;};
        control('ss_basic_interval','5');
        control('ss_basic_furl','http://cp.cloudflare.com');
        click('保存检测设置');
        assert.equal(check.action,'checks');
        assert.deepEqual(JSON.parse(JSON.stringify(check.params)),{ss_basic_interval:'5',ss_basic_furl:'http://cp.cloudflare.com'});
        check.onSuccess();
        assert.equal(u.get('ss_failover_s1'),'4');
        u.set('ss_basic_dns_plan','2',{base:'1',page:'dns'});
        u.go('fail');
        click('保存故障策略');
        assert.equal(calls,1);
        control('ss_failover_c1',false);
        assert.match(html(),/至少一个触发条件/);
        assert.equal(Array.from(doc.querySelectorAll('button')).find(n=>n.textContent==='保存故障策略').disabled,true);
    }
    {
        const {u,doc,html}=fixture('fail',{ss_failover_s1:'9'});
        u.state.canSavePolicy=()=>true;
        u.state.confirmPolicy=()=>assert.fail('invalid strategy was accepted');
        assert.match(html(),/连续失败次数超出允许范围/);
        assert.equal(Array.from(doc.querySelectorAll('button')).find(n=>n.textContent==='保存故障策略').disabled,true);
    }
    {
        const {u,click,control,html}=fixture('dig');
        assert.doesNotMatch(html(),/未授权/);
        let finish, attempts=0;
        u.evidence=()=>({loadedRevision:12,dnsPlan:'1'});
        u.state.sampleDns=(domain,type)=>{
            attempts++;
            assert.equal(domain,'video.example'); assert.equal(type,'A');
            return new Promise(resolve=>{finish=resolve;});
        };
        u.set('ss_basic_dns_plan','2',{base:'1'});
        control('ss_basic_dig_opt_usr','video.example','input');
        click('执行 DIG');
        assert.equal(attempts,1);
        const result={schema:1,kind:'dns-sample',group:'custom',type:'A',writes:0,loadedRevision:12,
            sampledAt:Math.floor(Date.now()/1000),upstream:'external',plan:'1',count:1,elapsedMs:52,result:'ok'};
        finish(result); await turns();
        assert.match(html(),/52 ms/);
        assert.match(html(),/路由器 DIG/);
        assert.doesNotMatch(html(),/兼容管理/);
        assert.equal(u.items().length,1);
        click('执行 DIG');
        finish({...result,sampledAt:result.sampledAt-90}); await turns();
        assert.match(html(),/采样已过期/);
        assert.doesNotMatch(html(),/52 ms|有应答/);
        click('执行 DIG');
        u.go('main'); u.go('dig');
        finish(result); await turns();
        assert.doesNotMatch(html(),/52 ms/);
    }
    {
        const {win,u,click,html}=fixture('main');
        const calls=[];
        const secret='token=credential-private';
        win.fetch=async (path,opts)=>{
            calls.push([path,opts.method]);
            return {status:200,text:async ()=>'【20261222 12:00:01】：登录成功 '+secret};
        };
        u.go('logs'); await turns();
        assert.deepEqual(calls,[['/_temp/ss_log.txt','GET']]);
        assert.match(html(),/12:00:01/);
        assert(!html().includes(secret));
        let downloaded;
        win.Blob=Blob;
        win.URL={createObjectURL(blob){downloaded=blob;return 'blob:local';},revokeObjectURL(){}};
        click('下载脱敏记录');
        assert.equal(await downloaded.text(),'20261222 12:00:01   成功');
        assert.equal(calls.length,1);
        click('暂停刷新');
        assert.match(html(),/已暂停/);
        click('国内历史');
        await turns();
        assert.deepEqual(calls[1],['/_temp/ssc_status.txt','GET']);
        click('插件日志');
        await turns();
        assert.match(html(),/已暂停/);
        assert.equal(calls.length,2);
        let count=0;
        u.state.receipts=()=>[{id:'P1',pending:true,at:1,title:'策略',result:'结果未知'}];
        u.state.queryOriginal=()=>count++;
        u.go('main');
        click('查询原任务');
        assert.equal(count,1);
        assert.equal(u.items().length,0);
        u.state.receipts=()=>[{id:'P2',pending:false,at:2,title:'更新',result:'成功'}];
        u.render();
        assert.match(html(),/历史回执/);
        assert.match(html(),/尚未核实/);
        assert.doesNotMatch(html(),/路由顺序一致|Xray 运行中/);
        let reads=0;
        win.Fss4Transport={observe(method){reads++;assert.equal(method,'runtime-read');return Promise.resolve('fixture');}};
        win.Fss4Overview={runtimeReadback(raw) {
            assert.equal(raw,'fixture');
            return {owner:true,order:'matched',sampledAt:Math.floor(Date.now()/1000)};
        }};
        u.render();
        click('读取运行状态');
        await turns();
        assert.equal(reads,1);
        assert.match(html(),/路由顺序一致/);
    }
    for (const schema of ['1','2']) {
        const {u,win,doc,click,control}=fixture('fail',{ss_failover_s4_2:'1'},schema);
        if (schema==='1') Object.assign(win.db_ss,{
            ssconf_basic_node:'1',ssconf_basic_name_1:'One',ssconf_basic__identity_1:'one',ssconf_basic_type_1:'4',
            ssconf_basic_name_2:'Two',ssconf_basic__identity_2:'two',ssconf_basic_type_2:'4'
        });
        else {
            const node=i=>Buffer.from(JSON.stringify({_schema:2,_id:String(i),_identity:'unit'+i,type:'4',name:'Node'+i})).toString('base64');
            Object.assign(win.db_fss,{fss_node_current:'1',fss_node_order:'1,2',fss_node_1:node(1),fss_node_2:node(2)});
        }
        let calls=0;
        u.state.canSavePolicy=()=>true;
        u.state.confirmPolicy=p=>{
            calls++;
            const locator=schema==='2' ? 'fss_node_failover_backup':'ss_failover_s4_3';
            const identity=schema==='2' ? 'fss_node_failover_identity':'fss_failover_node_identity';
            assert.equal(p.fields[locator],'2');
            assert.equal(p.fields[identity],uid);
            assert.equal(p.backupUid,uid);
            assert(!(schema==='1' ? 'fss_node_failover_backup' in p.fields : 'ss_failover_s4_3' in p.fields));
        };
        u.render();
        const choices=doc.getElementById('ux-ss_failover_s4_3').querySelectorAll('option');
        assert.equal(choices.length,2);
        const uid=choices[1].value;
        control('ss_failover_s4_3',uid);
        click('保存故障策略');
        assert.equal(calls,1);
        if (schema==='1') win.db_ss.ssconf_basic__identity_2='changed';
        else delete win.db_fss.fss_node_2;
        u.render();
        assert.equal(Array.from(doc.querySelectorAll('button')).find(n=>n.textContent==='保存故障策略').disabled,true);
        assert.equal(calls,1);
    }
    // The real E compiler must receive the D snapshot, including list precedence.
    load('fss4-ux-network');
    load('fss4-ux-paths');
    {
        const {win,u,control,html}=fixture('fail',{ss_basic_shunt_unified:'1',
            ss_basic_shunt_default_node:'1',ss_basic_shunt_default_node_identity:'u1',
            ss_basic_shunt_rules:Buffer.from(JSON.stringify([{id:'movie',preset:'netflix',target_node_id:'1'}])).toString('base64')});
        Object.assign(win.db_fss,{fss_node_current:'1',fss_node_order:'1,2'});
        for (const id of ['1','2']) win.db_fss['fss_node_'+id]=Buffer.from(JSON.stringify({
            _schema:2,_id:id,_identity:'u'+id,type:'4',name:'node'+id})).toString('base64');
        const nodes=win.Fss4Network.extractNodesFromKv(win.db_fss,{schema:2,edition:'full'});
        u.state.nodes=()=>nodes.map(n=>({...n,id:String(n.locator),shunt:n.capability.shunt,front:n.capability.front}));
        u.state.speedRequest=()=>assert.fail('rendering must not start a check');
        u.state.nativeAction=()=>assert.fail('rendering must not switch traffic');
        u.render();assert.doesNotMatch(html(),/核对并切换备用/);
        control('ss_failover_s4_3',nodes[1].uid);
        assert.doesNotMatch(html(),/核对并切换备用/);
        u.revert('diagnosis.backup');
        Object.assign(win.db_fss,{fss_node_failover_backup:'2',fss_node_failover_identity:nodes[1].uid});
        u.render();assert.match(html(),/核对并切换备用/);
        control('ss_failover_s4_3','');assert.doesNotMatch(html(),/核对并切换备用/);
    }
    {
        const {win,doc,u,control,click,html}=fixture('fail',{ss_basic_shunt_unified:'1',
            ss_basic_shunt_default_node:'2',ss_basic_shunt_default_node_identity:'u2',
            ss_basic_shunt_default_dialer_node:'3',ss_basic_shunt_default_dialer_node_identity:'u3',
            ss_failover_s4_1:'0',ss_failover_s4_2:'3',ss_failover_enable:'1'});
        const names=['Old','Landing','Front'];
        Object.assign(win.db_fss,{fss_node_current:'1',fss_node_order:'1,2,3'});
        names.forEach((name,index)=>{
            const id=String(index+1);
            win.db_fss['fss_node_'+id]=Buffer.from(JSON.stringify({_schema:2,_id:id,_identity:'u'+id,type:'4',name})).toString('base64');
        });
        u.state.nodes=()=>win.Fss4Network.extractNodesFromKv(win.db_fss,{schema:2,edition:'full'})
            .map(n=>({...n,id:String(n.locator),shunt:n.capability.shunt,front:n.capability.front}));
        const saves=[];
        u.state.canSavePolicy=()=>true;
        u.state.confirmPolicy=p=>saves.push(JSON.parse(JSON.stringify(p.fields)));
        u.render();
        assert.match(html(),/Front → Landing/);
        assert.match(html(),/未授权，不自动切换或重启/);
        assert.doesNotMatch(html(),/动作偏好|关闭插件|候选选择|最低延迟/);
        const choices=Array.from(doc.getElementById('ux-ss_failover_s4_3').querySelectorAll('option'));
        assert.deepEqual(choices.map(o=>o.textContent),['不指定备用','Old']);
        control('ss_failover_s4_3',choices[1].value);
        click('保存故障策略');
        assert.deepEqual(saves[0],{fss_node_failover_backup:'1',fss_node_failover_identity:choices[1].value});
        control('ss_failover_s4_3','');
        win.db_ss.ss_basic_shunt_default_node_identity='replaced';
        u.render();
        assert.match(html(),/出口待核对/);
        assert.equal(doc.getElementById('ux-ss_failover_s4_3'),null);
        Object.assign(win.db_ss,{ss_basic_shunt_default_node:'DIRECT',ss_basic_shunt_default_node_identity:'',
            ss_basic_shunt_default_dialer_node:'',ss_basic_shunt_default_dialer_node_identity:''});
        Object.assign(win.db_fss,{fss_node_failover_backup:'3',fss_node_failover_identity:'gone'});
        u.render();
        assert.match(html(),/直连，暂停代理监控/);
        assert.doesNotMatch(html(),/计算触发条件|备用节点|只提醒/);
        click('关闭');click('保存故障策略');
        assert.deepEqual(saves[1],{ss_failover_enable:'0'});
    }
    {
        const {win,doc,u,control,click,html}=fixture('diag',{ss_basic_shunt_unified:'1',
            ss_basic_shunt_default_node:'2',ss_basic_shunt_default_node_identity:'u2',
            ss_basic_shunt_default_dialer_node:'3',ss_basic_shunt_default_dialer_node_identity:'u3',
            ss_basic_proxy_ipv6:'1',ss_basic_proxy_ipv6_outbound:'node',
            ss_basic_proxy_ipv6_node:'4',ss_basic_proxy_ipv6_node_identity:'u4'});
        win.db_fss.fss_node_current='1';
        u.state.nodes=()=>['Old','Landing','Front','IPv6Node'].map((name,i)=>({
            name,id:String(i+1),uid:'N:'+(i+1),identity:'u'+(i+1),locator:i+1,type:4,shunt:true,front:true
        }));
        for (const key of ['socks','probe','relay']) {
            control('diag-device',key);
            click('检查路径');
            assert.equal(doc.getElementById('ux-diag-target'),null);
            assert.match(html(),/Front → Landing/);
            assert.doesNotMatch(html(),/Old|兼容管理/);
        }
        control('diag-device','probe');
        control('diag-family','6');
        click('检查路径');
        assert.match(html(),/IPv6 指定出口/);
        assert.match(html(),/IPv6Node/);
        assert.doesNotMatch(html(),/Front → Landing/);
        win.db_ss.ss_basic_shunt_default_node='DIRECT';
        win.db_ss.ss_basic_shunt_default_node_identity='';
        win.db_ss.ss_basic_shunt_default_dialer_node='';
        win.db_ss.ss_basic_shunt_default_dialer_node_identity='';
        control('diag-device','socks');
        click('检查路径');
        assert.match(html(),/请求被阻止/);
        assert.equal(u.items().length,0);
    }
    {
        const rules=Buffer.from(JSON.stringify([{id:'movie',preset:'netflix',target_node_id:'2'}])).toString('base64');
        const {u,win,click,html}=fixture('diag',{ssconf_basic_node:'1',ss_basic_shunt_default_node:'1',ss_basic_shunt_rules:rules,
            ss_basic_shunt_ingress_mode:'2',ss_basic_proxy_ipv6:'1',ss_wan_white_domain:'video.example'},'1');
        u.state.nodes=()=>[1,2].map(id=>({id:String(id),uid:'N:u'+id,identity:'i'+id,source:'local',name:'节点'+id,type:'4',shunt:true,front:true}));
        win.aclRequest.status=200;
        win.aclRequest.responseText=JSON.stringify({result:[{
            ss_acl_default_mode:'follow', ss_acl_ip_1:'192.168.50.10', ss_acl_mac_1:'AA:BB:CC:00:00:01',
            ss_acl_name_1:'TV',ss_acl_match_1:'mac',ss_acl_mode_1:'0',ss_acl_port_1:'all',
            ss_acl_ip_2:'192.168.50.11', ss_acl_mac_2:'AA:BB:CC:00:00:02',
            ss_acl_name_2:'Phone',ss_acl_match_2:'mac',ss_acl_mode_2:'7',ss_acl_port_2:'all'
        }]});
        win.aclRequest.onload();
        u.go('diag',{device:'acl_1',q:'video.example'});
        click('检查路径');
        assert.match(html(),/已绕过，未进入分流/);
        u.go('diag',{device:'acl_2',q:'video.example'});
        click('检查路径');
        assert.match(html(),/命中优先直连/);
    }
    // #310 PR4 · explicit draft separation, rule context return and DIG/log failure taxonomy UI.
    {
        const {u,win,doc,click,control,html}=fixture('diag',{ss_basic_shunt_unified:'1',
            ss_basic_shunt_default_node:'1',ss_basic_shunt_default_node_identity:'u1'});
        u.state.nodes=()=>['东京','新加坡'].map((name,i)=>({id:String(i+1),uid:'N:'+(i+1),identity:'u'+(i+1),name,type:'4',shunt:true,front:true}));
        u.state.aclPreview=()=>({ok:true,entry6:false,mainMode:7,scopeSummary:{invalidRowCount:0},
            defaultRow:{id:'default',valid:true,raw:{},effective:{mode:7,ports:'all',udp:true,ipv6Applicable:false}},rows:[]});
        u.state.routeInputs=()=>({});
        u.state.pathSummary=()=>[{id:'movie',name:'电影',v4:'东京',v6:'未启用',valid:true}];
        u.state.pathCompiler=()=>({compileRoutes:()=>({}),traceDualstackDomain:(q)=>({resolver:'china',ipv4:{family:'4',entered:true,ruleId:'movie',path:['N:1'],action:'proxy'},ipv6:null})});
        u.go('diag',{source:'rules',q:'video.example',role:'movie',preset:'',device:'default',family:'4'});
        click('检查路径');
        const result=doc.getElementById('ux-diag-result');
        assert.ok(result,'diag result container');
        assert.match(result.textContent,/入口/);
        assert.match(result.textContent,/有效匹配/);
        assert.match(result.textContent,/DNS/);
        assert.match(result.textContent,/前置/);
        assert.match(result.textContent,/落地/);
        assert.match(result.textContent,/证据时间/);
        assert.match(result.textContent,/命中所选规则/);
        assert.match(result.textContent,/未观测/);
        assert.doesNotMatch(result.textContent,/0\s*次/);
        assert.equal(u.items().length,0);
    }
    for (const [mode,label] of [['null','回执不可用'],['reject','执行失败'],['bad','响应不可验证'],['timeout','查询失败']]) {
        const {u,doc,click,control,html}=fixture('dig');
        u.evidence=()=>({loadedRevision:12,dnsPlan:'1'});
        let calls=0;
        u.state.sampleDns=()=>{
            calls++;
            if (mode==='null') return Promise.resolve(null);
            if (mode==='reject') return Promise.reject(new Error('token=SECRET https://sub.example'));
            if (mode==='bad') return Promise.resolve({schema:1,kind:'bogus',secret:'SECRET'});
            return Promise.resolve({schema:1,kind:'dns-sample',group:'custom',type:'A',writes:0,loadedRevision:12,
                sampledAt:Math.floor(Date.now()/1000),upstream:'external',plan:'1',count:0,elapsedMs:null,result:'timeout'});
        };
        control('ss_basic_dig_opt_usr','video.example','input');
        click('执行 DIG'); await turns();
        assert.match(html(),new RegExp(label),mode);
        assert.doesNotMatch(html(),/SECRET|sub\.example/);
        assert.doesNotMatch(html(),/加载 DNS|应用 DNS|加载已保存/);
        assert.ok(Array.from(doc.querySelectorAll('button')).some(b=>b.textContent==='重新查询'),'DIG retry control for '+label);
        assert.equal(calls,1);
    }
    {
        const {win,u,click,html}=fixture('logs');
        let failMode='http';
        win.fetch=async ()=>{
            if (failMode==='http') return {status:503,text:async()=>'SECRET_BODY'};
            if (failMode==='html') return {status:200,text:async()=>'<html>SECRET_LOGIN</html>'};
            throw new Error('token=SECRET');
        };
        u.go('logs'); await turns(); await turns();
        assert.match(html(),/回执不可用/);
        assert.doesNotMatch(html(),/SECRET/);
        assert.doesNotMatch(html(),/加载 DNS|应用 DNS/);
        failMode='html'; click('手动刷新'); await turns(); await turns();
        assert.match(html(),/响应不可验证/);
        assert.doesNotMatch(html(),/SECRET/);
        failMode='net'; click('手动刷新'); await turns(); await turns();
        assert.match(html(),/查询失败/);
        assert.doesNotMatch(html(),/SECRET/);
        win.fetch=async ()=>({status:200,text:async()=>'【20261222 12:00:01】：登录成功'});
        click('重试读取'); await turns(); await turns();
        assert.match(html(),/12:00:01/);
        assert.doesNotMatch(html(),/响应不可验证|回执不可用/);
        win.fetch=async ()=>null;
        click('手动刷新'); await turns(); await turns();
        assert.match(html(),/回执不可用/);
        assert.doesNotMatch(html(),/日志读取请求失败（连接中断或请求被拒绝）/);
        win.fetch=async ()=>undefined;
        click('手动刷新'); await turns(); await turns();
        assert.match(html(),/回执不可用/);
        assert.doesNotMatch(html(),/日志读取请求失败（连接中断或请求被拒绝）/);
        assert.equal(u.items().length,0);
    }
    console.log('UX-H diagnostics, policy, DIG, logs and query-only recovery passed');
}
test().catch(e=>{console.error(e);process.exitCode=1;});
