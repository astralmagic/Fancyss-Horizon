// Canonical nodes / subscriptions / speed pages, hooks, modal stack and legacy redirects.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const {createMiniWindow} = require('./fss4_dom_harness');
const shell = require('../fancyss/res/fss4-ux');
const nav = require('../fancyss/res/fss4-nav');
for (const name of ['fields','nodes']) {
    const filename = require.resolve('../fancyss/res/fss4-ux-'+name);
    vm.runInNewContext(fs.readFileSync(filename,'utf8'), {window:{Fss4UX:shell}}, {filename});
}
const b64 = value => Buffer.from(JSON.stringify(value)).toString('base64');
const source = {
    _schema:2, _id:'2', _identity:'a', _b64_mode:'raw', type:'0', _source:'manual', _source_scope:'local',
    name:'香港 02', server:'hk.example.invalid', port:'443', password:'test-only-value', method:'aes-256-gcm'
};
const standby = Object.assign({},source,{_id:'8', _identity:'b', name:'SS-08', server:'ss8.example.invalid'});
const sample = 'ss://YWVzLTI1Ni1nY206Zm9v@example.invalid:443#Foo';
const flush = () => new Promise(resolve => setImmediate(resolve));
const FORBIDDEN = /预检|reload|回读|草稿|后端|RPC|原型|模拟|建议代理|建议直连|旧版|原「|不再|合并到一页|集中在一页|在当前设置下不可用|仅可本地预检|本地预检/;

function open(route='nodes', schema=2, lite=false, second=standby, setup) {
    const hash = route.startsWith('#') ? route : '#'+route;
    const {win,doc,scheduler} = createMiniWindow({hash});
    const requests = [], nativeCalls = [], exitCalls = [], speedCalls = [];
    const ss = {ss_basic_mode:'7',ss_basic_enable:'1',ssconf_basic_node:'2',ss_basic_latency_val:'1',ss_basic_qrcode:'1'};
    const fss = {fss_data_schema:String(schema)};
    if (schema === 1) {
        for (const n of [source,second]) for (const [k,v] of Object.entries(n)) {
            if (!k.startsWith('_')) ss['ssconf_basic_'+k+'_'+n._id] = (k==='password' ? Buffer.from(v).toString('base64') : v);
        }
    } else Object.assign(fss,{fss_node_order:'2,8',fss_node_next_id:'9',fss_node_2:b64(source),fss_node_8:b64(second)});
    Object.assign(win,{
        Fss4Nav:nav, Fss4Nodes:require('../fancyss/res/fss4-nodes'),
        Fss4NodeEditor:require('../fancyss/res/fss4-node-editor'), Fss4Latency:require('../fancyss/res/fss4-latency'),
        Fss4Imports:require('../fancyss/res/fss4-imports'), Fss4Subscribe:require('../fancyss/res/fss4-subscribe'),
        Fss4Dualstack:require('../fancyss/res/fss4-dualstack'), Fss4ShuntRules:require('../fancyss/res/fss4-shunt-rules'),
        db_ss:ss,db_fss:fss,PKG_TYPE:lite?'lite':'full',requestAnimationFrame(fn) {fn();},
        crypto:{getRandomValues(array){for (let i=0;i<array.length;i++) array[i]=(i*17+3)%256;return array;}},
        localStorage:{getItem(){return null;},setItem(){},removeItem(){}},
        jQuery:{ajax(req){assert.equal(req.type,'GET');assert.equal(req.url,'/_api/ss_subprof_');requests.push(req);}}
    });
    doc.contains = node => doc.body.contains(node);
    const root = doc.createElement('div');doc.body.appendChild(root);
    const u = shell.create(win,root);
    u.state.references = id => id === '2' ? ['未命中出口'] : [];
    u.state.profileTransportSecure = () => true;
    u.state.nativeAction = spec => nativeCalls.push(spec);
    u.state.openExit = (id,uid) => exitCalls.push({id,uid});
    u.state.speedRequest = (op,data) => {
        speedCalls.push({op,data});
        return Promise.resolve({requestId:data.requestId || '',state:op==='start'?'done':'idle',total:1,completed:1,url:'gstatic',
            results:op==='start'?[{index:0,id:data.nodes[0].id,binding:'a'.repeat(64),status:'ok',ms:37}]:[]});
    };
    if (typeof setup === 'function') setup(u,win);
    u.render();
    const label = name => Array.from(doc.querySelectorAll('button')).filter(b=>b.textContent===name || b.getAttribute('aria-label')===name);
    function button(name,index=0) {
        const control=label(name)[index];assert(control,'missing button '+name+' on '+u.route()+' · '+doc.body.textContent.slice(-380));return control;
    }
    function click(name,index) {const n=button(name,index);assert(!n.disabled,name+' disabled');n.click();}
    function set(id,value,type='input') {
        const n = typeof id === 'string' ? doc.getElementById('ux-'+id) || doc.getElementById(id) : id;
        assert(n,'missing '+id+' on '+u.route()+' · '+doc.body.textContent.slice(-400));
        if (typeof value==='boolean') n.checked=value; else n.value=value;
        const event = n._listeners.find(x=>x.type===type);
        assert(event,'no '+type+' listener for '+id);
        event.fn.call(n,{target:n,type});
    }
    function checkPrivate() {
        assert.doesNotMatch(JSON.stringify(u.items())+win.location.hash+doc.body.textContent,/test-only-value|ss:\/\/|example.invalid\/token|inline-secret/);
    }
    function checkCleanCopy() {
        assert.doesNotMatch(doc.body.textContent, FORBIDDEN, doc.body.textContent.slice(-500));
        assert.doesNotMatch(doc.body.innerHTML, /view=classic/);
        assert.equal(doc.querySelector('a.ux-compat'),null);
    }
    return {win,u,doc,scheduler,requests,nativeCalls,exitCalls,speedCalls,label,button,click,set,checkPrivate,checkCleanCopy,ss,fss};
}
function dialogTitle(doc) { const list = Array.from(doc.querySelectorAll('.ux-dialog h2')); return list.length ? list[list.length-1].textContent : ''; }
function buttonByText(doc,text,root) { return Array.from((root || doc).querySelectorAll('button')).find(b=>b.textContent===text); }
function setInput(doc,id,value,type='input') {
    const n = doc.getElementById(id); assert.ok(n,'field '+id); n.value = value;
    n._listeners.find(l=>l.type===type).fn({target:n});
}
const TASKS_SRC = fs.readFileSync(require.resolve('../fancyss/res/fss4-ux-tasks.js'),'utf8');
function hashProjection(win,keys) {
    return win.Fss4Dualstack.sha256Hex(keys.map(k => {
        const v = k.indexOf('fss_')===0 ? win.db_fss[k] : win.db_ss[k];
        return String(v==null?'':v)+'\n';
    }).join(''));
}
function attachRealNativeAction(u,wire,onConfirm,previewSummary) {
    let plugin;
    vm.runInNewContext(TASKS_SRC,{window:{Fss4UX:{register(fn){plugin=fn;}}}});
    plugin(u);
    const win = u.win;
    let seed = 3;
    win.crypto = {getRandomValues(arr){for (let i=0;i<arr.length;i++) arr[i]=(seed++*17+i)%256;return arr;}};
    const pendingPreviews = [];
    win.Fss4Transport = {createRouterTransport() {
        return {
            close() {},
            nativeAction(verb,data) {
                wire.push({verb,data});
                if (verb === 'preview') {
                    const make = () => ({state:'ready',writes:0,requestId:data.requestId,action:data.action,summary:previewSummary});
                    if (!previewSummary) return new Promise(resolve => pendingPreviews.push(() => resolve(make())));
                    return Promise.resolve(make());
                }
                if (verb === 'confirm') return Promise.resolve(onConfirm(data));
                return Promise.resolve({});
            }
        };
    }};
    u.readSnapshot = (w,ok) => ok(w.db_ss,w.db_fss);
    win.$ = {ajax(opts){opts.success({result:[Object.assign({},win.db_ss)]});}};
    return {resolvePreview(){const fn = pendingPreviews.shift();if (fn) fn();}};
}
const PROFILE_PROJ_KEYS = id => ['ss_subprof_ids','ss_subprof_'+id,'ss_subprof_'+id+'_state'];
const REMOVE_NODE_PROJ_KEYS = ['fss_node_order','fss_node_next_id','fss_node_catalog_ts','fss_node_config_ts'];

async function main() {
    {
        const {doc, u} = open('nodes?q=SS-08');
        assert.match(doc.body.textContent, /命中 1\/2/);
        assert.ok(doc.getElementById('ux-node-8'));
        assert.ok(!doc.getElementById('ux-node-2'));
        u.go('config',{nodeId:'8'});
        assert.equal(dialogTitle(doc),'节点详情');
        assert.equal(nav.resolveRoute('#diag?target=example.org').params.q,'example.org');
    }
    assert.equal(nav.PAGES.length,13);
    assert.equal(nav.PAGE_BY_HASH.nodes.title,'节点库');
    assert.equal(nav.PAGE_BY_HASH.subscriptions.title,'订阅与导入');
    assert.equal(nav.PAGE_BY_HASH.speed.title,'延迟测试');
    {
        const {u} = open('nodes');
        for (const k of ['config','profiles','imports','defaults','prefs']) assert.throws(()=>u.page(k,function(){}),/Non-canonical/);
        assert.throws(()=>u.page('nodes',function(){}),/Duplicate/);
    }
    assert.equal(nav.resolveRoute('#config?node=8').canonicalHash,'#nodes');
    assert.equal(nav.resolveRoute('#config?node=8').params.node,'8');
    assert.equal(nav.resolveRoute('#config').params.open,'newNode');
    assert.equal(nav.resolveRoute('#profiles?profile=p1').canonicalHash,'#subscriptions');
    assert.equal(nav.resolveRoute('#profiles?profile=p1').params.profile,'p1');
    assert.equal(nav.resolveRoute('#imports').canonicalHash,'#subscriptions');
    assert.deepEqual({...nav.resolveRoute('#imports').params},{open:'import',importTab:'uri'});
    assert.deepEqual({...nav.resolveRoute('#defaults').params},{open:'defaults'});
    assert.deepEqual({...nav.resolveRoute('#prefs').params},{open:'viewPrefs'});

    for (const schema of [1,2]) for (const lite of [false,true]) {
        const {u,doc,click,set,checkPrivate,checkCleanCopy,button} = open('nodes',schema,lite);
        assert.equal(u.route(),'nodes');
        assert.equal(doc.querySelector('.ux-top h2').textContent,'节点库');
        assert.equal(doc.querySelector('.ux-top .sub').textContent,'2 个节点');
        const seg = doc.querySelector('.ux-icon-seg');
        assert.ok(seg,'icon segmented group present');
        const icons = Array.from(seg.querySelectorAll('button'));
        assert.equal(icons.length,3);
        icons.forEach(b=>{
            assert.equal(b.textContent.trim(),'');
            assert.ok(b.querySelector('svg'));
            assert.ok(b.getAttribute('title'));
        });
        assert.doesNotMatch(doc.body.textContent,/当前视图|视图设置|切换紧凑双列|切换宽松列表|点击卡片/);
        assert.ok(doc.querySelector('.ux-node-results').className.includes('grid'));
        click('列表视图');
        assert.ok(!doc.querySelector('.ux-node-results').className.includes('grid'));
        assert.equal(u.pref('ss_basic_node_cards'),'0');
        assert.ok(button('列表视图').className.includes('on'));
        click('卡片视图');
        assert.ok(doc.querySelector('.ux-node-results').className.includes('grid'));
        assert.equal(u.pref('ss_basic_node_cards'),'1');
        click('隐藏服务器地址');
        assert.doesNotMatch(doc.body.textContent,/hk\.example\.invalid|ss8\.example\.invalid/);
        assert.ok(button('显示服务器地址'));
        click('显示服务器地址');
        assert.match(doc.body.textContent,/hk\.example\.invalid/);
        checkCleanCopy();

        set(doc.querySelector('input[type="search"]'),'SS-08');
        assert.match(doc.body.textContent,/命中 1\/2/);
        click('有引用');
        assert.match(doc.body.textContent,/命中 0\/2/);
        click('清除筛选');
        assert.match(doc.body.textContent,/命中 2\/2/);
        assert.doesNotMatch(doc.body.textContent,/未用作出口/);
        checkPrivate();
        u.go('speed');
        assert.equal(u.route(),'speed');
        assert.equal(doc.querySelector('.ux-top h2').textContent,'延迟测试');
        assert.equal(doc.querySelector('.ux-top .sub').textContent,'测速不会影响当前上网');
        assert.ok(buttonByText(doc,'定时测速'));
        assert.ok(buttonByText(doc,'批量测速'));
        assert.ok(!buttonByText(doc,'默认出口检测'));
        assert.equal(u.items().length,0);
        checkCleanCopy();
        u.go('subscriptions');
        assert.equal(doc.querySelector('.ux-top h2').textContent,'订阅与导入');
        assert.equal(doc.querySelector('.ux-top .sub'),null,'subscriptions subtitle is empty');
        assert.ok(buttonByText(doc,'默认设置'));
        assert.ok(buttonByText(doc,'添加订阅 / 导入节点'));
        assert.doesNotMatch(doc.body.textContent,/没有订阅链接？/);
        checkCleanCopy();
    }

    {
        // Detail modal inline params, modal stack detail -> edit -> save refresh, no config jump.
        const {u,doc,click,checkPrivate,checkCleanCopy,fss,nativeCalls} = open('nodes');
        const goCalls = [], origGo = u.go.bind(u);
        u.go = function(r,p) { goCalls.push(r); return origGo(r,p); };
        doc.getElementById('ux-node-8').click();
        assert.equal(dialogTitle(doc),'节点详情');
        const paramsDetails = Array.from(doc.querySelectorAll('.ux-node-params')).pop();
        assert.ok(paramsDetails && paramsDetails.tagName === 'DETAILS');
        assert.equal(paramsDetails.getAttribute('open'),null);
        assert.match(paramsDetails.textContent,/密码|加密/);
        const dialogs = Array.from(doc.querySelectorAll('.ux-dialog')); assert.match(dialogs[dialogs.length-1].textContent,/编辑节点/);
        click('分享');
        if (buttonByText(doc,'显示二维码与链接')) click('显示二维码与链接');
        click('取消');
        assert.equal(dialogTitle(doc),'节点详情','QR cancel pops child and reveals detail');
        click('设为未命中出口');

        click('编辑节点');
        assert.equal(dialogTitle(doc),'编辑节点');
        assert.equal(doc.querySelectorAll('.ux-dialog').length,2,'detail and editor stacked');
        setInput(doc,'ux-local-name','SS-08 新名');
        click('保存');
        assert.equal(nativeCalls.length,1);
        assert.equal(nativeCalls[0].action,'localNode');
        assert.equal(nativeCalls[0].confirm,false);
        fss.fss_node_8 = b64(Object.assign({},standby,{name:'SS-08 新名'}));
        u.close();
        nativeCalls[0].onSuccess({nodeId:'8'});
        assert.equal(dialogTitle(doc),'节点详情');
        assert.match(dialogTitle(doc)+' '+Array.from(doc.querySelectorAll('.ux-dialog')).pop().textContent,/SS-08 新名/);
        click('取消');
        assert.equal(doc.querySelectorAll('.ux-dialog').length,0);
        assert.deepEqual(goCalls.filter(r=>r==='config'),[]);
        checkCleanCopy();checkPrivate();
    }
    {
        // Detail single speed test updates inline result; u.state hooks work.
        const {u,doc,click,speedCalls} = open('nodes');
        u.state.openNodeDetail('8');
        assert.equal(dialogTitle(doc),'节点详情');
        click('测速');
        await flush();
        assert.match(doc.querySelector('.ux-dialog').textContent,/37 ms/);
        assert.equal(speedCalls.filter(c=>c.op==='start').length,1);
        assert.equal(speedCalls.find(c=>c.op==='start').data.nodes[0].id,'8');
        u.closeAllModals();
        u.state.openNodeEditor(null);
        assert.equal(dialogTitle(doc),'新增节点');
        assert.match(doc.querySelector('.ux-dialog').textContent,/协议支持说明/);
        assert.ok(Array.from(doc.querySelectorAll('span')).some(s=>s.textContent==='密码 / UUID'));
        u.closeAllModals();
        u.state.openNodeEditor('8');
        assert.equal(dialogTitle(doc),'编辑节点');
        u.closeAllModals();
    }
    {
        // Legacy deep links and auto-open consumption (each opens once).
        const legacyNode = open('config?node=8');
        assert.equal(legacyNode.u.route(),'nodes');
        assert.equal(dialogTitle(legacyNode.doc),'节点详情');
        assert.match(legacyNode.doc.querySelector('.ux-dialog').textContent,/SS-08/);
        assert.equal(legacyNode.u.params().node,undefined);
        legacyNode.u.render();
        assert.equal(legacyNode.doc.querySelectorAll('.ux-dialog').length,1);
        legacyNode.click('取消');
        legacyNode.u.render();
        assert.equal(legacyNode.doc.querySelectorAll('.ux-dialog').length,0,'params.node consumed only once');

        const newNode = open('config');
        assert.equal(newNode.u.route(),'nodes');
        newNode.u.closeAllModals();
        newNode.u.state.openNodeEditor(null);
        assert.equal(dialogTitle(newNode.doc),'新增节点');
        newNode.u.render();
        assert.equal(newNode.doc.querySelectorAll('.ux-dialog').length,1);

        const prefs = open('prefs');
        assert.equal(prefs.u.route(),'nodes');
        assert.equal(dialogTitle(prefs.doc),'显示偏好');
        prefs.checkCleanCopy();

        const defs = open('defaults');
        assert.equal(defs.u.route(),'subscriptions');
        assert.equal(dialogTitle(defs.doc),'订阅默认设置');

        const impFile = open('imports?tab=file');
        assert.equal(impFile.u.route(),'subscriptions');
        assert.equal(dialogTitle(impFile.doc),'添加订阅 / 导入节点');
        assert.equal(impFile.button('本地文件').getAttribute('aria-pressed'),'true');
        impFile.checkCleanCopy();
    }
    {
        // Import hub URI tab: local check -> tags -> batchNodes confirm:false.
        const {u,doc,click,set,nativeCalls,checkCleanCopy,checkPrivate} = open('subscriptions');
        u.state.openImportHub('uri');
        assert.equal(dialogTitle(doc),'添加订阅 / 导入节点');
        assert.equal(buttonByText(doc,'分享链接').getAttribute('aria-pressed'),'true');
        set('submgr_uri_input',sample+'\nmalformed\n'+sample);
        click('检查链接');
        assert.match(doc.body.textContent,/检查结果/);
        assert.match(doc.body.textContent,/可导入 1/);
        assert.match(doc.body.textContent,/重复 1/);
        assert.match(doc.body.textContent,/格式有误 1/);
        const submit = doc.getElementById('ux-import-submit');
        assert.ok(submit && submit.textContent==='导入选中的 1 个节点' && !submit.disabled);
        submit.click();
        assert.equal(nativeCalls.length,1);
        assert.equal(nativeCalls[0].action,'batchNodes');
        assert.equal(nativeCalls[0].confirm,false);
        assert.equal(nativeCalls[0].params.rows.length,1);
        assert.equal(u.items().length,0);
        checkCleanCopy();checkPrivate();
    }
    {
        // SubDefaults uses modal-local draft, never global u.set drafts, confirm:false.
        const {u,doc,click,win,nativeCalls,checkCleanCopy} = open('subscriptions');
        win.db_ss.ss_subprof_ids = 'p1';
        u.state.openSubDefaults();
        assert.equal(dialogTitle(doc),'订阅默认设置');
        setInput(doc,'ux-ssr_subscribe_mode','3','change');
        setInput(doc,'ux-ss_basic_include','Tokyo','input');
        assert.equal(u.items().length,0);
        click('保存');
        assert.equal(nativeCalls.length,1);
        const spec = nativeCalls[0];
        assert.equal(spec.action,'subDefaults');
        assert.equal(spec.confirm,false);
        assert.equal(spec.params.ssr_subscribe_mode,'3');
        assert.equal(spec.params.ss_basic_include,'Tokyo');
        for (const k of ['ss_online_links','ss_adv_sub','ss_subprof_ids','ss_basic_node_update','ss_basic_node_update_day','ss_basic_node_update_hr'])
            assert.ok(!(k in spec.params),k+' omitted');
        assert.equal(u.items().length,0);
        checkCleanCopy();
        u.closeAllModals();

        // Without profiles schedule defaults are included and valid.
        const second = open('subscriptions');
        second.u.state.openSubDefaults();
        second.click('保存');
        const params = second.nativeCalls[0].params;
        assert.equal(params.ss_basic_node_update,'0');
        assert.match(params.ss_basic_node_update_day,/^[0-7]$/);
        assert.match(params.ss_basic_node_update_hr,/^\d+$|^1\d|^2[0-3]$/);
    }
    {
        // Subscriptions cards, profile actions, params.profile highlight and cached reads.
        const boundNode = Object.assign({},standby,{_id:'8',name:'SubNode',_source:'subscribe',_source_scope:'profile_p1',_profile_id:'p1',group:'Source'});
        const s = open('subscriptions?profile=p2',2,false,boundNode);
        assert.equal(s.u.route(),'subscriptions');
        assert.equal(s.u.params().profile,undefined);
        assert.equal(s.requests.length,1);
        const profKv = {
            ss_subprof_ids:'p1,p2',
            ss_subprof_p1:b64({version:1,id:'p1',name:'Source',url:'https://src.invalid/token',enabled:true,schedule:{enabled:false}}),
            ss_subprof_p1_state:b64({version:1,id:'p1',last_ok_ts:100}),
            ss_subprof_p2:b64({version:1,id:'p2',name:'Backup',url:'https://two.invalid/sub',enabled:false,schedule:{enabled:false}}),
            ss_subprof_p2_state:b64({version:1,id:'p2',last_ok_ts:50})
        };
        s.requests[0].success({result:[profKv]});
        assert.match(s.doc.body.textContent,/Source/);
        assert.match(s.doc.body.textContent,/绑定节点 1 个/);
        assert.match(s.doc.body.textContent,/绑定节点 0 个/);
        assert.match(s.doc.body.textContent,/1 个节点正在使用，暂不可删除/);
        const card1 = s.doc.getElementById('ux-profile-p1'), card2 = s.doc.getElementById('ux-profile-p2');
        assert.ok(!buttonByText(card1,'删除'),'bound profile has no delete button');
        assert.ok(buttonByText(card2,'删除'),'unbound profile has delete button');
        assert.ok(card2.className.includes('hl'),'profile param highlight persisted after ajax render');
        s.checkCleanCopy();
        buttonByText(card1,'立即同步').click();
        assert.equal(s.nativeCalls.at(-1).action,'profile');
        assert.equal(s.nativeCalls.at(-1).params.op,'sync');
        assert.equal(s.nativeCalls.at(-1).confirm,false);
        assert.equal(s.nativeCalls.at(-1).label,'同步订阅');
        assert.equal(s.nativeCalls.at(-1).title,'同步订阅');
        assert.equal(s.nativeCalls.at(-1).previewDetails,undefined);
        s.u.closeAllModals();

        buttonByText(card2,'删除').click();
        const removeProfSpec = s.nativeCalls.at(-1);
        assert.equal(removeProfSpec.action,'profile');
        assert.equal(removeProfSpec.params.op,'remove');
        assert.equal(removeProfSpec.confirm,true);
        assert.equal(removeProfSpec.label,'确认删除');
        s.u.closeAllModals();

        buttonByText(card2,'编辑').click();
        assert.equal(dialogTitle(s.doc),'编辑档案');
        setInput(s.doc,'ux-submgr_profile_name','Backup 2');
        buttonByText(s.doc,'保存').click();
        const editSpec = s.nativeCalls.at(-1);
        assert.equal(editSpec.params.op,'edit');
        assert.equal(editSpec.confirm,false);
        assert.equal(editSpec.params.fields.name,'Backup 2');
        s.u.closeAllModals();

        s.u.go('nodes'); s.u.go('subscriptions');
        assert.equal(s.requests.length,1,'profiles cached across route switches');
        assert.match(s.doc.body.textContent,/Source/);
        s.checkCleanCopy();

        s.click('添加订阅 / 导入节点');
        assert.equal(dialogTitle(s.doc),'添加订阅 / 导入节点');
        assert.equal(buttonByText(s.doc,'订阅链接').getAttribute('aria-pressed'),'true');
        for (const tabLabel of ['订阅链接','分享链接','本地文件','ssLinks']) {
            s.click(tabLabel);
            assert.equal(buttonByText(s.doc,tabLabel).getAttribute('aria-pressed'),'true');
            s.checkCleanCopy();
        }
        s.u.closeAllModals();
        s.click('默认设置');
        assert.equal(dialogTitle(s.doc),'订阅默认设置');
        s.checkCleanCopy();
        s.u.closeAllModals();

        s.u.go('speed');
        s.click('定时测速');
        assert.equal(dialogTitle(s.doc),'定时测速');
        s.checkCleanCopy();
        setInput(s.doc,'ux-ss_basic_lt_cru_time','15','change');
        s.click('保存');
        assert.equal(s.nativeCalls.at(-1).action,'speedSchedule');
        assert.equal(s.nativeCalls.at(-1).confirm,false);
        assert.deepEqual({...s.nativeCalls.at(-1).params},{ss_basic_lt_cru_opts:'1',ss_basic_lt_cru_time:'15'});
        s.checkCleanCopy();
    }
    {
        // Subscription node detail shows source management and local copy option where eligible.
        const subNode = Object.assign({},standby,{_id:'8',_source:'subscribe',_source_scope:'profile_p1',_profile_id:'p1',group:'Source'});
        const s = open('nodes',2,false,subNode);
        s.doc.getElementById('ux-node-8').click();
        assert.match(s.doc.querySelector('.ux-dialog').textContent,/由订阅管理/);
        assert.ok(!buttonByText(s.doc,'编辑节点'));
        s.checkCleanCopy();
    }
    {
        // Import hub defaults to uri tab; explicit 'sub' and importTab param still open subscription tab.
        const d = open('subscriptions');
        const baseReqs = d.requests.length;
        d.u.state.openImportHub();
        assert.equal(dialogTitle(d.doc),'添加订阅 / 导入节点');
        assert.equal(buttonByText(d.doc,'分享链接').getAttribute('aria-pressed'),'true');
        assert.equal(d.requests.length,baseReqs,'uri tab does not trigger profile reads');
        for (const tabLabel of ['订阅链接','分享链接','本地文件','ssLinks']) assert.ok(d.button(tabLabel));
        d.u.closeAllModals();

        const p = open('subscriptions');
        p.u.go('subscriptions',{open:'import',importTab:'sub'});
        assert.equal(buttonByText(p.doc,'订阅链接').getAttribute('aria-pressed'),'true','importTab:sub opens sub tab');
        p.u.closeAllModals();
    }
    {
        // Sub tab auto-reads at most once per hub open: failure never loops and manual retry drives reads.
        const f = open('subscriptions');
        assert.equal(f.requests.length,1);
        f.requests[0].error();
        assert.equal(f.requests.length,1,'failed initial read does not loop on page');
        f.u.state.openImportHub('sub');
        assert.equal(buttonByText(f.doc,'订阅链接').getAttribute('aria-pressed'),'true');
        assert.equal(f.requests.length,2,'first entry to sub tab auto-reads once after failure');
        f.requests[1].error();
        assert.equal(f.requests.length,2,'failed auto-read shows error state without auto-retry');
        assert.match(f.doc.body.textContent,/订阅信息读取失败/);
        f.u.render();
        f.click('分享链接');
        f.click('订阅链接');
        assert.equal(f.requests.length,2,'switching back to error sub tab does not auto-read again');
        f.click('重试');
        assert.equal(f.requests.length,3,'manual retry starts one read');
        f.requests[2].error();
        assert.equal(f.requests.length,3,'failed manual retry stays idle');
        assert.match(f.doc.body.textContent,/订阅信息读取失败/);
        f.click('重试');
        assert.equal(f.requests.length,4);
        f.requests[3].success({result:[{ss_subprof_ids:''}]});
        assert.equal(f.requests.length,4,'successful retry renders form without further reads');
        assert.ok(f.doc.getElementById('ux-submgr_profile_url'),'subscription form rendered after successful retry');
        f.checkCleanCopy();
    }
    {
        // Unsaved items from another page do not lock node deletion or batch import.
        const del = open('nodes');
        del.u.set('other.page.flag','1',{base:'0',page:'dns',scope:'other',label:'其他页'});
        assert.equal(del.u.items().length,1);
        del.doc.getElementById('ux-node-8').click();
        const dialogs = del.doc.querySelectorAll('.ux-dialog');
        const detail = dialogs[dialogs.length-1];
        const delBtn = buttonByText(detail,'删除');
        assert.ok(delBtn,'delete button on node detail');
        delBtn.click();
        const rmNodeSpec = del.nativeCalls.find(c=>c.action==='removeNode');
        assert.ok(rmNodeSpec,'node deletion proceeds with other-page unsaved items');
        assert.equal(rmNodeSpec.confirm,true);
        assert.equal(rmNodeSpec.label,'确认删除');
        assert.equal(del.u.items().length,1);

        const b = open('subscriptions');
        b.u.set('other.page.flag','1',{base:'0',page:'dns',scope:'other',label:'其他页'});
        b.u.state.openImportHub('uri');
        setInput(b.doc,'ux-submgr_uri_input',sample);
        b.click('检查链接');
        const submit = b.doc.getElementById('ux-import-submit');
        assert.ok(submit && !submit.disabled,'batch submit enabled despite other-page unsaved items');
        submit.click();
        assert.equal(b.nativeCalls.length,1);
        assert.equal(b.nativeCalls[0].action,'batchNodes');
        assert.doesNotMatch(b.doc.body.textContent,/请先处理其他页面的未保存改动/);
        assert.equal(b.u.items().length,1);
    }
    {
        // Real nativeAction: profile sync runs silent preview->confirm with progress card summary and no confirm modal.
        const boundNode = Object.assign({},standby,{_id:'8',name:'SubNode',_source:'subscribe',_source_scope:'profile_p1',_profile_id:'p1'});
        const s = open('subscriptions',2,false,boundNode);
        const profKv = {
            ss_subprof_ids:'p1',
            ss_subprof_p1:b64({version:1,id:'p1',name:'Source',url:'https://src.invalid/token',enabled:true,schedule:{enabled:false}}),
            ss_subprof_p1_state:b64({version:1,id:'p1',last_ok_ts:100})
        };
        Object.assign(s.win.db_ss,profKv);
        s.requests[0].success({result:[profKv]});
        const wire = [];
        attachRealNativeAction(s.u,wire,data => ({
            state:'saved',action:'profile',profileId:'p1',requestId:data.requestId,schema:2,
            savedHash:hashProjection(s.win,PROFILE_PROJ_KEYS('p1'))
        }),{added:1,updated:2,kept:3,removed:0});
        buttonByText(s.doc.getElementById('ux-profile-p1'),'立即同步').click();
        assert.ok(s.doc.querySelector('[data-ux-task-float]'),'non-blocking progress card shown immediately for sync');
        assert.equal(s.u.progress.active(),true);
        assert.equal(s.u.modalDepth(),0,'sync opens no confirmation modal');
        await flush();await flush();await flush();await flush();
        assert.equal(wire.filter(w=>w.verb==='preview').length,1);
        assert.equal(wire.filter(w=>w.verb==='confirm').length,1,'sync confirm sent once automatically');
        assert.equal(wire[0].data.requestId,wire[1].data.requestId,'preview and confirm share requestId');
        assert.equal(s.u.progress.state(),'success');
        const card = s.doc.querySelector('[data-ux-task-float]');
        assert.match(card.textContent,/已保存/);
        assert.match(card.textContent,/新增 1 个 · 更新 2 个 · 保留 3 个/);
        assert.equal(s.u.modalDepth(),0);
    }
    {
        // Real nativeAction: node removal still requires confirm card click before sending confirm.
        const del = open('nodes');
        const wire = [];
        const ctrl = attachRealNativeAction(del.u,wire,data => {
            const nextFss = Object.assign({},del.win.db_fss,{fss_node_order:String(del.win.db_fss.fss_node_order||'').split(',').filter(x=>x&&x!=='8').join(',')});
            delete nextFss.fss_node_8;
            del.win.db_fss = nextFss;
            return {state:'saved',action:'removeNode',nodeId:'8',requestId:data.requestId,schema:2,savedHash:hashProjection(del.win,REMOVE_NODE_PROJ_KEYS)};
        });
        del.doc.getElementById('ux-node-8').click();
        const detail = del.doc.querySelectorAll('.ux-dialog');
        buttonByText(detail[detail.length-1],'删除').click();
        assert.equal(wire.filter(w=>w.verb==='preview').length,1);
        assert.equal(wire.filter(w=>w.verb==='confirm').length,0,'no confirm before preview ready and user click');
        ctrl.resolvePreview();
        await flush();await flush();await flush();
        assert.equal(wire.filter(w=>w.verb==='confirm').length,0,'preview ready still sends no confirm before user click');
        const openDialogs = del.doc.querySelectorAll('.ux-dialog');
        const confirmBtn = buttonByText(openDialogs[openDialogs.length-1],'确认删除');
        assert.ok(confirmBtn,'explicit delete confirmation button shown');
        confirmBtn.click();
        assert.equal(wire.filter(w=>w.verb==='confirm').length,1,'user click triggers exactly one confirm');
        await flush();await flush();await flush();await flush();
        assert.equal(wire.filter(w=>w.verb==='confirm').length,1,'confirm never re-sent');
        assert.equal(del.u.progress.state(),'success');
        assert.equal(del.win.db_fss.fss_node_8,undefined);
    }
    {
        // Real nativeAction: unbound profile removal also waits for explicit confirm before writing.
        const p = open('subscriptions');
        const profKv = {
            ss_subprof_ids:'p2',
            ss_subprof_p2:b64({version:1,id:'p2',name:'Backup',url:'https://two.invalid/sub',enabled:false,schedule:{enabled:false}}),
            ss_subprof_p2_state:b64({version:1,id:'p2',last_ok_ts:50})
        };
        Object.assign(p.win.db_ss,profKv);
        p.requests[0].success({result:[profKv]});
        const wire = [];
        const ctrl = attachRealNativeAction(p.u,wire,data => {
            p.win.db_ss = Object.assign({},p.win.db_ss,{ss_subprof_ids:''});
            delete p.win.db_ss.ss_subprof_p2;
            delete p.win.db_ss.ss_subprof_p2_state;
            return {state:'saved',action:'profile',profileId:'p2',requestId:data.requestId,schema:2,savedHash:hashProjection(p.win,PROFILE_PROJ_KEYS('p2'))};
        });
        buttonByText(p.doc.getElementById('ux-profile-p2'),'删除').click();
        ctrl.resolvePreview();
        await flush();await flush();await flush();
        assert.equal(wire.filter(w=>w.verb==='confirm').length,0,'profile remove sends no confirm before user click');
        const openDialogs = p.doc.querySelectorAll('.ux-dialog');
        buttonByText(openDialogs[openDialogs.length-1],'确认删除').click();
        assert.equal(wire.filter(w=>w.verb==='confirm').length,1);
        await flush();await flush();await flush();await flush();
        assert.equal(p.u.progress.state(),'success');
        assert.equal(p.win.db_ss.ss_subprof_p2,undefined);
    }
}
main().then(()=>console.log('PASS canonical nodes, subscriptions and speed pages, hooks, modal stack, legacy redirects and copy rules')).catch(err=>{console.error(err);process.exitCode=1;});
