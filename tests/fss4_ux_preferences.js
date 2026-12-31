// #284 browser preferences, scope isolation, #283 stable-order handoff. No router connection.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs'), vm = require('node:vm');
const {createHash} = require('node:crypto');
const {createMiniWindow} = require('./fss4_dom_harness');
const UX = require('../fancyss/res/fss4-ux');
for (const name of ['fields','tools','nodes']) {
    const filename = require.resolve('../fancyss/res/fss4-ux-' + name);
    vm.runInNewContext(fs.readFileSync(filename, 'utf8'), {window:{Fss4UX:UX}}, {filename});
}
const shared = new Map(), key = 'fss4.ux.display.v1';
function open({storage=shared, hash='', pkg='full', schema='2', prefs={}, blocked=false}={}) {
    const {win,doc} = createMiniWindow({hash});
    const calls = [], fss = {fss_data_schema:schema}, ss = {ss_basic_mode:'7', ss_basic_qrcode:'1', ...prefs};
    if (schema === '2') Object.assign(fss, {fss_node_order:'2,8,9', fss_node_current:'2'});
    for (const id of ['2','8','9']) {
        const node = {_schema:2, _id:id, _identity:'sample-' + id, _b64_mode:'raw', type:'0',
            name:'Node-' + id, server:'host-' + id + '.invalid', port:'443', method:'aes-256-gcm', password:'private-data'};
        if (schema === '2') fss['fss_node_' + id] = Buffer.from(JSON.stringify(node)).toString('base64');
        else for (const k of Object.keys(node)) ss['ssconf_basic_' + k + '_' + id] = node[k];
    }
    Object.assign(win, {Fss4Nav:require('../fancyss/res/fss4-nav'), Fss4Nodes:require('../fancyss/res/fss4-nodes'),
        Fss4Dualstack:require('../fancyss/res/fss4-dualstack'), db_ss:ss, db_fss:fss, PKG_TYPE:pkg,
        requestAnimationFrame(fn) { fn(); },
        localStorage: {
            getItem:k=>storage.get(k),
            setItem(k,v) { if (blocked) throw Error('quota'); storage.set(k,v); },
            removeItem:k=>storage.delete(k)
        }});
    doc.contains = n=>doc.body.contains(n);
    const mount = doc.createElement('div');
    doc.body.appendChild(mount);
    const u = UX.create(win, mount);
    u.state.nativeAction = spec=>calls.push(spec);
    u.render();
    const control = label=>Array.from(doc.querySelectorAll('button')).find(b=>b.textContent===label || b.getAttribute('aria-label')===label);
    function click(label) {
        const b = control(label);
        assert.ok(b && !b.disabled, label + ' · ' + doc.body.textContent.slice(-430));
        b.click();
    }
    function change(name, value) {
        const input = doc.getElementById('ux-ss_basic_' + name);
        if (typeof value === 'boolean') input.checked=value;
        else input.value=value;
        input._listeners.find(l=>l.type==='change').fn({target:input});
    }
    return {u,doc,ss,fss,calls,control,click,change};
}
for (const pkg of ['full','lite']) for (const schema of ['1','2']) {
    shared.clear();
    const {u,ss,calls,change,click,control,doc} = open({pkg,schema,hash:'#prefs'});
    const snapshot = {...ss};
    u.set('ss_basic_dns_plan','2',{base:'1',page:'dns',label:'DNS 主方案'});
    change('tablet',true); change('row','12'); change('node_cards',false);
    change('qrcode',false); change('noserver',true); change('dragable',false);
    assert.equal(calls.length,0);
    assert.deepEqual(ss,snapshot);
    assert.equal(u.items().length,1);
    assert.equal(open({pkg,schema}).u.route(),'nodes');
    assert.equal(open({pkg,schema,hash:'#home'}).u.route(),'home');
    assert.equal(open({pkg,schema,storage:new Map()}).u.route(),'home');
    const reopened = open({pkg,schema});
    assert.equal(reopened.doc.querySelector('.ux-node-results').style.maxHeight,'792px');
    assert.doesNotMatch(reopened.doc.body.textContent,/host-.+invalid/);
    assert.ok(!reopened.control('调整节点顺序'));
    reopened.click('显示地址');
    assert.match(reopened.doc.body.textContent,/host-2.invalid/);
    reopened.click('Node-2 · 查看用途');
    assert.ok(!reopened.control('二维码与分享'));
    reopened.click('取消');
    reopened.u.go('prefs'); reopened.u.go('nodes');
    assert.doesNotMatch(reopened.doc.body.textContent,/host-.+invalid/);
    assert.equal(open({pkg,schema}).u.pref('ss_basic_noserver'),'1');
    assert.equal(doc.querySelector('a.ux-compat'),null);
    click('设为路由器默认值');
    assert.equal(calls.length,1);
    const job = calls[0];
    assert.equal(job.action,'preferences');
    assert.deepEqual({...job.params},{row:'12',node_cards:'0',qrcode:'0',noserver:'1',tablet:'1',dragable:'0'});
    assert.deepEqual(ss,snapshot);
    assert.equal(u.items().length,1);
    job.onSuccess(); // No readback means no erasure.
    assert.ok(u.hasPrefs());
    for (const [k,v] of Object.entries(job.params)) ss['ss_basic_' + k] = v;
    change('row','13'); job.onSuccess();
    assert.equal(u.pref('ss_basic_row'),'13','stale receipt must preserve later edits');
    click('恢复默认偏好');
    assert.equal(u.pref('ss_basic_row'),'12');
    assert.equal(u.hasPrefs(),false);
    assert.equal(shared.size,0);
    assert.equal(open({pkg,schema,prefs:ss,storage:new Map()}).u.route(),'nodes');
    assert.ok(!control('设为路由器默认值'));
}
{
    shared.set(key,'{"ss_basic_row":"36","ss_basic_tablet":[],"fss_node_order":"9,2,8","x":"private-data"}');
    const {u,change} = open({hash:'#prefs'});
    assert.equal(u.hasPrefs(),false);
    u.setPref('fss_node_2','private-data');
    change('tablet',true);
    assert.deepEqual(JSON.parse(shared.get(key)),{ss_basic_tablet:'1'});
    shared.clear();
    const blocked = open({blocked:true,hash:'#prefs'});
    blocked.change('row','17');
    assert.equal(blocked.u.pref('ss_basic_row'),'17');
    assert.match(blocked.doc.body.textContent,/仅当前页面生效/);
    assert.equal(shared.size,0);
}
for (const qr of ['0','1']) for (const drag of ['0','1']) {
    const {control,doc,click,calls,fss,u} = open({hash:'#nodes',prefs:{ss_basic_qrcode:qr,ss_basic_dragable:drag}});
    let exit;
    u.state.openExit = (id,uid)=>{exit={id,uid};};
    click('Node-8 · 查看用途');
    assert.equal(!!control('二维码与分享'),qr==='1');
    click('设为未命中出口');
    assert.equal(exit.id,'8');
    assert.equal(exit.uid,u.state.nodes()[1].uid);
    click('取消');
    assert.equal(!!control('调整节点顺序'),drag==='1');
    if (drag === '0') continue;
    click('调整节点顺序');
    click('上移 Node-8'); click('取消');
    assert.equal(calls.length,0);
    click('调整节点顺序');
    const transfer = {setData(type,value) { assert.equal(value,'move'); }};
    function dragEvent(index,type) {
        const row = doc.getElementById('ux-order-'+index);
        row._listeners.find(l=>l.type===type).fn({dataTransfer:transfer,preventDefault(){}});
    }
    dragEvent(1,'dragstart'); dragEvent(0,'drop');
    click('核对顺序');
    assert.equal(calls.length,1);
    const sha = text=>createHash('sha256').update(text).digest('hex');
    assert.equal(calls[0].action,'order');
    assert.deepEqual({...calls[0].params},{before:'2,8,9',after:'8,2,9',
        binding:sha(['2','8','9'].map(id=>sha(fss['fss_node_'+id])).join(','))});
    assert.equal(fss.fss_node_order,'2,8,9');
    assert.equal(shared.size,0);
    assert.equal(u.items().length,0);
}
console.log('PASS #284 browser defaults, privacy, deep links and isolated preference / order previews');
