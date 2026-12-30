// UX-G4 · normal controls, scoped previews, isolated backup parsing and cancellation.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const {createMiniWindow} = require('./fss4_dom_harness.js');
const UX = require('../fancyss/res/fss4-ux.js');
const B = require('../fancyss/res/fss4-backup-ui.js');
const C = require('../fancyss/res/fss4-cron-core.js');
const M = require('../fancyss/res/fss4-maintenance.js');
const Nav = require('../fancyss/res/fss4-nav.js');
for (const section of ['fields','maintenance']) {
    vm.runInNewContext(fs.readFileSync(require.resolve('../fancyss/res/fss4-ux-'+section+'.js'),'utf8'),{window:{Fss4UX:UX}});
}
function setup(route, db={}, extra={}) {
    const {win,doc}=createMiniWindow({hash:'#'+route});
    win.Fss4Nav=Nav;
    win.Fss4BackupUi=B;
    win.Fss4CronCore=C;
    win.Fss4Maintenance=M;
    win.SHUNT_PRESET_MANIFEST=[{id:'demo',count:1}];
    win.db_ss={ss_basic_version_local:'3.6.10',ss_basic_enable:'0',ss_basic_mode:'7',...db};
    win.requestAnimationFrame=fn=>fn();
    win.Uint8Array=Uint8Array;
    win.scrollTo=()=>{};
    win.FileReader=class {
        readAsArrayBuffer(file) {this.result=Uint8Array.from(file.bytes).buffer; this.onload();}
    };
    Object.assign(win,extra);
    const saved=JSON.stringify(win.db_ss);
    const mount=doc.createElement('div');
    doc.body.appendChild(mount);
    const u=UX.create(win,mount);
    function button(text) {
        const found=doc.body.getElementsByTagName('button').find(el=>(el.getAttribute('aria-label') || el.textContent)===text);
        assert.ok(found,text+' not present on '+doc.body.textContent.slice(-250));
        return found;
    }
    function field(key) {return doc.getElementById('ux-'+key);}
    function set(key,v,type='change') {
        const control=field(key);
        assert.ok(control,key);
        if(control.type==='checkbox') control.checked=!!v;
        else control.value=v;
        const listener=control._listeners.find(item=>item.type===type);
        assert.ok(listener,key+' '+type+' event');
        listener.fn({target:control});
    }
    function file(contents) {
        const bytes = Buffer.from(contents);
        field('ss_file').files=[{size:bytes.length,bytes}];
    }
    return {win,u,doc,field,set,button,click:text=>button(text).click(),file,text:()=>doc.body.textContent,
        check:()=>assert.equal(JSON.stringify(win.db_ss),saved)};
}
{
    const t=setup('cron',{ss_reboot_check:'1',ss_basic_time_min:'30',ss_basic_time_hour:'4',
        ss_basic_custom:C.encodeCustomHoursField('5,9,23')});
    t.u.set('unrelated','x',{base:'y',label:'服务路径'});
    assert.equal(t.field('ss_reboot_check'),null,'cron must be read-only under Scheme A');
    assert.match(t.text(),/未读取路由器时区/);
    assert.doesNotMatch(t.text(),/已使用本机时区/);
    assert.ok(t.doc.querySelector('a.ux-compat'));
    assert.equal(t.u.get('unrelated'),'x');
    t.check();
}
{
    const t=setup('cron',{ss_reboot_check:'1',ss_basic_time_min:'30',ss_basic_time_hour:'4'},{time_zone:'CST-8'});
    assert.match(t.text(),/CST-8/);
    assert.match(t.text(),/下一次执行\d{4}-\d+-\d+ 04:30/);
    t.check();
}
{
    const t=setup('core',{ss_basic_nonetcheck:'1',ss_basic_shunt_hot_reload:'1'});
    assert.match(t.text(),/1 \/ 4/);
    assert.ok(t.doc.querySelector('a.ux-compat'));
    for (const k of C.INTERNAL_OPT_KEYS) assert.equal(t.field(k),null);
    assert.equal(t.u.items().length,0);
    t.check();
}
{
    const t=setup('update',{ss_basic_rule_update:'0',chnroute_numbers:'5375',chnroute_ips:'2838111'},
        {fss4_legacy_rule_stats:{gfwlist_numbers:'6,742'}});
    assert.match(t.text(),/6,742 条域名/);
    assert.doesNotMatch(t.text(),/未知|均待独立核实/);
    assert.match(t.text(),/5375 段 · 2838111 个 IP/);
    assert.equal(t.field('ss_basic_rule_update_time'),null);
    assert.ok(t.doc.querySelector('a.ux-compat'));
    t.check();
}
{
    const t=setup('backup');
    assert.ok(t.doc.querySelectorAll('a.ux-compat').length>=2,'export and clear should link directly to classic');
    t.file('not a configuration'); t.click('核对备份文件');
    assert.match(t.text(),/无法读取备份/);
    t.click('取消');
    t.file(Buffer.from([31,139,8,0,0,0,0,0,0,3])); t.click('核对备份文件');
    assert.match(t.text(),/不能用于配置恢复/);
    t.click('取消');
    const testSecret='private-fixture-link';
    const native=B.serializeNativeJsonExport({...t.win.db_ss,ss_online_links:testSecret});
    t.u.set('ss_basic_dns_plan','2',{base:'1',page:'dns'});
    t.file(native);
    const checksum=t.doc.body.querySelector('[placeholder="可选，64 位 SHA-256"]');
    checksum.value='1'.repeat(64);
    t.click('核对备份文件');
    assert.match(t.text(),/备份摘要不一致/);
    t.click('取消');
    checksum.value='';
    t.click('核对备份文件');
    assert.match(t.text(),/备份文件核对结果/);
    assert.match(t.text(),/去兼容管理执行恢复/);
    assert.doesNotMatch(t.text(),/仅建立恢复草稿/);
    assert.equal(t.u.items().length,1,'backup inspection must not create fake restore drafts');
    assert.doesNotMatch(t.text()+JSON.stringify(t.u.items()),new RegExp(testSecret));
    t.click('取消');
    assert.equal(t.u.get('ss_basic_dns_plan'),'2');
    t.check();
}
{
    let wait;
    const t=setup('backup',{}, {FileReader:class {
        readAsArrayBuffer(file) {
            this.result=Uint8Array.from(file.bytes).buffer;
            wait=()=>this.onload();
        }
    }});
    t.file(B.serializeNativeJsonExport(t.win.db_ss));
    t.click('核对备份文件');
    t.u.go('core');
    wait();
    assert.equal(t.u.route(),'core');
    assert.doesNotMatch(t.text(),/备份文件核对结果/);
    assert.equal(t.u.items().length,0);
    t.check();
}
console.log('UX-G4 · read-only maintenance summaries and isolated backup inspector passed · no configuration writes');
