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
    let spec;
    t.u.state.nativeAction=s=>{spec=s;};
    t.u.set('unrelated','x',{base:'y',label:'服务路径'});
    assert.match(t.text(),/未读取路由器时区/);
    assert.match(t.text(),/等待插件启用/);
    assert.doesNotMatch(t.text(),/已使用本机时区|立即重启插件/);
    assert.equal(t.doc.querySelector('a.ux-compat'),null);
    t.click('修改计划');
    t.set('ss_reboot_check','5');
    assert.equal(t.field('ss_basic_custom').value,'5,9,23');
    t.set('ss_basic_custom','1,1');
    t.click('保存计划');
    assert.equal(spec,undefined);
    assert.match(t.text(),/重复/);
    t.set('ss_basic_custom','9,1');
    t.click('保存计划');
    assert.equal(spec.action,'schedule');
    assert.deepEqual({...spec.params},{ss_reboot_check:'5',ss_basic_time_min:'30',ss_basic_custom:'1,9'});
    assert.match(spec.details.textContent,/插件启用后/);
    t.click('取消');
    assert.equal(t.u.get('unrelated'),'x');
    t.check();
}
{
    const t=setup('cron',{ss_basic_enable:'1',ss_reboot_check:'1',ss_basic_time_min:'30',ss_basic_time_hour:'4'},{time_zone:'CST-8'});
    let spec;
    t.u.state.nativeAction=s=>{spec=s;};
    assert.match(t.text(),/CST-8/);
    assert.match(t.text(),/预计下次执行\d{4}-\d+-\d+ 04:30/);
    t.click('立即重启插件');
    assert.equal(spec.action,'restart');
    assert.deepEqual({...spec.params},{});
    t.click('修改计划');
    t.set('ss_reboot_check','3');
    t.set('ss_basic_day','31');
    t.click('保存计划');
    assert.match(spec.details.textContent,/短月/);
    assert.equal(C.buildCronExpression(spec.params).expression,'30 4 31 * *');
    t.set('ss_reboot_check','4');
    t.set('ss_basic_inter_pre','2');
    t.set('ss_basic_inter_hour','7');
    t.click('保存计划');
    assert.deepEqual({...spec.params},{ss_reboot_check:'4',ss_basic_inter_pre:'2',ss_basic_inter_hour:'7'});
    t.set('ss_reboot_check','0');
    t.click('保存计划');
    assert.deepEqual({...spec.params},{ss_reboot_check:'0'});
    t.check();
}
{
    const t=setup('core',{ss_basic_nonetcheck:'1',ss_basic_shunt_unified:'1'},{PKG_TYPE:'lite',PKG_ARCH:'hnd'});
    let spec;
    t.u.state.nativeAction=s=>{spec=s;};
    assert.equal(t.doc.querySelector('a.ux-compat'),null);
    t.click('修改设置');
    assert.match(t.text(),/统一出口需完整重启/);
    for (const k of [...C.INTERNAL_OPT_KEYS,'ss_basic_mcore','ss_basic_shunt_hot_reload']) assert.equal(t.field(k),null);
    t.set('ss_basic_tfo',true);
    t.set('ss_basic_tfo',false);
    t.click('保存设置');
    assert.equal(spec,undefined);
    t.set('ss_basic_nonetcheck',false);
    t.set('ss_basic_noruncheck',true);
    t.click('保存设置');
    assert.equal(spec.action,'performance');
    assert.deepEqual({...spec.params},{ss_basic_nonetcheck:'0',ss_basic_noruncheck:'1'});
    assert.match(spec.details.textContent,/下次启动生效/);
    assert.match(spec.details.textContent,/延迟发现/);
    assert.equal(t.u.items().length,0);
    t.check();
}
{
    const t=setup('core',{ss_basic_enable:'1'},{PKG_TYPE:'full',PKG_ARCH:'hnd_v8'});
    t.u.state.nativeAction=()=>assert.fail('stale modal submitted');
    t.click('修改设置');
    for (const key of C.CORE_PREF_FIELDS) assert.ok(t.field(key),key);
    t.set('ss_basic_mcore',true);
    t.win.db_ss.ss_basic_mode='2';
    t.click('保存设置');
    assert.match(t.text(),/配置已变化/);
    t.click('取消');
}
{
    const t=setup('update',{ss_basic_rule_update:'0',chnroute_numbers:'5375',chnroute_ips:'2838111'},
        {fss4_legacy_rule_stats:{gfwlist_numbers:'6,742'}});
    assert.match(t.text(),/6,742 条域名/);
    assert.doesNotMatch(t.text(),/未知|均待独立核实/);
    assert.match(t.text(),/5375 段 · 2838111 个 IP/);
    assert.equal(t.field('ss_basic_rule_update_time'),null);
    let plan;
    t.u.state.nativeAction=p=>{plan=p;};
    t.set('ss_basic_rule_update','1');
    t.set('ss_basic_rule_update_time','6');
    t.click('保存规则计划');
    assert.equal(plan.action,'ruleSchedule');
    assert.equal(plan.params.ss_basic_rule_update_time,'6');
    assert.equal(Object.keys(plan.params).length,5);
    assert.equal('ss_basic_version_local' in plan.params,false);
    t.check();
}
{
    const t=setup('backup');
    assert.equal(t.doc.querySelectorAll('a.ux-compat').length,0,'no classic fallback or unverified restore');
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
    assert.match(t.text(),/仅本地预检/);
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
console.log('UX-G4 · native schedule, restart and performance previews, isolated backup inspector passed');
