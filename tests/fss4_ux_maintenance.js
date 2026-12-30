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
    const t=setup('cron',{ss_reboot_check:'0',ss_basic_custom:C.encodeCustomHoursField('5,9,23')});
    t.u.set('unrelated','x',{base:'y',label:'服务路径'});
    assert.equal(t.field('ss_basic_time_hour'),null);
    t.set('ss_reboot_check','1');
    assert.match(t.text(),/未读取路由器时区/);
    assert.doesNotMatch(t.text(),/已使用本机时区/);
    t.set('ss_reboot_check','2');
    assert.ok(t.field('ss_basic_week'));
    t.set('ss_reboot_check','3');
    t.set('ss_basic_day','31');
    assert.match(t.text(),/短月没有所选日期/);
    t.set('ss_reboot_check','4');
    assert.equal(t.field('ss_basic_inter_min').options.length,7);
    t.set('ss_basic_inter_pre','2');
    assert.equal(t.field('ss_basic_inter_hour').options.length,12);
    t.set('ss_basic_inter_pre','3');
    assert.equal(t.field('ss_basic_inter_day').options.length,30);
    t.set('ss_reboot_check','5');
    assert.equal(t.field('ss_basic_custom').value,'5,9,23');
    t.set('ss_basic_custom','0,24','input');
    assert.equal(t.button('仅保存重启计划').disabled,true);
    t.set('ss_basic_custom','0,22','input');
    assert.equal(t.button('仅保存重启计划').disabled,false);
    t.click('仅保存重启计划');
    assert.match(t.text(),/不会立即重启/);
    t.click('取消');
    t.click('立即重启'); t.click('再次核对影响');
    assert.match(t.text(),/未取得同版本、已核验的恢复点/);
    t.click('取消');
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
    t.set('ss_basic_nonetcheck',false);
    assert.match(t.text(),/0 \/ 4/);
    assert.equal(t.u.items().length,1);
    for (const k of C.INTERNAL_OPT_KEYS) assert.equal(t.field(k),null);
    t.check();
}
{
    const t=setup('update',{ss_basic_rule_update:'0',chnroute_numbers:'5375',chnroute_ips:'2838111'},
        {fss4_legacy_rule_stats:{gfwlist_numbers:'6,742'}});
    assert.match(t.text(),/6,742 条域名/);
    assert.doesNotMatch(t.text(),/未知|均待独立核实/);
    assert.match(t.text(),/5375 段 · 2838111 个 IP/);
    assert.equal(t.field('ss_basic_rule_update_time'),null);
    t.set('ss_basic_rule_update','1');
    assert.equal(t.field('ss_basic_rule_update_time').options.length,24);
    for (const key of ['gfwlist','chnlist','chnroute']) t.set('ss_basic_'+key+'_update',false);
    assert.equal(t.button('保存规则更新计划').disabled,true);
    t.set('ss_basic_chnroute_update',true);
    t.click('保存规则更新计划');
    assert.match(t.text(),/资源范围CHNRoute/);
    t.click('取消');
    t.click('立即更新规则'); t.click('核对本次更新');
    assert.match(t.text(),/确认手动更新范围/);
    t.click('取消'); t.click('更新 Xray');
    assert.match(t.text(),/无法|未取得/);
    t.check();
}
{
    const t=setup('backup');
    for (const kind of ['旧版兼容配置','新版 JSON 配置','打包插件']) {
        t.click(kind);
        assert.match(t.text(),/核对导出范围/);
        t.click('取消');
    }
    t.click('清空配置'); t.click('核对清空范围');
    assert.match(t.text(),/无清空执行权限/);
    t.click('取消');
    t.file('not a configuration'); t.click('检查恢复差异');
    assert.match(t.text(),/无法读取备份/);
    t.click('取消');
    t.file(Buffer.from([31,139,8,0,0,0,0,0,0,3])); t.click('检查恢复差异');
    assert.match(t.text(),/不能用于配置恢复/);
    t.click('取消');
    const testSecret='private-fixture-link';
    const native=B.serializeNativeJsonExport({...t.win.db_ss,ss_online_links:testSecret});
    t.u.set('ss_basic_dns_plan','2',{base:'1',page:'dns'});
    t.file(native);
    const checksum=t.doc.body.querySelector('[placeholder="可选，64 位十六进制"]');
    checksum.value='1'.repeat(64);
    t.click('检查恢复差异');
    assert.match(t.text(),/备份摘要不一致/);
    t.click('取消');
    checksum.value='';
    t.click('检查恢复差异');
    assert.match(t.text(),/已有 1 项草稿可能冲突/);
    t.click('仅建立恢复草稿');
    assert.equal(t.u.items().length,2);
    assert.doesNotMatch(t.text()+JSON.stringify(t.u.items()),new RegExp(testSecret));
    t.u.revert('maintenance.restore');
    t.u.render();
    assert.doesNotMatch(t.text(),/查看恢复草稿/);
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
    t.click('检查恢复差异');
    t.u.go('core');
    wait();
    assert.equal(t.u.route(),'core');
    assert.doesNotMatch(t.text(),/仅建立恢复草稿/);
    assert.equal(t.u.items().length,0);
    t.check();
}
console.log('UX-G4 · update, backup, cron and core previews passed · no configuration writes');
