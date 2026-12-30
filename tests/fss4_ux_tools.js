// UX-G · searchable controls, shared aliases, library, preferences and compatibility boundary.
'use strict';
const assert=require('node:assert/strict'), fs=require('node:fs'), vm=require('node:vm');
const {createMiniWindow}=require('./fss4_dom_harness');
const UX=require('../fancyss/res/fss4-ux');
const Nav=require('../fancyss/res/fss4-nav');
const manifest={};
vm.runInNewContext(fs.readFileSync(require.resolve('../fancyss/res/shunt_manifest.json.js'),'utf8'),manifest);
for(const moduleName of ['fields','tools']){
    vm.runInNewContext(fs.readFileSync(require.resolve('../fancyss/res/fss4-ux-'+moduleName),'utf8'),{window:{Fss4UX:UX}});
}
UX.register(u=>{
    u.state.pathModel=()=>({rules:[{preset:'netflix'}]});
    u.state.nodes=()=>[];
    u.state.addRule=id=>{u.state.selectedPreset=id;};
    u.page('rules',()=>u.el('span',{},'分流与出口'));
});
assert.equal(UX.enabled({location:{search:'?view=classic'}}),false);
assert.equal(UX.enabled({location:{search:'?preview=classic'}}),true);
for(const pkg of ['full','lite']){
    const {win,doc}=createMiniWindow({hash:'#library'});
    const saved={ss_basic_row:'11',ss_basic_block_webrtc:'0',ss_basic_block_webrtc_node:'74'};
    Object.assign(win,{Fss4Nav:Nav,Fss4ShuntRules:require('../fancyss/res/fss4-shunt-rules'),
        SHUNT_PRESET_MANIFEST:manifest.SHUNT_PRESET_MANIFEST,db_ss:{...saved},db_fss:{},PKG_TYPE:pkg,
        requestAnimationFrame(fn){fn();}});
    doc.contains=n=>doc.body.contains(n);
    const mount=doc.createElement('div');
    doc.body.appendChild(mount);
    const u=UX.create(win,mount);
    const byId=k=>doc.getElementById('ux-'+k);
    const btn=label=>Array.from(doc.querySelectorAll('button')).find(b=>b.textContent===label);
    function edit(id,value,event='change'){
        const target=byId(id);
        assert.ok(target && !target.disabled,id);
        target.value=value;
        const actions=target._listeners.filter(l=>l.type===event);
        assert.equal(actions.length,1);
        actions[0].fn.call(target,{target,type:event});
    }
    assert.equal(u.state.catalog.length,379);
    // Frozen #262 appendix, independent of how many pages use generic controls.
    const counts={};
    for(const [route,kind,raw,canonical] of require('./fixtures/fss4_ux_control_index.json')){
        counts[kind]=(counts[kind] || 0)+1;
        assert.ok(u.state.catalog.some(f=>route===f.p && (kind==='alias' ?
            canonical===f.raw && (f.alias || []).includes(raw) : f.raw===raw)),route+' '+raw);
    }
    assert.deepEqual(counts,{form:233,action:81,dynamic:65,alias:90});
    for(const f of u.state.catalog) assert.ok(f.raw && f.n && Nav.PAGE_BY_HASH[f.p],JSON.stringify(f));
    assert.match(mount.textContent,/显示 40 \/ 40 组/);
    assert.doesNotMatch(mount.textContent,/bundled|清单不完整/);
    byId('library-ai').click();
    assert.equal(u.state.selectedPreset,'ai');
    assert.equal(doc.querySelector('a.ux-compat'),null);
    edit('search-library','Netflix','input');
    assert.ok(byId('library-netflix'));
    byId('library-netflix').click();
    assert.equal(u.route(),'rules');assert.equal(u.params().preset,'netflix');
    u.go('help');
    edit('search-help','ss_basic_server','input');
    assert.match(mount.textContent,/服务器地址/);
    assert.doesNotMatch(mount.textContent,/ss_basic_server/);
    u.go('prefs');edit('ss_basic_row','12');
    assert.equal(u.pref('ss_basic_row'),'12');
    assert.equal(doc.querySelector('a.ux-compat'),null);
    assert.equal(u.items().length,0,'display preference must not pollute business drafts');
    assert.equal(u.hasPrefs(),true);
    btn('恢复默认偏好').click();
    assert.equal(u.pref('ss_basic_row'),'11');
    assert.equal(u.hasPrefs(),false);
    u.go('defaults');
    assert.equal(doc.querySelector('a.ux-compat'),null);
    assert.equal(byId('ss_online_links'),null);
    let spec;
    u.state.nativeAction=v=>{spec=v;};
    edit('ss_basic_online_ua','2');
    btn('保存订阅默认值').click();
    assert.equal(spec.action,'subDefaults');
    assert.deepEqual(JSON.parse(JSON.stringify(spec.params)),{ss_basic_online_ua:'2'});
    spec.onSuccess();
    edit('ss_basic_node_update','1');
    btn('保存订阅默认值').click();
    assert.equal(spec.params.ss_basic_node_update_hr,'3');
    assert.equal(spec.params.ss_basic_node_update_day,'6');
    const days=Object.fromEntries(u.state.catalog.find(f=>f.raw==='ss_basic_node_update_day').o);
    assert.equal(days[7],'周日'); assert.equal(days[0],'每天');
    spec.onSuccess();
    u.go('rtc');
    assert.equal(byId('ss_basic_block_webrtc_node'),null);
    assert.equal(u.saved('ss_basic_block_webrtc_node'),'74');
    assert.ok(doc.querySelector('a.ux-compat'));
    // Zero-friction compat link when 0 drafts; warning modal only when business drafts exist.
    u.go('help');
    const compatLink=doc.querySelector('a.ux-compat');
    assert.ok(compatLink && compatLink.getAttribute('target')==='_blank');
    assert.match(compatLink.getAttribute('rel'),/noopener/);
    compatLink.click();
    assert.equal(doc.querySelector('.ux-dialog'),null,'0 drafts should open compat in 1 click');
    u.set('ss_basic_dns_plan','2',{base:'1',page:'dns',label:'DNS 主方案'});
    doc.querySelector('a.ux-compat').click();
    assert.match(doc.body.textContent,/不会带入兼容管理/);
    btn('取消').click();
    assert.equal(u.items().length,1);
    u.revert('ss_basic_dns_plan');
    assert.equal(u.items().length,0);
    assert.deepEqual(win.db_ss,saved);
}
console.log('UX-G PASS 379 catalog records, 40 collections, aliases, instant prefs, WebRTC, zero-friction compat');
