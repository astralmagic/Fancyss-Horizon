// Real workspace controls, pure ACL/DNS/list models and a manually scheduled read-only endpoint.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const {createMiniWindow} = require('./fss4_dom_harness');
const shell = require('../fancyss/res/fss4-ux');
const src = fs.readFileSync(require.resolve('../fancyss/res/fss4-ux-network'), 'utf8');
vm.runInNewContext(src, {window:{Fss4UX:shell}});
const tv = {
    ss_acl_default_mode:'0', ss_acl_default_ports:'22,80,443', ss_acl_default_udp:'0', ss_acl_default_quic:'1',
    ss_acl_ip_1:'192.168.50.10', ss_acl_mac_1:'AA:BB:CC:00:00:01', ss_acl_name_1:'TV客厅',
    ss_acl_match_1:'mac', ss_acl_mode_1:'7', ss_acl_port_1:'all', ss_acl_udp_1:'0', ss_acl_quic_1:'1'
};
function open(route, overrides, lite) {
    const {win,doc} = createMiniWindow({hash:'#'+route});
    const reads = [];
    Object.assign(win,{
        Fss4Nav:require('../fancyss/res/fss4-nav'),
        Fss4Acl:require('../fancyss/res/fss4-acl'),
        Fss4AclEditor:require('../fancyss/res/fss4-acl-editor'),
        Fss4DnsConfig:require('../fancyss/res/fss4-dns-config'),
        Fss4Wblist:require('../fancyss/res/fss4-wblist'),
        db_ss:Object.assign({ss_basic_mode:'7',ss_basic_dns_plan:'1',ss_basic_proxy_ipv6:'1'},overrides),
        db_fss:{fss_data_schema:lite ? '1' : '2'},
        PKG_TYPE:lite ? 'lite' : 'full',
        requestAnimationFrame(fn) { fn(); },
        XMLHttpRequest:class {
            open(method,url) { this.method=method; this.url=url; }
            setRequestHeader() {}
            send(body) { this.body=body; reads.push(this); }
            finish(value) { this.responseText=JSON.stringify({result:[value]}); this.status=200; this.onload(); }
        }
    });
    doc.contains = node => doc.body.contains(node);
    const mount = doc.createElement('div');
    doc.body.appendChild(mount);
    const u = shell.create(win,mount);
    function control(id) {
        const n=doc.getElementById('ux-'+id);
        assert(n, 'missing control '+id+' on '+u.route());
        return n;
    }
    function edit(id,value,event='change') {
        const node=control(id);
        assert(!node.disabled, 'disabled '+id);
        if (typeof value==='boolean') node.checked=value;
        else node.value=value;
        const listeners=node._listeners.filter(x=>x.type===event);
        assert(listeners.length > 0, 'missing listener '+id);
        for (const fn of listeners) fn.fn.call(node,{target:node,type:event});
    }
    function click(title) {
        const n=Array.from(doc.querySelectorAll('button')).find(b=>b.textContent===title || b.getAttribute('aria-label')===title);
        assert(n, 'missing button '+title+' on '+u.route());
        assert(!n.disabled);
        n.click();
    }
    return {u,doc,win,reads,control,edit,click,verify(){
        assert(reads.every(x=>x.method==='GET' && x.url==='/_api/ss_acl' && x.body===null));
    }};
}
for (const lite of [false,true]) {
    const {u,doc,reads,edit,control,click,verify}=open('dns',{},lite);
    assert.equal(u.items().length,0);
    edit('ss_basic_dns_plan','2');
    assert.equal(u.items().length,1);
    assert.equal(control('ss_basic_dns_plan').value,'2');
    assert.equal(doc.querySelectorAll('[data-ux-field="ss_basic_dns_plan"]').length,1);
    u.go('china');
    assert.equal(u.get('ss_basic_dns_plan'),'2');
    assert.ok(doc.querySelector('a.ux-compat'));
    click('切换主方案为此项');
    assert.equal(u.items().length,0);
    assert.equal(doc.getElementById('ux-ss_basic_chng_china_udp_1_opt'),null,'read-only upstream under Scheme A');
    u.go('smart');
    assert.equal(u.state.dnsCheck('2').ok,true);
    assert.ok(doc.querySelector('a.ux-compat'));
    u.go('devices');
    assert.equal(reads.length,1);
    assert.equal(u.state.aclPreview(),null);
    assert.doesNotMatch(doc.body.textContent,/0 条例外/);
    u.go('acl');
    reads[0].finish(tv);
    assert.match(doc.body.textContent,/TV客厅/);
    assert.equal(u.state.aclPreview().defaultRow.effective.mode,0);
    assert.equal(u.state.deviceSummary(true),'其余设备绕过 · 1 条例外');
    assert.equal(u.state.deviceSummary(),'其余设备绕过 · 1 条例外');
    u.go('devices'); u.go('acl');
    assert.equal(reads.length,1);
    assert.ok(doc.querySelector('a.ux-compat'));
    u.state.ensureAcl(true);
    reads[1].finish({});
    assert.equal(u.state.aclPreview().rows.length,0);
    assert.equal(u.state.deviceSummary(),'跟随主模式');
    verify();
}
{
    const {u,doc,reads,click,verify}=open('acl');
    u.state.ensureAcl(true);
    reads[1].finish(tv);
    reads[0].finish({});
    assert.equal(u.state.aclPreview().rows.length,1);
    u.state.ensureAcl(true); reads[2].onerror();
    assert.match(doc.body.textContent,/读取失败/);
    click('重试'); reads[3].finish({...tv,ss_acl_match_1:'unexpected'});
    assert.equal(u.state.aclPreview().scopeSummary.invalidRowCount,1);
    assert.equal(u.state.deviceSummary(),'设备范围待修正');
    verify();
}
{
    const raw='# keep\n1.1.1.1\n1.1.1.1\n10.0.0.1/0\nfd00::/129';
    const {u,doc,verify}=open('wan',{ss_wan_white_ip:raw,ss_wan_black_ip:'1.1.1.1'});
    assert.match(doc.body.textContent,/1\.1\.1\.1/);
    assert.ok(doc.querySelector('a.ux-compat'));
    assert.equal(doc.querySelectorAll('textarea').length,0,'WAN lists are read-only under Scheme A');
    assert.equal(doc.getElementById('ux-ss_wan_white_ip').tagName,'PRE');
    assert.equal(u.items().length,0);
    verify();
}
{
    const {u,reads,verify}=open('devices');
    reads[0].finish({ss_acl_default_mode:'0'});
    assert.equal(u.state.deviceSummary(),'跟随主模式');
    verify();
}
console.log('UX-C / UX-D network controls passed');
