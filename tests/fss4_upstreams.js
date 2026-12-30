// #291. Exercise the real UI, field metadata and storage codecs separately
// from the read-only shell validator. No router or resolver writes.
'use strict';
const assert=require('node:assert/strict');
const fs=require('node:fs');
const os=require('node:os');
const path=require('node:path');
const vm=require('node:vm');
const {spawnSync}=require('node:child_process');
const {createMiniWindow}=require('./fss4_dom_harness');
const UX=require('../fancyss/res/fss4-ux');
const D=require('../fancyss/res/fss4-dns-config');
vm.runInNewContext(fs.readFileSync(require.resolve('../fancyss/res/fss4-ux-fields'),'utf8'),{window:{Fss4UX:UX}});
UX.register(u=>['china','smart','dns'].forEach(route=>u.page(route,()=>u.state.upstreams(route))));
const defaults=Object.fromEntries(D.FIELD_INVENTORY.map(f=>[f.key,f.defaultValue]));
const context='ss_basic_mode ss_basic_shunt_unified ss_basic_shunt_default_node ss_basic_shunt_default_node_identity ss_basic_proxy_ipv6 ss_basic_proxy_ipv6_outbound'.split(' ');
function fixture(route,overrides={}) {
    const {win,doc}=createMiniWindow({hash:'#'+route});
    win.db_ss={...defaults,ss_basic_mode:'7',...overrides};
    win.Fss4Nav=require('../fancyss/res/fss4-nav');
    win.Fss4DnsConfig=D;
    win.scrollTo=()=>{};
    win.requestAnimationFrame=f=>f();
    const host=doc.createElement('div');
    doc.body.appendChild(host);
    const u=UX.create(win,host);
    let spec;
    u.state.nativeAction=s=>{spec=s;};
    function field(k) {return doc.getElementById('ux-'+k);}
    function set(k,v,event='change') {
        const node=field(k);
        assert.ok(node,k);
        if (node.type==='checkbox') node.checked=v; else node.value=v;
        const listener=node._listeners.find(l=>l.type===event);
        assert.ok(listener,k);
        listener.fn({target:node});
    }
    function click(label) {
        const button=doc.body.getElementsByTagName('button').find(el=>el.textContent===label);
        assert.ok(button,label);
        button.click();
    }
    function save() {click('保存 DNS 设置'); return spec && spec.params.fields;}
    return {field,set,save,click,html:()=>doc.body.textContent,spec:()=>spec,win,u};
}
const cases=[];
{
    const t=fixture('dns');
    assert.equal(t.field('ss_basic_dns_plan'),null);
    t.u.set('unrelated','1',{base:'0',page:'rules'});
    t.set('ss_basic_node_ipv4_only',true);
    t.set('ss_dnsmasq','conf-file=/tmp/untrusted','input');
    assert.equal(t.save(),undefined);
    t.set('ss_dnsmasq','cache-size=1000\ndomain-needed\n','input');
    assert.deepEqual({...t.save()},{ss_basic_node_ipv4_only:'1',ss_dnsmasq:D.base64EncodeUtf8('cache-size=1000\ndomain-needed')});
    assert.equal(t.spec().action,'upstreams');
    assert.match(t.spec().details.textContent,/未重载/);
    cases.push(t.spec().params);
    assert.equal(t.win.db_ss.ss_basic_node_ipv4_only,'0');
    Object.assign(t.win.db_ss,t.spec().params.fields); t.spec().onSuccess();t.u.render();
    assert.equal(t.field('ss_basic_node_ipv4_only').checked,true);
    assert.equal(t.field('ss_dnsmasq').value,'cache-size=1000\ndomain-needed');
    assert.equal(t.u.get('unrelated'),'1');
}
{
    const t=fixture('dns',{ss_dnsmasq:D.base64EncodeUtf8('secret=hidden-payload')});
    assert.equal(t.field('ss_dnsmasq'),null);
    assert.doesNotMatch(t.html(),/hidden-payload/);
    t.set('ss_basic_dns_hijack',false);
    assert.deepEqual({...t.save()},{ss_basic_dns_hijack:'0'});
}
{
    const t=fixture('china',{ss_basic_proxy_ipv6:'1',ss_basic_chng_china_tcp_1_usr:'invalid hidden'});
    assert.equal(t.save(),undefined);
    assert.equal(t.field('ss_basic_chng_ipv6_drop_proxy'),null);
    for (const group of ['china','trust']) for(const i of [1,2,3]) assert.ok(t.field('ss_basic_chng_'+group+'_dns_'+i+'_chk'));
    t.set('ss_basic_chng_china_net_1_typ','dot');
    t.set('ss_basic_chng_china_dot_1_opt','99');
    for (const invalid of ['tls://dns.example','dns.example@127.0.0.1','dns.example@1.1.1.1:65536','dns.example@1.1.1.1;echo']) {
        t.set('ss_basic_chng_china_dot_1_usr',invalid);
        assert.equal(t.save(),undefined);
    }
    t.set('ss_basic_chng_china_dot_1_usr','dns.example@1.1.1.1:853');
    const changed=t.save();
    assert.deepEqual({...changed},{ss_basic_chng_china_net_1_typ:'dot',ss_basic_chng_china_dot_1_opt:'99',
        ss_basic_chng_china_dot_1_usr:'dns.example@1.1.1.1:853'});
    cases.push(t.spec().params);
}
{
    const t=fixture('china');
    for (const i of [1,2,3]) t.set('ss_basic_chng_trust_dns_'+i+'_chk',false);
    assert.equal(t.save(),undefined);
    assert.match(t.html(),/至少启用/);
    t.click('取消修改');
    assert.ok(t.field('ss_basic_chng_trust_dns_3_chk').checked);
    t.set('ss_basic_chng_trust_dns_1_chk',false);
    assert.equal(t.field('ss_basic_chng_trust_net_1_typ'),null);
    assert.deepEqual({...t.save()},{ss_basic_chng_trust_dns_1_chk:'0'});
    cases.push(t.spec().params);
}
{
    const t=fixture('smart');
    t.set('smartdns_gfw_selector','custom');
    t.set('smartdns_gfw_selector-addr','127.0.0.1:53');
    t.click('添加到 gfw');
    assert.match(t.html(),/公网 IP/);
    t.set('smartdns_gfw_selector-addr','9.9.9.9');
    t.click('添加到 gfw');
    const changed=t.save();
    assert.deepEqual(Object.keys(changed),['ss_basic_smrt_gfw_dns']);
    const p=D.parseSmartdnsGroup(changed.ss_basic_smrt_gfw_dns,'gfw',D.buildCatalog());
    assert.equal(p.items.at(-1).addr,'9.9.9.9');
    cases.push(t.spec().params);
}
{
    const t=fixture('smart');
    t.set('ss_basic_smrt','2');
    t.win.db_ss.ss_basic_dns_plan='2';
    assert.equal(t.save(),undefined);
    assert.match(t.html(),/设备配置已变化/);
}
const script=fs.readFileSync(path.join(__dirname,'../fancyss/scripts/ss_fss4_upstreams.sh'),'utf8').replace(/\r\n/g,'\n');
assert.doesNotMatch(script,/dbus\s|\/tmp\/|\beval\b|service restart/);
console.log('advanced DNS native UI and codec roundtrip OK');
const sh=process.env.FSS_TEST_SH || 'sh';
if(process.platform==='win32' && !process.env.FSS_TEST_SH && spawnSync(sh,['-c','exit 0']).status!==0) {
    console.warn('POSIX DNS validator skipped on Windows'); process.exit(0);
}
const dir=fs.mkdtempSync(path.join(os.tmpdir(),'fss4-dns-'));
try {
    function write(name,text){fs.writeFileSync(path.join(dir,name),text);}
    write('lib.sh',script);
    write('run.sh',[
        'set -eu','. ./lib.sh','action=upstreams w=. input=./input.json jq=jq',
        'ux_stage(){ printf "%s=%s\\n" "$1" "$2" >> staged; }',
        'ux_upstreams_keys > keys','if ! ux_upstreams_prepare; then exit 22; fi'
    ].join('\n')+'\n');
    function run(params,valid=true,overrides={}) {
        const kv={...defaults,ss_basic_mode:'7',...overrides}, keys=D.FIELD_KEYS.concat(context);
        write('projection',keys.map(k=>kv[k]||'').join('\n')+'\n');
        write('input.json',JSON.stringify({action:'upstreams',params}));
        write('staged','');
        const result=spawnSync(sh,['run.sh'],{cwd:dir,timeout:15000,encoding:'utf8'});
        assert.equal(result.status,valid?0:22,params.route+' '+JSON.stringify(params.fields)+' '+(result.stderr||result.error||''));
        assert.equal(fs.readFileSync(path.join(dir,'keys'),'utf8').trim(),keys.join(' '));
        const staged=fs.readFileSync(path.join(dir,'staged'),'utf8').trimEnd();
        assert.equal(staged,valid?Object.entries(params.fields).map(([k,v])=>k+'='+v).join('\n'):'');
    }
    cases.forEach(params=>run(params));
    run({route:'dns',fields:{ss_dnsmasq:''}});
    run({route:'dns',fields:{ss_dnsmasq:''}},false,{ss_dnsmasq:D.base64EncodeUtf8('advanced=preserve')});
    run({route:'china',fields:{ss_basic_chng_china_udp_1_opt:'99',ss_basic_chng_china_udp_1_usr:'[2606:4700:4700::1111]:53'}});
    run({route:'china',fields:{ss_basic_chng_trust_dns_1_chk:'0'}},true,{ss_basic_chng_trust_tcp_1_opt:'invalid inactive'});
    for(const fields of [{ss_basic_dns_plan:'2'},{ss_basic_enable:'1'},{ss_basic_dns_hijack:'2'},{ss_basic_tfo:'1'},
        {ss_dnsmasq:D.base64EncodeUtf8('server=127.0.0.1#53')},{ss_basic_block_resov:1},{}]) run({route:'dns',fields},false);
    for(const fields of [{ss_basic_chng_china_tcp_1_usr:'1.1.1.1'},{ss_basic_chng_china_udp_1_opt:'127.0.0.1'},
        {ss_basic_chng_china_udp_1_opt:'1.1.1.1:0'},{ss_basic_chng_china_udp_1_opt:'1.1.1.1;echo'},
        {ss_basic_chng_china_udp_1_opt:'::1'},{ss_basic_chng_china_dot_3_opt:'dns.invalid'},
        {ss_basic_chng_trust_dns_1_chk:'0',ss_basic_chng_trust_dns_2_chk:'0',ss_basic_chng_trust_dns_3_chk:'0'}])
        run({route:'china',fields},false);
    run({route:'china',fields:{ss_basic_chng_ipv6_drop_proxy:'0'}},false,{ss_basic_proxy_ipv6:'1'});
    run({route:'china',fields:{ss_basic_chng_trust_net_1_typ:'udp'}},false,{ss_basic_shunt_unified:'1',ss_basic_shunt_default_node:'DIRECT'});
    for(const bad of ['j1:bad',D.encodeSmartdnsGroup([]),D.encodeSmartdnsGroup([{proto:'udp',addr:'localhost'}]),
        D.encodeSmartdnsGroup([{proto:'tcp',addr:'127.0.0.1'}]),D.encodeSmartdnsGroup([{proto:'udp',kind:'isp',slot:'1'}])])
        run({route:'smart',fields:{ss_basic_smrt_gfw_dns:bad}},false);
} finally {fs.rmSync(dir,{force:true,recursive:true});}
console.log('DNS workspace projection and validation OK');
