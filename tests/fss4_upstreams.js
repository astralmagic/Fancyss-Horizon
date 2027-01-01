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
let activeRoute = 'dns';
UX.register(u=>{ u.page('dns',()=>u.state.upstreams(activeRoute)); });
const defaults=Object.fromEntries(D.FIELD_INVENTORY.map(f=>[f.key,f.defaultValue]));
const context='ss_basic_mode ss_basic_shunt_unified ss_basic_shunt_default_node ss_basic_shunt_default_node_identity ss_basic_proxy_ipv6 ss_basic_proxy_ipv6_outbound'.split(' ');
function fixture(route,overrides={}) {
    activeRoute = route;
    const {win,doc}=createMiniWindow({hash:'#dns'});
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
for (const [route,plan,key] of [['china','1','ss_basic_chng'],['smart','2','ss_basic_smrt']]) {
    const t=fixture(route,{ss_basic_enable:'1',ss_basic_dns_plan:plan});
    t.set(key,'2');
    t.click('保存并加载');
    assert.equal(t.spec().params.apply,true);
    assert.equal(t.spec().params.route,route);
    assert.equal(t.spec().params.fields[key],'2');
    assert.equal(t.spec().label,'保存并重启插件');
    assert.match(t.spec().details.textContent,/短暂中断/);
    assert.equal(t.win.db_ss[key],defaults[key]);
    t.save();
    assert.ok(!('apply' in t.spec().params));
    for (const extra of [{ss_basic_enable:'0'},{ss_basic_dns_plan:plan==='1'?'2':'1'},
        {ss_basic_shunt_unified:'1',ss_basic_shunt_default_node:'DIRECT'}]) {
        const inactive=fixture(route,{ss_basic_enable:'1',ss_basic_dns_plan:plan,...extra});
        assert.doesNotMatch(inactive.html(),/保存并加载/);
        assert.match(inactive.html(),/保存 DNS 设置/);
    }
}
assert.doesNotMatch(fixture('dns',{ss_basic_enable:'1'}).html(),/保存并加载/);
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
{
    const t=fixture('china');
    const b=t.u.state.dnsBuilders;
    assert.ok(b, 'dnsBuilders not exported');
    const cv=b.chinaDraftValues();
    cv.ss_basic_chng=cv.ss_basic_chng==='2'?'1':'2';
    const cb=b.buildChina(cv);
    assert.equal(cb.ok,true);
    assert.equal(cb.fields.ss_basic_chng,cv.ss_basic_chng);
    cases.push({route:'china',fields:cb.fields});
    const cv2=b.chinaDraftValues();
    cv2.ss_basic_chng_trust_dns_1_chk='0';
    const cb2=b.buildChina(cv2);
    assert.equal(cb2.ok,true);
    assert.deepEqual({...cb2.fields},{ss_basic_chng_trust_dns_1_chk:'0'});
    cases.push({route:'china',fields:cb2.fields});

    const sv=b.smartDraftValues();
    const svNext=Object.assign({},sv,{ss_basic_smrt:sv.ss_basic_smrt==='2'?'1':'2'});
    const sb=b.buildSmart(svNext);
    assert.equal(sb.ok,true);
    cases.push({route:'smart',fields:sb.fields});
    const cat=D.buildCatalog(), chnParsed=D.parseSmartdnsGroup(sv.ss_basic_smrt_chn_dns,'chn',cat);
    const extraItem=D.normalizeSmartdnsItem({proto:'udp',addr:'9.9.9.9',port:53});
    const sv2=Object.assign({},sv,{ss_basic_smrt_chn_dns:D.encodeSmartdnsGroup(chnParsed.items.concat([extraItem]))});
    const sb2=b.buildSmart(sv2);
    assert.equal(sb2.ok,true);
    assert.ok(sb2.fields.ss_basic_smrt_chn_dns.indexOf('j1:')===0);
    cases.push({route:'smart',fields:sb2.fields});

    const mv=b.commonDraftValues();
    const mvNext=Object.assign({},mv,{ss_basic_node_ipv4_only:mv.ss_basic_node_ipv4_only==='1'?'0':'1',ss_dnsmasq_text:'cache-size=1000'});
    const mb=b.buildCommon(mvNext);
    assert.equal(mb.ok,true);
    assert.equal(D.base64DecodeUtf8Strict(mb.fields.ss_dnsmasq).text,'cache-size=1000');
    cases.push({route:'dns',fields:mb.fields});
}
const hasPosixTools = process.env.FSS_TEST_SH ? true : (process.platform!=='win32' && spawnSync(sh,['-c','command -v jq >/dev/null 2>&1']).status===0);
if (!hasPosixTools) {
    console.warn('POSIX DNS validator skipped (requires POSIX sh and jq)');
} else {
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
        run({route:'dns',apply:true,fields:{ss_basic_dns_hijack:'1'}},false);
        run({route:'smart',apply:true,fields:{ss_basic_smrt:'1'}},false);
        run({route:'china',apply:'1',fields:{ss_basic_chng:'1'}},false);
        run({route:'china',apply:true,fields:{ss_basic_chng:'1'}},false,{ss_basic_shunt_unified:'1',ss_basic_shunt_default_node:'DIRECT'});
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
        console.log('DNS workspace projection and validation OK');
    } finally {fs.rmSync(dir,{force:true,recursive:true});}
}

// Exercise the real authenticated workspace, including DBus readback and
// rollback. Only the service, daemon command lines and /proc belong to a fixture.
async function exerciseActive() {
    const {fixture:make}=require('./fss4_retarget');
    const hash=v=>require('node:crypto').createHash('sha256').update(v).digest('hex');
    for (const scenario of ['china','smart','stale','foreign','query','wrong','reuse']) {
        const smart=scenario==='smart', engine=smart?'smartdns':'chinadns-ng', plan=smart?'2':'1';
        const {env,put,client}=make('upstream-'+scenario);
        const key=smart?'ss_basic_smrt':'ss_basic_chng', file=smart?'/tmp/smartdns_fancyss.conf':'/tmp/chinadns_ng.conf';
        const cfg=smart?'server 223.5.5.5 -group chn -blacklist-ip -exclude-default-group\nserver-tcp 8.8.8.8 -group gfw -proxy fancy_proxy\n':
            'china-dns udp://223.5.5.5?count=0?life=0\ntrust-dns tcp://8.8.8.8\n';
        const strategy=smart?'cache-file /tmp/smartdns_3.cache':'chnlist-first';
        fs.mkdirSync(env.dir+'/tmp',{recursive:true});
        fs.mkdirSync(env.dir+'/proc/33/fd',{recursive:true});
        put('/proc/33/comm',engine+'\n');
        put('/proc/33/stat',['33','('+engine+')',...Array(19).fill(1),123].join(' ')+'\n');
        put('/proc/33/cmdline',[engine,smart?'-c':'-C',file,''].join('\0'));
        fs.symlinkSync('/koolshare/bin/'+engine,env.dir+'/proc/33/exe');
        for (const inode of [3,4]) fs.symlinkSync('socket:['+inode+']',env.dir+'/proc/33/fd/'+inode);
        fs.appendFileSync(env.dir+'/proc/net/tcp','2: 00000000:1EE9 0:0 0A 0 0 0 0 0 3\n');
        put('/proc/net/udp','0: 00000000:1EE9 0:0 07 0 0 0 0 0 4\n');
        put('/proc/net/udp6','');
        put(file,cfg+strategy+'\n');
        put('/original',cfg+strategy+'\n');
        put('/updated',cfg+(smart?'cache-file /tmp/smartdns_2.cache':scenario==='wrong'?'default-tag chn':'default-tag gfw')+'\n');
        put('/koolshare/ss/ssconfig.sh',[
            '#!/bin/sh','set -e','[ "$1" = restart ]','cd "$FSS4_TEST_ROOT"','echo restart >> restarts',
            'for i in '+(scenario==='reuse'?'33':'22 33')+'; do awk \'{$22=$22+1;print}\' proc/$i/stat > proc/$i/next; mv proc/$i/next proc/$i/stat; done',
            'if [ "$(dbus get '+key+')" = 2 ]; then',
            scenario==='stale'?'  echo "# timestamp" >> .'+file:'  cp updated .'+file,
            scenario==='query'?'  sed -i \'s/"query_ok":true/"query_ok":false/\' dns.json':'  :',
            'else','  cp original .'+file,'  sed -i \'s/"query_ok":false/"query_ok":true/\' dns.json','fi',''
        ].join('\n'));
        const db={...env.readDbus(),...defaults,ss_basic_dns_plan:plan,[key]:'3'};
        if (scenario==='reuse') db.ss_basic_fp_reuse_xray='1';
        env.writeDbus(db);
        env.writeDnsState({plan,daemon:engine,port:7913,udp_ok:true,tcp_ok:true,query_ok:true});
        const base=hash(D.FIELD_KEYS.concat(context).map(k=>(db[k]||'')+'\n').join(''));
        const requestId='UX_upstreams_'+scenario;
        const data={requestId,schema:2,action:'upstreams',base,params:{route:smart?'smart':'china',fields:{[key]:'2'},apply:true}};
        if (scenario==='foreign') fs.unlinkSync(env.dir+'/proc/33/fd/4');
        const preview=await client.nativeAction('preview',data);
        assert.deepEqual(env.readDbus(),db);
        assert.equal(fs.existsSync(env.dir+'/restarts'),false);
        if (scenario==='foreign') {
            assert.equal(preview.error,'BASE_NOT_LOADED');
            client.close();
            continue;
        }
        assert.equal(preview.state,'ready',scenario+JSON.stringify(preview));
        const result=await client.nativeAction('confirm',data);
        const failed=['stale','query','wrong'].includes(scenario);
        assert.equal(result.state,failed?'restored':'applied',scenario+JSON.stringify(result));
        assert.deepEqual(env.readDbus(),failed?db:{...db,[key]:'2'});
        assert.equal((await client.nativeAction('query',{requestId})).state,result.state);
        assert.equal(fs.readFileSync(env.dir+'/restarts','utf8'),'restart\n'.repeat(failed?2:1));
        client.close();
    }
    console.log('PASS authenticated upstream apply, both engines, stale config, listener ownership and DNS query rollback');
}
if (process.platform==='win32' && !process.env.FSS_RUN_POSIX_INTEGRATION) console.warn('Authenticated POSIX upstream integration skipped on Windows');
else exerciseActive().catch(err=>{console.error(err);process.exitCode=1;});
