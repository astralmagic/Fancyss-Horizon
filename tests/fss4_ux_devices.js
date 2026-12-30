'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const {createMiniWindow}=require('./fss4_dom_harness');
const ux = require('../fancyss/res/fss4-ux');
vm.runInNewContext(fs.readFileSync(require.resolve('../fancyss/res/fss4-ux-network'),'utf8'),{window:{Fss4UX:ux}});
const laptop = {name:'Laptop',ip:'192.168.50.30',mac:'AA:40:21:00:00:10'};
const phone = {name:'Phone',ip:'192.168.50.31',mac:'AA:40:21:00:00:11'};
const tv = {ss_acl_ip_1:'192.168.50.30',ss_acl_match_1:'ip',ss_acl_name_1:'Laptop',ss_acl_mode_1:'7',
    ss_acl_port_1:'80,443',ss_acl_udp_1:'0',ss_acl_quic_1:'1'};
const rest = {ss_acl_ip_10:'192.168.50.0/24',ss_acl_match_10:'ip',ss_acl_name_10:'LAN',ss_acl_mode_10:'0',
    ss_acl_port_10:'all',ss_acl_udp_10:'0',ss_acl_quic_10:'1'};
function open(route,db={},schema=2) {
    const {win,doc}=createMiniWindow({hash:'#'+route});
    const mount=doc.createElement('div'),tasks=[];
    doc.body.appendChild(mount);
    doc.contains=n=>doc.body.contains(n);
    Object.assign(win,{
        db_ss:{ss_basic_mode:'7',ss_basic_enable:'1',ss_basic_proxy_ipv6:'1',...db},
        db_fss:{fss_data_schema:String(schema)},clientList:[laptop,phone],
        Fss4Nav:require('../fancyss/res/fss4-nav'),Fss4Acl:require('../fancyss/res/fss4-acl'),
        Fss4AclEditor:require('../fancyss/res/fss4-acl-editor'), Fss4Wblist:require('../fancyss/res/fss4-wblist'),
        requestAnimationFrame(f){f();},
        XMLHttpRequest:class {
            open(method,url){assert.equal(method,'GET');assert.equal(url,'/_api/ss_acl');}
            setRequestHeader(){}
            send(){win.read=this;}
        }
    });
    const u=ux.create(win,mount);
    u.state.nativeAction=spec=>tasks.push(spec);
    function finish(extra={}) {
        win.read.status=200;
        const acl=Object.fromEntries(Object.entries(db).filter(([k])=>k.startsWith('ss_acl_')));
        win.read.responseText=JSON.stringify({result:[{...acl,...extra}]});win.read.onload();
    }
    function click(title,n=0) {
        const b=Array.from(doc.querySelectorAll('button')).filter(b=>b.textContent===title)[n];
        assert(b && !b.disabled,'no '+title+' in '+doc.body.textContent.slice(-320));
        b.click();
    }
    function edit(key,value) {
        const c=doc.getElementById('ux-'+key);
        assert(c && !c.disabled,'no '+key);
        c.value=value;
        for (const {fn,type} of c._listeners) if (type==='change') fn.call(c,{type,target:c});
    }
    return {doc,u,tasks,click,edit,finish};
}
const text=t=>t.details.textContent;
for (const schema of [1,2]) {
    {
        const {tasks,click,edit,finish}=open('acl',{ss_acl_default_mode:'0'},schema);
        finish();click('添加设备例外');edit('acl_client','1');click('取消');assert.equal(tasks.length,0);
        click('添加设备例外');edit('acl_client','0');edit('acl_port','65536');click('预览变更');assert.equal(tasks.length,0);
        edit('acl_port','443');edit('acl_udp','1');edit('acl_quic','0');click('预览变更');
        assert.equal(tasks.length,1);
        assert.equal(tasks[0].action,'device');
        const {op,index,row}=tasks[0].params;
        assert.equal(index,1);assert.equal(op,'add');assert.equal(row.match,'mac');assert.equal(row.mac,laptop.mac);
        assert.equal(row.udp,'1');assert.equal(row.quic,'0');
        assert.match(text(tasks[0]),/新增首条例外/);assert.match(text(tasks[0]),/绕过代理/);
    }
    {
        const {tasks,click,finish}=open('acl',{...tv,ss_acl_default_mode:'0'},schema);
        finish();click('删除');assert.equal(tasks[0].params.index,1);
        assert.match(text(tasks[0]),/删除末条例外/);assert.match(text(tasks[0]),/范围将扩大/);
    }
    {
        const {tasks,click,finish}=open('acl',{...tv,...rest},schema);
        finish();click('下移');
        assert.equal(tasks[0].params.op,'down');assert.match(text(tasks[0]),/LAN → Laptop/);
        assert.match(text(tasks[0]),/重叠/);
    }
    {
        const {tasks,click,edit,finish}=open('acl',tv,schema);
        finish();click('修改默认策略');edit('acl_mode','0');click('预览变更');
        assert.equal(tasks[0].params.op,'default');assert.equal(tasks[0].params.row.mode,'0');
    }
    {
        const {tasks,click,edit,finish}=open('acl',tv,schema);
        finish();click('编辑');edit('acl_match','ip_mac');edit('acl_mac',laptop.mac);
        edit('acl_ip','192.168.50.0/24');click('预览变更');assert.equal(tasks.length,0);
        edit('acl_ip',laptop.ip);click('预览变更');assert.equal(tasks[0].params.op,'edit');
    }
    {
        const {tasks,click,finish}=open('acl',tv,schema);
        finish({ss_acl_ip_1:phone.ip});click('删除');assert.equal(tasks.length,0);
    }
    {
        const {doc,tasks,edit,click}=open('wan',{},schema);
        click('编辑黑白名单');edit('edit-ss_wan_white_ip','1.2.3.4/0');click('预览变更');
        assert.equal(tasks.length,0);assert.match(doc.body.textContent,/格式错误/);
        edit('edit-ss_wan_white_ip','192.168.50.0/24\n2001:db8::1/64');
        edit('edit-ss_wan_black_ip',laptop.ip);edit('edit-ss_wan_white_domain','example.com\nExample.com');
        edit('edit-ss_wan_black_domain','example.com');click('检查冲突');
        assert.match(doc.body.textContent,/重叠/);assert.match(doc.body.textContent,/冲突/);
        click('预览变更');assert.equal(tasks[0].action,'list');
        assert.equal(tasks[0].params.whiteDomain.length,1);
        assert.match(text(tasks[0]),/重叠/);
    }
}
console.log('PASS #287 / #288 native controls, schemas 1 and 2');
