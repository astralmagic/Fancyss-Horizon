'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {spawnSync} = require('node:child_process');
if (process.platform !== 'linux') {
    console.log('SKIP #287 / #288 shell fixture requires Linux sh and jq');
    process.exit(0);
}
const root=fs.mkdtempSync(path.join(os.tmpdir(),'fss4-devices-'));
const file=k=>path.join(root,k);
const write=(k,v)=>fs.writeFileSync(file(k),v);
const program=String.raw`
. ./fancyss/scripts/ss_fss4_devices.sh
jq=jq; w="$root"; input="$w/input"; mode=7
keys="ss_wan_white_ip ss_wan_white_domain ss_wan_black_ip ss_wan_black_domain"
rt_value() { jq -r --arg k "$1" '.[$k] // ""' "$w/db"; }
dbus() {
    [ "$1" = list ] && [ "$2" = ss_acl_ ] || exit 99
    jq -r 'to_entries[] | select(.key|startswith("ss_acl_")) | .key+"="+.value' "$w/db"
}
ux_stage() {
    case " $keys " in *" $1 "*) ;; *) exit 24 ;; esac
    jq -cn --arg key "$1" --arg before "$(rt_value "$1")" --arg after "$2" \
        '{key:$key,before:$before,after:$after}' >> "$w/changes"
}
# A real iptables process cannot alter the caller's protocol variable.
iptables() (
    [ "$1" = -t ] && [ "$3" = -S ] || return 1
    if [ "$4" = SHADOWSOCKS ]; then cat "$w/$2"; return; fi
    if [ -f "$w/$2-hook" ]; then cat "$w/$2-hook"; return; fi
    case "$2" in nat) proto=tcp ;; filter) proto="udp -m udp --dport 443" ;; *) proto=udp ;; esac
    printf '%s\n' "-A $4 -p $proto -j SHADOWSOCKS"
)
ip6tables() { return 1; }
ipset() {
    [ "$1" = save ] || return 1
    printf 'create %s hash:net\n' "$2"
    if [ -f "$w/$2" ]; then cat "$w/$2"; fi
}
: > "$w/changes"
ux_acl_projection > "$w/projection" || exit 16
ux_devices_prepare || exit 17
jq -s . "$w/changes" > "$w/image"
if [ "$check" = 1 ]; then
    ux_devices_snapshot before || exit 18
    ux_devices_verify || exit 19
    ux_devices_snapshot restore || exit 20
fi
`;
function run(action,params,db={},check=0,expected=0) {
    write('input',JSON.stringify({action,params}));write('db',JSON.stringify(db));
    const r=spawnSync('/bin/sh',['-c',program],{env:{...process.env,root,action,check:String(check)},encoding:'utf8'});
    assert.equal(r.status,expected,JSON.stringify(params)+' '+r.stderr);
    if (!expected) return Object.fromEntries(JSON.parse(fs.readFileSync(file('image'))).map(r=>[r.key,r.after]));
}
const laptop={ip:'192.168.50.30',mac:'',name:'Laptop',match:'ip',port:'80,443',mode:'7',udp:'1',quic:'1'};
const fields=(i,row)=>Object.fromEntries(Object.entries(row).map(([k,v])=>['ss_acl_'+k+'_'+i,v]));
try {
    const db={...fields(10,{...laptop,name:'LAN',ip:'192.168.50.0/24'}),...fields(1,laptop)};
    const both=run('device',{op:'up',index:10},db);
    assert.equal(both.ss_acl_name_1,'LAN');assert.equal(both.ss_acl_name_10,'Laptop');
    assert.equal(fs.readFileSync(file('projection'),'utf8'),Object.keys(db).sort().filter(k=>db[k]).map(k=>k+'='+db[k]+'\n').join(''));
    run('device',{op:'up',index:1},db,0,17);
    run('device',{op:'delete',index:2},db,0,17);
    run('device',{op:'delete',index:1},{...db,ss_acl_name_1:'abc\nbad'},0,16);
    const clear=run('device',{op:'delete',index:1},db);
    assert.equal(Object.keys(clear).length,8);
    assert.ok(Object.values(clear).every(v=>v===''));
    const policy=run('device',{op:'default',row:{mode:'0',port:'all',udp:'0',quic:'1'}},db);
    assert.equal(policy.ss_acl_default_mode_format,'2');assert.equal(policy.ss_acl_default_ports,'all');
    for (const change of [{ip:'1.2.3.4/0'},{ip:'1.2.3.456'}, {mode:'follow'}, {match:'mac'}, {name:'bad\nname'},
        {port:'80;443'},{port:'65536'},{udp:'0',quic:'0'},{ss_basic_enable:'0'}]) {
        run('device',{op:'add',index:1,row:{...laptop,...change}},{},0,17);
    }
    const direct='-A SHADOWSOCKS -p udp -j RETURN\n';
    const tcp='-A SHADOWSOCKS -s 192.168.50.30/32 -p tcp -m multiport --dports 80,443 -g SHADOWSOCKS_SHU\n';
    const q='-A SHADOWSOCKS -s 192.168.50.30/32 -p udp -m udp --dport 443 -j ';
    const d={ss_acl_default_mode:'0'};
    const add={op:'add',index:1,row:laptop};
    write('nat',tcp+'-A SHADOWSOCKS -p tcp -j RETURN\n');
    write('mangle',q+'RETURN\n'+tcp.replace('tcp','udp')+direct);
    const filter=q.replace(' -j ',' -g ')+'SHADOWSOCKS_SHU\n'+direct.replace('udp','udp -m udp --dport 443');
    write('filter',filter);
    assert.equal(run('device',add,d,1).ss_acl_ip_1,laptop.ip);
    for (const hook of ['-A FORWARD -p udp -j SHADOWSOCKS\n',
        '-A FORWARD -p udp -m udp --dport 53 -j SHADOWSOCKS\n',
        '-A FORWARD -p udp --dport 443 -g SHADOWSOCKS\n',
        '-A FORWARD -p udp --dport 443 -j SHADOWSOCKS\n'.repeat(2)]) {
        write('filter-hook',hook);
        run('device',add,d,1,18);
    }
    write('filter-hook','-A FORWARD -p udp --dport 443 -j SHADOWSOCKS\n');
    run('device',add,d,1);
    for (const table of ['nat','mangle','filter']) {
        const good=fs.readFileSync(file(table),'utf8');
        write(table,good.replace(' -g ',' -j '));run('device',add,d,1,19);
        write(table,good);
    }
    // A non-bypass TCP default uses -j while UDP and QUIC use -g.
    const follow={ss_acl_default_mode:'follow',ss_acl_default_mode_format:'2',
        ss_acl_default_ports:'all',ss_acl_default_udp:'1',ss_acl_default_quic:'1'};
    write('nat',tcp+'-A SHADOWSOCKS -p tcp -j SHADOWSOCKS_SHU\n');
    write('mangle',q+'RETURN\n'+tcp.replace('tcp','udp')+
        '-A SHADOWSOCKS -p udp -m udp --dport 443 -j RETURN\n-A SHADOWSOCKS -p udp -g SHADOWSOCKS_SHU\n');
    write('filter',filter.replace(' -j RETURN',' -g SHADOWSOCKS_SHU'));
    run('device',add,follow,1);
    write('nat',tcp+'-A SHADOWSOCKS -p tcp -g SHADOWSOCKS_SHU\n');
    run('device',add,follow,1,19);
    write('mangle',q+'RETURN\n'+tcp.replace('tcp','udp')+direct);
    write('filter',filter);
    write('nat',tcp.replace('80,443','443')+'-A SHADOWSOCKS -p tcp -j RETURN\n');
    run('device',add,d,1,19);
    for (const change of [{whiteIp:['10.0.0.1/0']},{blackIp:['2001:::ff']},{whiteDomain:['foo\nbar']},
        {blackDomain:['x.com','x.com']},{ss_wan_white_ip:[]},{whiteDomain:'raw'},{blackDomain:['1.2.3.4']}]) {
        run('list',change,{},0,17);
    }
    fs.mkdirSync(file('tmp'));
    write('tmp/white_list.txt','apple.com\nexample.org\n');
    write('black_static','add black_static 10.0.0.0/24\n');
    write('black_static6','add black_static6 2001:db8::/48\n');
    const names={whiteDomain:['example.org'],blackIp:['10.0.0.12/24','2001:db8::1/48']};
    const planned=run('list',names,{},1);
    assert.equal(Buffer.from(planned.ss_wan_black_ip,'base64').toString(),names.blackIp.join('\n'));
    write('black_static','add black_static 10.0.0.0/16\n');
    run('list',names,{},1,19);
    run('list',{whiteDomain:[]},{ss_wan_white_domain:Buffer.from('example.org').toString('base64')},1,19);
    write('tmp/white_list.txt','apple.com\n');
    run('list',{whiteDomain:[]},{ss_wan_white_domain:Buffer.from('example.org').toString('base64')},1);
    console.log('PASS #287 / #288 typed plans and live chain/set checks');
} finally { fs.rmSync(root,{recursive:true,force:true}); }
