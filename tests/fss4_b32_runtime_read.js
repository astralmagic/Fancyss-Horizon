'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const {execFileSync} = require('node:child_process');
const overview = require('../fancyss/res/fss4-overview');
const script = 'fancyss/scripts/ss_fss4_runtime.sh';
const good = {schema:1,kind:'xray-observation',sampledAt:4,listenerOwner:true,order:'matched',rules:2,outbounds:1,writes:0};
const view = overview.runtimeReadback({...good,password:'private'});
assert.deepEqual(view,{owner:true,order:'matched',rules:2,outbounds:1,sampledAt:4,clientVerified:false,writes:0});
const samples={source:'serve',at:10,china:'ok',foreign4:'failed',foreign6:'private'};
const live={...good,sampledAt:12,samples,traffic:{targets:1,upload:0,download:17}};
assert.equal(overview.runtimeReadback(live).samples.foreign6,'unknown');
assert.equal(overview.runtimeReadback(live).samples.foreign4,'failed');
assert.equal(overview.runtimeReadback({...live,sampledAt:20}).samples,undefined);
assert.equal(overview.runtimeReadback({...live,order:'different'}).traffic,undefined);
assert.equal(overview.runtimeReadback(live).traffic.upload,0);
for (const invalid of [{schema:2},{listenerOwner:false},{listenerOwner:null},{order:'loaded'},{rules:null},
    {rules:1.5},{rules:8193},{outbounds:3},{writes:1},{sampledAt:-1}]) {
    assert.equal(overview.runtimeReadback({...good,...invalid}),null);
}
assert.doesNotMatch(fs.readFileSync(script,'utf8'),/dbus |kill |routing-add|routing-remove|\/tmp\/upload/);
if (process.platform === 'linux') {
    const root = fs.mkdtempSync('/tmp/fss4-read-');
    try {
        const put = (path,data) => fs.writeFileSync(root+path,data,{mode:0o700});
        const fd = root+'/proc/22/fd/';
        for (const d of [fd,root+'/proc/net',root+'/koolshare/bin',root+'/koolshare/ss']) fs.mkdirSync(d,{recursive:true});
        put('/proc/22/comm','xray\n');
        put('/proc/22/stat',['22','(xray)',...Array(19).fill(1),123].join(' ')+'\n');
        fs.symlinkSync('/data/xray',root+'/proc/22/exe');
        fs.symlinkSync('socket:[111]',fd+'5');
        fs.symlinkSync('socket:[222]',fd+'6');
        const sock = (port,id) => '0: 0100007F:'+port+' 0:0 0A 0 0 0 0 0 '+id+'\n';
        put('/proc/net/tcp',sock('2765',111)+sock('5BA0',222));
        put('/proc/net/tcp6','');
        const rules = ['private','secret'].map(rule_tag=>({rule_tag,tag:'hidden'}));
        put('/koolshare/ss/xray.json',JSON.stringify({routing:{rules:rules.map(r=>({ruleTag:r.rule_tag,outboundTag:r.tag}))}}));
        const mock = (items,extra='') => put('/koolshare/bin/xapi-tool','#!/bin/sh\n[ "$*" = "routing-list-rule --server 127.0.0.1:10085" ] || exit 2\n'+extra+'\necho \''+JSON.stringify({rules:items})+'\'\n');
        const read = (busy=false) => {
            const out = execFileSync(busy?'busybox':'sh',[...busy?['sh']:[],'-c','. "$1"; fss4_runtime_read jq','read',script],
                {encoding:'utf8',env:{...process.env,FSS4_TEST_ROOT:root,FSS4_TEST_MODE:'1'}});
            assert.doesNotMatch(out,/private|secret|hidden|socket|\/proc/);
            const v = overview.runtimeReadback(JSON.parse(out));
            assert(v && v.sampledAt>0);
            return v;
        };
        put('/proc/uptime','801.75 58\n');
        put('/proc/22/status','Name:\txray\nVmRSS:\t  7644 kB\n');
        mock(rules);
        assert.deepEqual(read().metrics,{uptime:800,rssKiB:7644});
        put('/proc/22/status','Name:\txray\n');
        assert.equal(read().metrics,undefined);
        assert.equal(read().order,'matched');
        if (fs.existsSync('/bin/busybox') || fs.existsSync('/usr/bin/busybox')) assert.equal(read(true).outbounds,1);
        const both=rules.map(r=>({...r,tag:'proxy1'}));
        const config=items=>put('/koolshare/ss/xray.json',JSON.stringify({routing:{rules:items.map(r=>({ruleTag:r.rule_tag,outboundTag:r.tag}))}}));
        config(both);
        const traffic=(stats,extra='')=>put('/koolshare/bin/xapi-tool',[
            '#!/bin/sh','if [ "$1" = stats-query ]; then',extra,
            "echo '"+JSON.stringify({ok:1,enabled:1,stats})+"'","else",
            "echo '"+JSON.stringify({rules:both})+"'","fi"].join('\n')+'\n');
        const counters={proxy1:{uplink:3,downlink:4},proxy2:{uplink:30,downlink:40}};
        traffic(counters);
        assert.deepEqual(read().traffic,{targets:1,shared:1,upload:3,download:4});
        // Native xapi-tool at 2347272. Grand totals include non-proxy traffic.
        const native=(rows,payload)=>put('/koolshare/bin/xapi-tool',[
            '#!/bin/sh','if [ "$1" = stats-query ]; then',
            '[ "$*" = "stats-query --server 127.0.0.1:10085 --pattern outbound>>>" ] || exit 1',
            "echo '"+JSON.stringify(payload)+"'","else",
            "echo '"+JSON.stringify({rules:rows})+"'","fi"].join('\n')+'\n');
        const rows=['proxy','proxy2_d3','proxy2_d3','direct'].map((tag,i)=>({tag,rule_tag:String(i)}));
        const payload={summary:{total_uplink:10,total_downlink:22,total_traffic:32,traffic_ready:1},
            stats:{proxy:{uplink:0,downlink:0,total:0},proxy2_d3:{uplink:2,downlink:3,total:5},
                direct:{uplink:8,downlink:19,total:27}}};
        config(rows);
        native(rows,payload);
        assert.deepEqual(read(true).traffic,{targets:2,shared:1,upload:2,download:3});
        for (const unavailable of [{...payload,enabled:0,ok:1},{...payload,summary:{traffic_ready:0}},
            {...payload,stats:{proxy:payload.stats.proxy}},{stats:payload.stats}]) {
            native(rows,unavailable);
            assert.equal(read().traffic,undefined);
        }
        config(rows.slice(0,1));
        native(rows.slice(0,1),payload);
        assert.deepEqual(read().traffic,{targets:1,shared:0,upload:0,download:0});
        config(both);
        traffic({proxy1:{uplink:2}});
        assert.equal(read().traffic,undefined);
        traffic(counters,'echo "{}" > "$FSS4_TEST_ROOT/koolshare/ss/xray.json"');
        assert.equal(read().order,'unknown');
        config(rules);
        mock(rules.slice().reverse());
        assert.equal(read().order,'different');
        mock([]);
        assert.equal(read().order,'unknown');
        put('/proc/net/tcp6',sock('2765',777));
        assert.equal(read().owner,null);
        put('/proc/net/tcp6','');
        mock(rules,'rm "$FSS4_TEST_ROOT/proc/22/fd/6"');
        assert.equal(read().owner,null);
    } finally { fs.rmSync(root,{recursive:true,force:true}); }
}
console.log('PASS #85 Xray process, socket and ordered runtime projection');
