'use strict';
const assert=require('node:assert/strict');
const fs=require('node:fs');
const {execFileSync}=require('node:child_process');
const L=require('../fancyss/res/fss4-logs');
const sample={schema:1,kind:'dns-sample',group:'cdn',type:'A',plan:'1',loadedRevision:3,
    sampledAt:7,result:'ok',count:1,elapsedMs:2,upstream:null,writes:0};
assert.equal(L.sample(sample,'cdn','A').target,'www.qq.com');
assert.equal(L.sampleName('custom'),null);
for (const drift of [{group:'apple-cn'},{type:'AAAA'},{plan:'3'},{result:'refused'},{count:0},{upstream:'private'},{aliases:17},{aliases:-1},{writes:1}])
    assert.equal(L.sample({...sample,...drift},'cdn','A'),null);
const script='fancyss/scripts/ss_fss4_dig.sh';
assert.doesNotMatch(fs.readFileSync(script,'utf8'),/kill|wget|ipset |dbus set|\/tmp\/upload/);
if (process.platform==='linux') {
    const root=fs.mkdtempSync('/tmp/fss4-dig-');
    try {
        fs.mkdirSync(root+'/koolshare/bin',{recursive:true});
        fs.mkdirSync(root+'/tmp');
        fs.writeFileSync(root+'/tmp/dnsmasq.log','');
        fs.writeFileSync(root+'/koolshare/bin/dig',[
            '#!/bin/sh','set -eu','read -r query','[ "$query" = "$EXPECT" ] || exit 1',
            '[ "$*" = "-r @127.0.0.1 -p 53 +noall +comments +answer +stats +time=2 +tries=1 +ignore +nosearch -f -" ] || exit 1',
            'if [ "$DRIFT" = 1 ]; then echo "{}" > "$FSS4_BR_WORK/state"; fi',
            'echo "$TRACE" >> "$FSS4_BR_WORK/tmp/dnsmasq.log"',
            'echo "$ANSWER"','exit "$CODE"'].join('\n')+'\n',{mode:0o700});
        const epoch={bootId:'b',wanEpoch:3,runEpoch:4,loadedRevision:5,savedRevision:6};
        const runtimeEvidence={...epoch,source:'real_dns_executor',kind:'fss4-real-dns-runtime',schema:1,dnsPlan:'2',
            verified:true,udpVerified:true,tcpVerified:true,queryVerified:true,udp:'verified',tcp:'verified',query:'verified',lastRequestId:'R'};
        const state={...epoch,epoch,serviceEnabled:true,externalDrift:false,guardState:'unchanged',loadedDns:'2',runtimeEvidence};
        function run(answer,{group='cdn',type='A',code=0,drift=0,live=state,trace='',legacy=false}={}) {
            fs.writeFileSync(root+'/state',JSON.stringify(live));
            const out=execFileSync('sh',['-c',[
                '. "$1"','fss4_rt_root() { echo "$FSS4_BR_WORK"; }',
                legacy ? 'timeout() { if [ "$1" = --help ]; then echo "Usage: timeout [-t SECS] [-s SIG] PROG ARGS" >&2; return 1; fi; [ "$1" = -t ] && [ "$2" = 4 ] || return 127; shift 2; "$@"; }' : '',
                'fss4_br_read_live_state() { cat "$FSS4_BR_WORK/state" > "$1"; }','fss4_dig_sample "$2" "$3"'
            ].join('\n'),'dig',script,group,type],{encoding:'utf8',env:{...process.env,FSS4_BR_WORK:root,FSS4_BR_JQ:'jq',
                EXPECT:L.sampleName(group)+'. '+type,TRACE:trace,ANSWER:answer,CODE:String(code),DRIFT:String(drift)}});
            assert.doesNotMatch(out,/192\.0|example|::1|qq\.com/);
            const r=L.sample(JSON.parse(out),group,type);
            assert(r && r.revision===5 && r.plan==='2');
            return r;
        }
        const good=';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n;; flags: qr rd ra;\nwww.qq.com. 30 IN A 192.0.2.1\n;; Query time: 3 msec';
        const start='27 127.0.0.1/5050 query[A] www.qq.com from 127.0.0.1\n';
        const sent='27 127.0.0.1/5050 forwarded www.qq.com to 127.0.0.1#7913\n';
        assert.equal(run(good,{legacy:true}).result,'ok');
        assert.equal(run(good,{trace:start+sent}).upstream,'loopback');
        assert.equal(run(good,{trace:start+sent+sent}).upstream,null);
        assert.equal(run(good,{trace:start+sent.replace('5050','5051')}).upstream,null);
        assert.equal(run(good,{trace:start+'27 127.0.0.1/5050 cached www.qq.com is 192.0.2.1'}).upstream,'cache');
        const chain=good.replace('www.qq.com. 30 IN A',[
            'edge.example. 30 IN A 192.0.2.2',
            'WWW.QQ.COM. 30 IN CNAME first.example.',
            'first.example. 30 IN CNAME EDGE.EXAMPLE.',
            'edge.example. 30 IN A'].join('\n'));
        assert.equal(run(chain).aliases,2);
        assert.equal(run(chain).count,2);
        assert.equal(run(good).aliases,0);
        for (const bad of [good.replace('www.qq.com','other.example'),
            chain+'\nwww.qq.com. 30 IN CNAME other.example.',
            chain+'\nextra.example. 30 IN A 192.0.2.4',
            chain.replace('EDGE.EXAMPLE.','www.qq.com.'),
            chain+'\nfirst.example. 30 IN A 192.0.2.5',
            good.replace(' 30 IN A 192.0.2.1',' 30 IN CNAME WWW.QQ.COM.')]) {
            assert.equal(run(bad).result,'failed');
            assert.equal(run(bad).aliases,null);
        }
        for (const group of L.groups) {
            const current=good.replace('www.qq.com',L.sampleName(group));
            assert.equal(run(current,{group}).result,'ok');
            assert.equal(run(current,{group,type:'AAAA'}).result,'empty');
            assert.equal(run(current.replace('A 192.0.2.1','AAAA ::1'),{group,type:'AAAA'}).elapsedMs,3);
        }
        assert.equal(run(good.replace('qr','qr tc')).result,'failed');
        assert.equal(run(good.replace('NOERROR','NXDOMAIN')).result,'nxdomain');
        assert.equal(run(good.replace('NOERROR','REFUSED')).result,'refused');
        assert.equal(run(';; connection timed out',{code:9}).result,'timeout');
        assert.equal(run('error',{code:1}).result,'failed');
        for (const blocked of [{group:'custom'},{type:'TXT'},{drift:1},{live:{...state,serviceEnabled:false}},
            {live:{...state,runEpoch:5}},{live:{...state,externalDrift:true}}]) assert.throws(()=>run(good,blocked));
        // The installed HND packages ship fss-dns-filter and no standalone dig.
        fs.unlinkSync(root+'/koolshare/bin/dig');
        assert.throws(()=>run(good));
        const helper=root+'/koolshare/bin/fss-dns-filter';
        fs.writeFileSync(helper,[
            '#!/bin/sh','set -eu','[ "$#" = 1 ] && [ "$1" = -sample ] || exit 1',
            'read -r query','[ "$query" = "$EXPECT" ] || exit 1',
            'if [ "$DRIFT" = 1 ]; then echo "{}" > "$FSS4_BR_WORK/state"; fi',
            'echo "$ANSWER"','exit "$CODE"'].join('\n')+'\n',{mode:0o700});
        assert.equal(run('ok 2 3 1').count,2);
        assert.equal(run('ok 2 3 1',{legacy:true}).count,2);
        assert.equal(run('empty 0 2 0',{type:'AAAA'}).result,'empty');
        assert.equal(run('timeout 0 2000 null').result,'timeout');
        assert.throws(()=>run('ok 2 3 1',{drift:1}));
        assert.throws(()=>run('ok 2 3 1',{code:1}));
        assert.throws(()=>run('ok 2 3 1 extra'));
        fs.renameSync(helper,helper+'.real');
        fs.symlinkSync(helper+'.real',helper);
        assert.throws(()=>run('ok 2 3 1'));
    } finally { fs.rmSync(root,{recursive:true,force:true}); }
}
console.log('PASS #103 version-bound preset samples');
