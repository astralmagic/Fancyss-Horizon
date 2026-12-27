'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const {execFileSync} = require('node:child_process');
const D = require('../fancyss/res/fss4-diagnostics');
const ok = {kind:'router-socks-control',schema:1,target:'google204',writes:0,sampledAt:2,samePath:false,result:'ok',elapsedMs:52};
assert.deepEqual(D.routerControl({...ok,clientVerified:true}),{result:'ok',elapsedMs:52,sampledAt:2,samePath:false,clientVerified:false,writes:0});
for (const stale of [{kind:'request'},{samePath:true},{writes:1},{target:'other'},{elapsedMs:null},{elapsedMs:Infinity},{result:'yes'}])
    assert.equal(D.routerControl({...ok,...stale}),null);
const script = 'fancyss/scripts/ss_fss4_control.sh';
assert.doesNotMatch(fs.readFileSync(script,'utf8'),/--insecure|--location|dbus |\/tmp\/upload|killall/);
if (process.platform==='linux') {
    const root=fs.mkdtempSync('/tmp/fss4-ctl-');
    try {
        for (const dir of ['/koolshare/bin','/koolshare/ss']) fs.mkdirSync(root+dir,{recursive:true});
        fs.writeFileSync(root+'/koolshare/bin/curl-fancyss',[
            '#!/bin/sh','set -eu','[ -z "$'+'{HTTPS_PROXY:-}" ] || exit 2',
            'read -r url','[ "$url" = \'url = "https://www.google.com/generate_204"\' ] || exit 2',
            'case "$*" in "-q --config - --proto =https --socks5-hostname 127.0.0.1:23456 --connect-timeout 2 --max-time 4 --retry 0 --silent --output /dev/null"*) ;; *) exit 2 ;; esac',
            'if [ "$STATUS" = replace ]; then echo changed > "$FSS4_TEST_ROOT/koolshare/ss/xray.json"; fi',
            'printf "%s" "$LINE"','exit "$STATUS"'].join('\n')+'\n',{mode:0o700});
        function run(code,line,order='matched') {
            fs.writeFileSync(root+'/koolshare/ss/xray.json','private');
            const raw=execFileSync('sh',['-c',[
                '. "$1"','fss4_rt_root() { echo "$FSS4_TEST_ROOT"; }','fss4_rt_owner() { echo owner; }',
                'fss4_rt_compare() { printf \'{"order":"%s"}\' "$ORDER"; }','fss4_router_control jq'
            ].join('\n'),'control',script],{encoding:'utf8',env:{...process.env,HTTPS_PROXY:'private',STATUS:String(code),LINE:line,ORDER:order,FSS4_TEST_ROOT:root}});
            assert.doesNotMatch(raw,/private|google\.com|127\.0|owner/);
            return D.routerControl(JSON.parse(raw));
        }
        assert.equal(run(0,'204 0.0518').elapsedMs,52);
        assert.equal(run(0,'204 0.0518').result,'ok');
        for (const [code,want] of [[28,'timeout'],[60,'tls'],[6,'dns'],[7,'proxy'],[0,'http']])
            assert.equal(run(code,'302 0.123456').result,want);
        assert.equal(run(0,'204 private').result,'failed');
        assert.throws(()=>run(0,'204 0.1','different'));
        assert.throws(()=>run('replace','204 0.1'));
    } finally { fs.rmSync(root,{recursive:true,force:true}); }
}
console.log('PASS #91 isolated router SOCKS control');
