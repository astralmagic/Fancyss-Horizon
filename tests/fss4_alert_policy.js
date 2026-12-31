// #296: exercise the shipped monitor, without invoking ss_base, the router or its daemons.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const {spawnSync} = require('node:child_process');
const source = fs.readFileSync(require.resolve('../fancyss/scripts/ss_status_main.sh'),'utf8').replace(/\r/g,'');
const policy = source.slice(source.indexOf('\nfailover_notify(){'),source.indexOf('\nmain(){'));
const main = source.slice(source.indexOf('\nmain(){'));
assert.match(main,/status_alert_settings && status_alert_tick/);
assert.match(policy,/fss4_status_capture/);
assert.match(policy,/fss4_status_producer/);
assert.match(policy,/status_alert_socks_owner/);
assert.doesNotMatch(policy,/pidof |\.elapsed_ms>0/);
assert.match(policy,/\.status_code!=200 and \.status_code!=204/);
assert.match(policy,/缺少统一出口身份核验组件/);
assert.match(policy,/fss_shunt_unified_identity_matches "\$id" "\$identity"/);
assert.match(policy,/fss_shunt_unified_identity_matches "\$front" "\$ident"/);
assert.match(policy,/LOGFILE_F="\$alert_dir\/window"/);
assert.match(policy,/\[ "\$generation" = "\$\(status_alert_generation\)" \]/);
assert.match(policy,/\[ "\$at" -gt "\$FSS4_ALERT_SAMPLE_AT" \]/);
assert.doesNotMatch(main+policy,/failover_action|failover_exec_recovery|ss_failover_s4_|dbus (?:set|remove|export)|webtest|ssconfig\.sh (?:restart|stop|start)|系统代理/);

const shell = spawnSync('sh',['-c','command -v jq'],{encoding:'utf8'});
if (shell.status !== 0 && process.platform === 'win32') {
    console.log('Alert-policy static checks passed. POSIX sh/jq unavailable on Windows.'); process.exit(0);
}
assert.equal(shell.status,0,'POSIX sh and jq required');
// Exercise the shipped owner, producer, time and file checks as well as the
// alert policy. No real sockets, proxy binaries or service changes.
const root=fs.mkdtempSync('/tmp/fss4-alert-');
for(const dir of ['proc/net','proc/22/fd','proc/77','var/run','tmp/upload','koolshare/ss','alert'])
    fs.mkdirSync(root+'/'+dir,{recursive:true,mode:0o700});
const put=(file,data)=>fs.writeFileSync(root+'/'+file,data,{mode:0o600});
put('proc/stat','btime 1\n');
put('proc/net/route','Iface Destination Gateway Flags RefCnt Use Metric\nwan0 00000000 01010101 0003 0 0 5\n');
put('proc/net/tcp','0: 0100007F:2765 0:0 0A 0 0 0 0 0 1\n1: 0100007F:5BA0 0:0 0A 0 0 0 0 0 2\n');
put('proc/net/tcp6','');
put('proc/22/comm','xray\n');
put('proc/22/stat','22 (xray) '+'1 '.repeat(19)+'100\n');
put('proc/77/stat','77 (status-tool) '+'1 '.repeat(19)+'110\n');
put('proc/77/cmdline',['status-tool','daemon','--state-file','/tmp/upload/ss_status_daemon.json',
    '--foreign-proxy','socks5://127.0.0.1:23456',''].join('\0'));
put('var/run/status-tool.pid','77\n');
for(const conf of ['koolshare/ss/xray.json','koolshare/ss/ssr.json','koolshare/ss/tuic.json','tmp/naive.json'])
    put(conf,'{}\n');
fs.symlinkSync('/data/xray',root+'/proc/22/exe');
fs.symlinkSync('/jffs/.koolshare/bin/status-tool',root+'/proc/77/exe');
for(const fd of [1,2])fs.symlinkSync('socket:['+fd+']',root+'/proc/22/fd/'+fd);
const run = spawnSync('sh', ['-s'], {encoding:'utf8',timeout:90000,
    env:{...process.env,FSS4_TEST_MODE:'1',FSS4_TEST_ROOT:root},input:policy+String.raw`
set -eu
. ./fancyss/scripts/ss_fss4_runtime.sh
. ./fancyss/scripts/ss_fss4_status_read.sh
alert_dir="$FSS4_TEST_ROOT/alert"
mock_mode=7
mock_kind=4
COUNT=10
LOGTIME1=test
now=100
at=100
mock_wan=1001
target=2
mock_front=3
enabled=1
LOGFILE_F="$alert_dir/history"
printf 'failed\nfailed\nfailed\n' > "$LOGFILE_F"
LOGM(){ printf '%s\n' "$1" >> "$alert_dir/events"; }
date(){ case "$1" in +%s) echo "$now" ;; *) echo time ;; esac; }
nvram(){ case "$2" in wan_unit) echo 0 ;; wan0_uptime) echo 12 ;; wan0_ipaddr) echo 192.0.2.1 ;; *) exit 1 ;; esac; }
fss_get_node_field_plain(){ [ "$1:$2" = 2:type ] && echo "$mock_kind"; }
dbus(){
    [ "$1" = get ] || exit 9
    case "$2" in
        ss_failover_enable) echo "$enabled" ;;
        ss_failover_c1|ss_basic_shunt_unified) echo 1 ;;
        ss_failover_s1) echo 3 ;;
        ss_failover_c2|ss_failover_c3) echo 0 ;;
        ss_failover_s2_*|ss_failover_s3_*) echo '' ;;
        ss_basic_mode) echo "$mock_mode" ;;
        ss_basic_enable|ss_basic_status) echo 1 ;;
        fss_node_config_ts) echo 12 ;;
        fss_data_schema|fss_node_current) echo 2 ;;
        ss_basic_shunt_default_node) echo "$target" ;;
        ss_basic_shunt_default_node_identity) echo u2 ;;
        ss_basic_shunt_default_dialer_node) echo "$mock_front" ;;
        ss_basic_shunt_default_dialer_node_identity) echo u3 ;;
        fss4_wan_epoch) echo "$mock_wan" ;;
        *) exit 9 ;;
    esac
}
fss_shunt_unified_identity_matches(){ case "$1:$2" in 2:u2|3:u3) return 0 ;; *) return 1 ;; esac; }
pick_jq_bin(){ command -v jq; }
fail='{"name":"foreign4","ok":false,"status_code":0,"elapsed_ms":5200}'
ok='{"name":"china","ok":true,"status_code":204,"elapsed_ms":50}'
snapshot="{\"results\":[$fail,$ok]}"
tick(){
    now="$1"; at="$1"
    state="$FSS4_TEST_ROOT/tmp/upload/ss_status_daemon.json"
    printf '%s\n' "$snapshot" | jq --argjson at "$at" '.updated_at_ms=$at*1000' > "$state"
    touch -d "@$at" "$state"
    status_alert_tick
}
status_alert_settings
status_alert_reset
tick 100; tick 101; tick 102; tick 102; tick 101
[ ! -e "$alert_dir/events" ]
mock_wan=1002
tick 103; tick 100; tick 104; tick 105
[ ! -e "$alert_dir/events" ]
tick 106; tick 107
[ "$(grep -c '仅提醒' "$alert_dir/events")" -eq 1 ]
[ "$(wc -l < "$LOGFILE_F")" -eq 3 ]
tick 180
[ "$(wc -l < "$alert_dir/window")" -eq 1 ]
snapshot="{\"results\":[$fail,$fail,$ok]}"
if tick 181; then exit 10; fi
snapshot="{\"results\":[$fail]}"
if tick 182; then exit 11; fi
snapshot="{\"results\":[$fail,$ok]}"
target=DIRECT
if tick 183; then exit 12; fi
target=1
if tick 184; then exit 13; fi
target=2; mock_front=2
if tick 185; then exit 14; fi
mock_front=3; enabled=0
if tick 186; then exit 15; fi
[ "$(wc -l < "$alert_dir/events")" -eq 1 ]
enabled=1
status_alert_reset
tick 200
fail0='{"name":"foreign4","ok":false,"status_code":0,"elapsed_ms":0,"error":"ECONNREFUSED"}'
snapshot="{\"results\":[$fail0,$ok]}"
tick 201
for code in 502 503 403 407; do
    http="$(printf '%s' "$fail" | jq --argjson code "$code" '.status_code=$code')"
    snapshot="{\"results\":[$http,$ok]}"
    tick "$((at+1))"
done
[ "$(grep -c '^failed$' "$alert_dir/window")" -eq 5 ]
[ "$(grep -c '仅提醒' "$alert_dir/events")" -eq 2 ]
for invalid in '.status_code=200' '.status_code=204' '.status_code="502"' '.status_code=600' '.status_code=-1' \
    '.status_code=503.5' '.ok="false"' '.elapsed_ms="0"' '.elapsed_ms=-1' '.error="invalid URL"' '.failure="framework"'; do
    bad="$(printf '%s' "$fail0" | jq "$invalid")"
    snapshot="{\"results\":[$bad,$ok]}"
    if tick 206; then exit 16; fi
done
for invalid in '.status_code=503' '.ok=false' '.elapsed_ms=-1' '.elapsed_ms=null' '.error="ECONNREFUSED"'; do
    bad="$(printf '%s' "$ok" | jq "$invalid")"
    snapshot="{\"results\":[$fail0,$bad]}"
    if tick 206; then exit 17; fi
done
snapshot="{\"results\":[$fail0,$ok]}"
unset -f fss_shunt_unified_identity_matches
if tick 207 || tick 208; then exit 18; fi
[ "$(grep -c '缺少统一出口身份核验组件' "$alert_dir/events")" -eq 1 ]

# No 10085. Check the real producer and all single-node SOCKS owners.
mock_mode=2
proc="$FSS4_TEST_ROOT/proc"
tail -n 1 "$proc/net/tcp" > "$proc/net/only"
cp "$proc/net/only" "$proc/net/tcp"
if fss4_rt_owner; then exit 19; fi
tick 210; tick 211; tick 212
sed -i 's/100$/120/' "$proc/22/stat"
tick 213; tick 214; tick 215
[ "$(grep -c '仅提醒' "$alert_dir/events")" -eq 2 ]
tick 216
[ "$(grep -c '仅提醒' "$alert_dir/events")" -eq 3 ]
if fss4_rt_owner; then exit 20; fi
sed -i 's/110$/140/' "$proc/77/stat"
tick 217
[ ! -s "$alert_dir/window" ]
sed 's/0100007F/00000000/' "$proc/net/only" > "$proc/net/tcp"
if tick 218; then exit 21; fi
cat "$proc/net/only" "$proc/net/only" > "$proc/net/tcp"
if tick 219; then exit 22; fi
cp "$proc/net/only" "$proc/net/tcp"
ln -sfn 'socket:[9]' "$proc/22/fd/2"
if tick 220; then exit 23; fi
ln -sfn 'socket:[2]' "$proc/22/fd/2"
ln -sfn /tmp/xray "$proc/22/exe"
if tick 221; then exit 24; fi
ln -sfn /data/xray "$proc/22/exe"
ln -sfn /tmp/status-tool "$proc/77/exe"
if tick 222; then exit 25; fi
ln -sfn /koolshare/bin/status-tool "$proc/77/exe"
mv "$FSS4_TEST_ROOT/koolshare/ss/xray.json" "$alert_dir/old-config"
for pair in 1:rss-local 6:naive 7:tuic-client 9:anytls-zig; do
    mock_kind="$(printf '%s' "$pair" | cut -d: -f1)"
    core="$(printf '%s' "$pair" | cut -d: -f2)"
    if tick 230; then exit 26; fi
    ln -sfn "/data/$core" "$proc/22/exe"
    echo "$core" > "$proc/22/comm"
    sed -i "s/([^)]*)/($core)/" "$proc/22/stat"
    tick 231; tick 232; tick 233; tick 234
    [ "$(grep -c '^failed$' "$alert_dir/window")" -eq 3 ]
done
[ "$(grep -c '仅提醒' "$alert_dir/events")" -eq 7 ]
`});
fs.rmSync(root,{recursive:true,force:true});
assert.equal(run.status,0,run.stderr||run.stdout||String(run.error));
console.log('Alert policy passed for shunt, API-less Xray, SSR, Naive, TUIC, AnyTLS, HTTP failures and process/producer drift.');
