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
const run = spawnSync('sh', ['-s'], {encoding:'utf8',timeout:20000,input:policy+String.raw`
set -eu
alert_dir="$(mktemp -d)"
trap 'rm -f "$alert_dir/input" "$alert_dir/window" "$alert_dir/next" "$alert_dir/events" "$alert_dir/history"; rmdir "$alert_dir"' EXIT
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
stat(){ echo 1:2:3; }
pidof(){ echo 100; }
nvram(){ case "$2" in wan_unit) echo 0 ;; wan0_uptime) echo 12 ;; wan0_ipaddr) echo 192.0.2.1 ;; *) exit 1 ;; esac; }
awk(){ if [ "$2" = /proc/net/route ]; then echo fixture; else command awk "$@"; fi; }
dbus(){
    [ "$1" = get ] || exit 9
    case "$2" in
        ss_failover_enable) echo "$enabled" ;;
        ss_failover_c1|ss_basic_shunt_unified) echo 1 ;;
        ss_failover_s1) echo 3 ;;
        ss_failover_c2|ss_failover_c3) echo 0 ;;
        ss_failover_s2_*|ss_failover_s3_*) echo '' ;;
        ss_basic_mode) echo 7 ;;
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
fss4_status_capture(){ printf '%s\n' "$snapshot" > "$1"; printf 'daemon %s 10\n' "$at"; }
tick(){ now="$1"; at="$1"; status_alert_tick; }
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
`});
assert.equal(run.status,0,run.stderr||run.stdout||String(run.error));
console.log('Alert-policy monitor passed, including DIRECT, stale identity, replay, WAN epoch, insufficient samples and cooldown.');
