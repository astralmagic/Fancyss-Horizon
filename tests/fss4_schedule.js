// #297. Run the actual workspace maintenance functions with synthetic cru,
// DBus and package capabilities. No router, network or system crontab access.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {spawnSync} = require('node:child_process');
const C = require('../fancyss/res/fss4-cron-core.js');
const source = fs.readFileSync(path.join(__dirname,'../fancyss/scripts/ss_fss4_schedule.sh'),'utf8').replace(/\r\n/g,'\n');
const webtest = fs.readFileSync(path.join(__dirname,'../fancyss/scripts/ss_webtest.sh'),'utf8').replace(/\r\n/g,'\n');
const startup = fs.readFileSync(path.join(__dirname,'../fancyss/ss/ssconfig.sh'),'utf8').replace(/\r\n/g,'\n');
assert.match(startup,/cru a sslatencyjob "\*\/\$\{ss_basic_lt_cru_time\} \* \* \* \* \/koolshare\/scripts\/ss_webtest\.sh 2"/);
assert.match(source,/printf '\*\/%s \* \* \* \* \/koolshare\/scripts\/ss_webtest\.sh 2\\n'/);
assert.match(webtest,/if \[ "\$#" -eq 1 \]; then\s+wt_run_scheduled_batch\s+exit \$\?/);
for (const k of C.CRON_FIELDS.concat(C.CORE_PREF_FIELDS)) assert.ok(source.includes(k),k);
assert.doesNotMatch(source,/dbus (?:set|remove)|\/var\/spool|\beval\b/);
assert.ok(source.includes('/bin/sh /koolshare/ss/ssconfig.sh restart'));
const sh=process.env.FSS_TEST_SH || 'sh';
if (process.platform==='win32' && !process.env.FSS_TEST_SH && spawnSync(sh,['-c','exit 0']).status!==0) {
    console.warn('Schedule source checks passed, POSIX fixture skipped on Windows');
    process.exit(0);
}
const fixture=`set -eu
. ./schedule.sh
root=. w=. input=./input.json jq=jq
rt_value() {
    case "$1" in
    ss_basic_enable) echo "$TEST_ENABLED" ;;
    ss_basic_latency_val) echo "$TEST_LATENCY" ;;
    ss_basic_mode) echo 7 ;;
    ss_basic_shunt_unified) echo "$TEST_UNIFIED" ;;
    ss_subprof_ids) [ ! -f profiles ] || echo profile1 ;;
    *) return 1 ;;
    esac
}
ux_stage() { printf '%s=%s\\n' "$1" "$2" >> staged; }
fss4_br_probe_lock_free() { [ "$scenario" != runner ]; }
cru() {
    case "$1" in
    l)
        echo "0 0 * * * /bin/true #ss_reboot_other#"
        cat jobs
        ;;
    a|d)
        case "$action:$2" in subDefaults:ssnodeupdate|schedule:ss_reboot|ruleSchedule:ssupdate|speedSchedule:sslatencyjob) ;; *) exit 88 ;; esac
        echo "$1" >> edits
        if [ -f partial ]; then rm partial; : > jobs; return 1; fi
        if [ -f ignored ]; then return 0; fi
        if [ "$1" = d ]; then : > jobs; else printf '%s #%s#\\n' "$3" "$2" > jobs; fi
        ;;
    *) exit 89 ;;
    esac
}
if [ "$action" = ruleSchedule ]; then
    if ! ux_rule_schedule; then exit 22; fi
elif [ "$action" = speedSchedule ]; then
    if ! ux_speed_schedule; then exit 22; fi
elif [ "$action" = subDefaults ]; then
    : >schedule.after
    if ! ux_sub_defaults; then exit 22; fi
else
    if ! ux_schedule_prepare; then exit 22; fi
fi
[ ! -s edits ] || exit 90
case "$scenario" in
prepare) exit 0 ;;
stale)
    if [ "$action" = speedSchedule ]; then
        echo '*/35 * * * * /koolshare/scripts/ss_webtest.sh 2 #sslatencyjob#' > jobs
    else
        echo '35 3 * * * /bin/sh /koolshare/ss/ssconfig.sh restart #ss_reboot#' > jobs
    fi
    if ux_schedule_apply apply || ux_schedule_apply restore; then exit 91; fi ;;
partial|ignored)
    : > "$scenario"
    if ux_schedule_apply apply; then exit 92; fi
    ux_schedule_apply restore ;;
*)
    ux_schedule_apply apply
    ux_schedule_apply apply
    cp jobs installed
    ux_schedule_apply restore
    ux_schedule_apply restore ;;
esac
`;
const cmd='/bin/sh /koolshare/ss/ssconfig.sh restart', original='1 8 * * * '+cmd+' #ss_reboot#\n';
const speedJob=n=>'*/'+n+' * * * * /koolshare/scripts/ss_webtest.sh 2 #sslatencyjob#\n';
const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'fss4-schedule-'));
function run(params,{action='schedule',enabled='1',latency='2',unified='0',edition='full',jobs=original,
    scenario='normal',invalid=false,tools=true}={}) {
    const cwd=fs.mkdtempSync(path.join(tmp,'case-'));
    const file=(name)=>path.join(cwd,name);
    const write=(name,data)=>fs.writeFileSync(file(name),data,{mode:0o700});
    const read=(name)=>fs.readFileSync(file(name),'utf8');
    for (const dir of ['bin','scripts','webs']) fs.mkdirSync(file('koolshare/'+dir),{recursive:true});
    if (tools) for (const name of ['bin/xray','bin/xapi-tool','bin/rss-redir','scripts/ss_shunt_hot_reload.sh','scripts/ss_xray_hot_switch.sh'])
        write('koolshare/'+name,'');
    write('koolshare/webs/Module_shadowsocks.asp','var PKG_ARCH="hnd"\n');
    write('schedule.sh',source); write('fixture.sh',fixture);
    write('jobs',jobs); write('edits',''); write('staged','');
    write('input.json',JSON.stringify({action,params}));
    fs.mkdirSync(file('tmp/fss4-speed-v1'),{recursive:true});
    if (tools) write('koolshare/scripts/ss_webtest.sh',scenario==='old'?'#!/bin/sh\nexit 99\n':
        '#!/bin/sh\necho probe >> edits\nexit 99\nwt_run_scheduled_batch() {\n:\n}\n');
    if (scenario==='runner') write('tmp/fss4-speed-v1/runner','');
    if (scenario==='batch') write('tmp/webtest.lock','');
    if (scenario==='profiles') write('profiles','1');
    const out=spawnSync(sh,['fixture.sh'],{cwd,encoding:'utf8',env:{...process.env,action,TEST_ENABLED:enabled,edition,TEST_UNIFIED:unified,TEST_LATENCY:latency,scenario},timeout:15000});
    assert.equal(out.status,invalid?22:0,JSON.stringify(params)+' '+(out.error || out.stderr));
    if (invalid) {
        assert.equal(read('staged'),''); assert.equal(read('edits'),''); assert.equal(read('jobs'),jobs);
        return;
    }
    const fields=Object.fromEntries(read('staged').trim().split('\n').map(line=>{
        const eq=line.indexOf('='); return [line.slice(0,eq),line.slice(eq+1)];
    }));
    const expected={...params};
    if (expected.ss_basic_custom) expected.ss_basic_custom=C.encodeCustomHoursField(expected.ss_basic_custom);
    assert.deepEqual(fields,expected);
    if (scenario==='stale') {
        assert.equal(read('edits'),'');
        if(action==='speedSchedule') assert.equal(read('jobs'),speedJob(35));
        else assert.match(read('jobs'),/^35 3 /);
        return;
    }
    assert.equal(read('jobs'),jobs);
    if (scenario==='partial' || scenario==='ignored') return;
    if (action==='speedSchedule') {
        const planned=enabled==='1' && params.ss_basic_lt_cru_opts==='1'?speedJob(params.ss_basic_lt_cru_time):'';
        assert.equal(read('installed'),planned);
        assert.equal(read('edits').split('\n').filter(Boolean).length,planned===jobs?0:2);
        return;
    }
    if (action==='performance') {assert.equal(read('edits'),''); return;}
    if (action==='ruleSchedule') {
        assert.equal(read('installed'),enabled==='1' && params.ss_basic_rule_update==='1'?'0 5 * * * /bin/sh /koolshare/scripts/ss_rule_update.sh #ssupdate#\n':'');
        return;
    }
    if (action==='subDefaults') {
        assert.equal(read('installed'),params.ss_basic_node_update==='0'?'':'0 6 * * '+(params.ss_basic_node_update_day==='7'?'0':'*')+' /koolshare/scripts/ss_node_subscribe.sh fancyss 3 #ssnodeupdate#\n');
        return;
    }
    const plan=C.buildCronExpression(params);
    assert.ok(plan.ok);
    const planned=plan.enabled && enabled==='1'?plan.expression+' '+cmd+' #ss_reboot#\n':'';
    assert.equal(read('installed'),planned);
    assert.equal(read('edits').split('\n').filter(Boolean).length,planned===jobs?0:2);
}
// Exercise only the cron dispatch, lock handoff and legacy argument path.
// Never source ss_base, execute helpers, run probes or touch the real cron spool.
function cronDispatch(scenario) {
    const cwd=fs.mkdtempSync(path.join(tmp,'gate-'));
    const part=(start,end)=>{
        const a=webtest.indexOf(start), b=webtest.indexOf(end,a);
        assert.ok(a>=0 && b>a,start);
        return webtest.slice(a,b);
    };
    const source=part('wt_run_scheduled_batch() {','wt_is_named_action() {')+
        part('start_webtest(){','rm -f "${WT_WEBTEST_STOP_FLAG}"')+
        'if [ -e /proc/$$/fd/6 ] || [ -e /proc/$$/fd/9 ]; then exit 90; fi\n'+
        'echo run >> trace\n}\n'+part('case $1 in\n2)\n\t# start webtest by cron','\n3)')+'\nesac\necho tail >> trace\n';
    assert.doesNotMatch(source,/\/koolshare|kill -9|rm -|ssconfig\.sh|dbus (set|remove)/);
    const shell=String.raw`set -eu
mkdir -p var/lock tmp/fss4-speed-v1
: > trace
ls() { echo 'drwx------ 2 0 0'; }
dbus() {
    [ "$1" = get ] || exit 96
    case "$2" in
    ss_basic_enable) if [ "$scenario" = disabled ]; then echo 0; else echo 1; fi ;;
    ss_basic_lt_cru_opts) if [ "$scenario" = stale ]; then echo 0; else echo 1; fi ;;
    *) exit 97 ;;
    esac
}
wt_has_active_test_runner() { [ -e tmp/webtest.lock ] || [ "$scenario" = helper ]; }
latency_feature_enabled() { [ "$scenario" != latencyOff ]; }
wt_kill_stale_batch_runners() { echo kill >> trace; }
clean_webtest() { echo clean >> trace; }
case "$scenario" in
runner) exec 8>>tmp/fss4-speed-v1/runner; flock -n 8 ;;
writer) exec 8>>var/lock/fss4.writer; flock -n 8 ;;
batch) touch tmp/webtest.lock ;;
esac
`+source.replace(/\/tmp\//g,'./tmp/').replace(/writer=\/var\//g,'writer=./var/');
    fs.writeFileSync(path.join(cwd,'fixture.sh'),shell);
    const args=scenario==='legacy'?['2','manual']:['2'];
    const result=spawnSync(sh,['fixture.sh',...args],{cwd,encoding:'utf8',env:{...process.env,scenario},timeout:5000});
    assert.equal(result.status,0,scenario+' '+result.stderr);
    assert.equal(fs.readFileSync(path.join(cwd,'trace'),'utf8'),
        scenario==='run'?'run\n':scenario==='legacy'?'clean\nkill\nrun\ntail\n':'',scenario);
}
const daily={ss_reboot_check:'1',ss_basic_time_hour:'4',ss_basic_time_min:'30'};
const monthly={...daily,ss_reboot_check:'3',ss_basic_day:'31'};
const custom={ss_reboot_check:'5',ss_basic_time_min:'59',ss_basic_custom:'0,1,7,15,23'};
const interval={ss_reboot_check:'4',ss_basic_inter_pre:'1',ss_basic_inter_min:'59'};
const action='performance';
try {
    for(const scenario of ['run','disabled','latencyOff','stale','batch','helper','runner','writer','legacy'])
        cronDispatch(scenario);
    const speed={action:'speedSchedule',jobs:speedJob(10)};
    const on={ss_basic_lt_cru_opts:'1',ss_basic_lt_cru_time:'15'},off={ss_basic_lt_cru_opts:'0'};
    for(const mins of ['1','15','59']) run({...on,ss_basic_lt_cru_time:mins},speed);
    run(on,{...speed,enabled:'0'});
    run(on,{...speed,latency:'',jobs:''});
    run(on,{...speed,jobs:speedJob(15)});
    run(off,{...speed,latency:'0',tools:false});
    for(const scenario of ['partial','ignored','stale']) run(on,{...speed,scenario});
    for(const scenario of ['batch','runner','old']) run(on,{...speed,scenario,invalid:true});
    run(on,{...speed,latency:'0',invalid:true});
    run(on,{...speed,tools:false,invalid:true});
    for(const jobs of [speedJob(1)+speedJob(1),speedJob(1)+speedJob(5).replace('sslatencyjob','another'),
        speedJob(5).replace(' 2 ',' 3 '),speedJob(5).replace(' 2 ',' 02 '),speedJob(5).replace('ss_webtest.sh','other.sh'),
        speedJob(5).replace(' #',' && true #'),speedJob(0),speedJob('09'),speedJob(60)]) run(on,{...speed,jobs,invalid:true});
    for(const params of [{...on,ss_basic_lt_cru_opts:'0'},{ss_basic_lt_cru_opts:'1'},{...on,ss_basic_enable:'1'},
        ...['','0','60','01','1\n','1 * * * *',1].map(value=>({...on,ss_basic_lt_cru_time:value}))])
        run(params,{...speed,invalid:true});
    run({ss_reboot_check:'0'});
    run(daily);
    run(daily,{jobs:''});
    run(daily,{jobs:'30 4 * * * '+cmd+' #ss_reboot#\n'});
    run(daily,{enabled:'0'});
    run({...daily,ss_reboot_check:'2',ss_basic_week:'7'});
    run(monthly);
    run(interval);
    run({ss_reboot_check:'4',ss_basic_inter_pre:'2',ss_basic_inter_hour:'23'});
    run({...daily,ss_reboot_check:'4',ss_basic_inter_pre:'3',ss_basic_inter_day:'31'});
    run(custom);
    for (const scenario of ['stale','partial','ignored']) run(daily,{scenario});
    for (const jobs of [original+original,'0 0 * * * /bin/true #ss_reboot#\n']) run(daily,{jobs,invalid:true});
    for (const params of [{...daily,ss_basic_time_min:'60'},{...daily,ss_basic_time_hour:'24'},
        {...daily,ss_basic_day:'12'},{...monthly,ss_basic_day:'0'},{...interval,ss_basic_inter_min:'0'},
        {...daily,ss_basic_time_min:'1\n'},{...daily,ss_basic_time_min:'\n1'},
        {...daily,ss_basic_time_hour:3},{...daily,ss_reboot_check:'6'},
        {ss_reboot_check:'0',ss_basic_enable:'1'}]) run(params,{invalid:true});
    for (const ss_basic_custom of ['','3,1','1,2,2','24','1,','1,,2','1 * * * /bin/true','1\n2','1,\n2'])
        run({...custom,ss_basic_custom},{invalid:true});
    run(Object.fromEntries(C.CORE_PREF_FIELDS.map(k=>[k,'1'])),{action});
    const sub={action:'subDefaults',jobs:''};
    const ru={action:'ruleSchedule',jobs:''};
    const rule={ss_basic_rule_update:'1',ss_basic_rule_update_time:'5',ss_basic_gfwlist_update:'1',ss_basic_chnroute_update:'0',ss_basic_chnlist_update:'1'};
    run(rule,ru);run(rule,{...ru,enabled:'0'});
    run({...rule,ss_basic_rule_update_time:'30'},{...ru,invalid:true});
    run({...rule,ss_basic_enable:'1'},{...ru,invalid:true});
    run({ss_basic_rule_update:'0'},{...ru,jobs:'0 2 * * * /bin/sh /koolshare/scripts/ss_rule_update.sh #ssupdate#\n'});
    const scheduled={ss_basic_node_update:'1',ss_basic_node_update_hr:'6',ss_basic_node_update_day:'0',ss_basic_online_ua:'2'};
    run(scheduled,sub);
    run({...scheduled,ss_basic_node_update_day:'7'},sub);
    run(scheduled,{...sub,scenario:'profiles',invalid:true});
    run({...scheduled,ss_basic_node_update_day:'8'},{...sub,invalid:true});
    run({...scheduled,ss_online_links:'secret'},{...sub,invalid:true});
    run({...scheduled,ss_basic_include:'http://a.invalid'},{...sub,invalid:true});
    run({ss_basic_node_update:'0'},{...sub,jobs:'0 5 * * 4 /koolshare/scripts/ss_node_subscribe.sh fancyss 3 #ssnodeupdate#\n'});
    run({ss_basic_mcore:'1'},{action,edition:'lite',invalid:true});
    run({ss_basic_shunt_hot_reload:'1'},{action,unified:'1',invalid:true});
    run({ss_basic_shunt_hot_reload:'0'},{action,unified:'1'});
    run({ss_basic_xray_node_hot_switch:'1'},{action,tools:false,invalid:true});
    for (const params of [{},{ss_basic_tfo:1},{ss_basic_enable:'0'},{ss_basic_noruncheck:'2'}]) run(params,{action,invalid:true});
} finally {
    fs.rmSync(tmp,{recursive:true,force:true});
}
console.log('schedule and performance prepare, apply, readback and restore OK');
