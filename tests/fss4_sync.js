// #292/#293. Linux CI uses real jq, a private DBus fixture and offline feeds.
'use strict';
const assert=require('node:assert/strict'), fs=require('node:fs'), path=require('node:path');
const {spawnSync}=require('node:child_process');
const cwd=path.resolve(__dirname,'..');
const file=fs.readFileSync(path.join(cwd,'fancyss/scripts/ss_fss4_sync.sh'),'utf8');
assert.doesNotMatch(file,/dbus (set|remove|save)|ss_node_subscribe\.sh|--insecure|ssconfig\.sh/);
assert.match(file,/--config -/);assert.match(file,/ux_sync_authorized "\$id"/);
assert.match(file,/fss4_workspace > "\$w\/reply"/);
assert.ok(file.trimEnd().endsWith('}'));
console.log('PASS native profile sync library and workspace dispatch boundary');
if(process.platform==='linux'){
const script=String.raw`set -eu
umask 077
FSS4_BR_SCRIPT_DIR="$PWD/fancyss/scripts"
. "$FSS4_BR_SCRIPT_DIR/ss_fss4_sync.sh"
. "$FSS4_BR_SCRIPT_DIR/ss_fss4_profiles.sh"
. "$FSS4_BR_SCRIPT_DIR/ss_fss4_schedule.sh"
w="$(mktemp -d)"
trap 'rm -rf "$w"' EXIT
root="$w"
txn="$w"
jq=jq
schema=2
edition=full
profile_id=a1
action=profile
method=workspace.preview
tok_hash=fixture
boot_id=boot
digest=request
mkdir "$w/recovery" "$w/tmp" "$w/koolshare" "$w/koolshare/bin"
printf '%s' '1' > "$w/db-ss_basic_enable"
fss4_br_check_dir_path() { mkdir -p "$1"; }
fss4_br_atomic_copy_json() { jq -c . "$2" > "$1"; }
fss4_br_now_epoch() { printf 1800000000; }
rt_sha() { sha256sum|cut -d' ' -f1; }
rt_hash() { printf '%s' "$1" | rt_sha; }
rt_value() { if [ -f "$w/db-$1" ]; then cat "$w/db-$1"; fi; }
fss4_br_dbus_key_exists() { [ -f "$w/db-$1" ]; }
ux_stage() { printf '%s=%s\n' "$1" "$2" >> "$w/changes"; }
dbus() { [ "$1 $2" = 'list fss_node_' ] && cat "$w/rows"; }
cru() { [ "$1" = l ] && cat "$w/jobs"; }
deny() { if "$@"; then echo "unexpected acceptance $1"; exit 1; fi; }
cat > "$w/profile-old" <<'EOF'
{"id":"a1","version":1,"enabled":true,"url":"https://fixture.invalid/private-token","download":{"policy":"direct"},"schedule":{"native":true,"enabled":true,"type":"4","week":"7","day":"7","minute":"5","hour":"3","interval_unit":"1","interval_value":"1","custom_hours":""}}
EOF
ux_sync_job a1 "$w/profile-old" "$w/jobs"
grep -q '^[*]/1 [*] [*] [*] [*] sleep 0; .*ux_sync_due a1$' "$w/jobs"
for step in $(seq 1 30); do
    jq --arg n "$step" '.schedule.interval_unit="3"|.schedule.interval_value=$n' "$w/profile-old" > "$w/by-day"
    ux_sync_job a1 "$w/by-day" "$w/days"
    expected="$(seq -s, 1 "$step" 31)"
    if [ "$step" = 1 ]; then expected='*'; fi
    [ "$(cut -d' ' -f1-5 "$w/days")" = "5 3 $expected * *" ] || exit 1
done
for mutation in '.schedule.hour="2;bad"' '.schedule.minute="60"' '.schedule.week="8"' '.schedule.type="5"' '.schedule.interval_value="0"' '.schedule.native=false' '.id="b2"'; do
    jq "$mutation" "$w/profile-old" > "$w/mutated"
    deny ux_sync_job a1 "$w/mutated" "$w/bad"
done
sed -i 's/$/ #ssnodeprof_a1#/' "$w/jobs"
ux_profile_cron_read "$w/profile-cron"
h="$(rt_hash fixture)"
deny ux_sync_authorized a1 "$h"
sess_op=fixture
printf '{"hash":"%s","requestId":"UX_fixture"}' "$h" > "$w/recovery/profile-a1-$h.ticket"
deny ux_sync_authorized a1 "$h"
receipt="$w/recovery/ux-$(rt_hash UX_fixture).receipt"
printf '{"requestId":"UX_fixture","action":"profile","profileId":"a1","owner":"fixture","schema":2,"state":"restored"}' > "$receipt"
deny ux_sync_authorized a1 "$h"
sed -i 's/restored/saved/' "$receipt"
cp "$w/profile-old" "$w/every-minute"
(
    jq '.schedule.interval_unit="3"|.schedule.interval_value="2"' "$w/profile-old" > "$w/by-day"
    cp "$w/by-day" "$w/profile-old"
    ux_sync_job a1 "$w/profile-old" "$w/jobs"
    sed -i 's/$/ #ssnodeprof_a1#/' "$w/jobs"
    ux_profile_cron_read "$w/profile-cron"
    date() { printf '05 03 %s 2 1700000000\n' "$today"; }
    today=02
    deny ux_sync_authorized a1 "$h"
    today=03
    ux_sync_authorized a1 "$h"
)
rm -f "$w/recovery/profile-a1.minute"
cp "$w/every-minute" "$w/profile-old"
ux_sync_job a1 "$w/profile-old" "$w/jobs"
sed -i 's/$/ #ssnodeprof_a1#/' "$w/jobs"
ux_profile_cron_read "$w/profile-cron"
ux_sync_authorized a1 "$h"
deny ux_sync_authorized a1 "$h"
deny ux_sync_authorized b2 "$h"
printf '0 3 * * * true #ssnodeprof_a1#\n' >> "$w/jobs"
deny ux_profile_cron_read "$w/live"
REMOTE_ADDR=127.0.0.1 deny ux_sync_due a1
deny ux_sync_due 'a1;bad'
deny ux_sync_tick a1
cat > "$w/koolshare/bin/curl-fancyss" <<'EOF'
#!/bin/sh
case "$*" in *private-token*) exit 2 ;; esac
grep -q 'private-token' || exit 1
while [ "$1" != --output ]; do shift; done
echo 'feed' > "$2"
echo fetch >> "$FIXTURE/downloads"
printf 200
EOF
cat > "$w/koolshare/bin/sub-tool" <<'EOF'
#!/bin/sh
while [ "$1" != --output ]; do shift; done
cp "$FIXTURE/nodes" "$2"
EOF
chmod +x "$w/koolshare/bin/"*
export FIXTURE="$w"
cat > "$w/good" <<'EOF'
{"name":"A","type":"0","mode":"2","server":"example.invalid","port":"443","password":"YWJj","method":"aes-256-gcm","_profile_id":"a1","_source_scope":"profile_a1","_identity_primary":"aabbccdd","_identity_secondary":"01234567","_identity":"aabbccdd_01234567"}
EOF
: > "$w/rows"
: > "$w/changes"
printf '%s\n' '{"rows":[],"order":[],"next":1}' > "$w/inventory"
for edition in lite full; do
    jq '.type="1"' "$w/good" > "$w/parsed"
    ux_sync_candidates a1 1800000000
    for p in '443' '20000-30000' '1,443,20000-30000,65535'; do
        jq --arg p "$p" '.type="8"|.hy2_server=.server|.hy2_port=$p|del(.server,.port)' "$w/good" > "$w/parsed"
        ux_sync_candidates a1 1800000000
        jq -e --arg p "$p" '.writes[0].doc.hy2_port==$p' "$w/candidates" >/dev/null
    done
    for p in '0' '65536' '200-30' '80-' '80,22,' '443,,53' '5-6-7' '88/3'; do
        jq --arg p "$p" '.type="8"|.hy2_server=.server|.hy2_port=$p' "$w/good" > "$w/parsed"
        deny ux_sync_candidates a1 1800000000
    done
    jq '.type="9"|.anytls_server=.server|.anytls_port="443"' "$w/good" > "$w/parsed"
    if [ "$edition" = lite ]; then deny ux_sync_candidates a1 1800000000; else ux_sync_candidates a1 1800000000; fi
done
echo 'PASS calendar days, SSR and HY2 port ranges on Lite and Full'
: > "$w/nodes"
deny ux_profile_sync a1
jq '._profile_id="b2"' "$w/good" > "$w/nodes"
deny ux_profile_sync a1
cat "$w/good" "$w/good" > "$w/nodes"
deny ux_profile_sync a1
[ ! -s "$w/changes" ] && [ ! -f "$w/db-fss_node_order" ] || exit 1
cp "$w/good" "$w/nodes"
ux_profile_sync a1
jq -e '.=={added:1,updated:0,removed:0,kept:0}' "$w/sync-summary" >/dev/null
cp "$w/changes" "$w/previewed"
: > "$w/changes"
: > "$w/nodes"
method=workspace.confirm
digest=other
deny ux_profile_sync a1
digest=request
ux_profile_sync a1
cmp "$w/previewed" "$w/changes"
deny ux_profile_sync a1
[ "$(wc -l < "$w/downloads")" = 4 ]
grep '^fss_node_1=' "$w/changes" > "$w/rows"
cut -d= -f2- "$w/rows" > "$w/db-fss_node_1"
jq -Re '@base64d|fromjson|.password=="abc" and ._source=="subscribe" and ._id=="1"' "$w/db-fss_node_1" >/dev/null
printf 1 > "$w/db-fss_node_order"
printf 2 > "$w/db-fss_node_next_id"
method=workspace.preview
: > "$w/changes"
cp "$w/good" "$w/nodes"
ux_profile_sync a1
jq -e '.kept==1 and .added==0 and .updated==0' "$w/sync-summary" >/dev/null
jq '._identity_secondary="01234568" | ._identity="aabbccdd_01234568" | .port="8443"' "$w/good" > "$w/nodes"
printf 1 > "$w/db-fss_node_current"
: > "$w/changes"
deny ux_profile_sync a1
[ ! -s "$w/changes" ]
: > "$w/db-fss_node_current"
ux_profile_sync a1
jq -e '.updated==1 and .removed==0' "$w/sync-summary" >/dev/null
echo 'PASS per-profile planned synchronization, clock guard, identity, failures, references and single-use binding'
`;
const r=spawnSync('/bin/sh',['-s'],{cwd,input:script,encoding:'utf8'});
assert.equal(r.status,0,r.stderr||r.stdout||'profile sync failed');
process.stdout.write(r.stdout);
// Also cross the actual workspace and bridge. The isolated DBus client
// reads credentials from its environment, like the firmware's save method.
(async function syncOverWs() {
    const {fixture,singleService}=require('./fss4_retarget');
    const x=fixture('profile-sync'), dir=x.env.dir;
    const hash=s=>require('node:crypto').createHash('sha256').update(s).digest('hex');
    for (const p of ['/var/lock','/tmp']) fs.mkdirSync(dir+p,{recursive:true});
    const dbus=dir+'/bin/dbus';
    fs.writeFileSync(dbus,fs.readFileSync(dbus,'utf8').replace("if (args[0] === 'get')",[
        "if (args[0] === 'save') {",
        "    st[args[1]]=process.env[args[1]];",
        "    fs.writeFileSync("+JSON.stringify(dir+'/dbus.json')+",JSON.stringify(st));",
        "} else if (args[0] === 'get')"
    ].join('\n')));
    x.put('/bin/cru','#!/bin/sh\n[ "$1" = l ]\n');
    x.put('/koolshare/bin/curl-fancyss',[
        '#!/bin/sh', 'set -eu', 'grep -q private-token',
        'if [ -f "$FIXTURE/proxied" ]; then case "$*" in *"--proxy socks5h://127.0.0.1:23456"*) ;; *) exit 1;; esac; fi',
        'while [ "$#" -gt 1 ] && [ "$1" != --output ]; do shift; done',
        'cp "$FIXTURE/feed" "$2"', 'echo fetch >> "$FIXTURE/downloads"', 'printf 200',''
    ].join('\n'));
    const arch={x64:'x86_64',arm64:'aarch64'}[process.arch];
    const tool=process.env.FSS_TEST_SUB_TOOL || path.join(cwd,'binaries/sub-tool/sub-tool-v0.1.27-linux-'+arch);
    fs.copyFileSync(tool,dir+'/koolshare/bin/sub-tool');
    fs.chmodSync(dir+'/koolshare/bin/sub-tool',0o700);
    x.env.env.FIXTURE=dir;
    const uri='vless://11111111-1111-4111-8111-111111111111@example.invalid:443?type=xhttp&security=tls&host=cdn.invalid&path=%2Ftest&sni=tls.invalid&mode=stream-one&alpn=h3#Lab';
    x.put('/feed',Buffer.from(uri+'\n').toString('base64'));
    const doc={id:'a1',version:1,enabled:true,url:'https://fixture.invalid/private-token',
        download:{policy:'direct'},schedule:{enabled:false}};
    const blob=Buffer.from(JSON.stringify(doc)).toString('base64');
    const before={...x.env.readDbus(),ss_subprof_ids:'a1',ss_subprof_a1:blob};
    x.env.writeDbus(before);
    const data={action:'profile',requestId:'UX_fixture_sync_0001',schema:2,base:hash('a1\n'+blob+'\n\n'),
        params:{id:'a1',op:'sync',before:hash(blob),stateBefore:'',fields:{}}};
    try {
        const plan=await x.client.nativeAction('preview',data);
        assert.deepEqual(plan.summary,{added:1,updated:0,removed:0,kept:0},JSON.stringify(plan));
        assert.deepEqual(x.env.readDbus(),before);
        const result=await x.client.nativeAction('confirm',data);
        assert.equal(result.state,'saved',JSON.stringify(result));
        const db=x.env.readDbus();
        assert.equal(db.fss_node_order,'1,2,3,4');
        const row=JSON.parse(Buffer.from(db.fss_node_4,'base64'));
        assert.equal(row.xray_xhttp_mode,'stream-one');
        assert.equal(row.xray_network_security_alpn_h3,'1');
        assert.equal(row._profile_id,'a1');
        assert.equal(row._source_scope,'profile_a1');
        assert.equal(db.fss_node_current,before.fss_node_current);
        assert.equal(result.nodeHash,hash(Object.keys(db).filter(k=>/^fss_node_([1-9][0-9]*|order|next_id|catalog_ts|config_ts)$/.test(k))
            .sort().map(k=>k+'='+db[k]+'\n').join('')));
        const q=await x.client.nativeAction('query',{requestId:data.requestId});
        assert.equal(q.nodeHash,result.nodeHash);
        assert.equal(fs.readFileSync(dir+'/downloads','utf8'),'fetch\n');
        assert.ok(!fs.existsSync(dir+'/restarts'));
        singleService(x,'plain');
        x.put('/proxied','');
        for (const policy of ['auto','inherit','proxy']) {
            const v=Buffer.from(JSON.stringify({...doc,download:{policy}})).toString('base64');
            const start={...x.env.readDbus(),ss_subprof_a1:v,ss_basic_online_links_proxy:'1'};
            delete start.ss_subprof_a1_state;
            x.env.writeDbus(start);
            const req={...data,requestId:'UX_sync_'+policy+'_0002',base:hash('a1\n'+v+'\n\n'),
                params:{...data.params,before:hash(v)}};
            const ready=await x.client.nativeAction('preview',req);
            assert.equal(ready.state,'ready',policy+' '+JSON.stringify(ready));
            assert.deepEqual(x.env.readDbus(),start);
        }
        assert.equal(fs.readFileSync(dir+'/downloads','utf8'),'fetch\n'.repeat(4));
        console.log('PASS single-node proxy, auto and inherited subscription preview');
        console.log('PASS workspace sync WS with bundled sub-tool, stream-one/H3, single download and receipt lookup');
    } finally {x.client.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
}
