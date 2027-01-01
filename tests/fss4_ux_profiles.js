// #292. Mounted profile editor + synthetic private DBus in Linux CI.
'use strict';
const assert=require('node:assert/strict'), fs=require('node:fs'), vm=require('node:vm');
const {createHash}=require('node:crypto'), {spawnSync}=require('node:child_process');
const {createMiniWindow}=require('./fss4_dom_harness'), UX=require('../fancyss/res/fss4-ux');
for(const part of ['fields','nodes']) {
    const filename=require.resolve('../fancyss/res/fss4-ux-'+part);
    vm.runInNewContext(fs.readFileSync(filename,'utf8'),{window:{Fss4UX:UX}},{filename});
}
const b64=doc=>Buffer.from(JSON.stringify(doc)).toString('base64');
const sha=value=>createHash('sha256').update(value).digest('hex');
const first={version:1,id:'a1',name:'First',url:'https://src.invalid/private-token?auth=secret-value',
    enabled:true,schedule:{enabled:false},ua:{mode:'custom',custom:'hidden-UA'},filter:{include:'Tokyo',exclude:'slow'}};
const second={...first,id:'b2',name:'Second',url:'https://another.invalid/different-token'};
function open(extra={}) {
    const {doc,win}=createMiniWindow({hash:'#subscriptions'});
    const saved={ss_subprof_ids:'a1,b2',ss_subprof_a1:b64(first),ss_subprof_a1_state:b64({version:1,id:'a1',last_ok_ts:1}),
        ss_subprof_b2:b64(second),...extra};
    const calls=[],gets=[],storage=[];
    Object.assign(win,{db_ss:{ss_basic_online_links_proxy:'1'},db_fss:{fss_data_schema:'2',fss_node_order:'8',
        fss_node_8:b64({_schema:2,_id:'8',_identity:'unique',_profile_id:'a1',_source:'subscribe',type:'0',
            name:'Existing',server:'host.invalid',port:'443',method:'aes-256-gcm',password:'fixture'})},
        Fss4Nav:require('../fancyss/res/fss4-nav'),Fss4Nodes:require('../fancyss/res/fss4-nodes'),
        Fss4Imports:require('../fancyss/res/fss4-imports'),Fss4Dualstack:require('../fancyss/res/fss4-dualstack'),
        Fss4Subscribe:require('../fancyss/res/fss4-subscribe'),PKG_TYPE:'full',
        localStorage:{getItem(){},setItem(k,v){storage.push([k,v]);}},requestAnimationFrame(fn){fn();},
        crypto:{getRandomValues(array){array.fill(0xab);}},
        jQuery:{ajax(req){assert.equal(req.type,'GET');assert.equal(req.url,'/_api/ss_subprof_');gets.push(req);}}});
    doc.contains=n=>doc.body.contains(n);
    const root=doc.createElement('div');doc.body.appendChild(root);
    const u=UX.create(win,root);
    u.state.nativeAction=spec=>calls.push(spec);
    u.state.profileTransportSecure=()=>true;
    u.render();
    gets[0].success({result:[saved]});
    function controls(label){return Array.from(doc.querySelectorAll('button')).filter(b=>b.textContent===label);}
    function click(label,index=0){
        const b=controls(label)[index];assert.ok(b&&!b.disabled,label+' missing '+doc.body.textContent.slice(-260));b.click();
    }
    function field(k){return doc.getElementById('ux-submgr_profile_'+k);}
    function set(k,v,type='input'){
        const input=field(k);assert.ok(input,k);
        if (typeof v==='boolean')input.checked=v;
        else input.value=v;
        input._listeners.find(l=>l.type===type).fn({target:input});
    }
    function check(){
        assert.doesNotMatch(doc.body.textContent+win.location.hash+JSON.stringify([u.items(),storage])+
            calls.map(c=>c.details.textContent).join(''),/hidden-UA|private-token|secret-value|different-token|fresh-secret/);
        assert.equal(u.items().length,0);
    }
    return {win,u,saved,gets,calls,controls,click,field,set,check,doc};
}
{
    const {click,field,set,calls,u,doc}=open();
    u.state.profileTransportSecure=()=>false;
    u.state.openImportHub('sub');
    assert.match(doc.body.textContent,/需要先建立安全连接/);
    assert.ok(field('url').disabled && !field('name').disabled);
    assert.ok(doc.querySelector('button').textContent.length>=0);
    const hubSave=Array.from(doc.querySelectorAll('button')).find(b=>b.textContent==='保存');
    hubSave.click();
    assert.equal(calls.length,0);
    assert.match(doc.body.textContent,/保存订阅需要先建立安全连接/);
    click('取消');
    u.state.openImportHub('sub');
    assert.ok(field('url').disabled);
    click('取消');
    click('编辑');
    assert.ok(field('url').disabled && field('ua_custom').disabled);
    set('name','Renamed');click('保存');
    assert.equal(calls.length,1);
    assert.equal(calls[0].confirm,false);
    assert.deepEqual(Object.keys(calls[0].params.fields),['name']);
}
{
    const {click,field,set,calls,saved,check,gets}=open();
    click('编辑');
    for(const k of ['url','ua_custom']){
        assert.equal(field(k).value,'');
        assert.equal(field(k).getAttribute('type'),'password');
    }
    set('name','Updated');set('enabled',false,'change');set('include','Osaka');
    click('保存');
    assert.equal(calls[0].confirm,false);
    assert.equal(calls.length,1);
    const spec=calls[0];assert.equal(spec.action,'profile');
    assert.equal(spec.profileKv,saved);
    assert.deepEqual(JSON.parse(JSON.stringify(spec.params)),{id:'a1',op:'edit',before:sha(saved.ss_subprof_a1),
        stateBefore:sha(saved.ss_subprof_a1_state),fields:{name:'Updated',enabled:false,include:'Osaka'}});
    assert.equal(gets.length,1);spec.onSuccess();assert.equal(gets.length,2);
    assert.equal(saved.ss_subprof_a1,b64(first));
    check();
}
{
    const {click,field,set,calls,check,doc,u}=open();
    u.state.openImportHub('sub');
    set('name','Three');
    set('url','javascript:bad');click('保存');assert.equal(calls.length,0);
    assert.match(doc.body.textContent,/有效的 HTTP/);
    assert.equal(field('download_policy').value,'proxy');
    set('url','https://three.invalid/fresh-secret?a=1&b=2');
    set('ua_mode','custom','change');click('保存');assert.equal(calls.length,0);
    set('ua_custom','Agent/2.0');set('hy2_up','-1');click('保存');assert.equal(calls.length,0);
    set('hy2_up','16');click('保存');assert.equal(calls.length,1);
    assert.equal(calls[0].confirm,false);
    const p=calls[0].params;
    assert.equal(p.id,'abababababab');assert.equal(p.before,'');assert.equal(p.stateBefore,'');assert.equal(p.op,'add');
    assert.equal(p.fields.download_policy,'proxy');assert.equal(p.fields.ua_custom,'Agent/2.0');
    assert.ok(!Object.keys(p.fields).some(k=>/schedule/.test(k)));
    check();
}
{
    const {click,calls,win,check,controls,doc}=open();
    const old=JSON.stringify(win.db_fss);
    assert.equal(controls('删除').length,1);
    assert.match(doc.body.textContent,/个节点正在使用，暂不可删除/);
    click('删除');
    const spec=calls[0];
    assert.equal(spec.params.id,'b2');assert.equal(spec.params.op,'remove');assert.equal(spec.confirm,true);assert.equal(spec.label,'确认删除');
    assert.deepEqual(Object.keys(spec.params.fields),[]);
    assert.match(spec.details.textContent,/关联节点无/);
    assert.equal(JSON.stringify(win.db_fss),old);check();
}
{
    const {win,u,controls}=open();
    win.db_fss.fss_node_8=b64({_schema:2,_id:'8',_identity:'unique',_source_scope:'profile_b2',_source:'subscribe',type:'0'});
    u.render();
    assert.equal(controls('删除').length,1);
    win.db_fss.fss_data_schema='1';u.render();
    assert.equal(controls('删除').length,0);
}
for(const other of [{url:''},{schedule:{enabled:true}},{schedule:{}},{version:2}]) {
    const {controls,click,calls}=open({ss_subprof_a1:b64({...first,...other})});
    assert.equal(controls('编辑').length,1);assert.equal(controls('删除').length,1);
    click('删除');assert.equal(calls[0].params.id,'b2');
}
{
    const {controls}=open({ss_subprof_a1:b64({...first,id:'b2'})});
    for (const label of ['编辑','删除','立即同步']) assert.equal(controls(label).length,0);
}
{
    const {click,set,saved,calls,doc}=open();
    click('编辑');set('name','Edited');
    saved.ss_subprof_a1=b64({...first,url:'https://changed.invalid/private-token'});
    click('保存');assert.equal(calls.length,0);assert.match(doc.body.textContent,/档案已变化/);
}
{
    const {click,calls,check,doc,saved}=open();
    assert.equal(doc.querySelector('a.ux-compat'),null);
    click('立即同步');
    assert.equal(calls[0].confirm,true);
    assert.equal(calls[0].label,'确认同步');
    const spec=calls[0];
    assert.equal(spec.params.op,'sync');assert.equal(spec.params.id,'a1');
    assert.equal(spec.params.before,sha(saved.ss_subprof_a1));
    assert.deepEqual(Object.keys(spec.params.fields),[]);
    assert.equal(spec.previewDetails({}),null);
    assert.equal(spec.previewDetails({summary:{added:0,updated:1,removed:1,kept:0}}),null);
    assert.match(spec.previewDetails({summary:{added:2,updated:1,removed:0,kept:3}}).textContent,/新增2 个.*更新1 个.*保留3 个/);
    check();
}
{
    const {click,calls,set,check}=open();
    click('编辑');
    set('schedule_enabled',true,'change');set('schedule_type','5','change');
    set('schedule_custom_hours','2,24');click('保存');assert.equal(calls.length,0);
    set('schedule_custom_hours','2,8');click('保存');
    assert.equal(calls[0].params.fields.schedule.custom_hours,'2,8');
    assert.equal(calls[0].params.fields.schedule.enabled,true);
    check();
}
{
    const {click,calls,set}=open({ss_subprof_a1:b64({...first,schedule:{enabled:true,type:'1',native:true}})});
    click('编辑');set('schedule_enabled',false,'change');click('保存');
    assert.deepEqual(JSON.parse(JSON.stringify(calls[0].params.fields)),{schedule:{enabled:false}});
}
console.log('PASS #292/#293 native profile preview, hidden credentials, stale reads and schedule guards');
if(process.platform==='linux'){
    const script=String.raw`set -eu
umask 077
. ./fancyss/scripts/ss_fss4_profiles.sh
w="$(mktemp -d)"
trap 'rm -rf "$w"' EXIT
root="$w"
mkdir -p "$root/var/lock"
jq=jq
schema=2
method=workspace.preview
input="$w/input"
FSS4_BR_FLOCK=flock
fss4_br_resolve_safe_path() { printf '%s' "$1"; }
fss4_path_has_symlink() { return 1; }
fss4_br_legacy_busy() { return 1; }
rt_value() { if [ -f "$w/db-$1" ]; then cat "$w/db-$1"; fi; }
rt_hash() { printf '%s' "$1" | sha256sum | awk '{print $1}'; }
rt_valid_json() { jq -es 'length==1' "$1" >/dev/null; }
fss4_br_dbus_key_exists() { [ -f "$w/db-$1" ]; }
cru() { [ "$1" = l ] && cat "$w/jobs"; }
dbus() {
    [ "$1" = list ] || return 1
    for f in "$w"/db-"$2"*; do
        [ -f "$f" ] || continue
        printf '%s=%s\n' "$(basename "$f"|cut -c4-)" "$(cat "$f")"
    done
}
ux_stage() {
    case "$1" in ss_subprof_ids|ss_subprof_123456789abc|ss_subprof_123456789abc_state) ;; *) exit 1 ;; esac
    if [ "$(rt_value "$1")" != "$2" ]; then printf '%s' "$2" > "$w/change-$1"; fi
}
reject() {
    rm -f "$w"/change-*
    if ux_profile_prepare; then echo "accepted invalid case $1"; exit 1; fi
    [ ! -f "$w/change-ss_subprof_123456789abc" ]
}
: > "$w/jobs"
printf a1 > "$w/db-ss_subprof_ids"
jq -nr '{name:"First",id:"a1",version:1,url:"https://other.invalid/p",enabled:true,schedule:{enabled:false}}|tojson|@base64' > "$w/db-ss_subprof_a1"
cat > "$w/add" <<'EOF'
{"params":{"op":"add","id":"123456789abc","before":"","stateBefore":"","fields":{"name":"Fixture","enabled":true,"url":"https://fixture.invalid/path?a=b&c=1","download_policy":"proxy","include":"Tokyo"}}}
EOF
cp "$w/add" "$input"
ux_profile_prepare
[ ! -e "$root/var/lock/node_subscribe.lock" ]
[ "$(cat "$w/change-ss_subprof_ids")" = a1,123456789abc ]
jq -Re '@base64d|fromjson|.id=="123456789abc" and .schedule.enabled==false and .filter.include=="Tokyo" and .download.policy=="proxy"' "$w/change-ss_subprof_123456789abc" >/dev/null
method=workspace.confirm
ux_profile_prepare
method=workspace.preview
for k in ss_subprof_ids ss_subprof_123456789abc ss_subprof_123456789abc_state; do cp "$w/change-$k" "$w/db-$k"; done
reject duplicate_id
jq --arg h "$(rt_hash "$(rt_value ss_subprof_123456789abc)")" --arg state "$(rt_hash "$(rt_value ss_subprof_123456789abc_state)")" \
    '.params|={op:"edit",id:.id,before:$h,stateBefore:$state,fields:{name:"Renamed",enabled:false}}' "$w/add" > "$w/edit"
cp "$w/edit" "$input"
ux_profile_prepare
jq -Re '@base64d|fromjson|.name=="Renamed" and .enabled==false and .url=="https://fixture.invalid/path?a=b&c=1" and .filter.include=="Tokyo"' "$w/change-ss_subprof_123456789abc" >/dev/null
[ ! -e "$w/change-ss_subprof_ids" ]
for mutation in '.params.fields.url="https://other.invalid/p"' '.params.fields.schedule_enabled="1"' '.params.fields.url="http://x.invalid/abc\nbad"' '.params.fields.url="javascript:bad"'; do
    jq "$mutation" "$w/edit" > "$input"
    reject invalid_patch
done
jq '.params.op="remove"|.params.fields={}' "$w/edit" > "$input"
printf '#ssnodeprof_123456789abc#\n' > "$w/jobs"
reject active_job
: > "$w/jobs"
schema=1
reject legacy_unknown_owner
schema=2
printf 1 > "$w/db-fss_node_order"
reject missing_inventory
for record in '{"_profile_id":"123456789abc"}' '{"_source_scope":"profile_123456789abc"}' '{"_source":"subscribe"}'; do
    printf '%s' "$record" | jq -r '.+{_id:"1",_schema:2}|tojson|@base64' > "$w/db-fss_node_1"
    reject bound_or_unresolved
done
jq -nr '{_schema:2,_id:"1",_source:"subscribe",_profile_id:"a1"}|tojson|@base64' > "$w/db-fss_node_1"
printf 123456789abc > "$w/db-ss_subprof_ids"
mv "$w/db-ss_subprof_a1" "$w/other"
reject final_with_remaining_subscriptions
mv "$w/other" "$w/db-ss_subprof_a1"
printf a1,123456789abc > "$w/db-ss_subprof_ids"
ux_profile_prepare
[ "$(cat "$w/change-ss_subprof_ids")" = a1 ]
[ -f "$w/change-ss_subprof_123456789abc" ] && [ ! -s "$w/change-ss_subprof_123456789abc" ]
[ -f "$w/change-ss_subprof_123456789abc_state" ] && [ ! -s "$w/change-ss_subprof_123456789abc_state" ]
printf stale > "$w/db-ss_subprof_123456789abc_state"
reject stale_state
echo "PASS profile preparation under simulated DBus, field preservation, schedule and duplicate guards"
`;
    const r=spawnSync('/bin/sh',['-s'],{cwd:require('node:path').resolve(__dirname,'..'),input:script,encoding:'utf8'});
    assert.equal(r.status,0,r.stderr||r.stdout||'profile shell failed');
    process.stdout.write(r.stdout);
}
