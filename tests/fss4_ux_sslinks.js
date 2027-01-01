// #293 — local fixtures only. Every HTTP operation is a stub, no network.
'use strict';
const assert=require('node:assert/strict'), fs=require('node:fs'), vm=require('node:vm');
const {createHash}=require('node:crypto'), {spawnSync}=require('node:child_process');
const {createMiniWindow}=require('./fss4_dom_harness'), UX=require('../fancyss/res/fss4-ux');
for(const part of ['fields','nodes']) {
    const filename=require.resolve('../fancyss/res/fss4-ux-'+part);
    vm.runInNewContext(fs.readFileSync(filename,'utf8'),{window:{Fss4UX:UX}},{filename});
}
const email='alice@example.invalid',password='SYNTHETIC_PASSWORD',token='SYNTHETIC_TOKEN';
const url='https://ss.mba/api/v1/client/subscribe?token=SYNTHETIC_SUBSCRIPTION';
const sha=s=>createHash('sha256').update(s).digest('hex');
const account=sha(email),binding=sha(account+'\n'+url);
const flush=()=>new Promise(resolve=>setImmediate(resolve));
function open({secure=true,channel=false,profiles={},fail='',override={},defer}={}) {
    const {doc,win,scheduler}=createMiniWindow({hash:'#nodes'});
    const requests=[],writes=[],history=[],reads=[];
    if(secure) Object.assign(win.location,{protocol:'https:',origin:'https://router.test'});
    Object.assign(win,{db_ss:{},db_fss:{fss_data_schema:'2'},PKG_TYPE:'full',
        Fss4Nav:require('../fancyss/res/fss4-nav'),Fss4Nodes:require('../fancyss/res/fss4-nodes'),
        Fss4Imports:require('../fancyss/res/fss4-imports'),Fss4Dualstack:require('../fancyss/res/fss4-dualstack'),
        Fss4Subscribe:require('../fancyss/res/fss4-subscribe'),requestAnimationFrame(fn){fn();},
        localStorage:{getItem(){},setItem(k,v){history.push([k,v]);}},isSecureContext:secure,AbortController,
        crypto:{getRandomValues(bytes){bytes.fill(7);}},
        jQuery:{ajax(req){assert.equal(req.url,'/_api/ss_subprof_');reads.push(req);req.success({result:[profiles]});}},
        fetch_sslinks_login_result(){throw Error('must not read a legacy session');},
        async fetch(endpoint,options) {
            const post=endpoint==='https://ss.mba/api/v1/passport/auth/login';
            requests.push({endpoint,options});
            if(defer&&post)await defer;
            if(fail==='cors') throw Error('SYNTHETIC_TOKEN');
            const data=post?{auth_data:fail==='header'?'bad\nheader':token}:
                {email,subscribe_url:url,expired_at:0,...override};
            return {url:fail==='wrong-host'?'https://other.invalid':endpoint,status:200,ok:true,
                redirected:fail==='redirect',headers:{get(k){return k==='content-type'?'application/json':null;}},
                json:async()=>({data})};
        }});
    doc.contains=n=>doc.body.contains(n);
    const root=doc.createElement('div');doc.body.appendChild(root);
    const u=UX.create(win,root);
    u.state.nativeAction=spec=>writes.push(spec);
    u.state.profileTransportSecure=()=>channel;
    u.render();
    u.state.openImportHub('sslinks');
    function control(label){return Array.from(doc.querySelectorAll('button')).find(b=>b.textContent===label);}
    function click(label){const c=control(label);assert.ok(c&&!c.disabled,label+' missing: '+doc.body.textContent.slice(-160));c.click();}
    function input(k){return doc.getElementById('ux-sslinks_login_'+k);}
    function enter(){
        input('email').value=email;input('password').value=password;
        assert.equal(input('password').getAttribute('type'),'password');
        click('登录 ssLinks');
        assert.doesNotMatch(doc.body.textContent, new RegExp(password));
    }
    async function login(){enter();click('确认登录');await flush();}
    function secrets(){
        assert.doesNotMatch(doc.body.textContent+win.location.hash+JSON.stringify([history,u.items()])+
            writes.map(s=>s.details.textContent).join(''),/SYNTHETIC_|alice@|auth_data|sslinks_login_result/);
    }
    return {u,doc,scheduler,requests,writes,reads,control,click,input,enter,login,secrets};
}
async function suite(){
    {
        const {control,requests}=open({secure:false});
        assert.ok(!control('登录 ssLinks'));assert.equal(requests.length,0);
    }
    {
        const {enter,click,requests,secrets}=open();
        enter();secrets();click('取消');await flush();assert.equal(requests.length,0);
    }
    for(const options of [{fail:'cors'},{fail:'redirect'},{fail:'wrong-host'},{fail:'header'},
        {override:{email:'other@example.invalid'}},{override:{expired_at:1}},{override:{subscribe_url:'https://other.invalid/?token=spoof'}}]){
        const {login,secrets,requests,control,writes,reads}=open(options);
        await login();secrets();assert.ok(control('登录 ssLinks'));assert.equal(writes.length+reads.length,0);
        if(options.fail)assert.equal(requests.length,1);
    }
    for (const action of ['cancel','timeout','navigate']) {
        let release;
        const defer=new Promise(r=>{release=r;});
        const {click,enter,u,requests,writes,scheduler,secrets}=open({defer});
        enter();click('确认登录');await flush();
        assert.equal(requests.length,1);
        if(action==='cancel')click('取消登录');
        if(action==='timeout')scheduler.advance(30001);
        if(action==='navigate')u.go('speed');
        assert.ok(requests[0].options.signal.aborted);
        release();await flush();assert.equal(requests.length,1);assert.equal(writes.length,0);secrets();
    }
    {
        const {login,requests,writes,secrets,control,click,doc}=open();
        await login();secrets();
        assert.deepEqual(requests.map(r=>r.endpoint),['https://ss.mba/api/v1/passport/auth/login','https://ss.mba/api/v1/user/getSubscribe']);
        for(const r of requests){
            assert.equal(r.options.redirect,'error');assert.equal(r.options.mode,'cors');
            assert.equal(r.options.credentials,'omit');assert.equal(r.options.cache,'no-store');
            assert.equal(r.options.referrerPolicy,'no-referrer');
        }
        assert.deepEqual(JSON.parse(requests[0].options.body),{email,password});
        assert.equal(requests[1].options.headers.Authorization,token);
        assert.ok(!requests[1].options.body);assert.equal(writes.length,0);
        click('保存为订阅档案');assert.equal(writes.length,0);assert.match(doc.body.textContent,/需要先建立安全连接/);
        click('切换账号');click('取消');assert.ok(control('退出本次登录'));
        click('切换账号');click('继续切换');assert.ok(control('登录 ssLinks'));secrets();
    }
    {
        const {login,writes,secrets,click,scheduler,control}=open({channel:true});
        await login();assert.equal(writes.length,0);
        click('保存为订阅档案');
        assert.equal(writes.length,1);const spec=writes[0];
        assert.equal(spec.action,'profile');assert.equal(spec.params.op,'add');assert.equal(spec.confirm,false);
        assert.equal(spec.params.fields.enabled,false);assert.equal(spec.params.fields.url,url);
        assert.equal(spec.params.sslinks.account,account);assert.equal(spec.params.sslinks.binding,binding);
        assert.doesNotMatch(JSON.stringify(spec.params),/SYNTHETIC_TOKEN|SYNTHETIC_PASSWORD|alice@/);
        secrets();scheduler.advance(301000);assert.ok(control('登录 ssLinks'));
    }
    for(const same of [true,false]){
        const profile={id:'a1',name:'ssLinks',url,sslinks:{account:same?account:'other',binding}};
        const {login,writes,control,click,secrets}=open({channel:true,profiles:{ss_subprof_ids:'a1',
            ss_subprof_a1:Buffer.from(JSON.stringify(profile)).toString('base64')}});
        await login();click('保存为订阅档案');assert.equal(writes.length,0);
        assert.equal(!!control('查看订阅档案'),same);click('退出本次登录');secrets();
    }
    console.log('PASS #293 HTTPS approval, abort/timeout, login isolation, expiry, account matching and secure profile gate');
}
suite().catch(e=>{console.error(e);process.exitCode=1;});
if(process.platform==='linux'){
    const script=String.raw`set -eu
umask 077
. ./fancyss/scripts/ss_fss4_sslinks.sh
w="$(mktemp -d)"
trap 'rm -rf "$w"' EXIT
input="$w/input"
jq=jq
rt_sha() { sha256sum | awk '{print $1}'; }
fss4_br_now_epoch() { echo 1000; }
printf '[]' > "$w/profile-index"
printf '{"enabled":false,"schedule":{"enabled":false}}' > "$w/profile-next"
account="$(printf fixture | rt_sha)"
binding="$(printf '%s\nhttps://ss.mba/api/v1/client/subscribe?token=SYNTHETIC_SUBSCRIPTION' "$account" | rt_sha)"
jq -n --arg account "$account" --arg binding "$binding" '{params:{op:"add",
    fields:{name:"ssLinks",enabled:false,ua_mode:"custom",ua_custom:"fancyss_sslinks",
        url:"https://ss.mba/api/v1/client/subscribe?token=SYNTHETIC_SUBSCRIPTION"},
    sslinks:{account:$account,binding:$binding,expires:1200}}}' > "$w/add"
cp "$w/add" "$input"
ux_sslinks_bind
jq -e --arg account "$account" '.sslinks.account==$account and .sslinks.expires==null' "$w/profile-next" >/dev/null
for mutation in '.params.op="edit"' '.params.sslinks.expires=900' '.params.fields.enabled=true' '.params.fields.url="https://other.invalid/"'; do
    jq "$mutation" "$w/add" > "$input"
    if ux_sslinks_bind; then echo "accepted invalid account binding"; exit 1; fi
done
cp "$w/add" "$input"
jq -n --arg account "$account" '[{account:$account}]' > "$w/profile-index"
if ux_sslinks_bind; then exit 1; fi
echo "PASS account binding expiry and owner guards"
`;
    const r=spawnSync('/bin/sh',['-s'],{cwd:require('node:path').resolve(__dirname,'..'),input:script,encoding:'utf8'});
    assert.equal(r.status,0,r.stderr||r.stdout||'ssLinks binding failed');
    process.stdout.write(r.stdout);
}
