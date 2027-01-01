// Regression cases from the independent review of #272.
// Run with Node 24 from a trusted checkout root. No device, network, shell, or DBus access.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const { createMiniWindow } = require(path.resolve('tests/fss4_dom_harness.js'));
const resource = n => path.resolve('fancyss/res/fss4-' + n + '.js');
const lib = n => require(resource(n));
const ux = lib('ux');
for (const name of ['fields','tasks','tools','diagnostics','paths','network','nodes']) {
  const filename = resource('ux-' + name);
  vm.runInNewContext(fs.readFileSync(filename,'utf8'), {window:{Fss4UX:ux}}, {filename});
}
const manifest = {};
vm.runInNewContext(fs.readFileSync('fancyss/res/shunt_manifest.json.js','utf8'),manifest);
const next = () => new Promise(r=>setImmediate(r));
const b64 = obj => Buffer.from(JSON.stringify(obj)).toString('base64');
const cases = [];
const test = (name, run) => cases.push({name,run});
function node(id,extra={}) {
  return b64({_schema:2,_id:String(id),_identity:'id'+id,_b64_mode:'raw',name:'Lab '+id,
    type:'4',server:'example.invalid',port:'443',xray_network:'ws',...extra});
}
function fixture(route, opts={}) {
  const {win,doc}=createMiniWindow({hash:'#'+route});
  const storage=new Map();
  if (opts.pending) storage.set('fss4.ux.pending.v1',JSON.stringify(opts.pending));
  const ss={ss_basic_mode:'7',ss_basic_enable:'1',ss_basic_dns_plan:'1',ss_basic_chng:'3',
    ss_basic_smrt:'1',ss_basic_shunt_default_node:'1',ss_basic_proxy_ipv6:'1',
    ss_basic_proxy_ipv6_outbound:'node',ss_basic_proxy_ipv6_priority:'override',
    ss_basic_proxy_ipv6_node:'1',ss_basic_interval:'3',ss_failover_s5:'1000',ss_failover_s1:'3',ss_failover_enable:'1',
    ss_basic_shunt_rules:b64([{id:'tv',preset:'netflix',target_node_id:'1',...opts.rule}]),...opts.ss};
  const fss={fss_data_schema:'2',fss_node_order:'1,2',fss_node_current:'1',fss_node_1:node(1),
    fss_node_2:node(2,opts.node)};
  Object.assign(win,{db_ss:ss,db_fss:fss,PKG_TYPE:'full',SHUNT_PRESET_MANIFEST:manifest.SHUNT_PRESET_MANIFEST,
    requestAnimationFrame(fn){fn()},scrollTo(){},crypto:require('node:crypto').webcrypto,
    sessionStorage:{getItem:k=>storage.get(k),setItem:(k,v)=>storage.set(k,v),removeItem:k=>storage.delete(k)},
    XMLHttpRequest:class {open(method,url){assert.equal(method,'GET');assert.equal(url,'/_api/ss_acl')}
      setRequestHeader(){} send(){this.status=200;this.responseText='{"result":[{}]}';this.onload()}},
    FSS4_REAL_DNS_TRANSPORT_ENABLED:!!opts.dns});
  for(const [k,v] of Object.entries({Nav:'nav',Health:'health',Network:'network',Logs:'logs',
    Failover:'failover',Wblist:'wblist',Acl:'acl',AclEditor:'acl-editor',DnsConfig:'dns-config',
    ShuntRules:'shunt-rules',Dualstack:'dualstack',Routes:'routes',Nodes:'nodes',NodeEditor:'node-editor',
    Latency:'latency',Imports:'imports',Subscribe:'subscribe'})) win['Fss4'+k]=lib(v);
  const bridge={
    probe:async()=>({ok:true,hasSessionToken:true,guardState:opts.guard||'unchanged',
      dnsBefore:'1',allowedScopes:['dns.plan'],serviceEnabled:true,dnsPlanAuthorized:true,sessionTtlSec:300,
      savedRevision:12,loadedRevision:12,tools:{ssconfig:true,listenerCheck:true,dnsclient:true}}),
    createDraftSessionOpts:()=>({}),...opts.bridge
  };
  win.Fss4Transport={createRouterTransport:()=>bridge};
  if (opts.pollOpts) win.FSS4_UX_FLOW_POLL_OPTS=opts.pollOpts;
  win.Fss4Drafts={createDraftSession:(so)=>opts.draftsFactory?opts.draftsFactory(so):({probeChannel:()=>({ok:true}),
    getVersions:()=>({savedRevision:12,loadedRevision:12}),...opts.client})};
  doc.contains=n=>doc.body.contains(n);
  doc.createElementNS=(ns,tag)=>doc.createElement(tag);
  const root=doc.createElement('div');doc.body.appendChild(root);
  if(opts.simulateBoot){
    root.id='FormTitle';
    if(!doc.body.insertBefore) doc.body.insertBefore=n=>doc.body.appendChild(n);
    const source=opts.simulateBoot;
    const calls=[];
    win.$={ajax:({url,success})=>{
      calls.push(url);
      const prefix=url.replace('/_api/','');
      const data=Object.fromEntries(Object.entries(source).filter(([k])=>k.startsWith(prefix)));
      success({result:[data]});
    }};
    assert(ux.boot(win));
    return {doc,win,calls};
  }
  win.$={ajax:({type,url,success})=>{
    assert.equal(type,'GET');
    const prefix=url.replace('/_api/','');
    success({result:[Object.fromEntries(Object.entries({...ss,...fss}).filter(([k])=>k.startsWith(prefix)))]});
  }};
  const u=ux.create(win,root);
  function button(title){return doc.querySelectorAll('button').find(n=>
    n.textContent===title || n.getAttribute('aria-label')===title)}
  function click(title){const n=button(title);assert(n&&!n.disabled,'Cannot click '+title);n.click()}
  function edit(key,value){
    const n=doc.getElementById('ux-'+key);assert(n&&!n.disabled,'Cannot edit '+key);
    n.value=value;n._listeners.find(l=>l.type==='change').fn({target:n,currentTarget:n});
  }
  return {u,win,doc,ss,fss,storage,edit,click,button};
}
function dnsFaultSessionFactory(opts2={}) {
  const D=lib('drafts'),capabilities={authenticated:true,sameOrigin:true,opaqueHandle:true,queryableResponse:true,prewriteIsolated:true};
  const counters={confirm:0,query:0};
  const digest='a'.repeat(64);
  const epoch={bootId:'B1',wanEpoch:4,runEpoch:7,savedRevision:12,loadedRevision:12,resourceDigest:'rules1',capabilityDigest:'cap1'};
  const session=D.createDraftSession({schema:2,transport:'http',capabilities,baseRevision:12,savedRevision:12,loadedRevision:12,
    epoch,kv:{ss_basic_dns_plan:'1'},loadedKv:{ss_basic_dns_plan:'1'},
    readLiveKv:()=>({ss_basic_dns_plan:'2'}),
    send:(raw)=>{
      const m=JSON.parse(raw);
      if(m.method==='change.preview') return JSON.stringify({v:1,method:m.method,kind:'response',data:{
        baseRevision:m.data.baseRevision,epoch:m.data.epoch,op:m.data.op,scope:m.data.scope,changes:m.data.changes,
        planId:'P'+digest,inputDigest:digest,effects:['reload_dns','verify_udp_tcp','verify_query'],
        untouched:['nodes','fallback','profiles','businessIPv6'],snapshotId:'R12',expiresAt:null,ttlSec:300}});
      if(m.method==='change.confirm'){
        counters.confirm++;
        return JSON.stringify({v:1,method:m.method,kind:'response',data:{requestId:m.data.requestId,state:'accepted',
          savedRevision:12,loadedRevision:12,bootId:'B1',wanEpoch:4,runEpoch:7,components:{dns:'pending'},
          guardState:'unchanged',rollback:'not_required',nextAction:'query',failure:null}});
      }
      counters.query++;
      return JSON.stringify({v:1,kind:'error',method:'change.query',data:{requestId:m.data.requestId,code:'RECEIPT_UNAVAILABLE',
        path:'requestId',retry:'query',writes:0,expected:null,observed:null}});
    }});
  return {session,counters};
}
async function waitForButton(doc,label){
  const start=Date.now();
  while(Date.now()-start<8000){
    const b=doc.querySelectorAll('button').find(x=>x.textContent===label);
    if(b&&!b.disabled)return b;
    await new Promise(r=>setTimeout(r,10));
  }
  throw new Error('timeout waiting '+label+' in '+doc.body.textContent.slice(-400));
}
test('01 DNS query fault must not release the original request', async()=>{
  const {session,counters}=dnsFaultSessionFactory();
  const {u,edit,click,storage,doc}=fixture('dns',{dns:true,draftsFactory:()=>session,
    pollOpts:{pollIntervalMs:5,maxPolls:3,maxDurationMs:500}});
  await next();edit('ss_basic_dns_plan','2');click('保存并生效');
  (await waitForButton(doc,'确认并生效')).click();
  await waitForButton(doc,'人工对账');
  assert(u.state.receipts()[0].pending);
  const autoQueries=counters.query;
  assert(autoQueries>=1,'auto queried original task');
  await u.state.queryOriginal();
  assert.equal(counters.query,autoQueries+1,'manual query issues one original-id query');
  assert.equal(counters.confirm,1,'never re-sends change.confirm');
  assert.deepEqual([u.state.receipts()[0].pending,storage.size,u.evidence().canWriteDns],[true,1,false]);
});
test('02 policy save must leave unconfirmed checks in the draft',async()=>{
  let sent;
  const {u,doc,click,button}=fixture('checks',{bridge:{saveFailover:async p=>{
    sent=p.fields;return {ok:true,requestId:p.requestId,readbackVerified:true};
  }}});
  // A fault-policy submission must never include edits from checks.
  assert(doc.getElementById('ux-ss_basic_interval'));
  u.set('ss_basic_interval','5',{base:'3',page:'checks',label:'检测间隔'});
  u.set('ss_failover_s5','4000',{base:'1000',page:'checks',label:'延迟上限'});
  u.go('fail');await next();
  click('关闭');click('保存故障策略');
  if (!button('确认保存策略')) throw Error('Check the updated confirmation flow');
  click('确认保存策略');await next();assert(sent);
  assert.deepEqual(Object.keys(sent),['ss_failover_enable']);
  assert.equal(u.get('ss_basic_interval'),'5');assert.equal(u.get('ss_failover_s5'),'4000');
  assert(!('ss_basic_interval' in sent || 'ss_failover_s5' in sent),
    'checks in payload '+JSON.stringify([sent.ss_basic_interval,sent.ss_failover_s5]));
});
test('03 new edit made before the policy reply must survive',async()=>{
  let finish;
  const {u,click,edit}=fixture('fail',{bridge:{saveFailover:p=>new Promise(resolve=>{
    finish=()=>resolve({ok:true,requestId:p.requestId,readbackVerified:true});
  })}});
  await next();edit('ss_failover_s1','4');click('保存故障策略');click('确认保存策略');
  await next();const control=u.win.document.getElementById('ux-ss_failover_s1');
  if(control.disabled){finish();await next();return}
  edit('ss_failover_s1','3');finish();await next();
  assert.deepEqual([u.saved('ss_failover_s1'),u.get('ss_failover_s1')],['4','3']);
});
test('04 interrupted task needs an explicit reconciliation path',async()=>{
  const {u,click,button}=fixture('main',{guard:'active',pending:{id:'FO_04',kind:'policy',at:1},
    bridge:{queryViaHttp:async requestId=>({kind:'response',data:{requestId,state:'unknown',
      guardState:'active',nextAction:'reconcile',failure:{code:'RECONCILE_REQUIRED',path:'failover'}}})}});
  await next();click('查询原任务');await next();
  assert(u.state.receipts()[0].pending);
  assert(button('核对保护状态'),'only the query action remains');
});
test('05 rule retarget draft must not inherit a new owner of the same locator',()=>{
  const {u,edit,click,fss}=fixture('rules');
  click('编辑 Netflix');edit('shunt_rule_target','2');click('加入草稿');
  const key=u.items()[0].key;
  assert.ok(u.state.retargetDraft(key));
  const before=u.state.pathModel().rules[0].target_node_uid;
  assert(before);
  fss.fss_node_2=node(2,{_identity:'new',_profile_id:'other',name:'Replacement'});u.render();
  assert.equal(u.state.retargetDraft(key),undefined,'retargetDraft must reject reused locator');
  assert.equal(u.state.pathSummary()[0].valid,false,'replaced node must invalidate draft path');
});
test('06 dual-stack WireGuard must retain its IPv6 capability',()=>{
  const {u,win,ss,fss}=fixture('home',{node:{type:'10',l3_proto:'wireguard',wg_local_addr:'10.1.0.1/32,fd00::1/128'},
    rule:{ipv6_mode:'node',ipv6_node_id:'2'}});
  const raw=win.Fss4Nodes.parseLibraryNodes({...ss,...fss},{edition:'full'}).nodes[1];
  assert(raw.l3Badge.v6Ready);
  assert.deepEqual([u.state.pathModel().nodes[1].l3Meta.v6Ready,u.state.pathSummary()[0].valid],[true,true]);
});
test('07 a pending backup must be listed as a node reference',async()=>{
  const {u,doc,click,edit,button}=fixture('fail',{ss:{ss_failover_s4_2:'1'}});await next();
  const uid=doc.getElementById('ux-ss_failover_s4_3').querySelectorAll('option').at(-1).value;
  assert(uid);edit('ss_failover_s4_3',uid);assert.equal(u.get('diagnosis.backup').id,'2');
  u.go('nodes');click('Lab 2 · 查看用途');
  assert.match(doc.body.textContent,/备用（草稿）/);
  assert(!button('加入删除草稿'),'backup must not offer un-saveable delete draft');
});
test('08 Schema 1 bootstrap must fetch the saved backup identity',async()=>{
  const {doc,win,calls}=fixture('fail',{simulateBoot:{
    ss_basic_mode:'7',ss_basic_enable:'1',ss_basic_dns_plan:'1',ssconf_basic_node:'1',
    ssconf_basic_name_1:'One',ssconf_basic__identity_1:'one',ssconf_basic_type_1:'4',
    ssconf_basic_name_2:'Two',ssconf_basic__identity_2:'two',ssconf_basic_type_2:'4',
    fss_data_schema:'1',ss_failover_s4_3:'2',ss_failover_s4_2:'1',fss_failover_node_identity:'local:two'
  }});
  await next();
  const value=doc.getElementById('ux-ss_failover_s4_3').value;
  assert.equal(value,'local:two','selected '+value+' after '+calls.join(', '));
});
test('09 reconciliation must prove that the original task was cleared',async()=>{
  let attempts=0, guardNow='active';
  const {u,win,click,storage,button}=fixture('main',{guard:'active',pending:{id:'FO_09',kind:'policy',at:1},bridge:{
    probe:async()=>({ok:true,hasSessionToken:true,guardState:guardNow,dnsBefore:'1',allowedScopes:['dns.plan'],serviceEnabled:true}),
    queryViaHttp:async requestId=>({kind:'response',data:{requestId,state:'unknown',nextAction:'reconcile',guardState:'unknown'}}),
    reconcileGuard:async p=>{
      assert.notEqual(p.requestId,'FO_09');attempts++;
      if(attempts===1) throw Error('reply lost');
      if(attempts===3) guardNow='unchanged';
      return {ok:true,requestId:p.requestId,reconciled:true,guardState:'unchanged',clearedTasks:[attempts===2?'FO_other':'FO_09']};
    }
  }});
  win.Fss4UX=ux;
  await next();assert(!button('核对保护状态'));click('查询原任务');await next();
  for(let i=0;i<3;i++){
    assert.equal(JSON.parse(storage.get('fss4.ux.pending.v1')).id,'FO_09');
    click('核对保护状态');assert.equal(attempts,i);click('确认核对');await next();
  }
  assert.equal(attempts,3);assert.equal(storage.size,0);assert(button('同步最新配置'));
  assert.equal(u.state.canSavePolicy(),false);
  // In-place sync refreshes db_ss/db_fss without full reload and lifts blocked state.
  click('同步最新配置');await next();
  assert.equal(u.state.canSavePolicy(),true);
});
test('10 query with wrong task id, busy lock or unrelated action stays blocked',async()=>{
  for(const [wrong,lock,action] of [[true,false,'reconcile'],[false,true,'reconcile'],[false,false,'query']]){
    const {click,button,storage}=fixture('main',{pending:{id:'FO_10',kind:'policy',at:1},bridge:{
      probe:async()=>({ok:true,hasSessionToken:true,guardState:'active',legacyLockBusy:lock}),
      queryViaHttp:async requestId=>({kind:'response',data:{requestId:wrong?'FO_other':requestId,state:'unknown',guardState:'active',nextAction:action}})
    }});
    await next();click('查询原任务');await next();
    assert(!button('核对保护状态'));assert.equal(storage.size,1);
  }
});
test('11 a backup undone during save remains a new draft on the verified baseline',async()=>{
  let finish;
  const {u,doc,edit,click}=fixture('fail',{bridge:{saveFailover:p=>new Promise(r=>{
    finish=()=>r({ok:true,requestId:p.requestId,readbackVerified:true});
  })}});
  await next();const uid=doc.getElementById('ux-ss_failover_s4_3').querySelectorAll('option').at(-1).value;
  edit('ss_failover_s4_3',uid);click('保存故障策略');click('确认保存策略');
  await next();edit('ss_failover_s4_3','');finish();await next();
  const item=u.items().find(x=>x.key==='diagnosis.backup');
  assert.equal(item.base.uid,uid);assert.equal(item.value.uid,null);
  assert.equal(u.fss().fss_node_failover_identity,uid);
});
test('12 saved IPv6 bindings also survive locator replacement',()=>{
  const {u,fss,doc}=fixture('dual');const first=u.state.pathModel().global6.node.uid;
  fss.fss_node_1=node(1,{_identity:'new',name:'Hijacked'});u.render();
  assert(first);assert.equal(u.state.pathModel().global6.node.uid,first);
  assert.match(doc.body.textContent,/引用待修复/);
  assert.doesNotMatch(doc.body.textContent,/Hijacked/);
});
test('13 IPv4-only WireGuard cannot supply an inherited IPv6 route',()=>{
  const {u}=fixture('dual',{node:{type:'10',l3_proto:'wireguard',wg_local_addr:'10.1.0.1/32'},
    ss:{ss_basic_proxy_ipv6_outbound:'follow'},rule:{target_node_id:'2'}});
  assert.equal(u.state.pathSummary()[0].valid,false);
});
test('14 MASQUE capability is retained without exposing node credentials',()=>{
  for(const [alpn,udp] of [['h2',false],['h3',true]]){
    const {u}=fixture('dual',{node:{type:'10',l3_proto:'masque',masque_mode:'standard',masque_alpn:alpn,
      masque_ip_stack:'dual',masque_private_key:'private-fixture'},rule:{ipv6_mode:'node',ipv6_node_id:'2'}});
    const view=u.state.pathModel().nodes[1],m=view.l3Meta;
    assert.deepEqual([m.l3Proto,m.masqueAlpn,m.requiresUdpFront,m.v6Ready],['masque',alpn,udp,true]);
    assert(!JSON.stringify(view).includes('private-fixture'));
  }
});
test('15 automatic DNS query failure stays pending through refresh without resending',async()=>{
  const {session,counters}=dnsFaultSessionFactory();
  const {click,edit,storage,doc,u}=fixture('dns',{dns:true,draftsFactory:()=>session,
    pollOpts:{pollIntervalMs:5,maxPolls:3,maxDurationMs:500}});
  await next();edit('ss_basic_dns_plan','2');click('保存并生效');
  (await waitForButton(doc,'确认并生效')).click();
  await waitForButton(doc,'人工对账');
  const pending=JSON.parse(storage.get('fss4.ux.pending.v1'));
  assert.deepEqual(Object.keys(pending).sort(),['at','id','kind']);
  assert.equal(pending.id,session.getRequestId());
  const queries=counters.query;
  const refreshed=fixture('main',{pending,bridge:{queryViaHttp:async id=>{
    assert.equal(id,pending.id);counters.query++;return {kind:'error',data:{code:'RECEIPT_UNAVAILABLE',writes:0}};
  }}});
  await next();await refreshed.u.state.queryOriginal();assert(refreshed.u.state.receipts()[0].pending);
  assert.equal(u.state.receipts()[0].pending,true);
  assert.equal(counters.confirm,1,'never resend confirm after query failure');
  assert.equal(counters.query,queries+1,'only read-only original-id query added');
});
test('16 stale or unreadable policy values abort before dispatch',async()=>{
  for(const live of [{ss_failover_s1:'5'},null]){
    let sent=0;
    const {win,u,edit,click,storage}=fixture('fail',{bridge:{saveFailover:()=>{sent++;return Promise.resolve({})}}});
    win.$.ajax=({success,error})=>live?success({result:[live]}):error();
    await next();edit('ss_failover_s1','4');click('保存故障策略');click('确认保存策略');
    await next();assert.equal(sent,0);assert.equal(storage.size,0);assert.equal(u.get('ss_failover_s1'),'4');
  }
});
test('17 schema 1 backup is never guessed from a reused locator',async()=>{
  for(const [id,expected] of [['2','invalid'],['','']]){
    const {doc,calls}=fixture('fail',{simulateBoot:{ss_basic_mode:'7',ssconf_basic_node:'1',
      ssconf_basic_name_1:'One',ssconf_basic__identity_1:'one',ssconf_basic_type_1:'4',
      ssconf_basic_name_2:'Two',ssconf_basic__identity_2:'new',ssconf_basic_type_2:'4',
      fss_data_schema:'1',ss_failover_s4_3:id,ss_failover_s4_2:'1',fss_failover_node_identity:'local:old'}});
    await next();assert.equal(doc.getElementById('ux-ss_failover_s4_3').value,expected);
    assert.equal(calls.includes('/_api/fss_failover_node_identity'),!!id);
  }
});
test('18 DNS receipt expires on a different page without a second read',async()=>{
  const {u,win,doc}=fixture('home');
  win.Fss4Overview=lib('overview');
  win.Fss4Transport.observe=async()=>({schema:1,kind:'xray-observation',writes:0,sampledAt:Math.floor(Date.now()/1000),
    listenerOwner:true,order:'matched',rules:5,outbounds:3,dnsReceipt:{savedRevision:3,loadedRevision:2,savedPlan:'1',loadedPlan:'2'}});
  u.state.observeRoute();await next();
  u.go('dns');
  assert.equal(u.evidence().dnsPlan,'2');
  assert.match(doc.body.textContent,/已加载.*SmartDNS/);
  assert.doesNotMatch(doc.body.textContent,/可直接保存|保存 \/ 应用 DNS/);
  win.scheduler.advance(61000);
  assert.equal(u.evidence().dnsPlan,null);
  assert.doesNotMatch(doc.body.textContent,/已加载.*SmartDNS/);
});
test('19 apply succeeded but readback failed twice → resync clears only the verified edit',async()=>{
  const ops=[];
  const raw=b64([{id:'tv',preset:'netflix',target_node_id:'2'}]);
  const {u,edit,click,ss,win,button}=fixture('home',{bridge:{close(){},async retarget(action,{requestId}){
    ops.push(action);
    return action==='preview'?{state:'ready',writes:0,requestId}:
      {state:'applied',requestId,savedHash:lib('dualstack').sha256Hex(raw)};
  }}});
  const read=win.$.ajax;
  let errors=0;
  win.$.ajax=req=>{if(req.url==='/_api/ss' && errors<2){errors++;return req.error()}read(req)};
  u.set('ss_basic_dns_plan','2',{page:'dns',base:'1'});
  click('编辑 Netflix');edit('shunt_rule_target','2');click('立即应用');await next();
  click('确认并应用');await next();
  win.scheduler.advance(1300);
  assert.equal(errors,2);
  assert.equal(u.items().length,2);
  win.$.ajax=req=>req.url==='/_api/ss'?req.success({result:[{...ss,ss_basic_shunt_rules:raw}]}):read(req);
  click('同步最新配置');await next();
  assert.equal(u.saved('ss_basic_shunt_rules'),raw);
  assert.deepEqual(u.items().map(x=>x.key),['ss_basic_dns_plan']);
  assert(!button('同步最新配置'));
  assert.deepEqual(ops,['preview','confirm']);
});
test('20 stale rule preview offers sync without write',async()=>{
  const {click,edit,button}=fixture('rules',{bridge:{close(){},async retarget(action){
    assert.equal(action,'preview');return {error:'STALE_RULES'};
  }}});
  click('编辑 Netflix');edit('shunt_rule_target','2');click('立即应用');await next();
  assert(button('同步最新配置'));
  assert(!button('确认并应用'));
});
test('21 changing a node listed with whitespace invalidates the node cache',()=>{
  const {u,fss}=fixture('rules');
  fss.fss_node_order='1, 2';
  assert(u.state.nodes().some(n=>n.name==='Lab 2'));
  fss.fss_node_2=node(2,{name:'Updated'});
  assert(u.state.nodes().some(n=>n.name==='Updated'));
});
(async()=>{
  let failures=0;
  for(const {name,run} of cases){
    try{await run(); console.log('PASS',name)}
    catch(e){failures++;console.error('FAIL',name,'\n',e.message)}
  }
  console.log(failures+'/'+cases.length+' checks failed');
  if(failures)process.exitCode=1;
})().catch(e=>{console.error(e);process.exitCode=2});
