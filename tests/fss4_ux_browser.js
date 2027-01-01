// Separate from the historical M4 evidence. No activation flag, mock success or editor injection.
'use strict';
const fs = require('node:fs'), path = require('node:path'), assert = require('node:assert/strict');
const {createHash} = require('node:crypto');
const {stagePackages} = require('./fss4_nav');
const {makeServer,resolvePuppeteer,resolveBrowser} = require('./fss4_nav_browser');
const {PAGES} = require('../fancyss/res/fss4-nav');
const enc = v => Buffer.from(JSON.stringify(v)).toString('base64');
const canvasHash = '060622be5c35156a5f83f0deb53d06a2ca7d55aef6193a9228dc7e18486b0117';
function snapshot(url,state) {
    const schema=String(state.schema);
    const ss={ss_basic_mode:'7',ss_basic_enable:'1',ss_basic_dns_plan:'1',ss_basic_chng:'3',ss_basic_smrt:'1',
        ssconf_basic_node:'1',ss_basic_shunt_default_node:'1',ss_basic_shunt_ingress_mode:'2',ss_basic_proxy_ipv6:'1',
        ss_basic_proxy_ipv6_outbound:'follow',ss_basic_proxy_ipv6_priority:'fallback',ss_basic_shunt_custom_presets:enc([]),
        ss_basic_shunt_rules:enc([
            {id:'netflix',preset:'netflix',target_node_id:'2',dialer_node_id:'3',ipv6_mode:'node',ipv6_node_id:'4'},
            {id:'ai',preset:'ai',target_node_id:'4',ipv6_mode:'inherit'},
            {id:'youtube',preset:'youtube',target_node_id:'3',ipv6_mode:'inherit'}
        ])};
    const fss={fss_data_schema:schema};
    const names=['香港 01','东京 02','新加坡 03','洛杉矶 04','台北 05'];
    if (schema==='2') Object.assign(fss,{fss_node_order:'1,2,3,4,5',fss_node_current:'1',fss_node_next_id:'6'});
    names.forEach((name,index)=>{
        const id=String(index+1), node={type:'4',name,server:'sample'+id+'.invalid',port:'443',
            xray_network:'ws',xray_network_security:'tls',xray_uuid:'sample-'+id};
        if (schema==='1') for (const k of Object.keys(node)) ss['ssconf_basic_'+k+'_'+id]=node[k];
        else fss['fss_node_'+id]=enc({...node,_id:id,_schema:2,_identity:'sample-'+id,_b64_mode:'raw'});
    });
    if (url==='/_api/ss') return ss;
    if (url==='/_api/fss_data' || url==='/_api/fss_node') return fss;
    return null;
}
function assertReadOnly(requests) {
    const methods=[];
    for (const r of requests) {
        if (r.method === 'GET') continue;
        assert.equal(r.method,'POST');
        assert.equal(r.url,'/_api/');
        const body=JSON.parse(r.body);
        assert.deepEqual(Object.keys(body).sort(),['fields','id','method','params']);
        assert.equal(body.fields,'');
        assert.equal(body.method,'ss_fss4_bridge.sh');
        assert.ok(Array.isArray(body.params) && body.params.length===1);
        assert.ok(['probe','runtime-read'].includes(body.params[0]));
        methods.push(body.params[0]);
    }
    assert.ok(methods.includes('runtime-read'));
}
async function run() {
    const output=process.env.FSS4_UX_EVIDENCE_DIR || fs.mkdtempSync(path.join(require('node:os').tmpdir(),'ux4-'));
    fs.mkdirSync(output,{recursive:true});
    const report={canvasHash,source:process.env.GITHUB_SHA || 'working-tree',cases:[]};
    const staged=process.env.FSS4_UX_PACK_DIR ? {dirs:Object.fromEntries(
        ['hnd_full','hnd_lite','hnd_v8_full','hnd_v8_lite'].map(k=>[k,path.join(process.env.FSS4_UX_PACK_DIR,k,'shadowsocks')]))} : stagePackages();
    const {server,state,resetLog}=makeServer(()=>staged,snapshot);
    const puppeteer=resolvePuppeteer();
    assert.ok(puppeteer && resolveBrowser(),'Install the dependencies listed in fss4_nav_browser.js');
    const browser=await puppeteer.launch({executablePath:resolveBrowser(),headless:true,
        args:process.env.CI ? ['--no-sandbox','--disable-dev-shm-usage'] : ['--disable-dev-shm-usage']});
    await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
    try {
        for(const [key,dir] of Object.entries(staged.dirs)){
            const skip=process.env.FSS4_BROWSER_PACKAGES;
            if(skip && !skip.split(',').includes(key)) continue;
            for(const schema of [1,2]){
                const p=await browser.newPage(), errors=[];
                p.setDefaultTimeout(4500);
                // Watch the actual staged package, including navigation that
                // does not come from a visible anchor in the active panel.
                p.on('popup',child=>{errors.push('unexpected popup');child.close().catch(()=>{});});
                p.on('request',request=>{
                    const url=new URL(request.url());
                    if (url.searchParams.get('view')==='classic') errors.push('classic request');
                    if (request.isNavigationRequest() && request.method()!=='GET') errors.push('form navigation');
                    if (request.isNavigationRequest() && request.frame()!==p.mainFrame() &&
                        /Module_shadowsocks\.asp$/i.test(url.pathname)) errors.push('embedded configuration page');
                });
                p.on('pageerror',x=>errors.push(x.stack || String(x)));
                p.on('response',r=>{if(!r.ok() && /\/res\/fss4-/.test(r.url())) errors.push(r.url());});
                p.on('dialog',async d=>d.accept());
                const prefix=key+'-s'+schema;
                const row={key,schema,routes:[],shots:[],assets:{},legacyLinks:[]};
                for (const file of fs.readdirSync(path.join(dir,'res')).filter(n=>/^fss4-ux.*\.(js|css)$/.test(n))) {
                    row.assets[file]=createHash('sha256').update(fs.readFileSync(path.join(dir,'res',file))).digest('hex');
                }
                assert.equal(Object.keys(row.assets).length,13,'workspace module inventory');
                const shoot=async name=>{
                    const file=prefix+'-'+name+'.png';
                    await p.screenshot({path:path.join(output,file)});
                    row.shots.push(file);
                };
                const read=()=>p.$eval('#fss4-workspace',r=>r.innerText);
                const count=()=>p.$eval('.ux-footer strong',r=>r.innerText);
                const modal=()=>p.$eval('.ux-dialog',r=>r.innerText);
                const button=async (label,scope='.ux4')=>{
                    const hit=await p.evaluateHandle((label,scope)=>[...document.querySelectorAll(scope+' button')].find(b=>
                        !b.disabled && b.getClientRects().length && (b.innerText.trim()===label || b.getAttribute('aria-label')===label)),label,scope);
                    assert.ok(hit.asElement(),prefix+' missing '+label+' in '+scope);
                    await hit.asElement().click(); await hit.dispose();
                };
                async function go(hash) {
                    await p.evaluate(h=>{location.hash=h;},hash);
                    await p.waitForSelector('.ux-body[data-page="'+hash+'"]');
                }
                const base='http://127.0.0.1:'+server.address().port+'/pkg/'+key+'/Module_shadowsocks.asp';
                Object.assign(state,{schema,mode:'7',longName:false,enable:true,workspace:true});
                resetLog();
                try {
                    await p.setViewport({width:760,height:880});
                    await p.goto(base+'#home',{waitUntil:'networkidle0'});
                    assert.deepEqual(errors,[]);
                    assert.equal(await p.$$eval('.ux-nav button',a=>a.length),6);
                    assert.equal(await p.$$eval('#FormTitle,#apply_button,.fss4-nav-shell',a=>a.length),0);
                    assert.match(await read(),key.endsWith('_lite') ? /Lite/ : /Full/);
                    assert.match(await read(),/新加坡 03 → 东京 02/);
                    assert.match(await read(),/Xray 运行中/);
                    assert.match(await read(),/代理 IPv4 正常/);
                    row.layout=await p.evaluate(()=>{
                        const q=s=>document.querySelector(s),rect=s=>q(s).getBoundingClientRect();
                        const rs=[...document.querySelectorAll('.routes .route:not(.head)')];
                        return {panel:rect('.ux-panel').width,hero:rect('.hero').height,first:rs[0].getBoundingClientRect().top,
                            count:rs.length,distinctColumns:new Set([...q('.hero-row').children].map(e=>e.offsetLeft)).size,
                            rowsVisible:rs.every(r=>r.getBoundingClientRect().bottom<=Math.min(innerHeight,rect('.ux-footer').top+1))};
                    });
                    assert.equal(row.layout.count,3);assert.equal(row.layout.distinctColumns,3);assert.ok(row.layout.rowsVisible);
                    await shoot('home');
                    await button('编辑 Netflix');
                    if (schema===2) {
                        assert.match(await modal(),/更换出口 · Netflix/);
                        await p.keyboard.press('Tab');
                        assert.ok(await p.evaluate(()=>document.activeElement.closest('.ux-dialog')!==null));
                        await p.select('#ux-shunt_rule_target','5');
                        assert.equal(await p.$eval('#ux-shunt_rule_ipv6_node',e=>e.value),'4');
                        assert.match(await modal(),/立即应用/);
                        await shoot('editor');
                        await button('加入草稿','.ux-dialog');
                        // Stays on #home with inline diff instead of jumping away to #rules.
                        await p.waitForSelector('.ux-body[data-page=home]');
                        await shoot('return');
                        assert.match(await read(),/新加坡 03 → 东京 02/);
                        assert.match(await read(),/台北 05/);
                        assert.match(await read(),/待应用/);
                        assert.match(await count(),/^1 项/);
                        await button('查看变更','.ux-footer');
                        assert.match(await modal(),/Netflix/);
                        assert.match(await modal(),/应用分流/);
                        assert.doesNotMatch(await modal(),/确认 1 项变更/);
                        assert.match(await modal(),/IPv6 保持/);
                        assert.match(await modal(),/未命中/);
                        await shoot('compare');
                        await button('返回编辑','.ux-dialog');
                        assert.match(await modal(),/更换出口 · Netflix/);
                        assert.equal(await p.$eval('#ux-shunt_rule_target',e=>e.value),'5');
                        await p.keyboard.press('Escape');
                        assert.match(await count(),/^1 项/);
                        await button('编辑 YouTube');
                        await p.select('#ux-shunt_rule_target','2');await button('加入草稿','.ux-dialog');
                        assert.match(await count(),/^2 项/);
                        await button('查看变更','.ux-footer');
                        await button('撤回此项','.ux-dialog');assert.match(await count(),/^1 项/);
                        assert.doesNotMatch(await modal(),/Netflix/);assert.match(await modal(),/YouTube/);
                        await button('撤回此项','.ux-dialog');
                        // Last undo auto-closes the review modal.
                        assert.equal(await p.$$eval('.ux-dialog',a=>a.length),0);
                        assert.match(await count(),/暂无待提交的更改/);
                    } else {
                        assert.match(await modal(),/缺少稳定身份/);
                        assert.equal(await p.$$eval('.ux-dialog a.ux-compat',a=>a.length),0);
                        await shoot('editor');
                        await p.keyboard.press('Escape');
                        assert.match(await count(),/暂无待提交的更改/);
                    }
                    await go('dns');
                    assert.equal(await p.$$eval('select[data-ux-field="ss_basic_dns_plan"]',a=>a.length),1);
                    await p.select('#ux-ss_basic_dns_plan','2');
                    await go('smart');await go('dns');
                    assert.equal(await p.$eval('#ux-ss_basic_dns_plan',e=>e.value),'2');
                    await button('预览 DNS');assert.match(await modal(),/当前连接未开放直接写入/);await shoot('scope');
                    await p.keyboard.press('Escape');assert.match(await count(),/^1 项/);
                    await go('acl');await p.waitForFunction(()=>document.querySelector('.ux-body').innerText.includes('TV客厅'));
                    await go('devices');await go('acl');
                    assert.match(await read(),/TV客厅/);
                    for(const {hash} of PAGES){
                        await go(hash);
                        const metric=await p.evaluate(()=>{
                            const content=document.querySelector('.ux-body');
                            return {hash:content.dataset.page,over:content.scrollWidth-content.clientWidth,
                                missing:/当前安装缺少页面组件|#\d{2,3}\b|SECRET_TOKEN_999|ss_basic_/.test(content.innerText),
                                names:document.querySelectorAll('.ux-subnav [aria-current=page]').length};
                        });
                        assert.equal(metric.hash,hash);assert.equal(metric.missing,false,prefix+' '+hash+' internal detail or missing page');
                        const links=await p.$$eval('.ux4 a[href]',anchors=>anchors
                            .filter(a=>new URL(a.href).searchParams.get('view')==='classic')
                            .map(a=>decodeURIComponent(new URL(a.href).hash.slice(1))));
                        const allowed=hash==='help'?['home']:[];
                        for (const destination of links) {
                            assert.ok(allowed.includes(destination),prefix+' '+hash+' unexpected classic link '+destination);
                            row.legacyLinks.push({hash,destination});
                        }
                        assert.ok(links.length<=allowed.length);
                        if (hash==='backup') assert.match(await read(),/创建恢复点/);
                        if (hash==='update') for (const label of [/立即更新规则/,/检查独立 Beta/,/更新 Xray/]) assert.match(await read(),label);
                        assert.equal(metric.names,1);assert.ok(metric.over<=2,prefix+' '+hash+' overflows by '+metric.over);
                        row.routes.push(hash);
                        if (key==='hnd_full' && schema===2) await shoot('route-'+hash);
                    }
                    assert.match(await count(),/^1 项/);
                    await button('放弃草稿','.ux-footer');
                    assert.match(await count(),/暂无待提交的更改/);
                    await go('nodes');
                    await button('新增节点','.ux-body');
                    assert.match(await modal(),/HTTPS.*WSS.*SSH/);
                    await button('安全连接','.ux-dialog');
                    assert.match(await modal(),/ExitOnForwardFailure=yes/);
                    assert.equal(await p.$$eval('.ux-dialog a.ux-compat',a=>a.length),0);
                    await p.keyboard.press('Escape');
                    assert.match(await count(),/暂无待提交的更改/);
                    assert.equal(new URL(p.url()).searchParams.has('view'),false);
                    row.credentials='refused unverified browser, opened SSH instructions, cancelled';
                    assertReadOnly(state.requests);
                    row.previewWrites=0;
                    Object.assign(state,{workspace:false,longName:true,ipv6:false});
                    await p.goto(base+'?fixture=legacy#acl',{waitUntil:'networkidle0'});
                    // Re-run the exact dev.37 regression data independently of the visual fixture.
                    await p.waitForFunction(()=>document.querySelector('.ux-body').innerText.includes('TV客厅'));
                    await go('devices');await go('acl');assert.match(await read(),/TV客厅/);
                    await go('dns');
                    await p.select('#ux-ss_basic_dns_plan','2');await go('smart');await go('dns');
                    assert.equal(await p.$eval('#ux-ss_basic_dns_plan',e=>e.value),'2');
                    assert.match(await count(),/^1 项/);
                    await p.select('#ux-ss_basic_dns_plan','1');assert.match(await count(),/暂无待提交的更改/);
                    await go('home');await button('编辑 Netflix');
                    if (schema===2) {
                        assert.equal(await p.$eval('#ux-shunt_rule_target',e=>e.value),'2');
                        await p.select('#ux-shunt_rule_target','8');await button('加入草稿','.ux-dialog');
                        assert.match(await count(),/^1 项/);
                        await button('查看变更','.ux-footer');assert.match(await modal(),/SS-08/);
                        await button('撤回此项','.ux-dialog');
                        assert.match(await count(),/暂无待提交的更改/);
                    } else {
                        assert.match(await modal(),/缺少稳定身份/);
                        await p.keyboard.press('Escape');
                    }
                    await go('nodes');
                    await p.type('.ux-node-search input','SS-08');
                    assert.match(await read(),/命中 1\/2/);
                    await shoot('nodes');
                    const toggle=await p.$$eval('.ux-body button',buttons=>buttons.find(b=>['列表','卡片'].includes(b.innerText.trim())).innerText.trim());
                    await button(toggle);
                    assert.equal(await p.$$eval('[id^="ux-node-"][aria-label$="查看用途"]',ns=>ns.length),1);
                    await p.click('#ux-node-8');
                    assert.match(await modal(),/SS-08/);await shoot('usage');
                    await p.keyboard.press('Escape');
                    assert.match(await read(),/命中 1\/2/);assert.match(await count(),/暂无待提交的更改/);
                    assertReadOnly(state.requests);
                    row.baseline=['dns-return','acl-deeplink','rule-2-to-8','single-filter'];
                    await p.setViewport({width:1280,height:900});await go('home');await shoot('wide');
                    assert.ok(await p.$eval('.ux-panel',e=>e.offsetWidth<=760));

                    // #310 PR5: rule source -> #diag (explicit draft switch) -> original rule round trip via public controls.
                    await p.setViewport({width:760,height:880});
                    await go('dns');
                    await p.select('#ux-ss_basic_dns_plan','2');
                    assert.match(await count(),/^1 项/);
                    await go('rules');
                    const ruleCardText = await read();
                    assert.match(ruleCardText,/内置合集/);
                    assert.match(ruleCardText,/代表/);
                    assert.doesNotMatch(ruleCardText,/命中\s*0\s*次|0\s*次命中/);
                    await p.evaluate(()=>{
                        const row=[...document.querySelectorAll('.uxp-routes .route:not(.head)')].find(r=>r.textContent.includes('Netflix'));
                        const sm=row && row.querySelector('details.uxp-source summary');
                        if (sm && !sm.parentElement.open) sm.click();
                    });
                    const ruleDetailText = await p.evaluate(()=>{
                        const row=[...document.querySelectorAll('.uxp-routes .route:not(.head)')].find(r=>r.textContent.includes('Netflix'));
                        return row ? row.innerText : '';
                    });
                    assert.match(ruleDetailText,/未观测/);
                    assert.match(ruleDetailText,/引用来源/);
                    assert.doesNotMatch(ruleDetailText,/命中\s*0\s*次|0\s*次命中/);
                    await p.evaluate(()=>window.scrollTo(0,120));
                    await new Promise(r=>setTimeout(r,80));
                    const ruleScrollBefore = await p.evaluate(()=>window.scrollY);
                    await button('测试路径 Netflix');
                    await p.waitForSelector('.ux-body[data-page="diag"]');
                    const diagMeta = await p.evaluate(()=>({
                        q:(document.getElementById('ux-diag-target')||{}).value||'',
                        hash:location.hash,
                        over:document.documentElement.scrollWidth-document.documentElement.clientWidth,
                    }));
                    assert.ok(diagMeta.q.length>0,prefix+' rule diag target populated');
                    assert.ok(diagMeta.hash.indexOf('q=')>=0 && diagMeta.hash.indexOf('source=rules')>=0,prefix+' rule diag hash context');
                    assert.doesNotMatch(diagMeta.hash,/token|password|secret/i);
                    assert.ok(diagMeta.over<=2,prefix+' rule diag horizontal overflow '+diagMeta.over);
                    const proxyDev = await p.$eval('#ux-diag-device',sel=>{
                        const opts=[...sel.options].filter(o=>o.value && o.textContent.indexOf('其余设备')<0 && !o.disabled);
                        return opts.length ? opts[0].value : '';
                    });
                    assert.ok(proxyDev,prefix+' has non-default ACL device option for proxy entry');
                    await p.select('#ux-diag-device',proxyDev);
                    await button('检查路径');
                    const diagBaseText = await p.$eval('#ux-diag-result',e=>e.innerText);
                    for (const word of ['入口','有效匹配','DNS','前置','落地','证据时间','未观测','默认基线预测']) {
                        assert.ok(diagBaseText.includes(word),prefix+' diag result missing '+word+': '+diagBaseText);
                    }
                    assert.equal(await p.$eval('#ux-diag-result',e=>e.getAttribute('data-draft')),'0','draft present but diag defaults to baseline');
                    assert.doesNotMatch(diagBaseText,/命中\s*0\s*次/);
                    await button('查看草稿预测');
                    assert.equal(await p.$eval('#ux-diag-result',e=>e.getAttribute('data-draft')),'1');
                    assert.match(await p.$eval('#ux-diag-result',e=>e.innerText),/草稿预测/);
                    await button('查看默认预测');
                    assert.equal(await p.$eval('#ux-diag-result',e=>e.getAttribute('data-draft')),'0');
                    await button('返回原规则');
                    await p.waitForSelector('.ux-body[data-page="rules"]');
                    await p.waitForFunction(()=>document.activeElement && document.activeElement.id==='ux-path-netflix',{timeout:4000});
                    const backScroll = await p.evaluate(()=>window.scrollY);
                    assert.ok(Math.abs(backScroll-ruleScrollBefore)<=24,prefix+' round trip scroll '+backScroll+' vs '+ruleScrollBefore);
                    await button('放弃草稿','.ux-footer');
                    assert.match(await count(),/暂无待提交的更改/);
                    row.ruleRoundTrip = {target:diagMeta.q,restoredScroll:backScroll,focusId:'ux-path-netflix',draftDefaultIsBaseline:true};

                    // #310 PR5: keyboard open/Tab/Escape focus return, last-control reachability above sticky footer, 200% zoom reflow.
                    await go('home');
                    await p.evaluate(()=>{
                        const b=[...document.querySelectorAll('.ux-body button')].find(x=>(x.getAttribute('aria-label')||'')==='编辑 Netflix' && x.getClientRects().length);
                        b.focus();
                    });
                    await p.keyboard.press('Enter');
                    await p.waitForSelector('.ux-dialog');
                    assert.ok(await p.evaluate(()=>document.activeElement && !!document.activeElement.closest('.ux-dialog')),'focus inside dialog after Enter');
                    await p.keyboard.press('Tab');
                    assert.ok(await p.evaluate(()=>document.activeElement && !!document.activeElement.closest('.ux-dialog')),'Tab stays inside dialog');
                    await p.keyboard.press('Escape');
                    await p.waitForFunction(()=>document.querySelectorAll('.ux-dialog').length===0,{timeout:3000});
                    assert.ok(await p.evaluate(()=>document.activeElement && document.activeElement.id==='ux-path-netflix'),
                        'Escape returns focus to opener rule control, got '+(await p.evaluate(()=>document.activeElement && (document.activeElement.id+' '+document.activeElement.textContent))));

                    await go('dns');
                    row.bottomBarReachable = await p.evaluate(()=>{
                        const controls=[...document.querySelectorAll('.ux-body button, .ux-body select, .ux-body input, .ux-body a[href]')]
                            .filter(el=>!el.disabled && el.getClientRects().length);
                        const last=controls[controls.length-1];
                        if (!last) return {ok:false,reason:'no body controls'};
                        last.scrollIntoView({block:'center'});
                        const r=last.getBoundingClientRect(), fr=document.querySelector('.ux-footer').getBoundingClientRect();
                        const hit=document.elementFromPoint(r.left+r.width/2,r.top+r.height/2);
                        return {ok:r.top>=0 && r.bottom<=innerHeight && !!hit && !hit.closest('.ux-footer') &&
                            (hit===last || last.contains(hit) || (hit.closest && hit.closest('label')===last.closest('label'))),
                            rectBottom:r.bottom,footerTop:fr.top,innerH:innerHeight};
                    });
                    assert.ok(row.bottomBarReachable.ok,prefix+' last body control reachable above footer: '+JSON.stringify(row.bottomBarReachable));

                    await p.setViewport({width:640,height:450,deviceScaleFactor:2});
                    row.zoom200 = [];
                    for (const zhash of ['home','rules','dns']) {
                        await go(zhash);
                        const zm = await p.evaluate(()=>{
                            const content=document.querySelector('.ux-body');
                            const vw=document.documentElement.clientWidth;
                            const offenders=[...document.querySelectorAll('.ux4 *')].filter(el=>{
                                if (!el.getClientRects().length || getComputedStyle(el).visibility==='hidden') return false;
                                const r=el.getBoundingClientRect();
                                return r.width>0 && (r.right>vw+2 || r.left<-2);
                            }).length;
                            return {
                                page:content.dataset.page,
                                over:content.scrollWidth-content.clientWidth,
                                offenders,
                                footerInside:(()=>{const r=document.querySelector('.ux-footer').getBoundingClientRect();return r.left>=-1 && r.right<=innerWidth+1;})(),
                                footerActionInside:[...document.querySelectorAll('.ux-footer button')].some(b=>{
                                    const r=b.getBoundingClientRect();return b.getClientRects().length>0 && r.left>=-1 && r.right<=innerWidth+1;
                                }),
                            };
                        });
                        assert.ok(zm.over<=2 && zm.offenders===0 && zm.footerInside && zm.footerActionInside,prefix+' 200% zoom reflow failed: '+JSON.stringify(zm));
                        row.zoom200.push(zm);
                    }
                    await p.setViewport({width:1280,height:900,deviceScaleFactor:1});
                    await go('home');
                    assertReadOnly(state.requests);
                    await p.setViewport({width:380,height:700});
                    // Start without the SS-08 filter and exercise the IPv6 rule list.
                    state.ipv6=true;
                    await p.goto(base+'?fixture=compact#rules',{waitUntil:'networkidle0'});
                    row.compact={};
                    async function compact(page,selector,labels,expectLong) {
                        const metrics=await p.$eval(selector,(root,labels)=>{
                            const fields=[...root.querySelectorAll('.line > span.sub')].filter(node=>
                                node.getClientRects().length && labels.includes(node.textContent.trim()));
                            return {
                                overflow:root.scrollWidth-root.clientWidth,
                                longValue:fields.some(node=>node.textContent.trim()==='未命中出口' && node.nextElementSibling.textContent.includes(
                                    '超长节点名称香港特别行政区精品专线-'.repeat(5)+'01')),
                                labels:fields.map(node=>{
                                    const range=document.createRange();
                                    range.selectNodeContents(node);
                                    return {name:node.textContent.trim(),
                                        lines:new Set([...range.getClientRects()].map(r=>Math.round(r.top))).size};
                                })
                            };
                        },labels);
                        const where=prefix+' compact '+page+' '+JSON.stringify(metrics);
                        assert.ok(metrics.labels.length && metrics.overflow<=2,where);
                        for(const name of labels) assert.ok(metrics.labels.some(label=>label.name===name),where);
                        if(expectLong) assert.ok(metrics.longValue,where);
                        for(const label of metrics.labels) assert.equal(label.lines,1,where);
                        row.compact[page]=metrics;
                    }
                    for (const hash of ['rules','welcome','status','flow','dual']) {
                        await go(hash);
                        const labels=hash==='dual' ? ['未命中出口','Netflix','节点域名仅解析 IPv4'] : ['未命中出口'];
                        await compact(hash,'.ux-body',labels,true);
                        if(hash==='rules' || (key==='hnd_full' && schema===2)) await shoot(hash==='rules'?'compact':'compact-'+hash);
                    }
                    row.exitLabelLines=row.compact.rules.labels.find(l=>l.name==='未命中出口').lines;
                    await go('nodes');
                    await p.click('#ux-node-2');
                    await compact('usage','.ux-dialog',['当前引用'],false);
                    if(key==='hnd_full' && schema===2) await shoot('compact-usage');
                    await p.keyboard.press('Escape');
                    assertReadOnly(state.requests);
                    assert.deepEqual(errors,[]);
                    report.cases.push(row);
                    console.log('PASS',prefix,row.routes.length,'pages',row.layout);
                } catch(ex) {
                    await shoot('failure');
                    console.error(prefix,await p.url(),errors.slice(0,3),(await p.evaluate(()=>document.body.innerText)).slice(-380));
                    throw ex;
                } finally {await p.close();}
            }
        }
        fs.writeFileSync(path.join(output,'ux-evidence.json'),JSON.stringify(report,null,2));
    } finally {await browser.close();server.close();}
}
module.exports={snapshot};
if(require.main===module)run().catch(e=>{console.error(e);process.exitCode=1;});
