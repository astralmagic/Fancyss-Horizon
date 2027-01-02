// Canonical diag / logs / protection pages, formState save bar, DIG quick groups and task records modal.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const {createMiniWindow} = require('./fss4_dom_harness');
const shell = require('../fancyss/res/fss4-ux');
const Nav = require('../fancyss/res/fss4-nav');

load('fss4-ux-diagnostics');
// Register lightweight stubs for the remaining canonical pages so cross-page links can be checked.
const otherPages = ['home', 'rules', 'lists', 'nodes', 'subscriptions', 'speed', 'devices', 'network', 'dns', 'system'];
shell.register(u => {
    otherPages.forEach(hash => u.page(hash, () => u.el('div', {}, Nav.PAGE_BY_HASH[hash].title)));
});

function load(file) {
    vm.runInNewContext(fs.readFileSync(require.resolve('../fancyss/res/' + file), 'utf8'), {window:{Fss4UX:shell}}, {filename:file});
}
const turns = () => new Promise(resolve => setImmediate(resolve));

function fixture(route, db = {}, schema = '2') {
    const {win, doc} = createMiniWindow({hash:'#' + route});
    Object.assign(win, {
        requestAnimationFrame(fn) { fn(); },
        scrollTo() {},
        db_ss:{ss_basic_mode:'7', ss_basic_enable:'1', ss_basic_dns_plan:'1', ...db},
        db_fss:{fss_data_schema:schema},
        Fss4Nav:Nav,
        Fss4Health:require('../fancyss/res/fss4-health'),
        Fss4Network:require('../fancyss/res/fss4-network'),
        Fss4Logs:require('../fancyss/res/fss4-logs'),
        Fss4Failover:require('../fancyss/res/fss4-failover'),
        Fss4Wblist:require('../fancyss/res/fss4-wblist'),
        Fss4Diagnostics:require('../fancyss/res/fss4-diagnostics')
    });
    win.Fss4AclEditor = require('../fancyss/res/fss4-acl-editor');
    win.Fss4Acl = require('../fancyss/res/fss4-acl');
    win.Fss4ShuntRules = require('../fancyss/res/fss4-shunt-rules');
    win.Fss4Dualstack = require('../fancyss/res/fss4-dualstack');
    win.Fss4Routes = require('../fancyss/res/fss4-routes');
    const proto = Object.getPrototypeOf(doc.body);
    if (!('isConnected' in proto)) {
        Object.defineProperty(proto, 'isConnected', {
            get() { return !!(this.ownerDocument && this.ownerDocument.documentElement.contains(this)); }
        });
    }
    doc.contains = node => doc.body.contains(node);
    const mount = doc.createElement('div');
    doc.body.appendChild(mount);
    const u = shell.create(win, mount);
    function click(text, root) {
        const node = Array.from((root || doc).querySelectorAll('button')).find(n => n.textContent === text);
        assert(node, 'missing button "' + text + '" on ' + u.route());
        assert(!node.disabled, 'button disabled: ' + text);
        node.click();
        return node;
    }
    function control(id, v, type = 'change') {
        const node = doc.getElementById('ux-' + id) || doc.getElementById(id) || doc.querySelector('[data-ux-field="' + id + '"]');
        assert(node, 'missing control ' + id);
        if (typeof v === 'boolean') node.checked = v; else node.value = v;
        const listeners = (node._listeners || []).filter(l => l.type === type);
        assert(listeners.length, id + ' listener ' + type);
        for (const l of listeners) l.fn.call(node, {target:node});
    }
    const pageH2 = () => doc.querySelector('.ux-body').querySelector('h2').textContent;
    return {win, doc, u, click, control, mount, pageH2, html:() => mount.textContent, allText:() => doc.body.textContent};
}

async function test() {
    // Canonical registrations only, exact H2 titles, no subtitles.
    for (const [hash, h2] of [['diag', '路径诊断'], ['logs', '日志'], ['protection', '故障与监测']]) {
        const f = fixture(hash);
        assert.equal(f.pageH2(), h2, hash + ' H2');
        assert.ok(!f.doc.querySelector('.ux-top').querySelector('.sub'), hash + ' no subtitle');
        assert.doesNotMatch(f.html(), /兼容管理/);
        assert.ok(!f.doc.querySelector('a.ux-compat'));
    }

    // Legacy route mapping: #dig?target=... -> diag tab=dns q=..., #fail -> protection, #main -> home open=tasks.
    {
        const r = Nav.resolveRoute('#dig?target=www.google.com');
        assert.equal(Nav.PAGE_BY_ID[r.pageId].hash, 'diag');
        assert.deepEqual(r.params, {tab:'dns', q:'www.google.com'});
        const f = fixture('diag');
        f.u.go('dig', {target:'www.example.com'});
        assert.equal(f.u.route(), 'diag');
        assert.equal(f.doc.getElementById('ux-ss_basic_dig_opt_usr').value, 'www.example.com');
        f.u.go('diag', {tab:'dns', q:'www.google.com'});
        assert.equal(f.doc.getElementById('ux-ss_basic_dig_opt_usr').value, 'www.google.com');
        assert.equal(f.u.params().tab, undefined, 'tab param consumed');
        assert.equal(f.u.params().q, undefined, 'q param consumed');
        f.click('路径检查');
        assert.equal(f.doc.getElementById('ux-diag-target') !== null, true);
        f.click('DNS 测试');
        assert.equal(f.doc.getElementById('ux-ss_basic_dig_opt_usr').value, 'www.google.com', 'tab stays after switching');
        f.click('路径检查');
        assert.ok(f.doc.getElementById('ux-diag-target'), 'switched back to path tab');
    }

    // Path check: local prediction, clean result card, auto-compute once on q, runtime read line.
    {
        const {u, click, control, doc, html} = fixture('diag');
        const acl = {ok:true, entry6:true, mainMode:7, scopeSummary:{invalidRowCount:0},
            defaultRow:{id:'default', valid:true, raw:{}, effective:{mode:7, ports:'all', udp:true, ipv6Applicable:true}},
            rows:[{id:'tv', name:'电视', valid:true, raw:{}, effective:{mode:0}}]};
        u.state.aclPreview = () => acl;
        u.state.nodes = () => [{uid:'A', name:'东京节点'}];
        u.state.pathSummary = () => [{id:'movie', name:'电影', v4:'东京节点', v6:'拒绝', valid:true}];
        let hits = 0;
        u.state.pathCompiler = () => ({traceDualstackDomain(q) {
            hits++;
            assert.equal(q.domain, 'video.example');
            return {ipv4:{family:'4', entered:true, ruleId:'movie', path:['A'], action:'proxy'}, ipv6:null};
        }});
        u.go('diag', {q:'video.example', device:'default', family:'4'});
        assert.equal(hits, 1, 'auto-computed once on q');
        const box = doc.getElementById('ux-diag-result');
        assert.ok(box);
        assert.match(box.textContent, /检查结果/);
        assert.match(box.textContent, /配置推算/);
        assert.match(box.textContent, /东京节点/);
        assert.match(box.textContent, /按当前配置估算的结果/);
        assert.doesNotMatch(box.textContent, /证据层级|基线预测|默认基线预测|草稿预测|本地只读计算|代表域名材料|未提交/);
        assert.match(box.textContent, /分流规则/);
        assert.match(box.textContent, /设备规则/);
        assert.match(box.textContent, /黑白名单/);
        assert.doesNotMatch(box.textContent, /运行详情|本地阈值演练|查看合集/);
        assert.equal(u.items().length, 0);

        control('diag-device', 'tv');
        click('检查路径');
        assert.match(html(), /已绕过，未进入分流/);

        // Runtime read-only observation line.
        let reads = 0;
        u.win.Fss4Transport = {observe(method) {
            reads++;
            assert.equal(method, 'runtime-read');
            return Promise.resolve({kind:'fixture'});
        }};
        u.win.Fss4Overview = {runtimeReadback() {
            return {owner:true, order:'matched', sampledAt:Math.floor(Date.now() / 1000),
                metrics:{rssKiB:51200, uptime:60}, traffic:{targets:3, upload:1024, download:2048}};
        }};
        u.render();
        click('读取运行状态');
        await turns();
        assert.equal(reads, 1);
        assert.match(html(), /服务运行中/);
        assert.match(html(), /内存 50\.0 MB/);
        assert.match(html(), /下载 2 KB/);
        assert.doesNotMatch(html(), /设备回读|证据层级/);
        assert.equal(u.items().length, 0);
    }

    // DNS test tab: quick group buttons query immediately via sampleDns, clean result & retry.
    {
        const {u, click, control, html} = fixture('diag');
        u.evidence = () => ({loadedRevision:12, dnsPlan:'1'});
        const calls = [];
        let mode = 'ok';
        u.state.sampleDns = (host, type) => {
            calls.push([host, type]);
            const base = {schema:1, kind:'dns-sample', group:'custom', type:type, writes:0, loadedRevision:12,
                sampledAt:Math.floor(Date.now() / 1000), upstream:'external', plan:'1', count:2, elapsedMs:48, result:'ok', aliases:null};
            if (mode === 'timeout') return Promise.resolve({...base, result:'timeout', count:0, elapsedMs:null});
            return Promise.resolve(base);
        };
        u.go('diag', {tab:'dns'});
        assert.match(html(), /快捷测试：/);
        for (const label of ['CDN', 'Apple 中国', 'Google 中国', 'GFWList', 'CHNList']) assert.ok(html().includes(label));
        assert.match(html(), /查询域名/);
        assert.doesNotMatch(html(), /在路由器上真实查询|执行 DIG/);
        click('Apple 中国');
        assert.deepEqual(calls[0], ['www.apple.com.cn', 'A']);
        await turns();
        assert.match(html(), /www\.apple\.com\.cn/);
        assert.match(html(), /查询成功 · 48 ms/);
        assert.match(html(), /使用的 DNS/);
        assert.match(html(), /应答记录/);
        assert.match(html(), /TTL/);
        assert.match(html(), /DNS 设置/);
        assert.match(html(), /查看 DNS 日志/);

        mode = 'timeout';
        click('开始查询');
        await turns();
        assert.match(html(), /查询失败/);
        assert.ok(Array.from(u.win.document.querySelectorAll('button')).some(b => b.textContent === '重试'));
        assert.doesNotMatch(html(), /加载 DNS|应用 DNS|SECRET/);
    }

    // Logs: real masked lines in DOM and export, no non-filtering task dropdown, tabName consumed.
    {
        const {win, u, click, doc, html, pageH2} = fixture('logs');
        const calls = [];
        win.fetch = async path => {
            calls.push(path);
            return {status:200, text:async () => '【20261222 12:00:01】：登录成功 token=credential-private https://example.invalid/subscribe/PRIVATE_PATH\n使用UA：PRIVATE_AGENT\n【20261222 12:00:02】：订阅检查完成'};
        };
        u.go('logs');
        await turns(); await turns();
        assert.equal(pageH2(), '日志');
        assert.match(html(), /12:00:01/);
        assert.match(html(), /登录成功/);
        assert.doesNotMatch(html(), /PRIVATE_PATH|PRIVATE_AGENT|credential-private|定位任务|下载脱敏记录|返回记录|记录与回退/);
        assert.deepEqual(calls, ['/_temp/ss_log.txt']);
        let downloaded = null;
        win.Blob = Blob;
        win.URL = {createObjectURL(blob) { downloaded = blob; return 'blob:local'; }, revokeObjectURL() {}};
        click('导出日志');
        assert.ok(downloaded);
        const text = await downloaded.text();
        assert.match(text, /登录成功/);
        assert.doesNotMatch(text, /PRIVATE_PATH|PRIVATE_AGENT|credential-private/);
        assert.match(html(), /日志文件已开始下载/);
        click('暂停刷新');
        assert.match(html(), /已暂停/);
        click('国内历史');
        await turns(); await turns();
        assert.equal(calls[calls.length - 1], '/_temp/ssc_status.txt');
        u.go('logs', {tabName:'dig'});
        assert.equal(u.params().tabName, undefined);
        const digTab = Array.from(doc.querySelectorAll('button')).find(b => b.textContent === 'DNS 日志');
        assert.match(digTab.getAttribute('class'), /primary/);
    }

    // Logs task/notice param genuinely filters log lines, consumed once, clearable.
    {
        const {win, u, click, html} = fixture('logs');
        win.fetch = async () => ({status:200, text:async () =>
            '【20261222 12:00:01】：任务 AB12CD34 开始\n【20261222 12:00:02】：其他设备流量\n【20261222 12:00:03】：任务 AB12CD34 完成'});
        u.go('logs', {notice:'AB12CD34'});
        await turns(); await turns();
        assert.equal(u.params().notice, undefined);
        assert.equal(u.params().task, undefined);
        assert.match(html(), /筛选任务号：AB12CD34/);
        assert.match(html(), /任务 AB12CD34 开始/);
        assert.match(html(), /任务 AB12CD34 完成/);
        assert.doesNotMatch(html(), /其他设备流量/);
        click('清除筛选');
        await turns();
        assert.match(html(), /其他设备流量/);
        u.go('logs', {task:'ZZ99NOTFOUND'});
        await turns(); await turns();
        assert.doesNotMatch(html(), /任务 AB12CD34 开始/);
        assert.match(html(), /0 条/);
    }

    load('fss4-ux-tasks');
    async function connectPolicy(win, u, saveFailover) {
        win.crypto = require('node:crypto').webcrypto;
        const storage = new Map();
        win.sessionStorage = {getItem:k=>storage.get(k), setItem:(k,v)=>storage.set(k,v), removeItem:k=>storage.delete(k)};
        win.$ = {ajax:opts => opts.success({result:[Object.assign({}, win.db_ss, win.db_fss)]})};
        win.Fss4Transport = {createRouterTransport:() => ({
            probe:async()=>({ok:true, hasSessionToken:true, guardState:'unchanged'}),
            createDraftSessionOpts:()=>({}), saveFailover
        })};
        win.Fss4Drafts = {createDraftSession:()=>({probeChannel:()=>({ok:true}), getVersions:()=>({})})};
        u.state.checkTransport('protection');
        await turns();
        return storage;
    }

    for (const schema of ['1','2']) {
        const {win, u, doc, click, control} = fixture('protection', {ss_failover_enable:'0'}, schema);
        Object.assign(schema === '2' ? win.db_fss : win.db_ss, schema === '2' ?
            {fss_node_failover_backup:'8', fss_node_failover_identity:'gone'} :
            {ss_failover_s4_3:'8', ss_failover_node_identity:'gone'});
        const requests = [];
        const storage = await connectPolicy(win, u, async p => {
            requests.push(p);
            return {requestId:p.requestId, ok:false, writes:null};
        });
        const field = doc.getElementById('ux-ss_failover_s4_3');
        assert.match(field.textContent, /原备用需重新核对/);
        control('ss_failover_s4_3', '');
        click('保存'); await turns();
        assert.equal(requests.length, 1);
        assert.equal(requests[0].fields[schema === '2' ? 'fss_node_failover_backup' : 'ss_failover_s4_3'], '');
        const id = requests[0].requestId;
        assert.equal(JSON.parse(storage.get('fss4.ux.pending.v1')).id, id);
        assert.equal(u.state.receipts()[0].id,id);
        assert.equal(u.state.canSavePolicy(),false);
        u.state.openTasksModal(id);
        assert.ok(doc.querySelector('[data-task-id="'+id+'"]'));
        u.close();
        win.Fss4Transport.queryViaHttp = async rid => {
            assert.equal(rid,id);
            return {kind:'response',data:{requestId:rid,state:'saved_only'}};
        };
        await u.state.queryOriginal();
        assert.equal(storage.size,0);
        assert.equal(requests.length,1);
    }
    // Protection: page-local formState, clean save bar only when dirty, leave guard, one failover.save + chained checks.
    for (const schema of ['1', '2']) {
        const {win, u, click, control, doc, html, mount} = fixture('protection', {ss_failover_enable:'1'}, schema);
        assert.match(html(), /监测模式/);
        assert.match(html(), /提醒条件/);
        assert.match(html(), /检测设置/);
        assert.match(html(), /关闭/);
        assert.match(html(), /仅提醒/);
        assert.match(html(), /发现异常时提醒你，不会自动更换节点。/);
        assert.match(html(), /连续检测失败/);
        assert.match(html(), /近期失败次数较多/);
        assert.match(html(), /平均延迟过高/);
        assert.match(html(), /备用节点/);
        assert.match(html(), /历史记录上限/);
        assert.doesNotMatch(html(), /自动处理|未授权|本地阈值演练|合并|原「|保存故障策略/);
        assert.equal(u.items().length, 0, 'no global session edits');
        const saveSlot = () => mount.querySelector('[data-ux-savebar="protection"]');
        assert.ok(!saveSlot().querySelector('.ux-savebar'), 'save bar hidden when clean');
        assert.equal(doc.querySelector('.ux-footer').hidden, true, 'global footer hidden when clean');

        control('ss_failover_s1', '4');
        assert.ok(saveSlot().querySelector('.ux-savebar'), 'save bar appears when dirty');
        assert.ok(doc.getElementById('ux-ss_basic_interval'));
        assert.ok(doc.getElementById('ux-ss_failover_s5'));
        assert.ok(doc.getElementById('ux-ss_basic_furl'));
        assert.ok(doc.getElementById('ux-ss_basic_curl'));

        // Leave guard triggers via canonical key `protection`.
        u.go('diag');
        assert.equal(u.route(), 'protection', 'stay on dirty protection');
        assert.match(doc.querySelector('.ux-dialog').textContent, /放弃未保存的更改/);
        click('继续编辑');
        assert.ok(saveSlot().querySelector('.ux-savebar'));

        // Enable auto handling must never be submitted: save sends failover.save with s5/interval and s1.
        control('ss_basic_interval', '5');
        control('ss_failover_s5', '2000');
        control('ss_basic_furl', 'http://cp.cloudflare.com');
        const saves = [], nativeCalls = [];
        await connectPolicy(win, u, payload => {
            saves.push(JSON.parse(JSON.stringify(payload)));
            return Promise.resolve({ok:true, readbackVerified:true, requestId:payload.requestId, schema:payload.schema,
                backupUid:payload.backupUid, writes:Object.keys(payload.fields).length, appliedKeys:Object.keys(payload.fields)});
        });
        u.state.nativeAction = spec => { nativeCalls.push(JSON.parse(JSON.stringify({action:spec.action, params:spec.params, confirm:spec.confirm}))); if (spec.onSuccess) spec.onSuccess(); };
        click('保存');
        await turns(); await turns(); await turns();
        assert.equal(saves.length, 1);
        assert.equal(saves[0].schema, Number(schema));
        assert.equal(saves[0].backupUid, null);
        assert.equal(saves[0].fields.ss_failover_s1, '4');
        assert.equal(saves[0].fields.ss_failover_s5, '2000');
        assert.equal(saves[0].fields.ss_basic_interval, '5');
        assert.equal(saves[0].fields.ss_failover_enable, undefined, 'untouched enable not rewritten');
        assert.ok(!('ss_failover_s4_1' in saves[0].fields) && !('ss_failover_s4_2' in saves[0].fields));
        assert.ok(!('ss_basic_furl' in saves[0].fields));
        assert.equal(nativeCalls.length, 1);
        assert.deepEqual(nativeCalls[0], {action:'checks', params:{ss_basic_furl:'http://cp.cloudflare.com'}, confirm:false});
        assert.ok(!saveSlot().querySelector('.ux-savebar'), 'draft cleared after save');
        assert.match(html(), /故障与监测设置已保存|已保存/);
        assert.doesNotMatch(html(), /回读|预检/);

        // Disabling sets ss_failover_enable 0 and can save without failover.save-only validation issues.
        click('关闭');
        saves.length = 0;
        click('保存');
        await turns(); await turns();
        assert.equal(saves[0].fields.ss_failover_enable, '0');
        assert.equal(saves[0].fields.ss_basic_interval, undefined);
    }

    // Protection direct-only failover.save save (no URL change) toasts clean message.
    {
        const {win, u, click, control, html} = fixture('protection', {ss_failover_enable:'0'}, '2');
        await connectPolicy(win, u, payload => {
            return Promise.resolve({ok:true, readbackVerified:true, requestId:payload.requestId});
        });
        u.state.nativeAction = () => assert.fail('nativeAction must not run when only policy fields changed');
        control('ss_failover_s1', '5');
        click('保存');
        await turns(); await turns();
        assert.match(html(), /故障与监测设置已保存/);
        assert.doesNotMatch(html(), /回读/);
    }

    // Focus param consumed on protection.
    {
        const {u, doc} = fixture('protection');
        u.go('protection', {focus:'ss_basic_interval'});
        await turns();
        assert.equal(u.params().focus, undefined);
        assert.ok(doc.getElementById('ux-ss_basic_interval'));
    }

    // Manual switch header button calls workspace manualFailover via nativeAction with speed sample.
    {
        const node = i => Buffer.from(JSON.stringify({_schema:2, _id:String(i), _identity:'unit' + i, type:'4', name:'Node' + i})).toString('base64');
        const db = {ss_basic_mode:'2', ss_basic_enable:'1', ss_basic_proxy_ipv6:'0'};
        const {win, u, click} = fixture('protection', db, '2');
        Object.assign(win.db_fss, {fss_node_current:'1', fss_node_current_identity:'unit1', fss_node_order:'1,2',
            fss_node_1:node(1), fss_node_2:node(2), fss_node_failover_backup:'2', fss_node_failover_identity:'local:unit2'});
        // Compute expected uid via network extractor so identity matches exactly.
        const raw = win.Fss4Network.extractNodesFromKv(Object.assign({}, win.db_ss, win.db_fss), {schema:2, edition:'full'});
        const target = raw.filter(n => n.locator === 2)[0];
        win.db_fss.fss_node_failover_identity = target.uid;
        win.db_fss.fss_node_current_identity = raw.filter(n => n.locator === 1)[0].identity || target.uid;
        // fss_node_current_identity must match before.identity; set node _identity without prefix.
        win.db_fss.fss_node_current_identity = 'unit1';
        const D = win.Fss4Dualstack;
        const targetIdent = {id:'2', uid:target.uid, source:target.source, identity:target.identity,
            blob:D.sha256Hex(win.db_fss.fss_node_2)};
        const spec = {state:'done', requestId:'SP_12345678', url:'gstatic', at:Math.floor(Date.now() / 1000), total:1, completed:1,
            results:[{id:'2', binding:D.sha256Hex(JSON.stringify([targetIdent.id, targetIdent.uid, targetIdent.source, targetIdent.identity, targetIdent.blob])),
                status:'ok', ms:31}]};
        u.state.speedRequest = () => Promise.resolve(spec);
        const nativeCalls = [];
        u.state.nativeAction = s => { nativeCalls.push(s); };
        click('切换到备用节点');
        await turns(); await turns();
        assert.equal(nativeCalls.length, 1, 'valid speed sample triggers exactly one background manualFailover action');
        const nativeSpec = nativeCalls[0];
        assert.equal(nativeSpec.action, 'manualFailover');
        assert.equal(nativeSpec.confirm, false);
        assert.equal(nativeSpec.label, '切换备用节点');
        assert.equal(nativeSpec.title, '切换到备用节点');
        assert.equal(nativeSpec.params.target.id, '2');
        assert.equal(nativeSpec.params.before.id, '1');
        assert.equal(nativeSpec.params.sample, 'SP_12345678');
        assert.ok(nativeSpec.details.textContent.indexOf('短暂中断') >= 0, 'manual failover impact text in details');
        assert.doesNotMatch(nativeSpec.details.textContent + ' ' + nativeSpec.label + ' ' + nativeSpec.title, /请确认|确认后继续|确认切换/);
        assert.equal(nativeSpec.canSwitch(), true);
        win.db_fss.fss_node_failover_identity = 'changed-plan';
        assert.equal(nativeSpec.canSwitch(), false, 'plan change invalidates pending manual switch');
    }

    // Manual switch entry guard: unqualified/stale speed samples never dispatch nativeAction.
    for (const badSample of [
        {state:'idle', requestId:'', url:'gstatic', at:Math.floor(Date.now()/1000), total:0, completed:0, results:[]},
        (() => { const staleAt = Math.floor(Date.now()/1000) - 1000; return {state:'done', requestId:'SP_12345678', url:'gstatic', at:staleAt, total:1, completed:1, results:[]}; })()
    ]) {
        const node = i => Buffer.from(JSON.stringify({_schema:2, _id:String(i), _identity:'unit' + i, type:'4', name:'Node' + i})).toString('base64');
        const {win, u, click, doc} = fixture('protection', {ss_basic_mode:'2', ss_basic_enable:'1', ss_basic_proxy_ipv6:'0'}, '2');
        Object.assign(win.db_fss, {fss_node_current:'1', fss_node_current_identity:'unit1', fss_node_order:'1,2',
            fss_node_1:node(1), fss_node_2:node(2), fss_node_failover_backup:'2', fss_node_failover_identity:'placeholder'});
        const raw = win.Fss4Network.extractNodesFromKv(Object.assign({}, win.db_ss, win.db_fss), {schema:2, edition:'full'});
        const target = raw.filter(n => n.locator === 2)[0];
        win.db_fss.fss_node_failover_identity = target.uid;
        const D = win.Fss4Dualstack;
        badSample.results = [{id:'2', binding:D.sha256Hex(JSON.stringify([target.id || '2', target.uid, target.source, target.identity, D.sha256Hex(win.db_fss.fss_node_2)])), status:'ok', ms:31}];
        let called = 0;
        u.state.speedRequest = () => Promise.resolve(badSample);
        u.state.nativeAction = () => { called++; };
        click('切换到备用节点');
        await turns(); await turns();
        assert.equal(called, 0, 'invalid or stale speed sample never calls nativeAction');
        assert.match(doc.body.textContent, /请先测速/);
        u.closeAllModals();
    }

    // Real nativeAction: manualFailover runs silent preview -> confirm in background without a confirmation card.
    {
        const node = i => Buffer.from(JSON.stringify({_schema:2, _id:String(i), _identity:'unit' + i, type:'4', name:'Node' + i})).toString('base64');
        const {win, u, click, doc} = fixture('protection', {ss_basic_mode:'2', ss_basic_enable:'1', ss_basic_proxy_ipv6:'0'}, '2');
        Object.assign(win.db_fss, {fss_node_current:'1', fss_node_current_identity:'unit1', fss_node_order:'1,2',
            fss_node_1:node(1), fss_node_2:node(2), fss_node_failover_backup:'2', fss_node_failover_identity:'placeholder'});
        const raw = win.Fss4Network.extractNodesFromKv(Object.assign({}, win.db_ss, win.db_fss), {schema:2, edition:'full'});
        const target = raw.filter(n => n.locator === 2)[0];
        win.db_fss.fss_node_failover_identity = target.uid;
        const D = win.Fss4Dualstack;
        const targetIdent = {id:'2', uid:target.uid, source:target.source, identity:target.identity, blob:D.sha256Hex(win.db_fss.fss_node_2)};
        const spec = {state:'done', requestId:'SP_87654321', url:'gstatic', at:Math.floor(Date.now()/1000), total:1, completed:1,
            results:[{id:'2', binding:D.sha256Hex(JSON.stringify([targetIdent.id, targetIdent.uid, targetIdent.source, targetIdent.identity, targetIdent.blob])), status:'ok', ms:31}]};
        const fs = require('node:fs'), vm = require('node:vm');
        const tasksSrc = fs.readFileSync(require.resolve('../fancyss/res/fss4-ux-tasks.js'), 'utf8');
        let plugin;
        vm.runInNewContext(tasksSrc, {window: {Fss4UX: {register(fn) { plugin = fn; }}}});
        plugin(u);
        u.state.speedRequest = () => Promise.resolve(spec);
        win.crypto = require('node:crypto').webcrypto;
        u.readSnapshot = (w, ok) => ok(w.db_ss, w.db_fss);
        win.$ = {ajax(opts) { opts.success({result: [Object.assign({}, win.db_ss)]}); }};

        const projKeys = ('ss_basic_mode ss_basic_enable ss_basic_shunt_unified ss_basic_shunt_ingress_mode ' +
            'ss_basic_shunt_default_node ss_basic_shunt_default_node_identity ss_basic_shunt_default_dialer_node ' +
            'ss_basic_shunt_default_dialer_node_identity ss_basic_shunt_rules ss_basic_shunt_custom_presets ' +
            'ss_basic_proxy_ipv6 ss_basic_proxy_ipv6_outbound ss_basic_proxy_ipv6_node ss_basic_dns_plan ssconf_basic_node ' +
            'fss_node_current fss_node_current_identity fss_node_order fss_node_failover_backup fss_node_failover_identity ' +
            'ss_failover_enable ss_basic_block_webrtc ss_basic_block_webrtc_action ss_basic_block_webrtc_node ss_basic_block_webrtc_node_identity').split(' ');
        const hashNow = () => D.sha256Hex(projKeys.map(k => {
            const v = k.indexOf('fss_') === 0 ? win.db_fss[k] : win.db_ss[k];
            return String(v == null ? '' : v) + '\n';
        }).join(''));

        const wire = [], previewResolvers = [];
        win.Fss4Transport = {createRouterTransport() {
            return {
                close() {},
                nativeAction(verb, data) {
                    wire.push({verb, data});
                    if (verb === 'preview') return new Promise(resolve => previewResolvers.push(() => resolve({state: 'ready', writes: 0, requestId: data.requestId, action: data.action})));
                    if (verb === 'confirm') {
                        win.db_fss = Object.assign({}, win.db_fss, {fss_node_current: String(data.params.target.id)});
                        return Promise.resolve({state: 'applied', action: 'manualFailover', requestId: data.requestId, schema: 2, savedHash: hashNow()});
                    }
                    return Promise.resolve({});
                }
            };
        }};

        click('切换到备用节点');
        await turns(); await turns(); await turns();
        assert.deepEqual(wire.map(w => w.verb), ['preview'], 'preview sent once without confirm card');
        assert.equal(u.progress.active(), true, 'progress card active during manual failover preview');
        previewResolvers[0]();
        await turns(); await turns(); await turns(); await turns();
        assert.deepEqual(wire.map(w => w.verb), ['preview', 'confirm'], 'confirm sent once automatically after preview');
        assert.equal(wire[0].data.requestId, wire[1].data.requestId);
        assert.equal(wire[1].data.params.target.id, '2');
        assert.equal(wire[1].data.params.sample, 'SP_87654321');
        assert.equal(u.progress.state(), 'success');
        assert.match(doc.querySelector('[data-ux-task-float]').textContent, /已生效/);
        assert.equal(doc.querySelectorAll('.ux-dialog').length, 0, 'no confirmation dialog remains after background switch');
        assert.equal(win.db_fss.fss_node_current, '2');
    }

    // Tasks modal: task records, guard recovery delegation, pending query, auto-open via #main.
    {
        const {u, doc, click} = fixture('home');
        let queried = 0, guardClicks = 0;
        u.state.queryOriginal = () => { queried++; };
        u.state.receipts = () => [{id:'P1', title:'DNS 方案', at:Date.now(), result:'结果未知', pending:true},
            {id:'D2', title:'分流出口', at:Date.now(), status:'applied', result:'已生效'},
            {id:'R3', title:'工作台配置', at:Date.now(), status:'restored', result:'操作失败，已恢复原配置。'},
            {id:'S4', title:'DNS', at:Date.now(), status:'saved_only', savedRevision:3, loadedRevision:2, result:'尚未加载'}];
        u.state.guardBanner = () => u.row(u.el('span', {}, '写入保护已开启'),
            u.btn('核对保护状态', () => { guardClicks++; }, 'sm primary'));
        u.state.openTasksModal();
        const dialog = () => doc.querySelector('.ux-dialog');
        assert.equal(dialog().querySelector('h2').textContent, '任务与恢复');
        assert.match(dialog().textContent, /配置保护中/);
        assert.match(dialog().textContent, /上次修改未能确认是否完成。为避免配置出错，已暂时锁定修改功能。/);
        assert.match(dialog().textContent, /有一项操作尚未确认结果/);
        assert.match(dialog().textContent, /技术详情/);
        assert.match(dialog().textContent, /已生效/);
        assert.doesNotMatch(dialog().textContent, /Fail-Closed|guard\.json|定位日志|复查路径|返回记录/);
        click('查询结果', dialog());
        assert.equal(queried, 1);
        click('检查并恢复', dialog());
        assert.equal(guardClicks, 1, 'delegated to existing guard button');
        const cardIds = Array.from(dialog().querySelectorAll('[data-task-id]')).map(n => n.getAttribute('data-task-id'));
        assert.deepEqual(cardIds, ['P1', 'D2', 'R3', 'S4'], 'every task card exposes data-task-id');
        const rollback = dialog().querySelector('[data-task-id="R3"]').textContent;
        assert.match(rollback,/已回滚/);
        assert.doesNotMatch(rollback,/已保存|已加载/);
        assert.match(dialog().querySelector('[data-task-id="S4"]').textContent,/已保存.*v3.*v2/);
        assert.equal(dialog().querySelectorAll('.hl').length, 0, 'no highlight without taskId');
        click('关闭', dialog());
        assert.ok(!doc.querySelector('.ux-dialog'));

        // Optional taskId highlights and focuses the matching card; unknown id is harmless.
        u.state.openTasksModal('D2');
        const hit = dialog().querySelector('[data-task-id="D2"]');
        assert.ok(hit && hit.className.split(/\s+/).includes('hl'), 'matching task card highlighted');
        assert.equal(dialog().querySelectorAll('.hl').length, 1, 'only one card highlighted');
        assert.equal(doc.activeElement, hit, 'matching task card focused');
        u.state.openTasksModal('NO_SUCH_TASK');
        assert.ok(dialog(), 'unknown taskId still opens list');
        assert.equal(dialog().querySelectorAll('.hl').length, 0, 'unknown taskId highlights nothing');
        u.state.openTasksModal();
        assert.equal(dialog().querySelector('h2').textContent, '任务与恢复');
        assert.equal(dialog().querySelectorAll('.hl').length, 0);
        u.closeAllModals();

        // Legacy #main -> home?open=tasks auto-opens modal.
        u.go('main');
        assert.equal(u.route(), 'home');
        assert.ok(dialog(), 'auto-opened tasks modal on legacy main');
        assert.equal(dialog().querySelector('h2').textContent, '任务与恢复');
    }

    console.log('UX-H canonical diagnostics, logs, protection and task modal tests passed');
    process.exit(0);
}
test().catch(e => { console.error(e && e.stack || String(e)); process.exit(1); });
