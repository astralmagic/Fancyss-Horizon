'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const {createMiniWindow} = require('./fss4_dom_harness');
const shell = require('../fancyss/res/fss4-ux');
const D = require('../fancyss/res/fss4-dns-config');
const Nav = require('../fancyss/res/fss4-nav');
const Wblist = require('../fancyss/res/fss4-wblist');
vm.runInNewContext(fs.readFileSync(require.resolve('../fancyss/res/fss4-ux-fields'), 'utf8'), {window:{Fss4UX:shell}});
vm.runInNewContext(fs.readFileSync(require.resolve('../fancyss/res/fss4-ux-network'), 'utf8'), {window:{Fss4UX:shell}});

const defaults = Object.fromEntries(D.FIELD_INVENTORY.map(f => [f.key, f.defaultValue]));
const nodes = ['1', '2'].map(id => ({id, name:'Node ' + id, uid:'local:n' + id, source:'local', identity:'n' + id, shunt:true}));

function open(route, overrides, opts = {}) {
    const {win, doc} = createMiniWindow({hash:'#' + route});
    const reads = [];
    Object.assign(win, {
        Fss4Nav:Nav, Fss4Acl:require('../fancyss/res/fss4-acl'), Fss4AclEditor:require('../fancyss/res/fss4-acl-editor'),
        Fss4DnsConfig:D, Fss4Wblist:Wblist, Fss4Dualstack:require('../fancyss/res/fss4-dualstack'),
        db_ss:Object.assign({}, defaults, {ss_basic_mode:'7', ss_basic_enable:'1', ss_basic_dns_plan:'1',
            ss_basic_shunt_unified:'1', ss_basic_proxy_ipv6:'0'}, overrides || {}),
        db_fss:Object.assign({fss_data_schema:opts.schema === 1 ? '1' : '2'}, opts.schema === 1 ? {} : {fss_node_1:'blob1', fss_node_2:'blob2'}),
        PKG_TYPE:opts.lite ? 'lite' : 'full',
        clientList:opts.clientList || [],
        requestAnimationFrame(fn) { fn(); },
        scrollTo() {},
        XMLHttpRequest:class {
            constructor() { this.headers = {}; }
            open(method, url) { this.method = method; this.url = url; }
            setRequestHeader(k, v) { this.headers[k] = v; }
            send(body) { this.body = body; reads.push(this); }
            finish(value) { this.status = 200; this.responseText = JSON.stringify(value === undefined ? {} : {result:[value]}); this.onload(); }
            fail() { this.status = 500; this.onerror(); }
        }
    });
    doc.contains = n => doc.body.contains(n);
    const mount = doc.createElement('div');
    doc.body.appendChild(mount);
    const u = shell.create(win, mount);
    u.state.nodes = () => nodes;
    u.state.pathModel = () => ({nodes, mode:'7', sources:[], rules:[]});
    function control(id) {
        const n = doc.getElementById('ux-' + id);
        assert(n, 'missing control ' + id + ' on ' + u.route());
        return n;
    }
    function edit(id, value, event) {
        const node = control(id);
        assert(!node.disabled, 'disabled ' + id);
        if (typeof value === 'boolean') node.checked = value;
        else node.value = value;
        const type = event || 'change';
        const listeners = node._listeners.filter(x => x.type === type);
        assert(listeners.length > 0, 'missing listener ' + id + ' for ' + type);
        for (const l of listeners) l.fn.call(node, {target:node, type});
    }
    function clickText(title, scope) {
        const root = scope || doc;
        const n = Array.from(root.querySelectorAll('button')).find(b => b.textContent === title || b.getAttribute('aria-label') === title);
        assert(n, 'missing button ' + title + ' on ' + u.route() + ' text=' + doc.body.textContent.slice(-400));
        assert(!n.disabled, 'button disabled: ' + title);
        n.click();
        return n;
    }
    function clickIn(container, text) {
        const n = Array.from(container.querySelectorAll('button')).find(b => b.textContent === text);
        assert(n, 'missing button in container: ' + text);
        n.click();
    }
    function saveBarEl() { return doc.querySelector('[data-ux-savebar] .ux-savebar'); }
    function savePage() {
        const bar = doc.querySelector('[data-ux-savebar]');
        assert(bar, 'no savebar wrapper');
        const btn = bar.querySelector('button.primary');
        assert(btn, 'no save button in savebar');
        assert(!btn.disabled, 'save button disabled');
        btn.click();
    }
    function dialogText() {
        const dlg = doc.querySelector('.ux-dialog');
        return dlg ? dlg.textContent : '';
    }
    return {u, doc, win, mount, reads, control, edit, clickText, clickIn, saveBarEl, savePage, dialogText,
        advance:ms => win.scheduler.advance(ms || 0)};
}

function assertCleanCopy(doc, context) {
    const txt = doc.body.textContent;
    assert(!doc.querySelector('a.ux-compat'), context + ': compat link rendered');
    assert(!/view=classic/.test(doc.body.innerHTML), context + ': view=classic in DOM');
    for (const bad of ['兼容管理', '预检', '回读', '草稿', 'ACL', '跟随主模式', '绕过代理', '已取消', '集中在一页', '旧版',
        '统一出口', '建议代理', '建议直连', '建议动作', '仅预览', '当前连接未开放直接写入', '当前设置下不可用', '版本号', '证据层级', '（推荐）']) {
        assert(!txt.includes(bad), context + ': forbidden text ' + bad);
    }
    assert.equal(doc.querySelectorAll('.ux-top .sub').length, 0, context + ': page header has subtitle');
    assert.equal(doc.querySelector('.ux-footer').hidden, true, context + ': global footer visible');
}

const tv = {
    ss_acl_default_mode:'0', ss_acl_default_ports:'22,80,443', ss_acl_default_udp:'0', ss_acl_default_quic:'1',
    ss_acl_ip_1:'192.168.50.10', ss_acl_mac_1:'AA:BB:CC:00:00:01', ss_acl_name_1:'TV客厅',
    ss_acl_match_1:'mac', ss_acl_mode_1:'7', ss_acl_port_1:'all', ss_acl_udp_1:'0', ss_acl_quic_1:'1'
};

// 1. Canonical registrations, titles, legacy route mapping.
{
    assert.deepEqual(['lists', 'devices', 'network', 'dns'].map(h => Nav.PAGE_BY_HASH[h].title),
        ['黑白名单', '设备访问控制', 'IPv6 与防泄漏', 'DNS 与解析']);
    assert.equal(Nav.resolveRoute('#wan?field=ss_wan_white_ip').pageId, 'ip-lists');
    assert.equal(Nav.resolveRoute('#wan?kind=white').pageId, 'ip-lists');
    assert.equal(Nav.resolveRoute('#acl?device=acl_1').pageId, 'device-access');
    assert.equal(Nav.resolveRoute('#dual').pageId, 'network-family');
    assert.equal(Nav.resolveRoute('#dual?field=ss_basic_proxy_ipv6_outbound').params.focus, 'ss_basic_proxy_ipv6_outbound');
    assert.equal(Nav.resolveRoute('#rtc').params.focus, 'rtc');
    assert.equal(Nav.resolveRoute('#china').params.engine, 'china');
    assert.equal(Nav.resolveRoute('#smart').params.engine, 'smart');

    const titles = {lists:'黑白名单', devices:'设备访问控制', network:'IPv6 与防泄漏', dns:'DNS 与解析'};
    for (const r of Object.keys(titles)) {
        const ctx = open(r, {ss_basic_enable:'0'});
        assert.equal(ctx.u.route(), r);
        assert.equal(ctx.doc.querySelector('.ux-body h2').textContent, titles[r]);
        assertCleanCopy(ctx.doc, r);
    }
    const redir = open('dns');
    redir.u.go('wan');
    assert.equal(redir.u.route(), 'lists');
    redir.u.go('acl');
    assert.equal(redir.u.route(), 'devices');
    redir.u.go('dual');
    assert.equal(redir.u.route(), 'network');
    redir.u.go('rtc');
    assert.equal(redir.u.route(), 'network');
    redir.u.go('china');
    assert.equal(redir.u.route(), 'dns');
    redir.u.go('smart');
    assert.equal(redir.u.route(), 'dns');
}

// 2. Lists direct edit, live status, list save payload and limits.
{
    const b64 = s => Buffer.from(s, 'utf8').toString('base64');
    const ctx = open('lists', {ss_wan_white_domain:b64('direct.example\n'), ss_wan_white_ip:b64('10.0.0.0/8\n')}, {schema:1});
    assert.equal(ctx.doc.querySelectorAll('textarea').length, 4);
    assert.equal(ctx.control('ss_wan_white_domain').value, 'direct.example\n');
    assert.match(ctx.doc.body.textContent, /匹配顺序：设备规则 → 黑白名单 → 分流规则/);
    assert.match(ctx.doc.getElementById('ux-lists-status').textContent, /格式检查通过/);
    assert.equal(ctx.saveBarEl(), null);
    assertCleanCopy(ctx.doc, 'lists clean');

    ctx.edit('ss_wan_white_domain', 'direct.example\nproxy.example\n', 'input');
    ctx.edit('ss_wan_black_domain', 'proxy.example', 'input');
    assert.match(ctx.doc.getElementById('ux-lists-status').textContent, /重复域名.*proxy\.example.*优先直连生效/);
    assert(ctx.saveBarEl(), 'dirty lists savebar missing');
    const tasks = [];
    ctx.u.state.nativeAction = spec => { tasks.push(spec); if (spec.onSuccess) spec.onSuccess(); return Promise.resolve(); };
    ctx.savePage();
    assert.equal(tasks.length, 1);
    assert.equal(ctx.doc.querySelectorAll('.ux4-mask').length, 0, 'list save opens no preview modal');
    assert.equal(tasks[0].action, 'list');
    assert.equal(tasks[0].confirm, false);
    assert.equal(tasks[0].label, '保存并生效');
    assert.deepEqual(tasks[0].params.whiteDomain, ['direct.example', 'proxy.example']);
    assert.deepEqual(tasks[0].params.blackDomain, ['proxy.example']);
    assert.doesNotMatch(tasks[0].details.textContent, /重启网络服务|短暂中断/, 'list save no longer claims network restart interruption');
    assert.equal(ctx.saveBarEl(), null, 'lists savebar not cleared after onSuccess');
    assertCleanCopy(ctx.doc, 'lists saved');

    // Invalid format blocks save and shows inline status.
    const bad = open('lists', {ss_basic_enable:'0'}, {schema:1});
    const badTasks = [];
    bad.u.state.nativeAction = s => badTasks.push(s);
    bad.edit('ss_wan_white_ip', '1.2.3.4/0', 'input');
    assert.match(bad.doc.getElementById('ux-lists-status').textContent, /地址格式无效/);
    bad.savePage();
    assert.equal(badTasks.length, 0);
    bad.edit('ss_wan_white_ip', Array.from({length:513}, (_, i) => '10.1.' + Math.floor(i / 256) + '.' + (i % 256)).join('\n'), 'input');
    bad.savePage();
    assert.equal(badTasks.length, 0);

    // Stopped service: confirm false and kind=white highlight.
    const stopped = open('wan?kind=white', {ss_basic_enable:'0'}, {schema:1});
    assert.equal(stopped.u.route(), 'lists');
    assert.equal(stopped.u.params().kind, undefined);
    assert(stopped.doc.getElementById('ux-lists-white').className.includes('hl'));
    stopped.edit('ss_wan_black_domain', 'black.example', 'input');
    const stoppedTasks = [];
    stopped.u.state.nativeAction = s => { stoppedTasks.push(s); if (s.onSuccess) s.onSuccess(); return Promise.resolve(); };
    stopped.savePage();
    assert.equal(stoppedTasks.length, 1);
    assert.equal(stoppedTasks[0].confirm, false);
    assert.doesNotMatch(stoppedTasks[0].details.textContent, /重启网络服务|短暂中断/);
}

// 2b. Device add while running: confirm:false, no network-restart impactNote, no extra preview modal layer.
{
    const ctx = open('devices', {ss_basic_enable:'1'});
    ctx.reads[0].finish(tv);
    const devTasks = [];
    ctx.u.state.nativeAction = spec => { devTasks.push(spec); return Promise.resolve(); };
    ctx.clickText('添加设备');
    assert.equal(ctx.u.modalDepth(), 1, 'device editor modal open');
    ctx.edit('acl_ip', '192.168.50.99');
    ctx.clickIn(ctx.doc.querySelector('.ux-dialog'), '添加');
    assert.equal(devTasks.length, 1, 'device add calls nativeAction once');
    assert.equal(devTasks[0].action, 'device');
    assert.equal(devTasks[0].confirm, false);
    assert.equal(devTasks[0].label, '保存并生效');
    assert.doesNotMatch(devTasks[0].details.textContent, /重启网络服务|短暂中断/, 'device save no longer claims network restart interruption');
    assert.equal(ctx.u.modalDepth(), 1, 'device save stub opened no extra preview modal layer');
    ctx.u.closeAllModals();
}

// 3. DNS merged page: view switch, leave guard, save cases 1-4.
{
    const ctx = open('dns');
    assert.equal(ctx.doc.querySelector('.ux-body h2').textContent, 'DNS 与解析');
    assert.match(ctx.doc.body.textContent, /当前方案：ChinaDNS-NG/);
    assert(ctx.doc.getElementById('ux-ss_basic_chng'), 'china select missing');
    assert.equal(ctx.doc.querySelectorAll('select[aria-label="解析策略"]').length, 1, 'duplicate strategy select');
    assertCleanCopy(ctx.doc, 'dns initial');

    // Pure view engine switch does not dirty formState.
    ctx.clickText('查看 SmartDNS 设置');
    assert.equal(ctx.doc.querySelector('.ux-body h2').textContent, 'DNS 与解析');
    assert.match(ctx.doc.body.textContent, /SmartDNS 上游与策略/);
    assert.match(ctx.doc.body.textContent, /当前修改的是未启用的方案，保存后不会切换正在使用的方案。/);
    assert(ctx.doc.body.textContent.includes('当前连接'), 'dns content rendered');
    assert.equal(ctx.saveBarEl(), null, 'viewEngine switch marked page dirty');
    ctx.clickText('返回主方案设置');
    assert.match(ctx.doc.body.textContent, /ChinaDNS-NG 上游与策略/);

    // Leave guard appears once; discard clears dns draft and lands on devices.
    ctx.edit('ss_basic_node_ipv4_only', true);
    assert(ctx.saveBarEl());
    ctx.u.go('devices');
    assert.equal(ctx.u.route(), 'dns', 'route changed before leave guard confirm');
    const guards = Array.from(ctx.doc.querySelectorAll('.ux-dialog')).filter(d => d.textContent.includes('放弃未保存的更改？'));
    assert.equal(guards.length, 1);
    ctx.clickText('继续编辑');
    assert.equal(ctx.u.route(), 'dns');
    assert(ctx.saveBarEl(), 'continue editing lost draft');
    ctx.u.go('devices');
    ctx.clickText('放弃并离开');
    assert.equal(ctx.u.route(), 'devices');
    assert.equal(ctx.u.items().length, 0);
    ctx.u.go('dns');
    assert.equal(ctx.saveBarEl(), null, 'discarded dns draft still dirty');
}

// DNS Case 1: plan-only via stub and via real core dnsApplyDraft.
{
    const ctx = open('dns');
    const plans = [], tasks = [];
    ctx.u.dnsApplyDraft = (p, opts) => { plans.push(p); if (opts && opts.onSaved) opts.onSaved(); ctx.win.db_ss.ss_basic_dns_plan = p; ctx.u.render(); };
    ctx.u.evidence = () => ({canWriteDns:true, savedRevision:1, loadedRevision:1, dnsPlan:'1'});
    ctx.u.render();
    ctx.u.state.nativeAction = s => { tasks.push(s); return Promise.resolve(); };
    const seg = ctx.doc.querySelector('[data-ux-plan="2"]');
    seg.click();
    assert.match(ctx.doc.body.textContent, /待保存：SmartDNS/);
    assert(!ctx.doc.body.textContent.includes('草稿'));
    ctx.savePage();
    assert.deepEqual(plans, ['2']);
    assert.equal(tasks.length, 0);
    assert.equal(ctx.saveBarEl(), null);

    const real = open('dns');
    real.u.evidence = () => ({canWriteDns:true, savedRevision:1, loadedRevision:1, dnsPlan:'1'});
    real.u.render();
    real.doc.querySelector('[data-ux-plan="2"]').click();
    real.savePage();
    assert.equal(real.u.items().length, 0, 'dnsApplyDraft must not leave global session draft items');
    real.u.closeAllModals();
    assert.equal(real.u.get('ss_basic_dns_plan'), '1', 'session plan draft not reverted after modal close');
    assert.equal(real.u.items().length, 0);

    const ro = open('dns');
    ro.u.evidence = () => ({canWriteDns:false});
    ro.u.render();
    ro.doc.querySelector('[data-ux-plan="2"]').click();
    assert.match(ro.doc.body.textContent, /当前连接暂不能修改 DNS/);
    assert(ro.doc.body.textContent.includes('重新检查'));
    assert(ro.saveBarEl().querySelector('button.primary').disabled, 'save enabled for non-writable plan');
}

// DNS Case 2, 3, dnsmasq and deep links.
{
    // Active china with apply=true, locked drop_proxy omitted when IPv6 enabled.
    const ctx = open('dns', {ss_basic_proxy_ipv6:'1', ss_basic_enable:'1'});
    ctx.u.evidence = () => ({canWriteDns:true, savedRevision:1, loadedRevision:1, dnsPlan:'1'});
    ctx.u.render();
    assert.equal(ctx.doc.getElementById('ux-ss_basic_chng_ipv6_drop_proxy'), null, 'locked drop_proxy rendered as editable');
    const tasks = [];
    ctx.u.state.nativeAction = s => { tasks.push(s); if (s.onSuccess) s.onSuccess(); return Promise.resolve(); };
    ctx.edit('ss_basic_chng', '2');
    ctx.savePage();
    ctx.advance();
    assert.equal(tasks.length, 1);
    assert.equal(tasks[0].action, 'upstreams');
    assert.equal(tasks[0].params.route, 'china');
    assert.equal(tasks[0].params.apply, true);
    assert.equal(tasks[0].confirm, false);
    assert.equal(tasks[0].label, '保存并生效');
    assert.equal(tasks[0].params.fields.ss_basic_chng, '2');
    assert(!('ss_basic_chng_ipv6_drop_proxy' in tasks[0].params.fields));
    assert.equal(ctx.saveBarEl(), null);

    // View other engine and edit SmartDNS params without switching main plan: direct save apply omitted.
    ctx.clickText('查看 SmartDNS 设置');
    ctx.edit('ss_basic_smrt', '2');
    ctx.savePage();
    ctx.advance();
    assert.equal(tasks.length, 2);
    assert.equal(tasks[1].params.route, 'smart');
    assert.equal(tasks[1].confirm, false);
    assert(!('apply' in tasks[1].params));
    assert.equal(tasks[1].params.fields.ss_basic_smrt, '2');
    assert.equal(ctx.saveBarEl(), null);

    // Smart group add custom public upstream produces valid j1 encoded group.
}

{
    const ctx = open('smart'); // legacy hash -> dns with engine=smart
    assert.equal(ctx.u.route(), 'dns');
    assert.equal(ctx.u.params().engine, undefined);
    assert.match(ctx.doc.body.textContent, /SmartDNS 上游与策略/);
    const tasks = [];
    ctx.u.state.nativeAction = s => { tasks.push(s); if (s.onSuccess) s.onSuccess(); return Promise.resolve(); };
    ctx.edit('smartdns_gfw_selector', 'custom');
    ctx.edit('smartdns_gfw_selector-addr', '127.0.0.1');
    ctx.clickText('添加 代理组 上游');
    assert.match(ctx.doc.body.textContent, /公网 IP/);
    assert.equal(tasks.length, 0);
    ctx.edit('smartdns_gfw_selector-addr', '9.9.9.9');
    ctx.clickText('添加 代理组 上游');
    assert(ctx.saveBarEl(), 'smart group add did not dirty page');
    ctx.savePage();
    ctx.advance();
    assert.equal(tasks.length, 1);
    assert.equal(tasks[0].params.route, 'smart');
    const encoded = tasks[0].params.fields.ss_basic_smrt_gfw_dns;
    assert(encoded.startsWith('j1:'));
    const parsed = D.parseSmartdnsGroup(encoded, 'gfw', D.buildCatalog());
    assert.equal(parsed.ok, true);
    assert.equal(parsed.items[parsed.items.length - 1].addr, '9.9.9.9');
    assert.equal(ctx.saveBarEl(), null);

    // Common fields only (route dns, reload not requested, confirm false).
    ctx.edit('ss_basic_node_ipv4_only', true);
    ctx.savePage();
    ctx.advance();
    assert.equal(tasks.length, 2);
    assert.equal(tasks[1].params.route, 'dns');
    assert.equal(tasks[1].confirm, false);
    assert(!('apply' in tasks[1].params));
    assert.deepEqual({...tasks[1].params.fields}, {ss_basic_node_ipv4_only:'1'});

    // dnsmasq deep link expands details and validates directives.
    const dm = open('dns?field=ss_dnsmasq');
    assert(dm.doc.getElementById('ux-ss_dnsmasq'), 'deep link did not open dnsmasq textarea');
    const dmTasks = [];
    dm.u.state.nativeAction = s => { dmTasks.push(s); if (s.onSuccess) s.onSuccess(); return Promise.resolve(); };
    dm.edit('ss_dnsmasq', 'cache-size=1000\ndomain-needed\n', 'input');
    dm.savePage();
    dm.advance();
    assert.equal(dmTasks.length, 1);
    assert.equal(D.base64DecodeUtf8Strict(dmTasks[0].params.fields.ss_dnsmasq).text, 'cache-size=1000\ndomain-needed');
    dm.edit('ss_dnsmasq', 'server=127.0.0.1#53', 'input');
    dm.savePage();
    dm.advance();
    assert.equal(dmTasks.length, 1, 'invalid dnsmasq directive was submitted');
    assert.match(dm.doc.body.textContent, /dnsmasq 指令或参数超出可保存范围/);
}

// DNS Case 4 mixed parts: sequential nativeAction, plan last, busy released.
{
    const ctx = open('dns', {ss_basic_enable:'0'});
    const plans = [], tasks = [];
    ctx.u.dnsApplyDraft = (p, opts) => { plans.push(p); if (opts && opts.onSaved) opts.onSaved(); };
    ctx.u.evidence = () => ({canWriteDns:true, savedRevision:1, loadedRevision:1, dnsPlan:'1'});
    ctx.u.render();
    ctx.u.state.nativeAction = s => { tasks.push(s); return Promise.resolve(); };
    ctx.edit('ss_basic_node_ipv4_only', true);
    ctx.edit('ss_basic_chng', '2');
    ctx.doc.querySelector('[data-ux-plan="2"]').click();
    ctx.savePage();
    assert.equal(tasks.length, 1, 'second nativeAction started before first completed');
    assert.equal(tasks[0].params.route, 'dns');
    assert.equal(tasks[0].confirm, false);
    assert.equal(ctx.doc.querySelectorAll('.ux4-mask').length, 0, 'silent dns upstream step opens no preview modal');
    assert.equal(plans.length, 0);
    assert(ctx.saveBarEl(), 'savebar hidden while chain still running');

    tasks[0].onSuccess();
    ctx.advance();
    assert.equal(tasks.length, 2);
    assert.equal(tasks[1].params.route, 'china');
    assert.equal(tasks[1].confirm, false);
    assert.equal(plans.length, 0);

    tasks[1].onSuccess();
    ctx.advance();
    assert.equal(plans[0], '2');
    assert(ctx.saveBarEl(), 'pending plan must survive until the receipt');
    ctx.u.render(); // dismiss plan preview without confirming
    assert.match(ctx.doc.body.textContent, /待保存：SmartDNS/);
    Object.assign(ctx.win.db_ss, tasks[0].params.fields, tasks[1].params.fields, {ss_basic_dns_plan:'2'});
    ctx.u.render();
    assert.equal(ctx.saveBarEl(), null);

    // Pure builder checks for backend field allowlists.
    const b = ctx.u.state.dnsBuilders;
    const cv = b.chinaDraftValues();
    const built = b.buildChina(Object.assign({}, cv, {ss_basic_chng:'1'}));
    assert.equal(built.ok, true);
    for (const k of Object.keys(built.fields)) {
        assert(k === 'ss_basic_chng' || /^ss_basic_chng_(ipv6_drop_(direc|proxy)|china_|trust_)/.test(k), 'unexpected china key ' + k);
    }
    const sv = b.smartDraftValues();
    const sBuilt = b.buildSmart(Object.assign({}, sv, {ss_basic_smrt:'2'}));
    assert.equal(sBuilt.ok, true);
    assert.deepEqual(Object.keys(sBuilt.fields), ['ss_basic_smrt']);
}

// Network page: IPv6 + WebRTC in one formState, family payloads and chained saves.
for (const schema of [1, 2]) {
    const ctx = open('network', {ss_basic_proxy_ipv6:'1', ss_basic_proxy_ipv6_outbound:'follow'}, {schema});
    assert.equal(ctx.doc.querySelector('.ux-body h2').textContent, 'IPv6 与防泄漏');
    assertCleanCopy(ctx.doc, 'network initial');
    const tasks = [];
    ctx.u.state.nativeAction = s => { tasks.push(s); if (s.onSuccess) s.onSuccess(); return Promise.resolve(); };
    ctx.edit('ss_basic_proxy_ipv6_outbound', 'node');
    ctx.edit('ss_basic_proxy_ipv6_node', '1');
    ctx.edit('ss_basic_proxy_ipv6_priority', 'fallback');
    ctx.savePage();
    ctx.advance();
    assert.equal(tasks.length, 1);
    assert.equal(tasks[0].action, 'family');
    assert.equal(tasks[0].confirm, false);
    assert.doesNotMatch(tasks[0].details.textContent, /重启网络服务|短暂中断/, 'family save no longer claims network restart interruption');
    assert.deepEqual(Object.keys(tasks[0].params).sort(), ['enabled', 'outbound', 'page', 'priority', 'target']);
    assert.equal(tasks[0].params.page, 'dual');
    assert.equal(tasks[0].params.priority, 'fallback');
    assert.equal(tasks[0].params.target.uid, 'local:n1');
    assert.equal(tasks[0].params.target.blob.length, schema === 2 ? 64 : 0);
    assert.equal(ctx.saveBarEl(), null);

    // WebRTC only.
    ctx.edit('ss_basic_block_webrtc', true);
    ctx.edit('ss_basic_block_webrtc_action', 'reject');
    ctx.edit('ss_basic_block_webrtc_ports', 'all');
    ctx.savePage();
    ctx.advance();
    assert.equal(tasks.length, 2);
    assert.equal(tasks[1].params.page, 'rtc');
    assert.equal(tasks[1].confirm, false);
    assert.doesNotMatch(tasks[1].details.textContent, /重启网络服务|短暂中断/);
    assert.deepEqual(Object.keys(tasks[1].params).sort(), ['action', 'enabled', 'ipv6', 'page', 'ports', 'target']);
    assert.equal(tasks[1].params.ports, 'all');
}

{
    // Both changed: silent first step + sequential second after verified onSuccess, no restart impactNote.
    const ctx = open('network', {ss_basic_proxy_ipv6:'0', ss_basic_block_webrtc:'0', ss_basic_enable:'1'});
    const tasks = [];
    ctx.u.state.nativeAction = s => { tasks.push(s); return Promise.resolve(); };
    ctx.edit('ss_basic_proxy_ipv6', true); // IPv6 on
    ctx.edit('ss_basic_proxy_ipv6_outbound', 'direct');
    ctx.edit('ss_basic_block_webrtc', true);
    ctx.edit('ss_basic_block_webrtc_action', 'reject');
    ctx.savePage();
    assert.equal(tasks.length, 1);
    assert.equal(tasks[0].confirm, false);
    assert.equal(ctx.doc.querySelectorAll('.ux4-mask').length, 0, 'family chained save opens no preview modal');
    assert.match(tasks[0].details.textContent, /IPv6 代理/);
    assert.match(tasks[0].details.textContent, /WebRTC 防泄漏/);
    assert.doesNotMatch(tasks[0].details.textContent, /重启网络服务|短暂中断/);
    tasks[0].onSuccess();
    ctx.advance();
    assert.equal(tasks.length, 2);
    assert.equal(tasks[1].confirm, false);
    assert.doesNotMatch(tasks[1].details.textContent, /重启网络服务|短暂中断/);
    tasks[1].onSuccess();
    ctx.advance();
    assert.equal(ctx.saveBarEl(), null);

    // Failure on first family step stops chain before second and keeps save bar usable.
    const failNet = open('network', {ss_basic_proxy_ipv6:'0', ss_basic_block_webrtc:'0', ss_basic_enable:'1'});
    const failTasks = [];
    failNet.u.state.nativeAction = s => { failTasks.push(s); return Promise.resolve(); };
    failNet.edit('ss_basic_proxy_ipv6', true);
    failNet.edit('ss_basic_proxy_ipv6_outbound', 'direct');
    failNet.edit('ss_basic_block_webrtc', true);
    failNet.savePage();
    assert.equal(failTasks.length, 1);
    failTasks[0].onFailure('WRITE_FAILED');
    failNet.advance();
    assert.equal(failTasks.length, 1, 'failed family step stops chain before next step');
    assert(failNet.saveBarEl(), 'failed family chain keeps save bar');
    assert(failNet.saveBarEl().querySelectorAll('button').every(b => !b.disabled), 'failed family chain releases save button');

    // Cross dependency: turning IPv6 off while saved WebRTC proxies IPv6 orders WebRTC first.
    const cross = open('network', {ss_basic_proxy_ipv6:'1', ss_basic_block_webrtc:'1',
        ss_basic_block_webrtc_action:'proxy', ss_basic_block_webrtc_ipv6:'1'});
    const crossTasks = [];
    cross.u.state.nativeAction = s => { crossTasks.push(s); if (s.onSuccess) s.onSuccess(); return Promise.resolve(); };
    cross.edit('ss_basic_proxy_ipv6', false);
    cross.edit('ss_basic_block_webrtc_ipv6', false); // draft resolves WebRTC IPv6 dependency
    cross.savePage();
    cross.advance();
    assert.equal(crossTasks.length, 2);
    assert.equal(crossTasks[0].params.page, 'rtc');
    assert.equal(crossTasks[1].params.page, 'dual');

    // Both changed while stopped: two direct saves, no modal.
    const stopped = open('network', {ss_basic_enable:'0'});
    const stTasks = [];
    stopped.u.state.nativeAction = s => { stTasks.push(s); if (s.onSuccess) s.onSuccess(); return Promise.resolve(); };
    stopped.edit('ss_basic_proxy_ipv6', true);
    stopped.edit('ss_basic_block_webrtc', true);
    stopped.savePage();
    stopped.advance();
    assert.equal(stTasks.length, 2);
    assert.equal(stTasks[0].confirm, false);
    assert.equal(stTasks[1].confirm, false);

    // WebRTC IPv6 amber note and one-click fix button.
    const fix = open('network', {ss_basic_proxy_ipv6:'0', ss_basic_block_webrtc:'1', ss_basic_block_webrtc_action:'reject', ss_basic_block_webrtc_ipv6:'1'});
    assert(fix.doc.getElementById('ux-network-ipv6-fix'), 'amber IPv6 hint missing');
    fix.clickText('一并开启 IPv6');
    assert.equal(fix.control('ss_basic_proxy_ipv6').checked, true);

    // Inline validation error instead of dead toast.
    const invalid = open('network', {ss_basic_shunt_unified:'0', ss_basic_proxy_ipv6:'0'});
    let calls = 0;
    invalid.u.state.nativeAction = () => { calls++; };
    invalid.edit('ss_basic_proxy_ipv6', true);
    invalid.savePage();
    assert.equal(calls, 0);
    assert.match(invalid.doc.body.textContent, /请先在分流规则页完成出口设置/);
    assert.equal(invalid.doc.querySelector('.ux-toast').textContent, '');

    // focus param consumed once and highlights WebRTC card; legacy #rtc and #dual redirect.
    const foc = open('network?focus=rtc');
    assert(foc.doc.getElementById('ux-network-rtc').className.includes('hl'));
    assert.equal(foc.u.params().focus, undefined);
    const foc2 = open('dual');
    assert.equal(foc2.u.route(), 'network');
    const foc3 = open('rtc?field=ss_basic_block_webrtc');
    assert.equal(foc3.u.route(), 'network');
    assert(foc3.doc.getElementById('ux-network-rtc').className.includes('hl'));
}

// Cross-cutting: u.form / u.state.upstreams non-throwing, locateField safe, dns ACL no global draft lock.
{
    const ctx = open('dns');
    assert(ctx.u.form('speed'), 'u.form broken');
    assert(ctx.u.state.upstreams('china'), 'u.state.upstreams china missing');
    assert(ctx.u.state.upstreams('smart'), 'u.state.upstreams smart missing');
    assert.doesNotThrow(() => ctx.u.state.locateField('totally_unknown_field_xyz'));
    assert.doesNotThrow(() => ctx.u.state.locateField('ss_basic_node_ipv4_only', ctx.doc.body));
    assert(ctx.u.state.familyPage('dual'));
    assert.doesNotThrow(() => ctx.u.state.familyPage('rtc'));

    const dctx = open('devices');
    dctx.reads[0].finish(tv);
    dctx.u.set('unrelated_global_key', 'x', {base:'y', label:'外部项', page:'rules'});
    dctx.clickText('添加设备');
    assert(dctx.dialogText().includes('设备名称'), 'device modal blocked by global session draft');
    assert(!dctx.dialogText().includes('请先处理待确认的变更'));
    dctx.u.closeAllModals();
    assertCleanCopyNoFooter(dctx.doc, 'devices with global draft');
}

function assertCleanCopyNoFooter(doc, context) {
    const body = doc.querySelector('.ux-body'), txt = body.textContent;
    assert(!/view=classic/.test(body.innerHTML));
    assert(!txt.includes('跟随主模式') && !txt.includes('绕过代理') && !txt.includes('草稿'), context + ': bad copy');
}

// QUIC block switch label, checked polarity and draft write-back on devices page.
for (const initialQuic of ['1', '0']) {
    const ctx = open('devices', {ss_acl_default_quic:initialQuic});
    assert(ctx.reads.length > 0, 'devices ACL read request missing');
    ctx.reads[0].finish(Object.assign({}, tv, {ss_acl_default_quic:initialQuic}));
    const quicSwitch = ctx.control('ss_acl_default_quic');
    assert.equal(quicSwitch.tagName, 'INPUT');
    assert.equal(quicSwitch.getAttribute('type'), 'checkbox');
    assert.equal(quicSwitch.getAttribute('role'), 'switch');
    assert.equal(quicSwitch.getAttribute('data-ux-field'), 'ss_acl_default_quic');
    assert.equal(quicSwitch.getAttribute('aria-label'), '屏蔽 QUIC');
    assert.equal(quicSwitch.checked, initialQuic === '1', 'initial quic=' + initialQuic + ' must render checked=' + (initialQuic === '1'));
    let rowEl = quicSwitch;
    while (rowEl && String(rowEl.className || '').split(/\s+/).indexOf('ux-net-line') === -1) rowEl = rowEl.parentNode;
    assert(rowEl && Array.from(rowEl.querySelectorAll('strong')).some(s => s.textContent === '屏蔽 QUIC'),
        '屏蔽 QUIC line title missing');

    const fs = ctx.u.formState('devices', () => ({def:{mode:'follow', port:'all', udp:'0', quic:initialQuic}}));
    ctx.edit('ss_acl_default_quic', initialQuic !== '1');
    assert.equal(fs.get().def.quic, initialQuic === '1' ? '0' : '1', 'draft quic after toggle from ' + initialQuic);
    assert.equal(ctx.control('ss_acl_default_quic').checked, initialQuic !== '1', 'rendered switch checked after toggle');
}

// lists?kind=black highlights ux-lists-black without highlighting ux-lists-white.
{
    const ctx = open('lists?kind=black');
    assert.equal(ctx.u.route(), 'lists');
    assert(ctx.doc.getElementById('ux-lists-black').className.split(/\s+/).includes('hl'), 'lists?kind=black black card missing hl');
    assert(!ctx.doc.getElementById('ux-lists-white').className.split(/\s+/).includes('hl'), 'lists?kind=black white card must not have hl');

    const viaGo = open('lists');
    viaGo.u.go('lists', {kind:'black'});
    assert(viaGo.doc.getElementById('ux-lists-black').className.split(/\s+/).includes('hl'), 'u.go lists kind=black black card missing hl');
    assert(!viaGo.doc.getElementById('ux-lists-white').className.split(/\s+/).includes('hl'), 'u.go lists kind=black white card must not have hl');
}

async function dnsStepFailureGuard() {
    const ctx = open('dns', {ss_basic_enable:'0'});
    const plans = [], tasks = [];
    ctx.u.dnsApplyDraft = (p, opts) => { plans.push(p); if (opts && opts.onSaved) opts.onSaved(); };
    ctx.u.evidence = () => ({canWriteDns:true, savedRevision:1, loadedRevision:1, dnsPlan:'1'});
    ctx.u.render();
    ctx.u.state.nativeAction = s => { tasks.push(s); return Promise.resolve(); };
    ctx.edit('ss_basic_node_ipv4_only', true);
    ctx.edit('ss_basic_chng', '2');
    ctx.doc.querySelector('[data-ux-plan="2"]').click();
    ctx.savePage();
    assert.equal(tasks.length, 1, 'dns failure guard: only first step started');
    assert.equal(tasks[0].confirm, false);
    assert.equal(ctx.doc.querySelectorAll('.ux4-mask').length, 0, 'dns silent step opens no preview modal');
    tasks[0].onFailure('UPSTREAM_FAILED');
    ctx.advance(0);
    for (let i = 0; i < 4; i++) await new Promise(r => setImmediate(r));
    assert.equal(tasks.length, 1, 'failed dns upstream step never starts next step');
    assert.equal(plans.length, 0, 'failed dns upstream chain never enters dnsApplyDraft plan step');
    assert(ctx.saveBarEl(), 'failed dns chain keeps save bar');
    assert(ctx.saveBarEl().querySelectorAll('button').every(b => !b.disabled), 'failed dns chain releases save button');
}

// Use the real task runner to exercise cross-page bridge refresh and terminal rollback.
async function serialSave() {
    vm.runInNewContext(fs.readFileSync(require.resolve('../fancyss/res/fss4-ux-tasks'), 'utf8'), {window:{Fss4UX:shell}});
    const ctx = open('network', {ss_basic_proxy_ipv6:'0', ss_basic_block_webrtc:'0'});
    const {win,u,doc} = ctx, calls = [], tick = () => new Promise(resolve => setImmediate(resolve));
    win.crypto = require('node:crypto').webcrypto;
    win.$ = {ajax() {}};
    u.readSnapshot = (w,ok) => ok(win.db_ss,win.db_fss);
    win.Fss4Drafts = {};
    let probes=0;
    win.Fss4Transport = {createRouterTransport:() => ({
        async probe() { probes++; return {ok:false}; },
        async nativeAction(verb,data) {
            calls.push([verb,data.params && data.params.page]);
            const state = verb==='preview' ? 'ready' : data.params.page==='dual' ? 'applied' : 'restored';
            return {requestId:data.requestId,action:data.action,state,schema:2,writes:0,savedHash:data.base};
        },
        close() {}
    })};
    u.state.checkTransport('dns');
    await tick();
    ctx.edit('ss_basic_proxy_ipv6', true);
    ctx.edit('ss_basic_proxy_ipv6_outbound', 'direct');
    ctx.edit('ss_basic_block_webrtc', true);
    ctx.savePage();
    for (let i = 0; i < 25 && calls.length < 4; i++) { await tick(); ctx.advance(0); await tick(); }
    assert.equal(doc.querySelectorAll('.ux4-mask').length, 0, 'silent serial network saves open no preview modal');
    assert.deepEqual(calls,[['preview','dual'],['confirm','dual'],['preview','rtc'],['confirm','rtc']]);
    assert.equal(u.state.receipts()[0].status,'restored');
    assert.equal(probes,1, 'network saves do not need to reprobe DNS');
    u.state.checkTransport('protection');
    await tick();
    assert.equal(probes,2,'a previously opened bridge needs a fresh client after a save');
    assert.ok(ctx.saveBarEl().querySelectorAll('button').every(b=>!b.disabled), 'rollback releases the page');
    ctx.savePage(); // blocked until sync, must still release the page
    assert.equal(calls.length,4);
    assert.ok(ctx.saveBarEl().querySelectorAll('button').every(b=>!b.disabled));
}
dnsStepFailureGuard().then(serialSave).then(()=>console.log('UX network canonical pages, serial saves and rollback passed'))
    .catch(e=>{console.error(e);process.exitCode=1;});
