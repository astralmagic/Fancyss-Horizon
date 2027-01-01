// Global help search modal, curated canonical navigation, secure connection row, zero page registration.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const {createMiniWindow} = require('./fss4_dom_harness');
const UX = require('../fancyss/res/fss4-ux');
const Nav = require('../fancyss/res/fss4-nav');

const toolsSrc = fs.readFileSync(require.resolve('../fancyss/res/fss4-ux-tools'), 'utf8');
assert.doesNotMatch(toolsSrc, /u\.page\s*\(/, 'ux-tools must not register any page');
assert.doesNotMatch(toolsSrc, /u\.compat|进入兼容管理|view=classic|searchHelp|state\.catalog/);
const itemCount = (toolsSrc.match(/\{title:'/g) || []).length;
assert.ok(itemCount >= 40 && itemCount <= 70, 'curated index size: ' + itemCount);

for (const moduleName of ['diagnostics', 'tools']) {
    vm.runInNewContext(fs.readFileSync(require.resolve('../fancyss/res/fss4-ux-' + moduleName), 'utf8'), {window:{Fss4UX:UX}}, {filename:moduleName});
}

const canonicalHashes = ['home', 'rules', 'lists', 'nodes', 'subscriptions', 'speed', 'devices', 'network', 'dns', 'system'];
// Only register stubs for canonical pages our modules do not already own, and only once per UX singleton.
const owned = {diag:1, logs:1, protection:1};
UX.register(u => {
    canonicalHashes.forEach(hash => {
        if (!owned[hash]) u.page(hash, () => u.el('div', {}, Nav.PAGE_BY_HASH[hash].title));
    });
});

function fixture(db = {}, hash = '#home') {
    const {win, doc} = createMiniWindow({hash});
    Object.assign(win, {
        Fss4Nav:Nav,
        Fss4Logs:require('../fancyss/res/fss4-logs'),
        Fss4Health:require('../fancyss/res/fss4-health'),
        Fss4Network:require('../fancyss/res/fss4-network'),
        Fss4Failover:require('../fancyss/res/fss4-failover'),
        Fss4Diagnostics:require('../fancyss/res/fss4-diagnostics'),
        requestAnimationFrame(fn) { fn(); },
        scrollTo() {},
        db_ss:{ss_basic_proxy_ipv6:'0', ...db},
        db_fss:{fss_data_schema:'2'}
    });
    const proto = Object.getPrototypeOf(doc.body);
    if (!('isConnected' in proto)) {
        Object.defineProperty(proto, 'isConnected', {
            get() { return !!(this.ownerDocument && this.ownerDocument.documentElement.contains(this)); }
        });
    }
    doc.contains = n => doc.body.contains(n);
    const mount = doc.createElement('div');
    doc.body.appendChild(mount);
    const u = UX.create(win, mount);
    const dialog = () => doc.querySelector('.ux-dialog');
    function clickIn(root, text) {
        const btn = Array.from(root.querySelectorAll('button')).find(b => b.textContent === text);
        assert(btn, 'missing button ' + text + ' in ' + root.textContent.slice(0, 200));
        assert(!btn.disabled, 'disabled ' + text);
        btn.click();
        return btn;
    }
    function search(q) {
        const input = doc.getElementById('ux-search-help');
        assert(input, 'search input exists');
        input.value = q;
        const listeners = (input._listeners || []).filter(l => l.type === 'input');
        assert(listeners.length === 1);
        listeners[0].fn.call(input, {target:input});
    }
    return {win, doc, u, dialog, clickIn, search, mount};
}

async function verifyAllHelpTargets() {
    const helpItems = [];
    const itemRe = /^\s*(\{title:'.*\})\s*,?\s*$/gm;
    let m;
    while ((m = itemRe.exec(toolsSrc))) helpItems.push(vm.runInNewContext('(' + m[1] + ')', Object.create(null)));
    assert.equal(helpItems.length, itemCount, 'parsed every curated HELP_ITEMS literal');

    const mod = {exports:{}};
    vm.runInNewContext(fs.readFileSync(require.resolve('../fancyss/res/fss4-ux.js'), 'utf8'), {module:mod, exports:mod.exports});
    const FUX = mod.exports;
    for (const name of ['fields', 'network', 'maintenance', 'diagnostics', 'tools']) {
        vm.runInNewContext(fs.readFileSync(require.resolve('../fancyss/res/fss4-ux-' + name), 'utf8'), {window:{Fss4UX:FUX}}, {filename:name});
    }
    FUX.register(u => {
        for (const h of ['home', 'rules', 'nodes', 'subscriptions', 'speed']) {
            u.page(h, () => u.el('div', {'data-stub-page':h}, Nav.PAGE_BY_HASH[h].title));
        }
    });

    const D = require('../fancyss/res/fss4-dns-config');
    const defaults = Object.fromEntries(D.FIELD_INVENTORY.map(f => [f.key, f.defaultValue]));
    const aclKv = {ss_acl_default_mode:'follow', ss_acl_default_ports:'all', ss_acl_default_udp:'1', ss_acl_default_quic:'1'};
    const openerStubs = ['openMode', 'openExit', 'openPower', 'openNodeEditor', 'openImportHub', 'openSubDefaults', 'openViewPrefs'];

    function loopFixture() {
        const {win, doc, scheduler} = createMiniWindow({hash:'#home'});
        const reads = [];
        Object.assign(win, {
            Fss4Nav:Nav,
            Fss4Acl:require('../fancyss/res/fss4-acl'),
            Fss4AclEditor:require('../fancyss/res/fss4-acl-editor'),
            Fss4DnsConfig:D,
            Fss4Wblist:require('../fancyss/res/fss4-wblist'),
            Fss4Dualstack:require('../fancyss/res/fss4-dualstack'),
            Fss4Logs:require('../fancyss/res/fss4-logs'),
            Fss4Health:require('../fancyss/res/fss4-health'),
            Fss4Network:require('../fancyss/res/fss4-network'),
            Fss4Failover:require('../fancyss/res/fss4-failover'),
            Fss4Diagnostics:require('../fancyss/res/fss4-diagnostics'),
            Fss4ShuntRules:require('../fancyss/res/fss4-shunt-rules'),
            Fss4Routes:require('../fancyss/res/fss4-routes'),
            Fss4BackupUi:require('../fancyss/res/fss4-backup-ui'),
            Fss4CronCore:require('../fancyss/res/fss4-cron-core'),
            Fss4Maintenance:require('../fancyss/res/fss4-maintenance'),
            SHUNT_PRESET_MANIFEST:[{id:'demo', count:1}],
            db_ss:Object.assign({}, defaults, {ss_basic_mode:'7', ss_basic_enable:'0', ss_basic_dns_plan:'1', ss_basic_proxy_ipv6:'1'}),
            db_fss:{fss_data_schema:'2'},
            PKG_TYPE:'full', PKG_ARCH:'hnd', time_zone:'CST-8',
            clientList:[],
            crypto:require('node:crypto').webcrypto,
            requestAnimationFrame(fn) { fn(); },
            scrollTo() {},
            XMLHttpRequest:class {
                constructor() { this.headers = {}; reads.push(this); }
                open(method, url) { this.method = method; this.url = url; }
                setRequestHeader(k, v) { this.headers[k] = v; }
                send(body) { this.body = body; }
                finish(value) { this.status = 200; this.responseText = JSON.stringify({result:[value]}); this.onload(); }
            }
        });
        const proto = Object.getPrototypeOf(doc.body);
        if (!('isConnected' in proto)) {
            Object.defineProperty(proto, 'isConnected', {
                get() { return !!(this.ownerDocument && this.ownerDocument.documentElement.contains(this)); }
            });
        }
        doc.contains = n => doc.body.contains(n);
        const mount = doc.createElement('div');
        doc.body.appendChild(mount);
        const u = FUX.create(win, mount);
        u.state.profileTransportSecure = () => true;
        const opened = [];
        for (const name of openerStubs) {
            u.state[name] = function() {
                opened.push(name);
                u.modal('opener:' + name, u.note('ok'), [u.cancel()]);
            };
        }
        u.render();
        return {win, doc, scheduler, u, reads, opened};
    }

    const covered = new Set();
    for (const it of helpItems) {
        covered.add(it.title);
        const f = loopFixture();
        f.u.state.openHelpSearch('');
        const dlg = f.doc.querySelector('.ux-dialog');
        assert(dlg, it.title + ': help modal opened');
        const row = Array.from(dlg.querySelectorAll('.row')).find(r => {
            const s = r.querySelector('strong');
            return s && s.textContent === it.title;
        });
        assert(row, 'help row found for ' + it.title);
        const btnLabel = Array.from(row.querySelectorAll('button')).some(b => b.textContent === '前往开启') ? '前往开启' : '前往';
        clickIn(row, btnLabel);
        await new Promise(resolve => setImmediate(resolve));
        f.scheduler.advance(20);
        await new Promise(resolve => setImmediate(resolve));

        if (it.opener) {
            const modalOpen = f.doc.querySelector('.ux-dialog');
            assert(modalOpen, it.title + ': opener opened expected modal (or real opener opened dialog)');
            if (openerStubs.includes(it.opener)) assert(f.opened.includes(it.opener), it.title + ': stub opener invoked');
            if (it.opener === 'openTasksModal') assert.equal(modalOpen.querySelector('h2').textContent, '任务与恢复');
            assert.notEqual(f.u.route(), 'main', it.title + ': not bounced to legacy MAIN');
            continue;
        }

        const expectedRoute = it.needIpv6 && String(f.win.db_ss.ss_basic_proxy_ipv6) !== '1' ? 'network' : it.page;
        assert.equal(f.u.route(), expectedRoute, it.title + ' lands on target page ' + expectedRoute);
        assert(Nav.PAGE_BY_HASH[f.u.route()], it.title + ': landed on canonical page');

        if (it.page === 'devices') {
            for (const r of f.reads.slice()) {
                if (r.url === '/_api/ss_acl' && !r.status) r.finish(aclKv);
            }
            f.scheduler.advance(20);
            await new Promise(resolve => setImmediate(resolve));
        }

        if (it.params && it.params.field) {
            const fld = it.params.field;
            const node = f.doc.getElementById('ux-' + fld) || f.doc.querySelector('[data-ux-field="' + fld + '"]');
            assert(node, it.title + ': target field element exists in DOM: ' + fld);
            assert.equal(f.doc.activeElement, node, it.title + ': target field control focused');
            if (it.page === 'devices') {
                const card = f.doc.getElementById('ux-devices-default');
                assert(card && card.className.includes('hl'), it.title + ': default rule card highlighted');
            }
        }
        if (it.params && it.params.focus) {
            const fk = it.params.focus;
            const focusIds = {
                ipv6:'ux-ss_basic_proxy_ipv6', rtc:'ux-ss_basic_block_webrtc',
                cron:'ux-system-cron', core:'ux-system-core'
            };
            const expectedId = focusIds[fk] || ('ux-' + fk);
            const target = f.doc.getElementById(expectedId);
            assert(target, it.title + ': target focus element exists in DOM: ' + expectedId);
            assert.equal(doc_active(f.doc), target, it.title + ': target element focused: ' + expectedId);
        }
        if (it.params && it.params.tab === 'presets') {
            assert.equal(f.u.params().tab, 'presets', it.title + ': presets tab param preserved for rules page');
        }
        if (it.params && it.params.tabName) {
            const activeTab = Array.from(f.doc.querySelectorAll('button')).find(b => b.getAttribute('aria-pressed') === 'true');
            assert(activeTab, it.title + ': logs tab rendered active');
        }
    }

    // Specific fixed help targets verified by exact route + element + highlight.
    assert(covered.has('屏蔽 QUIC') && covered.has('访问控制匹配方式'));
}
function doc_active(doc) { return doc.activeElement; }

async function main() {
// Zero u.page registrations from ux-tools and both required state hooks exist.
{
    const {u} = fixture();
    assert.equal(typeof u.state.openHelpSearch, 'function');
    assert.equal(typeof u.state.openTasksModal, 'function');
}

// openHelpSearch modal title, links, no compat entry, search DNS -> canonical routes or guarded openers.
{
    const {u, doc, dialog, clickIn, search} = fixture();
    u.state.openHelpSearch('');
    const d = dialog();
    assert.ok(d);
    assert.equal(d.querySelector('h2').textContent, '搜索功能与帮助');
    assert.equal(d.querySelector('input').getAttribute('placeholder'), '搜索功能或设置项');
    assert.doesNotMatch(d.textContent, /进入兼容管理|兼容管理|返回概览|在当前设置下不可用/);
    assert.ok(!d.querySelector('a.ux-compat'));
    const links = Array.from(d.querySelectorAll('a[href]'));
    const gh = links.find(a => a.textContent === '插件帮助 ↗');
    const logLink = links.find(a => a.textContent === '更新日志 ↗');
    assert.ok(gh && gh.getAttribute('href') === 'https://github.com/astralmagic/Fancyss-Horizon');
    assert.equal(gh.getAttribute('target'), '_blank');
    assert.match(gh.getAttribute('rel'), /noopener/);
    assert.match(gh.getAttribute('rel'), /noreferrer/);
    assert.ok(logLink && /^https:\/\/github\.com\/astralmagic\/Fancyss-Horizon/.test(logLink.getAttribute('href')));
    assert.equal(gh.getAttribute('class'), 'btn link');
    assert.match(d.textContent, /安全连接：未建立/);
    assert.match(d.textContent, /所在页面：/);

    search('DNS');
    const goBtns = Array.from(d.querySelectorAll('button')).filter(b => b.textContent === '前往');
    assert.ok(goBtns.length > 0, 'DNS search returns results');
    const firstRouteBefore = u.route();
    goBtns[0].click();
    assert.ok(!doc.querySelector('.ux-dialog'), 'help modal closed on 前往');
    assert.ok(Nav.PAGE_BY_HASH[u.route()], 'navigated to canonical route: ' + u.route());
    assert.notEqual(u.route(), 'help');

    // Specific legacy keys and English aliases resolve to real canonical routes.
    for (const [query, expectedHash] of [['ss_basic_dns_plan', 'dns'], ['acl', 'devices'], ['ipv4_only', 'dns'], ['ss_basic_furl', 'protection']]) {
        u.state.openHelpSearch(query);
        const dd = dialog();
        const btn = Array.from(dd.querySelectorAll('button')).find(b => b.textContent === '前往');
        assert(btn, 'result found for ' + query);
        btn.click();
        assert.equal(u.route(), expectedHash, query + ' -> ' + expectedHash);
    }

    // Guarded modal opener fallback: without openMode navigates to canonical route; with openMode calls opener.
    u.state.openMode = undefined;
    u.state.openHelpSearch('使用方式与主模式');
    const rowWithMode = Array.from(dialog().querySelectorAll('.row')).find(r => r.textContent.indexOf('使用方式与主模式') >= 0);
    clickIn(rowWithMode, '前往');
    assert.equal(u.route(), 'home');
    let openedMode = 0;
    u.state.openMode = () => { openedMode++; };
    u.state.openHelpSearch('使用方式与主模式');
    const row2 = Array.from(dialog().querySelectorAll('.row')).find(r => r.textContent.indexOf('使用方式与主模式') >= 0);
    clickIn(row2, '前往');
    assert.equal(openedMode, 1, 'u.state opener called when available');

    // Condition-dependent item shows reason + 前往开启 instead of dead toast.
    u.state.openHelpSearch('IPv6 优先级');
    assert.match(dialog().textContent, /需先开启 IPv6 代理/);
    clickIn(dialog(), '前往开启');
    assert.equal(u.route(), 'network');
    assert.doesNotMatch(dialog() ? dialog().textContent : '', /在当前设置下不可用/);

    // Legacy #help -> home with open=help auto-opens help search modal.
    u.go('help');
    assert.equal(u.route(), 'home');
    assert.ok(dialog(), 'auto-open help modal');
    assert.equal(dialog().querySelector('h2').textContent, '搜索功能与帮助');
    search('WebRTC');
    assert.match(dialog().textContent, /WebRTC 防泄漏/);
}

// Secure connection button in help modal opens tunnel modal and keeps tunnel.check flow intact.
{
    const {u, dialog, clickIn} = fixture();
    u.state.openHelpSearch('');
    clickIn(dialog(), '建立安全连接');
    assert.ok(dialog(), 'secure modal opened');
    assert.equal(dialog().querySelector('h2').textContent, '安全连接');
    assert.doesNotMatch(dialog().textContent, /兼容管理|预检|回读/);
    clickIn(dialog(), '取消');

    // Simulate tunnel.check verification via createRouterTransport stub.
    const {win, u:u2, dialog:d2, clickIn:c2} = fixture();
    win.location.protocol = 'http:';
    win.location.hostname = '127.0.0.1';
    win.location.port = '18080';
    win.location.origin = 'http://127.0.0.1:18080';
    win.isSecureContext = true;
    win.crypto = require('node:crypto').webcrypto;
    let closed = 0, tunnelChecked = 0;
    win.Fss4Transport = {createRouterTransport() {
        return {tunnelCheck(id) {
            tunnelChecked++;
            return Promise.resolve({requestId:id, loopback:true, writes:0});
        }, close() { closed++; }};
    }};
    u2.state.openHelpSearch('');
    c2(d2(), '建立安全连接');
    assert.equal(d2().querySelector('h2').textContent, '安全连接');
    c2(d2(), '核对连接');
    return Promise.resolve().then(() => Promise.resolve()).then(() => {
        assert.equal(tunnelChecked, 1);
        assert.equal(closed, 1);
    });
}

    await verifyAllHelpTargets();
}
main().then(()=>console.log("UX-G canonical help search, security and hooks tests passed")).catch(e=>{console.error(e);process.exitCode=1;});
