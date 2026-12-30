// #84 navigation, legacy mapping, help lookup, read-only lifecycle and build pruning tests.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');
const { spawnSync } = require('node:child_process');
const crypto = require('node:crypto');

const ROOT = path.resolve(__dirname, '..');
const H = require('./fss4_dom_harness.js');
const Nav = require(path.join(ROOT, 'fancyss', 'res', 'fss4-nav.js'));
const ASP = fs.readFileSync(path.join(ROOT, 'fancyss', 'webs', 'Module_shadowsocks.asp'), 'utf8');
const MENU = fs.readFileSync(path.join(ROOT, 'fancyss', 'res', 'ss-menu.js'), 'utf8');

function extractFn(src, name) {
    const start = src.indexOf('function ' + name + '(');
    assert.ok(start >= 0, 'function missing in ASP: ' + name);
    let i = src.indexOf('{', start), depth = 0, quote = null, inLine = false, inBlock = false;
    for (; i < src.length; i++) {
        const ch = src[i], next = src[i + 1];
        if (inLine) { if (ch === '\n') inLine = false; continue; }
        if (inBlock) { if (ch === '*' && next === '/') { inBlock = false; i++; } continue; }
        if (quote) {
            if (ch === '\\') { i++; continue; }
            if (ch === quote) quote = null;
            continue;
        }
        if (ch === '/' && next === '/') { inLine = true; continue; }
        if (ch === '/' && next === '*') { inBlock = true; i++; continue; }
        if (ch === '"' || ch === "'" || ch === '`') { quote = ch; continue; }
        if (ch === '{') depth++;
        else if (ch === '}') { depth--; if (!depth) return src.slice(start, i + 1); }
    }
    throw new Error('unclosed function ' + name);
}

let cachedTemplateHtml = null;
function getLegacyBodyTemplate() {
    if (cachedTemplateHtml) return cachedTemplateHtml;
    const { win, doc } = H.createMiniWindow();
    win.window = win; win.document = doc; win.self = win;
    const $ = H.createJQueryLite(win, doc);
    win.$ = win.jQuery = $;
    win.Base64 = { encode: s => Buffer.from(s).toString('base64'), decode: s => Buffer.from(s, 'base64').toString('utf8') };
    win.nvram = {}; win.layer = { open() { return 1; }, close() {}, msg() {} }; win.show_menu = () => {};
    win.pkg_name = 'fancyss_hnd_full'; win.MODEL = 'TEST'; win.PKG_TYPE = 'full'; win.PKG_ARCH = 'hnd'; win.PKG_EXTA = '';
    win.render_allow_insecure_notice = () => '<b>warn</b>'; win.isArray = Array.isArray;
    win.gfwl = 5728; win.cdnn = 1234; win.chnl = 5728; win.chnn = 1000;
    const ctx = vm.createContext(win);
    for (const f of ['ss-menu.js', 'dns_servers.json.js', 'shunt_manifest.json.js']) {
        vm.runInContext(fs.readFileSync(path.join(ROOT, 'fancyss', 'res', f), 'utf8'), ctx);
    }
    const scope = new Proxy({}, {
        has(t, k) {
            if (k === Symbol.unscopables) return true;
            if (typeof k !== 'string') return false;
            return k in t || k.startsWith('option_') || k.startsWith('ph') || k === 'validator';
        },
        get(t, k) {
            if (k === Symbol.unscopables) return undefined;
            if (k in t) return t[k];
            if (typeof k === 'string') {
                if (k.startsWith('option_')) return [['0', '关闭'], ['1', '开启'], ['7', 'xray分流模式']];
                if (k.startsWith('ph')) return 'example';
                if (k === 'validator') return new Proxy({}, { get: () => () => true });
            }
            return undefined;
        }
    });
    ctx.__scope = scope;
    const bodyStart = ASP.lastIndexOf('<table class="content"', ASP.indexOf('<table width="760px"'));
    const frag = H.parseHTMLFragment(doc, ASP.slice(bodyStart));
    for (const c of frag._childNodes.slice()) doc.body.appendChild(c);
    const scripts = doc.body.getElementsByTagName('script');
    for (const sc of scripts) {
        const code = sc.textContent.replace(/<%[^%]*%>/g, 'test');
        if (code.trim()) vm.runInContext('with(__scope){\n' + code + '\n}', ctx);
    }
    for (const fn of ['render_subscription_manager_entry', 'hide_subscription_legacy_row_by_selector', 'init_subscription_manager_entry']) {
        vm.runInContext(extractFn(ASP, fn), ctx);
    }
    win.init_subscription_manager_entry();
    for (const sc of doc.getElementsByTagName('script').slice()) sc.remove ? sc.remove() : sc.parentNode.removeChild(sc);
    assert.ok(doc.getElementById('ss_basic_xray_network_security'), 'real basic form rendered');
    assert.ok(doc.getElementById('ss_basic_node_ipv4_only'), 'real ipv4 only field rendered');
    cachedTemplateHtml = doc.body.innerHTML;
    return cachedTemplateHtml;
}

function makeAjaxHarness() {
    const calls = [];
    const live = new Set();
    function ajax(opts) {
        const rec = { opts, type: (opts.type || 'GET').toUpperCase(), url: opts.url || '', data: opts.data, aborted: false, responded: false };
        const xhr = {
            aborted: false,
            abort() { rec.aborted = true; xhr.aborted = true; live.delete(xhr); },
            get readyState() { return rec.responded || rec.aborted ? 4 : 1; }
        };
        rec.xhr = xhr;
        calls.push(rec);
        live.add(xhr);
        return xhr;
    }
    function complete(rec, payload, force) {
        if ((rec.aborted || rec.responded) && !force) return false;
        rec.responded = true;
        live.delete(rec.xhr);
        if (rec.opts.success) rec.opts.success(payload === undefined ? { result: [{}] } : payload, 'success', rec.xhr);
        return true;
    }
    function completeMatching(urlPart, payload, count) {
        let n = 0;
        for (const rec of calls.slice()) {
            if (rec.responded || rec.aborted) continue;
            if (!urlPart || rec.url.indexOf(urlPart) !== -1) {
                if (complete(rec, payload)) n++;
                if (count && n >= count) break;
            }
        }
        return n;
    }
    function defaultPayload(url) {
        if (url.indexOf('/_api/ss_acl') !== -1) {
            return { result: [{ ss_acl_default_mode: '0', ss_acl_default_ports: '80,443', ss_acl_mode_1: '7', ss_acl_port_1: 'all', ss_acl_ip_1: '192.168.50.10', ss_acl_match_1: 'ip' }] };
        }
        if (url.indexOf('/_api/ss_subprof_') !== -1) {
            const prof = { name: '节点档案A', url: 'https://secret-sub.example.invalid/link?token=TOPSECRETTOKEN', enabled: true, node_count: 3, schedule_enabled: true, last_ok_ts: 1730000000 };
            return { result: [{ ss_subprof_ids: 'p1', ss_subprof_p1: Buffer.from(JSON.stringify(prof)).toString('base64'), ss_subprof_p1_state: Buffer.from(JSON.stringify({ last_ok_ts: 1730000000 })).toString('base64') }] };
        }
        if (url.indexOf('ss_status.txt') !== -1) return '国外IPv4 - 12ms ✓@@国内连接 - 3ms ✓';
        if (url.indexOf('ss_shunt_stats.json') !== -1) return { summary: { connection_count: '5', uptime_text: '01:02:03', total_uplink: '10MB', total_downlink: '20MB' } };
        if (url.indexOf('ss_log') !== -1) return 'log line XU6J03M6';
        return { result: [{}] };
    }
    function completeAllMatching(urlPart) {
        for (let guard = 0; guard < 20; guard++) {
            const n = completeMatching(urlPart, undefined);
            if (!n) break;
        }
    }
    return {
        ajax, calls, live,
        complete, completeMatching, completeAllMatching, defaultPayload,
        pendingUrls() { return calls.filter(c => !c.responded && !c.aborted).map(c => c.url); },
        writeCalls() { return calls.filter(c => c.type !== 'GET'); },
        migrationCalls() { return calls.filter(c => /migrate_schema2|migrate_legacy|auto_migrate/i.test(c.url + ' ' + String(c.data || ''))); }
    };
}

function buildFixture(opts = {}) {
    const pkgType = opts.edition || 'full';
    const pkgArch = opts.arch || 'hnd';
    const { win, doc, scheduler, history } = H.createMiniWindow({ hash: opts.hash || '' });
    win.window = win; win.document = doc; win.self = win; win.top = win;
    win.PKG_TYPE = pkgType; win.PKG_ARCH = pkgArch; win.PKG_NAME = 'fancyss'; win.PKG_EXTA = '';
    const $ = H.createJQueryLite(win, doc);
    win.$ = win.jQuery = $;
    win.E = id => (typeof id === 'string' ? doc.getElementById(id) : id);
    win.showhide = (id, show) => { const el = doc.getElementById(id); if (el) el.style.display = show ? '' : 'none'; };
    win.db_ss = Object.assign({ ss_basic_enable: '1', ss_basic_mode: '2', ss_basic_version_local: '3.6.10', ssconf_basic_node: '1', ss_basic_dns_plan: '1' }, opts.dbSs || {});
    win.db_fss = Object.assign({}, opts.dbFss || {});
    if (opts.legacySchema) {
        win.db_ss.ssconf_basic_name_1 = 'Legacy A'; win.db_ss.ssconf_basic_name_9 = 'Legacy B';
        win.db_fss.fss_data_schema = '1';
    } else if (opts.schema2) win.db_fss.fss_data_schema = '2';
    win.confs = { 1: { name: opts.longName ? '超长节点名称-'.repeat(25) + '东京' : '香港 01', type: String(opts.nodeType || '4') } };
    win.ss_nodes = opts.zeroNodes ? [] : ['1'];
    win.node_nu = opts.zeroNodes ? 0 : 1;
    win.node_max = opts.zeroNodes ? 0 : 1;
    win.confs_list = [];
    win.shuntRulesState = opts.shuntRules || [{ preset: 'netflix', target_node_id: '1', enabled: '1' }];
    win.shuntCustomPresetsState = opts.customPresets || [];
    win.subscribeProfilesState = [];
    win.textFilePollStates = {};
    win.current_log_view = 'plugin';
    win.changeGeneration = 0;
    win.layer = {
        opens: 0, closed: [],
        open(opts) { this.opens++; const id = 'layui-layer' + (this.opens + 100); const box = doc.createElement('div'); box.id = id; box.setAttribute('class', 'layui-layer'); box.style.display = 'block'; box.innerHTML = '<div class="layui-layer-title"></div><div class="layui-layer-content"></div><a class="layui-layer-close" href="javascript:;">x</a>'; box.querySelector('.layui-layer-content').innerHTML = typeof opts.content === 'string' ? opts.content : ''; doc.body.appendChild(box); box.__layerOpts = opts; return this.opens + 100; },
        close(idx) { this.closed.push(idx); const el = doc.getElementById('layui-layer' + idx); if (el) el.style.display = 'none'; },
        closeAll() { for (const l of doc.querySelectorAll('.layui-layer')) l.style.display = 'none'; },
        msg() { return 1; },
        confirm(msg, opts, yes) { if (yes) yes(1); }
    };

    // Build template DOM.
    const frag = H.parseHTMLFragment(doc, getLegacyBodyTemplate());
    for (const c of frag._childNodes.slice()) doc.body.appendChild(c);
    win.init_subscription_manager_entry = () => {};
    win.htmlEscape = s => String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
    win.Base64 = { encode: s => Buffer.from(String(s)).toString('base64'), decode: s => Buffer.from(String(s), 'base64').toString('utf8') };
    win.SHUNT_PRESET_MANIFEST = [
        { id: 'netflix', label: 'Netflix' }, { id: 'youtube', label: 'YouTube' }, { id: 'openai', label: 'OpenAI 超长内置合集名称用于换行验证' }
    ];
    // Runtime hooks expected by read-only controllers in real page.
    win.verifyFields = () => { safeApplyVisibility(); };
    function safeApplyVisibility() {
        const t = (win.confs[doc.getElementById('ssconf_basic_node').value] || {}).type || '0';
        const ctxFlags = { xray_on: t === '4' || t === '3', v2ray_on: t === '3', x_json_off: true, v_json_off: true, x_tls_on: doc.getElementById('ss_basic_xray_network_security').value === 'tls' };
        for (const row of doc.querySelectorAll('[data-show]')) {
            const tokens = String(row.getAttribute('data-show')).split(/\s+/);
            const ok = tokens.every(k => ctxFlags[k] !== undefined ? ctxFlags[k] : true);
            row.style.display = ok ? '' : 'none';
        }
    }
    win.update_visibility = () => {};
    win.refresh_shunt_ui = () => {};
    win.apply_ss_status = (txt) => { if (doc.getElementById('ss_state2')) doc.getElementById('ss_state2').textContent = txt; };
    win.stop_front_status_runtime = () => { win.__stoppedFront = (win.__stoppedFront || 0) + 1; };
    win.stop_shunt_stats_runtime = () => { win.__stoppedShunt = (win.__stoppedShunt || 0) + 1; };
    win.stop_node_latency_live_runtime = () => { win.__stoppedLatency = (win.__stoppedLatency || 0) + 1; };
    win.stop_shunt_uptime_tick = () => {};
    win.close_optional_socket = name => { win[name] = null; };
    win.cancel_add_node = () => { doc.getElementById('add_fancyss_node').style.display = 'none'; if (doc.getElementById('node_editor_overlay')) doc.getElementById('node_editor_overlay').style.display = 'none'; };
    win.Add_profile = () => { doc.getElementById('add_fancyss_node').style.display = 'block'; };
    win.edit_conf_table = () => { doc.getElementById('add_fancyss_node').style.display = 'block'; };
    win.open_node_card_qrcode = () => { doc.getElementById('qrcode_show').style.display = 'block'; };
    win.cleanCode = () => { doc.getElementById('qrcode_show').style.display = 'none'; };
    win.open_latency_sett = () => { doc.getElementById('latency_test_settings').style.visibility = 'visible'; doc.getElementById('latency_test_settings').style.display = 'block'; };
    win.leav_test_sett = () => { doc.getElementById('latency_test_settings').style.visibility = 'hidden'; doc.getElementById('latency_test_settings').style.display = 'none'; };
    win.close_proc_status = () => { doc.getElementById('detail_status').style.display = 'none'; };
    win.close_dns_status = () => { doc.getElementById('dns_status_div').style.display = 'none'; };
    win.close_ssf_status = () => { if (doc.getElementById('ssf_status_div')) doc.getElementById('ssf_status_div').style.visibility = 'hidden'; };
    win.close_ssc_status = () => { if (doc.getElementById('ssc_status_div')) doc.getElementById('ssc_status_div').style.visibility = 'hidden'; };
    win.get_log_calls = 0;
    win.get_log = () => { win.get_log_calls++; };
    win.hide_log_switch_panel = () => { const el = doc.getElementById('log_switch_panel'); if (el) el.style.display = 'none'; };
    win.show_log_switch_panel = () => { const el = doc.getElementById('log_switch_panel'); if (el) el.style.display = 'block'; };
    win.load_latency_cache_calls = 0;
    win.load_latency_cache = () => { win.load_latency_cache_calls++; };
    win.download_route_file = (...args) => { win.__downloads = win.__downloads || []; win.__downloads.push(args); };

    // ACL table builder mirroring refresh_acl_table GET + DOM contract.
    win.refresh_acl_table = function(q, cb) {
        return $.ajax({
            type: 'GET', url: '/_api/ss_acl', dataType: 'json',
            success(data) {
                win.db_acl = (data && data.result && data.result[0]) || {};
                const host = doc.getElementById('ss_acl_table');
                if (!host) return;
                let html = '<table id="ACL_table" class="list_table"><tr><th>匹配方式</th><td><input type="text" id="ss_acl_match_input_marker" style="display:none" /></td></tr><tr><td><select id="ss_acl_match"><option value="auto">自动</option><option value="mac">MAC</option><option value="ip" selected>IP</option></select></td></tr>';
                const keys = Object.keys(win.db_acl).filter(k => /^ss_acl_ip_\d+$/.test(k));
                for (const k of keys) {
                    const rid = k.slice(10);
                    html += '<tr><td><select id="ss_acl_match_' + rid + '"><option value="auto">自动</option><option value="ip" selected>IP</option></select></td></tr>';
                }
                host.innerHTML = html;
                doc.getElementById('ss_acl_match').value = 'auto';
                if (cb) cb();
            },
            error() { if (cb) cb(); }
        });
    };

    const net = makeAjaxHarness();
    win.__fssAjax = net.ajax;
    for (const k of Object.keys(win.db_ss)) {
        const el = doc.getElementById(k);
        if (!el || !el.tagName) continue;
        if (el.tagName === 'INPUT' && el.type === 'checkbox') el.checked = String(win.db_ss[k]) === '1';
        else if (el.tagName === 'SELECT' || (el.tagName === 'INPUT' && el.type !== 'button')) el.value = String(win.db_ss[k]);
    }
    const ctrl = Nav.createController({
        window: win, document: doc, location: win.location, history: win.history,
        setTimeout: scheduler.setTimeout, clearTimeout: scheduler.clearTimeout,
        ajax: net.ajax
    });
    win.Fss4Nav = ctrl;
    return { win, doc, scheduler, history, ctrl, net, $ };
}

function uniqueIds(doc) {
    const seen = new Set(), dups = [];
    for (const n of doc.querySelectorAll('[id]')) {
        const id = n.getAttribute('id');
        if (!id) continue;
        if (seen.has(id)) dups.push(id);
        seen.add(id);
    }
    return dups;
}

function owningPageOf(doc, el) {
    let cur = el;
    while (cur) {
        if (cur.getAttribute && cur.getAttribute('data-fss4-page')) return cur.getAttribute('data-fss4-page');
        cur = cur.parentNode;
    }
    return null;
}

const suites = [];
function suite(name, fn) { suites.push({ name, fn }); }

suite('33 pages, 6 groups and canonical hashes match sibling issues', () => {
    assert.equal(Nav.GROUPS.length, 6);
    assert.equal(Nav.PAGES.length, 33);
    const counts = {};
    const hashes = new Set(), ids = new Set();
    for (const p of Nav.PAGES) {
        counts[p.group] = (counts[p.group] || 0) + 1;
        assert.ok(!hashes.has(p.hash), 'duplicate hash ' + p.hash);
        assert.ok(!ids.has(p.id), 'duplicate id ' + p.id);
        hashes.add(p.hash); ids.add(p.id);
    }
    assert.deepEqual(counts, { overview: 4, shunt: 4, nodes: 7, network: 8, diag: 5, maint: 5 });
    const expected = ['#home', '#status', '#welcome', '#help', '#rules', '#library', '#custom', '#flow', '#nodes', '#config', '#profiles', '#imports', '#defaults', '#speed', '#prefs', '#devices', '#acl', '#wan', '#dns', '#china', '#smart', '#dual', '#rtc', '#diag', '#fail', '#checks', '#dig', '#logs', '#main', '#update', '#backup', '#cron', '#core'];
    assert.deepEqual(Nav.PAGES.map(p => '#' + p.hash), expected);
});

suite('10 legacy tabs and legacy hash formats map to valid pages', () => {
    assert.equal(Nav.LEGACY_TABS.length, 10);
    assert.deepEqual(Nav.LEGACY_TABS.map(t => t.index), [0, 1, 2, 3, 4, 5, 7, 8, 9, 10]);
    for (const lt of Nav.LEGACY_TABS) {
        const page = Nav.PAGE_BY_ID[lt.pageId];
        assert.ok(page, 'legacy tab target exists ' + lt.index);
        const f = buildFixture({ hash: '#tab=' + lt.index, dbSs: { ss_basic_mode: '7' } });
        assert.equal(f.ctrl.start(), true);
        assert.equal(f.doc.getElementById('fss4-root') !== null, true);
        assert.equal(f.ctrl.getDiagnostics().activePageId, lt.pageId);
        assert.equal(f.win.location.hash, '#' + page.hash);
        assert.deepEqual(f.ctrl.getDiagnostics().visiblePageIds, [lt.pageId]);
        f.ctrl.stop();
    }
    const aliasCases = [
        ['#home', 'plan-overview'], ['#help', 'help'], ['#0', 'node-editor'], ['#show-btn8', 'acl'],
        ['#tablet_4', 'wblist'], ['#tab_10', 'history-logs'], ['#tab=3', 'dns-plan'], ['#wblist', 'wblist'],
        ['#subscribe', 'sub-profiles'], ['#/p/config', 'node-editor'], ['#page=speed', 'latency-test'],
        ['#view=dns-plan', 'dns-plan'], ['#addons', 'node-display']
    ];
    const f = buildFixture({ hash: '#home' });
    f.ctrl.start();
    for (const [hash, expectedPage] of aliasCases) {
        f.ctrl.navigateHash(hash);
        assert.equal(f.ctrl.getDiagnostics().activePageId, expectedPage, hash);
        assert.equal(f.ctrl.getDiagnostics().pageVisible, true);
        assert.equal(f.net.writeCalls().length, 0, 'zero POST/ writes from legacy hash navigation');
        assert.equal(f.net.migrationCalls().length, 0);
    }
    f.ctrl.stop();
});

suite('all 33 deep links are directly reachable with one visible active page and no duplicate IDs', () => {
    for (const pkg of [['hnd', 'full'], ['hnd', 'lite'], ['hnd_v8', 'full'], ['hnd_v8', 'lite']]) {
        for (const p of Nav.PAGES) {
            const f = buildFixture({ hash: '#' + p.hash, arch: pkg[0], edition: pkg[1], dbSs: { ss_basic_mode: '7' } });
            f.ctrl.start();
            assert.equal(f.ctrl.getDiagnostics().activePageId, p.id, pkg.join('/') + ' deep link ' + p.hash);
            assert.deepEqual(f.ctrl.getDiagnostics().visiblePageIds, [p.id], 'only active page visible');
            const sec = f.doc.getElementById('fss4-page-' + p.id);
            assert.equal(sec.hidden, false);
            assert.notEqual(sec.style.display, 'none');
            assert.equal(uniqueIds(f.doc).length, 0, 'no duplicate IDs on ' + p.id);
            assert.equal(f.net.writeCalls().length, 0);
            f.ctrl.stop();
        }
    }
});

suite('every legacy form control lands in exactly one page container (no stranded/cropped form fields)', () => {
    const f = buildFixture({ hash: '#home' });
    const controlIds = [];
    for (const tag of ['input', 'select', 'textarea']) {
        for (const el of f.doc.getElementsByTagName(tag)) if (el.id) controlIds.push(el.id);
    }
    assert.ok(controlIds.length >= 320, 'expected 3.6.10-scale control set, got ' + controlIds.length);
    f.ctrl.start();
    const missing = [];
    for (const id of controlIds) {
        if (id.indexOf('show_btn') === 0) continue; // replaced by 6+33 navigation; legacy clicks still route via handle_tab_click.
        const el = f.doc.getElementById(id);
        if (owningPageOf(f.doc, el)) continue;
        let inOverlay = false, cur = el;
        while (cur) {
            const cid = cur.id || (cur.getAttribute && cur.getAttribute('id'));
            if (cid === 'add_fancyss_node' || cid === 'latency_test_settings' || cid === 'ss_switch_table' || cid === 'fss4-apply-dock' ||
                cid === 'detail_status' || cid === 'ssf_status_div' || cid === 'ssc_status_div' ||
                cid === 'dns_status_div' || cid === 'qrcode_show') inOverlay = true;
            cur = cur.parentNode;
        }
        if (!inOverlay) missing.push(id);
    }
    assert.deepEqual(missing, [], 'stranded form controls outside pages/overlays');
    assert.equal(uniqueIds(f.doc).length, 0);
    f.ctrl.stop();
});

suite('shunt pages are mode-7 active, retain current entry with non-active notice on mode switch', () => {
    const f = buildFixture({ hash: '#rules', dbSs: { ss_basic_mode: '7', ss_basic_enable: '1' } });
    f.win.db_ss.ss_basic_enable = '1';
    f.ctrl.start();
    const subHashes = () => f.doc.querySelectorAll('#fss4-subnav a').map(n => n.getAttribute('data-fss4-hash'));
    assert.deepEqual(subHashes(), ['rules', 'library', 'custom', 'flow']);

    f.doc.getElementById('ss_basic_mode').value = '2';
    f.ctrl.syncMode();
    let d = f.ctrl.getDiagnostics();
    assert.equal(d.activePageId, 'shunt-rules', 'switching away from 7 keeps current page');
    assert.equal(d.pageVisible, true);
    assert.deepEqual(subHashes(), ['rules', 'library', 'custom', 'flow'], 'all four shunt subnav links retained while non-active');
    const links = f.doc.querySelectorAll('#fss4-subnav a');
    assert.equal(links.length, 4);
    for (const l of links) {
        assert.ok(l.textContent.indexOf('非活动') !== -1, 'each link labelled non-active in text: ' + l.textContent);
        assert.equal(l.getAttribute('aria-disabled'), null, 'link stays clickable without aria-disabled');
        assert.ok(l.classList.contains('is-inactive'));
    }
    const notice = f.doc.getElementById('fss4-page-notice-shunt-rules');
    assert.equal(notice.hidden, false);
    assert.ok(notice.textContent.indexOf('非活动') !== -1);
    assert.ok(f.doc.getElementById('fss4-page-notice-shunt-rules').textContent.indexOf('未被清空') !== -1);

    // Clicking retained subnav links with real DOM click events navigates to each shunt page and back.
    for (const [hash, pageId] of [['custom', 'shunt-custom'], ['library', 'shunt-presets'], ['flow', 'shunt-status'], ['rules', 'shunt-rules']]) {
        const link = f.doc.querySelector('#fss4-subnav a[data-fss4-hash="' + hash + '"]');
        assert.ok(link, 'clickable subnav link exists for ' + hash);
        link.click();
        assert.equal(f.ctrl.getDiagnostics().activePageId, pageId, 'subnav click reaches ' + pageId);
        assert.ok(f.doc.getElementById('fss4-page-notice-' + pageId).textContent.indexOf('非活动') !== -1);
    }

    // Deep link #library in non-mode 7 must offer working way back to rules (subnav AND page action link).
    f.win.location.hash = '#library';
    assert.equal(f.ctrl.getDiagnostics().activePageId, 'shunt-presets');
    const subBackRules = f.doc.querySelector('#fss4-subnav a[data-fss4-hash="rules"]');
    subBackRules.click();
    assert.equal(f.ctrl.getDiagnostics().activePageId, 'shunt-rules', 'subnav rules link from library deep link');
    f.ctrl.navigateHash('#library');
    const headerBackRules = f.doc.querySelector('[data-fss4-page="shunt-presets"] a[data-fss4-hash="rules"]');
    assert.ok(headerBackRules, 'header rules link also present on library page');
    headerBackRules.click();
    assert.equal(f.ctrl.getDiagnostics().activePageId, 'shunt-rules', 'page action rules link from library deep link');
    f.win.location.hash = '#library';
    assert.equal(f.ctrl.getDiagnostics().activePageId, 'shunt-presets');
    // Way out via navigation link works.
    f.ctrl.navigateHash('#home');
    assert.equal(f.ctrl.getDiagnostics().activePageId, 'plan-overview');

    f.doc.getElementById('ss_basic_mode').value = '7';
    f.ctrl.syncMode();
    f.ctrl.navigateHash('#rules');
    assert.deepEqual(subHashes(), ['rules', 'library', 'custom', 'flow']);
    f.ctrl.stop();
});

suite('all 10 legacy tabs, forward/back, focus, filters, scroll and drafts are preserved across notification jumps', () => {
    const f = buildFixture({ hash: '#tab=1', dbSs: { ss_basic_mode: '2', ss_basic_enable: '1' } });
    f.ctrl.start();
    assert.equal(f.ctrl.getDiagnostics().activePageId, 'node-library');

    const filter = f.doc.getElementById('fss4-node-filter');
    filter.value = '香港筛选词';
    filter.focus();
    f.win.scrollY = 333;
    f.win.scrollX = 7;

    f.ctrl.navigateHash('#acl?field=ss_acl_match');
    assert.equal(f.ctrl.getDiagnostics().activePageId, 'acl');
    // ACL read is on-demand and pending -> focus temporarily on condition notice, never changing config.
    const matchBefore = f.doc.getElementById('ss_acl_match');
    assert.ok(!matchBefore || matchBefore.value === 'auto');
    assert.equal(f.net.calls.filter(c => c.url.indexOf('/_api/ss_acl') === 0).length, 1);
    assert.equal(f.net.calls.find(c => c.url.indexOf('/_api/ss_acl') === 0).type, 'GET');

    // Complete the read -> real control receives focus and its value is not modified.
    f.net.completeMatching('/_api/ss_acl', f.net.defaultPayload('/_api/ss_acl'));
    assert.ok(f.doc.getElementById('ss_acl_match'), 'ACL table built from GET');
    assert.equal(f.doc.activeElement.id, 'ss_acl_match');
    assert.equal(f.doc.getElementById('ss_acl_match').value, 'auto');

    // Draft on a different page too.
    f.ctrl.navigateHash('#wan');
    f.doc.getElementById('ss_wan_white_ip').value = '203.0.113.99/32-draft';
    f.doc.getElementById('ss_wan_white_ip').focus();
    f.win.scrollY = 180;
    f.ctrl.navigateHash('#help');
    assert.equal(f.doc.getElementById('fss4-help-search').value, '');
    f.doc.getElementById('fss4-help-search').value = 'ss_acl_match';
    f.ctrl.runAction('help-search');

    // Click back button (real DOM event delegation).
    f.doc.getElementById('fss4-btn-back').click();
    assert.equal(f.ctrl.getDiagnostics().activePageId, 'wblist');
    assert.equal(f.doc.getElementById('ss_wan_white_ip').value, '203.0.113.99/32-draft');
    assert.equal(f.doc.activeElement.id, 'ss_wan_white_ip');
    assert.equal(f.win.scrollY, 180);

    // Browser forward goes back to help (index 3), then back returns to wblist draft, then back to acl.
    f.win.history.forward();
    assert.equal(f.ctrl.getDiagnostics().activePageId, 'help');
    assert.equal(f.doc.getElementById('fss4-help-search').value, 'ss_acl_match');
    f.win.history.back();
    assert.equal(f.ctrl.getDiagnostics().activePageId, 'wblist');
    assert.equal(f.doc.getElementById('ss_wan_white_ip').value, '203.0.113.99/32-draft');
    f.win.history.back();
    assert.equal(f.ctrl.getDiagnostics().activePageId, 'acl');

    // Return to node-library via multiple backs and check filter+focus+scroll restoration.
    f.ctrl.navigateHash('#nodes');
    assert.equal(f.doc.getElementById('fss4-node-filter').value, '香港筛选词', 'filter input DOM value survives cross-page visits');
    assert.equal(f.net.writeCalls().length, 0);
    assert.equal(f.net.migrationCalls().length, 0);
    f.ctrl.stop();
});

suite('ss_acl_match and ss_basic_node_ipv4_only locate in all 4 packages via old menu and field names without writes', () => {
    for (const [arch, edition] of [['hnd', 'full'], ['hnd', 'lite'], ['hnd_v8', 'full'], ['hnd_v8', 'lite']]) {
        const f = buildFixture({ hash: '#help', arch, edition });
        f.ctrl.start();
        assert.equal(f.ctrl.getDiagnostics().edition.packageKey, arch + '_' + edition);
        for (const q of ['ss_acl_match', '匹配方式', '访问控制', 'ss_acl_match_1']) {
            const hits = f.ctrl.searchHelp(q).filter(r => r.pageId === 'acl' && r.fieldId.indexOf('ss_acl_match') === 0);
            assert.ok(hits.length > 0, arch + '/' + edition + ' search ' + q + ' finds ACL match field');
            assert.ok(hits[0].availability === 'available');
        }
        for (const q of ['ss_basic_node_ipv4_only', '节点域名仅解析IPv4', '附加功能']) {
            const hits = f.ctrl.searchHelp(q);
            assert.ok(hits.some(r => r.fieldId === 'ss_basic_node_ipv4_only' && r.pageId === 'dns-plan'), arch + '/' + edition + ' search ' + q);
        }
        // Locate via help key end-to-end.
        const aclItem = f.ctrl.searchHelp('ss_acl_match').find(r => r.fieldId === 'ss_acl_match');
        assert.equal(f.ctrl.locateHelpKey(aclItem.key), true);
        assert.equal(f.ctrl.getDiagnostics().activePageId, 'acl');
        f.net.completeMatching('/_api/ss_acl', f.net.defaultPayload('/_api/ss_acl'));
        assert.equal(f.doc.activeElement.id, 'ss_acl_match');

        const dnsItem = f.ctrl.searchHelp('ss_basic_node_ipv4_only').find(r => r.fieldId === 'ss_basic_node_ipv4_only');
        f.ctrl.locateHelpKey(dnsItem.key);
        assert.equal(f.ctrl.getDiagnostics().activePageId, 'dns-plan');
        assert.equal(f.doc.activeElement.id, 'ss_basic_node_ipv4_only');

        // Cross-entry from IPv6 page (#dual) to DNS page node-ipv4-only field.
        f.ctrl.navigateHash('#dual');
        assert.equal(f.ctrl.getDiagnostics().activePageId, 'ipv6');
        f.doc.getElementById('fss4-ipv6-cross-ipv4-only').click();
        assert.equal(f.ctrl.getDiagnostics().activePageId, 'dns-plan');
        assert.equal(f.doc.activeElement.id, 'ss_basic_node_ipv4_only');
        assert.equal(f.win.PKG_TYPE, edition, 'package edition untouched');
        assert.equal(f.net.writeCalls().length, 0);
        assert.equal(f.net.migrationCalls().length, 0);
        f.ctrl.stop();
    }
});

suite('Xray transport security old entries share #96 editor; Lite AnyTLS only states version limit without save', () => {
    const f = buildFixture({ hash: '#help', edition: 'full' });
    f.ctrl.start();
    const results = f.ctrl.searchHelp('Xray 传输安全');
    const fromAccount = results.find(r => r.fieldId === 'ss_basic_xray_network_security');
    const fromNodes = results.find(r => r.fieldId === 'ss_node_table_xray_network_security');
    assert.ok(fromAccount && fromNodes);
    assert.equal(fromAccount.href, '#config');
    assert.equal(fromNodes.href, fromAccount.href);
    assert.equal(fromAccount.editorIssue, 96);
    assert.equal(fromNodes.editorIssue, 96);
    assert.equal(fromAccount.editorKey, fromNodes.editorKey);
    assert.equal(fromAccount.focusId, fromNodes.focusId);

    f.ctrl.locateHelpKey(fromAccount.key);
    assert.equal(f.ctrl.getDiagnostics().activePageId, 'node-editor');
    assert.equal(f.ctrl.getDiagnostics().canonicalHash, '#config');
    assert.equal(f.doc.activeElement.id, fromAccount.focusId);
    f.ctrl.navigateHash('#home');
    f.ctrl.locateHelpKey(fromNodes.key);
    assert.equal(f.ctrl.getDiagnostics().activePageId, 'node-editor');
    assert.equal(f.ctrl.getDiagnostics().canonicalHash, '#config');
    assert.equal(f.doc.activeElement.id, fromNodes.focusId);
    // No protocol switch happened to force field display.
    assert.equal(f.doc.getElementById('ssconf_basic_node').value, '1');
    assert.equal(f.net.writeCalls().length, 0);
    f.ctrl.stop();

    const lite = buildFixture({ hash: '#help', edition: 'lite' });
    lite.ctrl.start();
    for (const proto of ['AnyTLS', 'NaïveProxy', 'TUIC']) {
        const rs = lite.ctrl.searchHelp(proto);
        assert.ok(rs.length, 'Lite finds ' + proto + ' in help');
        assert.ok(rs.some(r => r.availability === 'restricted'), proto + ' marked restricted');
        const item = rs.find(r => r.availability === 'restricted');
        assert.ok(item.limitation.indexOf('Full') !== -1 && item.limitation.indexOf('Lite') !== -1);
        lite.ctrl.locateHelpKey(item.key);
        const d = lite.ctrl.getDiagnostics();
        assert.equal(d.activePageId, item.pageId);
        assert.equal(d.edition.edition, 'lite', 'edition never switched');
        assert.equal(d.pageVisible, true);
        assert.equal(lite.doc.getElementById('fss4-config-limitation').hidden, false);
        assert.ok(lite.doc.getElementById('fss4-config-limitation').textContent.indexOf('Full') !== -1);
    }
    assert.equal(lite.net.writeCalls().length, 0);
    assert.equal(lite.net.migrationCalls().length, 0);
    lite.ctrl.stop();
});

suite('read-only data is fetched on demand; old nodes/profiles/upgrade prompts send zero migration requests', () => {
    const f = buildFixture({ hash: '#home', legacySchema: true });
    f.win.db_fss.fss_data_migration_notice = '1';
    let migrateSpy = 0;
    f.win.auto_migrate_node_storage = () => { migrateSpy++; };
    f.ctrl.start();
    // Auto upgrade notice opens locally with 3 actions and zero migration/POST.
    assert.equal(f.ctrl.getDiagnostics().modalOpen, true);
    assert.equal(f.doc.getElementById('fss4-modal-mask').hidden, false);
    assert.equal(f.net.calls.filter(c => c.url.indexOf('/_api/') !== -1 || c.type !== 'GET').length, 0, 'auto upgrade notice sends zero API/migration requests by itself');
    const later = f.doc.getElementById('fss4-modal-later');
    assert.equal(later.textContent, '稍后处理');

    // Click 稍后处理 -> closes locally with focus returned to heading/opener, still 0 requests.
    later.click();
    assert.equal(f.ctrl.getDiagnostics().modalOpen, false);
    assert.equal(f.net.writeCalls().length, 0);

    // Repeatedly enter legacy node, legacy archive and upgrade notice.
    for (let i = 0; i < 4; i++) {
        f.ctrl.navigateHash('#tab=1'); // legacy 节点管理 -> #nodes
        assert.equal(f.ctrl.getDiagnostics().activePageId, 'node-library');
        f.ctrl.navigateHash('#tab=7'); // legacy 更新管理订阅 -> #profiles
        assert.equal(f.ctrl.getDiagnostics().activePageId, 'sub-profiles');
        f.net.completeMatching('/_api/ss_subprof_', f.net.defaultPayload('/_api/ss_subprof_'));
        assert.ok(f.doc.getElementById('fss4-summary-sub-profiles').textContent.indexOf('节点档案A') !== -1);
        assert.equal(f.doc.getElementById('fss4-summary-sub-profiles').textContent.indexOf('TOPSECRETTOKEN'), -1, 'subscription URL token never rendered');
        f.ctrl.runAction('upgrade-open');
        assert.equal(f.ctrl.getDiagnostics().modalOpen, true);
        f.ctrl.handleKey('Escape');
        assert.equal(f.ctrl.getDiagnostics().modalOpen, false);
    }
    // Also allowMigrate=false on legacy load_subscription_profiles in ASP.
    const loadFnSrc = extractFn(ASP, 'is_fss4_nav_enabled') + '\n' + extractFn(ASP, 'load_subscription_profiles');
    const loadCtx = vm.createContext({ window: { Fss4Nav: { isEnabled: () => true } }, subscribeProfilesLoading: false });
    vm.runInContext('function load_subscription_profiles_http(cb, allow){ globalThis.capturedAllow = allow; }\n' + loadFnSrc + '\nload_subscription_profiles(function(){});', loadCtx);
    assert.equal(loadCtx.capturedAllow, false, 'Fss4 mode disables implicit migrate_legacy in load_subscription_profiles');

    // Upgrade download button triggers download_route_file(1) only when explicitly clicked.
    f.ctrl.runAction('upgrade-open');
    f.doc.getElementById('fss4-modal-download').click();
    assert.equal(f.win.__downloads && f.win.__downloads.length, 1);
    assert.deepEqual(f.win.__downloads[0], [1]);
    assert.equal(f.net.writeCalls().length, 0, 'download action itself made no direct write in controller (goes through explicit legacy download)');

    // 返回 button in modal closes and returns to prior page.
    f.ctrl.navigateHash('#nodes');
    f.ctrl.runAction('upgrade-open');
    f.doc.getElementById('fss4-modal-back').click();
    assert.equal(f.ctrl.getDiagnostics().modalOpen, false);

    assert.equal(migrateSpy, 0);
    assert.equal(f.net.migrationCalls().length, 0);
    assert.equal(f.net.writeCalls().length, 0);
    f.ctrl.stop();
});

suite('ASP get_dbus_data does not auto-migrate schema 1 in Fss4 mode (real ASP function in VM)', () => {
    const src = extractFn(ASP, 'get_dbus_data');
    const calls = [];
    let autoMigrated = 0;
    const ctx = vm.createContext({
        window: { Fss4Nav: { isEnabled: () => true } },
        db_ss: {}, db_fss: { fss_data_schema: '1' }, document: {},
        alert() {}, console: { log() {} }, setTimeout() {},
        $: { ajax(opts) { calls.push(opts.url); opts.success({ result: [{ ss_basic_enable: '0', ssconf_basic_name_3: 'old' }] }); return {}; } },
        need_auto_migrate_nodes() { return !this.db_fss || true; },
        auto_migrate_node_storage() { autoMigrated++; },
        sync_pkg_runtime_meta() {}, normalize_latency_val() {}, normalize_smartdns_mode_value: s => s || '1',
        refresh_fss_bundle(cb) { cb(); },
        conf2obj() {}, init_smartdns_dns_ui() {}, generate_node_info() {}, init_global_form_options() {},
        refresh_options() {}, sync_shunt_state_from_dbus() {}, refresh_html() {}, is_latency_feature_enabled() { return false; },
        latency_test() { throw new Error('auto latency test ran'); }, init_subscription_manager_entry() {},
        ss_node_sel() {}, refresh_shunt_ui() {}, check_reference_notice() { throw new Error('reference POST notice ran'); },
        toggle_func() {}, version_show() {}, message_show() { throw new Error('zero-node modal popped'); },
        capture_node_form_defaults() {}, node_form_defaults: {}
    });
    // Need window global reference used by get_dbus_data to be ctx itself.
    ctx.window = ctx;
    ctx.Fss4Nav = { isEnabled: () => true };
    vm.runInContext(src, ctx);
    ctx.get_dbus_data(function() {});
    assert.equal(autoMigrated, 0, 'auto_migrate_node_storage never called');
    assert.deepEqual(calls, ['/_api/ss']);
});

suite('polling is single-instance, sequential and stops immediately on leaving page (status, shunt, logs)', () => {
    const f = buildFixture({ hash: '#home', dbSs: { ss_basic_mode: '7', ss_basic_enable: '1' } });
    f.win.db_ss.ss_basic_enable = '1';
    f.ctrl.start();
    // Initial status GET in flight; no timer yet until response completes (no overlap possible).
    assert.equal(f.net.calls.filter(c => c.url.indexOf('ss_status.txt') !== -1).length, 1);
    assert.equal(f.ctrl.getDiagnostics().timerCount, 0);
    f.scheduler.advance(60000);
    assert.equal(f.net.calls.filter(c => c.url.indexOf('ss_status.txt') !== -1).length, 1, 'no second status GET while first is in flight');

    f.net.completeMatching('ss_status.txt', f.net.defaultPayload('ss_status.txt'));
    assert.equal(f.ctrl.getDiagnostics().timerCount, 1, 'exactly one next-poll timer scheduled');
    // Re-navigating to same page repeatedly never duplicates timer or GET.
    for (let i = 0; i < 5; i++) f.ctrl.navigateHash('#home');
    assert.equal(f.ctrl.getDiagnostics().timerCount, 1);
    assert.equal(f.net.calls.filter(c => c.url.indexOf('ss_status.txt') !== -1).length, 1);

    f.scheduler.advance(8000);
    assert.equal(f.net.calls.filter(c => c.url.indexOf('ss_status.txt') !== -1).length, 2);
    f.net.completeMatching('ss_status.txt', f.net.defaultPayload('ss_status.txt'));
    assert.equal(f.ctrl.getDiagnostics().timerCount, 1);

    // Leave to wblist -> timers cancelled, inflight aborted, no further status requests over time.
    f.ctrl.navigateHash('#wan');
    assert.equal(f.ctrl.getDiagnostics().timerCount, 0);
    assert.equal(f.scheduler.pendingCount(), 0, 'fake scheduler has zero pending timers after leaving poll page');
    const statusCountAfterLeave = f.net.calls.filter(c => c.url.indexOf('ss_status.txt') !== -1).length;
    f.scheduler.advance(120000);
    assert.equal(f.net.calls.filter(c => c.url.indexOf('ss_status.txt') !== -1).length, statusCountAfterLeave);

    // Shunt-status poll runs only in mode 7, stops on mode change and on leave.
    f.doc.getElementById('ss_basic_mode').value = '7';
    f.ctrl.navigateHash('#flow');
    assert.equal(f.net.calls.filter(c => c.url.indexOf('ss_shunt_stats.json') !== -1).length, 1);
    f.net.completeMatching('ss_shunt_stats.json', f.net.defaultPayload('ss_shunt_stats.json'));
    assert.equal(f.ctrl.getDiagnostics().managedTimers.filter(t => t.indexOf('poll-') === 0).length, 1);
    f.doc.getElementById('ss_basic_mode').value = '2';
    f.ctrl.syncMode();
    assert.equal(f.ctrl.getDiagnostics().timerCount, 0, 'leaving mode 7 stops shunt poll immediately');
    const shuntGets = f.net.calls.filter(c => c.url.indexOf('ss_shunt_stats.json') !== -1).length;
    f.scheduler.advance(60000);
    assert.equal(f.net.calls.filter(c => c.url.indexOf('ss_shunt_stats.json') !== -1).length, shuntGets);

    // On-demand page GET is NOT prefetched on unrelated pages.
    assert.equal(f.net.calls.filter(c => c.url.indexOf('/_api/ss_acl') !== -1).length, 0, 'ACL never fetched on overview/shunt pages');
    assert.equal(f.net.calls.filter(c => c.url.indexOf('/_api/ss_subprof_') !== -1).length, 0, 'subscription profiles never prefetched');
    f.ctrl.stop();

    // Real ASP poll_text_file/get_log_httpd with textFilePollStates cleared on leave.
    const g = buildFixture({ hash: '#logs', dbSs: { ss_basic_mode: '2', ss_basic_enable: '1' } });
    delete g.win.get_log;
    for (const fn of ['is_fss4_nav_enabled', 'get_text_file_poll_state', 'clear_text_file_poll_state', 'schedule_text_file_poll', 'note_text_file_poll_progress', 'poll_text_file', 'is_main_log_view_visible', 'get_log_httpd', 'get_log']) {
        vm.runInContext(extractFn(ASP, fn), vm.createContext ? g.win.__ctx || (g.win.__ctx = vm.createContext(g.win)) : g.win);
    }
    g.win.is_main_log_view_visible = () => g.ctrl.isPageActive('history-logs');
    g.win.is_ws_available = () => false;
    g.win.get_current_log_http_path = () => '/_temp/ss_log.txt';
    g.win.get_current_log_empty_text = () => 'empty';
    g.win.autoTextarea = () => {};
    g.ctrl.start();
    assert.ok(g.net.calls.some(c => c.url.indexOf('ss_log.txt') !== -1), 'log read started on history-logs page');
    assert.ok(Object.keys(g.win.textFilePollStates).includes('main_log'), 'main_log poll state tracked on history-logs');
    g.ctrl.navigateHash('#acl');
    assert.equal(g.ctrl.getDiagnostics().timerCount, 0);
    assert.deepEqual(Object.keys(g.win.textFilePollStates), [], 'text file poll states cleared on route leave');
    const logGets = g.net.calls.filter(c => c.url.indexOf('ss_log') !== -1).length;
    // Force-complete old XHRs -> is_main_log_view_visible false prevents any reschedule.
    for (const rec of g.net.calls) if (rec.url.indexOf('ss_log') !== -1) g.net.complete(rec, 'still running', true);
    g.scheduler.advance(20000);
    assert.equal(g.net.calls.filter(c => c.url.indexOf('ss_log') !== -1).length, logGets, 'late log response after leave does not restart polling');
    assert.equal(g.net.writeCalls().length, 0);
    g.ctrl.stop();
});

suite('in-flight on-demand ACL GET is aborted on leave and late completion cannot steal focus', () => {
    // Use fallback readGet path (no refresh_acl_table) to exercise controller abort + generation guard directly.
    const f = buildFixture({ hash: '#home' });
    f.win.refresh_acl_table = undefined;
    f.ctrl.start();
    f.ctrl.navigateHash('#acl');
    assert.equal(f.ctrl.getDiagnostics().inflightCount, 1);
    const aclCall = f.net.calls.find(c => c.url === '/_api/ss_acl');
    f.ctrl.navigateHash('#nodes');
    assert.equal(aclCall.aborted, true, 'inflight XHR aborted on page leave');
    assert.equal(f.ctrl.getDiagnostics().inflightCount, 0);
    f.doc.getElementById('fss4-title-node-library').focus();
    // Simulate non-compliant transport invoking success after abort/leave.
    f.net.complete(aclCall, f.net.defaultPayload('/_api/ss_acl'), true);
    assert.equal(f.ctrl.getDiagnostics().activePageId, 'node-library');
    assert.equal(f.doc.activeElement.id, 'fss4-title-node-library', 'late response did not steal focus');
    assert.equal(f.net.writeCalls().length, 0);
    f.ctrl.stop();
});

suite('condition-hidden fields explain trigger conditions without changing node/protocol config', () => {
    const f = buildFixture({ hash: '#config', dbSs: { ss_basic_mode: '2', ssconf_basic_node: '1' } });
    // Select node is SS type 0 -> Xray transport security row hidden by data-show xray_on.
    f.win.confs['1'].type = '0';
    f.ctrl.start();
    const target = f.doc.getElementById('ss_basic_xray_network_security');
    // Simulate protocol visibility state hiding the row (as verifyFields does for non-Xray protocol).
    target.closest ? target.closest('tr').style.display = 'none' : (() => { let r = target.parentNode; while (r.tagName !== 'TR') r = r.parentNode; r.style.display = 'none'; })();
    f.ctrl.focusField('ss_basic_xray_network_security', { condition: '协议为 VMess/VLESS（Xray）且未启用 JSON 配置时显示' });
    assert.notEqual(f.doc.activeElement.id, 'ss_basic_xray_network_security', 'hidden input never receives focus');
    const banner = f.doc.getElementById('fss4-condition-node-editor');
    assert.equal(f.doc.activeElement.id, banner.id);
    assert.ok(banner.textContent.indexOf('ss_basic_xray_network_security') !== -1);
    assert.ok(banner.textContent.indexOf('VMess/VLESS') !== -1);
    assert.equal(f.doc.getElementById('ssconf_basic_node').value, '1');
    assert.equal(f.doc.getElementById('ss_basic_mode').value, '2');
    f.ctrl.stop();
});

suite('dialogs support Tab focus trap, Escape and focus restoration to opener (custom overlays, modal, layer)', () => {
    const f = buildFixture({ hash: '#home' });
    f.ctrl.start();
    const opener = f.doc.getElementById('fss4-ov-proc-status');
    opener.focus();
    f.win.open_node_card_qrcode('1'); // wrapped opener records trigger and focuses into overlay
    assert.ok(f.doc.getElementById('qrcode_show').contains(f.doc.activeElement), 'focus moved inside opened overlay');
    f.ctrl.handleKey('Escape');
    assert.equal(f.doc.getElementById('qrcode_show').style.display, 'none');
    assert.equal(f.doc.activeElement.id, 'fss4-ov-proc-status', 'focus returned to opener after Escape');

    // Upgrade modal trap + Escape focus return.
    opener.focus();
    f.ctrl.runAction('upgrade-open');
    assert.equal(f.doc.activeElement.id, 'fss4-modal-later');
    f.doc.getElementById('fss4-modal-back').focus();
    // Simulate real DOM keydown on document (bubbles through capture listener).
    H.createJQueryLite;
    const tabEv = { type: 'keydown', key: 'Tab', bubbles: true, cancelable: true, shiftKey: false, target: f.doc.getElementById('fss4-modal-back'), preventDefault() { this.pd = true; }, stopPropagation() {} };
    // Use dispatch through document node.
    const docListeners = (f.doc._listeners || []).filter(l => l.type === 'keydown');
    for (const l of docListeners) l.fn.call(f.doc, Object.assign(Object.create(Object.getPrototypeOf(tabEv)), tabEv));
    assert.equal(f.doc.activeElement.id.indexOf('fss4-modal-') === 0, true, 'Tab stays inside modal');
    const shiftEv = { type: 'keydown', key: 'Tab', shiftKey: true, target: f.doc.getElementById('fss4-modal-later'), preventDefault() {}, stopPropagation() {} };
    for (const l of docListeners) l.fn.call(f.doc, shiftEv);
    assert.ok(f.doc.activeElement.id.indexOf('fss4-modal-') === 0);
    f.ctrl.handleKey('Escape');
    assert.equal(f.ctrl.getDiagnostics().modalOpen, false);
    assert.equal(f.doc.activeElement.id, 'fss4-ov-proc-status');
    assert.equal(f.net.writeCalls().length, 0);

    // Layer dialog Escape closes layer and returns focus.
    const idx = f.win.layer.open({ content: '<button id="layer_inner_btn">关闭窗口</button>', btn: ['关闭窗口'] });
    assert.ok(f.doc.getElementById('layui-layer' + idx));
    f.ctrl.handleKey('Escape');
    assert.ok(f.win.layer.closed.indexOf(idx) !== -1, 'Escape closed layer dialog');
    f.ctrl.stop();
});

suite('zero-node, stopped-service, single-node and shunt states all avoid dead ends and never pop forced migration/modals', () => {
    const cases = [
        { name: 'zero-node', dbSs: { ss_basic_enable: '0', ss_basic_mode: '2' }, zeroNodes: true },
        { name: 'service-stopped', dbSs: { ss_basic_enable: '0', ss_basic_mode: '7' }, nodeType: 4 },
        { name: 'single-node', dbSs: { ss_basic_enable: '1', ss_basic_mode: '2', ss_basic_tablet: '1' }, nodeType: 4 },
        { name: 'shunt', dbSs: { ss_basic_enable: '1', ss_basic_mode: '7' }, nodeType: 4 }
    ];
    for (const c of cases) {
        const f = buildFixture(Object.assign({ hash: '' }, c));
        f.win.db_ss = Object.assign(f.win.db_ss, c.dbSs);
        f.ctrl.start();
        const d0 = f.ctrl.getDiagnostics();
        assert.equal(d0.visiblePageIds.length, 1, c.name + ' one page visible');
        assert.equal(d0.modalOpen, false, c.name + ' no forced modal on open');
        assert.equal(f.win.layer.opens, 0, c.name + ' no forced layer popups on open');
        if (c.name === 'zero-node') {
            assert.equal(d0.activePageId, 'first-setup', 'zero-node default landing goes to #welcome (first-setup)');
            f.ctrl.navigateHash('#home');
            assert.ok(f.doc.getElementById('fss4-page-plan-overview').textContent.length > 0);
            f.ctrl.navigateHash('#welcome');
            assert.ok(f.doc.getElementById('fss4-summary-first-setup').textContent.indexOf('零节点') !== -1);
            assert.equal(f.doc.getElementById('fss4-nav-group-overview') !== null, true);
        }
        if (c.name === 'service-stopped') {
            assert.equal(d0.activePageId, 'shunt-rules', 'mode 7 lands on #rules (shunt-rules)');
            assert.equal(f.ctrl.getDiagnostics().timerCount, 0, 'stopped service does not run status polling');
        }
        if (c.name === 'single-node') {
            assert.equal(d0.activePageId, 'node-library', 'single-node with ss_basic_tablet=1 lands on #nodes');
        }
        if (c.name === 'shunt') {
            assert.equal(d0.activePageId, 'shunt-rules', 'mode 7 lands on #rules (shunt-rules)');
        }
        // Visit all 33 pages in each state -> always exactly one visible page, zero writes.
        for (const p of Nav.PAGES) {
            f.ctrl.navigateHash('#' + p.hash);
            assert.equal(f.ctrl.getDiagnostics().activePageId, p.id, c.name + ' can reach ' + p.id);
            assert.equal(f.ctrl.getDiagnostics().visiblePageIds.length, 1);
            assert.equal(f.ctrl.getDiagnostics().pageVisible, true);
            const crumb = f.doc.getElementById('fss4-breadcrumb').textContent;
            assert.ok(crumb.indexOf(p.title) !== -1 && crumb.indexOf('#' + p.hash) !== -1, c.name + ' breadcrumb includes title & hash for ' + p.id + ': ' + crumb);
            // Every page has working links to help/overview in its page static links or global bar.
            assert.ok(f.doc.getElementById('fss4-btn-back'));
            assert.ok(f.doc.querySelector('#fss4-root a[href="#help"]'));
        }
        assert.equal(f.net.writeCalls().length, 0);
        assert.equal(f.net.migrationCalls().length, 0);
        f.ctrl.stop();
    }
});

function stagePackages() {
    const assets = fs.readdirSync(path.join(ROOT, 'fancyss/res'))
        .filter(name => /^fss4-.*\.(js|css)$/.test(name)).sort().map(name => 'fancyss/res/' + name);
    const hashInput = ['build.sh', 'fancyss/webs/Module_shadowsocks.asp', 'fancyss/res/ss-menu.js',
        'fancyss/res/shunt_manifest.json.js', ...assets]
        .map(f => fs.readFileSync(path.join(ROOT, f))).join('|');
    const hash = crypto.createHash('sha256').update(hashInput).digest('hex').slice(0, 20);
    const cacheRoot = path.join(os.tmpdir(), 'fss4-nav-stage-cache', hash);
    const keys = ['hnd_full', 'hnd_lite', 'hnd_v8_full', 'hnd_v8_lite'];
    const cacheDirs = Object.fromEntries(keys.map(k => [k, path.join(cacheRoot, 'stage', k, 'shadowsocks')]));
    const cachedLists = Object.fromEntries(keys.map(k => [k, fs.existsSync(path.join(cacheRoot, k + '.list')) ? fs.readFileSync(path.join(cacheRoot, k + '.list'), 'utf8') : '']));
    if (fs.existsSync(path.join(cacheRoot, '.ok')) && keys.every(k => cachedLists[k])) {
        return { tmp: null, dirs: cacheDirs, lists: cachedLists, cached: true };
    }
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'fss4-nav-build-'));
    const srcDir = path.join(tmp, 'src');
    const fancyDir = path.join(srcDir, 'fancyss');
    fs.mkdirSync(fancyDir, { recursive: true });
    for (const sub of ['webs', 'res', 'scripts']) {
        fs.cpSync(path.join(ROOT, 'fancyss', sub), path.join(fancyDir, sub), { recursive: true });
    }
    fs.mkdirSync(path.join(fancyDir, 'ss', 'rules'), { recursive: true });
    fs.copyFileSync(path.join(ROOT, 'fancyss', 'ss', 'version'), path.join(fancyDir, 'ss', 'version'));
    for (const b of ['arm', 'hnd', 'hnd_v8', 'qca', 'mtk', 'ipq32']) {
        fs.mkdirSync(path.join(fancyDir, 'bin-' + b, 'uredir'), { recursive: true });
    }
    const buildLines = fs.readFileSync(path.join(ROOT, 'build.sh'), 'utf8').split(/\r?\n/);
    const lastMakeIdx = buildLines.lastIndexOf('make');
    const defs = buildLines.slice(0, lastMakeIdx).join('\n') + '\nbuild_shunt_dns_filter() { return 0; }\n';
    fs.writeFileSync(path.join(srcDir, 'build_defs.sh'), defs);
    const runScript = [
        '#!/usr/bin/env bash',
        'set -euo pipefail',
        '. ./build_defs.sh',
        'for spec in "hnd full" "hnd lite" "hnd_v8 full" "hnd_v8 lite"; do',
        '  read -r plat typ <<< "$spec"',
        '  gen_folder "$plat" "$typ" release',
        '  mkdir -p ../stage/"${plat}_${typ}"',
        '  cp -rf shadowsocks "../stage/${plat}_${typ}/shadowsocks"',
        '  rm -rf shadowsocks',
        '  tar -czf "../stage/fancyss_${plat}_${typ}.tar.gz" -C "../stage/${plat}_${typ}" shadowsocks',
        '  tar -tzf "../stage/fancyss_${plat}_${typ}.tar.gz" > "../stage/${plat}_${typ}.list"',
        'done'
    ].join('\n') + '\n';
    fs.writeFileSync(path.join(tmp, 'run.sh'), runScript);
    let proc = null;
    if (process.platform === 'win32') {
        const wslCheck = spawnSync('wsl', ['-e', 'true'], { stdio: 'ignore', timeout: 10000 });
        if (!wslCheck.error && wslCheck.status === 0) {
            const toWsl = p => { const m = /^([A-Za-z]):[\\/](.*)$/.exec(p); return m ? '/mnt/' + m[1].toLowerCase() + '/' + m[2].replace(/\\/g, '/') : p; };
            const wslRepo = toWsl(ROOT), wslOut = toWsl(path.join(tmp, 'wslstage'));
            const bashBody = [
                'set -euo pipefail',
                'WROOT=$(mktemp -d /tmp/fss4-stage-XXXXXX)',
                'mkdir -p "$WROOT/src/fancyss/ss/rules"',
                'cp -rf "' + wslRepo + '/fancyss/webs" "' + wslRepo + '/fancyss/res" "' + wslRepo + '/fancyss/scripts" "$WROOT/src/fancyss/"',
                'cp "' + wslRepo + '/fancyss/ss/version" "$WROOT/src/fancyss/ss/version"',
                'for b in arm hnd hnd_v8 qca mtk ipq32; do mkdir -p "$WROOT/src/fancyss/bin-$b/uredir"; done',
                'cp "' + toWsl(path.join(srcDir, 'build_defs.sh')) + '" "$WROOT/src/build_defs.sh"',
                '(cd "$WROOT/src" && bash "' + toWsl(path.join(tmp, 'run.sh')) + '" )',
                // run.sh wrote ../stage relative to $WROOT/src -> $WROOT/stage
                'mkdir -p "' + wslOut + '"',
                'cp -rf "$WROOT/stage/." "' + wslOut + '/"',
                'rm -rf "$WROOT"'
            ].join('\n');
            // run.sh expects src/run.sh location; write it directly into $WROOT/src/run.sh instead.
            const fixedBash = bashBody
                .replace('(cd "$WROOT/src" && bash "' + toWsl(path.join(tmp, 'run.sh')) + '" )',
                    'cp "' + toWsl(path.join(tmp, 'run.sh')) + '" "$WROOT/src/run.sh"\n(cd "$WROOT/src" && bash "$WROOT/src/run.sh")');
            proc = spawnSync('wsl', ['-e', 'bash', '-s'], { input: fixedBash, encoding: 'utf8', timeout: 120000 });
            if (!proc.error && proc.status === 0) {
                fs.cpSync(path.join(tmp, 'wslstage'), path.join(tmp, 'stage'), { recursive: true });
            }
        }
    }
    if (!proc || proc.error || proc.status !== 0) proc = spawnSync('bash', [path.join(tmp, 'run.sh')], { cwd: srcDir, encoding: 'utf8', timeout: 120000 });
    if (proc.status !== 0) throw new Error('build.sh gen_folder staging failed:\n' + proc.stdout + '\n' + proc.stderr);
    const dirs = {}, lists = {};
    for (const [plat, typ] of [['hnd', 'full'], ['hnd', 'lite'], ['hnd_v8', 'full'], ['hnd_v8', 'lite']]) {
        const key = plat + '_' + typ;
        dirs[key] = path.join(tmp, 'stage', key, 'shadowsocks');
        lists[key] = fs.readFileSync(path.join(tmp, 'stage', key + '.list'), 'utf8');
    }
    fs.mkdirSync(cacheRoot, { recursive: true });
    fs.cpSync(path.join(tmp, 'stage'), path.join(cacheRoot, 'stage'), { recursive: true });
    for (const k of Object.keys(lists)) fs.writeFileSync(path.join(cacheRoot, k + '.list'), lists[k]);
    fs.writeFileSync(path.join(cacheRoot, '.ok'), hash);
    fs.rmSync(tmp, { recursive: true, force: true });
    return { tmp: null, dirs: cacheDirs, lists, cached: true };
}

suite('build.sh gen_folder real line pruning keeps fss4-nav only and produces clean Full/Lite packages', () => {
    // Shell syntax checks for changed shell files (POSIX sh -n).
    for (const shFile of ['build.sh', 'fancyss/install.sh', 'fancyss/uninstall.sh']) {
        const r = spawnSync('sh', ['-n', path.join(ROOT, shFile)], { encoding: 'utf8' });
        assert.equal(r.status, 0, shFile + ' sh -n: ' + r.stderr);
    }
    const uninstallSrc = fs.readFileSync(path.join(ROOT, 'fancyss', 'uninstall.sh'), 'utf8');
    assert.ok(/rm -rf \/koolshare\/res\/fss4-\*\.css/.test(uninstallSrc) || /rm -rf \/koolshare\/res\/fss4-nav\.css/.test(uninstallSrc), 'uninstall.sh removes fss4 CSS');
    const installSrc = fs.readFileSync(path.join(ROOT, 'fancyss', 'install.sh'), 'utf8');
    assert.ok(/rm -rf \/koolshare\/res\/fss4-\*\.css/.test(installSrc), 'install.sh removes fss4-*.css');
    const buildSrc = fs.readFileSync(path.join(ROOT, 'build.sh'), 'utf8');
    assert.ok(buildSrc.includes('for fss4_css in ./shadowsocks/res/fss4-*.css;') && buildSrc.includes('fss4-nav.css'), 'build.sh allowlists only fss4-nav.css');
    const staged = stagePackages();
    const tmp = staged.tmp;
    try {
        for (const [plat, typ] of [['hnd', 'full'], ['hnd', 'lite'], ['hnd_v8', 'full'], ['hnd_v8', 'lite']]) {
            const key = plat + '_' + typ;
            const stageDir = staged.dirs[key];
            const tarList = staged.lists[key].split(/\r?\n/).filter(Boolean);
            assert.ok(tarList.some(l => l.endsWith('shadowsocks/res/fss4-nav.js')), key + ' tar contains fss4-nav.js');
            assert.ok(tarList.some(l => l.endsWith('shadowsocks/res/fss4-nav.css')), key + ' tar contains fss4-nav.css');
            assert.ok(tarList.some(l => l.endsWith('shadowsocks/webs/Module_shadowsocks.asp')), key + ' tar contains ASP');
            assert.ok(!tarList.some(l => /icon-shadowsocks_debug\.png$/.test(l)), key + ' release icon cleanup');
            for (const excl of ['ss_fss4_change.sh', 'ss_fss4_txn.sh', 'ss_fss4_exec.sh', 'ss_fss4_shunt.sh', 'ss_fss4_dns.sh', 'ss_fss4_update.sh', 'ss_fss4_health.sh', 'ss_fss4_backup.sh']) {
                assert.ok(!tarList.some(l => l.endsWith('scripts/' + excl)), key + ' mock executor excluded: ' + excl);
            }
            const stagedAsp = fs.readFileSync(path.join(stageDir, 'webs', 'Module_shadowsocks.asp'), 'utf8');
            const aspFss4Js = Array.from(new Set(Array.from(stagedAsp.matchAll(/src="\/res\/(fss4-[^"]+\.js)"/g), m => m[1]))).sort();
            const resFss4 = fs.readdirSync(path.join(stageDir, 'res')).filter(f => f.indexOf('fss4-') === 0 && f.endsWith('.js')).sort();
            assert.deepEqual(resFss4, aspFss4Js, key + ' packaged res/fss4-*.js matches ASP script tags');
            assert.ok(resFss4.includes('fss4-nav.js'), key + ' fss4-nav.js remains in res');
            const resFss4Css = fs.readdirSync(path.join(stageDir, 'res')).filter(f => f.indexOf('fss4-') === 0 && f.endsWith('.css'));
            assert.deepEqual(resFss4Css.sort(), ['fss4-nav.css', 'fss4-ux-network.css', 'fss4-ux-nodes.css', 'fss4-ux-paths.css', 'fss4-ux.css'], key + ' exact compatibility and workspace styles');

            // fss4-nav.js is not mangled by lite seds (protocol metadata preserved for Lite limit hints).
            const navSrc = fs.readFileSync(path.join(stageDir, 'res', 'fss4-nav.js'), 'utf8');
            assert.equal(navSrc, fs.readFileSync(path.join(ROOT, 'fancyss', 'res', 'fss4-nav.js'), 'utf8'));
            assert.ok(!/fss4-review|FSS4_SIM|data-fss4-sim|模拟场景|版本模拟/.test(navSrc));

            assert.ok(stagedAsp.includes('var PKG_TYPE="' + typ + '"'), key + ' PKG_TYPE injected');
            assert.ok(stagedAsp.includes('var PKG_ARCH="' + plat + '"'), key + ' PKG_ARCH injected');
            assert.ok(stagedAsp.includes('src="/res/fss4-nav.js"') && stagedAsp.includes('href="/res/fss4-nav.css"'), key + ' resources referenced');
            // Syntax check all inline scripts in pruned ASP and staged JS files.
            for (const m of stagedAsp.matchAll(/<script[^>]*>([\s\S]*?)<\/script>/g)) {
                const code = m[1].replace(/<%[^%]*%>/g, '"test"');
                if (code.trim()) new vm.Script(code);
            }
            new vm.Script(fs.readFileSync(path.join(stageDir, 'res', 'ss-menu.js'), 'utf8'));
            new vm.Script(navSrc);
            if (typ === 'lite') {
                assert.ok(stagedAsp.indexOf('naiveproxy') === -1, 'lite sed removes lowercase naiveproxy rows');
            }
        }
    } finally {
        if (tmp) fs.rmSync(tmp, { recursive: true, force: true });
    }
});

suite('help result links have deterministic id/focus-key and goBack restores exact link across DOM rebuild and id-less counterexample', () => {
    const f = buildFixture({ hash: '#help', dbSs: { ss_basic_mode: '2' } });
    f.ctrl.start();
    const input = f.doc.getElementById('fss4-help-search');
    input.value = '传输安全';
    f.ctrl.runAction('help-search');
    const allLinks = Array.from(f.doc.querySelectorAll('#fss4-help-results a[data-fss4-help-key]'));
    assert.ok(allLinks.length >= 3, 'query returns multiple candidate links for non-trivial pick');
    const idSet = new Set();
    for (const a of allLinks) {
        const key = a.getAttribute('data-fss4-help-key');
        assert.ok(a.getAttribute('id'), 'every help result link has a non-empty id');
        assert.equal(a.getAttribute('id'), Nav.helpLinkIdForKey(key), 'id is deterministic for key');
        assert.equal(a.getAttribute('data-fss4-focus-key'), key, 'link carries focus key');
        assert.ok(!idSet.has(a.id), 'unique ids');
        idSet.add(a.id);
    }

    // Counterexample 1: result innerHTML is rebuilt on return, old node detached.
    const targetA = allLinks.filter(a => a.getAttribute('data-fss4-help-key').indexOf('ss_node_table_xray_network_security') !== -1)[0];
    assert.ok(targetA, 'target second-source link exists');
    const keyA = targetA.getAttribute('data-fss4-help-key');
    const idA = targetA.id;
    targetA.focus();
    f.win.scrollY = 410;
    const oldNode = targetA;
    targetA.click(); // delegated click locates target page
    assert.equal(f.ctrl.getDiagnostics().activePageId, 'node-editor');
    f.doc.getElementById('fss4-btn-back').click();
    assert.equal(f.ctrl.getDiagnostics().activePageId, 'help');
    assert.equal(f.doc.getElementById('fss4-help-search').value, '传输安全', 'filter text preserved after locate + goBack');
    assert.equal(f.doc.activeElement, f.doc.getElementById(idA), 'focus restored to link by deterministic id');
    assert.equal(f.doc.activeElement.getAttribute('data-fss4-help-key'), keyA);
    assert.notEqual(f.doc.activeElement, oldNode, 'new DOM node instance focused (old node detached/rebuilt)');
    assert.equal(f.win.scrollY, 410, 'scroll restored');
    assert.equal(f.ctrl.getDiagnostics().lastRestoredFocus.matched, true);

    // Counterexample 2: focused link has NO id attribute at leave -> must restore via focus/help key, not active.id.
    input.value = 'Xray 传输安全';
    f.ctrl.runAction('help-search');
    const noIdTarget = Array.from(f.doc.querySelectorAll('#fss4-help-results a[data-fss4-help-key]')).find(a => a.getAttribute('data-fss4-help-key').indexOf('ss_basic_xray_network_security') !== -1);
    assert.ok(noIdTarget);
    const keyB = noIdTarget.getAttribute('data-fss4-help-key');
    noIdTarget.removeAttribute('id'); // literal active.id === '' counterexample
    noIdTarget.focus();
    f.win.scrollY = 275;
    noIdTarget.click();
    assert.equal(f.ctrl.getDiagnostics().activePageId, 'node-editor');
    f.ctrl.goBack();
    assert.equal(f.ctrl.getDiagnostics().activePageId, 'help');
    assert.equal(f.doc.activeElement.getAttribute('data-fss4-help-key'), keyB, 'restored by focus key when active.id was empty');
    assert.equal(f.doc.activeElement.getAttribute('data-fss4-focus-key'), keyB);
    assert.equal(f.doc.activeElement.id, Nav.helpLinkIdForKey(keyB), 're-rendered link has its stable id back');
    assert.equal(f.win.scrollY, 275);
    assert.equal(f.net.writeCalls().length, 0);
    assert.equal(f.net.migrationCalls().length, 0);
    f.ctrl.stop();

    // Deep link #help?q= applies initial query.
    const qf = buildFixture({ hash: '#help?q=AnyTLS', edition: 'lite' });
    qf.ctrl.start();
    assert.equal(qf.doc.getElementById('fss4-help-search').value, 'AnyTLS');
    qf.ctrl.stop();
});

suite('hidden document cancels isPageActive, aborts pending XHR, forbids timers and resurrection, preserves drafts', () => {
    const f = buildFixture({ hash: '#home', dbSs: { ss_basic_mode: '7', ss_basic_enable: '1' } });
    f.win.db_ss.ss_basic_enable = '1';
    f.ctrl.start();
    const statusCallsBefore = () => f.net.calls.filter(c => c.url.indexOf('ss_status.txt') !== -1).length;
    assert.equal(statusCallsBefore(), 1, 'one status GET started on overview');
    assert.equal(f.ctrl.getDiagnostics().inflightCount, 1);

    // Drafts in form and in open overlay must survive hidden abort (no cancel_add_node/reset_node_form).
    f.doc.getElementById('fss4-help-search').value = 'hidden-filter-draft';
    f.win.Add_profile();
    f.doc.getElementById('ss_node_table_name').value = '弹窗内未保存节点名草稿';

    // Simulate real visibilitychange to hidden via document events.
    f.doc.hidden = true;
    f.doc.visibilityState = 'hidden';
    f.doc.visible = false;
    f.doc.dispatchEvent({ type: 'visibilitychange' });

    assert.equal(f.ctrl.isDocumentVisible(), false);
    assert.equal(f.ctrl.isPageActive('plan-overview'), false, 'isPageActive false while document hidden');
    const dgHidden = f.ctrl.getDiagnostics();
    assert.equal(dgHidden.pageVisible, true, 'page DOM container itself not force-hidden');
    assert.equal(dgHidden.activeInDom, false);
    assert.equal(dgHidden.inflightCount, 0, 'in-flight XHR tracking cleared on hidden');
    assert.equal(dgHidden.timerCount, 0, 'all managed timers cleared on hidden');
    assert.equal(f.scheduler.pendingCount(), 0, 'scheduler has zero pending tasks (timers cleared, not just ignored)');
    assert.equal(f.doc.getElementById('add_fancyss_node').style.display, 'block', 'overlay itself NOT closed by visibility hidden alone');
    assert.equal(f.doc.getElementById('ss_node_table_name').value, '弹窗内未保存节点名草稿', 'overlay draft intact on hidden');
    const stCall = f.net.calls.find(c => c.url.indexOf('ss_status.txt') !== -1);
    assert.equal(stCall.aborted, true, 'pending status XHR was aborted');

    // Force late response after abort while hidden -> must not resurrect timers or update page.
    const summaryBeforeLate = f.doc.getElementById('fss4-summary-plan-overview').innerHTML;
    f.net.complete(stCall, 'LATE SHOULDN T APPLY', true);
    assert.equal(f.doc.getElementById('fss4-summary-plan-overview').innerHTML, summaryBeforeLate, 'late forced response ignored by readGet guard');
    assert.equal(f.ctrl.getDiagnostics().timerCount, 0);
    assert.equal(f.scheduler.pendingCount(), 0);
    f.scheduler.advance(120000);
    assert.equal(statusCallsBefore(), 1, 'zero new status GET while hidden even after advancing timers');

    // Navigate to another page while hidden -> no new data GET and no timers started.
    f.ctrl.navigateHash('#profiles');
    assert.equal(f.ctrl.getDiagnostics().activePageId, 'sub-profiles');
    assert.equal(f.ctrl.getDiagnostics().inflightCount, 0);
    assert.equal(f.ctrl.getDiagnostics().timerCount, 0);
    assert.equal(f.net.calls.filter(c => c.url.indexOf('/_api/ss_subprof_') !== -1).length, 0, 'hidden page entry issues zero on-demand GET');
    f.scheduler.advance(60000);
    assert.equal(f.net.calls.filter(c => c.url.indexOf('/_api/ss_subprof_') !== -1).length, 0);

    // Drafts intact and open overlay was not reset/closed by hidden suspend.
    assert.equal(f.doc.getElementById('ss_node_table_name').value, '弹窗内未保存节点名草稿', 'overlay unsaved input draft preserved');
    assert.equal(f.doc.getElementById('fss4-help-search').value, 'hidden-filter-draft', 'help filter draft preserved');
    assert.equal(f.doc.getElementById('ss_node_table_name').value, '弹窗内未保存节点名草稿', 'overlay field value not rewritten by route cleanup');

    // Restore visibility -> current page loads on demand once, repeated visible events do not duplicate.
    f.doc.hidden = false;
    f.doc.visibilityState = 'visible';
    f.doc.visible = true;
    f.doc.dispatchEvent({ type: 'visibilitychange' });
    assert.equal(f.ctrl.isPageActive('sub-profiles'), true);
    const subGets = f.net.calls.filter(c => c.url.indexOf('/_api/ss_subprof_') !== -1).length;
    assert.equal(subGets, 1, 'exactly one subscription GET resumed on becoming visible');
    f.doc.dispatchEvent({ type: 'visibilitychange' }); // duplicate visible event
    assert.equal(f.net.calls.filter(c => c.url.indexOf('/_api/ss_subprof_') !== -1).length, subGets, 'duplicate visibilitychange does not duplicate GET');
    f.ctrl.stop();

    // Status poll resume after hidden: 1 GET, 1 timer, no duplicates.
    const g = buildFixture({ hash: '#home', dbSs: { ss_basic_mode: '7', ss_basic_enable: '1' } });
    g.ctrl.start();
    const st0 = g.net.calls.find(c => c.url.indexOf('ss_status.txt') !== -1);
    g.doc.hidden = true;
    g.doc.dispatchEvent({ type: 'visibilitychange' });
    assert.equal(g.net.calls.filter(c => c.url.indexOf('ss_status.txt') !== -1).length, 1);
    g.doc.hidden = false;
    g.doc.dispatchEvent({ type: 'visibilitychange' });
    assert.equal(g.net.calls.filter(c => c.url.indexOf('ss_status.txt') !== -1).length, 2, 'one fresh status GET on visible');
    g.net.completeMatching('ss_status.txt', g.net.defaultPayload('ss_status.txt'));
    assert.equal(g.ctrl.getDiagnostics().timerCount, 1);
    g.doc.dispatchEvent({ type: 'visibilitychange' });
    assert.equal(g.ctrl.getDiagnostics().timerCount, 1, 'still one timer after extra visible event');
    g.ctrl.stop();

    // Literal document.visible=false counterexample with hidden=false and visibilityState='visible'.
    const h = buildFixture({ hash: '#home' });
    h.ctrl.start();
    h.doc.visible = false;
    h.doc.dispatchEvent({ type: 'visibilitychange' });
    assert.equal(h.ctrl.isPageActive('plan-overview'), false, 'document.visible=false respected');
    assert.equal(h.ctrl.getDiagnostics().timerCount, 0);
    h.ctrl.stop();

    // Hanging on-demand ACL GET aborted by hidden and late response ignored (does not build DOM).
    const a = buildFixture({ hash: '#acl' });
    a.ctrl.start();
    const aclReq = a.net.calls.find(c => c.url === '/_api/ss_acl');
    assert.ok(aclReq && a.ctrl.getDiagnostics().inflightCount === 1);
    a.doc.hidden = true;
    a.doc.dispatchEvent({ type: 'visibilitychange' });
    assert.equal(aclReq.aborted, true);
    assert.equal(a.ctrl.getDiagnostics().inflightCount, 0);
    assert.equal(a.net.complete(aclReq, a.net.defaultPayload('/_api/ss_acl')), false, 'aborted transport does not fire success');
    assert.equal(a.doc.getElementById('ACL_table'), null, 'aborted ACL request leaves DOM untouched');
    assert.equal(a.ctrl._state.aclLoadedOnce, false, 'controller ignores late hidden ACL completion flag');
    assert.equal(a.ctrl.getDiagnostics().timerCount, 0);
    a.doc.hidden = false;
    a.doc.dispatchEvent({ type: 'visibilitychange' });
    assert.equal(a.net.calls.filter(c => c.url === '/_api/ss_acl').length, 2, 'ACL GET retried once on visible');
    a.net.completeMatching('/_api/ss_acl', a.net.defaultPayload('/_api/ss_acl'));
    assert.ok(a.doc.getElementById('ACL_table'), 'ACL table built after visible reload');
    assert.equal(a.net.writeCalls().length, 0);
    a.ctrl.stop();
});

suite('openFocusedNodeQr requires explicit selected node without falling back to first node', () => {
    const f = buildFixture({ hash: '#nodes', dbSs: { ss_basic_mode: '2', ss_basic_qrcode: '1', ssconf_basic_node: '' } });
    f.win.ss_nodes = ['2', '8'];
    f.win.confs = { 2: { name: 'HK-2', type: '4' }, 8: { name: 'JP-8', type: '0' } };
    let qrOpenedWith = null;
    let toastMsg = '';
    f.win.open_node_card_qrcode = id => { qrOpenedWith = id; f.doc.getElementById('qrcode_show').style.display = 'block'; };
    f.win.layer.msg = m => { toastMsg = String(m || ''); return 99; };
    f.ctrl.start();
    f.doc.getElementById('ssconf_basic_node').value = '';
    assert.equal(f.ctrl.runAction('node-qrcode'), false, 'must refuse QR when no node selected');
    assert.equal(qrOpenedWith, null, 'must never silently fall back to ss_nodes[0]');
    assert.ok(f.doc.getElementById('fss4-node-action-note').textContent.indexOf('未选择节点') !== -1);
    assert.ok(toastMsg.indexOf('节点') !== -1);
    f.doc.getElementById('ssconf_basic_node').value = '8';
    assert.equal(f.ctrl.runAction('node-qrcode'), true, 'explicit selected node opens QR');
    assert.equal(qrOpenedWith, '8');
    f.ctrl.stop();
});

suite('ASP is_status_history_view_visible enforces document visibility and element existence', () => {
    const f = buildFixture({ hash: '#logs' });
    f.ctrl.start();
    const ctx = vm.createContext(f.win);
    vm.runInContext(extractFn(ASP, 'is_fss4_nav_enabled') + '\n' + extractFn(ASP, 'is_status_history_view_visible'), ctx);
    const ssf = f.doc.getElementById('ssf_status_div');
    const ssc = f.doc.getElementById('ssc_status_div');
    ssf.style.visibility = 'hidden';
    ssc.style.visibility = 'hidden';
    assert.equal(f.win.is_status_history_view_visible(), false, 'hidden overlays return false');
    ssf.style.visibility = 'visible';
    assert.equal(f.win.is_status_history_view_visible(), true, 'visible overlay with visible doc returns true');
    f.doc.hidden = true;
    f.doc.visibilityState = 'hidden';
    assert.equal(f.win.is_status_history_view_visible(), false, 'hidden document returns false even if overlay visible');
    f.doc.hidden = false;
    f.doc.visibilityState = 'visible';
    ssf.parentNode.removeChild(ssf);
    ssc.parentNode.removeChild(ssc);
    assert.equal(f.win.is_status_history_view_visible(), false, 'missing overlay elements must not evaluate undefined != hidden as true');
    f.ctrl.stop();
});

suite('ASP applyVisibility scopes #table_basic to hosted tables without mutating #table_add_nodes; helper extracted', () => {
    // Verify repeated inline boilerplate is consolidated via is_fss4_nav_enabled().
    assert.ok(ASP.includes('function is_fss4_nav_enabled()'), 'is_fss4_nav_enabled helper defined in ASP');
    const repeated = ASP.match(/typeof window !== "undefined" && window\.Fss4Nav && window\.Fss4Nav\.isEnabled\(\)/g) || [];
    assert.equal(repeated.length, 0, 'legacy 23x repeated check eliminated from ASP');

    const f = buildFixture({ hash: '#config', nodeType: 4 });
    f.ctrl.start();
    const ctx = vm.createContext(f.win);
    vm.runInContext(extractFn(ASP, 'is_fss4_nav_enabled') + '\n' + extractFn(ASP, 'applyVisibility'), ctx);
    const addModalRow = f.doc.querySelector('#table_add_nodes tr[data-show="ssr_on"]');
    const basicRow = f.doc.querySelector('#fss4-legacy-table-node-editor tr[data-show="ssr_on"]');
    assert.ok(addModalRow && basicRow, 'both modal and hosted basic rows exist');
    addModalRow.style.display = 'table-row';
    basicRow.style.display = '';
    f.win.applyVisibility('#table_basic', { ssr_on: false, xray_on: true });
    assert.equal(basicRow.style.display, 'none', 'hosted #table_basic row updated');
    assert.equal(addModalRow.style.display, 'table-row', '#table_add_nodes overlay row untouched by #table_basic context');
    f.ctrl.stop();
});

suite('dialog keyboard: DOM tab order, #overDiv Escape/focus, toast isolation, layer.close focus, no double-push, stop unwrap & external modal hook', () => {
    const f = buildFixture({ hash: '#help' });
    const origAddProfile = f.win.Add_profile;
    const origLayerOpen = f.win.layer.open;
    const origLayerClose = f.win.layer.close;
    const origLayerCloseAll = f.win.layer.closeAll;
    let ndCalled = 0;
    f.win.nd = () => { ndCalled++; const od = f.doc.getElementById('overDiv'); if (od) od.style.visibility = 'hidden'; };
    f.win.openssHint = (num, flag) => {
        let od = f.doc.getElementById('overDiv');
        if (!od) { od = f.doc.createElement('div'); od.id = 'overDiv'; f.doc.body.appendChild(od); }
        od.style.visibility = 'visible';
        od.style.display = 'block';
        od.innerHTML = '<div id="overDiv_inner"><input id="od_first_input" type="text" /><a id="od_second_link" href="javascript:;">close</a><button id="od_third_btn" type="button">OK</button></div>';
        void num; void flag;
    };
    f.win.pop_help = () => f.win.layer.open({ content: '<input id="pop_first" /><a id="pop_second" href="javascript:;">x</a><button id="pop_third" type="button">Close</button>' });
    f.ctrl.start();

    // 1) DOM tab order + #overDiv Escape/focus-return + hover non-hijack.
    const hintBtn = f.doc.getElementById('fss4-help-version-hint');
    hintBtn.focus();
    f.win.openssHint(0, 1); // hover must not hijack focus
    assert.equal(f.doc.activeElement, hintBtn, 'hover openssHint(0,1) does not steal focus');
    f.win.nd();
    f.ctrl.runAction('version-hint'); // click opens #overDiv and focuses first focusable in DOM order (input before a before button!)
    assert.equal(f.doc.activeElement.id, 'od_first_input', 'getFocusable preserves exact DOM order (input before a/button)');
    f.ctrl.handleKey('Tab', { shiftKey: true, target: f.doc.getElementById('od_first_input') });
    assert.equal(f.doc.activeElement.id, 'od_third_btn', 'Shift+Tab wraps from first to last in DOM order');
    f.ctrl.handleKey('Tab', { shiftKey: false, target: f.doc.getElementById('od_third_btn') });
    assert.equal(f.doc.activeElement.id, 'od_first_input', 'Tab wraps from last to first in DOM order');
    f.ctrl.handleKey('Escape');
    assert.equal(ndCalled, 2, 'Escape closed #overDiv via nd()');
    assert.equal(f.doc.getElementById('overDiv').style.visibility, 'hidden');
    assert.equal(f.doc.activeElement, hintBtn, 'focus restored to #overDiv trigger');

    // 2) Toast (.layui-layer-msg) does NOT hijack Escape/Tab from #add_fancyss_node.
    const opener = f.doc.getElementById('fss4-help-pop-help');
    opener.focus();
    f.win.Add_profile();
    const toast = f.doc.createElement('div');
    toast.id = 'layui-layer999';
    toast.className = 'layui-layer layui-layer-msg';
    toast.style.display = 'block';
    toast.textContent = 'Toast message';
    f.doc.body.appendChild(toast);
    f.ctrl.handleKey('Escape');
    assert.equal(f.doc.getElementById('add_fancyss_node').style.display, 'none', 'Escape closed #add_fancyss_node despite visible toast');
    assert.equal(f.doc.activeElement, opener, 'focus returned to opener');
    toast.parentNode.removeChild(toast);

    // 3) Nested opener (pop_help -> layer.open) does NOT double-push dialogTriggerStack; non-Escape layer.close restores focus.
    opener.focus();
    const layerIdx = f.win.pop_help();
    assert.equal(f.ctrl._state.dialogTriggerStack.length, 1, 'nested pop_help -> layer.open pushes trigger once');
    assert.equal(f.doc.activeElement.id, 'pop_first', 'layer focuses first focusable in DOM order');
    assert.ok(f.ctrl.getDiagnostics().managedTimers.includes('dialog-focus'), 'dialog-focus timer tracked in state.timers');
    f.win.layer.close(layerIdx);
    assert.equal(f.doc.activeElement, opener, 'non-Escape layer.close restores focus to trigger');
    assert.equal(f.ctrl._state.dialogTriggerStack.length, 0, 'trigger stack clean after close');

    // 4) layer.closeAll restores focus too.
    opener.focus();
    f.win.layer.open({ content: '<button id="la_btn" type="button">A</button>' });
    assert.equal(f.doc.activeElement.id, 'la_btn');
    f.win.layer.closeAll();
    assert.equal(f.doc.activeElement, opener, 'layer.closeAll restores focus to trigger');

    // 5) External dialog registration hook (for #82/#89 modals) + built-in #fss4_draft_modal.
    const extModal = f.doc.createElement('div');
    extModal.id = 'fss4_custom_ext_modal';
    extModal.style.display = 'block';
    extModal.innerHTML = '<input id="ext_in" /><button id="ext_ok" type="button">OK</button>';
    f.doc.body.appendChild(extModal);
    let extClosed = 0;
    f.ctrl.registerExternalDialog('fss4_custom_ext_modal', el => { extClosed++; el.style.display = 'none'; });
    opener.focus();
    f.ctrl.notifyDialogOpened(opener);
    assert.equal(f.doc.activeElement.id, 'ext_in');
    f.ctrl.handleKey('Escape');
    assert.equal(extClosed, 1, 'Escape invoked registered external dialog closeFn');
    assert.equal(f.doc.activeElement, opener, 'Escape on external dialog restored focus');
    f.ctrl.unregisterExternalDialog('fss4_custom_ext_modal');

    const draftModal = f.doc.createElement('div');
    draftModal.id = 'fss4_draft_modal';
    draftModal.style.display = 'block';
    draftModal.innerHTML = '<button id="draft_close" data-fss4-modal-close="1" type="button">关闭</button>';
    let draftCloseClicks = 0;
    draftModal.querySelector('#draft_close').addEventListener('click', () => { draftCloseClicks++; draftModal.style.display = 'none'; });
    f.doc.body.appendChild(draftModal);
    opener.focus();
    f.ctrl.notifyDialogOpened(opener);
    f.ctrl.handleKey('Escape');
    assert.equal(draftCloseClicks, 1, 'built-in #fss4_draft_modal closes on Escape');
    assert.equal(f.doc.activeElement, opener);

    // 6) stop() cleanly unwraps all hooked functions.
    f.ctrl.stop();
    assert.equal(f.win.Add_profile, origAddProfile, 'stop() restores original Add_profile');
    assert.equal(f.win.layer.open, origLayerOpen, 'stop() restores original layer.open');
    assert.equal(f.win.layer.close, origLayerClose, 'stop() restores original layer.close');
    assert.equal(f.win.layer.closeAll, origLayerCloseAll, 'stop() restores original layer.closeAll');
});

suite('node filter: clear-node-filter, table-mode rows, structured protocol & SS+TLS-obfs classification', () => {
    const f = buildFixture({ hash: '#nodes', dbSs: { ss_basic_mode: '2' } });
    f.win.ss_nodes = ['1', '2', '3', '4'];
    f.win.confs = {
        1: { name: 'Alpha-VLESS', type: '4', server: 'v.example.invalid' },
        2: { name: 'Beta-SS-TLS', type: '0', ss_obfs: 'tls', server: 'tls.example.invalid' },
        3: { name: 'Gamma-SS-HTTP', type: '0', ss_obfs: 'http', server: 'http.example.invalid' },
        4: { name: 'Delta-SSR', type: '1', server: 'ssr.example.invalid' }
    };
    f.ctrl.start();
    // Inject table-mode rows inside #ss_list_table.
    f.doc.getElementById('ss_list_table').innerHTML =
        '<div class="nodeTable"><table id="ss_node_list_table">' +
        '<tr id="node_1"><td>1</td><td>Alpha-VLESS</td><td>vless</td></tr>' +
        '<tr id="node_2"><td>2</td><td>Beta-SS-TLS</td><td>ss[obfs]</td></tr>' +
        '<tr id="node_3"><td>3</td><td>Gamma-SS-HTTP</td><td>ss[obfs]</td></tr>' +
        '<tr id="node_4"><td>4</td><td>Delta-SSR</td><td>ssr</td></tr>' +
        '</table></div>';

    // SS+TLS-obfs excluded from shuntCompatible in nodeCountInfo / protocolCapability!
    assert.equal(Nav.protocolCapability('0', 'full', { ss_obfs: 'tls' }).shunt, false);
    assert.equal(Nav.protocolCapability('0', 'full', { ss_obfs: 'tls' }).front, false);
    assert.equal(Nav.protocolCapability('0', 'full', { ss_obfs: 'http' }).shunt, true);
    f.ctrl.navigateHash('#home');
    assert.ok(f.doc.getElementById('fss4-summary-plan-overview').textContent.indexOf('分流兼容 2 个') !== -1, 'only VLESS and SS+HTTP count as shunt-compatible (SS+TLS excluded)');

    f.ctrl.navigateHash('#nodes');
    const kindSel = f.doc.getElementById('fss4-node-filter-kind');
    kindSel.value = 'compatible';
    kindSel.dispatchEvent ? kindSel.dispatchEvent({ type: 'change', bubbles: true }) : null;
    f.doc.getElementById('fss4-root')._listeners.filter(l => l.type === 'change').forEach(l => l.fn({ target: kindSel }));
    assert.equal(f.doc.getElementById('node_1').style.display, '');
    assert.equal(f.doc.getElementById('node_2').style.display, 'none', 'SS+TLS-obfs excluded from compatible in table mode');
    assert.equal(f.doc.getElementById('node_3').style.display, '', 'SS+HTTP included in compatible in table mode');
    assert.equal(f.doc.getElementById('node_4').style.display, 'none', 'SSR excluded from compatible in table mode');

    kindSel.value = 'single-only';
    f.doc.getElementById('fss4-root')._listeners.filter(l => l.type === 'change').forEach(l => l.fn({ target: kindSel }));
    assert.equal(f.doc.getElementById('node_1').style.display, 'none');
    assert.equal(f.doc.getElementById('node_2').style.display, '', 'SS+TLS-obfs included in single-only');
    assert.equal(f.doc.getElementById('node_4').style.display, '', 'SSR included in single-only');

    f.doc.getElementById('fss4-node-filter').value = 'gamma';
    assert.equal(f.ctrl.runAction('clear-node-filter'), true, 'clear-node-filter action works');
    assert.equal(f.doc.getElementById('fss4-node-filter').value, '');
    assert.equal(f.doc.getElementById('fss4-node-filter-kind').value, 'all');
    assert.equal(f.doc.getElementById('node_1').style.display, '');
    assert.equal(f.doc.getElementById('node_2').style.display, '');
    assert.equal(f.doc.getElementById('node_4').style.display, '');
    assert.equal(f.doc.getElementById('fss4-node-filter-status').textContent, '');
    f.ctrl.stop();
});

suite('#defaults has no global apply dock and preserves expanded advanced rows across #config/#welcome visits', () => {
    const f = buildFixture({ hash: '#defaults', dbSs: { ss_basic_mode: '2' } });
    const ctx = vm.createContext(f.win);
    // Load real ASP verifyFields logic pieces needed for ss_adv_sub toggle check.
    f.win.get_node_type = () => '4';
    f.win.dbus = {};
    f.win.should_show_xray_flow = () => false;
    f.win.applyNodeVisibility = () => {};
    f.win.sync_ipv6_proxy_ui = () => {};
    f.win.sync_chinadns_ipv6_drop_proxy_ui = () => {};
    vm.runInContext(extractFn(ASP, 'is_fss4_nav_enabled') + '\n' + extractFn(ASP, 'getFieldValue') + '\n' + extractFn(ASP, 'applyVisibility') + '\n' + extractFn(ASP, 'verifyFields'), ctx);
    f.ctrl.start();
    assert.equal(f.doc.getElementById('fss4-apply-dock').style.display, 'none', '#defaults hides global apply dock');
    assert.equal(f.doc.getElementById('ss_adv_sub').checked, false);
    f.ctrl.runAction('toggle-sub-advanced');
    assert.equal(f.ctrl.isSubAdvancedExpanded(), true);
    assert.equal(f.doc.getElementById('ss_adv_sub').checked, false, 'expanding does not mutate ss_adv_sub checkbox or dirty DB');
    assert.notEqual(f.doc.getElementById('ssr_subscribe_mode').parentNode.parentNode.style.display, 'none');
    // Visiting #config calls real verifyFields() -> must NOT silently re-hide expanded rows!
    f.ctrl.navigateHash('#config');
    f.ctrl.navigateHash('#welcome');
    f.ctrl.navigateHash('#defaults');
    assert.equal(f.ctrl.isSubAdvancedExpanded(), true);
    assert.notEqual(f.doc.getElementById('ssr_subscribe_mode').parentNode.parentNode.style.display, 'none', 'expanded rows survive verifyFields on #config/#welcome');
    assert.equal(f.net.writeCalls().length, 0);
    f.ctrl.stop();
});

suite('#smart/#china inactive banners, #rtc/#dual/#update/#cron/#fail visibility sync (incl 0-node) & no duplicate Xray update on #update', () => {
    const f = buildFixture({ hash: '#smart', zeroNodes: true, dbSs: { ss_basic_mode: '2', ss_basic_dns_plan: '1' } });
    const calls = { updateVis: [], verify: [] };
    f.win.update_visibility = () => { calls.updateVis.push(f.ctrl.getDiagnostics().activePageId); };
    f.win.verifyFields = () => { calls.verify.push(f.ctrl.getDiagnostics().activePageId); };
    f.ctrl.start();
    assert.ok(f.doc.getElementById('fss4-page-notice-smartdns').textContent.indexOf('[非活动]') !== -1, '#smart shows inactive banner when plan=1');
    assert.equal(f.doc.getElementById('fss4-page-notice-smartdns').hidden, false);
    assert.ok(f.doc.getElementById('fss4-summary-smartdns').innerHTML.indexOf('href="#dns"') !== -1, '#smart links back to #dns');

    f.doc.getElementById('ss_basic_dns_plan').value = '2';
    f.ctrl.navigateHash('#china');
    assert.ok(f.doc.getElementById('fss4-page-notice-chinadns').textContent.indexOf('[非活动]') !== -1, '#china shows inactive banner when plan=2');
    assert.equal(f.doc.getElementById('fss4-page-notice-chinadns').hidden, false);

    for (const h of ['#rtc', '#dual', '#update', '#cron', '#fail']) f.ctrl.navigateHash(h);
    for (const pid of ['webrtc', 'ipv6', 'versions-rules', 'cron-reboot', 'failover']) {
        assert.ok(calls.updateVis.includes(pid), 'update_visibility called on ' + pid + ' even in 0-node state');
    }
    for (const pid of ['cron-reboot', 'failover']) {
        assert.ok(calls.verify.includes(pid), 'verifyFields called on ' + pid + ' even in 0-node state');
    }
    // #update must NOT duplicate "更新xray程序".
    const xrayBtns = Array.from(f.doc.querySelectorAll('#fss4-page-versions-rules a[onclick]'))
        .filter(a => (a.getAttribute('onclick') || '').indexOf('xray_binary_update') !== -1);
    assert.equal(xrayBtns.length, 1, '#update has exactly one xray_binary_update button');
    f.ctrl.stop();
});

suite('ASP save_row and post_latency_test_http do not kick user to #nodes when Fss4Nav is enabled', () => {
    let tab1Clicks = 0, refreshTableCalls = 0, enabledUiCalls = 0;
    const reqs = [];
    const jq = sel => ({
        trigger(ev) { if (sel === '.show-btn1' && ev === 'click') tab1Clicks++; }
    });
    jq.ajax = opts => { reqs.push(opts); };
    const ctx = vm.createContext({
        window: { Fss4Nav: { isEnabled: () => true } },
        $: jq,
        E: () => ({ value: '20' }),
        refresh_table: () => { refreshTableCalls++; },
        apply_latency_feature_enabled_ui: () => { enabledUiCalls++; },
        apply_latency_feature_disabled_ui: () => {}
    });
    vm.runInContext(extractFn(ASP, 'is_fss4_nav_enabled') + '\n' + extractFn(ASP, 'save_row') + '\n' + extractFn(ASP, 'post_latency_test_http'), ctx);
    ctx.save_row();
    let p = JSON.parse(reqs.shift().data);
    // Re-invoke with matching response
    ctx.save_row();
    const r1 = reqs.pop();
    r1.success({ result: JSON.parse(r1.data).id });
    assert.equal(refreshTableCalls, 1);
    assert.equal(tab1Clicks, 0, 'save_row must not click .show-btn1 in Fss4 mode');

    ctx.post_latency_test_http(2);
    const r2 = reqs.pop();
    r2.success({ result: JSON.parse(r2.data).id });
    assert.equal(enabledUiCalls, 1);
    assert.equal(tab1Clicks, 0, 'post_latency_test_http must not click .show-btn1 in Fss4 mode');
});

suite('#flow uptime fallback, open-subscription tab reset, multi-step history restore, #home modal back focus & reference notice items', () => {
    const refItems = [
        { title: '分流默认节点已失效', message: '原节点 HK-Old 已被订阅移除' },
        { title: '故障转移备节点变更', message: '请核对备选节点配置' }
    ];
    const refB64 = Buffer.from(JSON.stringify({ ts: '1766400001', items: refItems }), 'utf8').toString('base64');
    const f = buildFixture({ hash: '#home', dbSs: { ss_basic_mode: '7', ss_basic_enable: '1' }, dbFss: { fss_data_reference_notice: refB64 } });
    f.win.get_shunt_uptime_text = () => '—';
    const subOpenedTabs = [];
    f.win.subscribeManagerActiveTab = 'profiles';
    f.win.handle_subscription_manager_tab = t => { f.win.subscribeManagerActiveTab = t; };
    f.win.open_subscription_manager = () => { subOpenedTabs.push(f.win.subscribeManagerActiveTab); };
    f.ctrl.start();

    // 1) Reference notice items decoded & target links present on #home.
    const homeHtml = f.doc.getElementById('fss4-summary-plan-overview').innerHTML;
    assert.ok(homeHtml.indexOf('分流默认节点已失效') !== -1 && homeHtml.indexOf('原节点 HK-Old 已被订阅移除') !== -1, 'reference notice items decoded');
    assert.ok(homeHtml.indexOf('href="#rules"') !== -1 && homeHtml.indexOf('href="#fail"') !== -1 && homeHtml.indexOf('href="#profiles"') !== -1, 'reference notice provides #rules/#fail/#profiles links');

    // 2) closeUpgradeModal("back") restores focus when already on #home with trailIndex=0.
    const upBtn = f.doc.getElementById('fss4-ov-upgrade-open');
    upBtn.focus();
    f.ctrl.runAction('upgrade-open');
    f.doc.getElementById('fss4-modal-back').click();
    assert.equal(f.ctrl.getDiagnostics().modalOpen, false);
    assert.equal(f.doc.activeElement, upBtn, 'closeUpgradeModal("back") on #home restores focus to trigger');

    // 3) #flow prefers sum.uptime_text when get_shunt_uptime_text() returns "—".
    f.ctrl.navigateHash('#flow');
    f.net.completeMatching('ss_shunt_stats.json', { summary: { connection_count: '4', uptime_text: '02:15:30', total_uplink: '1 MB', total_downlink: '2 MB' } });
    assert.ok(f.doc.getElementById('fss4-summary-shunt-status').textContent.indexOf('02:15:30') !== -1, '#flow displays uptime_text from summary');

    // 4) open-subscription resets subscribeManagerActiveTab to "profiles" after URI/YAML tab opens.
    f.ctrl.runAction('subscription-tab-uri');
    f.ctrl.runAction('open-subscription');
    f.ctrl.runAction('subscription-tab-yaml');
    f.ctrl.runAction('open-subscription');
    assert.deepEqual(subOpenedTabs, ['uri', 'profiles', 'yaml', 'profiles']);

    // 5) Multi-step browser history jump (history.go(-2) / history.go(+2)) restores draft, focus & scroll.
    f.ctrl.navigateHash('#wan');
    f.doc.getElementById('ss_wan_white_ip').value = '198.51.100.7/32';
    f.doc.getElementById('ss_wan_white_ip').focus();
    f.win.scrollY = 260;
    f.ctrl.navigateHash('#dns');
    f.ctrl.navigateHash('#nodes');
    f.win.history.go(-2);
    assert.equal(f.ctrl.getDiagnostics().activePageId, 'wblist', 'history.go(-2) lands on #wan');
    assert.equal(f.doc.getElementById('ss_wan_white_ip').value, '198.51.100.7/32');
    assert.equal(f.doc.activeElement.id, 'ss_wan_white_ip', 'multi-step back restores focus');
    assert.equal(f.win.scrollY, 260, 'multi-step back restores scroll');
    f.win.history.go(2);
    assert.equal(f.ctrl.getDiagnostics().activePageId, 'node-library', 'history.go(+2) jumps forward cleanly');
    assert.equal(f.net.writeCalls().length, 0);
    f.ctrl.stop();
});

suite('#help actions, expanded Lite FULL_ONLY_FIELDS, default landing modes + hidden field preservation, and harness buildLegacyDomFromAsp', () => {
    // 1) #help actions: pop_help, openssHint(0), Changelog.txt external link, reload_Soft_Center.
    const f = buildFixture({ hash: '#help', edition: 'lite' });
    const fired = [];
    f.win.pop_help = () => fired.push('pop_help');
    f.win.openssHint = n => fired.push('openssHint:' + n);
    f.win.reload_Soft_Center = () => fired.push('reload_Soft_Center');
    f.ctrl.start();
    f.ctrl.runAction('help-modal');
    f.ctrl.runAction('version-hint');
    f.ctrl.runAction('softcenter');
    assert.deepEqual(fired, ['pop_help', 'openssHint:0', 'reload_Soft_Center']);
    const changelogLink = Array.from(f.doc.querySelectorAll('#fss4-page-help a[href]'))
        .find(a => (a.getAttribute('href') || '').indexOf('Changelog.txt') !== -1);
    assert.ok(changelogLink && changelogLink.getAttribute('target') === '_blank', '#help exposes Changelog.txt link');

    // 2) Expanded Lite FULL_ONLY_FIELDS all appear as restricted in Lite and focus #fss4-config-limitation.
    const litePrunedIds = [
        'ss_basic_anytls_port', 'ss_basic_anytls_sni', 'ss_basic_anytls_ai',
        'ss_basic_naive_prot', 'ss_basic_naive_port', 'ss_basic_naive_user',
        'ss_node_table_tuic_json', 'ss_node_table_naive_prot', 'ss_node_table_naive_user',
        'ss_node_table_anytls_port', 'ss_node_table_anytls_sni', 'ss_node_table_anytls_ai'
    ];
    for (const fid of litePrunedIds) {
        const hits = f.ctrl.searchHelp(fid);
        const exact = hits.find(r => r.fieldId === fid);
        assert.ok(exact, 'Lite help includes ' + fid);
        assert.equal(exact.availability, 'restricted', fid + ' restricted in Lite');
        assert.equal(exact.focusId, 'fss4-config-limitation', fid + ' targets limitation banner in Lite');
    }
    f.ctrl.stop();

    // 3) Default landing: 0-node -> #welcome, Mode 7 (even with tablet=1) -> #rules, single-node tablet=1 -> #nodes, single-node tablet=0 -> #home; hidden fields untouched.
    const hiddenDb = { ss_basic_mode: '2', ss_basic_tablet: '0', ss_basic_enable: '1' };
    const fSingleHome = buildFixture({ hash: '', dbSs: hiddenDb });
    fSingleHome.ctrl.start();
    assert.equal(fSingleHome.ctrl.getDiagnostics().activePageId, 'plan-overview');
    assert.equal('ss_basic_node_ipv4_only' in fSingleHome.win.db_ss, false, 'missing hidden key not backfilled');
    assert.equal('ss_basic_fw_batch_restore' in fSingleHome.win.db_ss, false, 'missing internal opt key not backfilled');
    fSingleHome.ctrl.stop();

    const fMode7Tablet = buildFixture({ hash: '', dbSs: { ss_basic_mode: '7', ss_basic_tablet: '1', ss_basic_enable: '1' } });
    fMode7Tablet.ctrl.start();
    assert.equal(fMode7Tablet.ctrl.getDiagnostics().activePageId, 'shunt-rules', 'Mode 7 lands on #rules regardless of ss_basic_tablet=1');
    assert.equal(fMode7Tablet.doc.getElementById('ss_basic_tablet').checked, true, 'ss_basic_tablet preserved');
    fMode7Tablet.ctrl.stop();

    // 4) Harness buildLegacyDomFromAsp works with vm imported at top.
    const mini = H.createMiniWindow();
    mini.win.window = mini.win; mini.win.document = mini.doc;
    const $mini = H.createJQueryLite(mini.win, mini.doc);
    mini.win.$ = mini.win.jQuery = $mini;
    const miniCtx = vm.createContext(mini.win);
    H.buildLegacyDomFromAsp(ASP, mini.doc, $mini, miniCtx);
    assert.ok(mini.doc.getElementById('FormTitle'), 'buildLegacyDomFromAsp renders FormTitle');
});

suite('ASP get_proc_status_httpd / write_proc_status stops polling on Escape, page leave, or hidden document', () => {
    const f = buildFixture({ hash: '#status', dbSs: { ss_basic_mode: '2', ss_basic_enable: '1' } });
    delete f.win.close_proc_status;
    f.win.is_ws_available = () => false;
    const ctx = vm.createContext(f.win);
    for (const fn of ['is_fss4_nav_enabled', 'get_text_file_poll_state', 'clear_text_file_poll_state', 'schedule_text_file_poll', 'note_text_file_poll_progress', 'poll_text_file', 'is_proc_status_view_visible', 'stop_proc_status_runtime', 'close_proc_status', 'set_proc_status_text', 'get_proc_status', 'get_proc_status_httpd', 'write_proc_status']) {
        vm.runInContext(extractFn(ASP, fn), ctx);
    }
    vm.runInContext('var procStatusStartTimer = null; var procStatusHttpXhr = null; var procStatusSessionSeq = 0;', ctx);
    f.ctrl.start();

    // Case A: open detail_status -> press Escape before 300ms timer fires -> zero /_temp/ss_proc_status.txt polls!
    f.ctrl.runAction('proc-status');
    const postReq = f.net.calls.find(c => c.type === 'POST' && String(c.data || '').indexOf('ss_proc_status.sh') !== -1);
    assert.ok(postReq, 'proc status POST dispatched');
    f.ctrl.handleKey('Escape');
    assert.equal(postReq.aborted, true, 'Escape aborts in-flight proc status POST');
    // Even if POST callback fires late and 300ms+ passes, no ss_proc_status.txt GET may happen.
    f.net.complete(postReq, { result: JSON.parse(postReq.data).id }, true);
    f.scheduler.advance(5000);
    assert.equal(f.net.calls.filter(c => c.url.indexOf('ss_proc_status.txt') !== -1).length, 0, 'Escape prevents all ss_proc_status.txt polling');

    // Case B: open detail_status, allow first ss_proc_status.txt GET to start, then leave page -> aborts & no reschedule!
    f.ctrl.runAction('proc-status');
    f.scheduler.advance(350);
    const pollReqs = f.net.calls.filter(c => c.url.indexOf('ss_proc_status.txt') !== -1);
    assert.equal(pollReqs.length, 1, 'initial ss_proc_status.txt GET started while #detail_status visible');
    f.ctrl.navigateHash('#wan');
    assert.equal(pollReqs[0].aborted, true, 'leaving page aborts active ss_proc_status.txt XHR');
    f.net.complete(pollReqs[0], '', true);
    f.scheduler.advance(5000);
    assert.equal(f.net.calls.filter(c => c.url.indexOf('ss_proc_status.txt') !== -1).length, 1, 'late response after leave does not reschedule ss_proc_status.txt');
    f.ctrl.stop();
});

function run() {
    let passed = 0;
    const failures = [];
    for (const s of suites) {
        try {
            const t0 = Date.now();
            s.fn();
            passed++;
            console.log('ok - ' + s.name + ' (' + (Date.now() - t0) + 'ms)');
        } catch (err) {
            failures.push({ name: s.name, err });
            console.error('FAIL - ' + s.name + '\n  ' + (err && err.stack || err));
        }
    }
    console.log(`\nfss4_nav: ${passed}/${suites.length} suites passed`);
    if (failures.length) process.exitCode = 1;
}

if (require.main === module) run();

module.exports = { buildFixture, getLegacyBodyTemplate, extractFn, stagePackages, run };
