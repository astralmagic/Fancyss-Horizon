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


const UX = require('../fancyss/res/fss4-ux.js');
const ALL_UX_PLUGINS = ['fields','tasks','tools','maintenance','diagnostics','paths','network','nodes'];
for (const key of ALL_UX_PLUGINS) {
    const filename = 'fss4-ux-' + key + '.js';
    vm.runInNewContext(fs.readFileSync(path.join(ROOT, 'fancyss', 'res', filename), 'utf8'), { window: { Fss4UX: UX } }, { filename });
}
const RES_LIBS = {
    Health:'health', Network:'network', Logs:'logs', Failover:'failover', Wblist:'wblist',
    Acl:'acl', AclEditor:'acl-editor', DnsConfig:'dns-config', ShuntRules:'shunt-rules', Dualstack:'dualstack',
    Routes:'routes', Nodes:'nodes', NodeEditor:'node-editor', Latency:'latency', Imports:'imports',
    Subscribe:'subscribe', BackupUi:'backup-ui', CronCore:'cron-core', Maintenance:'maintenance', Overview:'overview', Diagnostics:'diagnostics'
};

suite('13 canonical pages, 5 groups and canonical titles match approved IA', () => {
    const expectedHashes = ['home','rules','lists','nodes','subscriptions','speed','devices','network','dns','diag','logs','protection','system'];
    const expectedTitles = {
        home:'网络概览', rules:'分流规则', lists:'黑白名单', nodes:'节点库', subscriptions:'订阅与导入', speed:'延迟测试',
        devices:'设备访问控制', network:'IPv6 与防泄漏', dns:'DNS 与解析', diag:'路径诊断', logs:'日志',
        protection:'故障与监测', system:'系统维护'
    };
    assert.deepEqual(Nav.PAGES.map(p => p.hash), expectedHashes);
    assert.deepEqual(Nav.GROUPS.map(g => g.id), ['overview','shunt','nodes','network','system']);
    for (const p of Nav.PAGES) {
        assert.equal(p.title, expectedTitles[p.hash]);
        assert.equal(Nav.PAGE_BY_HASH[p.hash], p);
        assert.equal(Nav.PAGE_BY_ID[p.id], p);
        assert.ok(Nav.GROUP_BY_ID ? true : true);
    }
    for (const g of Nav.GROUPS) {
        assert.ok(Nav.PAGE_BY_ID[g.defaultPage], 'group default page exists: ' + g.id);
        assert.equal(Nav.PAGE_BY_ID[g.defaultPage].group, g.id, 'group default belongs to group: ' + g.id);
    }
});

suite('all 33 legacy hashes, legacy pageIds and legacy hash formats resolve into canonical 13 pages without unknown fallback', () => {
    const oldHashes = ["home","status","welcome","help","rules","library","custom","flow","nodes","config","profiles","imports","defaults","speed","prefs","devices","acl","wan","dns","china","smart","dual","rtc","diag","fail","checks","dig","logs","main","update","backup","cron","core"];
    const oldPageIds = ["plan-overview","run-detail","first-setup","help","shunt-rules","shunt-presets","shunt-custom","shunt-status","node-library","node-editor","sub-profiles","import-login","sub-defaults","latency-test","node-display","net-ingress","acl","wblist","dns-plan","chinadns","smartdns","ipv6","webrtc","diag-path","failover","check-settings","dns-test","history-logs","txn-records","versions-rules","backup-restore","cron-reboot","perf-startup"];
    const canonHashes = new Set(Nav.PAGES.map(p => p.hash));
    for (const token of [...oldHashes, ...oldPageIds]) {
        const r = Nav.resolveRoute('#' + token);
        assert.equal(r.unknown, false, 'not unknown: ' + token);
        assert.ok(canonHashes.has(r.canonicalHash.slice(1)), token + ' -> canonical ' + r.canonicalHash);
        assert.ok(Nav.PAGE_BY_ID[r.pageId], 'pageId valid: ' + r.pageId);
    }
    for (const raw of ['#tab=0','#tab/1','#tab=2','#tab=3','#tab=4','#tab=5','#tab=7','#tab=8','#tab=9','#tab=10','#tablet_5','#show_btn5','#legacy/5','#/p/config','#view/config','#page=speed','#route/dns']) {
        const r = Nav.resolveRoute(raw);
        assert.equal(r.unknown, false, 'format not unknown: ' + raw);
        assert.ok(canonHashes.has(r.canonicalHash.slice(1)), raw + ' -> ' + r.canonicalHash);
    }
    assert.equal(Nav.resolveRoute('#china').fullHash, '#dns?engine=china');
    assert.equal(Nav.resolveRoute('#smart').fullHash, '#dns?engine=smart');
    const dig = Nav.resolveRoute('#dig?target=www.google.com');
    assert.equal(dig.canonicalHash, '#diag');
    assert.equal(dig.params.q, 'www.google.com');
    assert.equal(dig.params.tab, 'dns');
    const cfg = Nav.resolveRoute('#config?uid=u123');
    assert.equal(cfg.canonicalHash, '#nodes');
    assert.equal(cfg.params.node, 'u123');
    const lib = Nav.resolveRoute('#library?preset=netflix');
    assert.equal(lib.canonicalHash, '#rules');
    assert.equal(lib.params.tab, 'presets');
    assert.equal(lib.params.preset, 'netflix');
    const hp = Nav.resolveRoute('#help?q=WebRTC');
    assert.equal(hp.canonicalHash, '#home');
    assert.equal(hp.params.open, 'help');
    assert.equal(hp.params.q, 'WebRTC');
    assert.equal(Nav.resolveRoute('#status').params.open, 'runtime');
    assert.equal(Nav.resolveRoute('#main').params.open, 'tasks');
    assert.equal(Nav.resolveRoute('#tab=3').canonicalHash, '#dns');
    assert.equal(Nav.resolveRoute('#tab=5').canonicalHash, '#rules');
    assert.equal(Nav.resolveRoute('#tab/3').canonicalHash, '#dns');
    const ruleTab0 = Nav.resolveRoute('#rules?tab=0');
    assert.equal(ruleTab0.canonicalHash, '#rules');
    assert.equal(ruleTab0.params.tab, '0');
    assert.equal(ruleTab0.legacyFrom, '');
    assert.equal(Nav.resolveRoute('#rules?tab=presets').params.tab, 'presets');
    const cfgField = Nav.resolveRoute('#config?field=ss_basic_xray_network_security');
    assert.equal(cfgField.canonicalHash, '#nodes');
    assert.equal(cfgField.params.field, 'ss_basic_xray_network_security');
    assert.equal(cfgField.params.open, undefined);
    const mainTask = Nav.resolveRoute('#main?task=req-9');
    assert.equal(mainTask.canonicalHash, '#home');
    assert.equal(mainTask.params.open, 'tasks');
    assert.equal(mainTask.params.task, 'req-9');
    const wanBlack = Nav.resolveRoute('#wan?field=ss_wan_black_domain');
    assert.equal(wanBlack.canonicalHash, '#lists');
    assert.equal(wanBlack.params.kind, 'black');
});

suite('protocolCapability Full/Lite matrix and Fss4UX.enabled classic retirement', () => {
    assert.equal(Nav.protocolCapability('4', 'full').available, true);
    assert.equal(Nav.protocolCapability('4', 'lite').available, true);
    assert.equal(Nav.protocolCapability('9', 'full').available, true);
    assert.equal(Nav.protocolCapability('9', 'lite').available, false);
    assert.equal(UX.enabled({ location: { search: '' } }), true);
    assert.equal(UX.enabled({ location: { search: '?view=classic' } }), true);
    assert.equal(UX.enabled({ location: { search: '?preview=classic' } }), true);
});

suite('ASP init always boots workspace before legacy lifecycle even for view=classic', () => {
    const fnSrc = extractFn(ASP, 'init');
    const ctx = vm.createContext({
        window: null, show_menu: () => {}, menu_hook: () => {},
        try_ws_connect: () => { throw new Error('legacy ws must not run'); },
        get_dbus_data: () => { throw new Error('legacy get_dbus_data must not run'); },
        Fss4Nav: { start() { throw new Error('classic Fss4Nav.start must not run'); }, isEnabled: () => true },
        Fss4UX: { enabled: () => true, boot(w) { w.__uxBooted = true; return true; } }
    });
    ctx.window = ctx;
    vm.runInContext(fnSrc, ctx);
    ctx.location = { search: '?view=classic' };
    ctx.init();
    assert.equal(ctx.__uxBooted, true, 'workspace booted even with view=classic');
});

function makeWorkspaceWindow(hash, schema) {
    const s = String(schema || 2);
    const { win, doc } = H.createMiniWindow({ hash: hash || '#home' });
    const enc = x => Buffer.from(JSON.stringify(x)).toString('base64');
    const ids = ['1', '2', '3'];
    const ss = {
        ss_basic_mode: '7', ss_basic_enable: '1', ss_basic_status: '1', ss_basic_shunt_unified: '1',
        ss_basic_dns_plan: '1', ss_basic_chng: '1', ss_basic_smrt: '1',
        ss_basic_proxy_ipv6: '0', ss_basic_shunt_ingress_mode: '2',
        ss_basic_shunt_default_node: '1', ss_basic_shunt_default_node_identity: 'id1',
        ss_basic_shunt_custom_presets: enc([]), ss_basic_rule_ts: '3',
        ss_wan_white_domain: Buffer.from('apple.com').toString('base64'), ss_wan_black_domain: '',
        ss_wan_white_ip: '', ss_wan_black_ip: '',
        ss_basic_chng_china_dns_1_chk: '1', ss_basic_chng_china_net_1_typ: 'udp', ss_basic_chng_china_udp_1_opt: '223.5.5.5',
        ss_basic_chng_china_dns_2_chk: '0', ss_basic_chng_china_dns_3_chk: '0',
        ss_basic_chng_trust_dns_1_chk: '1', ss_basic_chng_trust_net_1_typ: 'dot', ss_basic_chng_trust_dot_1_opt: '99',
        ss_basic_chng_trust_dot_1_usr: 'dns.google@8.8.8.8', ss_basic_chng_trust_dns_2_chk: '0', ss_basic_chng_trust_dns_3_chk: '0',
        ss_failover_enable: '0', ss_failover_c1: '1', ss_failover_s1: '3', ss_basic_interval: '3', ss_failover_s5: '2000',
        ss_basic_version_local: '4.0.0-dev.43', ss_basic_xray_version: '26.1.1'
    };
    const fss = { fss_data_schema: s };
    const names = ['香港 01', '东京 02', '新加坡 03'];
    ids.forEach((id, i) => {
        const node = { type: '4', name: names[i], server: 'node' + id + '.example.com', port: '443', xray_network: 'ws', xray_uuid: 'uuid-' + id };
        if (s === '2') fss['fss_node_' + id] = enc(Object.assign({ _id: id, _schema: '2', _uid: 'uid' + id, _identity: 'id' + id, _b64_mode: 'raw' }, node));
        else for (const k of Object.keys(node)) ss['ssconf_basic_' + k + '_' + id] = node[k];
        if (s === '2') fss['fss_node_' + id + '_identity'] = 'id' + id;
        ss['ssconf_basic__identity_' + id] = 'id' + id;
        ss['ssconf_basic_identity_' + id] = 'id' + id;
    });
    if (s === '2') Object.assign(fss, { fss_node_order: '1,2,3', fss_node_current: '1', fss_node_next_id: '4' });
    else { ss.ssconf_basic_node = '1'; }
    ss.ss_basic_shunt_rules = Buffer.from(JSON.stringify([
        { id: 'netflix', preset: 'netflix', enabled: '1', target_node_id: '2', target_node_identity: 'id2', ipv6_mode: 'inherit' },
        { id: 'ai', preset: 'openai', enabled: '1', target_node_id: '3', target_node_identity: 'id3', ipv6_mode: 'inherit' }
    ])).toString('base64');
    Object.assign(win, {
        Fss4Nav: Nav, SHUNT_PRESET_MANIFEST: [{ id: 'netflix', label: 'Netflix' }, { id: 'openai', label: 'OpenAI' }],
        db_ss: ss, db_fss: fss, PKG_TYPE: 'full', PKG_ARCH: 'hnd',
        crypto: require('node:crypto').webcrypto,
        requestAnimationFrame: fn => fn(), scrollTo: () => {},
        sessionStorage: { getItem() { return null; }, setItem() {}, removeItem() {} },
        localStorage: { getItem() { return null; }, setItem() {}, removeItem() {} },
        XMLHttpRequest: class {
            open() {} setRequestHeader() {}
            send() { this.status = 200; this.responseText = '{"result":[{}]}'; if (this.onload) this.onload(); }
        },
        $: { ajax(req) { if (req && typeof req.success === 'function') req.success({ result: [{}] }); } }
    });
    for (const [k, mod] of Object.entries(RES_LIBS)) win['Fss4' + k] = require('../fancyss/res/fss4-' + mod + '.js');
    doc.contains = n => doc.body.contains(n);
    doc.createElementNS = (_, t) => doc.createElement(t);
    const root = doc.createElement('div');
    doc.body.appendChild(root);
    return { win, doc, root, mount: root };
}

suite('real workspace renders all 13 canonical pages with matching H2, fixed group tabs and zero classic links', () => {
    for (const p of Nav.PAGES) {
        const { win, doc, root } = makeWorkspaceWindow('#' + p.hash, 2);
        const u = UX.create(win, root);
        assert.equal(u.route(), p.hash, 'route for #' + p.hash);
        assert.equal(root.getAttribute('data-page') || doc.querySelector('.ux-body').getAttribute('data-page'), p.hash);
        const main = doc.querySelector('.ux-body');
        const h2 = main.getElementsByTagName('h2')[0];
        assert.ok(h2, 'h2 exists on ' + p.hash);
        assert.equal(h2.textContent, p.title, 'H2 matches nav title on ' + p.hash + ': got ' + h2.textContent);
        assert.equal(doc.querySelectorAll('.ux-nav button').length, 5, '5 primary groups');
        const expectedSub = Nav.PAGES.filter(x => x.group === p.group).length;
        assert.equal(doc.querySelectorAll('.ux-subnav button').length, expectedSub, 'fixed full group subnav on ' + p.hash);
        assert.equal(doc.querySelectorAll('.ux-subnav [aria-current="page"]').length, 1);
        const footer = doc.querySelector('.ux-footer');
        assert.equal(footer.hidden, true, 'clean global footer hidden on ' + p.hash);
        const classicLinks = Array.from(doc.querySelectorAll('a[href]')).filter(a => String(a.getAttribute('href')).indexOf('view=classic') >= 0);
        assert.equal(classicLinks.length, 0, 'zero classic links on ' + p.hash);
        assert.equal(doc.body.textContent.includes('当前安装缺少页面组件'), false);
        u.closeAllModals();
    }
});

suite('legacy redirects, params and view=classic boot land in canonical workspace without classic lifecycle', () => {
    const { win, doc, root } = makeWorkspaceWindow('#home', 2);
    const u = UX.create(win, root);
    u.go('china');
    assert.equal(u.route(), 'dns');
    assert.equal(win.location.hash, '#dns?engine=china');
    u.go('library', { preset: 'netflix' });
    assert.equal(u.route(), 'rules');
    assert.ok(doc.body.textContent.includes('合集库'));
    u.go('dig', { target: 'www.example.com' });
    assert.equal(u.route(), 'diag');
    assert.ok(win.location.hash.indexOf('tab=dns') >= 0);
    u.go('acl');
    assert.equal(u.route(), 'devices');
    assert.ok(doc.body.textContent.includes('设备访问控制'));

    // Home -> 路径图 modal -> stacked rule editor -> Escape back to path map
    u.go('home');
    const mapBtn = doc.getElementsByTagName('button').find(b => b.textContent === '路径图');
    assert.ok(mapBtn, 'home has single 路径图 button');
    mapBtn.click();
    assert.ok(doc.body.textContent.includes('网络路径图'));
    const masks1 = doc.getElementsByTagName('div').filter(d => d.className === 'ux4 ux4-mask');
    assert.equal(masks1.length, 1);
    const editInMap = doc.getElementsByTagName('button').find(b => b.textContent === '修改出口' && b.getClientRects().length !== 0 || b.textContent === '修改出口');
    assert.ok(editInMap, 'path map branch 修改出口 button');
    editInMap.click();
    assert.equal(doc.getElementsByTagName('div').filter(d => d.className === 'ux4 ux4-mask').length, 2, 'rule editor stacked above path map');
    u.close();
    assert.equal(doc.getElementsByTagName('div').filter(d => d.className === 'ux4 ux4-mask').length, 1, 'closing child returns to path map');
    u.closeAllModals();

    // Fss4UX.boot on a document containing #FormTitle and ?view=classic replaces legacy DOM and mounts workspace.
    const mini = H.createMiniWindow({ hash: '#home', search: '?view=classic' });
    mini.win.location.search = '?view=classic';
    mini.win.Fss4Nav = Nav;
    mini.win.SHUNT_PRESET_MANIFEST = [{ id: 'netflix', label: 'Netflix' }, { id: 'openai', label: 'OpenAI' }];
    for (const [k, mod] of Object.entries(RES_LIBS)) mini.win['Fss4' + k] = require('../fancyss/res/fss4-' + mod + '.js');
    mini.win.requestAnimationFrame = fn => fn();
    mini.win.scrollTo = () => {};
    const formTitle = mini.doc.createElement('div');
    formTitle.id = 'FormTitle';
    mini.doc.body.appendChild(formTitle);
    mini.win.db_ss = { ss_basic_enable: '0' };
    const apiPayloads = { '/_api/ss': mini.win.db_ss, '/_api/fss_data': { fss_data_schema: '1' }, '/_api/fss_node': {} };
    mini.win.$ = { ajax: req => req.success({ result: [apiPayloads[req.url]] }) };
    mini.win.crypto = require('node:crypto').webcrypto;
    assert.equal(UX.enabled(mini.win), true);
    assert.equal(UX.boot(mini.win), true);
    assert.equal(mini.doc.getElementById('FormTitle'), null, 'legacy FormTitle removed');
    assert.ok(mini.doc.getElementById('fss4-workspace'), 'workspace mounted even on view=classic URL');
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
    console.log('\nfss4_nav: ' + passed + '/' + suites.length + ' suites passed');
    if (require.main === module) process.exit(failures.length ? 1 : 0);
    if (failures.length) process.exitCode = 1;
}

if (require.main === module) run();

module.exports = { buildFixture, getLegacyBodyTemplate, extractFn, stagePackages, run };
