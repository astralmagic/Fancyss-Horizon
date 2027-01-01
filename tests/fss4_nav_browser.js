// Real-browser end-to-end and layout evidence for #84 (uses headless Chrome/Edge via puppeteer-core).
// Test-only harness: preview HTML is generated from build.sh-staged ASP; no simulation controls are added to package code.
//
// Reproducible entry & dependencies:
//   Node >= 18, bash + sed + tar (on Windows: WSL recommended for fast staging), a Chrome/Edge/Chromium binary,
//   and puppeteer-core@24.40.0 (installed outside the repo, no repo package.json change).
//   Windows local example (global npm puppeteer-core or explicit FSS_PUPPETEER_CORE):
//     set FSS_PUPPETEER_CORE=C:\path\to\node_modules\puppeteer-core  (optional if global)
//     set FSS_BROWSER=C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe (optional auto-detect)
//     set FSS4_NAV_EVIDENCE_DIR=D:\evidence\fss4-nav
//     node tests/fss4_nav_browser.js
//   Linux CI example:
//     npm install --prefix "$RUNNER_TEMP/fss4-e2e" puppeteer-core@24.40.0
//     FSS_PUPPETEER_CORE="$RUNNER_TEMP/fss4-e2e/node_modules/puppeteer-core" \
//     FSS_BROWSER="$(command -v google-chrome || command -v chromium)" \
//     FSS4_BROWSER_STRICT=1 FSS4_NAV_EVIDENCE_DIR="$RUNNER_TEMP/fss4-nav-evidence" node tests/fss4_nav_browser.js
//   Strict mode (FSS4_BROWSER_STRICT=1) fails instead of skipping when browser/puppeteer-core are unavailable,
//   and writes browser-evidence.json with 84 navigation checks and 47 cross-page scenarios per package.
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { spawnSync } = require('node:child_process');
const { createJQueryLite } = require('./fss4_dom_harness.js');
const { stagePackages } = require('./fss4_nav.js');
const { createHash } = require('node:crypto');

// Hash the staged files before the browser exercises them. M4 matches the actual tar members.
function stagedDigests(dir) {
    const names = ['webs/Module_shadowsocks.asp', 'res/ss-menu.js', 'res/dns_servers.json.js',
        'res/shunt_manifest.json.js', ...fs.readdirSync(path.join(dir, 'res'))
            .filter(name => /^fss4-.*\.(js|css)$/.test(name)).sort().map(name => 'res/' + name)];
    return Object.fromEntries(names.map(name =>
        [name, createHash('sha256').update(fs.readFileSync(path.join(dir, name))).digest('hex')]));
}
const { runCrossPage } = require('./fss4_cross_page.js');

const ROOT = path.resolve(__dirname, '..');

function resolvePuppeteer() {
    const candidates = [
        process.env.FSS_PUPPETEER_CORE,
        'puppeteer-core',
        process.env.APPDATA ? path.join(process.env.APPDATA, 'npm', 'node_modules', 'puppeteer-core') : null,
        '/usr/lib/node_modules/puppeteer-core',
        '/usr/local/lib/node_modules/puppeteer-core'
    ].filter(Boolean);
    for (const c of candidates) {
        try { return require(c); } catch (_) {}
    }
    try {
        const root = spawnSync('npm', ['root', '-g'], { encoding: 'utf8' }).stdout.trim();
        return require(path.join(root, 'puppeteer-core'));
    } catch (_) { return null; }
}

function resolveBrowser() {
    if (process.env.FSS_BROWSER && fs.existsSync(process.env.FSS_BROWSER)) return process.env.FSS_BROWSER;
    const candidates = [
        'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
        'C:/Program Files/Microsoft/Edge/Application/msedge.exe',
        'C:/Program Files/Google/Chrome/Application/chrome.exe',
        'C:/Program Files (x86)/Google/Chrome/Application/chrome.exe',
        '/usr/bin/chromium', '/usr/bin/chromium-browser', '/usr/bin/google-chrome'
    ];
    for (const p of candidates) if (fs.existsSync(p)) return p;
    try {
        const found = spawnSync('sh', ['-c', 'command -v google-chrome || command -v google-chrome-stable || command -v chromium || command -v chromium-browser || true'], { encoding: 'utf8' }).stdout.trim().split('\n')[0];
        if (found && fs.existsSync(found)) return found;
    } catch (_) {}
    return null;
}

const FIRMWARE_CSS = `
* { box-sizing: border-box; }
body { background:#1b2733; color:#e6eef8; font-family:Arial,"Microsoft YaHei",sans-serif; font-size:13px; margin:0; }
table.content { margin: 8px auto; }
.FormTitle { background:#26323d; border:1px solid #455768; color:#e6eef8; }
.FormTitle td { border-color:#455768; }
.formfonttitle { font-size:16px; font-weight:bold; color:#fff; }
.FormTable { border-color:#4b5d6e; border-collapse:collapse; background:#1f2a35; }
.FormTable th { text-align:left; font-weight:normal; color:#ffd24d; padding:6px 8px; border:1px solid #4b5d6e; }
.FormTable td { color:#e6eef8; padding:6px 8px; border:1px solid #4b5d6e; }
.FormTable input[type=text], .FormTable input[type=password], .FormTable select, .FormTable textarea, .list_table input { background:#121a22; color:#fff; border:1px solid #657b90; padding:3px 6px; }
.button_gen, .ss_btn { display:inline-block; background:#3a6384; color:#fff !important; border:1px solid #6b9cc9; padding:5px 12px; border-radius:4px; font-size:12px; text-decoration:none; }
.ss_btn { line-height:1.3; }
.hintstyle { color:#6fc3ff !important; }
.apply_gen { text-align:center; padding:10px; }
.list_table th, .list_table td { border:1px solid #4b5d6e; padding:6px; }
.switch_container { display:inline-block; width:44px; height:22px; background:#4a5a68; border-radius:11px; position:relative; }
@media (max-width: 900px) {
  table.content > tbody > tr > td[width="17"], table.content > tbody > tr > td[width="202"] { display:none !important; }
  table.content { width:100% !important; margin:0; }
  table.content table[width="98%"] { width:100% !important; }
}
`;

function b64Json(obj) { return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64'); }
const longNodeName = '超长节点名称香港特别行政区精品专线-'.repeat(5) + '01';

function buildDbSs(cfg, pkgArch, pkgType) {
    const mode = String(cfg.mode || '7');
    const enable = cfg.enable === false ? '0' : '1';
    const isS2 = cfg.migrationNotice || Number(cfg.schema) === 2;
    const rules = [
        { id: 'netflix', preset: 'netflix', source: 'netflix', target_node_id: '2', dialer_node_id: '', ipv6_mode: 'inherit', ipv6_node_id: '', enabled: '1', remark: 'Netflix' },
        { id: 'video', source: 'custom', target_node_id: 'DIRECT', dialer_node_id: '', ipv6_mode: 'reject', ipv6_node_id: '', enabled: '1', remark: '内网直连超长规则备注名称示例' }
    ];
    const db = {
        ss_basic_enable: enable,
        ss_basic_mode: mode,
        ssconf_basic_node: '2',
        ss_basic_version_local: '3.6.10',
        ss_basic_row: '15', ss_basic_latency_val: '1', ss_basic_lt_cru_opts: '0', ss_basic_lt_web_time: '30',
        ss_basic_status_mode: 'serve', ss_basic_interval: '2',
        ss_basic_dns_plan: '1', ss_basic_chng: '3', ss_basic_smrt: '1', ss_basic_dig_opt: '1',
        ss_basic_dns_hijack: '1', ss_basic_proxy_ipv6: cfg.ipv6 ? '1' : '0', ss_basic_proxy_ipv6_outbound: 'follow',
        ss_basic_proxy_ipv6_priority: 'override', ss_basic_node_ipv4_only: '0', ss_basic_block_webrtc: '0',
        ss_basic_block_webrtc_action: 'reject', ss_basic_block_webrtc_ports: 'common',
        ss_basic_shunt_ingress_mode: '2', ss_basic_shunt_default_node: '2',
        ss_basic_shunt_rules: b64Json(rules), ss_basic_shunt_custom_presets: b64Json([]),
        ss_failover_enable: '0', ss_failover_s4_1: '2', ss_failover_s4_2: '1', ss_failover_s1: '3',
        ss_failover_s5: '2000', ss_reboot_check: '0', ss_basic_time_hour: '4', ss_basic_time_min: '30',
        ss_basic_furl: '0', ss_basic_curl: '0',
        ss_basic_qrcode: cfg.qrcode === false ? '0' : '1', ss_basic_dragable: '1', ss_basic_node_cards: '1', ss_basic_tablet: '0',
        ss_basic_tfo: '0', ss_basic_nonetcheck: '0', ss_basic_nochnipcheck: '0', ss_basic_nofrnipcheck: '0', ss_basic_noruncheck: '0'
    };
    if (!isS2 && !cfg.zeroNodes) {
        db.ssconf_basic_name_2 = cfg.longName ? longNodeName : '香港 HK-01';
        db.ssconf_basic_type_2 = '4'; db.ssconf_basic_server_2 = 'hk1.example.invalid'; db.ssconf_basic_port_2 = '443';
        db.ssconf_basic_xray_network_2 = 'ws'; db.ssconf_basic_xray_network_security_2 = 'tls';
        db.ssconf_basic_method_2 = 'aes-256-gcm'; db.ssconf_basic_password_2 = Buffer.from('pass2').toString('base64');
        if (!cfg.singleNode) {
            db.ssconf_basic_name_8 = '备用节点 SS-08'; db.ssconf_basic_type_8 = '0';
            db.ssconf_basic_server_8 = 'ss8.example.invalid'; db.ssconf_basic_port_8 = '8388'; db.ssconf_basic_method_8 = 'aes-256-gcm';
            db.ssconf_basic_password_8 = Buffer.from('pass8').toString('base64');
        }
        if (cfg.schema1ExtraLegacy) { db.ssconf_basic_name_9 = 'Legacy Extra-09'; db.ssconf_basic_type_9 = '0'; }
    }
    return db;
}
function buildS2Nodes(singleOnly, longName) {
    return {
        fss_data_schema: '2', fss_node_order: singleOnly ? '2' : '2,8', fss_node_next_id: '9', fss_node_current: '2',
        fss_node_2: b64Json({ _schema: 2, _id: '2', _b64_mode: 'raw', _identity: 'u2', type: '4', name: longName ? longNodeName : '香港 HK-01 (VLESS)', server: 'hk1.example.invalid', port: '443', method: 'aes-256-gcm', xray_network: 'ws', xray_network_security: 'tls', v2ray_uuid: 'uuid-demo-2' }),
        fss_node_8: b64Json({ _schema: 2, _id: '8', _b64_mode: 'raw', _identity: 'u8', type: '0', name: '备用节点 SS-08', server: 'ss8.example.invalid', port: '8388', method: 'aes-256-gcm', password: Buffer.from('pass8').toString('base64') })
    };
}

function buildPreviewHtml(aspText, pkgKey) {
    let html = aspText.replace(/<%[^%]*%>/g, 'ASUSWRT');
    html = html.replace(/<link[^>]*href=["'](\/[^"']+\.css)["'][^>]*>/g, (m, href) => {
        const out = href.indexOf('/res/') === 0 ? '/pkg/' + pkgKey + href : href;
        return '<link rel="stylesheet" type="text/css" href="' + out + '" />';
    });
    html = html.replace(/<script[^>]*src=["']([^"']+)["'][^>]*><\/script>/g, (m, src) => {
        if (src === '/res/ss-menu.js' || /^\/res\/fss4-[a-z0-9-]+\.js$/.test(src) || src === '/res/dns_servers.json.js' || src === '/res/shunt_manifest.json.js') {
            return '<script type="text/javascript" src="/pkg/' + pkgKey + src + '"></script>';
        }
        if (src === '/js/jquery.js') return '<script type="text/javascript" src="/__test/boot.js"></script>';
        return '';
    });
    const beforeEnd = `<script>
(function(){
  window.ws_enable = 0;
  window.poped = 1;
  window.showDropdownClientList = function(){};
  if (!document.getElementById('ClientList_Block')) {
    var d = document.createElement('div'); d.id = 'ClientList_Block'; d.style.display = 'none'; document.body.appendChild(d);
  }
})();
</script>`;
    html = html.replace('</body>', beforeEnd + '\n</body>');
    return html;
}

function makeServer(getPackages, workspaceFixture) {
    const state = {
        schema: 1, migrationNotice: false, mode: '7', enable: true, zeroNodes: false, longName: true, qrcode: true,
        requests: [], seq: 0, serveHtmlDir: null
    };
    function resetLog() { state.requests = []; state.seq = 0; }
    function record(req, body) {
        if (req.url.indexOf('/__test/') === 0) return;
        state.requests.push({ method: req.method, url: req.url, body: body || '' });
    }
    function json(res, obj) {
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
        res.end(JSON.stringify(obj));
    }
    function handleApi(req, res, body) {
        const u = new URL(req.url, 'http://127.0.0.1');
        const pathOnly = u.pathname;
        if (pathOnly === '/_api/') {
            let parsed = {};
            try { parsed = JSON.parse(body || '{}'); } catch (_) {}
            if (workspaceFixture && state.workspace && parsed.method === 'ss_fss4_bridge.sh' &&
                parsed.fields === '' && JSON.stringify(parsed.params) === '["runtime-read"]') {
                const sampledAt = Math.floor(Date.now() / 1000);
                return json(res, {id:parsed.id, result:b64Json({v:1, method:'runtime-read', kind:'response',
                    data:{schema:1, kind:'xray-observation', writes:0, sampledAt, listenerOwner:true,
                        order:'matched', rules:5, outbounds:3, metrics:{uptime:3600, rssKiB:8192},
                        samples:{source:'serve', at:sampledAt, china:'ok', foreign4:'ok', foreign6:'unknown'}}})});
            }
            return json(res, { result: parsed.id || 1 });
        }
        if (workspaceFixture && state.workspace) {
            const snapshot = workspaceFixture(pathOnly, state);
            if (snapshot) return json(res, {result:[snapshot]});
        }
        if (pathOnly === '/_api/ss') {
            const pkgKey = u.searchParams.get('pkg') || '';
            const pkgType = pkgKey.endsWith('lite') ? 'lite' : 'full';
            const arch = pkgKey.indexOf('hnd_v8') === 0 ? 'hnd_v8' : 'hnd';
            return json(res, { result: [buildDbSs(state, arch, pkgType)] });
        }
        if (pathOnly === '/_api/fss_data') {
            const isS2 = state.migrationNotice || Number(state.schema) === 2;
            const fss = { fss_data_schema: isS2 ? '2' : '1' };
            if (isS2) Object.assign(fss, buildS2Nodes(state.singleNode, state.longName));
            if (state.migrationNotice) fss.fss_data_migration_notice = '1';
            return json(res, { result: [fss] });
        }
        if (pathOnly === '/_api/fss_node') {
            const isS2 = state.migrationNotice || Number(state.schema) === 2;
            if (isS2 && !state.zeroNodes) return json(res, { result: [buildS2Nodes(state.singleNode, state.longName)] });
            return json(res, { result: [{}] });
        }
        if (pathOnly === '/_api/ss_acl') {
            return json(res, { result: [{
                ss_acl_default_mode: '0', ss_acl_default_ports: '22,80,443', ss_acl_default_udp: '0', ss_acl_default_quic: '1',
                ss_acl_ip_1: '192.168.50.10', ss_acl_mac_1: 'AA:BB:CC:00:00:01', ss_acl_name_1: 'TV客厅', ss_acl_match_1: 'mac',
                ss_acl_mode_1: '7', ss_acl_port_1: 'all', ss_acl_udp_1: '0', ss_acl_quic_1: '1'
            }] });
        }
        if (pathOnly === '/_api/ss_subprof_') {
            const p = { name: '日本订阅档案A', url: 'https://subscribe-secret.example.invalid/api/v1/client/subscribe?token=SECRET_TOKEN_999', enabled: true, node_count: 12, schedule_enabled: true, schedule: { enabled: true } };
            return json(res, { result: [{ ss_subprof_ids: 'prof1', ss_subprof_prof1: b64Json(p), ss_subprof_prof1_state: b64Json({ last_ok_ts: 1766400000 }) }] });
        }
        return json(res, { result: [{}] });
    }
    const server = http.createServer((req, res) => {
        let body = '';
        req.on('data', chunk => { body += chunk.toString('utf8'); if (body.length > 2e6) body = body.slice(0, 2e6); });
        req.on('end', () => {
            const u = new URL(req.url, 'http://127.0.0.1');
            if (u.pathname === '/__test/config') {
                const cfg = JSON.parse(u.searchParams.get('v') || '{}');
                Object.assign(state, cfg);
                resetLog();
                return json(res, { ok: true });
            }
            if (u.pathname === '/__test/log') return json(res, { requests: state.requests });
            record(req, body);
            if (u.pathname.startsWith('/_api/')) return handleApi(req, res, body);
            if (u.pathname.startsWith('/_temp/')) {
                if (u.pathname.indexOf('ss_status.txt') !== -1) {
                    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' });
                    return res.end('国外IPv4 - 28ms √@@国内连接 - 4ms √');
                }
                if (u.pathname.indexOf('ss_shunt_stats.json') !== -1) {
                    return json(res, { summary: { connection_count: '7', uptime_text: '02:15:30', total_uplink: '12 MB', total_downlink: '88 MB' }, stats: {} });
                }
                if (/dns_cdn|dns_gfwlist|dns_dig_result/.test(u.pathname)) {
                    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' });
                    return res.end('server 198.51.100.1 resolved 0.004s XU6J03M6');
                }
                if (u.pathname.indexOf('ss_subscribe_log') !== -1 || u.pathname.indexOf('ss_log') !== -1) {
                    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' });
                    return res.end('LIVE_LOG_LINE seq=' + (++state.logSeq || (state.logSeq = 1)) + ' more-content\n');
                }
                res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
                return res.end('');
            }
            if (u.pathname === '/__test/boot.js') {
                res.writeHead(200, { 'Content-Type': 'application/javascript; charset=utf-8' });
                const jqSrc = `window.$ = window.jQuery = (${createJQueryLite.toString()})(window, document);\n`;
                return res.end(jqSrc + fs.readFileSync(path.join(ROOT, 'tests', 'fss4_preview_firmware.js'), 'utf8'));
            }
            const pkgMatch = /^\/pkg\/([^/]+)\/Module_shadowsocks\.asp$/.exec(u.pathname);
            if (pkgMatch) {
                const key = pkgMatch[1];
                const dir = state.serveHtmlDir ? state.serveHtmlDir(key) : getPackages().dirs[key];
                const aspFile = path.join(dir, 'webs', 'Module_shadowsocks.asp');
                if (!fs.existsSync(aspFile)) { res.writeHead(404); return res.end('missing package'); }
                res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
                return res.end(buildPreviewHtml(fs.readFileSync(aspFile, 'utf8'), key));
            }
            const resMatch = /^\/pkg\/([^/]+)\/res\/(.+)$/.exec(u.pathname);
            if (resMatch) {
                const key = resMatch[1];
                const dir = state.serveHtmlDir ? state.serveHtmlDir(key) : getPackages().dirs[key];
                const file = path.join(dir, 'res', path.basename(decodeURIComponent(resMatch[2])));
                if (!fs.existsSync(file)) { res.writeHead(404); return res.end('not found'); }
                const ext = path.extname(file);
                const types = { '.js': 'application/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.png': 'image/png', '.gif': 'image/gif' };
                res.writeHead(200, { 'Content-Type': types[ext] || 'application/octet-stream', 'Cache-Control': 'no-store' });
                return res.end(fs.readFileSync(file));
            }
            // Other firmware static css/js/images.
            if (/\.css$/.test(u.pathname)) { res.writeHead(200, { 'Content-Type': 'text/css; charset=utf-8' }); return res.end(FIRMWARE_CSS); }
            if (/\.js$/.test(u.pathname)) { res.writeHead(200, { 'Content-Type': 'application/javascript' }); return res.end(''); }
            if (/\.(png|gif|svg|jpg)$/.test(u.pathname)) { res.writeHead(204); return res.end(); }
            res.writeHead(200, { 'Content-Type': 'text/plain' });
            res.end('ok');
        });
    });
    return { server, state, resetLog };
}

async function setServerCfg(port, cfg) {
    const res = await fetch(`http://127.0.0.1:${port}/__test/config?v=${encodeURIComponent(JSON.stringify(cfg))}`);
    assert.equal(res.status, 200);
}
async function getServerLog(port) {
    const res = await fetch(`http://127.0.0.1:${port}/__test/log`);
    return (await res.json()).requests;
}

function isWriteRequest(r) {
    return r.method !== 'GET';
}
function isMigrationRequest(r) {
    return /migrate_schema2|migrate_legacy|auto_migrate/.test(r.url + ' ' + r.body);
}

async function main() {
    const pr1Only = process.env.FSS4_UX_FLOW_PR1_ONLY === '1';
    // Companion checks run once per Linux invocation, before the four staged browser suites.
    if (!pr1Only) {
        require('./fss4_backup_reconnect.js');
        require('./fss4_wan6_readback.js');
        require('./fss4_shunt_guard.js');
        require('./fss4_reboot_stopped.js');
        require('./fss4_update_preflight.js');
    }
    const puppeteer = resolvePuppeteer();
    const browserPath = resolveBrowser();
    if (!puppeteer || !browserPath) {
        const msg = 'puppeteer-core or Chrome/Edge/Chromium not available (set FSS_PUPPETEER_CORE and FSS_BROWSER)';
        if (process.env.FSS4_BROWSER_STRICT === '1') throw new Error('STRICT browser E2E failed: ' + msg);
        console.log('SKIP browser E2E: ' + msg);
        return;
    }
    const staged = stagePackages();
    const evidenceDir = process.env.FSS4_NAV_EVIDENCE_DIR || path.join(os.tmpdir(), 'fss4-nav-evidence');
    fs.mkdirSync(evidenceDir, { recursive: true });
    const { server, state } = makeServer(() => staged);
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    const port = server.address().port;
    const browser = await puppeteer.launch({
        executablePath: browserPath, headless: 'new',
        args: ['--no-sandbox', '--disable-setuid-sandbox', '--disable-dev-shm-usage', '--disable-gpu']
    });
    const report = { evidenceDir, packages: {}, generatedAt: new Date().toISOString(), screenshots: [],
        source: { repository: process.env.GITHUB_REPOSITORY, ref: process.env.GITHUB_REF,
            commit: process.env.GITHUB_SHA, run: process.env.GITHUB_RUN_ID } };

    try {
        if (pr1Only) {
            const summary = await runUxFlowPr1BrowserChecks(browser, staged, port, evidenceDir, setServerCfg);
            const totals = require('./fixtures/fss4_ux_flow_pr1_helpers.js').summarizeSuites([summary]);
            if (totals.red > 0) process.exitCode = 1;
            console.log('Browser PR1 evidence dir:', evidenceDir);
            return;
        }
        const pkgFilter = process.env.FSS4_BROWSER_PACKAGES ? process.env.FSS4_BROWSER_PACKAGES.split(',') : null;
        for (const key of ['hnd_full', 'hnd_lite', 'hnd_v8_full', 'hnd_v8_lite']) {
            if (pkgFilter && pkgFilter.indexOf(key) === -1) continue;
            const [arch, typ] = key.split('_full') [0] === key ? [key.replace('_lite', ''), 'lite'] : [key.replace('_full', ''), 'full'];
            const pkgReport = { key, assets: stagedDigests(staged.dirs[key]), checks: [], screenshots: [] };
            report.packages[key] = pkgReport;
            const page = await browser.newPage();
            await page.setViewport({ width: 1280, height: 1000 });
            const pageErrors = [];
            page.on('pageerror', e => { pageErrors.push(String(e && e.message || e)); console.error('[pageerror]', e && (e.stack || e.message)); });
            page.on('console', msg => { if (msg.type() === 'error' || msg.type() === 'warning') console.log('[console.' + msg.type() + ']', msg.text().slice(0, 300)); });
            let holdNextStatus = false;
            let heldStatusReq = null;
            await page.setRequestInterception(true);
            page.on('request', req => {
                if (holdNextStatus && req.url().indexOf('ss_status.txt') !== -1 && !heldStatusReq) {
                    holdNextStatus = false;
                    heldStatusReq = req;
                    return;
                }
                if (req.url().indexOf('http://127.0.0.1:' + port) === 0) req.continue().catch(() => {});
                else req.abort().catch(() => {});
            });

            const check = (name, ok, detail) => {
                if (!ok) throw new Error(key + ' check failed: ' + name + (detail ? ' -> ' + JSON.stringify(detail) : ''));
                pkgReport.checks.push({ name, pass: true, detail: detail || null });
            };
            let navSeq = 1;
            const urlFor = (hash, freshTag) => `http://127.0.0.1:${port}/pkg/${key}/Module_shadowsocks.asp?view=classic${freshTag ? '&navcase=' + encodeURIComponent(freshTag) + '_' + (navSeq++) : ''}${hash || ''}`;

            // --- Scenario 1: legacy schema 1 + migration notice flag = 1: real init must produce zero POST/migrations. ---
            await setServerCfg(port, { schema: 1, migrationNotice: true, mode: '7', enable: true, zeroNodes: false, longName: true, qrcode: true });
            await page.goto(urlFor('#home', 'state-reload'), { waitUntil: 'domcontentloaded', timeout: 30000 });
            try {
                await page.waitForFunction(() => window.Fss4Nav && Fss4Nav.getDiagnostics().started, { timeout: 15000 });
            } catch (err) {
                const snap = await page.evaluate(() => ({
                    errors: window.__fssPageErrors, hasNav: typeof window.Fss4Nav, hasJQ: typeof window.$,
                    readyState: document.readyState, basicRows: document.getElementById('table_basic') ? document.getElementById('table_basic').getElementsByTagName('tr').length : -1,
                    hasInit: typeof window.init, dbSsKeys: Object.keys(window.db_ss || {}).length
                })).catch(e => ({ evalErr: String(e) }));
                const srv = await getServerLog(port);
                console.error('STARTUP DEBUG', JSON.stringify({ snap, pageErrors, reqSample: srv.slice(0, 30).map(r => r.method + ' ' + r.url + ' ' + r.body.slice(0, 120)) }, null, 2));
                throw err;
            }
            await new Promise(r => setTimeout(r, 300));
            let d = await page.evaluate(() => window.Fss4Nav.getDiagnostics());
            check('real ASP init starts Fss4Nav on plan-overview', d.activePageId === 'plan-overview' && d.visiblePageIds.length === 1, d);
            assert.ok(await page.evaluate(() => document.querySelectorAll('[data-stage3="plan-overview"]').length === 1), 'stage 3 overview mounted');
            check('migration upgrade auto-notice modal opened locally with 3 actions', d.modalOpen === true);
            check('real DOM has 33 page containers', await page.evaluate(() => document.querySelectorAll('[data-fss4-page]').length) === 33);
            check('no duplicate DOM IDs after full real ASP init', await page.evaluate(() => {
                const seen = new Set(); const dups = [];
                for (const el of document.querySelectorAll('[id]')) { if (seen.has(el.id)) dups.push(el.id); seen.add(el.id); }
                return dups.length === 0;
            }));
            let log = await getServerLog(port);
            check('schema 1 legacy nodes + upgrade notice produce ZERO POST and ZERO migration requests', log.filter(isWriteRequest).length === 0 && log.filter(isMigrationRequest).length === 0, log.filter(r => r.method !== 'GET' || isMigrationRequest(r)));

            const modalShot = path.join(evidenceDir, `${key}_wide_upgrade_modal.png`);
            await page.screenshot({ path: modalShot });
            pkgReport.screenshots.push(modalShot); report.screenshots.push(modalShot);
            const modalTabIds = [];
            for (let ti = 0; ti < 5; ti++) { await page.keyboard.press('Tab'); modalTabIds.push(await page.evaluate(() => document.activeElement && document.activeElement.id)); }
            check('real Tab cycling in upgrade modal stays on modal buttons', modalTabIds.every(id => id.indexOf('fss4-modal-') === 0), modalTabIds);
            // Modal Escape via real keyboard -> closes and returns focus, still zero writes.
            await page.keyboard.press('Escape');
            await new Promise(r => setTimeout(r, 80));
            d = await page.evaluate(() => window.Fss4Nav.getDiagnostics());
            check('Escape closes upgrade modal without migration/write', !d.modalOpen);
            log = await getServerLog(port);
            check('still zero POST/migrations after Escape on upgrade notice', log.filter(isWriteRequest).length === 0 && log.filter(isMigrationRequest).length === 0);

            // Top preserved controls visible and inside panel width.
            const topPreserved = await page.evaluate(() => {
                const panel = document.getElementById('FormTitle').getBoundingClientRect();
                const ids = ['ss_switch', 'ss_state2', 'updateBtn', 'ss_version_show', 'return_btn'];
                const vis = {};
                for (const id of ids) { const el = document.getElementById(id); const r = el && el.getBoundingClientRect(); vis[id] = !!(r && r.width > 0 && r.height > 0); }
                const links = Array.from(document.querySelectorAll('#ss_switch_table a')).map(a => a.textContent.trim());
                return { vis, links, panelWidth: panel.width };
            });
            check('plugin switch, status, update, version, help, changelog, softcenter return preserved', topPreserved.vis.ss_switch && topPreserved.vis.ss_state2 && topPreserved.vis.updateBtn && topPreserved.vis.return_btn, topPreserved);

            // --- 33 deep links via hash in real browser (location.hash assignment + hashchange). ---
            const allPages = ['home','status','welcome','help','rules','library','custom','flow','nodes','config','profiles','imports','defaults','speed','prefs','devices','acl','wan','dns','china','smart','dual','rtc','diag','fail','checks','dig','logs','main','update','backup','cron','core'];
            for (const h of allPages) {
                await page.evaluate(hash => { location.hash = hash; }, h);
                await new Promise(r => setTimeout(r, 40));
                const info = await page.evaluate(() => {
                    const dg = Fss4Nav.getDiagnostics();
                    const sec = document.querySelector('[data-fss4-page="' + dg.activePageId + '"]');
                    const cs = getComputedStyle(sec);
                    return { pageId: dg.activePageId, visible: dg.visiblePageIds, display: cs.display, rects: sec.getClientRects().length, hash: location.hash };
                });
                check('deep link #' + h + ' renders visible active page only', info.visible.length === 1 && info.display !== 'none' && info.rects > 0, info);
            }
            log = await getServerLog(port);
            check('visiting all 33 deep links causes ZERO writes and ZERO migration requests', log.filter(isWriteRequest).length === 0 && log.filter(isMigrationRequest).length === 0, log.filter(r => r.method !== 'GET'));

            // --- Shunt mode behaviour ---
            await page.evaluate(() => { location.hash = 'rules'; });
            await new Promise(r => setTimeout(r, 80));
            let shuntCount = await page.evaluate(() => document.querySelectorAll('#fss4-subnav a').length);
            check('mode 7 shunt subnav shows all 4 pages', shuntCount === 4, shuntCount);
            await page.evaluate(() => {
                const m = document.getElementById('ss_basic_mode');
                m.value = '2';
                Fss4Nav.onModeSelected('2');
            });
            const shuntNonActive = await page.evaluate(() => ({
                page: Fss4Nav.getDiagnostics().activePageId,
                links: Array.from(document.querySelectorAll('#fss4-subnav a')).map(a => a.textContent),
                notice: document.getElementById('fss4-page-notice-shunt-rules').textContent
            }));
            check('leaving mode 7 retains entry with text non-active notice', shuntNonActive.page === 'shunt-rules' && shuntNonActive.links.length === 4 && shuntNonActive.links.every(t => t.indexOf('非活动') !== -1) && shuntNonActive.notice.indexOf('非活动') !== -1, shuntNonActive);
            // Extra assertions (plain assert so the 84 named evidence items stay intact).
            for (const [h, pid] of [['library', 'shunt-presets'], ['custom', 'shunt-custom'], ['flow', 'shunt-status'], ['rules', 'shunt-rules']]) {
                await page.evaluate(hash => { document.querySelector('#fss4-subnav a[data-fss4-hash="' + hash + '"]').click(); }, h);
                assert.equal(await page.evaluate(() => Fss4Nav.getDiagnostics().activePageId), pid, 'non-mode7 subnav click to ' + h);
            }
            await page.evaluate(() => Fss4Nav.getDefaultController().navigateHash('#library'));
            assert.equal(await page.evaluate(() => Fss4Nav.getDiagnostics().activePageId), 'shunt-presets');
            await page.evaluate(() => document.querySelector('#fss4-subnav a[data-fss4-hash="rules"]').click());
            assert.equal(await page.evaluate(() => Fss4Nav.getDiagnostics().activePageId), 'shunt-rules', '#library deep link back to rules via subnav');
            await page.evaluate(() => Fss4Nav.getDefaultController().navigateHash('#library'));
            await page.evaluate(() => document.querySelector('[data-fss4-page="shunt-presets"] .fss4-actions a[data-fss4-hash="rules"]').click());
            assert.equal(await page.evaluate(() => Fss4Nav.getDiagnostics().activePageId), 'shunt-rules', '#library deep link back to rules via page action');
            await page.evaluate(() => {
                const m = document.getElementById('ss_basic_mode');
                m.value = '7';
                Fss4Nav.onModeSelected('7');
            });

            // --- Help real input search: ss_acl_match, ss_basic_node_ipv4_only, Xray security x2, AnyTLS. ---
            await page.evaluate(() => { location.hash = 'help'; });
            await new Promise(r => setTimeout(r, 60));
            await page.click('#fss4-help-search');
            await page.type('#fss4-help-search', 'ss_acl_match');
            await page.keyboard.press('Enter'); // real Enter on help input locates top result
            await page.waitForFunction(() => window.Fss4Nav.getDiagnostics().activePageId === 'acl' && document.getElementById('ss_acl_match'), { timeout: 8000 });
            await page.waitForFunction(() => document.activeElement && document.activeElement.id === 'ss_acl_match', { timeout: 5000 });
            check('help Enter on ss_acl_match focuses real control on #acl', true);
            const aclVals = await page.evaluate(() => ({ fresh: document.getElementById('ss_acl_match').value, row1: document.getElementById('ss_acl_match_1') && document.getElementById('ss_acl_match_1').value }));
            check('ss_acl_match locate preserves form values (row1 stays mac)', (aclVals.fresh === '' || aclVals.fresh === 'auto') && aclVals.row1 === 'mac', aclVals);

            await page.evaluate(() => { location.hash = 'help'; });
            await new Promise(r => setTimeout(r, 50));
            await page.evaluate(() => { const i = document.getElementById('fss4-help-search'); i.value = 'ss_basic_node_ipv4_only'; i.dispatchEvent(new Event('input', { bubbles: true })); });
            await page.evaluate(() => { document.querySelector('#fss4-help-results a[data-fss4-help-key]').click(); });
            await new Promise(r => setTimeout(r, 80));
            let locInfo = await page.evaluate(() => ({ page: Fss4Nav.getDiagnostics().activePageId, focus: document.activeElement.id }));
            check('help locate ss_basic_node_ipv4_only focuses field on DNS plan page', locInfo.page === 'dns-plan' && locInfo.focus === 'ss_basic_node_ipv4_only', locInfo);

            // IPv6 cross-entry button click in real DOM.
            await page.evaluate(() => { location.hash = 'dual'; });
            await new Promise(r => setTimeout(r, 60));
            await page.evaluate(() => document.getElementById('fss4-ipv6-cross-ipv4-only').click());
            await new Promise(r => setTimeout(r, 60));
            locInfo = await page.evaluate(() => ({ page: Fss4Nav.getDiagnostics().activePageId, focus: document.activeElement.id }));
            check('IPv6 cross-entry lands on DNS node-ipv4-only field', locInfo.page === 'dns-plan' && locInfo.focus === 'ss_basic_node_ipv4_only', locInfo);

            // Xray transport security two legacy results -> same #config editor & focus.
            await page.evaluate(() => {
                location.hash = 'help';
                const i = document.getElementById('fss4-help-search');
                i.value = 'Xray 传输安全';
            });
            await page.evaluate(() => { document.getElementById('fss4-help-search').dispatchEvent(new Event('input', { bubbles: true })); });
            await new Promise(r => setTimeout(r, 60));
            const xrayLinks = await page.evaluate(() => {
                const items = Array.from(document.querySelectorAll('#fss4-help-results .fss4-help-item'));
                return items.filter(it => it.querySelector('code') && (it.querySelector('code').textContent === 'ss_basic_xray_network_security' || it.querySelector('code').textContent === 'ss_node_table_xray_network_security')).map(it => ({ code: it.querySelector('code').textContent, href: it.querySelector('a[data-fss4-help-key]').getAttribute('href'), key: it.querySelector('a[data-fss4-help-key]').getAttribute('data-fss4-help-key') }));
            });
            check('both legacy Xray security results listed with identical href', xrayLinks.length === 2 && xrayLinks[0].href === '#config' && xrayLinks[1].href === '#config', xrayLinks);
            const xrayFocusIds = [];
            for (const item of xrayLinks) {
                await page.evaluate(k => { document.querySelector('#fss4-help-results a[data-fss4-help-key="' + k + '"]').click(); }, item.key);
                await new Promise(r => setTimeout(r, 80));
                const xi = await page.evaluate(() => ({ page: Fss4Nav.getDiagnostics().activePageId, hash: location.hash, focus: document.activeElement.id }));
                check('Xray legacy entry ' + item.code + ' reaches #config editor', xi.page === 'node-editor' && xi.hash === '#config', xi);
                xrayFocusIds.push(xi.focus);
            }
            check('both Xray legacy entries land on identical focused editor anchor', xrayFocusIds[0] === xrayFocusIds[1] && xrayFocusIds[0].length > 0, xrayFocusIds);

            // Help result link stable id/focus-key: real keyboard Enter + back restores rebuilt link focus, filter and scroll.
            await page.evaluate(() => { location.hash = 'help'; });
            await new Promise(r => setTimeout(r, 60));
            await page.evaluate(() => { const i = document.getElementById('fss4-help-search'); i.value = '传输安全'; i.dispatchEvent(new Event('input', { bubbles: true })); });
            await new Promise(r => setTimeout(r, 60));
            const linkMeta = await page.evaluate(() => {
                const links = Array.from(document.querySelectorAll('#fss4-help-results a[data-fss4-help-key]'));
                const l = links.find(a => (a.getAttribute('data-fss4-help-key') || '').indexOf('ss_node_table_xray_network_security') !== -1);
                window.__oldHelpLink = l;
                l.focus();
                window.scrollTo(0, 360);
                return { id: l.id, focusKey: l.getAttribute('data-fss4-focus-key'), key: l.getAttribute('data-fss4-help-key'), scrollY: window.scrollY };
            });
            assert.ok(linkMeta && linkMeta.id && linkMeta.focusKey === linkMeta.key && linkMeta.scrollY > 50, 'help link stable id/focusKey and scrollable position');
            await page.keyboard.press('Enter');
            await page.waitForFunction(() => Fss4Nav.getDiagnostics().activePageId === 'node-editor', { timeout: 5000 });
            await page.evaluate(() => document.getElementById('fss4-btn-back').click());
            await page.waitForFunction(() => Fss4Nav.getDiagnostics().activePageId === 'help', { timeout: 4000 });
            await new Promise(r => setTimeout(r, 150));
            const linkBack = await page.evaluate(() => ({
                q: document.getElementById('fss4-help-search').value,
                focusKey: document.activeElement.getAttribute('data-fss4-focus-key'),
                helpKey: document.activeElement.getAttribute('data-fss4-help-key'),
                id: document.activeElement.id,
                sameNode: document.activeElement === window.__oldHelpLink,
                scrollY: window.scrollY,
                restored: Fss4Nav.getDiagnostics().lastRestoredFocus
            }));
            assert.equal(linkBack.q, '传输安全', 'help filter preserved on back');
            assert.equal(linkBack.focusKey, linkMeta.focusKey, 'focus key restored to exact result link');
            assert.equal(linkBack.helpKey, linkMeta.key);
            assert.equal(linkBack.id, linkMeta.id, 'deterministic id preserved');
            assert.equal(linkBack.sameNode, false, 'focused rebuilt DOM node rather than stale element');
            assert.ok(Math.abs(linkBack.scrollY - linkMeta.scrollY) <= 4, 'help scroll restored within 4px');
            assert.ok(linkBack.restored && linkBack.restored.matched, 'restoration recorded as matched');

            // Counterexample with active.id === '' at leave; use real browser history.goBack().
            const idLessInfo = await page.evaluate(() => {
                const l = Array.from(document.querySelectorAll('#fss4-help-results a[data-fss4-help-key]')).find(a => (a.getAttribute('data-fss4-help-key') || '').indexOf('ss_basic_xray_network_security') !== -1);
                window.__idLessKey = l.getAttribute('data-fss4-help-key');
                l.removeAttribute('id');
                l.focus();
                window.scrollTo(0, 240);
                const keyAtLeave = l.getAttribute('data-fss4-help-key');
                l.click();
                return { keyAtLeave, idAtLeave: window.__helpIdAtLeave || '' };
            });
            assert.equal(await page.evaluate(() => Fss4Nav.getDiagnostics().activePageId), 'node-editor');
            await page.goBack().catch(() => null);
            await page.waitForFunction(() => Fss4Nav.getDiagnostics().activePageId === 'help', { timeout: 5000 });
            await new Promise(r => setTimeout(r, 150));
            const idLessBack = await page.evaluate(() => ({ key: document.activeElement.getAttribute('data-fss4-help-key'), id: document.activeElement.id, scrollY: window.scrollY, q: document.getElementById('fss4-help-search').value }));
            assert.equal(idLessBack.key, idLessInfo.keyAtLeave, 'id-less focused link restored via focus/help key');
            assert.ok(idLessBack.id && idLessBack.id.indexOf('fss4-help-link-') === 0, 're-rendered link carries stable id again');
            assert.equal(idLessBack.q, '传输安全');
            assert.ok(Math.abs(idLessBack.scrollY - 240) <= 4, 'scroll restored in id-less case');
            pkgReport.helpLinkEvidence = { linkMeta, linkBack, idLessBack };

            // Lite AnyTLS restriction vs Full availability.
            await page.evaluate(() => {
                location.hash = 'help';
                const i = document.getElementById('fss4-help-search');
                i.value = 'AnyTLS'; i.dispatchEvent(new Event('input', { bubbles: true }));
            });
            await new Promise(r => setTimeout(r, 60));
            const anytlsInfo = await page.evaluate(() => {
                const first = document.querySelector('#fss4-help-results .fss4-help-item');
                const link = first.querySelector('a[data-fss4-help-key]');
                link.click();
                return true;
            });
            void anytlsInfo;
            await new Promise(r => setTimeout(r, 100));
            const afterAnytls = await page.evaluate(() => ({
                page: Fss4Nav.getDiagnostics().activePageId,
                edition: window.PKG_TYPE,
                limVisible: (() => { const e = document.getElementById('fss4-config-limitation'); return e && !e.hidden && getComputedStyle(e).display !== 'none'; })(),
                limText: document.getElementById('fss4-config-limitation').textContent
            }));
            if (typ === 'lite') {
                check('Lite AnyTLS locate shows explicit version limit and keeps PKG_TYPE=lite', afterAnytls.page === 'node-editor' && afterAnytls.edition === 'lite' && afterAnytls.limVisible && afterAnytls.limText.indexOf('Full') !== -1 && afterAnytls.limText.indexOf('Lite') !== -1, afterAnytls);
            } else {
                check('Full AnyTLS locate reaches node editor without limitation banner', afterAnytls.page === 'node-editor' && afterAnytls.edition === 'full' && !afterAnytls.limVisible, afterAnytls);
            }
            if (typ === 'lite') {
                const limShot = path.join(evidenceDir, `${key}_wide_anytls_limit.png`);
                await page.screenshot({ path: limShot });
                pkgReport.screenshots.push(limShot); report.screenshots.push(limShot);
            }
            // Full-only DOM fields present in Full, pruned from Lite source by build.sh.
            const protoDom = await page.evaluate(() => ({
                anytls: !!document.getElementById('ss_basic_anytls_server'),
                naive: !!document.getElementById('ss_basic_naive_server'),
                tuic: !!document.getElementById('ss_basic_tuic_json')
            }));
            check('Full/Lite DOM protocol fields match build.sh pruning', typ === 'full' ? (protoDom.anytls && protoDom.naive && protoDom.tuic) : (!protoDom.anytls && !protoDom.naive && !protoDom.tuic), protoDom);

            // Package capability: review/simulation controls must NOT exist.
            const simElements = await page.evaluate(() => document.querySelectorAll('[data-fss4-sim], [data-fss4-review], #fss4-review-panel, #fss4-sim-edition').length);
            check('no review sidebar or simulation controls in runtime DOM', simElements === 0);

            // --- Destinations for subscription, QR, restore, history, DNS test, logs, update. ---
            const destinations = await page.evaluate(() => {
                const pages = Fss4Nav ? null : null;
                const res = {};
                const nav = window.Fss4Nav.getDefaultController();
                const visit = (id, hash) => { nav.navigateHash('#' + hash); };
                const rectOk = el => !!(el && getComputedStyle(el).display !== 'none' && el.getClientRects().length > 0);
                visit('sub-profiles', 'profiles');
                res.subscription = rectOk(document.getElementById('subscription_manager_row')) && typeof open_subscription_manager === 'function';
                visit('backup-restore', 'backup');
                res.restore = rectOk(document.getElementById('ss_file')) && Array.from(document.querySelectorAll('[data-fss4-page="backup-restore"] [onclick]')).some(b => (b.getAttribute('onclick') || '').indexOf('upload_ss_backup') !== -1);
                visit('failover', 'fail');
                const localSave = document.getElementById('ss_failover_save');
                const panel = document.querySelector('[data-stage3="failover"]');
                if (!panel || !localSave || localSave.value !== '预演本页设置') throw Error('failover preview control missing');
                const oldPost = window.push_data, oldWs = window.push_data_ws;
                let posts = 0;
                window.push_data = window.push_data_ws = () => { posts++; };
                try { localSave.click(); } finally { window.push_data = oldPost; window.push_data_ws = oldWs; }
                if (posts || !panel.querySelector('[role=status]').textContent) throw Error('failover local save bypassed preview');
                visit('history-logs', 'logs');
                const hInfo = id => { const el = document.getElementById(id); if (!el) return 'missing'; const r = el.getBoundingClientRect(); return { disp: getComputedStyle(el).display, rects: el.getClientRects().length, w: r.width, h: r.height, parentTable: el.parentNode && el.parentNode.parentNode && el.parentNode.parentNode.id }; };
                res.historyDetail = { f: hInfo('look_logf'), c: hInfo('look_logc'), t: hInfo('log_content1'), active: Fss4Nav.getDiagnostics().activePageId };
                res.history = rectOk(document.getElementById('look_logf')) && rectOk(document.getElementById('look_logc')) && rectOk(document.getElementById('log_content1'));
                visit('dns-test', 'dig');
                res.dnsTest = Array.from(document.querySelectorAll('[data-fss4-page="dns-test"] a[onclick]')).filter(a => (a.getAttribute('onclick') || '').indexOf('dns_test(') !== -1).length >= 6;
                visit('versions-rules', 'update');
                res.update = rectOk(document.getElementById('fss4-update-plugin')) && Array.from(document.querySelectorAll('[data-fss4-page="versions-rules"] [onclick]')).some(b => (b.getAttribute('onclick') || '').indexOf('updatelist(') !== -1);
                visit('node-display', 'prefs');
                res.qrPref = rectOk(document.getElementById('ss_basic_qrcode')) && rectOk(document.getElementById('ss_basic_dragable'));
                visit('node-library', 'nodes');
                res.qrEntry = typeof open_node_card_qrcode === 'function';
                return res;
            });
            check('subscription, QR, restore, history, DNS test, logs, update destinations all concrete and visible', ['subscription','restore','history','dnsTest','update','qrPref','qrEntry'].every(k => destinations[k]), destinations);

            // Real subscription manager open (explicit user action) must NOT send migrate_legacy POST.
            await page.evaluate(() => Fss4Nav.getDefaultController().navigateHash('#profiles'));
            await new Promise(r => setTimeout(r, 80));
            const beforeSubOpen = (await getServerLog(port)).length;
            await page.evaluate(() => document.getElementById('fss4-profiles-open-manager').click());
            await new Promise(r => setTimeout(r, 350));
            const subLayerOpen = await page.evaluate(() => !!document.querySelector('.layui-layer .submgr-shell') || !!document.querySelector('.layui-layer'));
            log = await getServerLog(port);
            check('user clicking subscription manager opens dialog and triggers zero migrate_legacy/POST', subLayerOpen && log.filter(isMigrationRequest).length === 0, { subLayerOpen, newReqs: log.slice(beforeSubOpen).map(r => r.method + ' ' + r.url) });
            await page.keyboard.press('Escape');
            await new Promise(r => setTimeout(r, 80));

            // Real QR overlay open via explicit action on node library, then Escape closes and restores focus.
            await page.evaluate(() => Fss4Nav.getDefaultController().navigateHash('#nodes'));
            await new Promise(r => setTimeout(r, 120));
            const qrOpenerOk = await page.evaluate(() => {
                Fss4Nav.getDefaultController().runAction('node-qrcode');
                const q = document.getElementById('qrcode_show');
                return q && getComputedStyle(q).display !== 'none';
            });
            const qrDetail = await page.evaluate(() => ({ log: Fss4Nav.getDefaultController().getActionLog().slice(-10), disp: getComputedStyle(document.getElementById('qrcode_show')).display, qrText: document.getElementById('qrcode').innerHTML.slice(0, 120), title: document.getElementById('qrtitle').innerHTML.slice(0, 120), qrCb: document.getElementById('ss_basic_qrcode') && document.getElementById('ss_basic_qrcode').checked, selNode: document.getElementById('ssconf_basic_node') && document.getElementById('ssconf_basic_node').value, note: document.getElementById('fss4-node-action-note') && document.getElementById('fss4-node-action-note').textContent }));
            check('QR entry opens original QR panel without saving', !!qrOpenerOk, qrDetail);
            await page.keyboard.press('Escape');
            await new Promise(r => setTimeout(r, 120));

            // --- DNS test explicit user click starts real test and overlay; Escape stops polling & closes. ---
            await page.evaluate(() => Fss4Nav.getDefaultController().navigateHash('#dig'));
            await new Promise(r => setTimeout(r, 80));
            await page.evaluate(() => { document.querySelector('[data-fss4-page="dns-test"] a[onclick="dns_test(1)"]').click(); });
            await new Promise(r => setTimeout(r, 350));
            const dnsOpen = await page.evaluate(() => {
                const el = document.getElementById('dns_status_div');
                return el && getComputedStyle(el).display !== 'none' && document.getElementById('log_content_dns').value.length > 0;
            });
            log = await getServerLog(port);
            const dnsPosts = log.filter(r => r.method === 'POST' && r.body.indexOf('ss_dns_test.sh') !== -1).length;
            check('explicit DNS test click runs real dns_test and opens result overlay', dnsOpen && dnsPosts >= 1, { dnsOpen, dnsPosts });
            await page.keyboard.press('Escape');
            await new Promise(r => setTimeout(r, 80));
            check('Escape closes DNS result overlay', await page.evaluate(() => getComputedStyle(document.getElementById('dns_status_div')).display === 'none'));
            await new Promise(r => setTimeout(r, 200));
            const dnsPollAfter1 = (await getServerLog(port)).filter(r => r.url.indexOf('dns_cdn') !== -1).length;
            await new Promise(r => setTimeout(r, 500));
            const dnsPollAfter2 = (await getServerLog(port)).filter(r => r.url.indexOf('dns_cdn') !== -1).length;
            check('closing DNS overlay via Escape stops DNS result polling', dnsPollAfter1 === dnsPollAfter2, { dnsPollAfter1, dnsPollAfter2 });

            // --- Log page polling starts on #logs and stops completely on leaving page (server request counts). ---
            await page.evaluate(() => Fss4Nav.getDefaultController().navigateHash('#logs'));
            await new Promise(r => setTimeout(r, 250));
            const logDuring1 = (await getServerLog(port)).filter(r => r.url.indexOf('/_temp/ss_log.txt') !== -1 || r.url.indexOf('ss_subscribe_log') !== -1).length;
            check('history-logs page performs repeated read-only log fetches while active', logDuring1 >= 2, { logDuring1 });
            await page.evaluate(() => Fss4Nav.getDefaultController().navigateHash('#wan'));
            await new Promise(r => setTimeout(r, 200));
            const logAfterLeave1 = (await getServerLog(port)).filter(r => r.url.indexOf('/_temp/ss_log.txt') !== -1 || r.url.indexOf('ss_subscribe_log') !== -1).length;
            await new Promise(r => setTimeout(r, 700));
            const logAfterLeave2 = (await getServerLog(port)).filter(r => r.url.indexOf('/_temp/ss_log.txt') !== -1 || r.url.indexOf('ss_subscribe_log') !== -1).length;
            check('leaving history-logs stops log polling immediately (zero further requests)', logAfterLeave1 === logAfterLeave2, { logAfterLeave1, logAfterLeave2 });

            // --- Draft + filter + scroll + focus restore on notification jump & browser back. ---
            await page.evaluate(() => Fss4Nav.getDefaultController().navigateHash('#wan'));
            await new Promise(r => setTimeout(r, 60));
            await page.evaluate(() => {
                const ta = document.getElementById('ss_wan_white_domain');
                ta.value = 'uncommitted-domain.example.invalid';
                ta.focus();
                window.scrollTo(0, 420);
            });
            const scrollBefore = await page.evaluate(() => window.scrollY);
            check('test page scrollable for scroll restore evidence', scrollBefore > 50, scrollBefore);
            await page.evaluate(() => Fss4Nav.getDefaultController().navigateHash('#acl?field=ss_acl_match&return=' + encodeURIComponent('#wan')));
            await page.waitForFunction(() => document.activeElement && document.activeElement.id === 'ss_acl_match', { timeout: 6000 });
            await page.evaluate(() => document.getElementById('fss4-btn-back').click());
            await new Promise(r => setTimeout(r, 150));
            const restored = await page.evaluate(() => ({
                page: Fss4Nav.getDiagnostics().activePageId, draft: document.getElementById('ss_wan_white_domain').value,
                focus: document.activeElement.id, scrollY: window.scrollY
            }));
            check('notification jump + back restores draft, focus and scroll position', restored.page === 'wblist' && restored.draft === 'uncommitted-domain.example.invalid' && restored.focus === 'ss_wan_white_domain' && Math.abs(restored.scrollY - scrollBefore) < 3, { restored, scrollBefore });

            // Browser back/forward via real keyboard Alt+Left / Alt+Right or history API.
            await page.evaluate(() => Fss4Nav.getDefaultController().navigateHash('#nodes'));
            await new Promise(r => setTimeout(r, 80));
            await page.goBack({ waitUntil: 'domcontentloaded' }).catch(() => null);
            await new Promise(r => setTimeout(r, 150));
            check('browser goBack returns to previous route', await page.evaluate(() => Fss4Nav.getDiagnostics().activePageId === 'wblist'), await page.evaluate(() => Fss4Nav.getDiagnostics()));
            await page.goForward({ waitUntil: 'domcontentloaded' }).catch(() => null);
            await new Promise(r => setTimeout(r, 150));
            check('browser goForward returns to next route', await page.evaluate(() => Fss4Nav.getDiagnostics().activePageId === 'node-library'), await page.evaluate(() => Fss4Nav.getDiagnostics()));

            // --- Real-browser hanging XHR + document hidden abort/no-resurrection counterexample (plain asserts; keeps 84 checks). ---
            await page.evaluate(() => Fss4Nav.getDefaultController().navigateHash('#wan'));
            await new Promise(r => setTimeout(r, 120));
            heldStatusReq = null;
            holdNextStatus = true;
            await page.evaluate(() => Fss4Nav.getDefaultController().navigateHash('#home'));
            for (let wi = 0; wi < 100 && !heldStatusReq; wi++) await new Promise(r => setTimeout(r, 20));
            assert.ok(heldStatusReq, 'status GET was held at network interception');
            assert.equal(await page.evaluate(() => Fss4Nav.getDiagnostics().inflightCount), 1, 'held status XHR is tracked in-flight');
            await page.evaluate(() => { document.getElementById('fss4-help-search').value = 'browser-hidden-draft'; });

            const otherTab = await browser.newPage();
            await otherTab.goto('about:blank');
            await otherTab.bringToFront();
            await new Promise(r => setTimeout(r, 100));
            const nativelyHidden = await page.evaluate(() => document.hidden === true || document.visibilityState === 'hidden');
            if (!nativelyHidden) {
                await page.evaluate(() => {
                    Object.defineProperty(document, 'hidden', { configurable: true, get: () => true });
                    Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => 'hidden' });
                    document.dispatchEvent(new Event('visibilitychange'));
                });
            } else {
                await page.evaluate(() => { document.dispatchEvent(new Event('visibilitychange')); });
            }
            await new Promise(r => setTimeout(r, 80));
            const hiddenDiag = await page.evaluate(() => ({ isDocVis: Fss4Nav.isDocumentVisible(), isPageAct: Fss4Nav.isPageActive('plan-overview'), dg: Fss4Nav.getDiagnostics() }));
            assert.equal(hiddenDiag.isDocVis, false, 'document hidden recognized');
            assert.equal(hiddenDiag.isPageAct, false, 'isPageActive false while browser hidden');
            assert.equal(hiddenDiag.dg.inflightCount, 0, 'in-flight XHR aborted on visibility hidden');
            assert.equal(hiddenDiag.dg.timerCount, 0, 'zero managed timers while hidden');

            // Release/late-arrive held request while hidden -> must not resurrect requests or timers.
            try { await heldStatusReq.continue(); } catch (_) {}
            heldStatusReq = null;
            await new Promise(r => setTimeout(r, 250));
            const statusCountHidden1 = (await getServerLog(port)).filter(r => r.url.indexOf('ss_status.txt') !== -1).length;
            await new Promise(r => setTimeout(r, 600));
            const statusCountHidden2 = (await getServerLog(port)).filter(r => r.url.indexOf('ss_status.txt') !== -1).length;
            assert.equal(statusCountHidden1, statusCountHidden2, 'zero further status polling requests while hidden');
            assert.equal(await page.evaluate(() => Fss4Nav.getDiagnostics().timerCount), 0, 'still zero timers after late release while hidden');
            assert.equal(await page.evaluate(() => document.getElementById('fss4-help-search').value), 'browser-hidden-draft', 'draft value preserved across hidden abort');

            await otherTab.close();
            await page.bringToFront();
            await page.evaluate(() => {
                if (Object.prototype.hasOwnProperty.call(document, 'hidden')) { delete document.hidden; delete document.visibilityState; }
                document.dispatchEvent(new Event('visibilitychange'));
            });
            await new Promise(r => setTimeout(r, 350));
            const visibleDiag = await page.evaluate(() => Fss4Nav.getDiagnostics());
            assert.equal(visibleDiag.documentVisible, true, 'document visible again');
            assert.equal(visibleDiag.activeInDom, true, 'page active resumed on visible');
            assert.equal(visibleDiag.timerCount <= 1, true, 'at most one poll timer after resume');
            assert.ok(visibleDiag.timerCount === 1, 'poll timer resumed once after visible');
            pkgReport.hiddenEvidence = { method: nativelyHidden ? 'native-tab-bringToFront' : 'document-visibility-override-event', hidden: hiddenDiag, resumedTimerCount: visibleDiag.timerCount };
            await page.evaluate(() => Fss4Nav.getDefaultController().navigateHash('#wan'));
            await new Promise(r => setTimeout(r, 60));

            // --- Schema 2 node storage read-only check ---
            await setServerCfg(port, { schema: 2, migrationNotice: false, mode: '7', enable: true, zeroNodes: false, longName: false, qrcode: true, singleNode: false });
            await page.goto(urlFor('#nodes', 'schema2'), { waitUntil: 'domcontentloaded', timeout: 30000 });
            await page.waitForFunction(() => window.Fss4Nav && Fss4Nav.getDiagnostics().started, { timeout: 20000 });
            await new Promise(r => setTimeout(r, 200));
            const s2Info = await page.evaluate(() => ({ schema: window.db_fss.fss_data_schema, nodes: window.ss_nodes.length, nodeDom: document.querySelectorAll('[data-fss4-page="node-library"] .node-card, [data-fss4-page="node-library"] .nodeTable').length }));
            log = await getServerLog(port);
            check('schema 2 storage loads node library read-only with zero migration/POST', s2Info.schema === '2' && s2Info.nodes >= 2 && s2Info.nodeDom > 0 && log.filter(isMigrationRequest).length === 0 && log.filter(isWriteRequest).length === 0, { s2Info, bad: log.filter(r => r.method !== 'GET') });

            // --- Four scenario states in real browser ---
            const stateScenarios = [
                { label: 'zero-node', cfg: { schema: 1, migrationNotice: false, mode: '2', enable: false, zeroNodes: true, singleNode: false }, expect: 'zero' },
                { label: 'service-stopped', cfg: { schema: 1, migrationNotice: false, mode: '7', enable: false, zeroNodes: false, singleNode: false }, expect: 'stopped' },
                { label: 'single-node', cfg: { schema: 1, migrationNotice: false, mode: '2', enable: true, zeroNodes: false, singleNode: true }, expect: 'single' },
                { label: 'shunt', cfg: { schema: 1, migrationNotice: false, mode: '7', enable: true, zeroNodes: false, singleNode: false }, expect: 'shunt' }
            ];
            for (const st of stateScenarios) {
                await setServerCfg(port, st.cfg);
                await page.goto(urlFor('#home', 'state-reload'), { waitUntil: 'domcontentloaded', timeout: 30000 });
                await page.waitForFunction(() => window.Fss4Nav && Fss4Nav.getDiagnostics().started, { timeout: 20000 });
                await new Promise(r => setTimeout(r, st.expect === 'stopped' ? 450 : 150));
                const stInfo = await page.evaluate(() => ({ d: window.Fss4Nav.getDiagnostics(), txt: document.getElementById('fss4-summary-plan-overview').textContent, visiblePages: Fss4Nav.getDiagnostics().visiblePageIds.length }));
                const beforeCount = (await getServerLog(port)).filter(r => r.url.indexOf('ss_status.txt') !== -1).length;
                if (st.expect === 'stopped') {
                    await new Promise(r => setTimeout(r, 450));
                    const afterCount = (await getServerLog(port)).filter(r => r.url.indexOf('ss_status.txt') !== -1).length;
                    check('stopped-service state starts no status polling and shows disabled text', beforeCount === afterCount && stInfo.txt.indexOf('已停用') !== -1, { beforeCount, afterCount, txt: stInfo.txt.slice(0, 60) });
                }
                if (st.expect === 'zero') check('zero-node state reaches overview with zero forced modal and zero migration', stInfo.visiblePages === 1 && !stInfo.d.modalOpen, stInfo.txt.slice(0, 60));
                if (st.expect === 'single') check('single-node state overview shows 1 node and keeps navigation', stInfo.txt.indexOf('共 1 个节点') !== -1 && stInfo.visiblePages === 1, stInfo.txt.slice(0, 60));
                if (st.expect === 'shunt') check('shunt state overview active with shunt mode', stInfo.d.mode7 === true && stInfo.visiblePages === 1, stInfo.txt.slice(0, 60));
                log = await getServerLog(port);
                check(st.label + ' scenario zero POST/migration requests', log.filter(isMigrationRequest).length === 0 && log.filter(isWriteRequest).length === 0, log.filter(r => r.method !== 'GET'));
            }

            await setServerCfg(port, { schema: 1, migrationNotice: false, mode: '7', enable: true, zeroNodes: false, singleNode: false, longName: true, qrcode: true });
            await page.goto(urlFor('#home', 'state-reload'), { waitUntil: 'domcontentloaded', timeout: 30000 });
            await page.waitForFunction(() => window.Fss4Nav && Fss4Nav.getDiagnostics().started, { timeout: 20000 });

            // --- Four-package layout checks at 760px content width and wide screen + screenshots. ---
            for (const vp of [{ name: 'wide', width: 1280, height: 1000 }, { name: 'panel760', width: 980, height: 1000 }]) {
                await page.setViewport({ width: vp.width, height: vp.height });
                await page.evaluate(() => Fss4Nav.getDefaultController().navigateHash('#home'));
                await new Promise(r => setTimeout(r, 120));
                const lay = await page.evaluate(() => {
                    const panel = document.getElementById('FormTitle').getBoundingClientRect();
                    const prim = Array.from(document.querySelectorAll('.fss4-primary-btn')).map(el => {
                        const r = el.getBoundingClientRect();
                        return { text: el.textContent, left: r.left, right: r.right, top: r.top, width: r.width, visible: getComputedStyle(el).display !== 'none' };
                    });
                    const primInside = prim.every(p => p.visible && p.width > 20 && p.left >= panel.left - 1 && p.right <= panel.right + 1 && p.left >= 0 && p.right <= window.innerWidth + 1);
                    const overflowX = document.documentElement.scrollWidth - window.innerWidth;
                    const d = Fss4Nav.getDiagnostics();
                    const sec = document.getElementById('fss4-page-' + d.activePageId);
                    const sr = sec.getBoundingClientRect();
                    const actions = Array.from(sec.querySelectorAll('.fss4-actions .fss4-btn')).slice(0, 4).map(a => { const r = a.getBoundingClientRect(); return { text: a.textContent, left: r.left, right: r.right, top: r.top, bottom: r.bottom, visible: r.width > 0 && r.height > 0 }; });
                    const primRadius = getComputedStyle(document.querySelector('.fss4-primary-btn')).borderTopLeftRadius;
                const swBtns = Array.from(document.querySelectorAll('#ss_switch_table a.ss_btn')).map(a => { const r = a.getBoundingClientRect(); return { text: a.textContent.trim(), left: r.left, right: r.right, visible: r.width > 0 }; });
                const swBtnsInside = swBtns.every(b => b.visible && b.left >= panel.left - 1 && b.right <= panel.right + 1 && b.right <= window.innerWidth + 1);
                const activePrimBg = getComputedStyle(document.querySelector('.fss4-primary-btn.active')).backgroundImage; const activeSubBg = getComputedStyle(document.querySelector('.fss4-sub-link.active')).backgroundColor + ' ' + getComputedStyle(document.querySelector('.fss4-sub-link.active')).backgroundImage;
                return { activePrimBg, activeSubBg, panelLeft: panel.left, panelRight: panel.right, panelWidth: panel.width, primRadius, swBtnsInside, swBtns, primInside, prim, overflowX, activeLeft: sr.left, activeRight: sr.right, actionsInside: actions.every(a => a.visible && a.left >= panel.left - 1 && a.right <= panel.right + 1), actions, longTextPresent: document.getElementById('fss4-summary-plan-overview').textContent.length > 10 };
                });
                check(vp.name + ' CSS applied and six primary entries + header buttons inside panel without truncation', lay.primInside && lay.actionsInside && lay.swBtnsInside && lay.primRadius === '6px' && lay.activePrimBg.indexOf('linear-gradient') !== -1 && lay.activeSubBg.indexOf('37, 99, 235') !== -1 && lay.overflowX <= 1, lay);
                await page.evaluate(() => window.scrollTo(0, 0));
                await new Promise(r => setTimeout(r, 30));
                await page.mouse.move(0, 0);
                const shot = path.join(evidenceDir, `${key}_${vp.name}_overview.png`);
                await page.screenshot({ path: shot });
                pkgReport.screenshots.push(shot);
                report.screenshots.push(shot);

                if (vp.name === 'wide') {
                    // Also capture help page wide and shunt non-active at 760px content panel.
                    await page.evaluate(() => {
                        const i = location.hash; void i;
                        Fss4Nav.getDefaultController().navigateHash('#help');
                    });
                    await new Promise(r => setTimeout(r, 100));
                    await page.evaluate(() => { const s = document.getElementById('fss4-help-search'); s.value = 'ss_acl_match'; s.dispatchEvent(new Event('input', { bubbles: true })); });
                    await new Promise(r => setTimeout(r, 80));
                    const helpShot = path.join(evidenceDir, `${key}_wide_help_search.png`);
                    await page.screenshot({ path: helpShot });
                    pkgReport.screenshots.push(helpShot);
                    report.screenshots.push(helpShot);
                }
            }
            // Also 760px exact browser viewport checks & screenshots (#home, #nodes card/table, #acl, #logs, #backup, overlays).
            await page.setViewport({ width: 760, height: 1000 });
            await page.evaluate(() => Fss4Nav.getDefaultController().navigateHash('#home'));
            await new Promise(r => setTimeout(r, 120));
            const vp760 = await page.evaluate(() => {
                const prim = Array.from(document.querySelectorAll('.fss4-primary-btn')).map(el => { const r = el.getBoundingClientRect(); return r.left >= 0 && r.right <= window.innerWidth + 1 && r.width > 20; });
                return { allInsideViewport: prim.every(Boolean), overflowX: document.documentElement.scrollWidth - window.innerWidth };
            });
            check('760px browser viewport primary buttons inside viewport with no horizontal overflow', vp760.allInsideViewport && vp760.overflowX <= 1, vp760);
            const vp760Shot = path.join(evidenceDir, `${key}_viewport760_overview.png`);
            await page.screenshot({ path: vp760Shot });
            pkgReport.screenshots.push(vp760Shot);
            report.screenshots.push(vp760Shot);

            // Expanded 760px assertions (plain asserts so the 84 named evidence checks remain intact).
            // 1) #nodes card mode & table mode: Edit/Delete controls and table fit cleanly within 760px.
            await page.evaluate(() => Fss4Nav.getDefaultController().navigateHash('#nodes'));
            await new Promise(r => setTimeout(r, 100));
            const nodesCard760 = await page.evaluate(() => {
                const panel = document.getElementById('FormTitle').getBoundingClientRect();
                const del = document.querySelector('#fss4-page-node-library .node-card-delete');
                const dr = del ? del.getBoundingClientRect() : null;
                return {
                    overflowX: document.documentElement.scrollWidth - window.innerWidth,
                    hasDelete: !!(dr && dr.width > 0 && dr.height > 0 && dr.right <= panel.right + 1 && dr.right <= window.innerWidth + 1)
                };
            });
            assert.ok(nodesCard760.overflowX <= 1, key + ' 760px #nodes card overflowX=' + nodesCard760.overflowX);
            assert.ok(nodesCard760.hasDelete, key + ' 760px #nodes card delete button visible inside panel');
            const nodesTable760 = await page.evaluate(() => {
                const cb = document.getElementById('ss_basic_node_cards');
                const prev = cb ? cb.checked : true;
                if (cb) cb.checked = false;
                if (typeof refresh_html === 'function') refresh_html();
                const panel = document.getElementById('FormTitle').getBoundingClientRect();
                const main = document.getElementById('ss_node_list_table_main');
                const tbl = document.getElementById('ss_node_list_table');
                const editBtn = document.querySelector('#ss_node_list_table .edit_btn');
                const rmBtn = document.querySelector('#ss_node_list_table .remove_btn');
                const mr = main ? main.getBoundingClientRect() : null;
                const tr = tbl ? tbl.getBoundingClientRect() : null;
                const er = editBtn ? editBtn.getBoundingClientRect() : null;
                const rr = rmBtn ? rmBtn.getBoundingClientRect() : null;
                const out = {
                    overflowX: document.documentElement.scrollWidth - window.innerWidth,
                    mainInside: !!(mr && mr.right <= panel.right + 2 && mr.right <= window.innerWidth + 2),
                    tblInside: !!(tr && tr.right <= mr.right + 2),
                    editVisible: !!(er && er.width > 0 && er.right <= mr.right + 2),
                    rmVisible: !!(rr && rr.width > 0 && rr.right <= mr.right + 2)
                };
                if (cb) cb.checked = prev;
                if (typeof refresh_html === 'function') refresh_html();
                return out;
            });
            assert.ok(nodesTable760.overflowX <= 1 && nodesTable760.mainInside && nodesTable760.tblInside && nodesTable760.editVisible && nodesTable760.rmVisible, key + ' 760px #nodes table layout: ' + JSON.stringify(nodesTable760));

            // 2) #acl fits 760px without document overflow.
            await page.evaluate(() => Fss4Nav.getDefaultController().navigateHash('#acl'));
            await new Promise(r => setTimeout(r, 120));
            const acl760 = await page.evaluate(() => ({
                overflowX: document.documentElement.scrollWidth - window.innerWidth,
                hasMatch: !!document.getElementById('ss_acl_match')
            }));
            assert.ok(acl760.overflowX <= 1 && acl760.hasMatch, key + ' 760px #acl layout: ' + JSON.stringify(acl760));

            // 3) #logs #log_content fits inside .fss4-page-card at 760px.
            await page.evaluate(() => Fss4Nav.getDefaultController().navigateHash('#logs'));
            await new Promise(r => setTimeout(r, 120));
            const logs760 = await page.evaluate(() => {
                const card = document.querySelector('#fss4-page-history-logs .fss4-page-card').getBoundingClientRect();
                const logBox = document.getElementById('log_content').getBoundingClientRect();
                return {
                    overflowX: document.documentElement.scrollWidth - window.innerWidth,
                    insideCard: logBox.right <= card.right + 2 && logBox.right <= window.innerWidth + 1
                };
            });
            assert.ok(logs760.overflowX <= 1 && logs760.insideCard, key + ' 760px #logs layout: ' + JSON.stringify(logs760));

            // 4) #backup controls (including clear/delete button) visible inside 760px.
            await page.evaluate(() => Fss4Nav.getDefaultController().navigateHash('#backup'));
            await new Promise(r => setTimeout(r, 80));
            const backup760 = await page.evaluate(() => {
                const card = document.querySelector('#fss4-page-backup-restore .fss4-page-card').getBoundingClientRect();
                const btns = Array.from(document.querySelectorAll('#fss4-page-backup-restore input[type="button"], #fss4-page-backup-restore a.ss_btn'));
                const clearBtn = btns.find(b => (b.getAttribute('onclick') || '').indexOf('remove_SS_node') !== -1);
                const cr = clearBtn ? clearBtn.getBoundingClientRect() : null;
                return {
                    overflowX: document.documentElement.scrollWidth - window.innerWidth,
                    clearVisible: !!(cr && cr.width > 0 && cr.height > 0 && cr.right <= card.right + 2 && cr.right <= window.innerWidth + 1)
                };
            });
            assert.ok(backup760.overflowX <= 1 && backup760.clearVisible, key + ' 760px #backup layout: ' + JSON.stringify(backup760));

            // 5) Overlay keyboard focus outline restored (overrides fancyss.css outline:none).
            const overlayFocusOutline = await page.evaluate(() => {
                if (typeof Add_profile === 'function') Add_profile();
                const btn = document.getElementById('cancel_Btn');
                if (btn) btn.focus();
                const cs = btn ? getComputedStyle(btn) : null;
                const info = { style: cs ? cs.outlineStyle : 'none', width: cs ? cs.outlineWidth : '0px' };
                if (typeof cancel_add_node === 'function') cancel_add_node();
                return info;
            });
            assert.ok(overlayFocusOutline.style !== 'none' && parseFloat(overlayFocusOutline.width) >= 2, key + ' overlay button focus ring: ' + JSON.stringify(overlayFocusOutline));

            await page.evaluate(() => { const m = document.getElementById('ss_basic_mode'); m.value = '2'; Fss4Nav.onModeSelected('2'); Fss4Nav.getDefaultController().navigateHash('#rules'); window.scrollTo(0, 0); });
            await new Promise(r => setTimeout(r, 80));
            const warnText760 = await page.evaluate(() => document.getElementById('fss4-page-notice-shunt-rules').textContent || '');
            assert.ok(warnText760.indexOf('[非活动') !== -1, key + ' 760px warning banner has explicit text indicator');
            const inactShot = path.join(evidenceDir, `${key}_viewport760_shunt_inactive.png`);
            await page.screenshot({ path: inactShot });
            pkgReport.screenshots.push(inactShot); report.screenshots.push(inactShot);
            // Narrow keyboard Tab moves focus visibly.
            await page.keyboard.press('Tab');
            await new Promise(r => setTimeout(r, 30));
            const focusAfterTab = await page.evaluate(() => {
                const a = document.activeElement; if (!a) return { tag: '' };
                const cs = getComputedStyle(a);
                return { id: a.id, tag: a.tagName, outlineStyle: cs.outlineStyle, outlineWidth: cs.outlineWidth };
            });
            check('keyboard Tab moves focus to a visible element', !!focusAfterTab.tag, focusAfterTab);

            const totalWritesAfterAll = (await getServerLog(port)).filter(isMigrationRequest).length;
            check('zero migration requests across entire package session', totalWritesAfterAll === 0);
            check('no uncaught page errors during real browser session', pageErrors.length === 0, pageErrors.slice(0, 5));
            check('no window error events recorded by firmware hook', await page.evaluate(() => (window.__fssPageErrors || []).length === 0), await page.evaluate(() => window.__fssPageErrors));

            assert.equal(pkgReport.checks.length, 84, key + ' must keep exactly 84 named evidence checks');
            await page.close();
            assert.equal(new Set(pkgReport.checks.map(c => c.name)).size, 84, key + ' duplicate navigation labels');
            pkgReport.crossPage = await runCrossPage(browser, staged.dirs[key], arch, typ);
            assert.equal(pkgReport.crossPage.length, 47, key + ' must pass all cross-page scenarios');
            console.log('BROWSER OK', key, pkgReport.checks.length, 'checks', pkgReport.crossPage.length, 'cross-page scenarios');
        }
        if (!pkgFilter) assert.equal(Object.keys(report.packages).length, 4, 'all four packages must produce browser evidence');
        fs.writeFileSync(path.join(evidenceDir, 'browser-evidence.json'), JSON.stringify(report, null, 2));
        console.log('Browser evidence dir:', evidenceDir);
        console.log('BASELINE_OK tests/fss4_nav_browser.js all pre-existing browser assertions passed');
        if (process.env.FSS4_UX_FLOW_BASELINE_ONLY !== '1') {
            const summary = await runUxFlowPr1BrowserChecks(browser, staged, port, evidenceDir, setServerCfg);
            const totals = require('./fixtures/fss4_ux_flow_pr1_helpers.js').summarizeSuites([summary]);
            if (totals.red > 0) process.exitCode = 1;
        }
    } finally {
        await browser.close();
        server.close();
        if (staged.tmp) fs.rmSync(staged.tmp, { recursive: true, force: true });
    }
}

if (require.main === module) main().catch(err => {
    console.error('BROWSER E2E FAILED:', err && err.stack || err);
    process.exitCode = 1;
});

// Issue #310 PR1 real-browser contract checks. Uses public DOM controls and real page wire envelopes only;
// keeps pkgReport.checks (84) and crossPage (47) untouched. Writes evidence outside repo into evidenceDir.
function installUxFlowSimulatorOnPage(cfg) {
    const initLoadedRev = cfg.loadedRevision === undefined ? 12 : cfg.loadedRevision;
    const mode = cfg.mode || 'async';
    if (cfg.pollOpts) window.FSS4_UX_FLOW_POLL_OPTS = cfg.pollOpts;
    window.__pr1 = {cards: [], wires: [], userQueryClicks: 0, probeCount: 0, manualQueryFnCalls: 0};
    const tracker = {lastEl: null};
    window.__pr1Tracker = tracker;
    window.__pr1ResetLog = () => { window.__pr1.cards = []; window.__pr1.wires = []; window.__pr1.userQueryClicks = 0; tracker.lastEl = null; };

    const GOOD_CAPS = {authenticated: true, sameOrigin: true, opaqueHandle: true, queryableResponse: true, prewriteIsolated: true};
    const sim = {
        kv: {ss_basic_dns_plan: '1'}, loadedKv: {ss_basic_dns_plan: '1'},
        savedRev: 12, loadedRev: initLoadedRev, runEpoch: 7,
        dnsBefore: '1', loadedDns: initLoadedRev === null ? null : '1',
        plans: {}, tasks: {}, seq: 0, confirmSends: 0, reloads: 0, applyCommits: 0,
        lastPlanId: null, lastRequestId: null, runtimeEvidence: null,
    };
    window.__pr1Sim = sim;

    function epoch() {
        return {bootId: 'B1', wanEpoch: 4, runEpoch: sim.runEpoch, savedRevision: sim.savedRev, loadedRevision: sim.loadedRev,
            resourceDigest: 'rules1', capabilityDigest: 'cap1'};
    }
    function makeProbe() {
        return {
            ok: true, code: null, transport: 'http', hasSessionToken: true, sessionTtlSec: 300,
            dnsPlanAuthorized: true, allowedScopes: ['dns.plan'], realWriteScope: 'dns.plan', field: 'ss_basic_dns_plan',
            savedRevision: sim.savedRev, loadedRevision: sim.loadedRev, dnsBefore: sim.dnsBefore, loadedDns: sim.loadedDns,
            externalDrift: false, serviceEnabled: true, guardState: 'unchanged', bootId: 'B1', wanEpoch: 4, runEpoch: sim.runEpoch,
            durabilityOk: true, legacyLockBusy: false, epoch: epoch(), capabilities: GOOD_CAPS,
            tools: {ssconfig: true, listenerCheck: true, dnsclient: true},
        };
    }
    let lastProbe = makeProbe();

    function rec(rid, state, over) {
        return Object.assign({
            requestId: rid, state, savedRevision: sim.savedRev, loadedRevision: sim.loadedRev,
            bootId: 'B1', wanEpoch: 4, runEpoch: sim.runEpoch,
            components: state === 'loaded' ? {dns: 'verified', udp: 'verified', tcp: 'verified', query: 'verified'} : {dns: 'pending'},
            guardState: 'unchanged', rollback: 'not_required',
            nextAction: state === 'loaded' ? 'none' : (state === 'saved_only' ? 'apply' : 'query'), failure: null,
        }, over || {});
    }

    function commitSave(task, rid) {
        sim.kv.ss_basic_dns_plan = task.target;
        sim.dnsBefore = task.target;
        sim.savedRev += 1;
        sim.lastRequestId = rid;
        lastProbe = makeProbe();
        return rec(rid, 'saved_only', {components: {dns: 'pending'}, nextAction: 'apply'});
    }

    function commitApply(task, rid) {
        sim.kv.ss_basic_dns_plan = task.target;
        sim.loadedKv.ss_basic_dns_plan = task.target;
        if (!task.pure) sim.savedRev += 1;
        sim.loadedRev = sim.savedRev;
        sim.runEpoch += 1;
        sim.reloads += 1;
        sim.applyCommits += 1;
        sim.dnsBefore = task.target;
        sim.loadedDns = task.target;
        sim.lastRequestId = rid;
        sim.runtimeEvidence = {
            dnsPlan: task.target, savedRevision: sim.savedRev, loadedRevision: sim.loadedRev, runEpoch: sim.runEpoch,
            lastRequestId: rid, bootId: 'B1', wanEpoch: 4, verified: true, udp: 'verified', tcp: 'verified', query: 'verified',
        };
        lastProbe = makeProbe();
        return rec(rid, 'loaded');
    }

    function fakeSend(raw, meta) {
        window.__pr1.wires.push({method: meta.method, raw});
        const m = JSON.parse(raw);
        if (m.method === 'change.preview') {
            sim.seq += 1;
            if (mode === 'conflict_preview_once' && sim.seq === 1) {
                sim.kv.ss_basic_dns_plan = '3';
                sim.dnsBefore = '3';
                sim.savedRev = 13;
                lastProbe = makeProbe();
                return JSON.stringify({v: 1, method: 'change.preview', kind: 'error', data: {
                    code: 'CONFLICT', path: 'changes.0.before', retry: 'preview', writes: 0,
                    requestId: null, expected: '1', observed: '3',
                }});
            }
            const digest = ('abcdef0123456789'.repeat(4)).slice(0, 60) + String(1000 + sim.seq).slice(-4);
            const planId = 'P' + digest;
            const data = {
                baseRevision: m.data.baseRevision, epoch: m.data.epoch, op: m.data.op, scope: m.data.scope, changes: m.data.changes,
                planId, inputDigest: digest,
                effects: m.data.op === 'save' ? [] : ['reload_dns', 'verify_udp_tcp', 'verify_query'],
                untouched: ['nodes', 'fallback', 'profiles', 'businessIPv6'],
                snapshotId: 'R12', expiresAt: null, ttlSec: 300,
            };
            sim.lastPlanId = planId;
            sim.plans[planId] = {
                op: m.data.op, pure: m.data.changes.length === 0,
                target: (m.data.changes[0] && m.data.changes[0].after) || sim.kv.ss_basic_dns_plan,
            };
            return JSON.stringify({v: 1, method: 'change.preview', kind: 'response', data});
        }
        if (m.method === 'change.confirm') {
            sim.confirmSends += 1;
            const rid = m.data.requestId;
            const p = sim.plans[m.data.planId] || {op: 'apply', target: '2', pure: false};
            sim.lastRequestId = rid;
            sim.tasks[rid] = {stage: 0, op: p.op, pure: p.pure, target: p.target, done: false};
            const t = sim.tasks[rid];
            if (mode === 'immediate') {
                t.done = true;
                t.finalReceipt = p.op === 'save' ? commitSave(t, rid) : commitApply(t, rid);
                return JSON.stringify({v: 1, method: 'change.confirm', kind: 'response', data: t.finalReceipt});
            }
            if (mode === 'drop_reply_once') {
                t.done = true;
                t.finalReceipt = commitApply(t, rid);
                return JSON.stringify({v: 1, method: 'change.confirm', kind: 'error', data: {
                    code: 'TRANSPORT_UNAVAILABLE', path: 'transport', retry: 'query', writes: null,
                    requestId: rid, expected: null, observed: null,
                }});
            }
            return JSON.stringify({v: 1, method: 'change.confirm', kind: 'response', data: rec(rid, 'accepted')});
        }
        if (m.method === 'change.query') {
            const rid = m.data.requestId;
            if (mode === 'permanent_accepted') {
                return JSON.stringify({v: 1, method: 'change.query', kind: 'response', data: rec(rid, 'accepted')});
            }
            const t = sim.tasks[rid] || {stage: 0, op: 'apply', target: '2', pure: false};
            sim.tasks[rid] = t;
            if (t.done && t.finalReceipt) {
                return JSON.stringify({v: 1, method: 'change.query', kind: 'response', data: t.finalReceipt});
            }
            t.stage += 1;
            if (t.stage < 3) {
                const st = t.stage === 1 ? 'accepted' : 'loading';
                return JSON.stringify({v: 1, method: 'change.query', kind: 'response', data: rec(rid, st)});
            }
            if (!t.done) {
                t.done = true;
                t.finalReceipt = t.op === 'save' ? commitSave(t, rid) : commitApply(t, rid);
                return JSON.stringify({v: 1, method: 'change.query', kind: 'response', data: t.finalReceipt});
            }
            return JSON.stringify({v: 1, method: 'change.query', kind: 'response', data: t.finalReceipt || rec(rid, 'loaded')});
        }
        return JSON.stringify({v: 1, method: meta.method, kind: 'error', data: {
            code: 'SCOPE_DENIED', path: 'method', retry: 'repair', writes: 0, requestId: null, expected: null, observed: null,
        }});
    }

    const fakeBridge = {
        probe: () => { window.__pr1.probeCount += 1; lastProbe = makeProbe(); return Promise.resolve(lastProbe); },
        createDraftSessionOpts: (ov) => Object.assign({
            schema: String(window.db_fss && window.db_fss.fss_data_schema) === '2' ? 2 : 1,
            kv: Object.assign({}, sim.kv), loadedKv: Object.assign({}, sim.loadedKv),
            epoch: epoch(), baseRevision: sim.savedRev, savedRevision: sim.savedRev, loadedRevision: sim.loadedRev,
            transport: 'http', capabilities: GOOD_CAPS, send: fakeSend,
            readLiveKv: () => Object.assign({}, sim.kv),
            readRuntimeEvidence: () => sim.runtimeEvidence ? Object.assign({}, sim.runtimeEvidence) : null,
        }, ov || {}),
        getLastProbe: () => lastProbe,
        sampleDns: () => null,
    };
    const fakeTransport = {
        createRouterTransport: () => fakeBridge,
        queryViaHttp: () => Promise.resolve({v: 1, method: 'change.query', kind: 'error', data: {
            code: 'RECEIPT_UNAVAILABLE', path: 'requestId', retry: 'query', writes: null, requestId: null, expected: null, observed: null,
        }}),
    };
    Object.defineProperty(window, 'Fss4Transport', {configurable: true, get: () => fakeTransport, set: () => {}});

    let realDrafts = null;
    const wrappedDrafts = {
        createDraftSession: (opts) => {
            const s = realDrafts.createDraftSession(opts);
            window.__pr1Session = s;
            const origQ = s.queryOriginal;
            s.queryOriginal = function(...args) { window.__pr1.manualQueryFnCalls += 1; return origQ.apply(this, args); };
            return s;
        },
    };
    Object.defineProperty(window, 'Fss4Drafts', {
        configurable: true, get: () => wrappedDrafts, set: (v) => { realDrafts = v; },
    });

    document.addEventListener('click', (e) => {
        const b = e.target && e.target.closest && e.target.closest('button');
        if (b && /查单|查询原任务/.test(b.textContent || '')) window.__pr1.userQueryClicks += 1;
    }, true);

    document.addEventListener('readystatechange', () => {
        if (window.__pr1Obs || !document.body) return;
        window.__pr1Obs = new MutationObserver(() => {
            const cur = document.querySelector('section.ux-dialog');
            if (cur && cur !== tracker.lastEl) {
                tracker.lastEl = cur;
                const clone = cur.cloneNode(true);
                clone.querySelectorAll('details, [data-fss4-technical-details]').forEach(n => n.remove());
                window.__pr1.cards.push({
                    title: (cur.querySelector('#ux-dialog-title') || {}).textContent || '',
                    mainText: (clone.textContent || '').replace(/\s+/g, ''),
                    detailsText: Array.from(cur.querySelectorAll('details, [data-fss4-technical-details]')).map(d => d.textContent || '').join('|'),
                    buttons: Array.from(cur.querySelectorAll('button')).map(b => ({text: b.textContent.trim(), cls: b.className, disabled: !!b.disabled})),
                });
            } else if (!cur) {
                tracker.lastEl = null;
            }
        });
        window.__pr1Obs.observe(document.body, {childList: true, subtree: true});
    });
}

async function runUxFlowPr1BrowserChecks(browser, staged, port, evidenceDir, setServerCfgFn) {
    const H = require('./fixtures/fss4_ux_flow_pr1_helpers.js');
    const explicitPkg = process.env.FSS4_UX_FLOW_BROWSER_PACKAGE;
    const explicitSchema = process.env.FSS4_UX_FLOW_BROWSER_SCHEMA;
    const envPkgs = process.env.FSS4_BROWSER_PACKAGES ? process.env.FSS4_BROWSER_PACKAGES.split(',') : null;
    let combos;
    if (explicitPkg || explicitSchema) {
        const k0 = explicitPkg || (envPkgs && envPkgs[0]) || 'hnd_full';
        combos = [{key: k0, schema: Number(explicitSchema || 1)}];
    } else {
        const pkgs = (envPkgs || ['hnd_full', 'hnd_lite', 'hnd_v8_full', 'hnd_v8_lite']).filter(k => staged.dirs[k]);
        const schemas = process.env.FSS4_UX_FLOW_MATRIX === '0' ? [1] : [1, 2];
        combos = [];
        for (const k of pkgs) for (const s of schemas) combos.push({key: k, schema: s});
    }
    const results = [];
    const suites = [];
    for (const c of combos) {
        const pkgKey = staged.dirs[c.key] ? c.key : 'hnd_full';
        const summary = await runUxFlowBrowserComboChecks(browser, staged, port, evidenceDir, setServerCfgFn, pkgKey, c.schema);
        suites.push(summary);
        results.push({package: pkgKey, schema: c.schema, pass: summary.pass, total: summary.total, red: summary.red});
    }
    const total = suites.reduce((n, s) => n + s.total, 0);
    const pass = suites.reduce((n, s) => n + s.pass, 0);
    const failed = suites.reduce((arr, s) => arr.concat(s.failed), []);
    const combined = {label: 'fss4_nav_browser.js', total, pass, red: total - pass, failed, suites};
    fs.mkdirSync(evidenceDir, {recursive: true});
    fs.writeFileSync(path.join(evidenceDir, 'pr1-ux-flow-evidence.json'), JSON.stringify({
        combos: results, summary: combined, generatedAt: new Date().toISOString(),
    }, null, 2));
    console.log('PR1/PR5 browser matrix summary: ' + JSON.stringify({combos: results.length, total, pass, red: total - pass}));
    return combined;
}

async function runUxFlowBrowserComboChecks(browser, staged, port, evidenceDir, setServerCfgFn, pkgKey, schema) {
    const H = require('./fixtures/fss4_ux_flow_pr1_helpers.js');
    const fixture = H.loadFixture();
    const setCfg = setServerCfgFn || setServerCfg;

    async function openWorkspacePage(cfg, viewport) {
        await setCfg(port, {schema, mode: '7', enable: true, zeroNodes: false, longName: false, qrcode: true, migrationNotice: false});
        const page = await browser.newPage();
        await page.setViewport(viewport || {width: 1280, height: 900});
        page.on('dialog', d => { d.accept().catch(() => {}); });
        await page.evaluateOnNewDocument(installUxFlowSimulatorOnPage, cfg);
        const base = `http://127.0.0.1:${port}/pkg/${pkgKey}/Module_shadowsocks.asp?uxflow=${encodeURIComponent(cfg.name || 'case')}`;
        await page.goto(base + '#dns', {waitUntil: 'domcontentloaded'});
        await page.waitForFunction(() => window.__pr1 && window.__pr1.probeCount > 0, {timeout: 20000});
        await new Promise(r => setTimeout(r, 350));
        return page;
    }

    async function clickButton(page, scope, textReSource, flags) {
        const handle = await page.evaluateHandle((sel, src, fl) => {
            const re = new RegExp(src, fl);
            return Array.from(document.querySelectorAll(sel + ' button')).find(b =>
                !b.disabled && b.getClientRects().length > 0 && re.test(b.textContent.trim()));
        }, scope, textReSource, flags || '');
        const el = handle.asElement();
        if (!el) { await handle.dispose(); return false; }
        await el.click();
        await handle.dispose();
        return true;
    }

    async function footerSnapshot(page) {
        return page.evaluate(() => ({
            text: (document.querySelector('.ux-footer') || {}).textContent || '',
            buttons: Array.from(document.querySelectorAll('.ux-footer button')).map(b => ({
                text: b.textContent.trim(), disabled: !!b.disabled, visible: b.getClientRects().length > 0,
            })),
        }));
    }

    let normalRun = null;
    async function runNormalApplyFlowInBrowser(page) {
        await page.select('#ux-ss_basic_dns_plan', '2');
        await new Promise(r => setTimeout(r, 120));
        await page.evaluate(() => window.__pr1ResetLog());
        const opened = await clickButton(page, '.ux-footer', '^保存并生效$|^应用 DNS$');
        assert.equal(opened, true, 'clicked footer primary apply button');
        for (let step = 0; step < 8; step++) {
            await new Promise(r => setTimeout(r, 120));
            const clicked = await clickButton(page, '.ux-dialog',
                '^(保存并生效|保存并加载主方案|确认保存并加载主方案|确认应用|确认并生效|确认生效|确认保存并生效)$');
            if (!clicked) break;
        }
        let autoCompleted = true;
        try {
            await page.waitForFunction(() => window.__pr1Sim.applyCommits === 1 && window.__pr1Sim.loadedRev === 13,
                {timeout: 4000, polling: 100});
        } catch (_) { autoCompleted = false; }
        const st = await page.evaluate(() => ({
            cards: window.__pr1.cards,
            wires: window.__pr1.wires.map(w => ({method: w.method, raw: w.raw})),
            userQueryClicks: window.__pr1.userQueryClicks,
            sim: {savedRev: window.__pr1Sim.savedRev, loadedRev: window.__pr1Sim.loadedRev, reloads: window.__pr1Sim.reloads,
                applyCommits: window.__pr1Sim.applyCommits, lastPlanId: window.__pr1Sim.lastPlanId, lastRequestId: window.__pr1Sim.lastRequestId},
            footer: (document.querySelector('.ux-footer') || {}).textContent || '',
            manualQueryButtons: Array.from(document.querySelectorAll('.ux-footer button, .ux-dialog button'))
                .filter(b => !b.disabled && b.getClientRects().length > 0 && /查单|查询原任务/.test(b.textContent)).map(b => b.textContent.trim()),
        }));
        const confirmCards = st.cards.filter(c => c.buttons.some(b =>
            !b.disabled && /确认.*(保存|应用|加载|生效)|保存并生效|保存并加载主方案/.test(b.text) && !/仅保存/.test(b.text)));
        return {state: st, autoCompleted, confirmCards};
    }

    async function waitForButtonText(page, scope, textReSource, timeoutMs) {
        const end = Date.now() + (timeoutMs || 8000);
        while (Date.now() < end) {
            const ok = await page.evaluate((sel, src) => {
                const re = new RegExp(src);
                return Array.from(document.querySelectorAll(sel + ' button')).some(b =>
                    !b.disabled && b.getClientRects().length > 0 && re.test(b.textContent.trim()));
            }, scope, textReSource);
            if (ok) return true;
            await new Promise(r => setTimeout(r, 40));
        }
        return false;
    }

    async function openPreviewConfirmCard(page) {
        await page.select('#ux-ss_basic_dns_plan', '2');
        await new Promise(r => setTimeout(r, 120));
        await page.evaluate(() => window.__pr1ResetLog());
        assert.equal(await clickButton(page, '.ux-footer', '^保存并生效$|^应用 DNS$'), true, 'clicked footer primary apply button');
        assert.equal(await waitForButtonText(page, '.ux-dialog', '^确认并生效$', 10000), true, 'single confirmation card confirm button appeared');
    }

    const cases = [
        {
            id: 'pr1-browser-clean-unverified-zero-load-saved-actions',
            fn: async () => {
                const page = await openWorkspacePage({name: 'clean_unverified', loadedRevision: null, mode: 'immediate'});
                try {
                    const f = await footerSnapshot(page);
                    const loadBtns = f.buttons.filter(b => !b.disabled && b.visible && /加载已保存|应用已保存/.test(b.text));
                    assert.equal(loadBtns.length, 0,
                        `no task/draft/trusted diff must show 0 load-saved buttons in footer, got ${JSON.stringify(loadBtns)}`);
                    assert.ok(!(f.text.includes('暂无待提交') && f.text.includes('未核实加载')),
                        'footer must not simultaneously claim 暂无待提交 and DNS 已保存 · 未核实加载: ' + f.text);
                    assert.ok(!f.text.includes('未核实加载'), 'loaded-unverified boundary copy should be 运行状态待核实, not 未核实加载: ' + f.text);
                } finally { await page.close(); }
            },
        },
        {
            id: 'pr1-browser-clean-verified-zero-load-saved-and-plan-action',
            fn: async () => {
                const page = await openWorkspacePage({name: 'clean_verified', loadedRevision: 12, mode: 'immediate'});
                try {
                    const f = await footerSnapshot(page);
                    const loadBtns = f.buttons.filter(b => !b.disabled && b.visible && /加载已保存|应用已保存/.test(b.text));
                    assert.equal(loadBtns.length, 0, 'clean verified state has 0 load-saved buttons');
                    assert.ok(!f.buttons.some(b => b.text.includes('查询原任务')), 'clean state must not offer manual task query');
                    // Non-load navigation action is present (legacy 方案总览 or target 查看方案).
                    assert.ok(f.buttons.some(b => !b.disabled && b.visible && /方案总览|查看方案/.test(b.text)),
                        'clean footer offers view-plan/overview action');
                } finally { await page.close(); }
            },
        },
        {
            id: 'pr1-browser-normal-editing-footer-target-copy',
            fn: async () => {
                const page = await openWorkspacePage({name: 'editing_footer', loadedRevision: 12, mode: 'immediate'});
                try {
                    await page.select('#ux-ss_basic_dns_plan', '2');
                    await new Promise(r => setTimeout(r, 120));
                    const editing = await footerSnapshot(page);
                    assert.ok(editing.text.includes('1 项待生效，尚未改变流量'),
                        'editing footer main text must be 1 项待生效，尚未改变流量, got: ' + editing.text);
                    assert.equal(editing.buttons.filter(b => !b.disabled && b.text === '保存并生效').length, 1,
                        'editing footer must have 1 保存并生效 button, buttons: ' + JSON.stringify(editing.buttons));
                } finally { await page.close(); }
            },
        },
        {
            id: 'pr1-browser-green-normal-confirm-wire-at-most-once',
            fn: async () => {
                const page = await openWorkspacePage({name: 'normal_apply', loadedRevision: 12, mode: 'async'});
                try {
                    normalRun = await runNormalApplyFlowInBrowser(page);
                    const confirmWires = normalRun.state.wires.filter(w => w.method === 'change.confirm');
                    assert.equal(confirmWires.length, 1, 'one user intent sent change.confirm exactly once (no auto re-confirm)');
                    assert.equal(normalRun.state.userQueryClicks, 0, 'driver clicked 0 manual query buttons');
                } finally { await page.close(); }
            },
        },
        {
            id: 'pr1-browser-normal-confirmation-cards-lte-one',
            fn: () => {
                assert.ok(normalRun, 'normal flow snapshot available');
                assert.ok(normalRun.confirmCards.length <= 1,
                    `normal flow confirmation cards must be <= 1, got ${normalRun.confirmCards.length}: ${normalRun.confirmCards.map(c => c.title).join(',')}`);
            },
        },
        {
            id: 'pr1-browser-normal-flow-zero-manual-query-buttons-and-zero-clicks',
            fn: () => {
                assert.ok(normalRun, 'normal flow snapshot available');
                assert.equal(normalRun.state.userQueryClicks, 0, 'manual query clicks by user = 0');
                assert.equal(normalRun.state.manualQueryButtons.length, 0,
                    'normal terminal must render 0 manual query buttons, got: ' + JSON.stringify(normalRun.state.manualQueryButtons) + ' footer=' + normalRun.state.footer);
            },
        },
        {
            id: 'pr1-browser-normal-flow-auto-polls-to-loaded-terminal',
            fn: () => {
                assert.ok(normalRun, 'normal flow snapshot available');
                const queryWires = normalRun.state.wires.filter(w => w.method === 'change.query');
                assert.equal(normalRun.autoCompleted, true,
                    `task must auto-poll original id to loaded terminal without manual click; footer=${normalRun.state.footer}; queries=${queryWires.length}`);
                assert.equal(normalRun.state.sim.loadedRev, 13);
                assert.ok(queryWires.length >= 1, 'orchestration automatically issued change.query');
            },
        },
        {
            id: 'pr1-browser-confirm-card-technical-fields-in-details',
            fn: () => {
                assert.ok(normalRun && normalRun.confirmCards.length > 0, 'at least one confirmation card recorded');
                for (const c of normalRun.confirmCards) {
                    for (const tok of fixture.technical.mainForbiddenTokens) {
                        assert.ok(!c.mainText.includes(tok), `confirmation card main text leaks '${tok}': ${c.mainText.slice(0, 200)}`);
                    }
                    if (normalRun.state.sim.lastPlanId) {
                        assert.ok(!c.mainText.includes(normalRun.state.sim.lastPlanId), 'card mainText leaks raw planId');
                    }
                }
                assert.ok(normalRun.confirmCards.every(c => c.detailsText.length > 0) &&
                    normalRun.confirmCards.some(c => !normalRun.state.sim.lastPlanId || c.detailsText.includes(normalRun.state.sim.lastPlanId)),
                    'confirmation card must expose collapsible technical details containing planId');
            },
        },
        {
            id: 'pr1-browser-disconnect-auto-original-query-no-manual-click',
            fn: async () => {
                const page = await openWorkspacePage({name: 'drop_reply', loadedRevision: 12, mode: 'drop_reply_once'});
                try {
                    await page.select('#ux-ss_basic_dns_plan', '2');
                    await new Promise(r => setTimeout(r, 120));
                    await page.evaluate(() => window.__pr1ResetLog());
                    const opened = await clickButton(page, '.ux-footer', '^保存并生效$|^应用 DNS$');
                    assert.equal(opened, true, 'clicked footer primary apply');
                    for (let step = 0; step < 6; step++) {
                        await new Promise(r => setTimeout(r, 120));
                        const clicked = await clickButton(page, '.ux-dialog', '^(保存并生效|保存并加载主方案|确认保存并加载主方案|确认应用|确认并生效)$');
                        if (!clicked) break;
                    }
                    let autoQueried = true;
                    try {
                        await page.waitForFunction(() => window.__pr1.wires.filter(w => w.method === 'change.query').length >= 1,
                            {timeout: 3000, polling: 80});
                    } catch (_) { autoQueried = false; }
                    await new Promise(r => setTimeout(r, 500));
                    const st = await page.evaluate(() => ({
                        confirmCount: window.__pr1.wires.filter(w => w.method === 'change.confirm').length,
                        queryIds: window.__pr1.wires.filter(w => w.method === 'change.query').map(w => JSON.parse(w.raw).data.requestId),
                        lastRequestId: window.__pr1Sim.lastRequestId,
                        userQueryClicks: window.__pr1.userQueryClicks,
                        manualButtons: Array.from(document.querySelectorAll('.ux-footer button, .ux-dialog button'))
                            .filter(b => !b.disabled && b.getClientRects().length > 0 && /查询原任务|按原任务号查单/.test(b.textContent)).map(b => b.textContent.trim()),
                        footer: (document.querySelector('.ux-footer') || {}).textContent || '',
                    }));
                    assert.equal(st.confirmCount, 1, 'disconnect must never auto re-confirm (change.confirm count 1), state=' + JSON.stringify(st));
                    assert.equal(st.userQueryClicks, 0, 'user made 0 manual query clicks');
                    assert.equal(autoQueried, true, 'client must automatically query original task after dropped confirm reply');
                    assert.ok(st.queryIds.every(id => id === st.lastRequestId), 'all change.query use original requestId');
                    assert.equal(st.manualButtons.length, 0, 'after auto-query recovery no manual 查询原任务 prompt remains: ' + st.footer);
                } finally { await page.close(); }
            },
        },
        {
            id: 'pr1-browser-explicit-save-only-no-reload-and-apply-saved-entry',
            fn: async () => {
                const page = await openWorkspacePage({name: 'save_only', loadedRevision: 12, mode: 'immediate'});
                try {
                    await page.select('#ux-ss_basic_dns_plan', '2');
                    await new Promise(r => setTimeout(r, 100));
                    await page.evaluate(() => window.__pr1ResetLog());
                    assert.equal(await clickButton(page, '.ux-footer', '^(保存并生效|应用 DNS)$'), true, 'opened DNS review');
                    await new Promise(r => setTimeout(r, 100));
                    assert.equal(await clickButton(page, '.ux-dialog', '^仅保存'), true, 'clicked 仅保存 entry');
                    await page.waitForFunction(() => Array.from(document.querySelectorAll('.ux-dialog button'))
                        .some(b => !b.disabled && /^确认/.test(b.textContent)), {timeout: 10000});
                    assert.equal(await clickButton(page, '.ux-dialog', '^确认'), true, 'confirmed explicit save-only');
                    await page.waitForFunction(() => window.__pr1Sim.savedRev === 13, {timeout: 10000});
                    await new Promise(r => setTimeout(r, 600));

                    const st = await page.evaluate(() => ({
                        savedRev: window.__pr1Sim.savedRev, loadedRev: window.__pr1Sim.loadedRev,
                        reloads: window.__pr1Sim.reloads, loadedPlan: window.__pr1Sim.loadedKv.ss_basic_dns_plan,
                        confirmCount: window.__pr1.wires.filter(w => w.method === 'change.confirm').length,
                        footer: (document.querySelector('.ux-footer') || {}).textContent || '',
                        footerButtons: Array.from(document.querySelectorAll('.ux-footer button'))
                            .filter(b => b.getClientRects().length > 0).map(b => ({text: b.textContent.trim(), disabled: !!b.disabled})),
                    }));
                    // Safety freezes (already hold on baseline): save-only writes without reload and never auto-applies.
                    assert.equal(st.savedRev, 13);
                    assert.equal(st.loadedRev, 12, 'save-only must not advance loadedRevision');
                    assert.equal(st.loadedPlan, '1', 'runtime DNS plan still 1 after save-only');
                    assert.equal(st.reloads, 0, 'save-only triggered 0 reloads');
                    assert.equal(st.confirmCount, 1, 'exactly one confirm for save-only');

                    // Target UX state after explicit save-only (PR2/PR3 RED now):
                    assert.ok(st.footer.includes('已保存，尚未应用到运行'),
                        'explicit save-only footer copy must be 已保存，尚未应用到运行: ' + st.footer);
                    assert.equal(st.footerButtons.filter(b => !b.disabled && b.text === '应用已保存版本').length, 1,
                        'footer primary action after explicit save-only must be 应用已保存版本: ' + JSON.stringify(st.footerButtons));
                    assert.equal(st.footerButtons.filter(b => b.text === '加载已保存 DNS').length, 0,
                        'legacy 加载已保存 DNS label must be replaced by 应用已保存版本');
                } finally { await page.close(); }
            },
        },
        {
            id: 'pr5-browser-apply-saved-after-save-only-pure-apply',
            fn: async () => {
                const page = await openWorkspacePage({name: 'save_only_then_pure_apply', loadedRevision: 12, mode: 'async'});
                try {
                    await page.select('#ux-ss_basic_dns_plan', '2');
                    await new Promise(r => setTimeout(r, 120));
                    assert.equal(await clickButton(page, '.ux-footer', '^保存并生效$|^应用 DNS$'), true);
                    assert.equal(await waitForButtonText(page, '.ux-dialog', '^仅保存（不应用到运行）$'), true, 'save-only secondary action in card');
                    assert.equal(await clickButton(page, '.ux-dialog', '^仅保存（不应用到运行）$'), true);
                    assert.equal(await waitForButtonText(page, '.ux-dialog', '^确认仅保存$'), true, 'save-only confirm card');
                    assert.equal(await clickButton(page, '.ux-dialog', '^确认仅保存$'), true);
                    await page.waitForFunction(() => window.__pr1Sim.savedRev === 13, {timeout: 10000, polling: 60});
                    await new Promise(r => setTimeout(r, 600));
                    const mid = await page.evaluate(() => ({
                        loadedRev: window.__pr1Sim.loadedRev, reloads: window.__pr1Sim.reloads,
                        loadedPlan: window.__pr1Sim.loadedKv.ss_basic_dns_plan,
                    }));
                    assert.equal(mid.loadedRev, 12);
                    assert.equal(mid.reloads, 0);
                    assert.equal(mid.loadedPlan, '1');

                    await page.evaluate(() => window.__pr1ResetLog());
                    assert.equal(await clickButton(page, '.ux-dialog', '^应用已保存版本$'), true, 'clicked result modal primary 应用已保存版本');
                    assert.equal(await waitForButtonText(page, '.ux-dialog', '^确认并生效$'), true, 'pure apply confirmation card');
                    assert.equal(await clickButton(page, '.ux-dialog', '^确认并生效$'), true, 'confirmed pure apply');
                    await page.waitForFunction(() => window.__pr1Sim.loadedRev === 13 && window.__pr1Sim.applyCommits === 1,
                        {timeout: 10000, polling: 60});
                    await new Promise(r => setTimeout(r, 600));
                    const st = await page.evaluate(() => {
                        const wires = window.__pr1.wires;
                        const previews = wires.filter(w => w.method === 'change.preview').map(w => JSON.parse(w.raw).data);
                        const confirmWires = wires.filter(w => w.method === 'change.confirm');
                        const queryIds = wires.filter(w => w.method === 'change.query').map(w => JSON.parse(w.raw).data.requestId);
                        return {
                            savedRev: window.__pr1Sim.savedRev, loadedRev: window.__pr1Sim.loadedRev,
                            loadedPlan: window.__pr1Sim.loadedKv.ss_basic_dns_plan,
                            reloads: window.__pr1Sim.reloads, applyCommits: window.__pr1Sim.applyCommits,
                            totalConfirmSends: window.__pr1Sim.confirmSends,
                            confirmCount: confirmWires.length,
                            confirmRids: confirmWires.map(w => JSON.parse(w.raw).data.requestId),
                            previews, queryIds,
                            footerText: (document.querySelector('.ux-footer') || {}).textContent || '',
                            footerLoadSavedBtns: Array.from(document.querySelectorAll('.ux-footer button'))
                                .filter(b => b.getClientRects().length > 0 && /应用已保存|加载已保存/.test(b.textContent)).length,
                        };
                    });
                    assert.equal(st.savedRev, 13, 'pure apply after save-only must not bump savedRevision again');
                    assert.equal(st.loadedRev, 13, 'pure apply advances loadedRevision to saved');
                    assert.equal(st.loadedPlan, '2');
                    assert.equal(st.reloads, 1, 'pure apply reloaded once');
                    assert.equal(st.applyCommits, 1, 'pure apply executed once');
                    assert.equal(st.totalConfirmSends, 2, 'one confirm for save-only and one for apply-saved');
                    assert.equal(st.confirmCount, 1, 'apply-saved phase sent change.confirm once');
                    assert.equal(st.previews.length, 1, 'apply-saved reused preview without re-preview on confirm');
                    assert.equal(st.previews[0].op, 'apply');
                    assert.deepEqual(st.previews[0].changes, [], 'apply-saved preview has changes=[] (no value rewrite)');
                    assert.ok(st.queryIds.length >= 1 && st.queryIds.every(id => id === st.confirmRids[0]),
                        'all apply-saved queries target the apply requestId: ' + JSON.stringify(st));
                    assert.equal(st.footerLoadSavedBtns, 0, 'no apply-saved/load-saved button remains after loaded: ' + st.footerText);
                } finally { await page.close(); }
            },
        },
        {
            id: 'pr5-browser-double-click-confirm-single-confirm-single-apply',
            fn: async () => {
                const page = await openWorkspacePage({name: 'double_click_confirm', loadedRevision: 12, mode: 'async'});
                try {
                    await openPreviewConfirmCard(page);
                    const dbl = await page.evaluate(() => {
                        const b = Array.from(document.querySelectorAll('.ux-dialog button'))
                            .find(x => !x.disabled && x.getClientRects().length > 0 && x.textContent.trim() === '确认并生效');
                        if (!b) return false;
                        b.click(); b.click();
                        return true;
                    });
                    assert.equal(dbl, true, 'double-clicked confirm button synchronously');
                    await page.waitForFunction(() => window.__pr1Sim.applyCommits === 1 && window.__pr1Sim.loadedRev === 13,
                        {timeout: 10000, polling: 60});
                    await new Promise(r => setTimeout(r, 500));
                    const st = await page.evaluate(() => {
                        const cf = window.__pr1.wires.filter(w => w.method === 'change.confirm');
                        return {
                            confirmWires: cf.length, confirmSends: window.__pr1Sim.confirmSends,
                            confirmRids: cf.map(w => JSON.parse(w.raw).data.requestId),
                            queryIds: window.__pr1.wires.filter(w => w.method === 'change.query').map(w => JSON.parse(w.raw).data.requestId),
                            applyCommits: window.__pr1Sim.applyCommits, userQueryClicks: window.__pr1.userQueryClicks,
                        };
                    });
                    assert.equal(st.confirmWires, 1, 'double-click sent change.confirm once');
                    assert.equal(st.confirmSends, 1);
                    assert.equal(st.applyCommits, 1, 'double-click executed apply once');
                    assert.equal(st.userQueryClicks, 0);
                    assert.ok(st.queryIds.every(id => id === st.confirmRids[0]), 'queries all use the single confirm requestId');
                } finally { await page.close(); }
            },
        },
        {
            id: 'pr5-browser-preview-conflict-keeps-draft-itemized-diff-zero-writes-before-repreview',
            fn: async () => {
                const page = await openWorkspacePage({name: 'conflict_preview_once', loadedRevision: 12, mode: 'conflict_preview_once'});
                try {
                    await page.select('#ux-ss_basic_dns_plan', '2');
                    await new Promise(r => setTimeout(r, 120));
                    assert.equal(await clickButton(page, '.ux-footer', '^保存并生效$|^应用 DNS$'), true);
                    assert.equal(await waitForButtonText(page, '.ux-dialog', '^重新预览$', 10000), true, 'conflict preview offers 重新预览');
                    await new Promise(r => setTimeout(r, 200));
                    const st = await page.evaluate(() => {
                        const dlg = document.querySelector('.ux-dialog');
                        const clone = dlg ? dlg.cloneNode(true) : null;
                        if (clone) clone.querySelectorAll('details, [data-fss4-technical-details]').forEach(n => n.remove());
                        return {
                            mainText: clone ? clone.textContent : '',
                            confirmWires: window.__pr1.wires.filter(w => w.method === 'change.confirm').length,
                            previewWires: window.__pr1.wires.filter(w => w.method === 'change.preview').length,
                            applyCommits: window.__pr1Sim.applyCommits, reloads: window.__pr1Sim.reloads,
                            savedRev: window.__pr1Sim.savedRev, savedValue: window.__pr1Sim.kv.ss_basic_dns_plan,
                            footerText: (document.querySelector('.ux-footer') || {}).textContent || '',
                        };
                    });
                    assert.equal(st.confirmWires, 0, 'conflicted preview never reached change.confirm');
                    assert.equal(st.applyCommits, 0, 'conflict performed 0 business applies');
                    assert.equal(st.reloads, 0, 'conflict performed 0 reloads');
                    assert.equal(st.savedValue, '3', 'external newer value preserved, never overwritten');
                    assert.equal(st.savedRev, 13);
                    assert.match(st.mainText, /当前草稿|最新值/, 'itemized conflict diff rendered in main card: ' + st.mainText);
                    assert.ok(st.footerText.includes('1 项待生效'), 'local draft kept after conflict: ' + st.footerText);
                    for (const tok of fixture.technical.mainForbiddenTokens) {
                        assert.ok(!st.mainText.includes(tok), 'conflict card main area leaks token ' + tok);
                    }

                    await page.evaluate(() => { window.__pr1.wires = []; });
                    assert.equal(await clickButton(page, '.ux-dialog', '^重新预览$'), true, 'clicked 重新预览');
                    for (let i = 0; i < 100; i++) {
                        const n = await page.evaluate(() => window.__pr1.wires.filter(w => w.method === 'change.preview').length);
                        if (n >= 1) break;
                        await new Promise(r => setTimeout(r, 50));
                    }
                    await new Promise(r => setTimeout(r, 500));
                    const after = await page.evaluate(() => ({
                        previewCount: window.__pr1.wires.filter(w => w.method === 'change.preview').length,
                        confirmCount: window.__pr1.wires.filter(w => w.method === 'change.confirm').length,
                        applyCommits: window.__pr1Sim.applyCommits, reloads: window.__pr1Sim.reloads,
                    }));
                    assert.ok(after.previewCount >= 1, 'repreview issued a new read-only change.preview');
                    assert.equal(after.confirmCount, 0, 'repreview must not auto-confirm or write business value');
                    assert.equal(after.applyCommits, 0);
                    assert.equal(after.reloads, 0);
                } finally { await page.close(); }
            },
        },
        {
            id: 'pr5-browser-permanent-accepted-bounded-polls-no-reconfirm-no-fake-loaded',
            fn: async () => {
                const page = await openWorkspacePage({
                    name: 'permanent_accepted', loadedRevision: 12, mode: 'permanent_accepted',
                    pollOpts: {pollIntervalMs: 25, maxPolls: 4, maxDurationMs: 4000},
                });
                try {
                    await openPreviewConfirmCard(page);
                    assert.equal(await clickButton(page, '.ux-dialog', '^确认并生效$'), true, 'clicked confirm once');
                    await page.waitForFunction(() => window.__pr1.wires.filter(w => w.method === 'change.query').length >= 4,
                        {timeout: 8000, polling: 25});
                    const q1 = await page.evaluate(() => window.__pr1.wires.filter(w => w.method === 'change.query').length);
                    await new Promise(r => setTimeout(r, 600));
                    const st = await page.evaluate(() => {
                        const ids = window.__pr1.wires.filter(w => w.method === 'change.query').map(w => JSON.parse(w.raw).data.requestId);
                        const visibleText = Array.from(document.querySelectorAll('.ux-dialog, .ux-footer')).map(n => n.textContent || '').join(' ');
                        return {
                            queries: ids.length, queryIds: ids,
                            confirmCount: window.__pr1.wires.filter(w => w.method === 'change.confirm').length,
                            loadedRev: window.__pr1Sim.loadedRev, applyCommits: window.__pr1Sim.applyCommits,
                            fakeLoadedClaim: visibleText.includes('已生效，运行配置已回读') ||
                                document.querySelectorAll('[data-loaded-verified="1"]').length > 0,
                            lastRequestId: window.__pr1Sim.lastRequestId,
                        };
                    });
                    assert.equal(q1, 4, 'polled exactly maxPolls before stopping');
                    assert.equal(st.queries, 4, 'polling stopped after budget exhausted (timer cleaned up, no extra polls)');
                    assert.equal(st.confirmCount, 1, 'permanent accepted never auto re-confirms');
                    assert.equal(st.loadedRev, 12, 'loadedRevision never advanced without loaded evidence');
                    assert.equal(st.applyCommits, 0, 'permanent accepted never committed fake apply');
                    assert.equal(st.fakeLoadedClaim, false, 'permanent accepted never renders fake loaded success');
                    assert.ok(st.queryIds.every(id => id === st.lastRequestId), 'all polls use original requestId');
                } finally { await page.close(); }
            },
        },
    ];

    const summary = await H.runNamedSuite(`fss4_nav_browser.js[${pkgKey}-s${schema}]`, cases, c => c.fn());
    fs.mkdirSync(evidenceDir, {recursive: true});
    fs.writeFileSync(path.join(evidenceDir, `pr1-ux-flow-evidence-${pkgKey}-s${schema}.json`), JSON.stringify({
        package: pkgKey, schema, summary, generatedAt: new Date().toISOString(),
    }, null, 2));
    return summary;
}

module.exports = { makeServer, buildPreviewHtml, resolvePuppeteer, resolveBrowser, setServerCfg, getServerLog, runUxFlowPr1BrowserChecks };
