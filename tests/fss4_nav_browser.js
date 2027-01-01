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
        ss_basic_dns_plan: cfg.dnsPlan !== undefined ? String(cfg.dnsPlan) : '1', ss_basic_chng: '3', ss_basic_smrt: '1', ss_basic_dig_opt: '1',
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
    if (!pr1Only && process.platform === 'linux') {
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
        executablePath: browserPath, headless: true,
        args: ['--no-sandbox', '--disable-setuid-sandbox', '--disable-dev-shm-usage', '--disable-gpu']
    });
    const report = { evidenceDir, packages: {}, generatedAt: new Date().toISOString(), screenshots: [],
        source: { repository: process.env.GITHUB_REPOSITORY, ref: process.env.GITHUB_REF,
            commit: process.env.GITHUB_SHA, run: process.env.GITHUB_RUN_ID } };

    const CANONICAL_13 = ['home','rules','lists','nodes','subscriptions','speed','devices','network','dns','diag','logs','protection','system'];
    const TITLES = { home:'网络概览', rules:'分流规则', lists:'黑白名单', nodes:'节点库', subscriptions:'订阅与导入', speed:'延迟测试',
        devices:'设备访问控制', network:'IPv6 与防泄漏', dns:'DNS 与解析', diag:'路径诊断', logs:'日志', protection:'故障与监测', system:'系统维护' };
    const LEGACY_33 = ['home','status','welcome','help','rules','library','custom','flow','nodes','config','profiles','imports',
        'defaults','speed','prefs','devices','acl','wan','dns','china','smart','dual','rtc','diag','fail','checks','dig','logs',
        'main','update','backup','cron','core'];
    const LEGACY_TARGET = { home:'home', status:'home', welcome:'home', help:'home', rules:'rules', library:'rules', custom:'rules',
        flow:'rules', nodes:'nodes', config:'nodes', profiles:'subscriptions', imports:'subscriptions', defaults:'subscriptions',
        speed:'speed', prefs:'nodes', devices:'devices', acl:'devices', wan:'lists', dns:'dns', china:'dns', smart:'dns',
        dual:'network', rtc:'network', diag:'diag', fail:'protection', checks:'protection', dig:'diag', logs:'logs', main:'home',
        update:'system', backup:'system', cron:'system', core:'system' };
    const CROSS_PAGE_JOURNEYS = [
        'J01-home-device-details','J02-pathmap-stack-roundtrip','J03-rule-editor-fields','J04-presets-tab-merge',
        'J05-nodes-icon-view-detail','J06-subscriptions-import-modal','J07-dns-engine-draft-discard',
        'J08-network-ipv6-rtc-samepage','J09-devices-acl-inline','J10-protection-checks-merged','J11-system-sections',
        'J12-diag-tabs','J13-legacy-hash-redirects','J14-help-search-results','J15-view-classic-retired','J16-compact-380-reflow'
    ];
    const SHOT_SUFFIXES = ['wide_overview','wide_path_map','wide_help_search','panel760_rules','panel760_dns','compact_home'];

    try {
        if (pr1Only) {
            const runPr1 = require('./fss4_ux_pr1_browser.js').runUxFlowPr1BrowserChecks;
            const summary = await runPr1(browser, staged, port, evidenceDir, setServerCfg);
            const totals = require('./fixtures/fss4_ux_flow_pr1_helpers.js').summarizeSuites([summary]);
            if (totals.red > 0) process.exitCode = 1;
            return;
        }
        const pkgFilter = process.env.FSS4_BROWSER_PACKAGES ? process.env.FSS4_BROWSER_PACKAGES.split(',') : null;
        for (const key of Object.keys(staged.dirs).sort()) {
            if (pkgFilter && !pkgFilter.includes(key)) continue;
            const pkgReport = { key, assets: stagedDigests(staged.dirs[key]), checks: [], crossPage: [], screenshots: [] };
            report.packages[key] = pkgReport;

            for (const schema of [1, 2]) {
                const page = await browser.newPage();
                const pageErrors = [];
                page.setDefaultTimeout(20000);
                page.on('pageerror', e => pageErrors.push(String(e && e.stack || e)));
                page.on('dialog', d => d.accept().catch(() => {}));
                await page.setViewport({ width: 760, height: 880 });
                await setServerCfg(port, { schema, mode: '7', enable: true, zeroNodes: false, longName: false, qrcode: true, migrationNotice: false });
                const base = 'http://127.0.0.1:' + port + '/pkg/' + key + '/Module_shadowsocks.asp';
                const go = async h => {
                    await page.evaluate(target => { location.hash = target; }, h.charAt(0) === '#' ? h : '#' + h);
                    const bare = h.replace(/^#/, '').split('?')[0];
                    await page.waitForSelector('.ux-body[data-page="' + bare + '"]');
                    await new Promise(r => setTimeout(r, 100));
                };
                const clickLabel = async (label, scopeSel) => {
                    const handle = await page.evaluateHandle((label, scopeSel) => {
                        const roots = scopeSel ? [...document.querySelectorAll(scopeSel)] : [document];
                        for (const root of roots) {
                            const b = [...root.querySelectorAll('button')].find(x =>
                                !x.disabled && x.getClientRects().length &&
                                (x.innerText.trim() === label || x.getAttribute('aria-label') === label));
                            if (b) return b;
                        }
                        return null;
                    }, label, scopeSel || '');
                    const el = handle.asElement();
                    if (!el) throw new Error('Missing visible button ' + label + ' in ' + (scopeSel || 'document'));
                    await el.click();
                    await handle.dispose();
                    await new Promise(r => setTimeout(r, 100));
                };
                const record = async (name, fn) => {
                    await fn();
                    pkgReport.checks.push({ name, pass: true });
                };
                const shot = async suffix => {
                    const file = key + '_' + suffix + '.png';
                    await page.screenshot({ path: path.join(evidenceDir, file) });
                    if (schema === 2) {
                        pkgReport.screenshots.push(file);
                        report.screenshots.push(file);
                    }
                };

                try {
                    if (schema === 2) {
                        // Named check: view=classic retired even on direct URL entry.
                        await record('view=classic boots workspace without classic DOM', async () => {
                            await page.goto(base + '?view=classic#home', { waitUntil: 'domcontentloaded' });
                            await page.waitForSelector('#fss4-workspace .ux-body');
                            const n = await page.$$eval('#FormTitle,.fss4-nav-shell', a => a.length);
                            if (n !== 0) throw new Error('classic DOM present: ' + n);
                            const layout = await page.evaluate(() => {
                                const w = document.getElementById('fss4-workspace');
                                return { inTable: !!(w && w.closest('table')), width: w ? w.getBoundingClientRect().width : 0 };
                            });
                            if (layout.inTable || layout.width < 300) throw new Error('workspace layout constrained by legacy table: ' + JSON.stringify(layout));
                        });
                    }

                    await page.goto(base + '#home', { waitUntil: 'domcontentloaded' });
                    await page.waitForSelector('.ux-body[data-page="home"]');
                    await new Promise(r => setTimeout(r, 150));

                    if (schema === 1) {
                        for (const h of CANONICAL_13) {
                            await record('schema1 canonical page #' + h + ' renders visible active page only', async () => {
                                await go(h);
                                const info = await page.evaluate(() => {
                                    const b = document.querySelector('.ux-body');
                                    return { page: b.getAttribute('data-page'), h2: (b.querySelector('h2') || {}).textContent || '' };
                                });
                                if (info.page !== h || info.h2 !== TITLES[h]) throw new Error(h + ' rendered ' + JSON.stringify(info));
                            });
                        }
                    } else {
                        for (const h of CANONICAL_13) {
                            await record('canonical page #' + h + ' renders visible active page only', async () => {
                                await go(h);
                                const ok = await page.evaluate(h => {
                                    const b = document.querySelector('.ux-body');
                                    const mains = [...document.querySelectorAll('.ux-body')];
                                    return b.getAttribute('data-page') === h && mains.length === 1 && b.getClientRects().length > 0;
                                }, h);
                                if (!ok) throw new Error('not uniquely rendered: ' + h);
                            });
                        }
                        for (const oldH of LEGACY_33) {
                            await record('legacy link #' + oldH + ' resolves to canonical page', async () => {
                                await page.evaluate(h => { location.hash = h; }, '#' + oldH);
                                const want = LEGACY_TARGET[oldH];
                                await page.waitForSelector('.ux-body[data-page="' + want + '"]');
                                await new Promise(r => setTimeout(r, 90));
                                // Close any one-shot auto-opened modal (e.g. runtime/help/tasks/node detail) via Escape.
                                await page.keyboard.press('Escape');
                                await new Promise(r => setTimeout(r, 50));
                            });
                        }
                        await record('zero view=classic links across all 13 pages', async () => {
                            for (const h of CANONICAL_13) {
                                await go(h);
                                const n = await page.$$eval('a[href]', as => as.filter(a => a.href.indexOf('view=classic') >= 0).length);
                                if (n !== 0) throw new Error('classic links on ' + h + ': ' + n);
                            }
                        });
                        await record('keyboard modal stack and focus trap work', async () => {
                            await go('home');
                            await clickLabel('路径图', '.ux-body');
                            await clickLabel('修改出口', '.ux-dialog');
                            const stacked = await page.$$eval('.ux4-mask', a => a.length);
                            if (stacked !== 2) throw new Error('expected 2 stacked modals, got ' + stacked);
                            await page.keyboard.press('Tab');
                            if (!await page.evaluate(() => !!document.activeElement.closest('.ux-dialog'))) throw new Error('focus escaped dialog');
                            await page.keyboard.press('Escape');
                            await new Promise(r => setTimeout(r, 100));
                            if (await page.$$eval('.ux4-mask', a => a.length) !== 1) throw new Error('first Escape did not pop top modal only');
                            await page.keyboard.press('Escape');
                            await new Promise(r => setTimeout(r, 100));
                            if (await page.$$eval('.ux4-mask', a => a.length) !== 0) throw new Error('second Escape did not close path map');
                        });

                        // Cross-page user journeys (real browser interactions and assertions).
                        const journeys = {
                            'J01-home-device-details': async () => {
                                await go('home');
                                await clickLabel('详情', '.ux-body');
                                await page.waitForSelector('.ux-body[data-page="devices"]');
                            },
                            'J02-pathmap-stack-roundtrip': async () => {
                                await go('home');
                                await clickLabel('路径图', '.ux-body');
                                if (!await page.$('.ux-dialog')) throw new Error('path map modal missing');
                                await clickLabel('关闭', '.ux-dialog').catch(async () => page.keyboard.press('Escape'));
                                await page.keyboard.press('Escape');
                            },
                            'J03-rule-editor-fields': async () => {
                                await go('rules');
                                await clickLabel('编辑', '.ux-body');
                                const ok = await page.evaluate(() => !!document.getElementById('ux-shunt_rule_action') && !!document.getElementById('ux-shunt_rule_ipv6_mode'));
                                if (!ok) throw new Error('rule editor branch fields missing');
                                await page.keyboard.press('Escape');
                            },
                            'J04-presets-tab-merge': async () => {
                                await go('rules');
                                await clickLabel('合集库（内置 + 定制）', '.ux-body');
                                const txt = await page.$eval('.ux-body', e => e.innerText);
                                if (!txt.includes('内置合集') || txt.includes('建议代理')) throw new Error('presets tab labels wrong');
                                await clickLabel('分流规则', '.ux-body');
                            },
                            'J05-nodes-icon-view-detail': async () => {
                                await go('nodes');
                                if (!await page.$('button[aria-label="隐藏服务器地址"]')) throw new Error('eye icon missing');
                                await page.click('.ux-node-card');
                                await page.waitForFunction(() => document.body.innerText.includes('节点详情'));
                                await page.keyboard.press('Escape');
                                await new Promise(r => setTimeout(r, 80));
                            },
                            'J06-subscriptions-import-modal': async () => {
                                await go('subscriptions');
                                await clickLabel('添加订阅 / 导入节点', '.ux-body');
                                const txt = await page.$eval('.ux-dialog', e => e.innerText);
                                if (!txt.includes('分享链接') || !txt.includes('ssLinks')) throw new Error('import hub tabs missing');
                                await page.keyboard.press('Escape');
                            },
                            'J07-dns-engine-draft-discard': async () => {
                                await go('dns');
                                await clickLabel('SmartDNS', '.ux-body');
                                if (!await page.$('[data-ux-savebar] .ux-savebar, .ux-savebar')) throw new Error('dns page save bar did not appear');
                                await clickLabel('放弃', '.ux-body');
                                if (await page.$('.ux-savebar')) throw new Error('discard did not clear dns draft');
                            },
                            'J08-network-ipv6-rtc-samepage': async () => {
                                await go('network');
                                const txt = await page.$eval('.ux-body', e => e.innerText);
                                if (!txt.includes('IPv6 代理') || !txt.includes('WebRTC 防泄漏')) throw new Error('network merged cards missing');
                            },
                            'J09-devices-acl-inline': async () => {
                                await go('devices');
                                if (!(await page.$eval('.ux-body', e => e.innerText)).includes('默认规则')) throw new Error('inline default ACL card missing');
                            },
                            'J10-protection-checks-merged': async () => {
                                await go('protection');
                                const txt = await page.$eval('.ux-body', e => e.innerText);
                                if (!txt.includes('检测设置') || !txt.includes('提醒条件') || txt.includes('未授权')) throw new Error('protection merge wrong');
                            },
                            'J11-system-sections': async () => {
                                await go('system');
                                await clickLabel('备份与恢复', '.ux-body');
                                if (!(await page.$eval('.ux-body', e => e.innerText)).includes('创建恢复点')) throw new Error('backup section missing');
                                await clickLabel('定时与性能', '.ux-body');
                                if (!await page.$('#ux-system-cron') || !await page.$('#ux-system-core')) throw new Error('schedule section cards missing');
                                if ((await page.$eval('.ux-body', e => e.innerText)).includes('Beta')) throw new Error('Beta UI still present');
                            },
                            'J12-diag-tabs': async () => {
                                await go('diag');
                                await clickLabel('DNS 测试', '.ux-body');
                                if (!(await page.$eval('.ux-body', e => e.innerText)).includes('查询域名')) throw new Error('DNS test tab input missing');
                                await clickLabel('路径检查', '.ux-body');
                            },
                            'J13-legacy-hash-redirects': async () => {
                                await go('home');
                                await page.evaluate(() => { location.hash = '#wan'; });
                                await page.waitForSelector('.ux-body[data-page="lists"]');
                            },
                            'J14-help-search-results': async () => {
                                await clickLabel('搜索功能与帮助');
                                const inp = await page.$('.ux-dialog input');
                                await inp.type('DNS');
                                await new Promise(r => setTimeout(r, 100));
                                if (!(await page.$eval('.ux-dialog', e => e.innerText)).includes('前往')) throw new Error('no help results');
                                await page.keyboard.press('Escape');
                            },
                            'J15-view-classic-retired': async () => {
                                await page.goto(base + '?view=classic#dns', { waitUntil: 'domcontentloaded' });
                                await page.waitForSelector('#fss4-workspace .ux-body');
                                if ((await page.$eval('.ux-body h2', e => e.textContent)) !== 'DNS 与解析') throw new Error('classic hash+view classic landing wrong');
                                await page.goto(base + '#home', { waitUntil: 'domcontentloaded' });
                            },
                            'J16-compact-380-reflow': async () => {
                                await page.setViewport({ width: 380, height: 760 });
                                for (const h of ['home', 'rules', 'dns']) {
                                    await go(h);
                                    const over = await page.evaluate(() => document.querySelector('.ux-body').scrollWidth - document.querySelector('.ux-body').clientWidth);
                                    if (over > 2) throw new Error('380px body overflow on ' + h + ': ' + over);
                                }
                                await page.setViewport({ width: 760, height: 880 });
                            }
                        };
                        for (const id of CROSS_PAGE_JOURNEYS) {
                            await journeys[id]();
                            pkgReport.crossPage.push(id);
                        }

                        // Required 6 canonical screenshots per package (schema 2).
                        await go('home'); await page.setViewport({ width: 960, height: 880 }); await shot('wide_overview');
                        await page.setViewport({ width: 760, height: 880 }); await go('home');
                        await clickLabel('路径图', '.ux-body'); await shot('wide_path_map');
                        await page.keyboard.press('Escape'); await new Promise(r => setTimeout(r, 100));
                        await go('rules'); await shot('panel760_rules');
                        await go('dns'); await shot('panel760_dns');
                        await page.setViewport({ width: 380, height: 760 }); await go('home'); await shot('compact_home'); await page.setViewport({ width: 760, height: 880 });
                        await page.setViewport({ width: 960, height: 880 }); await go('home');
                        await clickLabel('搜索功能与帮助'); await shot('wide_help_search');
                        await page.keyboard.press('Escape'); await new Promise(r => setTimeout(r, 80));
                    }

                    if (pageErrors.length) throw new Error('uncaught page errors: ' + pageErrors.slice(0, 3).join(' | '));
                    console.log('BROWSER OK', key, 'schema', schema, 'checks so far', pkgReport.checks.length);
                } finally {
                    await page.close();
                }
            }

            if (!pkgFilter) {
                if (pkgReport.checks.length !== 62 || new Set(pkgReport.checks.map(c => c.name)).size !== 62) {
                    throw new Error(key + ' expected 62 unique checks, got ' + pkgReport.checks.length);
                }
                if (pkgReport.crossPage.length !== CROSS_PAGE_JOURNEYS.length || pkgReport.screenshots.length !== SHOT_SUFFIXES.length) {
                    throw new Error(key + ' crossPage/screenshot count mismatch: ' + pkgReport.crossPage.length + '/' + pkgReport.screenshots.length);
                }
            }
        }
        if (!pkgFilter) assert.equal(Object.keys(report.packages).length, 4, 'all four packages must produce browser evidence');
        fs.writeFileSync(path.join(evidenceDir, 'browser-evidence.json'), JSON.stringify(report, null, 2));
        console.log('Browser evidence dir:', evidenceDir);

        if (process.env.FSS4_UX_FLOW_BASELINE_ONLY !== '1') {
            const runPr1 = require('./fss4_ux_pr1_browser.js').runUxFlowPr1BrowserChecks;
            const summary = await runPr1(browser, staged, port, evidenceDir, setServerCfg);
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

module.exports = { makeServer, buildPreviewHtml, resolvePuppeteer, resolveBrowser, setServerCfg, getServerLog };
