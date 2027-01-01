'use strict';
const fs = require('node:fs'), path = require('node:path'), assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { stagePackages } = require('./fss4_nav');
const { makeServer, resolvePuppeteer, resolveBrowser } = require('./fss4_nav_browser');
const { PAGES } = require('../fancyss/res/fss4-nav');
const enc = v => Buffer.from(JSON.stringify(v)).toString('base64');

function snapshot(url, state) {
    const schema = String(state.schema);
    const ss = {
        ss_basic_mode: '7', ss_basic_enable: '1', ss_basic_status: '1', ss_basic_shunt_unified: '1',
        ss_basic_dns_plan: '1', ss_basic_chng: '1', ss_basic_smrt: '1',
        ssconf_basic_node: '1', ss_basic_shunt_default_node: '1', ss_basic_shunt_default_node_identity: 'id1',
        ss_basic_shunt_ingress_mode: '2', ss_basic_proxy_ipv6: '0',
        ss_basic_proxy_ipv6_outbound: 'follow', ss_basic_proxy_ipv6_priority: 'unified',
        ss_basic_shunt_custom_presets: enc([]), ss_basic_chng_china_dns_1_chk: '1', ss_basic_chng_china_net_1_typ: 'udp',
        ss_basic_chng_china_udp_1_opt: '223.5.5.5', ss_basic_chng_trust_dns_1_chk: '1', ss_basic_chng_trust_net_1_typ: 'dot',
        ss_basic_chng_trust_dot_1_opt: '99', ss_basic_chng_trust_dot_1_usr: 'dns.google@8.8.8.8',
        ss_failover_enable: '0', ss_failover_c1: '1', ss_failover_s1: '3', ss_basic_interval: '3', ss_failover_s5: '2000',
        ss_wan_white_domain: Buffer.from('apple.com\nicloud.com').toString('base64'), ss_wan_black_domain: '',
        ss_wan_white_ip: '', ss_wan_black_ip: '', ss_basic_rule_ts: '3', ss_basic_version_local: '4.0.0-dev.43', ss_basic_xray_version: '26.1.1',
        ss_basic_shunt_rules: enc([
            { id: 'netflix', preset: 'netflix', enabled: '1', target_node_id: '2', target_node_identity: 'id2', ipv6_mode: 'inherit' },
            { id: 'ai', preset: 'openai', enabled: '1', target_node_id: '4', target_node_identity: 'id4', ipv6_mode: 'inherit' },
            { id: 'youtube', preset: 'youtube', enabled: '1', target_node_id: '3', target_node_identity: 'id3', ipv6_mode: 'inherit' }
        ])
    };
    const fss = { fss_data_schema: schema };
    const names = ['香港 01', '东京 02', '新加坡 03', '洛杉矶 04', '台北 05'];
    if (schema === '2') Object.assign(fss, { fss_node_order: '1,2,3,4,5', fss_node_current: '1', fss_node_next_id: '6' });
    names.forEach((name, index) => {
        const id = String(index + 1), node = {
            type: '4', name, server: 'sample' + id + '.invalid', port: '443',
            xray_network: 'ws', xray_network_security: 'tls', xray_uuid: 'sample-' + id,
            _identity: 'id' + id
        };
        if (schema === '1') {
            for (const k of Object.keys(node)) ss['ssconf_basic_' + k + '_' + id] = node[k];
            ss['ssconf_basic__identity_' + id] = 'id' + id;
            ss['ssconf_basic_identity_' + id] = 'id' + id;
        } else {
            fss['fss_node_' + id] = enc({ ...node, _id: id, _schema: '2', _uid: 'uid' + id, _identity: 'id' + id, _b64_mode: 'raw' });
            fss['fss_node_' + id + '_identity'] = 'id' + id;
        }
    });
    if (schema === '1') ss.ssconf_basic_node = '1';
    if (url === '/_api/ss') return ss;
    if (url === '/_api/fss_data' || url === '/_api/fss_node') return fss;
    return null;
}

function assertReadOnlyObservation(requests) {
    for (const r of requests) {
        if (r.method === 'GET') continue;
        assert.equal(r.url, '/_api/', 'no POST outside /_api/: ' + r.url);
        const body = JSON.parse(r.body || '{}');
        assert.equal(body.fields, '', 'read-only navigation never submits fields');
        assert.equal(body.method, 'ss_fss4_bridge.sh', 'no legacy config shell invoked: ' + body.method);
        const verb = Array.isArray(body.params) && body.params[0];
        assert.ok(['probe', 'runtime-read', 'workspace.query', 'change.query', 'shunt.query', 'speed.query'].includes(verb),
            'only read-only bridge verbs allowed, got ' + verb);
    }
}

const BANNED_VISIBLE = /预检|回读|reload=|兼容管理|建议代理|建议直连|在当前设置下不可用|证据层级|基线预测|本地只读计算|原「|草稿|SS-\d+|当前安装缺少页面组件/;

async function run() {
    const output = process.env.FSS4_UX_EVIDENCE_DIR || fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'ux4-canon-'));
    fs.mkdirSync(output, { recursive: true });
    const report = { source: process.env.GITHUB_SHA || 'working-tree', output, cases: [] };
    const staged = process.env.FSS4_UX_PACK_DIR ? {
        dirs: Object.fromEntries(['hnd_full', 'hnd_lite', 'hnd_v8_full', 'hnd_v8_lite']
            .map(k => [k, path.join(process.env.FSS4_UX_PACK_DIR, k, 'shadowsocks')]))
    } : stagePackages();
    const { server, state, resetLog } = makeServer(() => staged, snapshot);
    const puppeteer = resolvePuppeteer();
    const browserPath = resolveBrowser();
    assert.ok(puppeteer && browserPath, 'puppeteer-core and Chrome required');
    const browser = await puppeteer.launch({
        executablePath: browserPath, headless: true,
        args: process.platform === 'linux' && process.env.CI ? ['--no-sandbox', '--disable-dev-shm-usage'] : ['--disable-dev-shm-usage']
    });
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    const port = server.address().port;
    try {
        for (const key of Object.keys(staged.dirs)) {
            const skip = process.env.FSS4_BROWSER_PACKAGES;
            if (skip && !skip.split(',').includes(key)) continue;
            for (const schema of [1, 2]) {
                const p = await browser.newPage(), errors = [];
                p.setDefaultTimeout(15000);
                p.on('pageerror', x => errors.push('pageerror: ' + (x.stack || String(x))));
                p.on('console', msg => {
                    if (msg.type() === 'error' && !/Failed to load resource/.test(msg.text())) errors.push('console.error: ' + msg.text());
                });
                p.on('response', r => { if (!r.ok() && /\/res\/fss4-/.test(r.url())) errors.push('missing asset ' + r.url()); });
                const prefix = key + '-s' + schema;
                const shoot = async name => {
                    const file = prefix + '-' + name + '.png';
                    await p.screenshot({ path: path.join(output, file) });
                    return file;
                };
                const go = async h => {
                    await p.evaluate(target => { location.hash = target; }, '#' + h);
                    await p.waitForSelector('.ux-body[data-page="' + h + '"]');
                    await new Promise(r => setTimeout(r, 120));
                };
                const button = async (label, scope) => {
                    const handle = await p.evaluateHandle((label, scope) => {
                        const roots = scope ? document.querySelectorAll(scope) : [document];
                        for (const root of roots) {
                            const b = [...root.querySelectorAll('button')].find(x =>
                                !x.disabled && x.getClientRects().length &&
                                (x.innerText.trim() === label || x.getAttribute('aria-label') === label));
                            if (b) return b;
                        }
                        return null;
                    }, label, scope || '');
                    const el = handle.asElement();
                    assert.ok(el, prefix + ' missing visible button ' + label + ' in ' + scope);
                    await el.click();
                    await handle.dispose();
                    await new Promise(r => setTimeout(r, 80));
                };
                const row = { key, schema, routes: [], shots: [] };

                try {
                    // Even legacy ?view=classic URL must boot the new workspace, never classic shell.
                    await p.setViewport({ width: 760, height: 880 });
                    const base = 'http://127.0.0.1:' + port + '/pkg/' + key + '/Module_shadowsocks.asp';
                    await p.goto(base + '?view=classic#home', { waitUntil: 'domcontentloaded' });
                    await p.waitForSelector('#fss4-workspace .ux-body');
                    assert.equal(await p.$$eval('#FormTitle,.fss4-nav-shell', a => a.length), 0, 'no classic DOM');
                    assert.match(await p.$eval('.ux-body h2', e => e.textContent), /网络概览/);

                    Object.assign(state, { schema, mode: '7', enable: true, workspace: true, longName: false });
                    resetLog();
                    await p.goto(base + '#home', { waitUntil: 'domcontentloaded' });
                    await p.waitForSelector('.ux-body[data-page="home"]');
                    await p.waitForFunction(() => /当前模式：默认/.test(document.querySelector('.ux-body').innerText), { timeout: 6000 }).catch(() => {});
                    assert.equal(await p.$$eval('.ux-nav button', a => a.length), 5, '5 primary groups');
                    assert.equal(await p.$$eval('#FormTitle,.fss4-nav-shell', a => a.length), 0, 'no legacy DOM');
                    assert.ok(await p.$('[aria-label="运行状态与服务控制"]'), 'status pill present');
                    assert.ok(await p.$('[aria-label="搜索功能与帮助"]'), 'help search button present');

                    const homeText = await p.$eval('.ux-body', e => e.innerText);
                    assert.match(homeText, /当前模式：(默认走代理|默认直连)，例外设备：\d+/);
                    assert.doesNotMatch(homeText, /路径预估|测试路径|合集与来源详情/);
                    assert.equal(await p.$$eval('.ux-body button', bs => bs.filter(b => b.textContent === '路径图').length), 1, 'exactly one 路径图 button');
                    row.shots.push(await shoot('home'));

                    // Home device summary 详情 jumps straight to real ACL editor page.
                    await button('详情', '.ux-body');
                    await p.waitForSelector('.ux-body[data-page="devices"]');
                    await p.waitForFunction(() => document.querySelector('.ux-body').innerText.includes('TV客厅'), { timeout: 6000 });
                    assert.equal(await p.$eval('.ux-body h2', e => e.textContent), '设备访问控制');

                    await go('home');
                    await button('路径图', '.ux-body');
                    await p.waitForSelector('.ux-dialog');
                    assert.match(await p.$eval('.ux-dialog', e => e.innerText), /网络路径图/);
                    assert.match(await p.$eval('.ux-dialog', e => e.innerText), /未命中出口/);
                    assert.equal(await p.$$eval('.ux4-mask', a => a.length), 1);
                    row.shots.push(await shoot('path-map'));
                    await button('修改出口', '.ux-dialog');
                    assert.equal(await p.$$eval('.ux4-mask', a => a.length), 2, 'rule editor stacked on path map');
                    assert.match(await p.$eval('.ux4-mask:last-of-type .ux-dialog, body .ux-dialog:last-of-type', e => e.innerText).catch(() => p.$eval('.ux-dialog', e => e.innerText)), /IPv4/);
                    await p.keyboard.press('Escape');
                    await new Promise(r => setTimeout(r, 120));
                    assert.equal(await p.$$eval('.ux4-mask', a => a.length), 1, 'Escape pops only stacked rule modal');
                    assert.match(await p.$eval('.ux-dialog', e => e.innerText), /网络路径图/);
                    await p.keyboard.press('Escape');
                    await new Promise(r => setTimeout(r, 120));
                    assert.equal(await p.$$eval('.ux4-mask', a => a.length), 0, 'all modals closed');

                    // All 13 canonical pages: title, fixed subnav, zero classic links, no overflow, clean footer, clean copy.
                    for (const pageMeta of PAGES) {
                        await go(pageMeta.hash);
                        const metric = await p.evaluate(() => {
                            const body = document.querySelector('.ux-body');
                            const subBtns = [...document.querySelectorAll('.ux-subnav button')];
                            const cur = document.querySelectorAll('.ux-subnav [aria-current="page"]').length;
                            const footer = document.querySelector('.ux-footer');
                            const links = [...document.querySelectorAll('a[href]')].filter(a => a.href.indexOf('view=classic') >= 0);
                            return {
                                page: body.getAttribute('data-page'),
                                h2: (body.querySelector('h2') || {}).textContent || '',
                                text: body.innerText,
                                over: body.scrollWidth - body.clientWidth,
                                subCount: subBtns.length,
                                currentCount: cur,
                                footerHidden: footer.hidden,
                                masks: document.querySelectorAll('.ux4-mask').length,
                                classicLinks: links.length
                            };
                        });
                        assert.equal(metric.page, pageMeta.hash);
                        assert.equal(metric.h2, pageMeta.title, prefix + ' H2 matches nav title on ' + pageMeta.hash);
                        assert.equal(metric.currentCount, 1, 'exactly one active subtab on ' + pageMeta.hash);
                        assert.ok(metric.subCount >= 1 && metric.subCount <= 4, 'small fixed subnav on ' + pageMeta.hash + ': ' + metric.subCount);
                        assert.equal(metric.classicLinks, 0, 'zero classic links on ' + pageMeta.hash);
                        assert.equal(metric.masks, 0, 'no unexpected modal on direct canonical route ' + pageMeta.hash);
                        assert.ok(metric.over <= 2, prefix + ' horizontal overflow on ' + pageMeta.hash + ': ' + metric.over);
                        assert.ok(metric.footerHidden, 'clean footer hidden on ' + pageMeta.hash);
                        assert.doesNotMatch(metric.text, BANNED_VISIBLE, prefix + ' banned text on ' + pageMeta.hash);
                        if (key === 'hnd_full' && schema === 2) row.shots.push(await shoot('route-' + pageMeta.hash));
                        row.routes.push(pageMeta.hash);
                    }

                    // Legacy hashes redirect to canonical pages in browser URL & DOM.
                    await p.evaluate(() => { location.hash = '#china'; });
                    await p.waitForSelector('.ux-body[data-page="dns"]');
                    await new Promise(r => setTimeout(r, 120));
                    assert.ok(p.url().endsWith('#dns?engine=china'), 'legacy #china replaced by canonical URL: ' + p.url());

                    await p.evaluate(() => { location.hash = '#acl'; });
                    await p.waitForSelector('.ux-body[data-page="devices"]');
                    await p.waitForFunction(() => document.querySelector('.ux-body').innerText.includes('TV客厅'));
                    assert.ok(p.url().endsWith('#devices'), 'legacy #acl replaced by canonical #devices: ' + p.url());

                    await p.evaluate(() => { location.hash = '#dig?target=www.google.com'; });
                    await p.waitForSelector('.ux-body[data-page="diag"]');
                    await new Promise(r => setTimeout(r, 150));
                    assert.ok(p.url().includes('tab=dns'), 'dig maps to DNS tab: ' + p.url());

                    await go('home');
                    await p.evaluate(() => { location.hash = '#main'; });
                    await p.waitForSelector('.ux-dialog');
                    assert.match(await p.$eval('.ux-dialog', e => e.innerText), /任务与恢复/);
                    await p.keyboard.press('Escape');

                    // Global help search modal: opens, searches, navigates without classic links.
                    await button('搜索功能与帮助');
                    assert.match(await p.$eval('.ux-dialog', e => e.innerText), /搜索功能与帮助/);
                    const helpInput = await p.$('.ux-dialog input');
                    assert.ok(helpInput, 'help search input present');
                    await helpInput.type('DNS');
                    await new Promise(r => setTimeout(r, 100));
                    assert.ok((await p.$eval('.ux-dialog', e => e.innerText)).includes('前往'), 'help results have 前往 buttons');
                    row.shots.push(await shoot('help-search'));
                    await p.keyboard.press('Escape');
                    await new Promise(r => setTimeout(r, 80));
                    assert.equal(await p.$$eval('.ux4-mask', a => a.length), 0, 'help modal closed via Escape');

                    // Nodes icon-only view controls (3 icon buttons with aria labels, no text view bar).
                    await go('nodes');
                    assert.ok(await p.$('button[aria-label="列表视图"]'), 'list icon button');
                    assert.ok(await p.$('button[aria-label="卡片视图"]') || await p.$('button[aria-label="双列卡片视图"]'), 'card icon button');
                    assert.ok(await p.$('button[aria-label="隐藏服务器地址"]'), 'eye icon button');
                    const nodeHeaderText = await p.$eval('.ux-body', e => e.innerText);
                    assert.doesNotMatch(nodeHeaderText, /当前视图：/);
                    await p.click('button[aria-label="隐藏服务器地址"]');
                    await new Promise(r => setTimeout(r, 80));
                    assert.doesNotMatch(await p.$eval('.ux-body', e => e.innerText), /sample2\.invalid/);
                    await p.click('button[aria-label="显示服务器地址"]').catch(() => {});

                    // Rules page preset tab has no 建议代理 tags; rule edit keyboard trap + Escape.
                    await go('rules');
                    await button('合集库（内置 + 定制）', '.ux-body');
                    assert.doesNotMatch(await p.$eval('.ux-body', e => e.innerText), /建议代理|建议直连/);
                    await button('分流规则', '.ux-body');
                    const editBtns = await p.$$('.ux-body button');
                    let clickedEdit = false;
                    for (const b of editBtns) {
                        const t = await p.evaluate(x => x.innerText.trim(), b);
                        if (t === '编辑') { await b.click(); clickedEdit = true; break; }
                    }
                    assert.ok(clickedEdit, 'rule 编辑 button clicked');
                    await p.waitForSelector('.ux-dialog');
                    assert.match(await p.$eval('.ux-dialog', e => e.innerText), /IPv4 动作/);
                    await p.keyboard.press('Tab');
                    assert.ok(await p.evaluate(() => document.activeElement && !!document.activeElement.closest('.ux-dialog')), 'Tab trapped in dialog');
                    await p.keyboard.press('Escape');
                    await new Promise(r => setTimeout(r, 100));
                    assert.equal(await p.$$eval('.ux4-mask', a => a.length), 0, 'rule modal closed via Escape');

                    // Narrow 380px viewport reflow on core pages.
                    await p.setViewport({ width: 380, height: 760, deviceScaleFactor: 1 });
                    for (const h of ['home', 'rules', 'dns', 'nodes', 'system']) {
                        await go(h);
                        const m = await p.evaluate(() => {
                            const body = document.querySelector('.ux-body'), panel = document.querySelector('#fss4-workspace');
                            const pr = panel.getBoundingClientRect();
                            const offenders = [...document.querySelectorAll('#fss4-workspace *')].filter(el => {
                                if (!el.getClientRects().length) return false;
                                const r = el.getBoundingClientRect();
                                return r.width > 0 && (r.right > pr.right + 2 || r.left < pr.left - 2);
                            }).length;
                            return { over: body.scrollWidth - body.clientWidth, offenders };
                        });
                        assert.ok(m.over <= 2 && m.offenders === 0, prefix + ' 380px product overflow on ' + h + ': ' + JSON.stringify(m));
                    }
                    await go('home');
                    row.shots.push(await shoot('compact-home'));
                    await p.setViewport({ width: 760, height: 880, deviceScaleFactor: 1 });

                    assertReadOnlyObservation(state.requests);
                    assert.deepEqual(errors, [], prefix + ' browser errors: ' + errors.slice(0, 3).join(' | '));
                    report.cases.push(row);
                    console.log('PASS', prefix, 'routes=' + row.routes.length + ' screenshots=' + row.shots.length);
                } catch (ex) {
                    row.shots.push(await shoot('failure'));
                    console.error('FAIL CASE', prefix, p.url(), '\nERRORS:', errors.slice(0, 5), '\nBODY:', (await p.evaluate(() => document.body.innerText)).slice(-700));
                    throw ex;
                } finally {
                    await p.close();
                }
            }
        }
        fs.writeFileSync(path.join(output, 'ux-evidence.json'), JSON.stringify(report, null, 2));
        console.log('ux-evidence.json written to ' + output);
    } finally {
        await browser.close();
        server.close();
    }
}
module.exports = { snapshot };
if (require.main === module) run().catch(e => { console.error(e); process.exit(1); });
