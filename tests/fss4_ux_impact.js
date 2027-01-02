// PR 0 (#316) impact & power confirm contracts. Frontend runs everywhere; shell parity/restart cases run on Linux.
'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const vm = require('node:vm');
const {createMiniWindow} = require('./fss4_dom_harness.js');
const FUX = require('../fancyss/res/fss4-ux.js');
const S = require('../fancyss/res/fss4-shunt-rules.js');
const D = require('../fancyss/res/fss4-dualstack.js');
const Nav = require('../fancyss/res/fss4-nav.js');
const DNSC = require('../fancyss/res/fss4-dns-config.js');

const manifest = {};
vm.runInNewContext(fs.readFileSync(require.resolve('../fancyss/res/shunt_manifest.json.js'), 'utf8'), manifest);
vm.runInNewContext(fs.readFileSync(require.resolve('../fancyss/res/fss4-ux-tasks.js'), 'utf8'), {window: {Fss4UX: FUX}, console});
vm.runInNewContext(fs.readFileSync(require.resolve('../fancyss/res/fss4-ux-paths.js'), 'utf8'), {window: {Fss4UX: FUX}, console});

FUX.register(u => { u.state.nodes = function () { return u.win.fixtureNodes || []; }; });

const mainNodes = Array.from({length: 10}, (_, i) => ({
    id: String(i + 1), uid: 'N:u' + (i + 1), identity: 'i' + (i + 1), source: 'local',
    name: ['香港', '东京', '新加坡', '洛杉矶', '台北', '伦敦', '台中', '大阪', '纽约', '新西兰'][i],
    type: '4', shunt: true, front: true
}));
const encodedRules = S.base64EncodeUtf8(JSON.stringify([
    {id: 'net', preset: 'netflix', target_node_id: '2', enabled: '1', ipv6_mode: 'inherit'},
    {id: 'ai', preset: 'ai', target_node_id: '4', enabled: '1', ipv6_mode: 'inherit'},
    {id: 'yt', preset: 'youtube', target_node_id: '3', enabled: '0', ipv6_mode: 'node', ipv6_node_id: '4'}
]));

function baseDb(overrides) {
    return Object.assign({
        ss_basic_mode: '7', ss_basic_enable: '1', ss_basic_status: '1', ssconf_basic_node: '1',
        ss_basic_shunt_default_node: '1', ss_basic_shunt_default_node_identity: 'i1',
        ss_basic_shunt_unified: '1', ss_basic_shunt_ingress_mode: '2',
        ss_basic_shunt_rules: encodedRules, ss_basic_shunt_custom_presets: S.base64EncodeUtf8('[]'),
        ss_basic_proxy_ipv6: '1', ss_basic_dns_plan: '1', ss_basic_shunt_rule_ts: '1'
    }, overrides || {});
}

function makeEnv(opts = {}) {
    opts = opts || {};
    const {win, doc, scheduler} = createMiniWindow({hash: opts.hash || '#home'});
    win.crypto = crypto.webcrypto;
    win.Fss4Nav = Nav; win.Fss4ShuntRules = S; win.Fss4Dualstack = D;
    win.SHUNT_PRESET_MANIFEST = manifest.SHUNT_PRESET_MANIFEST || [];
    win.requestAnimationFrame = fn => fn();
    win.scrollTo = () => {};
    win.db_ss = baseDb(opts.db);
    win.db_fss = {fss_data_schema: String(opts.schema || '1')};
    win.fixtureNodes = opts.nodes || mainNodes;
    doc.createElementNS = (ns, tag) => doc.createElement(tag);

    const calls = [], pendingConfirms = [], previews = [], warnings = [];
    win.console = {log() {}, error() {}, warn(msg) { warnings.push(String(msg)); }};
    let clientSeq = 0;
    win.Fss4Transport = {
        observe: async function () { return null; },
        createRouterTransport() {
            const cid = ++clientSeq;
            return {
                id: cid, closed: false,
                close() { this.closed = true; },
                getVersions() { return {}; },
                probeChannel() { return {ok: true}; },
                nativeAction(verb, data) {
                    calls.push({verb, data, clientId: cid});
                    if (verb === 'preview') {
                        previews.push(data);
                        const r = {state: 'ready', writes: 0, requestId: data.requestId, action: data.action};
                        if (opts.previewReload !== undefined) r.reload = opts.previewReload;
                        return Promise.resolve(r);
                    }
                    if (verb === 'confirm') {
                        return new Promise(resolve => { pendingConfirms.push({resolve, data}); });
                    }
                    if (verb === 'query') return Promise.resolve({requestId: data.requestId, state: 'running'});
                    return Promise.resolve({});
                }
            };
        }
    };
    const mount = doc.createElement('div');
    doc.body.appendChild(mount);
    const u = FUX.create(win, mount);
    u.readSnapshot = (w, ok) => ok(win.db_ss, win.db_fss);
    u.render();
    const buttons = (root) => Array.prototype.slice.call((root || doc).querySelectorAll('button'));
    const byText = (text, root) => {
        const b = buttons(root).find(x => x.textContent === text || x.getAttribute('aria-label') === text);
        assert.ok(b, 'button missing: ' + text + ' in ' + (root || doc).textContent.slice(-300));
        return b;
    };
    return {u, win, doc, scheduler, calls, pendingConfirms, previews, warnings, buttons, byText};
}

const flush = (ms = 15) => new Promise(r => setTimeout(r, ms));

function testPureImpact() {
    const env = makeEnv();
    const st = env.u.state;
    for (const enable of ['1', '0']) {
        for (const mode of ['7', '2']) {
            const ctx = {enable, mode, presetUsed: true};
            for (const action of ['device', 'list', 'family', 'exit', 'mode', 'manualFailover']) {
                assert.equal(st.impactOf(action, {}, ctx), enable === '1' ? 'restart' : 'none', action + ' enable=' + enable);
            }
            assert.equal(st.impactOf('preset', {}, Object.assign({}, ctx, {presetUsed: false})), 'none');
            assert.equal(st.impactOf('upstreams', {apply: false}, ctx), 'none');
            assert.equal(st.impactOf('upstreams', {apply: true}, ctx), enable === '1' ? 'restart' : 'none');
            assert.equal(st.impactOf('restart', {}, ctx), enable === '1' ? 'restart' : 'none');
            assert.equal(st.impactOf('power', {enable: '0'}, ctx), 'off');
            assert.equal(st.impactOf('power', {enable: '1'}, ctx), 'restart');
            for (const quiet of ['preferences', 'order', 'checks', 'schedule', 'performance', 'subDefaults',
                'ruleSchedule', 'speedSchedule', 'profile', 'batchNodes', 'localNode', 'removeNode']) {
                assert.equal(st.impactOf(quiet, {}, ctx), 'none', quiet + ' must not reload');
            }
        }
        assert.equal(st.impactOf('rule', {}, {enable, mode: '7'}), enable === '1' ? 'restart' : 'none');
        assert.equal(st.impactOf('rule', {}, {enable, mode: '2'}), 'none');
    }
    assert.equal(st.impactOf('preset', {}, {enable: '1', mode: '7', presetUsed: true}), 'restart');
    assert.equal(st.impactOf('preset', {}, {enable: '1', mode: '7', presetUsed: false}), 'none');
    assert.equal(st.impactOf('dns', {}, {}), 'dns');

    assert.equal(st.impactCopy('restart', {}).before, '保存后重启插件，网络会短暂中断');
    assert.equal(st.impactCopy('restart', {}).task, '插件正在重启，网络可能短暂中断');
    assert.equal(st.impactCopy('restart', {count: 3}).before, '保存后插件会重启 3 次，网络会多次短暂中断');
    assert.equal(st.impactCopy('restart', {directRestart: true}).before, '重启插件，网络会短暂中断');
    assert.equal(st.impactCopy('dns', {}).before, '保存后重载 DNS，域名解析可能短暂中断');
    assert.equal(st.impactCopy('dns', {}).task, '正在重载 DNS');
    assert.equal(st.impactCopy('off', {}).before, '所有设备将不再使用代理，网络会短暂中断。');
    assert.equal(st.impactCopy('idle', {}).before, '插件未启用，设置会在启用后生效');

    assert.equal(env.u.impactLine('order', {}), null);
    const rl = env.u.impactLine('list', {});
    assert.ok(rl && rl.getAttribute('data-impact') === 'restart' && rl.textContent === '保存后重启插件，网络会短暂中断');
    const idleLine = env.u.impactLine('list', {}, {enable: '0'});
    assert.ok(idleLine && idleLine.getAttribute('data-impact') === 'idle' && idleLine.textContent === '插件未启用，设置会在启用后生效');

    const fsObj = env.u.formState('impact-test', () => ({v: 1}));
    fsObj.update(d => { d.v = 2; });
    const barWrap = env.u.saveBar(fsObj, {impact: 'restart', onSave() {}});
    const bar = barWrap.querySelector('.ux-savebar');
    assert.ok(bar, 'savebar rendered when dirty');
    const imp = bar.querySelector('[data-impact="restart"]');
    assert.ok(imp && imp.textContent === '保存后重启插件，网络会短暂中断');
    assert.equal(bar.querySelector('button.primary').textContent, '保存并生效');
    const side = bar.querySelector('.ux-savebar-side');
    assert.ok(side.children[0] === imp, 'impact line placed above action buttons');
    const barWrap2 = env.u.saveBar(fsObj, {impact: 'none', onSave() {}});
    assert.ok(!barWrap2.querySelector('.ux-impact-note'), 'no disconnect note when impact is none');
    assert.equal(barWrap2.querySelector('button.primary').textContent, '保存');
    const css = fs.readFileSync(require.resolve('../fancyss/res/fss4-ux.css'), 'utf8');
    assert.match(css, /\.ux4 \.ux-actions\s*\{[^}]*flex-wrap:\s*wrap/);
    assert.match(css, /@media\(max-width:600px\)[\s\S]*\.ux-savebar-side/);
}

async function testPowerConfirmThreeEntries() {
    // Entry 1: direct openPower (top bar / tools search), cancel and Escape both keep plugin running.
    {
        const env = makeEnv();
        let savedCount = 0;
        env.u.state.openPower({onSuccess() { savedCount++; }});
        assert.equal(env.calls.filter(c => c.verb === 'preview').length, 1, 'only preview sent on power click');
        assert.equal(env.calls.filter(c => c.verb === 'confirm').length, 0, 'no confirm before user click');
        await flush();
        const top = env.u.currentModal();
        assert.ok(top.textContent.indexOf('停用插件？') >= 0, 'confirm title present');
        assert.ok(top.textContent.indexOf('所有设备将不再使用代理，网络会短暂中断。') >= 0, 'confirm body present');
        const okBtn = env.byText('停用', top);
        assert.ok(String(okBtn.className).indexOf('danger') >= 0, 'danger button class on stop');
        env.byText('取消', top).click();
        assert.equal(env.calls.filter(c => c.verb === 'confirm').length, 0, 'cancel sends zero confirm');
        assert.equal(env.u.modalDepth(), 0, 'modal closed after cancel');

        env.u.state.openPower();
        await flush();
        (env.doc._listeners || []).filter(l => l.type === 'keydown').forEach(l => l.fn({key: 'Escape', preventDefault() {}, stopPropagation() {}}));
        await flush();
        assert.equal(env.calls.filter(c => c.verb === 'confirm').length, 0, 'Esc sends zero confirm');
        assert.equal(env.u.modalDepth(), 0, 'Esc closes confirm modal');
        assert.equal(savedCount, 0, 'plugin still running');
    }

    // Entry 2: runtime modal button (cancelLabel 取消, returns to runtime modal on cancel, 停用 submits once).
    {
        const env = makeEnv();
        env.u.state.openRuntimeModal();
        env.byText('停用插件', env.u.currentModal()).click();
        assert.equal(env.calls.filter(c => c.verb === 'preview').length, 1);
        await flush();
        assert.equal(env.u.modalDepth(), 2, 'confirm stacked above runtime modal');
        const top = env.u.currentModal();
        assert.ok(top.textContent.indexOf('停用插件？') >= 0);
        env.byText('取消', top).click();
        assert.equal(env.calls.filter(c => c.verb === 'confirm').length, 0);
        assert.equal(env.u.modalDepth(), 1);
        assert.ok(env.u.currentModal().textContent.indexOf('运行状态') >= 0, 'cancel returns to runtime modal');

        env.byText('停用插件', env.u.currentModal()).click();
        await flush();
        assert.equal(env.u.modalDepth(), 2);
        env.byText('停用', env.u.currentModal()).click();
        await flush();
        assert.equal(env.calls.filter(c => c.verb === 'confirm').length, 1, 'exactly one confirm after clicking 停用');
        const card = env.doc.querySelector('[data-ux-task-float]');
        assert.ok(card && card.parentNode === env.doc.body, 'task card mounted directly on body');
        assert.equal(card.querySelector('.ux-tf-title').textContent, '正在停用插件');
        assert.equal(card.querySelector('.ux-tf-sub').textContent, '正在停用插件，网络可能短暂中断');
        env.u.closeAllModals();
        env.u.progress.dismiss();
    }

    // Entry 3: stacked modal (maintenance stop-before-update dialog) cancel 返回修改 returns to opening modal.
    {
        const env = makeEnv();
        env.u.modal('更新核心前需要先停用插件。', env.u.note('更新核心前需要先停用插件。', 'warn'), [
            env.u.cancel(),
            env.u.btn('停用插件', function () { env.u.state.openPower(); }, 'danger')
        ]);
        env.byText('停用插件', env.u.currentModal()).click();
        await flush();
        const top = env.u.currentModal();
        assert.ok(top.textContent.indexOf('停用插件？') >= 0);
        env.byText('返回修改', top).click();
        assert.equal(env.calls.filter(c => c.verb === 'confirm').length, 0);
        assert.ok(env.u.currentModal().textContent.indexOf('更新核心前需要先停用插件。') >= 0, 'returned to opening modal');
        env.u.closeAllModals();
    }

    // Enabling never prompts confirmation and shows impact in task card.
    {
        const env = makeEnv({db: {ss_basic_enable: '0'}});
        env.u.state.openPower();
        await flush();
        assert.equal(env.u.modalDepth(), 0, 'enable opens zero confirmation modals');
        assert.equal(env.calls.filter(c => c.verb === 'confirm').length, 1, 'enable confirm sent once automatically');
        const card = env.doc.querySelector('[data-ux-task-float]');
        assert.ok(card.querySelector('.ux-tf-sub').textContent.indexOf('短暂中断') >= 0);
        env.u.progress.dismiss();
    }

    // Static check: maintenance update dialog uses 停用插件 and calls openPower; tools title uses 插件开关.
    const maintSrc = fs.readFileSync(require.resolve('../fancyss/res/fss4-ux-maintenance.js'), 'utf8');
    assert.ok(maintSrc.indexOf('停用服务') < 0, 'maintenance copy updated to 停用插件');
    assert.ok(maintSrc.indexOf('S.openPower(') >= 0, 'maintenance uses shared openPower');
}

async function testPreviewReloadAndRestartHints() {
    for (const item of [
        {action: 'restart', params: {}, ctx: {directRestart: true}},
        {action: 'exit', params: {target: '2', front: ''}, ctx: {}}
    ]) {
        const env = makeEnv({previewReload: 'yes'});
        const pre = env.u.impactLine(item.action, item.params, item.ctx);
        assert.ok(pre && pre.getAttribute('data-impact') === 'restart', 'pre-click impact line shown for ' + item.action);
        env.u.state.nativeAction({action: item.action, params: item.params, confirm: false, title: '测试操作'});
        await flush();
        assert.equal(env.u.modalDepth(), 0, 'no confirmation modal for ' + item.action);
        assert.equal(env.calls.filter(c => c.verb === 'confirm').length, 1);
        const card = env.doc.querySelector('[data-ux-task-float]');
        assert.ok(card && card.querySelector('.ux-tf-sub').textContent === '插件正在重启，网络可能短暂中断');
        env.u.progress.dismiss();
    }

    {
        const env = makeEnv({previewReload: 'no'});
        env.u.state.nativeAction({action: 'order', params: {before: '1,2,3', after: '2,1,3'}, confirm: false});
        await flush();
        const card = env.doc.querySelector('[data-ux-task-float]');
        assert.equal(card.querySelector('.ux-tf-sub').textContent, '正在保存');
        assert.ok(card.textContent.indexOf('短暂中断') < 0, 'order task card has no disconnect text');
        assert.equal(env.u.impactLine('order', {}), null);
        env.u.progress.dismiss();
    }

    // Preview reload overrides pre-click estimate and warns console (service stopped elsewhere -> reload=no).
    {
        const env = makeEnv({previewReload: 'no'});
        // Force pre-click estimate to restart via explicit impact hint while service actually stopped elsewhere.
        env.u.state.nativeAction({action: 'device', params: {op: 'default', row: {mode: '0'}}, confirm: false, impact: 'restart'});
        await flush();
        const card = env.doc.querySelector('[data-ux-task-float]');
        assert.equal(card.querySelector('.ux-tf-sub').textContent, '正在保存');
        assert.equal(env.warnings.length, 1, 'mismatch logged via console.warn');
        env.u.progress.dismiss();
    }

    // Missing reload field (mixed version frontend/backend): fall back to frontend estimate without warning.
    {
        const env = makeEnv();
        env.u.state.nativeAction({action: 'list', params: {blackDomain: ['a.example.com']}, confirm: false});
        await flush();
        const card = env.doc.querySelector('[data-ux-task-float]');
        assert.equal(card.querySelector('.ux-tf-sub').textContent, '插件正在重启，网络可能短暂中断');
        assert.equal(env.warnings.length, 0);
        env.u.progress.dismiss();
    }

    // Multi-step failure message names completed count and failed step, and keeps pending edits notice.
    {
        const failing = makeEnv({previewReload: 'yes'});
        failing.u.state.nativeAction({action: 'family', params: {}, confirm: false, stepInfo: {index: 2, total: 2},
            onFailure() { failing.failed = true; }});
        await flush();
        const pc = failing.pendingConfirms[0];
        assert.ok(pc, 'confirm sent in failing fixture');
        pc.resolve({requestId: pc.data.requestId, action: 'family', error: 'INVALID_REQUEST', state: 'failed', writes: 1});
        await flush();
        const fcard = failing.doc.querySelector('[data-ux-task-float]');
        assert.ok(fcard.textContent.indexOf('已完成 1 步，第 2 步失败') >= 0, 'multi-step failure card title: ' + fcard.textContent.slice(0, 160));
        assert.ok(fcard.textContent.indexOf('已完成步骤已生效，未执行的修改仍保留在页面上。') >= 0);
        assert.equal(failing.failed, true);
        failing.u.progress.dismiss();
    }
}

function actionKeys(action, schema, upstreamKeys) {
    switch (action) {
        case 'preferences': return 'ss_basic_row ss_basic_node_cards ss_basic_noserver ss_basic_qrcode ss_basic_tablet ss_basic_dragable'.split(' ');
        case 'order': return ['fss_node_order'];
        case 'speedSchedule': return 'ss_basic_lt_cru_opts ss_basic_lt_cru_time ss_basic_latency_val ss_basic_enable'.split(' ');
        case 'ruleSchedule': return 'ss_basic_rule_update ss_basic_rule_update_time ss_basic_gfwlist_update ss_basic_chnlist_update ss_basic_chnroute_update ss_basic_enable'.split(' ');
        case 'upstreams': return upstreamKeys.slice();
        case 'subDefaults': return 'ssr_subscribe_mode ss_basic_hy2_up_speed ss_basic_hy2_dl_speed ss_basic_hy2_tfo_switch ss_basic_hy2_cg_opt ss_basic_sub_ai ss_basic_sub_node_log ss_basic_sub_keep_info_node ss_basic_online_links_proxy ss_basic_online_ua ss_basic_exclude ss_basic_include ss_adv_sub ss_basic_node_update ss_basic_node_update_day ss_basic_node_update_hr ss_subprof_ids'.split(' ');
        case 'checks': return 'ss_basic_status_mode ss_basic_interval ss_failover_s5 ss_basic_furl ss_basic_curl'.split(' ');
        case 'schedule': return 'ss_reboot_check ss_basic_week ss_basic_day ss_basic_inter_min ss_basic_inter_hour ss_basic_inter_day ss_basic_inter_pre ss_basic_custom ss_basic_time_hour ss_basic_time_min ss_basic_enable'.split(' ');
        case 'performance': return 'ss_basic_mcore ss_basic_tfo ss_basic_shunt_hot_reload ss_basic_xray_node_hot_switch ss_basic_nonetcheck ss_basic_nochnipcheck ss_basic_nofrnipcheck ss_basic_noruncheck ss_basic_mode ss_basic_shunt_unified'.split(' ');
        default: {
            let k = ('ss_basic_mode ss_basic_enable ss_basic_shunt_unified ss_basic_shunt_ingress_mode ss_basic_shunt_default_node ' +
                'ss_basic_shunt_default_node_identity ss_basic_shunt_default_dialer_node ss_basic_shunt_default_dialer_node_identity ' +
                'ss_basic_shunt_rules ss_basic_shunt_custom_presets ss_basic_proxy_ipv6 ss_basic_proxy_ipv6_outbound ' +
                'ss_basic_proxy_ipv6_node ss_basic_dns_plan ssconf_basic_node').split(' ');
            if (String(schema) === '2') k = k.concat(['fss_node_current', 'fss_node_current_identity', 'fss_node_order']);
            if (action === 'rule' || action === 'preset') k.push('ss_basic_shunt_rule_ts');
            if (action === 'device' || action === 'list' || action === 'family') {
                k = k.concat('ss_basic_udpall ss_wan_white_ip ss_wan_white_domain ss_wan_black_ip ss_wan_black_domain ss_basic_block_quic ss_basic_dns_hijack'.split(' '));
            }
            if (action === 'family') {
                k = k.concat('ss_basic_proxy_ipv6_node_identity ss_basic_proxy_ipv6_priority ss_basic_block_webrtc ss_basic_block_webrtc_action ss_basic_block_webrtc_node ss_basic_block_webrtc_node_identity ss_basic_block_webrtc_ports ss_basic_block_webrtc_ipv6'.split(' '));
            }
            return k;
        }
    }
}

async function testShellParityAndRestartCounts(impactOf) {
    if (process.platform !== 'linux') return;
    const cp = require('node:child_process');
    const path = require('node:path');
    const hash = v => crypto.createHash('sha256').update(v).digest('hex');
    const b64json = v => Buffer.from(JSON.stringify(v)).toString('base64');
    const upstreamKeys = cp.execFileSync('/bin/sh', ['-c', '. ./fancyss/scripts/ss_fss4_upstreams.sh && ux_upstreams_keys'], {encoding: 'utf8'}).trim().split(/\s+/);

    // Part 1: direct real shell ux_configure $reload comparison across full matrix.
    const tmp = fs.mkdtempSync('/tmp/fss4-ux-impact-cfg-');
    try {
        fs.mkdirSync(path.join(tmp, 'root/koolshare/res'), {recursive: true});
        fs.mkdirSync(path.join(tmp, 'root/koolshare/webs'), {recursive: true});
        fs.mkdirSync(path.join(tmp, 'root/koolshare/ss'), {recursive: true});
        fs.mkdirSync(path.join(tmp, 'root/koolshare/scripts'), {recursive: true});
        fs.copyFileSync('fancyss/res/shunt_manifest.json.js', path.join(tmp, 'root/koolshare/res/shunt_manifest.json.js'));
        fs.writeFileSync(path.join(tmp, 'root/koolshare/webs/Module_shadowsocks.asp'), 'var PKG_TYPE="full"\nvar PKG_ARCH="hnd_v8"\n');
        fs.writeFileSync(path.join(tmp, 'root/koolshare/ss/ssconfig.sh'), '#!/bin/sh\nexit 0\n', {mode: 0o755});
        fs.writeFileSync(path.join(tmp, 'root/koolshare/ss/xray.json'), '{"outbounds":[],"routing":{"rules":[]}}\n');
        fs.writeFileSync(path.join(tmp, 'root/koolshare/scripts/ss_node_shunt.sh'), 'fss_shunt_unified_identity_matches() { :; }\n');

        const defaults = Object.fromEntries((DNSC.FIELD_INVENTORY || []).map(f => [f.key, f.defaultValue]));
        const baseKv = Object.assign({}, defaults, {
            ss_basic_mode: '7', ss_basic_enable: '1', ss_basic_status: '1',
            ss_basic_shunt_unified: '1', ss_basic_shunt_ingress_mode: '2',
            ss_basic_shunt_default_node: '1', ss_basic_shunt_default_node_identity: 'id-a',
            ss_basic_shunt_default_dialer_node: '', ss_basic_shunt_default_dialer_node_identity: '',
            ss_basic_shunt_rules: b64json([
                {id: 'netflix', preset: 'netflix', target_node_id: '1', target_node_identity: 'id-a', enabled: '1', ipv6_mode: 'inherit'},
                {id: 'ai', preset: 'ai', target_node_id: '2', target_node_identity: 'id-b', enabled: '1', ipv6_mode: 'inherit'}
            ]),
            ss_basic_shunt_rule_ts: '1', ss_basic_proxy_ipv6: '0', ss_basic_dns_plan: '1',
            ssconf_basic_node: '1', fss_data_schema: '2',
            fss_node_current: '1', fss_node_current_identity: 'id-a', fss_node_order: '1,2,3'
        });
        const nodes = {};
        [['1', 'id-a'], ['2', 'id-b'], ['3', 'id-c']].forEach(([id, ident]) => {
            const raw = Buffer.from(JSON.stringify({_schema: 2, _id: id, _identity: ident, _uid: 'local:' + ident, type: '4', server: 'n' + id + '.invalid', port: 443})).toString('base64');
            baseKv['fss_node_' + id] = raw;
            nodes[id] = {id, uid: 'local:' + ident, identity: ident, source: 'local', blob: hash(raw)};
        });

        const unrefPreset = 'custom_' + '1'.repeat(24);
        const refPreset = 'custom_' + '2'.repeat(24);
        const customEntry = (id, domain) => ({id, label: 'Group ' + id.slice(-3), description: '', policy: 'proxy',
            domain_b64: Buffer.from(domain).toString('base64'), ip_b64: ''});
        const presetKv = Object.assign({}, baseKv, {ss_basic_shunt_custom_presets: b64json([customEntry(unrefPreset, 'old.example')])});

        const cases = [];
        for (const enable of ['1', '0']) {
            for (const mode of ['7', '2']) {
                const kv = Object.assign({}, baseKv, {ss_basic_enable: enable, ss_basic_mode: mode});
                cases.push({action: 'exit', params: {target: nodes['2'], front: ''}, ctx: {enable, mode}, kv});
                cases.push({action: 'mode', params: {mode: '7', ingress: '2', target: nodes['2'], front: ''}, ctx: {enable, mode}, kv});
                cases.push({action: 'list', params: {blackDomain: ['blk.example']}, ctx: {enable, mode}, kv});
                cases.push({action: 'device', params: {op: 'default', row: {mode: 'follow', port: 'all', udp: '1', quic: '1'}}, ctx: {enable, mode}, kv});
                cases.push({action: 'family', params: {page: 'dual', enabled: '1', outbound: 'follow', priority: '', target: ''}, ctx: {enable, mode}, kv});
                cases.push({action: 'rule', params: {id: 'netflix', op: 'edit', ipv4: {target: nodes['2'], front: ''}, ipv6: null}, ctx: {enable, mode}, kv});
                cases.push({action: 'preset', params: {op: 'edit', id: unrefPreset, label: 'Group ' + unrefPreset.slice(-3), description: '', policy: 'proxy', domains: ['full:new.example'], ips: []},
                    ctx: {enable, mode, presetUsed: false}, kv: presetKv, kvMut: {ss_basic_enable: enable, ss_basic_mode: mode}});
            }
            cases.push({action: 'upstreams', params: {route: 'china', fields: {ss_basic_chng: '2'}, apply: true}, ctx: {enable}, kv: Object.assign({}, baseKv, {ss_basic_enable: enable}), expectCfgFail: enable === '0'});
            cases.push({action: 'upstreams', params: {route: 'china', fields: {ss_basic_chng: '2'}}, ctx: {enable}, kv: Object.assign({}, baseKv, {ss_basic_enable: enable})});
            cases.push({action: 'preferences', params: {row: '16', node_cards: '1', qrcode: '0', tablet: '1', noserver: '1', dragable: '0'}, ctx: {enable}, kv: Object.assign({}, baseKv, {ss_basic_enable: enable})});
            cases.push({action: 'checks', params: {ss_basic_interval: '4'}, ctx: {enable}, kv: Object.assign({}, baseKv, {ss_basic_enable: enable})});
            // Restart and power branches.
            cases.push({action: 'restart', params: {}, ctx: {enable}, kv: Object.assign({}, baseKv, {ss_basic_enable: enable}),
                expectFault: enable === '0' ? 'SERVICE_NOT_READY' : null});
            cases.push({action: 'power', params: {enable: '0', target: ''}, ctx: {enable}, kv: Object.assign({}, baseKv, {ss_basic_enable: enable}),
                expectFault: enable === '0' ? 'REPLAN' : null});
            cases.push({action: 'power', params: {enable: '1', target: nodes['1']}, ctx: {enable}, kv: Object.assign({}, baseKv, {ss_basic_enable: enable}),
                expectFault: enable === '1' ? 'REPLAN' : null});
        }

        // Referenced preset edit: reload yes only when enabled and mode 7.
        for (const enable of ['1', '0']) {
            for (const mode of ['7', '2']) {
                const kv = Object.assign({}, baseKv, {ss_basic_enable: enable, ss_basic_mode: mode,
                    ss_basic_shunt_custom_presets: b64json([customEntry(refPreset, 'old.example')]),
                    ss_basic_shunt_rules: b64json([
                        {id: 'netflix', preset: refPreset, target_node_id: '1', target_node_identity: 'id-a', enabled: '1', ipv6_mode: 'inherit'}
                    ])});
                cases.push({action: 'preset', params: {op: 'edit', id: refPreset, label: 'Group ' + refPreset.slice(-3), description: '', policy: 'proxy', domains: ['full:new.example'], ips: []},
                    ctx: {enable, mode, presetUsed: true}, kv});
            }
        }

        const wire = cases.map(c => {
            const kv = Object.assign({}, c.kv, c.kvMut || {});
            return {action: c.action, schema: 2, kv, input: {params: c.params}, keys: actionKeys(c.action, 2, upstreamKeys)};
        });
        fs.writeFileSync(path.join(tmp, 'cases.json'), JSON.stringify(wire));

        for (const shell of [['sh'], ['busybox', 'ash']]) {
            const out = cp.execFileSync(shell[0], shell.slice(1).concat(['tests/fss4_ux_impact_reload.sh', tmp]), {
                encoding: 'utf8', timeout: 90000
            });
            const rows = out.trim().split('\n').filter(Boolean).map(l => JSON.parse(l));
            assert.equal(rows.length, wire.length, 'shell returned all cases for ' + shell.join(' '));
            let okCount = 0;
            for (let i = 0; i < cases.length; i++) {
                const r = rows[i];
                assert.equal(r.i, i);
                const spec = cases[i];
                if (spec.expectFault) {
                    assert.equal(r.result.fault, spec.expectFault, 'case ' + i + ' expected fault ' + spec.expectFault + ' got ' + JSON.stringify(r.result));
                    continue;
                }
                if (spec.expectCfgFail) {
                    assert.ok(r.result && r.result.cfgFail, 'case ' + i + ' upstreams apply when stopped must be rejected: ' + JSON.stringify(r.result));
                    continue;
                }
                assert.ok(r.result && (r.result.reload === 'yes' || r.result.reload === 'no'),
                    'case ' + i + ' ' + spec.action + ' reload result: ' + JSON.stringify(r.result));
                const imp = impactOf(spec.action, spec.params, spec.ctx);
                assert.equal(r.result.reload === 'yes', imp === 'restart' || imp === 'off',
                    'case ' + i + ' ' + spec.action + ' ctx=' + JSON.stringify(spec.ctx) + ' shellReload=' + r.result.reload + ' impact=' + imp);
                okCount++;
            }
            assert.ok(okCount >= 30, 'shell verified count ' + okCount + ' via ' + shell.join(' '));
        }
    } finally {
        if (!process.env.KEEP_IMPACT_TMP) fs.rmSync(tmp, {recursive: true, force: true}); else console.error('KEPT_TMP=' + tmp);
    }

    // Part 2: real authenticated RPC workspace.preview returns reload field matching $reload.
    const {fixture} = require('./fss4_retarget');
    const rpcBase = (x, action) => {
        const s = x.env.readDbus();
        const keys = actionKeys(action, s.fss_data_schema, upstreamKeys);
        return hash(keys.map(k => (s[k] == null ? '' : s[k]) + '\n').join(''));
    };
    for (const enable of ['1', '0']) {
        const x = fixture('impact-rpc-preview-' + enable, 2);
        fs.mkdirSync(x.env.dir + '/koolshare/scripts', {recursive: true});
        x.put('/koolshare/scripts/ss_node_shunt.sh', 'fss_shunt_unified_identity_matches() { :; }\n');
        x.env.writeDbus(Object.assign({}, x.env.readDbus(), {ss_basic_enable: enable, ss_basic_status: enable === '1' ? '1' : '0'}));
        if (enable === '0') { x.put('/proc/net/tcp', ''); x.put('/proc/net/tcp6', ''); }
        const t = x.payload.after;
        const curNode = x.payload.before;
        const rpcCases = [
            ['restart', {}],
            ['exit', {target: t, front: ''}],
            ['power', enable === '1' ? {enable: '0', target: ''} : {enable: '1', target: curNode}],
            ['preferences', {row: '16', node_cards: '1', qrcode: '0', tablet: '1', noserver: '1', dragable: '0'}]
        ];
        if (enable === '0') rpcCases.push(['list', {blackDomain: ['blk2.example']}]);
        for (const [action, params] of rpcCases) {
            const reqId = 'UX_' + crypto.randomBytes(12).toString('hex');
            const data = {requestId: reqId, schema: 2, action, base: rpcBase(x, action), params};
            const r = await x.client.nativeAction('preview', data);
            if (action === 'restart' && enable === '0') {
                assert.equal(r.error, 'SERVICE_NOT_READY');
                continue;
            }
            assert.equal(r.state, 'ready', 'rpc preview ' + action + ' enable=' + enable + ': ' + JSON.stringify(r));
            assert.ok(r.reload === 'yes' || r.reload === 'no', 'rpc preview has reload: ' + JSON.stringify(r));
            assert.equal(r.writes, 0);
            const imp = impactOf(action, params, {enable});
            assert.equal(r.reload === 'yes', imp === 'restart' || imp === 'off', 'rpc reload matches impactOf for ' + action);
        }
        x.client.close();
    }

    // Part 3: real ssconfig.sh restart counts. preferences and order -> 0 restarts; upstreams apply:true -> exactly 1 restart and applied.
    {
        const x = fixture('impact-zero-restarts', 2);
        const {env} = x;
        const original = env.readDbus();
        const ops = [
            ['preferences', {row: '16', node_cards: '1', qrcode: '0', tablet: '1', noserver: '1', dragable: '0'}],
            ['order', {before: '1,2,3', after: '2,1,3', binding: hash(['1', '2', '3'].map(id => hash(original['fss_node_' + id])).join(','))}]
        ];
        for (const [action, params] of ops) {
            const data = {requestId: 'UX_' + crypto.randomBytes(12).toString('hex'), schema: 2, action, base: rpcBase(x, action), params};
            const pv = await x.client.nativeAction('preview', data);
            assert.equal(pv.state, 'ready', action + ' preview: ' + JSON.stringify(pv));
            assert.equal(pv.reload, 'no');
            const res = await x.client.nativeAction('confirm', data);
            assert.equal(res.state, 'saved', action + ' saved: ' + JSON.stringify(res));
        }
        assert.equal(fs.existsSync(env.dir + '/restarts'), false, '0 real ssconfig.sh restart for preferences and order');
        x.client.close();
    }
    {
        const engine = 'chinadns-ng', plan = '1', key = 'ss_basic_chng', file = '/tmp/chinadns_ng.conf';
        const cfg = 'china-dns udp://223.5.5.5?count=0?life=0\ntrust-dns tcp://8.8.8.8\n';
        const strategy = 'chnlist-first';
        const {env, put, client} = fixture('impact-one-restart', 2);
        const defaults = Object.fromEntries((DNSC.FIELD_INVENTORY || []).map(f => [f.key, f.defaultValue]));
        fs.mkdirSync(env.dir + '/tmp', {recursive: true});
        fs.mkdirSync(env.dir + '/proc/33/fd', {recursive: true});
        put('/proc/33/comm', engine + '\n');
        put('/proc/33/stat', ['33', '(' + engine + ')', ...Array(19).fill(1), 123].join(' ') + '\n');
        put('/proc/33/cmdline', [engine, '-C', file, ''].join('\0'));
        fs.symlinkSync('/koolshare/bin/' + engine, env.dir + '/proc/33/exe');
        for (const inode of [3, 4]) fs.symlinkSync('socket:[' + inode + ']', env.dir + '/proc/33/fd/' + inode);
        fs.appendFileSync(env.dir + '/proc/net/tcp', '2: 00000000:1EE9 0:0 0A 0 0 0 0 0 3\n');
        put('/proc/net/udp', '0: 00000000:1EE9 0:0 07 0 0 0 0 0 4\n');
        put('/proc/net/udp6', '');
        put(file, cfg + strategy + '\n');
        put('/original', cfg + strategy + '\n');
        put('/updated', cfg + 'default-tag gfw\n');
        put('/koolshare/ss/ssconfig.sh', [
            '#!/bin/sh', 'set -e', '[ "$1" = restart ]', 'cd "$FSS4_TEST_ROOT"', 'echo restart >> restarts',
            'for i in 22 33; do awk \'{$22=$22+1;print}\' proc/$i/stat > proc/$i/next; mv proc/$i/next proc/$i/stat; done',
            'if [ "$(dbus get ' + key + ')" = 2 ]; then', '  cp updated .' + file, 'else', '  cp original .' + file, 'fi', ''
        ].join('\n'));
        const db = Object.assign({}, env.readDbus(), defaults, {ss_basic_enable: '1', ss_basic_status: '1', ss_basic_dns_plan: plan, ss_basic_chng: '3'});
        env.writeDbus(db);
        env.writeDnsState({plan, daemon: engine, port: 7913, udp_ok: true, tcp_ok: true, query_ok: true});
        const context = 'ss_basic_mode ss_basic_shunt_unified ss_basic_shunt_default_node ss_basic_shunt_default_node_identity ss_basic_proxy_ipv6 ss_basic_proxy_ipv6_outbound'.split(' ');
        const base = hash(DNSC.FIELD_KEYS.concat(context).map(k => (db[k] || '') + '\n').join(''));
        const wire = {requestId: 'UX_' + crypto.randomBytes(12).toString('hex'), schema: 2, action: 'upstreams', base,
            params: {route: 'china', fields: {ss_basic_chng: '2'}, apply: true}};
        const pv = await client.nativeAction('preview', wire);
        assert.equal(pv.state, 'ready', 'upstreams preview: ' + JSON.stringify(pv));
        assert.equal(pv.reload, 'yes');
        assert.equal(fs.existsSync(env.dir + '/restarts'), false);
        assert.equal(fs.existsSync(env.dir + '/restarts'), false, 'preview writes 0 restarts');
        const res = await client.nativeAction('confirm', wire);
        assert.equal(res.state, 'applied', 'upstreams apply:true reaches applied: ' + JSON.stringify(res));
        assert.equal(fs.readFileSync(env.dir + '/restarts', 'utf8'), 'restart\n', 'exactly 1 real restart');
        assert.equal(impactOf('upstreams', wire.params, {enable: '1'}), 'restart');
        client.close();
    }
}

async function main() {
    testPureImpact();
    await testPowerConfirmThreeEntries();
    await testPreviewReloadAndRestartHints();
    const shellEnv = makeEnv();
    await testShellParityAndRestartCounts(shellEnv.u.state.impactOf);
    console.log('PASS fss4_ux_impact: impactOf matrix, impactLine/saveBar, power 3-entry confirm, preview reload override, multi-step failure' +
        (process.platform === 'linux' ? ', real shell $reload parity & real restart counts' : ''));
}

main().catch(e => { console.error(e); process.exit(1); });
