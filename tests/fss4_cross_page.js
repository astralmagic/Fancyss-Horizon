// #93 — ordered rules, ACL scope and node identity across the actual ASP controllers.
// nav-frontend runs this on each staged package, in a fresh offline context per scenario.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {stage3, exerciseStage3} = require('./fss4_stage3_browser.js');
const {phase3, exercisePhase3} = require('./fss4_phase3_cross_page.js');

function loadAssets(dir) {
    const read = file => fs.readFileSync(path.join(dir, file), 'utf8');
    const asp = read('webs/Module_shadowsocks.asp');
    const names = ['network', 'shunt-rules', 'node-editor', 'acl-editor', 'dualstack'];
    const scripts = Array.from(asp.matchAll(/src="\/res\/(fss4-[\w-]+\.js)"/g), m => read('res/' + m[1]));
    scripts.push(read('res/shunt_manifest.json.js'));
    const pages = Array.from(asp.matchAll(/<script[^>]*id="fss4-([\w-]+)-page-script"[^>]*>([\s\S]*?)<\/script>/g))
        .filter(m => names.includes(m[1]));
    assert.deepEqual(pages.map(m => m[1]), names, 'ASP controllers in document order');
    const html = names.map(name => {
        const start = asp.indexOf('<div id="fss4-' + name + '-root"');
        const mount = asp.slice(start).match(/^[^\r\n]*\r?\n(?:[\t ]*<div[^\r\n]*<\/div>\s*?\r?\n)+[\t ]*<\/div>/);
        assert.ok(start >= 0 && mount, 'Missing mount ' + name);
        return mount[0];
    }).join('\n');
    return {html, scripts, controllers: pages.map(m => m[2])};
}

function seedPage({arch, edition}) {
    window.PKG_TYPE = edition;
    window.PKG_ARCH = arch;
    window.PKG_NAME = 'fancyss';
    window.is_fss4_nav_enabled = () => false;
    window.writeCount = 0;
    const stop = () => { window.writeCount++; throw Error('Unexpected write or transport'); };
    for (const name of ['push_data', 'push_data_ws', 'dummy_script', 'save', 'fetch', 'XMLHttpRequest']) window[name] = stop;

    const enc = x => btoa(JSON.stringify(x));
    const rules = [
        {id: 'r_nf', enabled: '1', source: 'builtin', preset: 'netflix', target_node_id: '2', target_node_identity: 'u2',
            dialer_node_id: '3', dialer_node_identity: 'u3', ipv6_mode: 'node', ipv6_node_id: '4', ipv6_node_identity: 'u4'},
        {id: 'r_ai', enabled: '1', source: 'builtin', preset: 'ai', target_node_id: '2', target_node_identity: 'u2', ipv6_mode: 'inherit'}
    ];
    window.db_ss = {
        ss_basic_enable: '1', ss_basic_mode: '7', ss_basic_proxy_ipv6: '1', ss_basic_proxy_ipv6_outbound: 'node',
        ss_basic_proxy_ipv6_node: '5', ss_basic_proxy_ipv6_node_identity: 'u5', ss_basic_proxy_ipv6_priority: 'override',
        ss_basic_shunt_default_node: '1', ss_basic_shunt_rules: enc(rules), ss_basic_dns_plan: '1'
    };
    window.db_fss = {fss_data_schema: '2', fss_node_current: '1', fss_node_current_identity: 'u1', fss_node_order: '1,2,3,4,5,6'};
    for (const id of db_fss.fss_node_order.split(',')) {
        db_fss['fss_node_' + id] = enc({
            _id: id, _schema: 2, _source: 'subscribe', _profile_id: 'A', _identity: 'u' + id, name: 'Demo-' + id,
            type: '4', xray_prot: 'vless', server: 'demo.invalid', port: '443', mode: '2',
            xray_uuid: '00000000-0000-4000-8000-000000000000', xray_network: 'tcp', xray_network_security: 'tls'
        });
    }
    window.db_acl = {
        ss_acl_default_mode: '0', ss_acl_default_mode_format: '2', ss_acl_default_ports: '80,443',
        ss_acl_default_udp: '0', ss_acl_default_quic: '1', ss_acl_match_1: 'ip_mac', ss_acl_ip_1: '192.0.2.26',
        ss_acl_mac_1: '02:00:00:00:00:26', ss_acl_name_1: 'TV', ss_acl_mode_1: '7',
        ss_acl_port_1: '80,443', ss_acl_udp_1: '0', ss_acl_quic_1: '1'
    };
    window.snapshot = () => JSON.stringify([db_ss, db_fss, db_acl]);
    window.beforeDb = snapshot();
}

function exercise(id) {
    const check = (ok, msg) => { if (!ok) throw Error(id + ': ' + msg); };
    const control = (attr, value) => document.querySelector('[data-fss4-' + attr + '="' + value + '"]');
    const click = (attr, value) => {
        const button = control(attr, value);
        check(button && !button.disabled, 'Missing or disabled ' + value);
        button.click();
    };
    const select = (key, value) => {
        const field = control('ds-field', key);
        field.value = value;
        check(field.value === value, 'Unavailable ' + key);
        field.dispatchEvent(new Event('change', {bubbles: true}));
    };
    for (const name of ['network', 'shunt_rules', 'node_editor', 'acl_editor', 'dualstack']) {
        window['fss4_' + name + '_sync_from_dbus']();
    }
    const changes = field => session.listDrafts().filter(d => d.selected && d.field === field);
    if (id.startsWith('rules-')) {
        const list = Fss4ShuntRulesPage, dual = Fss4DualstackPage;
        list.show('rules');
        dual.show('editor');
        const order = page => page.getManager().getRules().map(r => r.id).join();
        check(order(list) === 'r_nf,r_ai' && order(dual) === order(list), 'initial rule order');
        if (id === 'rules-delete') {
            select('rule_pick', 'r_nf');
            select('ipv4_target', '6');
            click('sr-action', 'delete-rule');
            check(order(list) === 'r_ai' && order(dual) === 'r_ai', 'removed rule still present');
            const choices = [...control('ds-field', 'rule_pick').options];
            check(!choices.some(o => o.value === 'r_nf'), 'removed rule still selectable');
            check(!dual.getManager().stageRuleToDraft().ok, 'stale editor accepted deleted rule');
        } else {
            if (id === 'rules-order') click('sr-action', 'move-down');
            check(order(list) === (id === 'rules-order' ? 'r_ai,r_nf' : 'r_nf,r_ai'), 'list order');
            select('rule_pick', 'r_nf');
            select('ipv4_target', '6');
            click('ds-action', 'editor-stage');
            check(list.getManager().getRules().find(r => r.id === 'r_nf').target_node_id === '6', 'reverse sync');
        }
        const pending = changes('ss_basic_shunt_rules');
        check(pending.length === 1, 'expected one selected rules intent');
        const rows = JSON.parse(atob(pending[0].after));
        check(rows.map(r => r.id).join() === order(list), 'staged order diverged from list');
        if (id !== 'rules-delete') {
            const nf = rows.find(r => r.id === 'r_nf');
            check(nf.target_node_id === '6' && nf.ipv6_node_id === '4' && nf.dialer_node_id === '3', 'unexpected path');
        }
    } else if (id.startsWith('acl-')) {
        const network = () => Fss4NetworkPage.getCenter();
        const editor = () => Fss4AclEditorPage.getEditor();
        const counts = () => [
            editor().getViewModel().rows.length,
            network().getViewModel('devices').devices.filter(d => d.kind === 'row').length
        ].join();
        Fss4NetworkPage.show('devices');
        Fss4AclEditorPage.show('acl');
        check(counts() === '1,1', 'initial ACL');
        const rtc = () => {
            network().setDraftWebrtc({enabled: true, action: 'block'});
            check(network().getDraftDiff().dirty, 'WebRTC edit failed');
        };
        if (id === 'acl-live') rtc();
        click('acl-action', 'delete-row');
        click('acl-action', 'confirm-scope');
        check(counts() === '0,0', 'last exception removed but summary stale');
        if (id === 'acl-live') {
            check(network().getDraftDiff().dirty, 'lost WebRTC draft');
        } else {
            if (id === 'acl-reset') rtc();
            click('acl-action', 'reset-draft');
            check(counts() === '1,1', 'reset left a stale override');
            check(network().getDraftDiff().dirty === (id === 'acl-reset'), 'WebRTC draft changed');
            network().resetDraft();
            fss4_network_sync_from_dbus();
            fss4_acl_editor_sync_from_dbus();
            check(counts() === '1,1' && !network().getDraftDiff().dirty && !editor().getDraftDiff().dirty, 'reload');
        }
    } else {
        const edit = q => Fss4NodeEditorPage.show('#config?' + q);
        const store = () => Fss4NodeEditorPage.getStore();
        if (id === 'node-reopen') {
            edit('uid=A%3Au2');
            check(store().getViewModel().uid === 'A:u2', 'node lookup');
            store().setField('name', 'Review-A');
            check(store().stageToDraft().ok, 'rename');
            edit('uid=A%3Au2');
            check(store().getViewModel().fields.name === 'Review-A', 'lost staged name');
            store().setField('name', 'Review-B');
            check(store().stageToDraft().ok, 'second rename');
            const pending = changes('fss4_node_draft_2');
            check(pending.length === 1 && pending[0].before === 'Demo-2' && pending[0].after.includes('Review-B'), 'node intent');
        } else {
            edit('uid=gone%3Au2' + (id === 'uid-reuse' ? '&locator=2' : ''));
            check(store().getViewModel().mode === 'not_found', 'recycled locator accepted');
            check(!store().stageToDraft().ok && !changes('fss4_node_draft_2').length, 'invalid edit staged');
        }
    }
    check(writeCount === 0 && beforeDb === snapshot(), 'unexpected write or DBus mutation');
    check(changes('ss_basic_dns_plan').length === 1, 'unrelated DNS draft lost');
}

const scenarios = [
    'rules-control', 'rules-order', 'rules-delete',
    'acl-control', 'acl-live', 'acl-reset',
    'uid-missing', 'uid-reuse', 'node-reopen'
];

async function runCrossPage(browser, dir, arch, edition) {
    const assets = loadAssets(dir);
    const passed = [];
    assert.equal(new Set([...scenarios, ...phase3, ...stage3]).size, 47);
    for (const id of [...scenarios, ...phase3, ...stage3]) {
        const context = await browser.createBrowserContext();
        try {
            const page = await context.newPage();
            const errors = [];
            page.on('pageerror', e => errors.push(e.message));
            await page.setOfflineMode(true);
            await page.setContent('<!doctype html><meta charset="UTF-8"><body>' + assets.html + '</body>');
            await page.evaluate(seedPage, {arch, edition});
            for (const content of assets.scripts) await page.addScriptTag({content});
            await page.evaluate(() => {
                window.session = Fss4Drafts.createDraftSession({
                    schema: 2, kv: {...db_ss, ...db_fss}, baseRevision: 12, savedRevision: 12, loadedRevision: 12
                });
                session.setFieldDraft('ss_basic_dns_plan', '2');
                window.fss4_draft_is_active = () => true;
                window.fss4_draft_get_session = () => session;
            });
            for (const content of assets.controllers) await page.addScriptTag({content});
            await page.evaluate(stage3.includes(id) ? exerciseStage3 : phase3.includes(id) ? exercisePhase3 : exercise, id);
            assert.deepEqual(errors, [], id);
            passed.push(id);
            console.log('CROSS-PAGE PASS', arch, edition, id);
        } finally {
            await context.close();
        }
    }
    assert.equal(passed.length, 47);
    return passed;
}

module.exports = {runCrossPage};
