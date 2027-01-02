// UX refactor tests for canonical home / rules pages, path map, rule editor and runtime modal.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const {createMiniWindow} = require('./fss4_dom_harness.js');
const UX = require('../fancyss/res/fss4-ux.js');
const S = require('../fancyss/res/fss4-shunt-rules.js');
const D = require('../fancyss/res/fss4-dualstack.js');
const Nav = require('../fancyss/res/fss4-nav.js');

const manifest = {};
vm.runInNewContext(fs.readFileSync(require.resolve('../fancyss/res/shunt_manifest.json.js'), 'utf8'), manifest);
const encoded = a => S.base64EncodeUtf8(JSON.stringify(a));
const mainNodes = Array.from({length: 10}, (_, i) => ({
    id: String(i + 1), uid: 'N:u' + (i + 1), identity: 'i' + (i + 1), source: 'local',
    name: ['香港', '东京', '新加坡', '洛杉矶', '台北', '伦敦', '台中', '大阪', '纽约', '新西兰'][i],
    type: '4', shunt: true, front: true
}));
const defaults = [
    {id: 'net', preset: 'netflix', target_node_id: '2', enabled: '1', ipv6_mode: 'inherit'},
    {id: 'ai', preset: 'ai', target_node_id: '4', enabled: '1', ipv6_mode: 'inherit'},
    {id: 'yt', preset: 'youtube', target_node_id: '3', enabled: '0', ipv6_mode: 'node', ipv6_node_id: '4'}
];
const customPreset = {
    id: 'custom_abc123', label: '我的流媒体', description: '流媒体域名', policy: 'proxy',
    domain_b64: S.base64EncodeUtf8('example-stream.com\nvideo.example'), ip_b64: '', site_count: 2, ip_count: 0
};

UX.register(u => {
    u.state.nodes = () => u.win.fixtureNodes;
});
vm.runInNewContext(fs.readFileSync(require.resolve('../fancyss/res/fss4-ux-paths.js'), 'utf8'), {
    window: {Fss4UX: UX}
});

const BANNED = ['预检', 'reload', '回读', '事务', 'ACL', '草稿', '建议代理', '建议直连', '建议动作',
    '路径预估', '测试路径', '已取消', '合并', '不再', '旧版', '统一出口', 'view=classic'];

function assertCleanCopy(node, label) {
    const text = node.textContent || '';
    for (const w of BANNED) assert.ok(text.indexOf(w) === -1, label + ' contains banned copy ' + w + ' in: ' + text.slice(0, 200));
    const links = node.querySelectorAll('a[href]');
    for (let i = 0; i < links.length; i++) {
        assert.ok(String(links[i].getAttribute('href') || '').indexOf('view=classic') === -1, 'view=classic link found');
    }
}

function setup(opts = {}) {
    const {win, doc, scheduler} = createMiniWindow({hash: opts.hash || '#home'});
    if (opts.observe) {
        win.Fss4Transport = {observe: opts.observe};
        win.Fss4Overview = require('../fancyss/res/fss4-overview');
    }
    win.crypto = require('node:crypto').webcrypto;
    win.Fss4Nav = Nav;
    win.Fss4ShuntRules = S;
    win.Fss4Dualstack = D;
    win.SHUNT_PRESET_MANIFEST = manifest.SHUNT_PRESET_MANIFEST;
    const rules = opts.rules || defaults;
    win.db_ss = Object.assign({
        ss_basic_mode: '7', ss_basic_enable: '1', ssconf_basic_node: '1',
        ss_basic_shunt_default_node: '1', ss_basic_shunt_unified: '1',
        ss_basic_shunt_rules: encoded(rules),
        ss_basic_shunt_custom_presets: encoded(opts.customPresets || [customPreset]),
        ss_basic_proxy_ipv6: '1', ss_basic_shunt_ingress_mode: '2',
        ss_basic_proxy_ipv6_priority: 'override', ss_basic_dns_plan: '1',
        ss_acl_default_mode: 'follow', ss_acl_ip_1: '192.168.1.20', ss_acl_mac_2: 'aa:bb:cc:00:00:02'
    }, opts.overrides || {});
    win.fixtureNodes = opts.nodes || mainNodes;
    doc.createElementNS = (ns, tag) => doc.createElement(tag);
    win.requestAnimationFrame = fn => fn();
    win.scrollTo = () => {};
    const mount = doc.createElement('div');
    doc.body.appendChild(mount);
    const u = UX.create(win, mount);

    function buttons(root) { return Array.prototype.slice.call((root || doc).getElementsByTagName('button')); }
    function byText(text, root) {
        const b = buttons(root).find(x => (x.getAttribute('aria-label') || x.textContent) === text || x.textContent === text);
        assert.ok(b, 'Missing button "' + text + '" in ' + (root || doc.body).textContent.slice(-400));
        return b;
    }
    function field(key) {
        const f = doc.getElementById('ux-' + key) || doc.querySelector('[data-ux-field="' + key + '"]');
        assert.ok(f, 'Missing field ' + key);
        return f;
    }
    function set(key, val, event = 'change') {
        const f = field(key);
        if (f.type === 'checkbox') f.checked = val;
        else f.value = val;
        const l = f._listeners.filter(x => x.type === event);
        assert.ok(l.length, key + ' listener for ' + event);
        l.forEach(x => x.fn({target: f, currentTarget: f}));
    }
    function h2() { return mount.querySelector('h2') ? mount.querySelector('h2').textContent : ''; }
    function masks() { return Array.prototype.slice.call(doc.querySelectorAll('.ux4-mask')); }
    function topModalText() { const m = masks(); return m.length ? m[m.length - 1].textContent : ''; }
    function footer() { return mount.querySelector('.ux-footer'); }
    function go(page, params) { u.go(page, params); scheduler.advance(0); }

    return {u, doc, win, mount, scheduler, buttons, byText, field, set, h2, masks, topModalText, footer, go};
}

function assertAclLine(mount, expected) {
    const lines = mount.querySelectorAll('.uxp-acl-line');
    assert.ok(lines.length === 1, 'one ACL summary line expected');
    assert.equal(lines[0].textContent, expected);
}

// 1. Registration & canonical rendering; non-canonical pages rejected.
{
    const {u, mount, h2, footer, byText} = setup();
    assert.equal(h2(), '网络概览');
    assert.ok(typeof u.state.openPathMap === 'function');
    assert.ok(typeof u.state.openRuntimeModal === 'function');
    assert.ok(typeof u.state.openRuleEditor === 'function');
    assert.equal(u.compat(), null);
    assert.equal(footer().hidden, true, 'clean home footer hidden');
    assertCleanCopy(mount, 'home');
    u.go('rules');
    assert.equal(h2(), '分流规则');
    assert.equal(footer().hidden, true, 'clean rules footer hidden');
    assertCleanCopy(mount, 'rules');
    assert.throws(() => u.page('status', () => null), /Non-canonical page registration/);
    assert.throws(() => u.page('home', () => null), /Duplicate page/);
}

// 2. Home device summary exact line and 详情 navigation; default direct variant.
{
    const {u, mount, byText, go} = setup();
    assertAclLine(mount, '当前模式：默认走代理，例外设备：2');
    byText('详情', mount).click();
    assert.equal(u.route(), 'devices');
    const second = setup({overrides: {ss_acl_default_mode: '0'}});
    assertAclLine(second.mount, '当前模式：默认直连，例外设备：2');
    second.u.state.aclPreview = () => ({defaultRow: {raw: {mode: '0'}, effective: {mode: 0}}, rows: [{name: '电视'}, {name: '平板'}, {name: '电脑'}]});
    second.u.render();
    assertAclLine(second.mount, '当前模式：默认直连，例外设备：3');
    second.u.state.aclPreview = () => ({defaultRow: {raw: {mode: '0'}, effective: {mode: 7}}, rows: [{name: '电视'}]});
    second.u.render();
    assertAclLine(second.mount, '当前模式：默认走代理，例外设备：1');
}

// 3. Home rule rows clean, single 路径图 button, path map stack & close.
{
    const {u, mount, buttons, byText, h2, masks, topModalText} = setup();
    assert.equal(buttons(mount).filter(b => b.textContent === '路径图').length, 1);
    assert.equal(buttons(mount).filter(b => b.textContent === '管理规则').length, 1);
    assert.equal(buttons(mount).filter(b => b.textContent === '编辑').length, 3);
    assertCleanCopy(mount, 'home rows');

    byText('路径图', mount).click();
    assert.equal(masks().length, 1);
    assert.equal(masks()[0].getElementsByTagName('h2')[0].textContent, '网络路径图');
    assert.ok(topModalText().includes('从上到下依次匹配，命中即走该层出口。'));
    assert.ok(topModalText().includes('优先直连名单'));
    assert.ok(topModalText().includes('强制代理名单'));
    assertCleanCopy(masks()[0], 'pathMap');

    // IPv6 family toggle re-renders in same modal (mask count unchanged).
    byText('IPv6', masks()[0]).click();
    assert.equal(masks().length, 1);
    assert.equal(masks()[0].getElementsByTagName('h2')[0].textContent, '网络路径图');
    byText('IPv4', masks()[0]).click();

    const editBtns = buttons(masks()[0]).filter(b => b.textContent === '修改出口');
    assert.equal(editBtns.length, 2, '修改出口 shown for enabled rules');
    editBtns[0].click();
    assert.equal(masks().length, 2, 'rule editor pushed on top of path map');
    assert.ok(topModalText().includes('编辑规则'));
    byText('取消', masks()[1]).click();
    assert.equal(masks().length, 1, 'cancel pops rule modal back to path map');
    assert.equal(masks()[0].getElementsByTagName('h2')[0].textContent, '网络路径图');

    // Change exit through stacked rule editor + mocked nativeAction returning to pathMap with fresh exit.
    const calls = [];
    u.state.nativeAction = function (spec) {
        calls.push(spec);
        if (spec.params.op === 'edit') {
            const list = JSON.parse(S.base64DecodeUtf8(u.win.db_ss.ss_basic_shunt_rules));
            const item = list.find(x => x.id === spec.params.id);
            if (item && spec.params.ipv4 && typeof spec.params.ipv4.target === 'object') {
                item.target_node_id = spec.params.ipv4.target.id;
                item.target_node_uid = spec.params.ipv4.target.uid;
                item.target_node_identity = spec.params.ipv4.target.identity;
            }
            u.win.db_ss.ss_basic_shunt_rules = encoded(list);
        }
        u.close(); // mock nativeAction closes the editor layer on verified success
        if (spec.onSuccess) spec.onSuccess();
    };
    buttons(masks()[0]).filter(b => b.textContent === '修改出口')[0].click();
    assert.equal(masks().length, 2);
    setFieldOnModal('shunt_rule_target', '5');
    byText('保存并生效', masks()[1]).click();
    assert.equal(calls.length, 1);
    assert.equal(masks().length, 1, 'after save returns to single pathMap modal');
    const netRow = masks()[0].querySelectorAll('.uxp-map-branch').filter(n => n.getAttribute('data-rid') === 'net')[0];
    assert.ok(netRow.textContent.includes('台北'), 'pathMap exit label refreshed after save: ' + netRow.textContent);
    u.close();

    function setFieldOnModal(key, val) {
        const f = u.win.document.getElementById('ux-' + key);
        assert.ok(f, 'field ' + key);
        f.value = val;
        f._listeners.filter(x => x.type === 'change').forEach(x => x.fn({target: f, currentTarget: f}));
    }
}

// 4. Path map 更换 exit button stacks openExit and refreshes path map; footer 去管理规则 navigates.
{
    const {u, doc, mount, byText, set, masks} = setup();
    u.state.openPathMap();
    byText('IPv6', masks()[0]).click();
    assertCleanCopy(masks()[0], 'pathMap IPv6');
    byText('IPv4', masks()[0]).click();
    byText('更换', masks()[0]).click();
    assert.equal(masks().length, 2);
    assert.ok(masks()[1].textContent.includes('未命中出口'));
    set('shunt_default_target', '3');
    u.state.nativeAction = function (spec) {
        u.win.db_ss.ss_basic_shunt_default_node = spec.params.target.id;
        u.win.db_ss.ss_basic_shunt_default_node_identity = spec.params.target.identity;
        u.close();
        if (spec.onSuccess) spec.onSuccess();
    };
    byText('保存并生效', masks()[1]).click();
    assert.equal(masks().length, 1, 'back to pathMap after openExit save');
    assert.ok(masks()[0].textContent.includes('新加坡'), 'pathMap Layer 4 refreshed to 新加坡');
    byText('去管理规则', masks()[0]).click();
    assert.equal(u.route(), 'rules');
    assert.equal(masks().length, 0, '去管理规则 closes all modals');
}

// 5. Rules page tabs, summary bar, inline default-exit bar and non-shunt mode browsing.
{
    const {u, mount, byText, h2} = setup({hash: '#rules', overrides: {ss_basic_shunt_unified: '0'}});
    assert.equal(h2(), '分流规则');
    assert.ok(mount.textContent.includes('当前模式：') && mount.textContent.includes('未命中出口：'));
    assert.ok(mount.textContent.includes('请先确认默认出口后再修改规则'));
    byText('确认默认出口', mount).click();
    assert.ok(mount.ownerDocument.body.textContent.includes('保存并生效'));
    u.closeAllModals();

    // Non-shunt mode does not block browsing/editing with modal interception.
    const s2 = setup({hash: '#rules', overrides: {ss_basic_mode: '2', ss_basic_enable: '0'}});
    assert.ok(s2.mount.textContent.includes('当前为单节点模式，规则保存备用'));
    s2.byText('编辑', s2.mount).click();
    assert.ok(s2.topModalText().includes('编辑规则'));
    assert.ok(s2.topModalText().includes('保存'));
}

// 6. Legacy #library hash resolution & rules tab / params.preset consumption.
{
    const resolved = Nav.resolveRoute('#library');
    assert.equal(resolved.pageId, 'shunt-rules');
    assert.ok(resolved.canonicalHash === '#rules' || resolved.fullHash.indexOf('#rules') === 0);
    assert.equal(resolved.params.tab, 'presets');
    const {u, win, mount, byText} = setup({hash: '#library'});
    assert.equal(u.route(), 'rules');
    assert.ok(mount.textContent.includes('内置合集'));
    // Locate preset from rule row ⋯ menu -> 查看合集 switches to presets tab with preset highlight.
    u.go('rules');
    byText('⋯', mount).click();
    byText('查看合集', mount).click();
    assert.equal(u.route(), 'rules');
    assert.equal(u.params().tab, undefined, 'tab param consumed');
    assert.equal(u.params().preset, undefined, 'preset param consumed');
    const highlighted = mount.querySelectorAll('.uxp-preset-card.uxp-current');
    assert.ok(highlighted.length >= 1, 'preset card highlighted from preset param');
}

// 7. Rule editor: backend edit whitelist (no preset change on edit, no v6 direct), single rule nativeAction for v4+v6, clean footer hidden.
{
    const {u, mount, byText, field, set, topModalText, footer} = setup();
    byText('编辑', mount).click();
    assert.equal(u.state.nativeAction, undefined);
    assert.equal(u.win.document.getElementById('ux-shunt_rule_source'), null, 'existing rule edit keeps saved preset (backend edit schema)');
    assert.ok(topModalText().includes('合集详情'));
    set('shunt_rule_action', 'direct');
    assert.equal(u.win.document.getElementById('ux-shunt_rule_target'), null, 'IPv4 target hidden for direct');
    set('shunt_rule_action', 'proxy');
    set('shunt_rule_target', '5');
    set('shunt_rule_ipv6_mode', 'node');
    set('shunt_rule_ipv6_node', '6');
    assert.ok(topModalText().includes('合集详情'));
    assertCleanCopy(u.win.document.querySelector('.ux4-mask'), 'rule editor');

    const captured = [];
    u.state.nativeAction = function (spec) {
        captured.push(spec);
        spec.onSuccess();
    };
    byText('保存并生效', u.win.document.querySelector('.ux4-mask')).click();
    assert.equal(captured.length, 1, 'nativeAction called once for dual-stack rule edit');
    assert.equal(u.win.document.querySelectorAll('.ux4-mask').length, 1, 'rule edit save opens no preview modal layer');
    const spec = captured[0];
    assert.equal(spec.action, 'rule');
    assert.equal(spec.confirm, false);
    assert.equal(spec.label, '保存并生效');
    assert.equal(spec.params.op, 'edit');
    assert.equal(spec.params.id, 'net');
    assert.equal(spec.params.ipv4.target.id, '5');
    assert.equal(spec.params.ipv6.mode, 'node');
    assert.equal(spec.params.ipv4.front, '', 'changing landing preserves inherited front');
    assert.equal(spec.params.ipv6.target.id, '6');
    assert.equal(spec.params.preset, undefined, 'edit omits preset per backend schema');
    assert.equal(u.items().length, 0, 'no session paths drafts created');
    u.close();
    assert.equal(footer().hidden, true);
}

{
    const c = setup({rules:[{...defaults[0], source:'custom', preset:'', custom_b64:S.base64EncodeUtf8('example.org')}]});
    c.byText('编辑', c.mount).click();
    c.set('shunt_rule_target', '5');
    c.set('shunt_rule_dialer', 'NONE');
    assert.doesNotMatch(c.topModalText(), /请选择合集/);
    const sent = [];
    c.u.state.nativeAction = spec => sent.push(spec.params);
    c.byText('保存并生效', c.masks()[0]).click();
    assert.equal(sent[0].ipv4.front,'NONE');
    assert.equal(sent[0].preset, undefined);
}
{
    const c = setup({rules:[{...defaults[0], dialer_node_id:'3', dialer_node_identity:'original-identity'}]});
    c.byText('编辑', c.mount).click();
    c.set('shunt_rule_target','5');
    assert.equal(c.byText('保存并生效', c.masks()[0]).disabled,true, 'reused front number cannot silently rebind');
    c.set('shunt_rule_dialer','3');
    assert.equal(c.byText('保存并生效', c.masks()[0]).disabled,false);
}
// 8. Stopped / non-shunt rule save uses label 保存 and confirm:false.
{
    const {u, mount, byText, set} = setup({overrides: {ss_basic_enable: '0'}});
    u.state.addRule('openai');
    set('shunt_rule_target', '2');
    const captured = [];
    u.state.nativeAction = function (spec) { captured.push(spec); };
    byText('保存', u.win.document.querySelector('.ux4-mask')).click();
    assert.equal(captured.length, 1);
    assert.equal(captured[0].confirm, false);
    assert.equal(captured[0].label, '保存');
    assert.equal(captured[0].params.op, 'new');
    assert.equal(captured[0].params.preset, 'openai');
    u.closeAllModals();
}

// 9. Presets tab: cards, no 建议*, search focus, custom preset editor, delete rules, filter, openPresetEditor.
{
    const {u, mount, byText, field, set, doc} = setup();
    u.go('rules', {tab: 'presets'});
    assert.equal(u.params().tab, undefined);
    assert.ok(mount.textContent.includes('内置合集'));
    assert.ok(mount.textContent.includes('定制合集'));
    assert.ok(mount.textContent.includes('1 / 24 组'));
    assert.ok(byText('添加规则', mount));
    assert.ok(byText('定位已引用规则', mount));
    assert.ok(byText('添加为分流规则', mount));
    assert.ok(byText('编辑合集', mount));
    assertCleanCopy(mount, 'presets tab');

    // Search input updates list container only and preserves input node/focus.
    const input = field('preset_search');
    input.value = 'openai';
    input._listeners.filter(x => x.type === 'input').forEach(x => x.fn({target: input}));
    assert.equal(field('preset_search'), input, 'same search input kept');
    const cards = mount.querySelectorAll('.uxp-preset-card');
    assert.equal(cards.length, 1);
    assert.ok(cards[0].textContent.includes('OpenAI'));

    // Custom preset editor: no 建议动作, save unreferenced preset uses confirm:false + label 保存.
    input.value = '';
    input._listeners.filter(x => x.type === 'input').forEach(x => x.fn({target: input}));
    byText('编辑合集', mount).click();
    assert.ok(!doc.getElementById('ux-shunt_custom_policy'));
    assertCleanCopy(doc.querySelector('.ux4-mask'), 'custom preset editor');
    field('shunt_custom_desc').value = '流媒体与视频内容';
    const calls = [];
    u.state.nativeAction = spec => { calls.push(spec); };
    byText('保存', doc.querySelector('.ux4-mask')).click();
    assert.equal(calls.length, 1);
    assert.equal(calls[0].action, 'preset');
    assert.equal(calls[0].confirm, false);
    assert.equal(calls[0].params.policy, 'proxy');
    u.closeAllModals();

    const delBtn = mount.querySelector('[data-ux-field="delete_custom_' + customPreset.id + '"]');
    assert.ok(delBtn, 'unreferenced custom preset has delete button');
    const delCalls = [];
    u.state.nativeAction = spec => { delCalls.push(spec); };
    delBtn.click();
    assert.equal(delCalls.length, 1, 'delete dispatches preset spec');
    assert.equal(delCalls[0].confirm, true, 'deleting custom preset keeps explicit confirm:true');
    assert.equal(delCalls[0].params.op, 'delete');
    u.closeAllModals();

    // Unreferenced custom preset shows 删除; referenced one shows plain muted text instead.
    const refCustom = setup({customPresets: [customPreset], rules: [
        {id: 'c1', preset: customPreset.id, target_node_id: '2', enabled: '1', ipv6_mode: 'inherit'}
    ]});
    refCustom.go('rules', {tab: 'presets'});
    assert.ok(refCustom.mount.textContent.includes('被 1 条规则引用，暂不可删除'));
    assert.equal(refCustom.buttons(refCustom.mount).filter(b => b.textContent === '删除').length, 0);
    assertCleanCopy(refCustom.mount, 'referenced custom preset');
    refCustom.byText('编辑合集', refCustom.mount).click();
    refCustom.field('shunt_custom_desc').value = '更新后的描述';
    assert.ok(refCustom.byText('保存并生效', refCustom.doc.querySelector('.ux4-mask')));
    refCustom.u.state.nativeAction = spec => { refCustomPresetSpec = spec; };
    let refCustomPresetSpec = null;
    refCustom.byText('保存并生效', refCustom.doc.querySelector('.ux4-mask')).click();
    assert.ok(refCustomPresetSpec);
    assert.equal(refCustomPresetSpec.action, 'preset');
    assert.equal(refCustomPresetSpec.confirm, false, 'referenced & running preset save is silent confirm:false');
    refCustom.u.closeAllModals();

    // 定位已引用规则 switches to rules tab and highlights rule row.
    byText('定位已引用规则', mount).click();
    assert.ok(mount.querySelector('.uxp-rule-row.uxp-current'));
}

// 10. openExit / openMode / openPower labels and nativeAction contracts.
{
    const {u, doc, mount, byText, set} = setup();
    u.state.openExit();
    assert.equal(byText('保存并生效', doc.querySelector('.ux4-mask')).textContent, '保存并生效');
    assert.ok(!doc.querySelector('.ux4-mask').textContent.includes('预检'));
    assertCleanCopy(doc.querySelector('.ux4-mask'), 'openExit');
    set('shunt_default_target', '2');
    const calls = [];
    u.state.nativeAction = spec => { calls.push(spec); };
    byText('保存并生效', doc.querySelector('.ux4-mask')).click();
    assert.equal(calls.length, 1);
    assert.equal(calls[0].action, 'exit');
    assert.equal(calls[0].confirm, false);
    u.closeAllModals();

    u.state.openMode();
    assert.ok(byText('保存并生效', doc.querySelector('.ux4-mask')));
    assertCleanCopy(doc.querySelector('.ux4-mask'), 'openMode');
    set('ss_basic_mode', '2');
    u.state.nativeAction = spec => { calls.push(spec); };
    byText('保存并生效', doc.querySelector('.ux4-mask')).click();
    assert.equal(calls[calls.length - 1].action, 'mode');
    assert.equal(calls[calls.length - 1].confirm, false);
    assert.equal(calls[calls.length - 1].params.mode, '2');
    u.closeAllModals();

    // Stopped service exit button label is 保存 with confirm:false.
    const s2 = setup({overrides: {ss_basic_enable: '0'}});
    s2.u.state.openExit();
    assert.ok(byText('保存', s2.doc.querySelector('.ux4-mask')));
    s2.u.closeAllModals();
}

// 10b. openPower confirms once when stopping and submits directly when enabling.
{
    const s = setup();
    const specs = [];
    s.u.state.nativeAction = spec => specs.push(spec);
    s.u.state.openPower();
    assert.equal(specs.length, 1);
    assert.equal(specs[0].action, 'power');
    assert.equal(specs[0].params.enable, '0');
    assert.equal(specs[0].confirm, true);
    assert.equal(specs[0].title, '停用插件？');
    assert.equal(specs[0].label, '停用');
    assert.equal(specs[0].buttonClass, 'danger');
    assert.equal(specs[0].details.textContent, '所有设备将不再使用代理，网络会短暂中断。');
    s.u.state.openPower({cancelLabel: '取消'});
    assert.equal(specs[1].cancelLabel, '取消');
    const sOn = setup({overrides: {ss_basic_enable: '0'}});
    sOn.u.state.nativeAction = spec => specs.push(spec);
    sOn.u.state.openPower();
    assert.equal(specs[2].params.enable, '1');
    assert.equal(specs[2].confirm, false);
}

// 11. openRuntimeModal & #status / #welcome / #flow / #custom legacy redirects.
{
    const {u, mount, byText, topModalText, masks} = setup({hash: '#status'});
    assert.equal(u.route(), 'home');
    assert.equal(masks().length, 1, '#status auto-opens runtime modal via open=runtime');
    assert.ok(topModalText().includes('运行状态'));
    assertCleanCopy(masks()[0], 'runtime modal');
    byText('刷新', masks()[0]).click();
    assert.ok(byText('关闭', masks()[0]));
    byText('切换模式', masks()[0]).click();
    assert.equal(masks().length, 2, '切换模式 stacked from runtime modal');
    u.close();
    assert.equal(masks().length, 1);
    byText('关闭', masks()[0]).click();
    assert.equal(masks().length, 0);

    for (const [legacy, expected] of [['#welcome', 'home'], ['#flow', 'rules'], ['#custom', 'rules'], ['#help', 'home']]) {
        const s = setup({hash: legacy});
        assert.equal(s.u.route(), expected, legacy + ' -> ' + expected);
    }
    assert.equal(Nav.resolveRoute('#custom').params.tab, 'presets');
    assert.equal(Nav.resolveRoute('#custom').params.kind, 'custom');
}

// 12. Zero-node inline guide inside home (no welcome route).
{
    const opened = [];
    const {u, mount, byText, h2} = setup({nodes: []});
    u.state.openNodeEditor = id => opened.push(['node', id]);
    u.state.openImportHub = tab => opened.push(['import', tab]);
    assert.equal(h2(), '网络概览');
    assert.ok(mount.textContent.includes('从添加节点开始'));
    byText('手动添加节点', mount).click();
    byText('粘贴分享链接导入', mount).click();
    assert.deepEqual(opened, [['node', null], ['import', 'uri']]);
    byText('添加订阅', mount).click();
    assert.equal(u.route(), 'subscriptions');
    assertCleanCopy(mount, 'zero node guide');
}

// 13. Cross-module model exports still work.
{
    const {u} = setup();
    assert.ok(u.state.pathModel(true).rules.length === 3);
    assert.ok(u.state.pathSummary(true)[0].v4.length > 0);
    assert.ok(Array.isArray(u.state.references('2')));
    assert.ok(u.state.retargetableRules().length > 0);
    assert.equal(typeof u.state.pathCompiler, 'function');
    assert.equal(typeof u.state.manualFailover, 'function');
    assert.equal(typeof u.state.editPreset, 'function');
    u.state.testRulePath('net');
    assert.equal(u.route(), 'diag');
}

// 13b. Top-bar task entry only visible on abnormal/protected attention state.
{
    const env = setup();
    assert.equal(env.mount.querySelectorAll('.ux-task-entry').length, 0, 'normal state has no top task button');
    assert.ok(!env.mount.textContent.includes('保护中'), 'normal status pill not 保护中');
    let openedTasks = 0;
    env.u.state.openTasksModal = () => { openedTasks++; };
    env.u.state.taskAttention = () => true;
    env.u.render();
    const bar = env.doc.querySelector('.ux-bar') || env.doc.body;
    const taskBtn = Array.from(env.doc.querySelectorAll('button')).find(b => b.getAttribute('aria-label') === '任务与恢复');
    assert.ok(taskBtn, 'task attention shows 任务与恢复 entry');
    taskBtn.click();
    assert.equal(openedTasks, 1, 'task entry opens tasks modal once');
}

// 14. Real nativeAction: silent rule save stacks no confirm modal; preview error preserves editor draft; explicit confirm:true works.
(async function stackFlowSuite() {
    const tick = (ms = 8) => new Promise(r => setTimeout(r, ms));
    function makeStackEnv(opts = {}) {
        const {win, doc, scheduler} = createMiniWindow({hash: '#home'});
        win.crypto = require('node:crypto').webcrypto;
        win.Fss4Nav = Nav; win.Fss4ShuntRules = S; win.Fss4Dualstack = D;
        win.SHUNT_PRESET_MANIFEST = manifest.SHUNT_PRESET_MANIFEST;
        win.requestAnimationFrame = fn => fn();
        win.scrollTo = () => {};
        const mod = {module: {exports: {}}, console};
        vm.runInNewContext(fs.readFileSync(require.resolve('../fancyss/res/fss4-ux.js'), 'utf8'), mod);
        const IUX = mod.module.exports;
        vm.runInNewContext(fs.readFileSync(require.resolve('../fancyss/res/fss4-ux-paths.js'), 'utf8'),
            {window: {Fss4UX: IUX}, console, setTimeout: win.setTimeout, clearTimeout: win.clearTimeout});
        vm.runInNewContext(fs.readFileSync(require.resolve('../fancyss/res/fss4-ux-tasks.js'), 'utf8'),
            {window: {Fss4UX: IUX}, console, setTimeout: win.setTimeout, clearTimeout: win.clearTimeout});
        win.db_ss = {
            ss_basic_mode: '7', ss_basic_enable: '1', ssconf_basic_node: '1',
            ss_basic_shunt_default_node: '1', ss_basic_shunt_unified: '1',
            ss_basic_shunt_rules: encoded([{id: 'net', preset: 'netflix', target_node_id: '2', enabled: '1', ipv6_mode: 'inherit'}]),
            ss_basic_proxy_ipv6: '1', ss_basic_shunt_ingress_mode: '2',
            ss_basic_dns_plan: '1', ss_acl_default_mode: 'follow'
        };
        win.db_fss = {fss_data_schema: '2', fss_node_order: '2,3', fss_node_2: 'blob2', fss_node_3: 'blob3'};
        win.fixtureNodes = [
            {id: '2', uid: 'N:u2', identity: 'i2', source: 'local', name: '东京', type: '4', shunt: true, front: true},
            {id: '3', uid: 'N:u3', identity: 'i3', source: 'local', name: '新加坡', type: '4', shunt: true, front: true}
        ];
        const wires = [], envState = {previewError: null, pendingPreviews: [], pendingConfirms: []};
        function applyConfirmAndHash(data) {
            const params = data.params || {};
            if (data.action === 'rule' && params.op === 'edit' && params.ipv4 && params.ipv4.target) {
                const list = JSON.parse(S.base64DecodeUtf8(win.db_ss.ss_basic_shunt_rules));
                const item = list.find(x => x.id === params.id);
                const t = params.ipv4.target;
                if (item && typeof t === 'object') {
                    item.target_node_id = String(t.id);
                    item.target_node_uid = t.uid;
                    item.target_node_identity = t.identity;
                    win.db_ss.ss_basic_shunt_rules = encoded(list);
                }
            }
            if (data.action === 'order' && params.after !== undefined) win.db_fss.fss_node_order = String(params.after);
            let keys;
            if (data.action === 'order') keys = ['fss_node_order'];
            else keys = ('ss_basic_mode ss_basic_enable ss_basic_shunt_unified ss_basic_shunt_ingress_mode ' +
                'ss_basic_shunt_default_node ss_basic_shunt_default_node_identity ss_basic_shunt_default_dialer_node ' +
                'ss_basic_shunt_default_dialer_node_identity ss_basic_shunt_rules ss_basic_shunt_custom_presets ' +
                'ss_basic_proxy_ipv6 ss_basic_proxy_ipv6_outbound ss_basic_proxy_ipv6_node ss_basic_dns_plan ssconf_basic_node').split(' ')
                .concat(['fss_node_current', 'fss_node_current_identity', 'fss_node_order', 'ss_basic_shunt_rule_ts']);
            const body = keys.map(k => {
                const src = k.indexOf('fss_') === 0 ? win.db_fss : win.db_ss;
                return String(src[k] == null ? '' : src[k]) + '\n';
            }).join('');
            return D.sha256Hex(body);
        }
        win.Fss4Transport = {
            createRouterTransport() {
                return {
                    close() {},
                    probe() { return Promise.resolve({ok: false}); },
                    nativeAction(verb, data) {
                        wires.push({verb, action: data.action, params: data.params, requestId: data.requestId});
                        if (verb === 'preview') {
                            if (envState.previewError) return Promise.resolve({state: 'error', error: envState.previewError, requestId: data.requestId, action: data.action});
                            return new Promise(resolve => {
                                envState.pendingPreviews.push(() => resolve({state: 'ready', writes: 0, requestId: data.requestId, action: data.action}));
                            });
                        }
                        if (verb === 'confirm') {
                            return new Promise(resolve => {
                                envState.pendingConfirms.push(() => resolve({
                                    state: opts.savedState || 'applied', schema: 2,
                                    savedHash: applyConfirmAndHash(data), requestId: data.requestId, action: data.action
                                }));
                            });
                        }
                        return Promise.resolve({requestId: data.requestId, state: 'running'});
                    }
                };
            }
        };
        win.$ = {ajax(o) { if (o.success) o.success({result: [o.url === '/_api/ss' ? win.db_ss : {}]}); }};
        const mount = doc.createElement('div');
        doc.body.appendChild(mount);
        IUX.register(function (u) { u.state.nodes = function () { return u.win.fixtureNodes; }; });
        const u = IUX.create(win, mount);
        u.readSnapshot = (w, ok) => ok(w.db_ss, w.db_fss);
        u.render();
        return {u, win, doc, wires, envState,
            resolvePreview() { const fn = envState.pendingPreviews.shift(); assert.ok(fn, 'pending preview to resolve'); fn(); },
            resolveConfirm() { const fn = envState.pendingConfirms.shift(); assert.ok(fn, 'pending confirm to resolve'); fn(); }};
    }
    const maskList = doc => Array.from(doc.querySelectorAll('.ux4-mask'));
    const topMask = doc => { const m = maskList(doc); return m[m.length - 1]; };
    function clickIn(root, text) {
        const b = Array.from(root.querySelectorAll('button')).find(x => !x.disabled && x.textContent === text);
        assert.ok(b, 'expected enabled button "' + text + '" inside modal');
        b.click();
    }
    function pickOtherTarget(sel) {
        const opts = sel.querySelectorAll('option').length ? Array.from(sel.querySelectorAll('option')) : Array.from(sel.childNodes || []);
        const vals = opts.map(o => o.value).filter(v => v !== undefined && v !== null && String(v) !== '').map(String);
        const next = vals.find(v => v !== sel.value);
        assert.ok(next, 'another node option available');
        sel.value = next;
        sel._listeners.filter(x => x.type === 'change').forEach(x => x.fn({target: sel, currentTarget: sel}));
        return next;
    }
    function inModal(node) {
        for (let cur = node; cur; cur = cur.parentNode) if (cur.classList && cur.classList.contains('ux4-mask')) return true;
        return false;
    }

    // a) Path map -> stacked editor -> silent preview -> auto confirm -> verified success back to path map.
    {
        const env = makeStackEnv(), doc = env.doc;
        env.u.state.openPathMap();
        doc.querySelector('[data-ux-field="map_edit_net"]').click();
        assert.equal(env.u.modalDepth(), 2, 'editor stacked above path map');
        const chosen = pickOtherTarget(doc.getElementById('ux-shunt_rule_target'));
        const expectedName = (env.win.fixtureNodes.find(n => n.id === chosen) || {}).name;
        const saveBtn = Array.from(topMask(doc).querySelectorAll('button')).find(b => b.textContent === '保存并生效');
        assert.ok(saveBtn && !saveBtn.disabled, 'running rule editor primary button is 保存并生效 and enabled');
        saveBtn.click();
        await tick();
        assert.equal(env.u.modalDepth(), 2, 'silent save opens no preview modal over editor');
        assert.equal(maskList(doc).length, 2, 'still exactly two modal masks while preview pending');
        assert.ok(!topMask(doc).textContent.includes('返回修改'), 'no preview confirm card with 返回修改');
        assert.equal(env.wires.filter(w => w.verb === 'confirm').length, 0, 'confirm not sent before preview ready');
        assert.equal(env.u.progress.active(), true, 'non-blocking progress card active immediately');
        const card = doc.querySelector('[data-ux-task-float]');
        assert.ok(card && card.parentNode === doc.body, 'progress card mounted directly under document.body');
        assert.ok(!inModal(card), 'progress card is not inside a modal mask');
        assert.equal(env.wires.filter(w => w.verb === 'preview').length, 1, 'preview sent once');

        env.resolvePreview();
        await tick();
        assert.equal(env.wires.filter(w => w.verb === 'confirm').length, 1, 'auto confirm sent exactly once after preview ready');
        assert.equal(env.u.modalDepth(), 2, 'no modal added while confirm in flight');
        const pvWire = env.wires.find(w => w.verb === 'preview');
        const confirmWire = env.wires.find(w => w.verb === 'confirm' && w.action === 'rule');
        assert.ok(confirmWire, 'rule confirm wire recorded');
        assert.equal(pvWire.requestId, confirmWire.requestId, 'preview and confirm share requestId');
        assert.equal(confirmWire.params.id, 'net');
        assert.equal(confirmWire.params.op, 'edit');
        assert.ok(confirmWire.params.ipv4 && String(confirmWire.params.ipv4.target.id) === chosen, 'confirm carries chosen IPv4 target');

        env.resolveConfirm();
        for (let i = 0; i < 12; i++) await tick();
        assert.equal(env.wires.filter(w => w.verb === 'confirm').length, 1, 'never re-confirmed after verified completion');
        assert.equal(env.u.modalDepth(), 1, 'verified save auto-closes rule editor back to path map');
        assert.equal(maskList(doc).length, 1);
        assert.ok(topMask(doc).textContent.includes('网络路径图'), 'path map modal remains on top');
        const netBranch = Array.from(topMask(doc).querySelectorAll('.uxp-map-branch')).find(n => n.getAttribute('data-rid') === 'net');
        assert.ok(netBranch && netBranch.textContent.includes(expectedName), 'onSaved renderMap refreshed path map exit: ' + (netBranch && netBranch.textContent));
        assert.equal(env.u.progress.state(), 'success', 'progress card ends in success state');
        assert.ok(card.textContent.includes('已生效') || card.textContent.includes('已保存'), 'progress card title shows saved/applied');
    }

    // b) Preview failure from stacked editor: no confirm, 操作未执行 pushed above editor, draft kept, progress closed.
    {
        const env = makeStackEnv(), doc = env.doc;
        env.u.state.openPathMap();
        doc.querySelector('[data-ux-field="map_edit_net"]').click();
        assert.equal(env.u.modalDepth(), 2, 'editor stacked above path map before failing save');
        const chosen = pickOtherTarget(doc.getElementById('ux-shunt_rule_target'));
        env.envState.previewError = 'INVALID_REQUEST';
        clickIn(topMask(doc), '保存并生效');
        for (let i = 0; i < 4; i++) await tick();
        assert.equal(env.wires.filter(w => w.verb === 'confirm').length, 0, 'failed preview never confirms');
        assert.equal(env.u.modalDepth(), 3, 'error modal increases modal depth by 1 above editor');
        assert.equal(maskList(doc).length, 3, 'path map, editor and error masks all present');
        assert.ok(topMask(doc).querySelector('.ux-dialog') && topMask(doc).textContent.includes('操作未执行'), 'preview failure shows 操作未执行 dialog');
        assert.equal(env.u.progress.active(), false, 'progress spinner stopped after preview failure');
        assert.equal(env.u.progress.visible(), false, 'progress card closed after preview failure');
        clickIn(topMask(doc), '取消');
        assert.equal(env.u.modalDepth(), 2, 'dismissing error returns to stacked rule editor');
        assert.ok(topMask(doc).textContent.includes('编辑规则'), 'top modal is the rule editor again');
        assert.equal(doc.getElementById('ux-shunt_rule_target').value, chosen, 'editor draft intact after preview failure');
        assert.equal(env.wires.filter(w => w.verb === 'confirm').length, 0, 'dismissing preview error still sends no confirm');
    }

    // c) Explicit confirm:true still previews first, waits for user click, then applies with non-blocking progress.
    {
        const env = makeStackEnv({savedState: 'saved'}), doc = env.doc;
        env.u.state.nativeAction({action: 'order', confirm: true, title: '调整节点顺序', label: '确认调整',
            params: {before: '2,3', after: '3,2'}});
        assert.equal(env.u.modalDepth(), 1, 'explicit confirm:true opens modal immediately');
        env.resolvePreview();
        await tick();
        assert.equal(env.wires.filter(w => w.verb === 'confirm').length, 0, 'explicit confirm waits for user click even after preview ready');
        const btn = Array.from(topMask(doc).querySelectorAll('button')).find(b => b.textContent === '确认调整');
        assert.ok(btn && !btn.disabled, 'explicit confirm button rendered with spec.label');
        btn.click();
        assert.equal(env.wires.filter(w => w.verb === 'confirm').length, 1, 'user click sends confirm once');
        assert.ok(doc.querySelector('[data-ux-task-float]') && !inModal(doc.querySelector('[data-ux-task-float]')), 'non-blocking progress card shown during explicit apply');
        env.resolveConfirm();
        for (let i = 0; i < 12; i++) await tick();
        assert.equal(env.u.modalDepth(), 0, 'explicit confirm modal closed after apply');
        assert.equal(env.u.progress.state(), 'success', 'explicit apply ends in progress success');
        assert.ok(doc.querySelector('[data-ux-task-float]').textContent.includes('已保存'), 'saved state title is 已保存');
    }
})().then(() => {
    console.log('fss4_ux_paths: all tests passed');
}, err => {
    console.error(err);
    process.exit(1);
});
