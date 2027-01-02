'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const {createMiniWindow} = require('./fss4_dom_harness');
const ux = require('../fancyss/res/fss4-ux');
const D = require('../fancyss/res/fss4-dns-config');
vm.runInNewContext(fs.readFileSync(require.resolve('../fancyss/res/fss4-ux-fields'), 'utf8'), {window:{Fss4UX:ux}});
vm.runInNewContext(fs.readFileSync(require.resolve('../fancyss/res/fss4-ux-network'), 'utf8'), {window:{Fss4UX:ux}});

const laptop = {name:'Laptop', ip:'192.168.50.30', mac:'AA:40:21:00:00:10'};
const phone = {name:'Phone', ip:'192.168.50.31', mac:'AA:40:21:00:00:11'};
const tv = {ss_acl_ip_1:'192.168.50.30', ss_acl_match_1:'ip', ss_acl_name_1:'Laptop', ss_acl_mode_1:'7',
    ss_acl_port_1:'80,443', ss_acl_udp_1:'0', ss_acl_quic_1:'1', ss_acl_default_mode:'0', ss_acl_default_ports:'all',
    ss_acl_default_udp:'0', ss_acl_default_quic:'1'};
const rest = {ss_acl_ip_10:'192.168.50.0/24', ss_acl_match_10:'ip', ss_acl_name_10:'LAN', ss_acl_mode_10:'0',
    ss_acl_port_10:'all', ss_acl_udp_10:'0', ss_acl_quic_10:'1'};

function open(route, db = {}, schema = 2, extraDb = {}) {
    const {win, doc} = createMiniWindow({hash:'#' + route});
    const mount = doc.createElement('div'), tasks = [], reads = [];
    doc.body.appendChild(mount);
    doc.contains = n => doc.body.contains(n);
    Object.assign(win, {
        db_ss:Object.assign({ss_basic_mode:'7', ss_basic_enable:'1', ss_basic_proxy_ipv6:'1'}, db),
        db_fss:{fss_data_schema:String(schema)}, clientList:[laptop, phone],
        Fss4Nav:require('../fancyss/res/fss4-nav'), Fss4Acl:require('../fancyss/res/fss4-acl'),
        Fss4AclEditor:require('../fancyss/res/fss4-acl-editor'), Fss4Wblist:require('../fancyss/res/fss4-wblist'),
        Fss4DnsConfig:D, requestAnimationFrame(f) { f(); }, scrollTo() {},
        XMLHttpRequest:class {
            open(method, url) { this.method = method; this.url = url; }
            setRequestHeader() {}
            send(body) { this.body = body; this.sent = true; win.read = this; reads.push(this); }
            finish(value) {
                this.done = true;
                this.status = 200;
                this.responseText = JSON.stringify(value === undefined ? {} : {result:[value]});
                this.onload();
            }
            fail() { this.status = 500; this.onerror(); }
        }
    });
    Object.assign(win.db_ss, extraDb);
    const u = ux.create(win, mount);
    u.state.nativeAction = spec => { tasks.push(spec); return Promise.resolve(); };
    function aclSnapshot(extra = {}) {
        const acl = {};
        for (const [k, v] of Object.entries(db)) if (k.startsWith('ss_acl_')) acl[k] = v;
        return Object.assign(acl, extra);
    }
    function finish(extra = {}) {
        const r = reads[reads.length - 1];
        assert(r && !r.done, 'no pending ACL read');
        r.finish(aclSnapshot(extra));
    }
    function click(title, n = 0, scope) {
        const b = Array.from((scope || doc).querySelectorAll('button')).filter(b => b.textContent === title)[n];
        assert(b && !b.disabled, 'no button ' + title + ' in ' + (scope || doc.body).textContent.slice(-300));
        b.click();
    }
    function edit(key, value, event = 'change') {
        const c = doc.getElementById('ux-' + key);
        assert(c && !c.disabled, 'no editable control ' + key);
        if (typeof value === 'boolean') c.checked = value;
        else c.value = value;
        let fired = false;
        for (const {fn, type} of c._listeners) if (type === event) { fn.call(c, {type, target:c}); fired = true; }
        assert(fired, 'no listener ' + event + ' on ' + key);
    }
    function modalNode() { return doc.querySelector('.ux-dialog'); }
    function saveDefaultPage() {
        const btn = doc.querySelector('[data-ux-savebar] button.primary');
        assert(btn && !btn.disabled, 'no enabled savebar primary button');
        btn.click();
    }
    return {doc, win, u, tasks, reads, click, edit, finish, aclSnapshot, modalNode, saveDefaultPage};
}

function assertNoBadCopy(text, ctx) {
    for (const bad of ['跟随主模式', '绕过代理', 'ACL', '原「入口概览」', '查看 IPv4 / IPv6 / DNS 生效详情',
        '请先处理待确认的变更', '草稿', '版本号', 'view=classic']) {
        assert(!text.includes(bad), ctx + ': found forbidden text ' + bad);
    }
}

for (const schema of [1, 2]) {
    // Direct ACL editor on canonical devices route, loading and read-only GET.
    {
        const t = open('devices', {ss_acl_default_mode:'0', ss_acl_default_ports:'all', ...tv}, schema);
        assert.equal(t.u.route(), 'devices');
        assert.equal(t.doc.querySelector('.ux-body h2').textContent, '设备访问控制');
        assert.equal(t.doc.querySelectorAll('.ux-top .sub').length, 0);
        assert.match(t.doc.body.textContent, /正在读取设备规则/);
        t.finish();
        assert.equal(t.reads.length, 1);
        assert.equal(t.reads[0].method, 'GET');
        assert.equal(t.reads[0].url, '/_api/ss_acl');
        assert.equal(t.reads[0].body, null);
        assert(!('db_acl' in t.win), 'win.db_acl written');
        assert.match(t.doc.body.textContent, /单独设置的设备 · 1/);
        assert.match(t.doc.body.textContent, /Laptop/);
        assert.match(t.doc.body.textContent, /生效详情/);
        assert.match(t.doc.body.textContent, /诊断此设备/);
        assert(t.doc.getElementById('ux-ss_acl_default_mode'), 'default mode select not directly on page');
        assert(t.doc.getElementById('ux-ss_acl_default_ports'), 'default ports select not directly on page');
        assert(!t.doc.getElementById('ux-acl_mode'), 'unexpected modal open on page');
        assertNoBadCopy(t.doc.querySelector('.ux-body').textContent, 'devices loaded');

        // Path diag button navigates to diag with device default.
        t.click('路径诊断');
        assert.equal(t.u.route(), 'diag');
        assert.equal(t.u.params().device, 'default');
    }

    // Device modal add: labels, online client picker, inline validation, backend-valid payload.
    {
        const t = open('devices', tv, schema);
        t.finish();
        t.click('添加设备');
        const dlgText = t.modalNode().textContent;
        for (const label of ['设备名称', 'IPv4 地址', 'MAC 地址', '代理策略']) assert(dlgText.includes(label), 'modal missing ' + label);
        assert(!dlgText.includes('ACL'));
        t.edit('acl_client', '0');
        assert.equal(t.doc.getElementById('ux-acl_name').value, 'Laptop');
        assert.equal(t.doc.getElementById('ux-acl_ip').value, laptop.ip);

        // Switch client to phone index 1 via dropdown value 1? clients[1] is phone; index 0 is laptop.
        t.edit('acl_client', '1');
        assert.equal(t.doc.getElementById('ux-acl_name').value, 'Phone');
        t.edit('acl_port', '65536');
        t.click('添加');
        assert.equal(t.tasks.length, 0, 'invalid port submitted');
        assert(t.modalNode(), 'modal closed on validation error');
        assert.match(t.modalNode().textContent, /端口请填 all/);

        t.edit('acl_port', '443');
        t.edit('acl_udp', '1');
        t.edit('acl_quic', '0');
        t.click('添加');
        assert.equal(t.tasks.length, 1);
        assert.equal(t.tasks[0].action, 'device');
        assert.equal(t.tasks[0].confirm, false);
        assert.equal(t.tasks[0].params.op, 'add');
        assert.equal(t.tasks[0].params.index, 2);
        assert.deepEqual(Object.keys(t.tasks[0].params).sort(), ['index', 'op', 'row']);
        const row = t.tasks[0].params.row;
        assert.deepEqual(Object.keys(row).sort(), ['ip', 'mac', 'match', 'mode', 'name', 'port', 'quic', 'udp']);
        assert.equal(row.port, '443');
        assert.equal(row.udp, '1');
        assert.equal(row.quic, '0');
        assert.doesNotMatch(t.tasks[0].details.textContent, /重启网络服务|短暂中断/);
    }

    // ip_mac rejects CIDR, accepts single IPv4; MAC validation.
    {
        const t = open('devices', tv, schema);
        t.finish();
        t.click('编辑');
        t.edit('acl_match', 'ip_mac');
        t.edit('acl_mac', laptop.mac);
        t.edit('acl_ip', '192.168.50.0/24');
        t.click('保存');
        assert.equal(t.tasks.length, 0);
        assert.match(t.modalNode().textContent, /IP \+ MAC 仅支持单个 IPv4/);
        t.edit('acl_ip', laptop.ip);
        t.edit('acl_mac', '00:00:00:00:00:00');
        t.click('保存');
        assert.equal(t.tasks.length, 0);
        t.edit('acl_mac', laptop.mac);
        t.click('保存');
        assert.equal(t.tasks.length, 1);
        assert.equal(t.tasks[0].params.op, 'edit');
        assert.equal(t.tasks[0].params.row.match, 'ip_mac');
    }

    // Default card edit directly on page, payload and saveBar dirty/clean states.
    {
        const t = open('devices', tv, schema); // default mode '0' and one row present
        t.finish();
        assert.equal(t.saveBarEl, undefined);
        assert(!t.doc.querySelector('[data-ux-savebar] .ux-savebar'), 'default card dirty before edit');
        t.edit('ss_acl_default_mode', 'follow');
        assert(t.doc.querySelector('[data-ux-savebar] .ux-savebar'), 'default edit did not show save bar');
        t.edit('ss_acl_default_udp', true);
        t.edit('ss_acl_default_quic', true);
        t.u.state.nativeAction = spec => { t.tasks.push(spec); if (spec.onSuccess) spec.onSuccess(); return Promise.resolve(); };
        t.saveDefaultPage();
        assert.equal(t.tasks.length, 1);
        assert.equal(t.tasks[0].action, 'device');
        assert.equal(t.tasks[0].params.op, 'default');
        assert.deepEqual(Object.keys(t.tasks[0].params).sort(), ['op', 'row']);
        assert.deepEqual(Object.keys(t.tasks[0].params.row).sort(), ['mode', 'port', 'quic', 'udp']);
        assert.equal(t.tasks[0].params.row.mode, 'follow');
        assert.equal(t.tasks[0].params.row.udp, '1');
        assert.equal(t.doc.querySelectorAll('[data-ux-savebar] .ux-savebar').length, 0, 'save bar stayed after save');

        // Default port options never use invalid 'common' value.
        const portSel = t.doc.getElementById('ux-ss_acl_default_ports');
        assert(Array.from(portSel.querySelectorAll('option')).every(o => o.value === 'all' || /^\d+(,\d+)*$/.test(o.value)));
        t.u.closeAllModals();
    }

    // Default UDP off forces QUIC block when following so policy holds.
    {
        const t = open('devices', {ss_acl_ip_1:laptop.ip, ss_acl_match_1:'ip', ss_acl_name_1:'Laptop', ss_acl_mode_1:'5',
            ss_acl_port_1:'all', ss_acl_udp_1:'1', ss_acl_quic_1:'0',
            ss_acl_default_mode:'follow', ss_acl_default_ports:'all', ss_acl_default_udp:'1', ss_acl_default_quic:'0'}, schema);
        t.finish();
        t.u.state.nativeAction = spec => { t.tasks.push(spec); if (spec.onSuccess) spec.onSuccess(); return Promise.resolve(); };
        t.edit('ss_acl_default_udp', false);
        t.saveDefaultPage();
        assert.equal(t.tasks.length, 1);
        assert.equal(t.tasks[0].params.row.udp, '0');
        assert.equal(t.tasks[0].params.row.quic, '1');
    }

    // Delete, reorder, add at max index + 1.
    {
        const t = open('devices', {...tv, ...rest}, schema);
        t.finish();
        t.click('删除', 0);
        assert.equal(t.tasks[0].params.op, 'delete');
        assert.equal(t.tasks[0].params.index, 1);
        assert.deepEqual(Object.keys(t.tasks[0].params).sort(), ['index', 'op']);
        t.click('下移', 0);
        assert.equal(t.tasks[1].params.op, 'down');
        t.click('上移', 1);
        assert.equal(t.tasks[2].params.op, 'up');

        t.click('添加设备');
        t.edit('acl_name', 'NewBox');
        t.edit('acl_ip', '192.168.50.88');
        t.edit('acl_match', 'ip');
        t.edit('acl_port', 'all');
        t.click('添加');
        const addSpec = t.tasks[3];
        assert.equal(addSpec.params.op, 'add');
        assert.equal(addSpec.params.index, 11, 'next index must be max existing index + 1');
    }

    // Device saves are silent (confirm:false) with no restart warning regardless of service state.
    {
        const t = open('devices', {...tv, ss_basic_enable:'0'}, schema);
        t.finish();
        t.click('删除');
        assert.equal(t.tasks[0].confirm, false);
        assert.doesNotMatch(t.tasks[0].details.textContent, /短暂中断/);
    }

    // Snapshot changed underneath -> no write, inline refresh hint.
    {
        const t = open('devices', tv, schema);
        t.finish();
        t.win.db_ss.ss_acl_name_1 = 'ChangedExternally';
        t.click('删除');
        assert.equal(t.tasks.length, 0);
        assert.match(t.doc.body.textContent, /设备规则已变化/);
    }

    // Legacy ACL route and canonical params deep-link consumption.
    {
        const t = open('acl?device=acl_1', tv, schema);
        assert.equal(t.u.route(), 'devices');
        t.finish();
        assert(t.doc.getElementById('ux-device-row-1').className.includes('hl'), 'device row not highlighted');
        assert.equal(t.u.params().device, undefined);

        const f = open('devices?field=ss_acl_default_udp', tv, schema);
        assert.equal(f.u.params().field, undefined);
        f.finish();
        assert(f.doc.getElementById('ux-devices-default').className.includes('hl'));
        f.u.win.scheduler.advance(0);
        assert.equal(f.doc.activeElement && f.doc.activeElement.id, 'ux-ss_acl_default_udp');
    }

    // Failure and retry with concise labels, stale response ignored.
    {
        const t = open('devices', tv, schema);
        t.reads[0].fail();
        assert.match(t.doc.body.textContent, /设备规则读取失败/);
        assertNoBadCopy(t.doc.querySelector('.ux-body').textContent, 'devices failed');
        t.click('重试');
        t.reads[1].finish(tv);
        assert.match(t.doc.body.textContent, /Laptop/);

        t.u.state.ensureAcl(true);
        t.u.state.ensureAcl(true);
        const older = t.reads[2], newer = t.reads[3];
        older.done = true; newer.done = true;
        older.status = 200; older.responseText = JSON.stringify({result:[{}]});
        newer.status = 200; newer.responseText = JSON.stringify({result:[t.aclSnapshot()]});
        older.onload(); newer.onload();
        assert.equal(t.u.state.aclPreview().rows.length, 1);
    }
}

// Zero-exception summary and state helper exports remain non-throwing and clean.
{
    const t = open('devices', {ss_acl_default_mode:'follow', ss_acl_default_ports:'all'}, 1);
    t.finish({ss_acl_default_mode:'follow', ss_acl_default_ports:'all'});
    assert.equal(t.u.state.deviceSummary(), '按当前模式代理');
    assert.equal(t.u.state.deviceSummary(), t.u.state.deviceSummary());
    assert.doesNotThrow(() => t.u.state.devicePorts());
    assert.doesNotThrow(() => t.u.state.savedAclKv());
    assert.doesNotThrow(() => t.u.state.aclPreview());
    assert.doesNotThrow(() => t.u.state.familyPage('dual'));
    assert.doesNotThrow(() => t.u.state.familyPage('rtc'));
}

{
    const ctx = open('devices?field=acl_match', tv);
    ctx.win.read.finish(tv);
    const field = ctx.doc.getElementById('ux-acl_match');
    assert.ok(field && ctx.doc.querySelector('.ux-dialog').contains(field));
    assert.equal(ctx.doc.activeElement === field, true);
}
console.log('PASS canonical devices ACL editor, direct default card and modals on schemas 1 and 2');
