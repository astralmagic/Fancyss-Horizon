// Node tests for fancyss/res/fss4-acl.js and bridge to ss_fss4_acl.sh (#108 PR 1 / #100 / #90).
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');
const {spawnSync} = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const MODULE_PATH = path.join(ROOT, 'fancyss', 'res', 'fss4-acl.js');
const TXN_PATH = path.join(ROOT, 'fancyss', 'res', 'fss4-txn.js');
const ACL_SH = path.join(ROOT, 'fancyss', 'scripts', 'ss_fss4_acl.sh');

global.push_data = () => { throw new Error('legacy push_data invoked'); };
global.dummy_script = () => { throw new Error('legacy dummy_script invoked'); };
const R = require(MODULE_PATH);
const Txn = require(TXN_PATH);
delete global.push_data;
delete global.dummy_script;

const TV_IP = '192.0.2.26';
const TV_MAC = '02:00:00:00:00:26';
const PHONE_IP = '192.0.2.27';
const PHONE_MAC = '02:00:00:00:00:27';

function row(index, match, ip, mac, mode, port, extra = {}) {
    return R.makeRow(Object.assign({index, id: extra.id || null, match, ip, mac, mode, port}, extra));
}
function probe(id, fields = {}) { return R.makeProbe(id, fields); }
function dec(data, pid, fam) {
    const arr = data.decisions.filter(d => d.probeId === pid && d.family === fam);
    assert.equal(arr.length, 1, `${pid}/${fam} decision count`);
    return arr[0];
}
function rowsOnly(items) { return items.filter(x => x.kind === 'row'); }
function deepFreeze(o) {
    if (o && typeof o === 'object' && !Object.isFrozen(o)) {
        Object.freeze(o);
        Object.values(o).forEach(deepFreeze);
    }
    return o;
}
function snapshotTree(root) {
    const out = {};
    function walk(dir) {
        for (const name of fs.readdirSync(dir).sort()) {
            const p = path.join(dir, name);
            const rel = path.relative(p, root).split(path.sep).join('/');
            const st = fs.lstatSync(p);
            const mode = st.mode & 0o777;
            if (st.isSymbolicLink()) out[rel] = ['link', fs.readlinkSync(p), mode];
            else if (st.isDirectory()) { out[rel] = ['dir', '', mode]; walk(p); }
            else if (st.isFile()) out[rel] = ['file', fs.readFileSync(p).toString('base64'), mode];
            else out[rel] = ['other', '', mode];
        }
    }
    walk(root);
    return out;
}
function subjChange(data, target, scope) {
    const s = data.preview.subjects.filter(x => x.target === target);
    assert.equal(s.length, 1);
    const c = s[0].changes.filter(x => x.scope === scope);
    assert.equal(c.length, 1);
    return c[0];
}
function uniqueRowIds(items) {
    const ids = items.filter(x => x.kind === 'row').map(x => x.id);
    return ids.length === new Set(ids).size;
}
function allEvidenceValid(o) {
    if (Array.isArray(o)) return o.every(allEvidenceValid);
    if (o && typeof o === 'object') {
        return Object.entries(o).every(([k, v]) => (k !== 'evidence' || v === 'predicted' || v === 'unknown') && allEvidenceValid(v));
    }
    return true;
}

function s108_01() {
    const rows = [
        row(1, '', TV_IP, TV_MAC, 7, 'all'),
        row(2, '', '192.0.2.30', '', 2, 'all'),
        row(3, '', '192.0.2.0/24', TV_MAC, 1, '443'),
        row(4, '', '', '', 2, 'all'),
    ];
    const d = R.computeAclNormalizeEnvelope(R.makeData({rows, mainMode: 7})).data;
    assert.equal(d.issues.length, 1);
    assert.equal(d.issues[0].code, 'ACL_INVALID');
    assert.equal(d.acl4[3].raw.ip, '');
    assert.equal(d.acl4[3].effective, null);
    return {v4: rowsOnly(d.acl4).map(x => x.label), v6: rowsOnly(d.acl6).map(x => x.label)};
}

function s108_02() {
    const r = row(1, 'mac', '', TV_MAC, 7, '443');
    const probes = [probe('before'), probe('renewed', {ip: '192.0.2.88', source6: '2001:db8::88', mac: TV_MAC.toUpperCase()})];
    const before = JSON.stringify({rows: [r], probes});
    const d = R.computeAclNormalizeEnvelope(R.makeData({rows: [r], probes, mainMode: 7})).data;
    assert.equal(JSON.stringify({rows: [r], probes}), before);
    assert.equal(dec(d, 'before', '4').aclId, dec(d, 'renewed', '4').aclId);
    assert.equal(dec(d, 'renewed', '6').aclId, d.acl4[0].id);
    const row4 = rowsOnly(d.acl4)[0], row6 = rowsOnly(d.acl6)[0];
    return {
        v4: row4.label, v6: row6.label,
        dns: dec(d, 'renewed', '4').dns.effective.matchBy === 'mac' && dec(d, 'renewed', '6').dns.effective.matchBy === 'mac' ? 'TV' : 'other',
        ext: d.ext[0].applicable,
    };
}

function s108_03() {
    const rows = [
        row(1, 'ip', '192.0.2.0/24', TV_MAC, 7, '443'),
        row(2, 'ip_mac', TV_IP, TV_MAC, 2, '443'),
        row(3, 'ip_mac', '192.0.2.0/24', TV_MAC, 7, 'all'),
    ];
    const d = R.computeAclNormalizeEnvelope(R.makeData({rows})).data;
    assert.equal(d.acl4[0].raw.mac, TV_MAC, 'raw MAC preserved');
    assert.equal(d.acl4[0].effective.mac, '', 'explicit ip clears MAC in effective view');
    assert.equal(d.acl4[0].effective.sourceRule, '-s 192.0.2.0/24');
    assert.equal(d.acl4[1].effective.sourceRule, `-s ${TV_IP} -m mac --mac-source ${TV_MAC}`);
    assert.equal(d.acl4[2].effective, null);
    assert.ok(d.issues.some(i => i.code === 'HOST_REQUIRED'));
    return {
        v4: rowsOnly(d.acl4).map(x => x.label),
        v6: rowsOnly(d.acl6).map(x => x.label),
        ipSavedMac: d.acl4[0].effective.mac,
    };
}

function s108_04() {
    const tv = row(11, 'mac', '', TV_MAC, 0, 'all');
    const subnet = row(2, 'ip', '192.0.2.0/24', '', 7, '80,443');
    const overlap = R.computeAclNormalizeEnvelope(R.makeData({rows: [tv, subnet], probes: [probe('tv')]})).data;
    const tv4 = dec(overlap, 'tv', '4');
    const first = overlap.acl4.find(x => x.id === tv4.aclId).position;
    assert.equal(tv4.reason, 'MODE_0_BYPASS');

    const invalidRows = [
        row(1, 'mac', '', 'bad-mac', 2, 'all'),
        row(2, 'ip_mac', TV_IP, '', 2, 'all'),
        row(3, 'bad_enum', TV_IP, TV_MAC, 2, 'all'),
    ];
    const inv = R.computeAclNormalizeEnvelope(R.makeData({rows: invalidRows, probes: [probe('tv')]})).data;
    const codes = inv.issues.map(i => i.code);
    assert.ok(codes.length === 3 && codes.every(c => c === 'ACL_INVALID'));
    assert.ok(inv.acl4.every(x => x.effective === null || x.kind === 'default'));
    assert.ok(inv.acl4.filter(x => !x.valid).every(x => x.notEnteredReason === 'ACL_INVALID'));
    assert.deepEqual(inv.acl4[0].raw, {match: 'mac', ip: '', mac: 'bad-mac', name: null, mode: '2', port: 'all', udp: null, quic: null});
    const wildcards = inv.acl4.filter(x => !x.valid && x.effective !== null).length;
    return {first, onInvalid: codes[0], wildcards};
}

function phoneSeq(mainMode) {
    const def = R.makeDefaults({mode: '0', format: '2', udp: '0', quic: '1', ports: 'all'});
    const base = {rows: [], defaults: def, mainMode, probes: [probe('tv'), probe('phone', {ip: PHONE_IP, source6: '2001:db8::27', mac: PHONE_MAC})]};
    const d0 = R.computeAclNormalizeEnvelope(R.makeData(base)).data;
    const tvRow = row(9, 'mac', '', TV_MAC, 1, 'all');
    const addDraft = {op: 'upsert', index: 9, position: 0, row: tvRow, defaults: null, confirm: false};
    const dAdd = R.computeAclNormalizeEnvelope(R.makeData(Object.assign({}, base, {draft: addDraft}))).data;
    assert.equal(dAdd.allowed, false);
    assert.equal(dAdd.reason, 'IMPACT_EXPANDED');
    assert.equal(dAdd.preview.cancelReason, 'IMPACT_EXPANDED');
    assert.equal(dAdd.acl4.filter(x => x.kind === 'row').length, 0, 'stored rows untouched by preview');
    const delDraft = {op: 'delete', index: 9, position: null, row: null, defaults: null, confirm: false};
    const dDel = R.computeAclNormalizeEnvelope(R.makeData(Object.assign({}, base, {
        rows: dAdd.preview.candidateRows, draft: delDraft,
    }))).data;
    assert.equal(dDel.allowed, false);
    assert.equal(dDel.reason, 'IMPACT_EXPANDED');
    assert.deepEqual(dDel.preview.candidateRows, []);

    const confirmed = R.computeAclNormalizeEnvelope(R.makeData(Object.assign({}, base, {
        draft: Object.assign({}, addDraft, {confirm: true}),
    }))).data;
    assert.equal(confirmed.allowed, true);
    assert.equal(confirmed.preview.applied, false);
    assert.equal(confirmed.preview.writes, 0);

    return [
        dec(d0, 'phone', '4').effective.mode,
        dec(dAdd.after, 'phone', '4').effective.mode,
        dec(dDel.after, 'phone', '4').effective.mode,
    ];
}

function s108_13() {
    const s7 = phoneSeq(7), s2 = phoneSeq(2);
    assert.deepEqual(s7, [7, 0, 7]);
    assert.deepEqual(s2, [2, 0, 2]);
    return {phone7: s7, phone2: s2, expand: 'cancel', writes: 0};
}

function s108_14() {
    const rows = [row(1, 'ip', '198.51.100.5', '', 2, '22')];
    const values = [1, 2].map(format => {
        const d = R.computeAclNormalizeEnvelope(R.makeData({
            rows, mainMode: 7,
            defaults: R.makeDefaults({mode: 'follow', format: String(format), udp: '1', quic: '1', ports: '443'}),
        })).data.defaultRow.effective;
        return d;
    });
    return {udp: values.map(v => v.udp ? 1 : 0), ports: values.map(v => v.ports), quic: values.map(v => v.blockQuic ? 1 : 0)};
}

function s108_15() {
    const triples = [[0, true], [3, true], [7, false]];
    const rows = triples.map(([m], i) => row(i + 1, 'mac', `192.0.2.3${i}`, `02:00:00:00:00:3${i}`, m, '80,443', {udp: '1', quic: '0'}));
    const rawBefore = JSON.stringify(rows);
    const effs = triples.map(([m, cap], i) => {
        const single = [rows[i]];
        const snapshot = JSON.stringify(single);
        const d = R.computeAclNormalizeEnvelope(R.makeData({
            rows: single, capabilities: {udp: cap, ext: true, mangle: true},
        })).data;
        assert.equal(JSON.stringify(single), snapshot);
        return d.acl4[0].effective;
    });
    assert.equal(JSON.stringify(rows), rawBefore);
    return {udp: effs.map(e => e.udp), blockQuic: effs.map(e => e.blockQuic), rawMutations: 0};
}

function s108_16() {
    const nextAcl = R.computeAclNormalizeEnvelope(R.makeData({
        rows: [row(1, '', TV_IP, '', 2, 'all'), row(2, 'mac', '', TV_MAC, 7, '443')],
        neighbors: {}, probes: [probe('tv')],
    })).data;
    const portEx = R.computeAclNormalizeEnvelope(R.makeData({
        rows: [row(1, 'mac', '', TV_MAC, 7, '80,443')], probes: [probe('tv', {port: 22})],
    })).data;
    const noService = R.computeAclNormalizeEnvelope(R.makeData({
        rows: [row(1, 'mac', '', TV_MAC, 7, '443')], probes: [probe('tv', {serviceMatched: false})],
    })).data;
    const routerExt = R.computeAclNormalizeEnvelope(R.makeData({
        rows: [row(1, 'mac', '', TV_MAC, 0, 'all')], probes: [probe('r', {entry: 'router'})],
    })).data;
    const results = [dec(nextAcl, 'tv', '6').result, dec(portEx, 'tv', '4').result, dec(noService, 'tv', '4').result, dec(routerExt, 'r', '4').result];
    assert.equal(dec(portEx, 'tv', '4').reason, 'PORT_EXCLUDED');
    assert.equal(dec(noService, 'tv', '4').reason, 'NO_SERVICE_MATCH');
    return {result: results};
}

function testPureAndOracles() {
    assert.deepEqual(s108_01(), {v4: ['mac', 'ip', 'cidr', 'invalid'], v6: ['mac', null, null, null]});
    assert.deepEqual(s108_02(), {v4: 'mac', v6: 'mac', dns: 'TV', ext: false});
    assert.deepEqual(s108_03(), {v4: ['cidr', 'ip+mac', 'HOST_REQUIRED'], v6: [null, null, null], ipSavedMac: ''});
    assert.deepEqual(s108_04(), {first: 0, onInvalid: 'ACL_INVALID', wildcards: 0});
    assert.deepEqual(s108_13(), {phone7: [7, 0, 7], phone2: [2, 0, 2], expand: 'cancel', writes: 0});
    assert.deepEqual(s108_14(), {udp: [0, 1], ports: ['22,80,443,8080,8443', '443'], quic: [1, 1]});
    assert.deepEqual(s108_15(), {udp: [false, true, false], blockQuic: [false, false, true], rawMutations: 0});
    assert.deepEqual(s108_16(), {result: ['next_acl', 'not_entered', 'fallback', 'ext_policy']});

    assert.equal(R.ipMark('192.0.2.0/24'), '0xc0000200/0xffffff00');
    assert.equal(R.ipMark('192.0.2.26'), '0xc000021a/0xffffffff');
    assert.equal(R.ipMark('0.0.0.0/0'), '0x00000000/0x00000000');
    assert.equal(R.ipInSource('192.0.2.27', '192.0.2.0/24'), true);
    assert.equal(R.ipInSource('192.0.3.1', '192.0.2.0/24'), false);

    // R12 exact device constants and TV bypass vs phone inclusion reasons.
    const r12 = R.computeAclNormalizeEnvelope(R.makeData({
        mainMode: 7,
        defaults: R.makeDefaults({mode: 'follow', format: '2', udp: '1', quic: '1', ports: '443'}),
        rows: [row(1, 'mac', TV_IP, TV_MAC, 0, 'all'), row(2, 'mac', PHONE_IP, PHONE_MAC, 7, '80,443')],
        probes: [probe('tv'), probe('phone', {ip: PHONE_IP, mac: PHONE_MAC, source6: '2001:db8::27'})],
    })).data;
    assert.equal(R.validateDataOut(r12), true);
    assert.ok(allEvidenceValid(r12));
    for (const fam of ['4', '6']) {
        const tv = dec(r12, 'tv', fam), ph = dec(r12, 'phone', fam);
        assert.deepEqual([tv.aclId, tv.entered, tv.reason, tv.notEnteredReason], ['acl_1', false, 'MODE_0_BYPASS', 'MODE_0_BYPASS']);
        assert.deepEqual([ph.aclId, ph.entered, ph.reason, ph.notEnteredReason], ['acl_2', true, 'NEXT_ACL', null]);
        assert.deepEqual([ph.result, ph.reasonCategory], ['next_acl', 'next_acl']);
        assert.deepEqual([tv.dns.action, ph.dns.action], ['return', 'dnat']);
        assert.equal(tv.raw.transport, 'tcp');
        assert.equal(tv.raw.port, 443);
        assert.equal(tv.raw.domain, 'video.invalid');
    }

    // Deep-frozen model input cannot be mutated by pure model.
    const frozenInput = deepFreeze(R.makeData({
        rows: [row(1, '', TV_IP, TV_MAC, 7, '443')],
        draft: {op: 'delete', index: 1, position: null, row: null, defaults: null, confirm: false},
        probes: [probe('tv')],
    }));
    const pureOut = R.computeModel(frozenInput);
    assert.equal(R.validateDataOut(pureOut), true);

    // Strict request and response validators reject extra/missing keys, duplicates and non-predicted evidence.
    const goodData = R.makeData({rows: [row(1, 'ip', TV_IP, '', 7, '443')], probes: [probe('tv')]});
    const goodMsg = R.makeRequest(goodData);
    assert.equal(R.checkRequestEnvelope(goodMsg), true);
    const badMsgs = [];
    for (const k of R.DATA_KEYS) {
        const d = JSON.parse(JSON.stringify(goodData));
        delete d[k];
        badMsgs.push(R.makeRequest(d));
    }
    for (const fn of [
        d => { d.extra = 1; }, d => { d.schema = 3; }, d => { d.v = 1; },
        d => { d.rows = [Object.assign(row(1, 'ip', TV_IP, '', 2, '443'), {extra: 1})]; },
    ]) {
        const d = JSON.parse(JSON.stringify(goodData));
        fn(d);
        badMsgs.push(R.makeRequest(d));
    }
    for (const m of badMsgs) assert.equal(R.checkRequestEnvelope(m), false, JSON.stringify(m).slice(0, 160));

    const dupText = JSON.stringify(goodMsg).replace('"v":1', '"v":1,"v":1');
    assert.equal(R.hasDuplicateJsonKey(dupText), true);

    const env = R.computeAclNormalizeEnvelope(goodData);
    assert.equal(R.validateResponse(env), true);
    const badEv = JSON.parse(JSON.stringify(env));
    badEv.data.acl4[0].evidence = 'loaded';
    assert.equal(R.validateResponse(badEv), false);
    const badWrites = JSON.parse(JSON.stringify(env));
    badWrites.data.issues = [];
    badWrites.data.preview.writes = 1;
    assert.equal(R.validateResponse(badWrites), false);

    // Browser-like VM context exports Fss4Acl and produces identical pure output.
    const sandbox = {Fss4Txn: Txn};
    vm.runInNewContext(fs.readFileSync(MODULE_PATH, 'utf8'), sandbox);
    assert.ok(sandbox.Fss4Acl);
    assert.equal(typeof sandbox.Fss4Acl.computeAclNormalizeEnvelope, 'function');
    const vmOut = sandbox.Fss4Acl.computeAclNormalizeEnvelope(goodData);
    assert.deepEqual(JSON.parse(JSON.stringify(vmOut)), env);
}

function testReviewRegressions() {
    // 1. entry6=false never installs ACL6 and matches decisions; entry6=true unchanged.
    const v6Rows = [
        row(1, 'mac', TV_IP, TV_MAC, 7, '443'),
        row(2, 'ip', '192.0.2.0/24', '', 2, '443'),
        row(3, 'bad_enum', '', '', 2, 'all'),
    ];
    const off6 = R.computeAclNormalizeEnvelope(R.makeData({rows: v6Rows, entry6: false, probes: [probe('tv')]})).data;
    assert.equal(R.validateResponse(R.computeAclNormalizeEnvelope(R.makeData({rows: v6Rows, entry6: false, probes: [probe('tv')]}))), true);
    for (const it of off6.acl6) {
        assert.equal(it.applicable, false);
        assert.equal(it.reason, 'ENTRY6_DISABLED');
        assert.equal(it.notEnteredReason, 'ENTRY6_DISABLED');
        if (it.effective !== null) {
            assert.equal(it.effective.sourceRule, null);
            assert.equal(it.effective.action, 'none');
        }
    }
    for (const d of off6.decisions.filter(x => x.family === '6')) {
        assert.deepEqual([d.entered, d.outcome, d.reason, d.notEnteredReason], [false, 'not_entered', 'ENTRY6_DISABLED', 'ENTRY6_DISABLED']);
    }
    const on6 = R.computeAclNormalizeEnvelope(R.makeData({rows: v6Rows, entry6: true, probes: [probe('tv')]})).data;
    assert.deepEqual([on6.acl6[0].applicable, on6.acl6[0].reason, dec(on6, 'tv', '6').reason], [true, 'ACL_COMPILED', 'FIRST_MATCH']);

    // 2. Row 1 TV and row 2 phone: phone match is NEXT_ACL in all three fields; invalid-only prefix stays FIRST_MATCH.
    const tvRow = row(1, 'mac', '', TV_MAC, 7, '443');
    const phRow = row(2, 'mac', '', PHONE_MAC, 7, '443');
    const two = R.computeAclNormalizeEnvelope(R.makeData({
        rows: [tvRow, phRow], probes: [probe('tv'), probe('phone', {ip: PHONE_IP, mac: PHONE_MAC})],
    })).data;
    assert.deepEqual([dec(two, 'tv', '4').reason, dec(two, 'tv', '4').result, dec(two, 'tv', '4').reasonCategory], ['FIRST_MATCH', 'first_match', 'first_match']);
    for (const fam of ['4', '6']) {
        const ph = dec(two, 'phone', fam);
        assert.deepEqual([ph.aclId, ph.reason, ph.result, ph.reasonCategory], ['acl_2', 'NEXT_ACL', 'next_acl', 'next_acl']);
    }
    const badFirst = R.computeAclNormalizeEnvelope(R.makeData({
        rows: [row(9, 'bogus', '', '', 'bad', ''), tvRow], probes: [probe('tv')],
    })).data;
    assert.equal(dec(badFirst, 'tv', '4').reason, 'FIRST_MATCH');
    const portStop = R.computeAclNormalizeEnvelope(R.makeData({
        rows: [tvRow, dictRow(phRow, {port: '443'}), row(3, 'mac', '', PHONE_MAC, 5, 'all')],
        probes: [probe('phone', {ip: PHONE_IP, mac: PHONE_MAC, port: 22})],
    })).data;
    const ps = dec(portStop, 'phone', '4');
    assert.deepEqual([ps.aclId, ps.reason, ps.result, ps.reasonCategory, ps.skipped.map(s => s.id)], ['acl_2', 'PORT_EXCLUDED', 'not_entered', 'not_entered', ['acl_1']]);

    // 3. Gate scope and quic/DNS comparison rules.
    const baseRows = [
        row(1, 'mac', '', TV_MAC, 7, '80,443', {id: 'one', udp: '1', quic: '1'}),
        row(2, 'ip', '198.51.100.0/24', '', 2, '80,443', {id: 'two'}),
    ];
    const probes = [probe('tv'), probe('phone', {ip: PHONE_IP, mac: PHONE_MAC})];
    const m72 = R.computeAclNormalizeEnvelope(R.makeData({
        rows: baseRows, probes,
        draft: {op: 'upsert', index: 1, position: null, row: dictRow(baseRows[0], {mode: '2'}), defaults: null, confirm: false},
    })).data;
    assert.equal(m72.allowed, true);
    assert.equal(m72.preview.scopeGateApplicable, false);
    assert.equal(m72.preview.scopeExpanded, false);
    assert.deepEqual(subjChange(m72, 'tv', 'acl4').fields, ['mode']);
    assert.equal(subjChange(m72, 'tv', 'acl4').expanded, false);
    assert.equal(subjChange(m72, 'tv', 'dns4').changed, false);

    const sd = R.computeAclNormalizeEnvelope(R.makeData({
        rows: baseRows, probes,
        draft: {op: 'set_default', index: 0, position: null, row: null,
            defaults: R.makeDefaults({mode: '0', format: '2', udp: '0', quic: '1', ports: '80,443'}), confirm: false},
    })).data;
    assert.equal(sd.allowed, true);
    assert.equal(sd.reason, 'NO_IMPACT_EXPANSION');

    const qOff = R.computeAclNormalizeEnvelope(R.makeData({
        rows: baseRows, probes,
        draft: {op: 'upsert', index: 1, position: null, row: dictRow(baseRows[0], {quic: '0'}), defaults: null, confirm: false},
    })).data;
    const qc = subjChange(qOff, 'tv', 'acl4');
    assert.ok(qc.fields.includes('blockQuic'));
    assert.equal(qc.changed, true);
    assert.equal(qc.expanded, true);

    const unrelated = R.computeAclNormalizeEnvelope(R.makeData({
        rows: baseRows.concat([row(3, 'ip', '203.0.113.0/24', '', 2, '80')]), probes,
        draft: {op: 'upsert', index: 3, position: null, row: row(3, 'ip', '203.0.113.0/24', '', 5, '443'), defaults: null, confirm: false},
    })).data;
    assert.equal(unrelated.changed, false);
    assert.equal(unrelated.preview.changed, false);
    assert.equal(unrelated.preview.draftChanged, true);
    assert.ok(unrelated.preview.subjects.every(s => s.changes.every(c => c.changed === false)));

    const dDown = R.computeAclNormalizeEnvelope(R.makeData({
        rows: [tvRow], probes: [probe('tv')],
        draft: {op: 'upsert', index: 1, position: null, row: dictRow(tvRow, {mode: '0'}), defaults: null, confirm: false},
    })).data;
    assert.deepEqual(subjChange(dDown, 'tv', 'dns4'), {scope: 'dns4', changed: true, expanded: false, unknown: false, fields: ['action', 'hijack'], queryType: 'A'});
    assert.equal(subjChange(dDown, 'tv', 'dns6').queryType, 'AAAA');
    assert.equal(subjChange(dDown, 'tv', 'dns6').expanded, false);

    // 4. Duplicate upsert ID rejects safely (after unchanged, unique); rowOrder validated everywhere.
    const rowsNamed = [dictRow(tvRow, {id: 'tv'}), dictRow(phRow, {id: 'phoneRow'})];
    const dupDraft = {op: 'upsert', index: 1, position: null, row: dictRow(tvRow, {id: 'phoneRow', mode: '2'}), defaults: null, confirm: false};
    const dupOut = R.computeAclNormalizeEnvelope(R.makeData({rows: rowsNamed, probes, draft: dupDraft})).data;
    assert.equal(R.validateDataOut(dupOut), true);
    assert.deepEqual([dupOut.allowed, dupOut.reason, dupOut.preview.candidateError], [false, 'DUPLICATE_ACL_ID', 'DUPLICATE_ACL_ID']);
    assert.deepEqual(dupOut.after, dupOut.before);
    assert.ok(uniqueRowIds(dupOut.after.acl4));
    const ownKeep = R.computeAclNormalizeEnvelope(R.makeData({
        rows: rowsNamed, probes,
        draft: {op: 'upsert', index: 1, position: null, row: dictRow(tvRow, {id: null, mode: '2'}), defaults: null, confirm: false},
    })).data;
    assert.equal(ownKeep.preview.candidateError, null);
    assert.ok(uniqueRowIds(ownKeep.after.acl4));

    const kv3 = {
        ss_acl_ip_1: '192.0.2.1', ss_acl_mode_1: '2', ss_acl_port_1: '80',
        ss_acl_ip_2: '192.0.2.2', ss_acl_mode_2: '2', ss_acl_port_2: '80',
        ss_acl_ip_3: '192.0.2.3', ss_acl_mode_3: '2', ss_acl_port_3: '80',
    };
    for (const ro of [[1, 1, 3], [1, 3], [1, 2, 4]]) {
        const d = R.makeData({kv: kv3, rowOrder: ro});
        assert.equal(R.checkRequestEnvelope(R.makeRequest(d)), false);
        const pure = R.computeModel(d);
        assert.equal(pure.__fault.path, 'data.rowOrder');
        assert.equal(R.computeAclNormalizeEnvelope(d).kind, 'error');
    }
    const roOk = R.computeAclNormalizeEnvelope(R.makeData({kv: kv3, rowOrder: [3, 1, 2]})).data;
    assert.deepEqual(roOk.acl4.filter(x => x.kind === 'row').map(x => x.index), [3, 1, 2]);

    // 5. Bad envelopes have identical strict paths and never invoke send.
    for (const bad of [{}, null, [], 1, {v: 1}, {kind: 'request'}]) {
        const e = R.computeAclNormalizeEnvelope(bad);
        assert.equal(e.kind, 'error');
        assert.deepEqual(e.data, R.faultEnvelope('INVALID_REQUEST', 'request', 'preview').data);
        assert.equal(R.validateResponse(e), true);
    }

    // 6. Phase 0 remediation: B1 (kv + upsert id=null), M6 (quicBlocked, EXT IPv4 TCP-only, dns_eval entry6-before-mac), invalid defaults.ports.
    const kvUpsert = R.computeAclNormalizeEnvelope(R.makeData({
        kv: {ss_acl_match_1: 'mac', ss_acl_mac_1: TV_MAC, ss_acl_mode_1: '7', ss_acl_port_1: '443', ss_basic_mode: '7'},
        probes: [probe('tv'), probe('phone', {ip: PHONE_IP, mac: PHONE_MAC})],
        draft: {op: 'upsert', index: 1, position: null, row: row(1, 'mac', null, TV_MAC, 2, '80,443'), defaults: null, confirm: false},
    })).data;
    assert.equal(kvUpsert.allowed, true);
    assert.equal(kvUpsert.after.acl4[0].id, 'acl_1');
    assert.equal(kvUpsert.preview.candidateRows[0].id, 'acl_1');

    const quicRes = R.computeAclNormalizeEnvelope(R.makeData({
        rows: [row(1, 'mac', '', TV_MAC, 7, '443', {udp: '0', quic: '1'}), row(2, 'mac', '', PHONE_MAC, 0, 'all', {udp: '0', quic: '1'})],
        probes: [probe('tv', {transport: 'udp', port: 443}), probe('phone', {ip: PHONE_IP, mac: PHONE_MAC, transport: 'udp', port: 443})],
    })).data;
    assert.equal(dec(quicRes, 'tv', '4').entered, false);
    assert.equal(dec(quicRes, 'tv', '4').effective.quicBlocked, true);
    assert.equal(dec(quicRes, 'phone', '4').effective.quicBlocked, false);

    const extRes = R.computeAclNormalizeEnvelope(R.makeData({
        rows: [row(1, 'ip', TV_IP, '', 7, 'all', {udp: '1', quic: '0'})],
        probes: [probe('rTcp', {entry: 'router', transport: 'tcp', port: 443}), probe('rUdp', {entry: 'router', transport: 'udp', port: 443})],
    })).data;
    assert.equal(dec(extRes, 'rTcp', '4').entered, true);
    assert.equal(dec(extRes, 'rTcp', '6').reason, 'EXT_IPV4_TCP_ONLY');
    assert.equal(dec(extRes, 'rUdp', '4').reason, 'EXT_IPV4_TCP_ONLY');
    assert.equal(dec(extRes, 'rUdp', '6').reason, 'EXT_IPV4_TCP_ONLY');

    const dnsOffNoMac = R.computeAclNormalizeEnvelope(R.makeData({
        rows: [row(1, 'mac', '', TV_MAC, 7, '443')], entry6: false, probes: [probe('p', {mac: ''})],
    })).data;
    assert.deepEqual([dec(dnsOffNoMac, 'p', '6').dns.reason, dec(dnsOffNoMac, 'p', '6').dns.evidence], ['ENTRY6_DISABLED', 'predicted']);

    const badPortsDef = R.computeAclNormalizeEnvelope(R.makeData({
        rows: [], defaults: R.makeDefaults({mode: 'follow', format: '2', ports: 'bad_port'}), mainMode: 7,
        probes: [probe('tv'), probe('phone', {ip: PHONE_IP, mac: PHONE_MAC})],
        draft: {op: 'upsert', index: 1, position: 0, row: row(1, 'mac', '', TV_MAC, 7, '443'), defaults: null, confirm: false},
    })).data;
    assert.equal(badPortsDef.allowed, false);
    assert.equal(badPortsDef.reason, 'IMPACT_UNKNOWN');
}

function dictRow(r, patch) { return Object.assign({}, r, patch); }

function testAdapterAndBridge() {
    const jqProbe = spawnSync('sh', ['-c', 'command -v jq'], {encoding: 'utf8'});
    assert.equal(jqProbe.status, 0, 'jq missing');
    const jq = process.env.FSS4_TEST_JQ || jqProbe.stdout.trim();
    const bb = process.env.FSS_TEST_BUSYBOX || '';
    const useBb = Boolean(bb && process.env.FSS4_ACL_JS_BUSYBOX === '1');
    const useApplets = process.env.FSS4_BUSYBOX_APPLETS === '1';

    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'fss4-acl-js-'));
    process.on('exit', () => { try { fs.rmSync(tmp, {recursive: true, force: true}); } catch (e) {} });
    const bin = path.join(tmp, 'bin');
    const appletDir = path.join(tmp, 'applets');
    fs.mkdirSync(bin, {recursive: true, mode: 0o700});
    if (useApplets) {
        assert.ok(bb, 'applet mode requires busybox');
        fs.mkdirSync(appletDir, {recursive: true, mode: 0o700});
        for (const name of ['cat', 'mkdir', 'rm', 'chmod', 'mktemp']) {
            fs.symlinkSync(bb, path.join(appletDir, name));
        }
        const probe = spawnSync(bb, ['ash', '-c', 'for c in cat mkdir rm chmod mktemp; do command -v "$c"; done'], {
            env: Object.assign({}, process.env, {PATH: appletDir + ':/usr/bin:/bin'}), encoding: 'utf8',
        });
        assert.equal(probe.status, 0, probe.stderr);
        for (const p of probe.stdout.trim().split('\n')) {
            assert.equal(fs.realpathSync(p), fs.realpathSync(bb), 'applet must resolve to busybox');
        }
    }
    const opsLog = path.join(tmp, 'forbidden.log');
    for (const name of ['dbus', 'arp', 'ip', 'iptables', 'ip6tables', 'service', 'crontab', 'dummy_script.sh']) {
        fs.writeFileSync(path.join(bin, name), `#!/bin/sh\nprintf '%s\\n' "${name} $*" >> '${opsLog}'\nexit 9\n`, {mode: 0o755});
    }

    function bridge(rawJson) {
        const prefix = useBb ? [bb, 'ash'] : ['sh'];
        const p = spawnSync(prefix[0], [...prefix.slice(1), ACL_SH, 'acl.normalize'], {
            input: rawJson, encoding: 'utf8', timeout: 60000,
            env: Object.assign({}, process.env, {
                PATH: bin + ':' + (useApplets ? appletDir + ':' : '') + (process.env.PATH || '/usr/bin:/bin'),
                FSS4_JQ_BIN: jq, LC_ALL: 'C', TMPDIR: tmp,
            }),
        });
        assert.equal(p.status, 0, `shell bridge rc=${p.status} stderr=${p.stderr}`);
        assert.equal(p.stderr, '', `shell bridge stderr=${p.stderr}`);
        return p.stdout;
    }

    const reviewProbes = [probe('tv'), probe('phone', {ip: PHONE_IP, mac: PHONE_MAC})];
    const namedRows = [dictRow(row(1, 'mac', '', TV_MAC, 7, '443'), {id: 'tv'}), dictRow(row(2, 'mac', '', PHONE_MAC, 7, '443'), {id: 'phoneRow'})];
    const dataList = [
        R.makeData({rows: [row(1, 'ip_mac', TV_IP, TV_MAC, 7, '443', {udp: '1', quic: '0'})], probes: [probe('tv')]}),
        R.makeData({kv: {ss_acl_match_1: 'mac', ss_acl_mac_1: TV_MAC, ss_acl_mode_1: '0', ss_acl_port_1: 'all', ss_acl_default_mode: '0'}, schema: 1, probes: [probe('tv')]}),
        R.makeData({rows: [row(1, 'ip', '192.0.2.0/24', '', 2, '80')], draft: {op: 'delete', index: 1, position: null, row: null, defaults: null, confirm: false}, probes: [probe('tv')]}),
        R.makeData({rows: namedRows, entry6: false, probes: reviewProbes}),
        R.makeData({rows: namedRows, probes: reviewProbes, draft: {op: 'upsert', index: 1, position: null, row: dictRow(namedRows[0], {id: 'phoneRow', mode: '2'}), defaults: null, confirm: false}}),
        R.makeData({rows: namedRows, probes: reviewProbes, draft: {op: 'upsert', index: 1, position: null, row: dictRow(namedRows[0], {mode: '2', quic: '0'}), defaults: null, confirm: false}}),
        R.makeData({kv: {ss_acl_match_1: 'mac', ss_acl_mac_1: TV_MAC, ss_acl_mode_1: '7', ss_acl_port_1: '443', ss_basic_mode: '7'}, probes: reviewProbes, draft: {op: 'upsert', index: 1, position: null, row: row(1, 'mac', null, TV_MAC, 2, '80,443'), defaults: null, confirm: false}}),
        R.makeData({rows: [row(1, 'ip', TV_IP, '', 7, 'all', {udp: '0', quic: '1'})], entry6: false, probes: [probe('tv', {transport: 'udp', port: 443, mac: ''}), probe('r', {entry: 'router', transport: 'udp', port: 443})]}),
    ];
    const beforeTree = snapshotTree(tmp);

    const goodCaps = {authenticated: true, sameOrigin: true, queryableResponse: true};
    let sends = 0;
    const ad = R.createAclAdapter({
        capabilities: goodCaps, transport: 'node-test-shell',
        send: raw => { sends++; return bridge(raw); },
    });
    for (const d of dataList) {
        const res = ad.normalize(R.makeRequest(d));
        assert.equal(res.kind, 'response', JSON.stringify(res).slice(0, 300));
        assert.equal(R.validateResponse(res), true);
        assert.deepEqual(ad.previewLocal(d), res, 'local pure preview differs from shell bridge');
    }
    assert.equal(sends, dataList.length);
    assert.equal(fs.existsSync(opsLog), false, 'fixture bridge touched DBus/neighbor/firewall/service commands');
    assert.deepEqual(snapshotTree(tmp), beforeTree, 'full bridge directory tree (including new/removed files) changed');

    let localSends = 0;
    const countSend = () => { localSends++; return '{}'; };
    const noCap = R.createAclAdapter({capabilities: {authenticated: true}, send: countSend});
    assert.equal(noCap.normalize(goodMsgOr(dataList[0])).data.code, 'TRANSPORT_UNAVAILABLE');
    const capAd = R.createAclAdapter({capabilities: goodCaps, send: countSend});
    const badReq = R.makeRequest(dataList[0]);
    badReq.data.unknown = true;
    assert.equal(capAd.normalize(badReq).data.code, 'INVALID_REQUEST');
    assert.equal(capAd.normalize({}).data.path, 'request');
    assert.equal(capAd.normalize(null).data.path, 'request');
    assert.equal(localSends, 0);

    const malformedAd = R.createAclAdapter({capabilities: goodCaps, send: () => '{"v":1,"v":1,"method":"acl.normalize","kind":"response","data":{}}'});
    assert.equal(malformedAd.normalize(dataList[0]).data.code, 'INVALID_RESPONSE');
    const wrongEvAd = R.createAclAdapter({capabilities: goodCaps, send: () => {
        const e = R.computeAclNormalizeEnvelope(dataList[0]);
        e.data.evidence = 'probe';
        return JSON.stringify(e);
    }});
    assert.equal(wrongEvAd.normalize(dataList[0]).data.code, 'INVALID_RESPONSE');

    // Async transport is supported and never rewrites request method.
    return (async function() {
        const asyncAd = R.createAclAdapter({capabilities: goodCaps, send: async raw => bridge(raw)});
        const out = await asyncAd.normalize(dataList[0]);
        assert.equal(out.kind, 'response');
        assert.equal(R.validateResponse(out), true);
    })();
}
function goodMsgOr(data) { return R.makeRequest(data); }

async function main() {
    testPureAndOracles();
    testReviewRegressions();
    await testAdapterAndBridge();
    console.log(`fss4_acl.js OK (busybox=${process.env.FSS4_ACL_JS_BUSYBOX === '1'}, applets=${process.env.FSS4_BUSYBOX_APPLETS === '1'})`);
}

main().catch(err => { console.error(err); process.exit(1); });
