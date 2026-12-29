#!/usr/bin/env node
/* Stage 3 Beta Hardening test suite (Route B PR 1: ES5 resilience, redaction, L3 failover/diag parity,
 * Stage 3.2/3.3 interactive workbenches, DOM button-order invariants, and zero-write guarantees).
 */
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const ROOT = path.resolve(__dirname, '..');
const RES = path.join(ROOT, 'fancyss', 'res');
const DomHarness = require(path.join(__dirname, 'fss4_dom_harness.js'));
const {stage3: BROWSER_STAGE3_CASES, exerciseStage3} = require(path.join(__dirname, 'fss4_stage3_browser.js'));

function b64(str) {
    return Buffer.from(String(str), 'utf8').toString('base64');
}

function readRes(name) {
    return fs.readFileSync(path.join(RES, name), 'utf8');
}

function createStage3Env(opts) {
    opts = opts || {};
    const mini = DomHarness.createMiniWindow();
    const doc = mini.doc;
    const mount = doc.createElement('div');
    mount.id = 'mount';
    doc.body.appendChild(mount);

    // Test-local DOM shims on MElement for browser-equivalent Event dispatch & replaceChildren
    const proto = DomHarness.MElement.prototype;
    if (typeof proto.replaceChildren !== 'function') {
        proto.replaceChildren = function() {
            while (this.firstChild) this.removeChild(this.firstChild);
        };
    }
    if (typeof proto.dispatchEvent !== 'function') {
        proto.dispatchEvent = function(ev) {
            const type = ev && ev.type;
            const bubbles = !!(ev && ev.bubbles);
            const chain = [];
            let cur = this;
            while (cur) { chain.push(cur); cur = cur.parentNode; }
            for (let i = 0; i < chain.length; i++) {
                const node = chain[i];
                if (i > 0 && !bubbles) break;
                const listeners = (node._listeners || []).filter(l => l.type === type);
                for (const l of listeners) l.fn.call(node, ev);
                if (typeof node['on' + type] === 'function') node['on' + type].call(node, ev);
            }
            return true;
        };
    }
    const origCreateElement = doc.createElement.bind(doc);
    doc.createElement = function(tag) {
        const el = origCreateElement(tag);
        if (String(tag).toLowerCase() === 'input') {
            el.files = [];
        }
        return el;
    };

    const writes = [];
    const fetches = [];
    const navCalls = [];
    const forbidden = function(name) {
        return function() {
            writes.push(name);
            throw new Error('Unexpected write or network call: ' + name);
        };
    };

    const win = {
        document: doc,
        PKG_TYPE: opts.edition || 'full',
        PKG_ARCH: 'hnd_v8',
        PKG_NAME: 'fancyss',
        db_ss: Object.assign({}, opts.db_ss || {}),
        db_fss: Object.assign({}, opts.db_fss || {}),
        db_acl: Object.assign({}, opts.db_acl || {}),
        writeCount: 0,
        setTimeout: setTimeout,
        clearTimeout: clearTimeout,
        Date: Date,
        JSON: JSON,
        Math: Math,
        Number: Number,
        String: String,
        Boolean: Boolean,
        Array: Array,
        Object: Object,
        RegExp: RegExp,
        Error: Error,
        isFinite: isFinite,
        isNaN: isNaN,
        parseInt: parseInt,
        parseFloat: parseFloat,
        encodeURIComponent: encodeURIComponent,
        decodeURIComponent: decodeURIComponent,
        Event: function(type, init) {
            return {type: type, bubbles: !!(init && init.bubbles), cancelable: !!(init && init.cancelable)};
        },
        btoa: function(s) { return Buffer.from(String(s), 'binary').toString('base64'); },
        atob: function(s) { return Buffer.from(String(s), 'base64').toString('binary'); },
        push_data: forbidden('push_data'),
        push_data_ws: forbidden('push_data_ws'),
        save_failover: forbidden('save_failover'),
        dummy_script: forbidden('dummy_script'),
        save: forbidden('save'),
        XMLHttpRequest: forbidden('XMLHttpRequest'),
        fetch: opts.fetch || function(url) {
            fetches.push(url);
            writes.push('fetch:' + url);
            throw new Error('Unexpected fetch: ' + url);
        },
        Fss4Nav: opts.nav !== undefined ? opts.nav : {
            navigateTo: function(hash) { navCalls.push({method: 'navigateTo', hash: hash}); }
        }
    };

    if (opts.noPromise) {
        win.Promise = undefined;
    } else {
        win.Promise = Promise;
    }
    if (opts.noUrl) {
        win.URL = undefined;
    } else {
        win.URL = URL;
    }
    if (opts.noBlob) {
        win.Blob = undefined;
    } else {
        win.Blob = typeof Blob === 'function' ? Blob : function(parts, bag) { this.parts = parts; this.type = bag && bag.type; };
    }
    if (opts.abortController !== undefined) {
        win.AbortController = opts.abortController;
    } else {
        win.AbortController = AbortController;
    }

    win.window = win;
    win.self = win;
    win.globalThis = win;
    doc.defaultView = win;

    const ctx = vm.createContext(win);
    const ordered = [
        'fss4-txn.js',
        'fss4-refs.js',
        'fss4-acl.js',
        'fss4-routes.js',
        'fss4-health.js',
        'fss4-shunt-exec.js',
        'fss4-network.js',
        'fss4-imports.js',
        'fss4-maintenance.js',
        'fss4-transport.js',
        'fss4-overview.js',
        'fss4-failover.js',
        'fss4-diagnostics.js',
        'fss4-logs.js',
        'fss4-stage3.js'
    ];
    for (const file of ordered) {
        vm.runInContext(readRes(file), ctx, {filename: file});
    }
    return {win, doc, ctx, writes, fetches, navCalls};
}

function makeDeferredThenable() {
    let state = 0, value;
    const listeners = [];
    function flush() {
        while (listeners.length) {
            const l = listeners.shift();
            const fn = state === 1 ? l.ok : l.err;
            if (typeof fn === 'function') fn(value);
        }
    }
    const thenable = {
        then: function(ok, err) {
            listeners.push({ok: ok, err: err});
            if (state !== 0) flush();
            return thenable;
        },
        'catch': function(err) { return thenable.then(undefined, err); }
    };
    return {
        thenable,
        resolve: function(v) { if (state === 0) { state = 1; value = v; flush(); } },
        reject: function(e) { if (state === 0) { state = 2; value = e; flush(); } }
    };
}

function testEs5AndLfHygiene() {
    const files = ['fss4-diagnostics.js', 'fss4-logs.js', 'fss4-stage3.js'];
    for (const file of files) {
        const raw = readRes(file);
        assert.equal(raw.indexOf('\r'), -1, file + ' must use pure LF line endings');
        assert.doesNotMatch(raw, /\b(let|const|class)\s+[A-Za-z_$]/, file + ' must not use let/const/class');
        assert.doesNotMatch(raw, /=>/, file + ' must not use arrow functions');
        assert.equal(raw.indexOf('`'), -1, file + ' must not use template literals');
        assert.doesNotMatch(raw, /\.innerHTML\b/, file + ' must not use .innerHTML');
        assert.doesNotMatch(raw, /\b(localStorage|sessionStorage)\b/, file + ' must not use Web Storage');
        assert.doesNotMatch(raw, /\bObject\.assign\b|\bArray\.from\b|\.includes\(|\.startsWith\(|\.endsWith\(/, file + ' must stay pure ES5');
    }
}

function testEs5MissingPromiseUrlBlobFallback() {
    const env = createStage3Env({noPromise: true, noUrl: true, noBlob: true});
    const {win, doc, ctx} = env;
    assert.equal(vm.runInContext('typeof Promise', ctx), 'undefined', 'VM sandbox must truly lack Promise');
    assert.equal(vm.runInContext('typeof URL', ctx), 'undefined', 'VM sandbox must truly lack URL');
    assert.equal(vm.runInContext('typeof Blob', ctx), 'undefined', 'VM sandbox must truly lack Blob');

    // 1. Fss4Diagnostics.terminalSummary cleanly returns null when URL is absent
    const now = Date.UTC(2026, 9, 1);
    const har = JSON.stringify({log: {entries: [{
        request: {url: 'https://example.invalid/path'},
        startedDateTime: new Date(now - 1000).toISOString(),
        time: 20,
        serverIPAddress: '192.0.2.17',
        response: {status: 200, httpVersion: 'h2'},
        timings: {send: 1, wait: 10, receive: 9}
    }]}});
    assert.equal(win.Fss4Diagnostics.terminalSummary(har, {domain: 'example.invalid', port: 443, protocol: 'tcp', family: '4'}, now), null);

    // 2. Fss4Diagnostics.createProbe works without native Promise (sync + deferred thenable + cancel + reject)
    const R = win.Fss4Routes;
    const epoch = R.makeEpoch();
    const snap = {
        epoch, loadedEvidence: Object.assign({}, epoch, {verified: true, readback: true}),
        snapshotId: 'R12', schema: 2,
        nodes: [{locator: 1, uid: 'N:1', identity: 'n1', source: 'N', type: 4, state: 'ready'}],
        refs: [
            {owner: 'sys', role: 'system', family: 'both', binding: 'fixed', uid: 'N:1', locator: 1, active: true, front: 'inherit', frontUid: null},
            {owner: 'def', role: 'fallback', family: 'both', binding: 'fixed', uid: 'N:1', locator: 1, active: true, front: 'inherit', frontUid: null}
        ],
        rules: [], kv: {ss_basic_mode: '7'}, acl: {mainMode: 7, rows: []}, capabilities: {udp: true, ext: true, mangle: true}
    };
    const table = R.computeRoutesCompileDetailed(R.makeCompileData({view: 'loaded'}), snap).table;
    const req = R.makeTraceData({tableId: table.tableId});
    const route = win.Fss4Diagnostics.trace(req, table);
    let nowMs = 100, aborted = 0, activeDef = null;
    const clock = {now: function() { return nowMs; }, set: function() { return 1; }, clear: function() {}};
    const probe = win.Fss4Diagnostics.createProbe(function(task) {
        activeDef = makeDeferredThenable();
        return {promise: activeDef.thenable, abort: function() { aborted++; }};
    }, function() { return {query: req, table: table}; }, clock);

    let probeRes1 = null, busyRes = null;
    probe.run().then(function(s) { probeRes1 = s; });
    probe.run().then(function(s) { busyRes = s; });
    assert.equal(busyRes, 'busy');
    assert.equal(probeRes1, null);
    nowMs = 101;
    activeDef.resolve({kind: 'request', id: 1, query: req, route: route, at: 101, samePath: true, result: 'ok'});
    assert.equal(probeRes1, 'ok');

    let cancelRes = null;
    probe.run().then(function(s) { cancelRes = s; });
    probe.cancel();
    assert.equal(cancelRes, 'cancelled');
    assert.equal(aborted, 1);

    let failRes = null;
    win.Fss4Diagnostics.createProbe(function() {
        const d = makeDeferredThenable();
        d.reject(new Error('offline'));
        return d.thenable;
    }, function() { return {query: req, table: table}; }, clock).run().then(function(s) { failRes = s; });
    assert.equal(failRes, 'failed');

    // 3. Fss4Diagnostics.browserControl works without native Promise
    let bcRes = null, bcLimited = null;
    win.Fss4Diagnostics.browserControl({}).run().then(function(s) { bcLimited = s; });
    assert.equal(bcLimited, 'limited');
    const bcDef = makeDeferredThenable();
    const bc = win.Fss4Diagnostics.browserControl({
        AbortController: function() { this.signal = {aborted: false}; this.abort = function() { this.signal.aborted = true; }; },
        setTimeout: function() { return 1; },
        clearTimeout: function() {},
        fetch: function() { return bcDef.thenable; }
    });
    bc.run().then(function(s) { bcRes = s; });
    bcDef.resolve({status: 204});
    assert.equal(bcRes, 'received');

    // 4. Fss4Logs.logs().refresh works without native Promise
    const book = win.Fss4Logs.logs(1000);
    book.select('resolver');
    let logOk = null;
    book.refresh(function(url) {
        assert.equal(url, '/_temp/dns_cdn.txt');
        return {status: 200, text: function() { return '1 192.0.2.9 mainland_ip! secret.invalid'; }};
    }, 'cdn').then(function(ok) { logOk = ok; });
    assert.equal(logOk, true);
    assert.equal(book.read().items.length, 1);

    // 5. Fss4Stage3 readAction, readDns, history-logs refresh & download guard without Promise/URL/Blob
    const root = doc.getElementById('mount');
    win.Fss4Transport = {
        queryInstall: function(task) {
            return {
                requestId: task, version: '4.0.1', phase: 'returned', originalEnabled: false,
                registration: 'verified', service: 'disabled', communication: 'pending',
                current: false, bootRelation: 'same'
            };
        },
        probeRouterTransport: function() {
            const ep = R.makeEpoch();
            const rt = Object.assign({}, ep, {
                schema: 1, kind: 'fss4-real-dns-runtime', source: 'real_dns_executor',
                dnsPlan: '2', udp: 'verified', tcp: 'verified', query: 'verified',
                verified: true, tcpVerified: true, udpVerified: true, queryVerified: true, lastRequestId: 'R12'
            });
            return Object.assign({}, ep, {
                epoch: ep, ok: true, realWriteScope: 'dns.plan', writes: 0, runtimeEvidence: rt,
                guardState: 'unchanged', externalDrift: false, serviceEnabled: true, loadedDns: '2'
            });
        }
    };

    // versions-rules readAction without Promise
    win.Fss4Stage3.render(root, 'versions-rules');
    const taskInput = root.querySelector('[data-option="installTask"]');
    taskInput.value = '100-2';
    taskInput.oninput();
    root.querySelector('button').click();
    assert.ok(root.textContent.includes('版本 4.0.1'), 'readAction must resolve synchronously when Promise is absent: ' + root.textContent);

    // plan-overview readDns without Promise
    root.replaceChildren();
    win.Fss4Stage3.render(root, 'plan-overview');
    const dnsBtn = Array.from(root.querySelectorAll('button')).find(b => b.textContent === '核对 DNS 加载回执');
    dnsBtn.click();
    assert.ok(root.textContent.includes('DNS 保存版 / 加载版 12 / 12'), 'readDns must work without Promise: ' + root.textContent);

    // history-logs refresh + download guard when URL/Blob are absent
    win.fetch = function() {
        return {status: 200, text: function() { return '⌚12:34:56 ➡️ hidden.invalid ⏱ 5 ms 🌎 204 OK'; }};
    };
    root.replaceChildren();
    win.Fss4Stage3.render(root, 'history-logs');
    const logSel = root.querySelector('[data-option="log"]');
    logSel.value = 'foreign';
    logSel.onchange();
    const readBtn = Array.from(root.querySelectorAll('button')).find(b => b.textContent === '读取当前来源的历史');
    readBtn.click();
    assert.ok(root.textContent.includes('12:34:56') && root.textContent.includes('成功'), 'history-logs refresh without Promise: ' + root.textContent);
    const dlBtn = Array.from(root.querySelectorAll('button')).find(b => b.textContent === '下载当前来源的脱敏历史');
    assert.doesNotThrow(function() { dlBtn.click(); }, 'download must not throw when URL/Blob absent');
    assert.ok(root.textContent.includes('不支持本地文件下载'), 'download fallback message expected: ' + root.textContent);

    // 6. Deferred async thenable in Fss4Stage3 readAction & saveFailover without native Promise
    const deferredInstall = makeDeferredThenable();
    win.Fss4Transport = {
        queryInstall: function() { return deferredInstall.thenable; }
    };
    root.replaceChildren();
    win.Fss4Stage3.render(root, 'versions-rules');
    const t2 = root.querySelector('[data-option="installTask"]');
    t2.value = '200-5';
    t2.oninput();
    const qBtn = root.querySelector('button');
    qBtn.click();
    assert.equal(qBtn.disabled, true, 'readAction button must stay disabled while deferred thenable is pending');
    assert.ok(root.querySelector('[role="status"]').textContent.includes('正在核对'));
    deferredInstall.resolve({
        requestId: '200-5', version: '4.0.2', phase: 'returned', originalEnabled: false,
        registration: 'verified', service: 'disabled', communication: 'pending',
        current: false, bootRelation: 'same'
    });
    assert.equal(qBtn.disabled, false);
    assert.ok(root.querySelector('[role="status"]').textContent.includes('版本 4.0.2'));

    const deferredSave = makeDeferredThenable();
    win.Fss4Transport = {saveFailover: function() { return deferredSave.thenable; }};
    root.replaceChildren();
    win.Fss4Stage3.render(root, 'failover', {
        failover: {
            schema: 2, system: 'A', shunt: true,
            nodes: [
                {uid: 'A', locator: 1, compatible: true, valid: true, run: true, shunt: true},
                {uid: 'B', locator: 2, compatible: true, valid: true, run: true, shunt: true}
            ],
            kv: {fss_node_failover_backup: '2', ss_failover_enable: '1', ss_failover_c1: '1', ss_failover_s1: '3', ss_failover_s4_1: '2', ss_failover_s4_2: '1', ss_failover_s5: '2000'},
            refs: [{owner: 'sys', role: 'system', family: '4'}]
        }
    });
    root.querySelector('button').click();
    const cBtn = root.querySelector('[data-failover-confirm="1"]');
    cBtn.click();
    assert.equal(cBtn.disabled, true);
    deferredSave.resolve({ok: true, requestId: 'FO-NO-PROMISE', savedRevision: 7, state: 'saved_only', backupUid: 'B'});
    assert.ok(root.querySelector('[data-failover-receipt="1"]').textContent.includes('FO-NO-PROMISE'));

    // 7. makeThenable adoption race lock across all three files: once resolve(pendingThenable) starts adopting,
    //    subsequent executor resolve()/reject()/throw MUST be ignored.
    for (const file of ['fss4-diagnostics.js', 'fss4-logs.js', 'fss4-stage3.js']) {
        const src = readRes(file);
        const m = src.match(/function makeThenable\(executor\)\s*\{[\s\S]*?\n    \}/);
        assert.ok(m, 'makeThenable must exist in ' + file);
        const fn = vm.runInContext('(function(){ ' + m[0] + '; return makeThenable; })()', ctx);
        const inner = makeDeferredThenable();
        let settledVal = null, rejectedErr = null;
        fn(function(resolve, reject) {
            resolve(inner.thenable);
            resolve('race-override-ok');
            reject(new Error('race-override-err'));
            throw new Error('race-override-throw');
        }).then(function(v) { settledVal = v; }, function(e) { rejectedErr = e; });
        assert.equal(settledVal, null, file + ' must stay pending while adopting nested thenable');
        assert.equal(rejectedErr, null, file + ' must ignore racing reject/throw after adoption');
        inner.resolve('adopted-winner');
        assert.equal(settledVal, 'adopted-winner', file + ' must settle with adopted thenable value');
        assert.equal(rejectedErr, null);
    }
}

function testRedactionComplete() {
    const env = createStage3Env();
    const {win, doc} = env;
    const redact = win.Fss4Stage3.redactText;
    assert.equal(typeof redact, 'function', 'Fss4Stage3.redactText must exist');

    // 1. Proxy URIs (all schemes)
    const uriSamples = [
        'ss://YWVzLTI1Ni1nY206c2VjcmV0@198.51.100.1:8388#hk',
        'ssr://c2VjcmV0c3Ny@198.51.100.2:8388',
        'vmess://eyJ2IjoiMiIsImlkIjoic2VjcmV0In0=',
        'vless://11111111-2222-3333-4444-555555555555@example.invalid:443?security=tls#n1',
        'trojan://myTrojanPass@example.invalid:443?sni=x',
        'hysteria://hy1pass@example.invalid:443',
        'hysteria2://hy2pass@example.invalid:443?obfs-password=obfs1',
        'hy2://hy2short@example.invalid:443',
        'tuic://uuid:tuicpass@example.invalid:443',
        'anytls://anytlspass@example.invalid:443',
        'naive+https://nuser:npass@example.invalid:443',
        'naive+quic://quser:qpass@example.invalid:443',
        'socks://suser:spass@198.51.100.3:1080',
        'socks5://s5user:s5pass@198.51.100.4:1080',
        'wg://wgprivkey99@198.51.100.5:51820?publickey=abc&presharedkey=def',
        'wireguard://wgprivkey88@198.51.100.6:51820',
        'masque://masqtok77@198.51.100.7:443?alpn=h3'
    ];
    for (const uri of uriSamples) {
        const out = redact('err ' + uri + ' end');
        assert.ok(out.includes('[REDACTED_URI]'), 'URI must be redacted: ' + uri);
        assert.ok(!out.includes('secret') && !out.includes('pass') && !out.includes('privkey') && !out.includes('masqtok77') && !out.includes('198.51.100'), 'Leak in: ' + out);
    }

    // 2. All HTTP(S) URIs (credentialed, user-only, path-token subscription URLs) & secret query params
    const credHttp = redact('https://alice:TopSecret99@sub.example.invalid/feed?token=tok_abc');
    assert.ok(!credHttp.includes('alice') && !credHttp.includes('TopSecret99') && !credHttp.includes('tok_abc'), credHttp);
    const pathTokHttp = redact('sub=https://sub.example.invalid/subscribe/topsecret-path-token99 and user=https://onlytok88@sub.example.invalid/x');
    assert.ok(!pathTokHttp.includes('topsecret-path-token99') && !pathTokHttp.includes('onlytok88') && !pathTokHttp.includes('sub.example.invalid'), pathTokHttp);
    const qHttp = redact('https://sub.example.invalid/get?token=t1&key=k1&pass=p1&password=p2&secret=s1&uuid=u1&privkey=pk1&psk=psk1&fmpass=fm1&finalmask=fm2&safe=ok');
    assert.equal(qHttp, '[REDACTED_URI]', 'Entire HTTP(S) URL must be scrubbed: ' + qHttp);
    const bareQuery = redact('?token=t1&key=k1&pass=p1&password=p2&secret=s1&uuid=u1&privkey=pk1&psk=psk1&fmpass=fm1&finalmask=fm2&safe=ok');
    for (const leaked of ['t1', 'k1', 'p1', 'p2', 's1', 'u1', 'pk1', 'psk1', 'fm1', 'fm2']) {
        assert.ok(!bareQuery.includes('=' + leaked), 'Query secret leaked (' + leaked + '): ' + bareQuery);
    }
    assert.ok(bareQuery.includes('safe=ok'), 'Non-secret query param should remain: ' + bareQuery);

    // 3. Authorization headers, standalone Bearer/Basic/Token, and prose preservation ("Token invalid")
    const authOut = redact('Authorization: Bearer eyJSecret123 | Authorization: Basic dXNlcjpwYXNz | Authorization: Token tokAuth9 | Bearer standBearer42 | Basic dXNlcjpwYXNz== | Token standTok_8899');
    for (const leaked of ['eyJSecret123', 'dXNlcjpwYXNz', 'tokAuth9', 'standBearer42', 'standTok_8899']) {
        assert.ok(!authOut.includes(leaked), 'Auth leaked (' + leaked + '): ' + authOut);
    }
    assert.equal(redact('Token invalid'), 'Token invalid', 'Prose "Token invalid" must NOT be corrupted');
    assert.equal(redact('Token expired'), 'Token expired', 'Prose "Token expired" must NOT be corrupted');
    assert.equal(redact('Basic auth'), 'Basic auth', 'Short prose "Basic auth" must NOT be corrupted');

    // 4. PEM private key blocks (full & single-line header)
    const pemFull = 'prefix -----BEGIN EC PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgSECRETKEYDATA\n-----END EC PRIVATE KEY----- suffix';
    const pemOut = redact(pemFull);
    assert.ok(!pemOut.includes('SECRETKEYDATA') && pemOut.includes('[REDACTED_KEY]'), pemOut);
    const pemHead = redact('-----BEGIN PRIVATE KEY----- truncatedSecretLine');
    assert.ok(!pemHead.includes('truncatedSecretLine') && pemHead.includes('[REDACTED_KEY]'), pemHead);

    // 5. All secret key=val / JSON pairs + prefixed/indexed DBus keys + ss_subprof_* (preserving ss_subprof_ids) + nested finalmask JSON
    const secretKeys = [
        'password', 'passwd', 'passphrase', 'secret', 'secretKey', 'preSharedKey', 'privateKey', 'privkey', 'psk',
        'api_key', 'api-key', 'wg_secret_key', 'wg_preshared_key', 'wg_fm_pass', 'masque_pass', 'masque_warp_privkey',
        'l3_finalmask_json', 'finalmask', 'fmpass', 'fm_pass', 'hy2_obfs_pass', 'hy2_pass', 'naive_pass', 'anytls_pass',
        'xray_uuid', 'v2ray_uuid', 'trojan_uuid', 'token', 'uuid', 'cookie', 'authorization', 'credential',
        'ssconf_basic_password_1', 'ssconf_basic_wg_secret_key_2', 'ssconf_basic_xray_uuid_3', 'ssconf_basic_hy2_obfs_pass_4',
        'ss_basic_password', 'ss_subprof_1', 'ss_subprof_p2_url', 'fss_node_1', 'fss_node_42', 'ss_online_links', 'ss_base64_links'
    ];
    for (const k of secretKeys) {
        const marker = 'VAL_' + k.replace(/[^A-Za-z0-9]/g, '_').toUpperCase() + '_991';
        const kvOut = redact(k + '=' + marker + ' next');
        assert.ok(!kvOut.includes(marker), 'kv leaked for ' + k + ': ' + kvOut);
        const jsonOut = redact('{"' + k + '":"' + marker + '"}');
        assert.ok(!jsonOut.includes(marker), 'JSON leaked for ' + k + ': ' + jsonOut);
    }
    assert.equal(redact('ss_subprof_ids=1,2,3'), 'ss_subprof_ids=1,2,3', 'ss_subprof_ids kv must be preserved');
    assert.equal(redact('{"ss_subprof_ids":"1,2,3"}'), '{"ss_subprof_ids":"1,2,3"}', 'ss_subprof_ids JSON must be preserved');
    const nestedFmJson = redact('{"l3_finalmask_json":{"a":{"b":1,"c":"}"},"k":"LEAK_NESTED"},"ok":1}');
    assert.ok(!nestedFmJson.includes('LEAK_NESTED') && nestedFmJson.includes('"ok":1'), 'Nested finalmask JSON must be fully scrubbed: ' + nestedFmJson);
    const nestedFmKv = redact('ssconf_basic_l3_finalmask_json_5={"outer":{"inner":"LEAK_KV"}} keep=1');
    assert.ok(!nestedFmKv.includes('LEAK_KV') && nestedFmKv.includes('keep=1'), 'Prefixed nested finalmask kv must be fully scrubbed: ' + nestedFmKv);

    // 6. IPv4 and IPv6 literals (single-bracket [2001:db8::1]:443, full 8-group IPv6, MAC preserved!)
    const ipOut = redact('v4=192.0.2.17 gw=10.0.0.2 v6a=::1 v6b=2001:db8::1 v6c=[2001:db8::1]:443 v6d=::ffff:192.0.2.1 v6e=2001:0db8:85a3:0000:0000:8a2e:0370:7334');
    for (const leaked of ['192.0.2.17', '10.0.0.2', '::1', '2001:db8::1', '::ffff', '85a3', '7334']) {
        assert.ok(!ipOut.includes(leaked), 'IP leaked (' + leaked + '): ' + ipOut);
    }
    assert.equal(redact('[2001:db8::1]:443'), '[REDACTED_IP]:443', 'Bracketed IPv6+port must use single brackets');
    assert.equal(redact('02:00:00:00:00:26'), '02:00:00:00:00:26', '6-group MAC address must NOT be corrupted');
    assert.equal(redact('aa:bb:cc:dd:ee:ff'), 'aa:bb:cc:dd:ee:ff', 'Hex MAC address must NOT be corrupted');

    // 7. Legitimate UI strings MUST NOT be corrupted
    const safeSamples = [
        '版本 100-2',
        '版本 3.6.10',
        '12 / 12',
        '8192 KiB',
        'HTTP 403',
        'fix.4',
        '3000',
        'CNAME 2 跳',
        '12:34:56',
        '20261227 20:01:02',
        'L3 IP 隧道（消除 TCP/TLS RTT 剪刀差） · WireGuard L3 + FinalMask'
    ];
    for (const safe of safeSamples) {
        assert.equal(redact(safe), safe, 'Legitimate UI text corrupted: ' + safe + ' -> ' + redact(safe));
    }

    // 8. End-to-end rendered DOM redaction (versions-rules local version + failover backup + runtime source)
    const root = doc.getElementById('mount');
    win.db_ss.ss_basic_version_local = '4.0 wg://secretKey@203.0.113.5:51820';
    win.Fss4Stage3.render(root, 'versions-rules');
    assert.ok(!root.textContent.includes('secretKey') && !root.textContent.includes('203.0.113.5'), 'Local version must be redacted: ' + root.textContent);

    root.replaceChildren();
    win.Fss4Stage3.render(root, 'failover', {
        failover: {
            schema: 2, system: 'A', shunt: true,
            nodes: [
                {uid: 'A', locator: 1, compatible: true, valid: true, run: true, shunt: true},
                {uid: 'wg://leak@198.51.100.9:51820', locator: 2, compatible: true, valid: true, run: true, shunt: true}
            ],
            kv: {fss_node_failover_backup: '2', ss_failover_enable: '1', ss_failover_c1: '1', ss_failover_s1: '3', ss_failover_s4_1: '2', ss_failover_s4_2: '1', ss_failover_s5: '3000'},
            refs: [{owner: 'sys', role: 'system', family: '4'}]
        }
    });
    assert.ok(!root.textContent.includes('leak') && !root.textContent.includes('198.51.100.9'), 'Failover rendered backup must be redacted: ' + root.textContent);
}

function testFailoverL3D2D4Parity() {
    const wgV4Node = {
        _id: '2', _identity: 'wgv4', _source: 'subscribe', _profile_id: 'A',
        type: '10', name: 'WG-V4', l3_proto: 'wireguard', server: '198.51.100.1', port: '51820',
        wg_local_addr: '10.0.0.2/32', wg_mtu: '1420'
    };
    const wgDualNode = {
        _id: '3', _identity: 'wgdual', _source: 'subscribe', _profile_id: 'A',
        type: '10', name: 'WG-Dual', l3_proto: 'wireguard', server: '198.51.100.2', port: '51820',
        wg_local_addr: '10.0.0.3/32,fd00::3/128', wg_mtu: '1280'
    };
    const customWgV4Node = {
        _id: '4', _identity: 'cwgv4', _source: 'subscribe', _profile_id: 'A',
        type: '4', name: 'Custom-WG-V4', xray_use_json: '1',
        xray_json: JSON.stringify({outbounds: [{protocol: 'wireguard', settings: {address: ['10.0.0.4/32']}}]})
    };
    const customMasqueNode = {
        _id: '5', _identity: 'cmq', _source: 'subscribe', _profile_id: 'A',
        type: '4', name: 'Custom-MASQUE', xray_use_json: '1',
        xray_json: JSON.stringify({outbounds: [{protocol: 'masque', streamSettings: {tlsSettings: {alpn: ['h2']}}}]})
    };
    const vlessOverWgFront = {
        _id: '6', _identity: 'd2wg', _source: 'subscribe', _profile_id: 'A',
        type: '4', name: 'VLESS-over-WG', server: 'v6.example.invalid', port: '443',
        _dialer_proxy: '3', _dialer_proxy_identity: 'wgdual'
    };
    const vlessOverCustomL3Front = {
        _id: '7', _identity: 'd2cmq', _source: 'subscribe', _profile_id: 'A',
        type: '4', name: 'VLESS-over-Custom-MASQUE', server: 'v7.example.invalid', port: '443',
        _dialer_proxy: '5', _dialer_proxy_identity: 'cmq'
    };
    const vlessSys = {
        _id: '1', _identity: 'u1', _source: 'subscribe', _profile_id: 'A',
        type: '4', name: 'VLESS-Sys', server: 'v1.example.invalid', port: '443'
    };

    const baseDbSs = {
        ss_basic_enable: '1',
        ss_basic_mode: '7',
        ss_basic_proxy_ipv6: '1',
        ss_basic_proxy_ipv6_outbound: 'follow',
        ss_failover_enable: '1',
        ss_failover_c1: '1',
        ss_failover_s1: '3',
        ss_failover_s4_1: '2',
        ss_failover_s4_2: '1',
        ss_failover_s5: '2000',
        ss_basic_interval: '2'
    };
    const baseDbFss = {
        fss_data_schema: '2',
        fss_node_current: '1',
        fss_node_current_identity: 'u1',
        fss_node_failover_backup: '2',
        fss_node_failover_identity: 'wgv4',
        fss_node_order: '1,2,3,4,5,6,7',
        fss_node_1: b64(JSON.stringify(vlessSys)),
        fss_node_2: b64(JSON.stringify(wgV4Node)),
        fss_node_3: b64(JSON.stringify(wgDualNode)),
        fss_node_4: b64(JSON.stringify(customWgV4Node)),
        fss_node_5: b64(JSON.stringify(customMasqueNode)),
        fss_node_6: b64(JSON.stringify(vlessOverWgFront)),
        fss_node_7: b64(JSON.stringify(vlessOverCustomL3Front))
    };

    const env = createStage3Env({db_ss: baseDbSs, db_fss: baseDbFss});
    const {win, doc} = env;
    const root = doc.getElementById('mount');
    win.Fss4Stage3.render(root, 'failover');

    // Initial saved backup (node 2 = IPv4-only WG under IPv6 follow) must be rejected by Fss4Failover.inspect (D4)
    assert.ok(root.textContent.includes('备用身份未选或待核对'), 'Saved D4-violating backup must not be accepted: ' + root.textContent);

    const sel = root.querySelector('[data-option="backup"]');
    const previewBtn = root.querySelector('button');
    const confirmBtn = root.querySelector('[data-failover-confirm="1"]');
    assert.equal(previewBtn.textContent, '预演故障处理', 'Button #1 on failover must be 预演故障处理');
    assert.equal(confirmBtn.disabled, true);
    assert.equal(confirmBtn.hidden, true);

    function tryBackup(uid) {
        sel.value = uid;
        sel.dispatchEvent(new win.Event('change'));
        previewBtn.click();
    }

    // D4: type=10 IPv4-only WG blocked
    tryBackup('A:wgv4');
    assert.ok(root.querySelector('[role="status"]').textContent.includes('备用不可用'), 'D4 type=10 v4-only WG must fail preview');
    assert.equal(confirmBtn.disabled, true);

    // D4: custom type=4 IPv4-only WG JSON blocked
    tryBackup('A:cwgv4');
    assert.ok(root.querySelector('[role="status"]').textContent.includes('备用不可用'), 'D4 custom type=4 WG JSON must fail preview');
    assert.equal(confirmBtn.disabled, true);

    // D2: type=4 over type=10 WG front hop blocked
    tryBackup('A:d2wg');
    assert.ok(root.querySelector('[role="status"]').textContent.includes('备用不可用'), 'D2 type=10 front hop must fail preview');
    assert.equal(confirmBtn.disabled, true);

    // D2: type=4 over custom type=4 MASQUE JSON front hop blocked
    tryBackup('A:d2cmq');
    assert.ok(root.querySelector('[role="status"]').textContent.includes('备用不可用'), 'D2 custom MASQUE front hop must fail preview');
    assert.equal(confirmBtn.disabled, true);

    // Dual-stack type=10 WG allowed under IPv6 follow
    tryBackup('A:wgdual');
    assert.ok(root.querySelector('[role="status"]').textContent.includes('仅预演，未保存 · A:wgdual'), 'Dual-stack WG should pass preview: ' + root.querySelector('[role="status"]').textContent);
    assert.equal(confirmBtn.disabled, false);
    assert.equal(confirmBtn.hidden, false);

    // When IPv6 outbound is 'reject', IPv4-only WG is allowed (D4 only applies under follow)
    const envReject = createStage3Env({
        db_ss: Object.assign({}, baseDbSs, {ss_basic_proxy_ipv6_outbound: 'reject'}),
        db_fss: baseDbFss
    });
    const rootR = envReject.doc.getElementById('mount');
    envReject.win.Fss4Stage3.render(rootR, 'failover');
    const selR = rootR.querySelector('[data-option="backup"]');
    selR.value = 'A:wgv4';
    selR.dispatchEvent(new envReject.win.Event('change'));
    rootR.querySelector('button').click();
    assert.ok(rootR.querySelector('[role="status"]').textContent.includes('仅预演，未保存 · A:wgv4'));
    assert.equal(rootR.querySelector('[data-failover-confirm="1"]').disabled, false);

    // Schema 1 D4 parity check
    const envS1 = createStage3Env({
        db_ss: Object.assign({}, baseDbSs, {
            ssconf_basic_node: '1',
            ssconf_basic_type_1: '4', ssconf_basic_name_1: 'VLESS-1', ssconf_basic__identity_1: 's1u1',
            ssconf_basic_type_2: '10', ssconf_basic_name_2: 'WG-V4', ssconf_basic__identity_2: 's1wg2',
            ssconf_basic_l3_proto_2: 'wireguard', ssconf_basic_wg_local_addr_2: '10.0.0.9/32',
            ssconf_basic_type_3: '10', ssconf_basic_name_3: 'WG-Dual', ssconf_basic__identity_3: 's1wg3',
            ssconf_basic_l3_proto_3: 'wireguard', ssconf_basic_wg_local_addr_3: '10.0.0.10/32,fd00::10/128'
        }),
        db_fss: {}
    });
    const root1 = envS1.doc.getElementById('mount');
    envS1.win.Fss4Stage3.render(root1, 'failover');
    const sel1 = root1.querySelector('[data-option="backup"]');
    sel1.value = 'local:s1wg2';
    sel1.dispatchEvent(new envS1.win.Event('change'));
    root1.querySelector('button').click();
    assert.ok(root1.querySelector('[role="status"]').textContent.includes('备用不可用'), 'Schema 1 D4 v4-only WG must fail preview');
    sel1.value = 'local:s1wg3';
    sel1.dispatchEvent(new envS1.win.Event('change'));
    root1.querySelector('button').click();
    assert.ok(root1.querySelector('[role="status"]').textContent.includes('仅预演，未保存 · local:s1wg3'), 'Schema 1 dual-stack WG must pass preview');
}

async function testFailoverTwoStepSaveAndGuards() {
    for (const schema of [2, 1]) {
        const savedCalls = [];
        const dbSs = {
            ss_basic_enable: '1',
            ss_basic_mode: '7',
            ss_failover_enable: '1',
            ss_failover_c1: '1',
            ss_failover_s1: '3',
            ss_failover_c3: '0',
            ss_failover_s3_1: '10',
            ss_failover_s3_2: '500',
            ss_failover_s4_1: '2',
            ss_failover_s4_2: '1',
            ss_failover_s5: '3000',
            ss_basic_interval: '2'
        };
        let dbFss = {};
        if (schema === 2) {
            dbSs.ss_failover_s4_3 = '99';
            dbFss = {
                fss_data_schema: '2',
                fss_node_current: '1',
                fss_node_current_identity: 'u1',
                fss_node_failover_backup: '2',
                fss_node_failover_identity: 'u2',
                fss_node_order: '1,2,3',
                fss_node_1: b64(JSON.stringify({_id: '1', _identity: 'u1', _source: 'subscribe', _profile_id: 'P', type: '4', name: 'N1'})),
                fss_node_2: b64(JSON.stringify({_id: '2', _identity: 'u2', _source: 'subscribe', _profile_id: 'P', type: '4', name: 'N2'})),
                fss_node_3: b64(JSON.stringify({_id: '3', _identity: 'u3', _source: 'subscribe', _profile_id: 'P', type: '4', name: 'N3'}))
            };
        } else {
            Object.assign(dbSs, {
                ssconf_basic_node: '1',
                ss_failover_s4_3: '2',
                fss_failover_node_identity: 'u2',
                ssconf_basic_type_1: '4', ssconf_basic_name_1: 'N1', ssconf_basic__identity_1: 'u1',
                ssconf_basic_type_2: '4', ssconf_basic_name_2: 'N2', ssconf_basic__identity_2: 'u2',
                ssconf_basic_type_3: '4', ssconf_basic_name_3: 'N3', ssconf_basic__identity_3: 'u3'
            });
        }

        const env = createStage3Env({db_ss: dbSs, db_fss: dbFss});
        const {win, doc, writes} = env;
        // Add a legacy #fail input to verify stale-preview invalidation on legacy control change too
        const legacyInterval = doc.createElement('input');
        legacyInterval.id = 'ss_basic_interval';
        legacyInterval.value = '3';
        doc.body.appendChild(legacyInterval);

        const root = doc.getElementById('mount');
        win.Fss4Stage3.render(root, 'failover');

        // Verify 3-state policy & recovery card text
        assert.ok(root.textContent.includes('关闭 / 仅提醒（新装默认）/ 自动处理（需明确授权）'), '3-state policy card missing');
        assert.ok(root.textContent.includes('退避') && root.textContent.includes('手动恢复'), 'cooldown & manual recovery text missing');

        const sel = root.querySelector('[data-option="backup"]');
        const previewBtn = root.querySelector('button');
        const confirmBtn = root.querySelector('[data-failover-confirm="1"]');
        const receipt = root.querySelector('[data-failover-receipt="1"]');
        assert.equal(previewBtn.textContent, '预演故障处理');
        assert.equal(confirmBtn.textContent, '确认保存故障转移策略');
        assert.equal(confirmBtn.disabled, true);
        assert.equal(confirmBtn.hidden, true);

        const targetUid = schema === 2 ? 'P:u3' : 'local:u3';
        sel.value = targetUid;
        sel.dispatchEvent(new win.Event('change'));
        previewBtn.click();
        assert.equal(confirmBtn.disabled, false, 'Step-2 must enable after zero-error preview');
        assert.equal(confirmBtn.hidden, false);

        // Stale-preview invalidation: changing backup select immediately disables Step-2
        sel.value = schema === 2 ? 'P:u2' : 'local:u2';
        sel.dispatchEvent(new win.Event('change'));
        assert.equal(confirmBtn.disabled, true, 'Changing select must immediately invalidate preview');
        assert.equal(confirmBtn.hidden, true);

        // Re-preview then mutate legacy #ss_basic_interval -> must ALSO invalidate preview
        sel.value = targetUid;
        sel.dispatchEvent(new win.Event('change'));
        previewBtn.click();
        assert.equal(confirmBtn.disabled, false);
        legacyInterval.value = '4';
        legacyInterval.dispatchEvent(new win.Event('change'));
        assert.equal(confirmBtn.disabled, true, 'Changing legacy #fail control must invalidate preview');
        assert.equal(confirmBtn.hidden, true);

        // Re-preview and test TRANSPORT_UNAVAILABLE when Fss4Transport.saveFailover is missing
        previewBtn.click();
        assert.equal(confirmBtn.disabled, false);
        win.Fss4Transport = {};
        confirmBtn.click();
        await new Promise(r => setTimeout(r, 0));
        assert.equal(receipt.textContent, '受控通道未就绪（TRANSPORT_UNAVAILABLE），未写入配置');
        assert.equal(writes.length, 0, 'TRANSPORT_UNAVAILABLE must never fall back to legacy writes');

        // Now attach frozen PR B contract Fss4Transport.saveFailover and confirm
        win.Fss4Transport = {
            saveFailover: async function(req) {
                savedCalls.push(req);
                return {
                    ok: true,
                    requestId: 'FO-101',
                    savedRevision: 15,
                    state: 'saved_only',
                    appliedKeys: Object.keys(req.fields),
                    readbackVerified: true,
                    writes: Object.keys(req.fields).length,
                    backupUid: req.backupUid,
                    message: 'sync ok password=SecretReceipt99 192.0.2.44'
                };
            }
        };
        confirmBtn.click();
        await new Promise(r => setTimeout(r, 0));
        assert.equal(savedCalls.length, 1, 'saveFailover must be invoked exactly once');
        const call = savedCalls[0];
        assert.equal(call.schema, schema);
        assert.equal(call.backupUid, targetUid);
        assert.equal(call.fields.ss_failover_s1, '3');
        assert.equal(call.fields.ss_failover_s3_1, '10');
        assert.equal(call.fields.ss_failover_s3_2, '500', 'Default ss_failover_s3_2=500 must be preserved');
        assert.equal(call.fields.ss_failover_s5, '3000');
        assert.equal(call.fields.ss_basic_interval, '4');
        if (schema === 2) {
            assert.equal(call.fields.fss_node_failover_backup, '3');
            assert.equal(call.fields.fss_node_failover_identity, 'P:u3');
            assert.equal(Object.prototype.hasOwnProperty.call(call.fields, 'ss_failover_s4_3'), false, 'Schema 2 must not emit ss_failover_s4_3 even when stale in db_ss');
        } else {
            assert.equal(call.fields.ss_failover_s4_3, '3');
            assert.equal(call.fields.fss_failover_node_identity, 'local:u3');
            assert.equal(Object.prototype.hasOwnProperty.call(call.fields, 'fss_node_failover_backup'), false, 'Schema 1 must not emit Schema 2 key');
        }
        assert.ok(receipt.textContent.includes('已保存故障转移策略') && receipt.textContent.includes('FO-101') &&
            receipt.textContent.includes('保存版 15') && receipt.textContent.includes('生效字段') &&
            receipt.textContent.includes('写入 ') && receipt.textContent.includes('回读已核对'), receipt.textContent);
        assert.ok(!receipt.textContent.includes('SecretReceipt99') && !receipt.textContent.includes('192.0.2.44'), 'Receipt must be redacted: ' + receipt.textContent);
        assert.equal(confirmBtn.disabled, true, 'Confirm button must disable after successful save until next preview');
        assert.equal(writes.length, 0);

        // Verify writes: null (unknown write outcome) explicitly warns instead of claiming no writes
        previewBtn.click();
        win.Fss4Transport = {
            saveFailover: async function() {
                return {ok: false, code: 'TRANSPORT_UNAVAILABLE', writes: null, requestId: 'FO-UNK-9'};
            }
        };
        confirmBtn.click();
        await new Promise(r => setTimeout(r, 0));
        assert.ok(receipt.textContent.includes('状态未知（写入结果未确认），请按原任务号核对') && receipt.textContent.includes('FO-UNK-9'), receipt.textContent);
        assert.equal(receipt.textContent.includes('未写入配置'), false, 'writes: null must NEVER claim 未写入配置');
        const queryBtn = root.querySelector('[data-failover-query="1"]');
        assert.ok(!queryBtn.hidden && confirmBtn.disabled);
        previewBtn.click();
        assert.equal(confirmBtn.disabled, true, 'Do not mint another request after ambiguous delivery');
        let queries = 0;
        win.Fss4Transport.queryViaHttp = async function(id) {
            queries++;
            assert.equal(id, 'FO-UNK-9');
            return {v:1,method:'change.query',kind:'response',data:{requestId:queries === 1 ? 'OTHER' : id,
                state:'saved_only',components:{failover:'verified'},guardState:'unchanged'}};
        };
        queryBtn.click();
        await new Promise(r => setTimeout(r, 0));
        assert.ok(!queryBtn.hidden && confirmBtn.disabled, 'Foreign task cannot resolve an unknown save');
        queryBtn.click();
        await new Promise(r => setTimeout(r, 0));
        assert.equal(queries, 2);
        assert.ok(queryBtn.hidden && receipt.textContent.includes('原任务已保存'));

        // Verify error & rejected saveFailover receipts redact secrets and never fall back to legacy writes
        previewBtn.click();
        win.Fss4Transport = {
            saveFailover: async function() {
                return {ok: false, code: 'CONFLICT', writes: 0, requestId: 'FO-ERR-2', message: 'wg://leakErr@198.51.100.8:51820'};
            }
        };
        confirmBtn.click();
        await new Promise(r => setTimeout(r, 0));
        assert.ok(receipt.textContent.includes('CONFLICT') && receipt.textContent.includes('FO-ERR-2') && receipt.textContent.includes('未写入配置'));
        assert.ok(!receipt.textContent.includes('leakErr') && !receipt.textContent.includes('198.51.100.8'));
        assert.equal(writes.length, 0);
    }

    // Single-node mode: ss_failover_s4_1='0' (close) & out-of-range sanitization check
    const singleCalls = [];
    const envSingle = createStage3Env({
        db_ss: {
            ss_basic_enable: '1', ss_basic_mode: '2',
            ss_failover_enable: '1', ss_failover_c1: '1', ss_failover_s1: '5',
            ss_failover_c2: '0', ss_failover_s2_1: '99', ss_failover_s2_2: '0',
            ss_failover_c3: '0', ss_failover_s3_2: '1000', ss_failover_s4_1: '0', ss_failover_s4_2: '1',
            ss_failover_s5: '2000', ss_basic_interval: '2'
        },
        db_fss: {
            fss_data_schema: '2', fss_node_current: '1', fss_node_order: '1,2',
            fss_node_1: b64(JSON.stringify({_id: '1', _identity: 'u1', _source: 'subscribe', _profile_id: 'P', type: '4', name: 'N1'})),
            fss_node_2: b64(JSON.stringify({_id: '2', _identity: 'u2', _source: 'subscribe', _profile_id: 'P', type: '4', name: 'N2'}))
        }
    });
    envSingle.win.Fss4Transport = {
        saveFailover: async function(req) { singleCalls.push(req); return {ok: true, requestId: 'FO-SINGLE', writes: 1, appliedKeys: ['ss_failover_s4_1'], readbackVerified: true}; }
    };
    const rootS = envSingle.doc.getElementById('mount');
    envSingle.win.Fss4Stage3.render(rootS, 'failover');
    rootS.querySelector('button').click();
    const confirmS = rootS.querySelector('[data-failover-confirm="1"]');
    assert.equal(confirmS.disabled, false, 'Single-node s4_1=0 must pass preview');
    confirmS.click();
    await new Promise(r => setTimeout(r, 0));
    assert.equal(singleCalls.length, 1);
    assert.equal(singleCalls[0].fields.ss_failover_s4_1, '0');
    assert.equal(singleCalls[0].fields.ss_failover_s3_2, '1000');
    assert.equal(Object.prototype.hasOwnProperty.call(singleCalls[0].fields, 'ss_failover_s2_1'), false, 'Out-of-range s2_1=99 must be dropped by sanitizeFailoverField');
    assert.equal(Object.prototype.hasOwnProperty.call(singleCalls[0].fields, 'ss_failover_s2_2'), false, 'Out-of-range s2_2=0 must be dropped by sanitizeFailoverField');

    // Error preview (ACTION_FORBIDDEN in shunt mode) must keep Step-2 disabled
    const envErr = createStage3Env();
    const rootE = envErr.doc.getElementById('mount');
    envErr.win.Fss4Stage3.render(rootE, 'failover', {
        failover: {
            schema: 2, system: 'A', shunt: true,
            nodes: [
                {uid: 'A', locator: 1, compatible: true, valid: true, run: true, shunt: true},
                {uid: 'B', locator: 2, compatible: true, valid: true, run: true, shunt: true}
            ],
            kv: {fss_node_failover_backup: '2', ss_failover_enable: '1', ss_failover_c1: '1', ss_failover_s1: '3', ss_failover_s4_1: '1', ss_failover_s4_2: '1', ss_failover_s5: '2000'},
            refs: [{owner: 'sys', role: 'system', family: '4'}]
        }
    });
    rootE.querySelector('button').click();
    assert.ok(rootE.querySelector('[role="status"]').textContent.includes('ACTION_FORBIDDEN'));
    assert.equal(rootE.querySelector('[data-failover-confirm="1"]').disabled, true);
    assert.equal(rootE.querySelector('[data-failover-confirm="1"]').hidden, true);
}

function testDiagL3VsL4EgressProfile() {
    const rules = [
        {id: 'r_wg', enabled: '1', target_node_id: '2', target_node_identity: 'wg2', ipv6_mode: 'node', ipv6_node_id: '2', ipv6_node_identity: 'wg2', domains: ['wg.example.invalid']},
        {id: 'r_mq', enabled: '1', target_node_id: '3', target_node_identity: 'mq3', ipv6_mode: 'node', ipv6_node_id: '3', ipv6_node_identity: 'mq3', domains: ['mq.example.invalid']},
        {id: 'r_l4', enabled: '1', target_node_id: '1', target_node_identity: 'v1', ipv6_mode: 'node', ipv6_node_id: '1', ipv6_node_identity: 'v1', domains: ['l4.example.invalid']},
        {id: 'r_chain', enabled: '1', target_node_id: '2', target_node_identity: 'wg2', dialer_node_id: '1', dialer_node_identity: 'v1', ipv6_mode: 'inherit', domains: ['chain.example.invalid']},
        {id: 'r_dir', enabled: '1', target_node_id: 'DIRECT', ipv6_mode: 'direct', domains: ['direct.example.invalid']}
    ];
    const env = createStage3Env({
        db_ss: {
            ss_basic_enable: '1',
            ss_basic_mode: '7',
            ss_basic_proxy_ipv6: '1',
            ss_basic_proxy_ipv6_priority: 'fallback',
            ss_basic_shunt_default_node: '1',
            ss_basic_shunt_rules: b64(JSON.stringify(rules))
        },
        db_fss: {
            fss_data_schema: '2',
            fss_node_current: '1',
            fss_node_current_identity: 'v1',
            fss_node_order: '1,2,3',
            fss_node_1: b64(JSON.stringify({_id: '1', _identity: 'v1', _source: 'subscribe', _profile_id: 'A', type: '4', name: 'VLESS-1', server: 'v1.example.invalid', port: '443'})),
            fss_node_2: b64(JSON.stringify({_id: '2', _identity: 'wg2', _source: 'subscribe', _profile_id: 'A', type: '10', name: 'WG-Dual', l3_proto: 'wireguard', wg_local_addr: '10.0.0.2/32,fd00::2/128', wg_fm_mode: '1', server: '198.51.100.2', port: '51820'})),
            fss_node_3: b64(JSON.stringify({_id: '3', _identity: 'mq3', _source: 'subscribe', _profile_id: 'A', type: '10', name: 'MASQUE-H2', l3_proto: 'masque', masque_mode: 'standard', masque_alpn: 'h2', server: '198.51.100.3', port: '443'}))
        },
        db_acl: {
            ss_acl_default_mode: '0', ss_acl_default_mode_format: '2', ss_acl_default_ports: '80,443',
            ss_acl_match_1: 'ip_mac', ss_acl_ip_1: '192.0.2.26', ss_acl_mac_1: '02:00:00:00:00:26',
            ss_acl_name_1: 'PC', ss_acl_mode_1: '7', ss_acl_port_1: '80,443'
        }
    });
    const {win, doc, writes} = env;
    const root = doc.getElementById('mount');
    win.Fss4Stage3.render(root, 'diag-path');

    const explainBtn = root.querySelector('button');
    const compareBtn = Array.from(root.querySelectorAll('button')).find(b => b.textContent === '对照 IPv4 和 IPv6 路径');
    assert.equal(explainBtn.textContent, '解释所选路径', 'Button #1 on diag-path must be 解释所选路径');
    const targetInput = root.querySelector('[data-option="target"]');
    const statusEl = root.querySelector('[role="status"]');

    function checkDomain(domain, expectedSummary) {
        targetInput.value = domain;
        targetInput.oninput();
        explainBtn.click();
        const single = statusEl.textContent;
        assert.ok(single.includes('已保存配置预测') && single.includes(expectedSummary) && single.includes('实机抓包验证'), 'Single trace missing egressProfile: ' + single);
        compareBtn.click();
        const dual = statusEl.textContent;
        assert.ok(dual.includes('IPv4 ·') && dual.includes('IPv6 ·') && dual.includes(expectedSummary) && dual.includes('实机抓包验证'), 'Dual trace missing egressProfile: ' + dual);
    }

    checkDomain('wg.example.invalid', 'L3 IP 隧道（消除 TCP/TLS RTT 剪刀差） · WireGuard L3 + FinalMask');
    checkDomain('mq.example.invalid', 'L3 IP 隧道（消除 TCP/TLS RTT 剪刀差） · MASQUE RFC 9484 (H2)');
    checkDomain('l4.example.invalid', 'L4 TCP/UDP 代理（存在 TCP/TLS RTT 剪刀差） · L4 TCP/UDP Proxy');
    checkDomain('chain.example.invalid', 'L3 IP 隧道（消除 TCP/TLS RTT 剪刀差） · WireGuard L3 + FinalMask');
    targetInput.value = 'direct.example.invalid';
    targetInput.oninput();
    explainBtn.click();
    assert.equal(statusEl.textContent.includes('出口形态'), false, 'Direct route must not append proxy egressProfile: ' + statusEl.textContent);

    // Isolation check: when data.diagnostic supplies q.table (or q.nodes), NEVER fall back to live diagCtx.view.nodes / extras!
    // Live db_fss has locator=2 as WireGuard L3 (uid='A:wg2'); synthetic q.table also uses locator=2 (uid='A:wg2') as L4 or without q.nodes.
    const R = win.Fss4Routes;
    const ep = R.makeEpoch();
    const synthSnap = {
        epoch: ep, loadedEvidence: Object.assign({}, ep, {verified: true, readback: true}),
        snapshotId: 'R12', schema: 2,
        nodes: [{locator: 2, uid: 'A:wg2', identity: 'wg2', source: 'A', type: 4, state: 'ready'}],
        refs: [
            {owner: 'sys', role: 'system', family: 'both', binding: 'fixed', uid: 'A:wg2', locator: 2, active: true, front: 'inherit', frontUid: null},
            {owner: 'def', role: 'fallback', family: 'both', binding: 'fixed', uid: 'A:wg2', locator: 2, active: true, front: 'inherit', frontUid: null}
        ],
        rules: [], kv: {ss_basic_mode: '7'}, acl: {mainMode: 7, rows: []}, capabilities: {udp: true, ext: true, mangle: true}
    };
    const synthTable = R.computeRoutesCompileDetailed(R.makeCompileData({view: 'loaded'}), synthSnap).table;
    assert.ok(synthTable && synthTable.tableId, 'synthTable must compile cleanly');

    // Case A: q.table provided WITHOUT q.nodes -> must NOT leak live WireGuard L3 profile for uid='A:wg2'
    root.replaceChildren();
    win.Fss4Stage3.render(root, 'diag-path', {
        diagnostic: {devices: [Object.assign({}, R.makeDevice(), {label: 'synth-dev'})], epoch: ep, table: synthTable}
    });
    const tSynth = root.querySelector('[data-option="target"]');
    tSynth.value = 'synth.example.invalid';
    tSynth.oninput();
    root.querySelector('button').click();
    assert.equal(root.querySelector('[role="status"]').textContent.includes('WireGuard'), false, 'Synthetic q.table without q.nodes must not inherit live diagCtx L3 node');
    assert.equal(root.querySelector('[role="status"]').textContent.includes('出口形态'), false, 'Synthetic q.table without q.nodes must not append live egressProfile');

    // Case B: q.table AND q.nodes provided (L4 node sharing locator=2 with live WG node) WITHOUT q.extras -> must NOT inherit live WG extras!
    root.replaceChildren();
    win.Fss4Stage3.render(root, 'diag-path', {
        diagnostic: {
            devices: [Object.assign({}, R.makeDevice(), {label: 'synth-dev'})],
            epoch: ep, table: synthTable,
            nodes: [{locator: 2, uid: 'A:wg2', type: 4, state: 'ready'}]
        }
    });
    const tSynth2 = root.querySelector('[data-option="target"]');
    tSynth2.value = 'synth.example.invalid';
    tSynth2.oninput();
    root.querySelector('button').click();
    const s2Text = root.querySelector('[role="status"]').textContent;
    assert.ok(s2Text.includes('L4 TCP/UDP 代理') && !s2Text.includes('WireGuard') && !s2Text.includes('L3 IP 隧道'),
        'Synthetic q.nodes must not inherit live diagCtx extras on shared locator: ' + s2Text);

    assert.equal(writes.length, 0, 'diag-path egressProfile inspection must do zero writes');
}

function testWelcomeCohortsAndUpdateFiveSegments() {
    // 1. #welcome with Fss4Nav.navigateTo
    const env = createStage3Env({db_ss: {ss_basic_enable: '0', ss_basic_version_local: '4.0.0-beta'}});
    const {win, doc, navCalls, writes} = env;
    const root = doc.getElementById('mount');
    win.Fss4Stage3.render(root, 'first-setup');

    assert.ok(root.textContent.includes('稳定身份已核对的可用节点0'));
    assert.ok(root.textContent.includes('仅保存节点 → 确认主/兜底出口 → 单独启用，默认不自动开机'));
    assert.equal(root.textContent.includes('仅保存，未启用'), false, 'first-setup must not prematurely contain 仅保存，未启用');

    const expectedCohorts = [
        ['从文件/链接导入', '#imports'],
        ['配置订阅档案', '#profiles'],
        ['手动添加节点', '#config'],
        ['从离线备份恢复', '#backup']
    ];
    for (const [label, hash] of expectedCohorts) {
        const btn = Array.from(root.querySelectorAll('button')).find(b => b.textContent === label);
        assert.ok(btn, 'Missing welcome cohort button: ' + label);
        btn.click();
    }
    assert.deepEqual(navCalls, expectedCohorts.map(([, hash]) => ({method: 'navigateTo', hash})));
    assert.equal(writes.length, 0);

    // Fallback to Fss4Nav.navigateHash when navigateTo is absent
    const hashCalls = [];
    win.Fss4Nav = {navigateHash: function(h) { hashCalls.push(h); }};
    Array.from(root.querySelectorAll('[data-welcome-target]')).forEach(b => b.click());
    assert.deepEqual(hashCalls, ['#imports', '#profiles', '#config', '#backup']);

    // 2. #update 5-segment card & DOM invariants
    root.replaceChildren();
    win.Fss4Stage3.render(root, 'versions-rules');
    assert.equal(root.querySelector('button').textContent, '查询安装记录', 'Button #1 on versions-rules must be 查询安装记录');
    const txt = root.textContent;
    assert.ok(txt.includes('4.0.0-beta'), 'Local version must render');
    assert.ok(txt.includes('4.0 内部开发/测试通道 · 禁用 LTS 插件自动更新'), 'Channel isolation missing');
    assert.ok(txt.includes('插件本包 / Xray 核心 / 规则集 / 订阅节点 / 状态与测速'), '5-segment update text missing');
    assert.ok(txt.includes('/jffs') && txt.includes('离线备份'), 'Pre-update space & backup guidance missing');
    for (const forbidden of ['当前文件', '已监听', '已跨重启', '安装阶段中断', '历史记录']) {
        assert.equal(txt.includes(forbidden), false, 'versions-rules static card must not contain ' + forbidden);
    }
    assert.equal(writes.length, 0);
}

function testAllTenPagesZeroWritesAndButtonOrder() {
    const env = createStage3Env({
        db_ss: {ss_basic_enable: '1', ss_basic_mode: '7', ss_basic_version_local: '4.0.0'},
        db_fss: {
            fss_data_schema: '2', fss_node_current: '1', fss_node_order: '1,2',
            fss_node_1: b64(JSON.stringify({_id: '1', _identity: 'u1', _source: 'subscribe', _profile_id: 'A', type: '4', name: 'N1'})),
            fss_node_2: b64(JSON.stringify({_id: '2', _identity: 'u2', _source: 'subscribe', _profile_id: 'A', type: '4', name: 'N2'}))
        }
    });
    const {win, doc, writes, fetches} = env;
    const root = doc.getElementById('mount');
    const before = JSON.stringify([win.db_ss, win.db_fss, win.db_acl]);
    const expectedFirstBtn = {
        'versions-rules': '查询安装记录',
        'failover': '预演故障处理',
        'diag-path': '解释所选路径',
        'dns-test': '检查测试条件',
        'history-logs': '暂停 / 恢复'
    };
    const allPages = ['plan-overview', 'first-setup', 'run-detail', 'shunt-status', 'failover', 'check-settings', 'diag-path', 'dns-test', 'history-logs', 'versions-rules'];
    for (const p of allPages) {
        root.replaceChildren();
        win.Fss4Stage3.render(root, p);
        assert.ok(root.querySelector('[data-stage3="' + p + '"]'), 'Panel rendered for ' + p);
        if (expectedFirstBtn[p]) {
            const firstBtn = root.querySelector('button');
            assert.ok(firstBtn, 'Missing first button on ' + p);
            assert.equal(firstBtn.textContent, expectedFirstBtn[p], 'First button mismatch on ' + p);
        }
    }
    // Switch back and forth to verify cancel/stop triggers zero writes
    root.replaceChildren();
    win.Fss4Stage3.render(root, 'plan-overview');
    assert.equal(JSON.stringify([win.db_ss, win.db_fss, win.db_acl]), before);
    assert.equal(writes.length, 0);
    assert.equal(fetches.length, 0);
}

async function testReplayAll26Stage3BrowserCases() {
    assert.equal(BROWSER_STAGE3_CASES.length, 26, 'Expected 26 stage3 browser scenarios');
    for (const id of BROWSER_STAGE3_CASES) {
        const rules = [
            {id: 'r_nf', enabled: '1', source: 'builtin', preset: 'netflix', target_node_id: '2', target_node_identity: 'u2',
                dialer_node_id: '3', dialer_node_identity: 'u3', ipv6_mode: 'node', ipv6_node_id: '4', ipv6_node_identity: 'u4'},
            {id: 'r_ai', enabled: '1', source: 'builtin', preset: 'ai', target_node_id: '2', target_node_identity: 'u2', ipv6_mode: 'inherit'}
        ];
        const dbFss = {fss_data_schema: '2', fss_node_current: '1', fss_node_current_identity: 'u1', fss_node_order: '1,2,3,4,5,6'};
        for (const nid of dbFss.fss_node_order.split(',')) {
            dbFss['fss_node_' + nid] = b64(JSON.stringify({
                _id: nid, _schema: 2, _source: 'subscribe', _profile_id: 'A', _identity: 'u' + nid,
                name: 'Demo-' + nid, type: '4', xray_prot: 'vless', server: 'demo.invalid', port: '443',
                mode: '2', xray_uuid: '00000000-0000-4000-8000-000000000000', xray_network: 'tcp', xray_network_security: 'tls'
            }));
        }
        const env = createStage3Env({
            db_ss: {
                ss_basic_enable: '1', ss_basic_mode: '7', ss_basic_proxy_ipv6: '1', ss_basic_proxy_ipv6_outbound: 'node',
                ss_basic_proxy_ipv6_node: '5', ss_basic_proxy_ipv6_node_identity: 'u5', ss_basic_proxy_ipv6_priority: 'override',
                ss_basic_shunt_default_node: '1', ss_basic_shunt_rules: b64(JSON.stringify(rules)), ss_basic_dns_plan: '1'
            },
            db_fss: dbFss,
            db_acl: {
                ss_acl_default_mode: '0', ss_acl_default_mode_format: '2', ss_acl_default_ports: '80,443',
                ss_acl_default_udp: '0', ss_acl_default_quic: '1', ss_acl_match_1: 'ip_mac', ss_acl_ip_1: '192.0.2.26',
                ss_acl_mac_1: '02:00:00:00:00:26', ss_acl_name_1: 'TV', ss_acl_mode_1: '7',
                ss_acl_port_1: '80,443', ss_acl_udp_1: '0', ss_acl_quic_1: '1'
            }
        });
        // Run exerciseStage3 inside the vm context so window/document/db_ss/db_fss/Fss4Stage3 match real browser
        env.ctx.__runCase = id;
        await vm.runInContext('(' + exerciseStage3.toString() + ')(__runCase)', env.ctx, {filename: 'fss4_stage3_browser_replay.js'});
    }
}

async function testCrossPrFailoverStage3ToRealTransportBridge() {
    const Transport = require(path.join(RES, 'fss4-transport.js'));
    const token = 'S' + 'a'.repeat(64);
    const httpCalls = [];
    const wsSent = [];
    let dropNextWs = false;
    let mutateReply = null;

    const rt = Transport.createRouterTransport({
        httpPost: async function(url, body) {
            httpCalls.push({url, body});
            return {
                v: 1, method: 'transport.probe', kind: 'response',
                data: {
                    ok: true, writes: 0,
                    sessionToken: token,
                    transport: 'ws',
                    wsAvailable: true,
                    durabilityOk: true,
                    allowedScopes: ['dns.plan'],
                    guardState: 'unchanged',
                    capabilities: {
                        authenticated: true, sameOrigin: true,
                        opaqueHandle: true, queryableResponse: true, prewriteIsolated: true
                    },
                    epoch: {
                        bootId: 'B1', wanEpoch: 1, runEpoch: 1,
                        savedRevision: 10, loadedRevision: 10,
                        resourceDigest: 'r1', capabilityDigest: 'c1'
                    }
                }
            };
        },
        wsFactory: function() {
            const ws = {
                readyState: 0,
                _buf: [],
                send: function(msg) {
                    ws._buf.push(String(msg));
                    if (ws._buf.length < 2) return;
                    const header = ws._buf.shift();
                    const payload = ws._buf.shift();
                    wsSent.push({header, payload});
                    if (header === 'fss4_rpc failover.save') {
                        const frame = JSON.parse(payload);
                        const d = frame.envelope.data;
                        setImmediate(function() {
                            if (dropNextWs) {
                                ws.readyState = 3;
                                if (ws.onclose) ws.onclose({code: 1006});
                            } else if (ws.onmessage) {
                                const reply = {
                                    v: 1, method: 'failover.save', kind: 'response',
                                    data: {
                                        requestId: d.requestId,
                                        schema: 2,
                                        appliedKeys: Object.keys(d.fields).sort(),
                                        backupUid: d.backupUid,
                                        readbackVerified: true,
                                        writes: Object.keys(d.fields).length
                                    }
                                };
                                if (mutateReply) mutateReply(reply);
                                ws.onmessage({data: '__FSS4_RPC_BEGIN__' + JSON.stringify(reply) + '__FSS4_RPC_END__'});
                            }
                        });
                    }
                },
                close: function() { ws.readyState = 3; }
            };
            setImmediate(function() { ws.readyState = 1; if (ws.onopen) ws.onopen(); });
            return ws;
        }
    });

    const dbFss = {
        fss_data_schema: '2',
        fss_node_order: '1,2',
        fss_node_current: '1',
        fss_node_current_identity: 'u1',
        fss_node_1: b64(JSON.stringify({_id: '1', _schema: 2, _source: 'subscribe', _profile_id: 'subA', _identity: 'u1', name: 'Sys-1', type: '4', server: 'a.invalid', port: '443'})),
        fss_node_2: b64(JSON.stringify({_id: '2', _schema: 2, _source: 'subscribe', _profile_id: 'subA', _identity: 'u2', name: 'Bak-2', type: '4', server: 'b.invalid', port: '443'}))
    };
    const env = createStage3Env({
        db_ss: {
            ss_basic_enable: '1', ss_basic_mode: '2',
            ss_failover_enable: '1', ss_failover_c1: '1', ss_failover_s1: '3',
            ss_failover_s3_2: '500', ss_failover_s4_1: '2', ss_failover_s4_2: '1', ss_failover_s5: '2000', ss_basic_interval: '2'
        },
        db_fss: dbFss
    });
    // Populate legacy failover controls in DOM with default s3_2=500 & s4_1=2
    const legacyDefaults = {
        ss_failover_enable: '1', ss_failover_c1: '1', ss_failover_c2: '0', ss_failover_c3: '0',
        ss_failover_s1: '3', ss_failover_s2_1: '15', ss_failover_s2_2: '4',
        ss_failover_s3_1: '20', ss_failover_s3_2: '500', ss_failover_s4_1: '2',
        ss_failover_s4_2: '1', ss_failover_s4_3: '2', ss_failover_s5: '2000', ss_basic_interval: '2'
    };
    Object.keys(legacyDefaults).forEach(function(id) {
        const el = env.doc.createElement('input');
        el.id = id;
        if (id === 'ss_failover_enable' || id.indexOf('ss_failover_c') === 0) {
            el.type = 'checkbox';
            el.checked = legacyDefaults[id] === '1';
        } else {
            el.type = 'text';
            el.value = legacyDefaults[id];
        }
        env.doc.body.appendChild(el);
    });
    env.win.Fss4Transport = rt;

    const root = env.doc.getElementById('mount');
    env.win.Fss4Stage3.render(root, 'failover');
    const sel = root.querySelector('select[data-option="backup"]');
    assert.ok(sel);
    sel.value = 'subA:u2';
    sel.dispatchEvent(new env.win.Event('change'));

    const previewBtn = root.querySelector('button');
    assert.equal(previewBtn.textContent, '预演故障处理');
    previewBtn.click();
    const confirmBtn = root.querySelector('[data-failover-confirm="1"]');
    assert.ok(confirmBtn && !confirmBtn.disabled, 'Step-2 confirm button must enable after clean preview');

    function assertCapturedFrame(call) {
        assert.equal(call.header, 'fss4_rpc failover.save');
        const frame = JSON.parse(call.payload);
        assert.equal(frame.sessionToken, token);
        assert.equal(frame.envelope.method, 'failover.save');
        const d = frame.envelope.data;
        assert.equal(d.schema, 2);
        assert.equal(d.fields.ss_failover_s3_2, '500');
        assert.equal(d.fields.ss_failover_s4_1, '2');
        assert.equal(Object.prototype.hasOwnProperty.call(d.fields, 'ss_failover_s4_3'), false, 'Schema 2 must never send ss_failover_s4_3');
        assert.equal(d.fields.fss_node_failover_backup, '2');
        assert.equal(d.fields.fss_node_failover_identity, 'subA:u2');
    }

    async function waitReceiptSettled(el) {
        const deadline = Date.now() + 2000;
        while (Date.now() < deadline) {
            const t = String(el.textContent || '');
            if (t && t.indexOf('正在通过受控通道保存') === -1) return t;
            await new Promise(r => setImmediate(r));
        }
        return String(el.textContent || '');
    }

    const receiptEl = root.querySelector('[data-failover-receipt="1"]');
    // 1) Happy roundtrip through real Fss4Transport.saveFailover -> WS RPC frame -> receipt
    confirmBtn.click();
    const statusText1 = await waitReceiptSettled(receiptEl);
    assert.equal(httpCalls.length, 1, 'One HTTP /_api/ probe call for first save');
    assert.equal(httpCalls[0].body.method, 'ss_fss4_bridge.sh');
    assert.equal(httpCalls[0].body.fields, '', 'HTTP /_api/ probe must carry empty fields');
    assert.equal(wsSent.length, 1, 'Exactly one WS failover.save frame sent');
    assertCapturedFrame(wsSent[0]);
    assert.ok(statusText1.indexOf('已保存') !== -1 && statusText1.indexOf('回读已核对') !== -1, 'Receipt must confirm readback: ' + statusText1);

    // 2) WS drop mid-saveFailover -> real Fss4Transport returns writes: null -> Stage3 shows unknown-state warning
    dropNextWs = true;
    previewBtn.click();
    confirmBtn.click();
    const statusText2 = await waitReceiptSettled(receiptEl);
    assert.equal(httpCalls.length, 2, 'Second HTTP /_api/ probe call for second save');
    assert.equal(httpCalls[1].body.fields, '', 'Second HTTP /_api/ probe must carry empty fields');
    assert.equal(wsSent.length, 2, 'Second WS failover.save frame sent');
    assertCapturedFrame(wsSent[1]);
    assert.ok(statusText2.indexOf('状态未知') !== -1 && statusText2.indexOf('原任务号') !== -1, 'WS drop must surface unknown-state warning: ' + statusText2);
    assert.ok(confirmBtn.disabled, 'Unknown outcome cannot be confirmed twice');
    assert.ok(receiptEl.textContent.includes(JSON.parse(wsSent[1].payload).envelope.data.requestId));
    dropNextWs = false;
    for (const mutate of [
        r => { r.data.schema = 1; }, r => { r.data.appliedKeys = ['ss_basic_interval']; },
        r => { r.data.writes = 5; }, r => { r.data.backupUid = 'unrelated'; },
        r => { r.kind = 'error'; r.data = {code:'BUSY',requestId:'OTHER',writes:0}; }
    ]) {
        mutateReply = mutate;
        const result = await rt.saveFailover({schema:2,fields:{ss_failover_enable:'0'}});
        assert.equal(result.ok, false);
        assert.equal(result.code, 'INVALID_RESPONSE');
        assert.equal(result.writes, null);
        assert.ok(result.requestId && result.requestId !== 'OTHER');
    }
    rt.close();
}

async function main() {
    testEs5AndLfHygiene();
    testEs5MissingPromiseUrlBlobFallback();
    testRedactionComplete();
    testFailoverL3D2D4Parity();
    await testFailoverTwoStepSaveAndGuards();
    testDiagL3VsL4EgressProfile();
    testWelcomeCohortsAndUpdateFiveSegments();
    testAllTenPagesZeroWritesAndButtonOrder();
    await testReplayAll26Stage3BrowserCases();
    await testCrossPrFailoverStage3ToRealTransportBridge();
    console.log('PASS stage3 beta hardening (ES5 resilience, redaction, L3 D2/D4 & egressProfile, #welcome/#update/#fail, 26 browser scenarios, and real transport roundtrip)');
}

main().catch(function(err) {
    console.error(err);
    process.exitCode = 1;
});
