// M1 #82. Two isolated browser processes use the production JS and Shell bridge.
// Only HTTP/WS delivery, DBus and device services are simulated. No router address.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {makeRouterEnv} = require('./fss4_transport.js');
const {resolveBrowser, resolvePuppeteer} = require('./fss4_nav_browser.js');

function seed(s, op) {
    const router = makeRouterEnv(s.schema + '_' + op, {
        kv: s.kv, bootId: s.epoch.bootId, dropConfirmReplyOnce: true,
    });
    fs.mkdirSync(router.txn, {mode: 0o700});
    const initial = {schema: 1, bootId: 'B1', wanEpoch: 4, runEpoch: 7,
        savedRevision: 12, loadedRevision: 12, lastRequestId: 'U12'};
    const write = (name, data) => fs.writeFileSync(path.join(router.txn, name),
        JSON.stringify({...initial, ...data}), {mode: 0o600});
    write('real-state.json', {...s.epoch, loadedDns: '1', lastObservedDns: '1'});
    write('dns-runtime.json', {
        kind: 'fss4-real-dns-runtime', source: 'real_dns_executor', dnsPlan: '1',
        daemon: 'chinadns-ng', listenPort: 7913, udp: 'verified', tcp: 'verified', query: 'verified',
        udpVerified: true, tcpVerified: true, queryVerified: true, verified: true,
    });
    return router;
}

// Pass only the allowlisted change frames to the existing isolated websocket fixture.
function deliver(router, header, payload) {
    assert.match(header, /^fss4_rpc change\.(preview|confirm|query)$/);
    assert.ok(typeof payload === 'string' && !/[\r\n]/.test(payload));
    return new Promise(resolve => {
        const ws = router.wsFactory();
        ws.onmessage = event => resolve(event.data);
        ws.onclose = () => resolve(null);
        ws.onopen = () => { ws.send(header); ws.send(payload); };
    });
}

async function client(browser, router, fixture) {
    const page = await browser.newPage();
    await page.exposeFunction('bridgePost', (url, body) => router.httpPost(url, body));
    await page.exposeFunction('bridgeFrames', (header, payload) => deliver(router, header, payload));
    for (const name of ['change','txn','transport','drafts','roles','refs','reference','health','nodes']) {
        await page.addScriptTag({path: path.resolve(__dirname, '../fancyss/res/fss4-' + name + '.js')});
    }
    const facts = await page.evaluate(async s => {
        function wsFactory() {
            const ws = {readyState: 0};
            let header = null;
            ws.close = () => { ws.readyState = 3; };
            ws.send = frame => {
                if (header === null) { header = frame; return; }
                window.bridgeFrames(header, frame).then(data => {
                    if (data === null) { ws.close(); ws.onclose(); }
                    else ws.onmessage({data});
                }, () => ws.onerror());
                header = null;
            };
            setTimeout(() => { ws.readyState = 1; ws.onopen(); }, 0);
            return ws;
        }
        const t = window.transport = Fss4Transport.createRouterTransport({
            httpPost: window.bridgePost, wsFactory, preferHttpQuery: true,
        });
        const p = await t.probe();
        if (!p.ok) throw new Error('R12 probe failed');
        const d = window.session = Fss4Drafts.createDraftSession(t.createDraftSessionOpts({
            schema: Number(s.schema.slice(-1)), kv: s.kv, loadedKv: s.kv,
        }));
        const nodes = Fss4Nodes.createNodeLibraryStore({...s, loadedKv:s.kv, metaPresent:true, draftSession:d});
        const opened = nodes.openRoleAction('setSystem', 'A:u8');
        const canceled = nodes.cancelRoleAction();
        return {epoch:p.epoch, locator:opened.editor.locator, restored:canceled.restored,
            writes:canceled.writes, drafts:d.getDraftCount(), fields:d.buildWriteSet().fields};
    }, fixture);
    assert.deepEqual(facts, {epoch:fixture.epoch, locator:8, restored:true, writes:0, drafts:0, fields:[]});
    return page;
}

async function preview(page, op) {
    const facts = await page.evaluate(async operation => {
        session.setFieldDraft('ss_basic_dns_plan', '2');
        const p = await session.preview(operation);
        return {ok:p.ok, fields:session.buildWriteSet().fields};
    }, op);
    assert.deepEqual(facts, {ok:true, fields:['ss_basic_dns_plan']});
}

async function exercise(browsers, s, op) {
    const router = seed(s, op);
    const initial = router.readDbus();
    const a = await client(browsers[0], router, s);
    const b = await client(browsers[1], router, s);
    await preview(b, op === 'save' ? 'apply' : 'save');
    await preview(a, op);
    assert.deepEqual(router.readDbus(), initial);
    assert.deepEqual(router.dbusSets(), []);
    assert.deepEqual(router.reloads(), []);
    const result = await a.evaluate(async () => {
        const confirm = () => session.confirm({confirmed:true, autoQuery:false, requestId:'U17'});
        const [r, duplicate] = await Promise.all([confirm(), confirm()]);
        if (!r.ok || !duplicate.ok || duplicate.receipt.requestId !== 'U17') {
            throw new Error('Concurrent confirmation returned ' + (r.code || duplicate.code || 'unexpected ID'));
        }
        const checked = await session.queryOriginal(r.receipt.requestId);
        return {ok:r.ok, state:r.state, saved:r.savedRevision, loaded:r.loadedRevision,
            verified:r.loadedVerified === true, receipt:r.receipt, queried:checked.receipt,
            confirms:transport.getStats().wsConfirms, recovered:transport.getStats().wsDisconnectRecoveries};
    });
    const apply = op === 'apply';
    assert.equal(result.ok, true, result.state);
    assert.equal(result.state, apply ? 'loaded' : 'saved_only');
    assert.equal(result.saved, 13);
    assert.equal(result.loaded, apply ? 13 : 12);
    assert.equal(result.receipt.runEpoch, apply ? 8 : 7);
    assert.equal(result.receipt.requestId, 'U17');
    assert.equal(result.confirms, 1);
    assert.equal(result.recovered, 1);
    assert.deepEqual(result.queried, result.receipt);
    if (apply) {
        assert.equal(result.verified, true);
        assert.deepEqual(result.receipt.components, {dns:'verified',udp:'verified',tcp:'verified',query:'verified'});
    }
    const queries = router.httpCalls.filter(req => req.params[0] === 'query');
    assert.ok(queries.length >= 2 && queries.every(req => req.params[1] === result.receipt.requestId));
    const stale = await b.evaluate(async () => {
        const r = await session.confirm({confirmed:true, autoQuery:false});
        return {ok:r.ok, code:r.code, writes:r.writes, drafts:session.getDraftCount()};
    });
    assert.deepEqual(stale, {ok:false, code:'CONFLICT', writes:0, drafts:1});
    assert.deepEqual(router.dbusSets(), ['set ss_basic_dns_plan=2']);
    assert.deepEqual(router.readDbus(), {...initial,ss_basic_dns_plan:'2'});
    assert.equal(router.reloads().length, apply ? 1 : 0);
    await a.close();
    await b.close();
    return {schema:s.schema, op, saved:result.saved, loaded:result.loaded, runEpoch:result.receipt.runEpoch,
        confirmedOnce:result.confirms === 1, httpQueries:queries.length, stale:stale.code, staleWrites:stale.writes,
        changedKeys:['ss_basic_dns_plan'], reloads:router.reloads().length};
}

async function main() {
    const kit = process.argv[2];
    const chrome = resolveBrowser();
    const puppeteer = resolvePuppeteer();
    assert.ok(puppeteer && chrome, 'Chrome and puppeteer-core are required for M1');
    const browsers = [];
    const rows = [];
    try {
        for (let i=0; i<2; i++) {
            browsers.push(await puppeteer.launch({executablePath:chrome, headless:true, args:['--disable-dev-shm-usage','--no-sandbox']}));
        }
        for (const schema of ['schema1','schema2']) {
            const fixture = JSON.parse(fs.readFileSync(path.join(kit, schema+'.json'), 'utf8'));
            assert.equal(fixture.schema, schema);
            for (const op of ['save','apply']) {
                const row = await exercise(browsers, fixture, op);
                rows.push(row);
                console.log('R12 browser pair', JSON.stringify(row));
            }
        }
        fs.writeFileSync(path.join(kit, 'browser-pair.json'),
            JSON.stringify({mode:'offline', hardware:'untested', rows}, null, 2)+'\n');
    } finally {
        for (const browser of browsers) await browser.close();
    }
}
main().catch(err => { console.error(err); process.exitCode = 1; });
