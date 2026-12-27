'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const {spawnSync, execFileSync} = require('node:child_process');
const {inspectUpdatePreflight} = require('../fancyss/res/fss4-maintenance.js');
const script = path.resolve('fancyss/scripts/ss_fss4_update_read.sh');
const source = fs.readFileSync(script, 'utf8');
assert.doesNotMatch(source, /\b(?:killall|service [a-z]+ (?:start|stop)|rm |mv |dbus (?:set|remove)|curl |wget |eval )/);
assert.ok(!source.includes('\r'));
if (process.platform !== 'linux') {
    console.log('Shell read-only static checks passed. Device fixture requires Linux.');
    return;
}
for (const sh of ['sh', 'dash']) execFileSync(sh, ['-n', script]);
execFileSync('busybox', ['sh', '-n', script]);
const hash = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
const root = fs.mkdtempSync('/tmp/fss4-proof-');
const txn = '/jffs/.koolshare/configs/fancyss/txn-v1', stage = txn + '/update-read/T1';
const put = (name, data, mode = 0o600) => {
    const p = root + name;
    fs.mkdirSync(path.dirname(p), {mode: 0o700, recursive: true});
    fs.writeFileSync(p, data, {mode});
};
const snapshot = () => Object.fromEntries(fs.readdirSync(root, {recursive: true}).map(name => {
    const p = path.join(root, name), s = fs.lstatSync(p);
    return [name, [s.mode, s.isFile() ? hash(fs.readFileSync(p)) : null]];
}));
function invoke(code, shell = 'sh', input = 'T1') {
    const before = snapshot();
    const r = spawnSync(shell, shell === 'busybox' ? ['sh', script] : [script], {
        input: input + '\n', encoding: 'utf8', timeout: 15000,
        env: {...process.env, PATH: root + '/tools:' + process.env.PATH, FSS4_TEST_MODE: '1', FSS4_TEST_ROOT: root}
    });
    assert.deepEqual(snapshot(), before);
    assert.equal(r.status, code ? 1 : 0, r.stderr + r.stdout);
    assert.doesNotMatch(r.stdout + r.stderr, /private-fixture|\/tmp\/fss4-proof|ss_basic_enable/);
    const evidence = JSON.parse(r.stdout);
    assert.equal(evidence.code, code);
    assert.equal(evidence.businessWrites, 0);
    return evidence;
}
try {
    fs.mkdirSync(root + '/tmp');
    put('/tools/dbus', '#!/bin/sh\ncase "$1:$2" in get:ss_basic_enable) echo 1;; list:ss_) echo ss_basic_enable=1; echo ss_private=private-fixture;; list:*) :;; *) exit 2;; esac\n', 0o700);
    put('/tools/pidof', '#!/bin/sh\nexit 1\n', 0o700);
    const config = 'ss_basic_enable=1\nss_private=private-fixture\n';
    put('/jffs/.koolshare/ss/version', '3.6.10\n');
    put(txn + '/real-state.json', JSON.stringify({schema: 1, savedRevision: 12}));
    put(stage + '/config', config);
    put(stage + '/dependencies', 'deps');
    put(stage + '/archive', 'archive');
    for (const arch of ['hnd', 'hnd_v8']) for (const edition of ['full', 'lite']) {
        put('/jffs/.koolshare/webs/Module_shadowsocks.asp', 'var PKG_ARCH="' + arch + '"\nvar PKG_TYPE="' + edition + '"\n');
        const elf = Buffer.alloc(20);
        elf.set([127, 69, 76, 70, arch === 'hnd' ? 1 : 2, 1]);
        elf[18] = arch === 'hnd' ? 40 : 183;
        const meta = {arch, edition, requestId: 'T1', scope: 'package', currentVersion: '3.6.10', version: '4.0.0',
            savedRevision: 12, archive: hash('archive'), config: hash(config), dependencies: hash('deps'), files: {}};
        for (const [id, file] of [['plugin', 'ss/ssconfig.sh'], ['websocketd', 'bin/websocketd'], ['xray', 'bin/xray']]) {
            const current = Buffer.concat([elf, Buffer.from(id)]), candidate = Buffer.concat([current, Buffer.from('-new')]);
            put('/jffs/.koolshare/' + file, current, 0o700);
            put(stage + '/new-' + id, candidate, 0o700);
            put(stage + '/old-' + id, current, 0o700);
            meta.files[id] = {current: hash(current), candidate: hash(candidate)};
        }
        put(stage + '/manifest.json', JSON.stringify(meta));
        const evidence = invoke(undefined, arch === 'hnd' ? 'dash' : 'busybox');
        const verdict = inspectUpdatePreflight(evidence);
        assert.deepEqual(verdict.errors, []);
        assert.equal(verdict.snapshot.enabled, true);
        assert.equal(verdict.snapshot.serviceRunning, false);
        assert.equal(verdict.snapshot.files.length, 3);
    }
    invoke('INVALID_TASK', 'sh', '../T1');
    put(stage + '/old-xray', 'corrupt');
    invoke('ROLLBACK_MISSING');
    fs.unlinkSync(root + stage + '/old-xray');
    fs.symlinkSync(root + '/jffs/.koolshare/bin/xray', root + stage + '/old-xray');
    invoke('FILE_MISSING');
    put(stage + '/config', 'drift');
    invoke('CONFIG_CHANGED');
    fs.chmodSync(root + stage, 0o755);
    invoke('UNTRUSTED_STAGE');
    console.log('PASS #126 read-only collector: four editions, dash / BusyBox, 5 refusal paths');
} finally {
    fs.rmSync(root, {recursive: true, force: true});
}
