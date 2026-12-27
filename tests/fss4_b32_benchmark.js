'use strict';
const assert = require('node:assert/strict');
const {spawnSync} = require('node:child_process');
const crypto = require('node:crypto');
const digest = s => crypto.createHash('sha256').update(s).digest('hex');
function run(rows, error=false) {
    const r = spawnSync(process.env.FSS_BENCH_PYTHON || 'python3',
        ['-B','-c','import json,sys; from fss4_device_comparison import template,summarize; x=json.load(sys.stdin); print(json.dumps(list(template()) if x is None else summarize(x)))'],
        {input:JSON.stringify(rows),encoding:'utf8',cwd:__dirname});
    if (error) { assert.equal(r.status,1); assert.match(r.stderr,/ValueError: Invalid or mixed evidence/); return; }
    assert.equal(r.status,0,r.stderr);
    return JSON.parse(r.stdout);
}
const blank = run(null);
assert.equal(blank.length,320);
assert.equal(run([]).complete,0);
run(blank,true);
const rows = blank.map(r=>({...r,deviceId:digest('host'),firmwareId:digest('firmware'),
    inputDigest:digest([r.schema,r.nodes].join()),commit:digest(r.version).slice(0,40),
    packageDigest:digest(r.package+r.version),firstPaintMs:r.run,peakMemoryKb:r.run*10,
    applyInterruptionMs:0,dnsLatencyMs:r.run+(r.version==='candidate'?2:0)}));
const report=run(rows);
assert.equal(report.complete,32);
assert.equal(report.hardwarePasses,0);
assert.equal(report.releaseBlocked,true);
assert.deepEqual(report.cells[0].metrics.dnsLatencyMs,{median:5,max:7,baseline3610Median:3,baseline3610Max:5});
assert.equal(run(rows.slice(1)).complete,31);
run([...rows,rows[0]],true);
for(const change of [{deviceId:digest('other')},{inputDigest:digest('other')},{dnsLatencyMs:-1},{peakMemoryKb:false},
    {firmwareId:'unknown'},{extra:'unexpected'},{packageDigest:digest('modified')},{commit:rows[5].commit}]) {
    run([{...rows[0],...change},...rows.slice(1)],true);
}
console.log('PASS #93 offline benchmark, 32 comparison cells; no hardware credit');
