'use strict';
const assert = require('node:assert/strict');
const {existsSync} = require('node:fs');
const matrix = require('../doc/implementation/fss4-acceptance-matrix.json');
const historical = require('./fss4_b36_snapshot.json');
const {stage3} = require('./fss4_stage3_browser');
assert.equal(new Set(stage3).size,26);
assert.deepEqual(stage3.filter(name=>name.startsWith('b36-')).sort(),
    ['b36-alias','b36-dual','b36-fresh','b36-install','b36-metrics']);
for (const issue of [126,83,85,91,103]) {
    const row = matrix.subIssues.find(item => item.issue === issue);
    assert.ok(row.partialEvidence.length >= 2);
    for (const file of row.partialEvidence) assert.ok(existsSync(file),file);
    assert.ok(Object.values(historical.issues[issue]).every(s => s === 'untested'),issue);
}
assert.equal(historical.releaseGate.releaseReady,false);
console.log('PASS #93 partial results kept separate from hardware and release credit');
