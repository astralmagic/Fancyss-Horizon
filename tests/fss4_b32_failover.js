'use strict';
const assert = require('node:assert/strict');
const M = require('../fancyss/res/fss4-failover');
const nodes = ['A','B','C','D'].map((uid,i)=>({uid,locator:i+1,compatible:uid!=='C'}));
for(const schema of [1,2]) {
    const x={schema,system:'A',nodes,shunt:true,kv:{ss_failover_s4_3:'4',fss_node_failover_backup:'4',
        ss_failover_enable:'1',ss_failover_s4_1:'1',ss_failover_c1:'1',ss_failover_s1:'3'},
        refs:[{owner:'system',role:'system',family:4},{owner:'stream',binding:'follow',active:true,family:6},
            ...['fixedA','fixedC','direct','reject','front'].map(owner=>({owner,binding:'fixed',uid:'A',family:4}))]};
    assert.equal(M.inspect(x).backup,'D');
    assert.equal(M.inspect(x).policy.mode,'notify');
    assert.ok(M.rehearse(x).errors.includes('ACTION_FORBIDDEN'));
    const patch = M.editBackup(x,'B');
    assert.equal(patch.writes,0);
    assert.equal(Object.keys(patch.fields).includes('ss_failover_s4_3'),schema===1);
    Object.assign(x.kv,patch.fields);
    assert.equal(M.inspect(x).backup,'B');
    for(const invalid of ['A','C','Z']) assert.ok(M.editBackup(x,invalid).error);
    x.kv.ss_failover_s4_1='2';
    const plan=M.rehearse(x);
    assert.deepEqual(plan.affects,['system.4','stream.6']);
    assert.equal(plan.unchanged.length,5);
    assert.equal(plan.eligible,false);
    x.refs[1].frontOk=false;
    assert.ok(M.rehearse(x).errors.includes('FOLLOW_CHAIN_INVALID'));
    assert.equal(M.evaluate(x,{policy:M.inspect(x).policy},{}).handoff,null);
    assert.equal(M.inspect({...x,nodes:[nodes[0],{uid:'Z',locator:2}]}).reason,'IDENTITY_MISMATCH');
    Object.assign(x.kv,M.editBackup(x,null).fields);
    assert.equal(M.inspect(x).backup,null);
}
assert.equal(M.inspect({schema:2}).policy.mode,'notify');
console.log('PASS #83 failover');
