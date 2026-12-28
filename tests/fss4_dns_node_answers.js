'use strict';
// An explicit AAAA-only reply is never evidence for an IPv4 node or front.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {execFileSync} = require('node:child_process');
const {compileDnsExecPlan} = require('../fancyss/res/fss4-dns-exec.js');
const script = require.resolve('../fancyss/scripts/ss_fss4_dns.sh');
const dir = fs.mkdtempSync(path.join(require('node:os').tmpdir(),'dns-test-'));
function evaluate(input) {
    const js = compileDnsExecPlan(input);
    const shell = JSON.parse(execFileSync('sh',[script,'compile'],{input:JSON.stringify(input)}));
    fs.writeFileSync(path.join(dir,'candidate'), JSON.stringify(shell));
    fs.writeFileSync(path.join(dir,'scope'), JSON.stringify(input.scopeState));
    fs.writeFileSync(path.join(dir,'fault'), '{}');
    execFileSync('sh',['-ec', '. "$1"; FSS4_DNS_JQ=jq; fss4_dns_run_prepublish candidate scope fault work out',
        'precheck',script], {cwd:dir,env:{...process.env,FSS4_COMMON_SH:path.join(path.dirname(script),'ss_fss4_common.sh'),
            FSS4_CHANGE_SH:path.join(path.dirname(script),'ss_fss4_change.sh')}});
    const precheck = JSON.parse(fs.readFileSync(path.join(dir,'out')));
    assert.equal(precheck.code,js.precheck.code);
    assert.deepEqual(shell.nodeAvailability,js.nodeAvailability);
    return js;
}
try {
    for (const plan of ['1','2']) {
        const kv = {ss_basic_node_ipv4_only:'1',ss_basic_dns_plan:plan,fss_data_schema:'2',
            fss_node_current:'2',fss_node_order:'2',fss_node_2:JSON.stringify({
                _id:'2',type:'4',_identity:'u2',server:'node.invalid',port:'443'})};
        const store = {schema:2,kv};
        for (const row of [{AAAA:['2001:db8::1']}, {aaaa:['2001:db8::1']}, {A:null}, {},
            {A:['999.1.1.1','2001:db8::2','']}, {A:'192.0.2.1'}, {a:['192.0.2.1']}]) {
            const name = plan==='1'?'node.invalid':'front.invalid';
            const scopeState = {sources:[{id:'f1',kind:'front',domain:'front.invalid',source:'local'}],
                answers:{'node.invalid':{A:['192.0.2.7']},'front.invalid':{A:['192.0.2.8']},[name]:row}};
            const result = evaluate({store,scopeState});
            const expected = row.a ? null : 'NO_NODE_A';
            assert.equal(result.precheck.code,expected);
            assert.equal(result.nodeAvailability[name].code,expected);
            assert.equal(result.nodeAvailability[name].silentDirect,false);
        }
        const scopeState = {answers:{'node.invalid':{A:['192.0.2.7']}},
            precheckAnswers:{'node.invalid':{AAAA:['2001:db8::1']}}};
        assert.equal(evaluate({store,scopeState}).precheck.code,'NO_NODE_A');
    }
} finally {
    fs.rmSync(dir,{recursive:true,force:true});
}
console.log('PASS #125 JS and Shell node and front IPv4 prechecks');
