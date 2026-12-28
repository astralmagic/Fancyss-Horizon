'use strict';
// #99 Pending browser reads cannot confirm or recreate a superseded import.
const assert = require('node:assert/strict');
const {randomUUID} = require('node:crypto');
const {MiniDocument} = require('./fss4_dom_harness.js');
const Imports = require('../fancyss/res/fss4-imports.js');
for (const schema of [1,2]) {
    const document = new MiniDocument();
    const host = document.createElement('div');
    document.body.appendChild(host);
    const content = 'vless://' + randomUUID() + '@test.invalid:443?security=tls&type=tcp#test';
    let reader;
    const page = Imports.mountImports(host, {document, schema, kv:{ss_basic_enable:'0'},
        FileReader:class { readAsText() { reader=this; } }});
    const c = page.center;
    c.setActiveTab('file');
    page.show();
    function select() {
        const drop = host.querySelector('[data-fss4-imp-dropzone]');
        drop._listeners.find(l=>l.type==='drop').fn({dataTransfer:{files:[{name:'next.txt',size:content.length}]}});
        return reader;
    }
    const file = {name:'first.txt',content,size:content.length};
    c.ingestFile(file);
    const planId = c.getViewModel().file.pendingPlanId;
    assert.ok(planId);
    const late = select();
    assert.equal(c.getViewModel().file.canConfirm,false);
    assert.equal(c.confirmImport({source:'file',planId}).writes,0);
    assert.equal(c.isDirty(),true);
    host.querySelector('[data-fss4-imp-cancel-read]').click();
    late.result=content;
    late.onload();
    assert.equal(c.getViewModel().file.parseStage,'idle');
    const replaced = select();
    c.ingestFile(file);
    const selected = c.getViewModel().file;
    replaced.onerror();
    assert.deepEqual(c.getViewModel().file,selected);
    const current = select();
    current.result=content;
    current.onload();
    const vm=c.getViewModel().file;
    assert.equal(vm.via,'drop');
    assert.ok(vm.canConfirm);
    assert.equal(c.getSavedNodeCount(),0);
    const saved=c.confirmImport({source:'file',planId:vm.pendingPlanId,inputGeneration:vm.inputGeneration,inputDigest:vm.inputDigest});
    assert.equal(saved.writes,1);
    assert.ok(saved.rolesUnchanged && !saved.serviceStarted && !saved.serviceRunning);
    assert.equal(saved.profilesCreated,0);
    const old = select();
    page.unmount();
    old.result=content;
    old.onload();
    assert.equal(c.getViewModel().file.canConfirm,false);
    assert.equal(c.getSavedNodeCount(),1);
}
console.log('PASS M2 imports replace, cancel and unmount');
