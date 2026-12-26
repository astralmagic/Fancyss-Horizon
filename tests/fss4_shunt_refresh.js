// #87. Exercise the real page sync path without private node data or firmware writes.
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const SR = require('../fancyss/res/fss4-shunt-rules.js');
const read = name => fs.readFileSync(path.join(__dirname, '../fancyss', name), 'utf8');
const ctx = {document: {getElementById: () => null}, Fss4ShuntRules: SR};
ctx.window = ctx;
vm.runInNewContext(read('res/shunt_manifest.json.js'), ctx);
const asp = read('webs/Module_shadowsocks.asp');
const boot = asp.match(/id="fss4-shunt-rules-page-script">([\s\S]*?)<\/script>/);
assert.ok(boot);
vm.runInNewContext(boot[1], ctx);
const page = ctx.Fss4ShuntRulesPage;
const mgr = page.init({
	customPresets: [{id: 'custom_work', label: '办公', domains: 'work.invalid', policy: 'direct'}],
	rules: ['a', 'b'].map(id => ({id, enabled: true, preset: 'custom_work', action: 'direct'}))
}).manager;
mgr.openCustomPresetEditor('custom_work');
mgr.updateCustomPresetForm({name: '尚未入草稿'});
assert.equal(mgr.getDraftDiff().dirty, false);
assert.equal(page.syncFromDbus(), false);
assert.equal(page.getManager().getCustomEditorState().name, '尚未入草稿');
mgr.cancelCustomPresetEdit();

const cascade = () => mgr.resolveDeleteCustomPreset('custom_work', {action: 'cascade_delete'});
assert.equal(cascade().code, 'DELETE_PREVIEW_REQUIRED');
mgr.requestDeleteCustomPreset('custom_work');
assert.equal(page.syncFromDbus(), false);
assert.equal(page.getManager(), mgr);
mgr.moveRuleDown('a');
const changedOrder = mgr.getRules();
assert.equal(cascade().code, 'DELETE_PREVIEW_REQUIRED');
assert.deepEqual(mgr.getRules(), changedOrder);
assert.equal(mgr.getCustomPresets().length, 1);
assert.equal(mgr.acknowledgeOverlapKeepOrder('b->a'), true);
assert.ok(mgr.getOverlaps().items.some(item => item.keptOrder));
mgr.applyResourceRefresh({kind: 'shunt_assets', version: 'next-assets'});
assert.ok(mgr.getOverlaps().items.every(item => !item.keptOrder));
assert.equal(mgr.acknowledgeOverlapKeepOrder('unknown'), false);
mgr.requestDeleteCustomPreset('custom_work');
assert.equal(cascade().ok, true);
assert.equal(mgr.getRules().length, 0);
assert.equal(mgr.getStats().writes, 0);
console.log('fss4_shunt_refresh passed');
