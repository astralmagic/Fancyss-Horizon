'use strict';
const assert = require('node:assert/strict');
const M = require('../fancyss/res/fss4-maintenance');
const snap = {requestId:'U-47', serviceRunning:false};
function task(state, status, extra) {
	return Object.assign({kind:'receipt', requestId:snap.requestId, state, loadedVerified:state==='loaded',
		components:['files','registration','version','comm','service'].map(name => ({name,status}))},extra);
}
const view = t => M.updateProgress(snap,t);
const good = task('loaded','verified');
assert.match(view(good).message,/原已停用/);
for(const t of [null,{...good,requestId:'U-48'},{...good,queryError:{}},{...good,components:good.components.slice(1)},task('unknown','verified')]) {
	assert.equal(view(t).next,'query');
}
const reg = task('protected','verified',{failure:{code:'REGISTRATION_UNRECOVERED'}});
reg.components[1].status = 'failed';
assert.equal(view(reg).next,'update.registrationRepair');
reg.components[0].status = 'unknown';
assert.equal(view(reg).next,'reconcile');
assert.equal(view(task('old_running','restored',{rollback:'restored'})).stage,'restored');
assert.equal(view(task('old_running','restored',{rollback:'failed'})).stage,'unknown');
const center = M.createMaintenanceCenter({updateEvidence:{requestId:snap.requestId}});
assert.equal(center.getViewModel('update').updateProgress.requestId,snap.requestId);
if(process.platform === 'linux') {
	require('node:child_process').execFileSync('python3',['tests/check_fss4_update_durability.py','-v'],{stdio:'inherit'});
}
console.log('PASS #126 segmented recovery');

// A conflicting receipt must not be promoted by the last phase or by a log marker.
for (const running of [true,false]) {
	const before = {requestId:snap.requestId,enabled:running,serviceRunning:running};
	const loaded = {...good, savedRevision:13,loadedRevision:13,rollback:'not_required',
		originalEnabled:running,serviceRunning:running};
	assert.equal(M.updateProgress(before,loaded).stage,'complete');
	assert.equal(M.updateProgress(before,{...loaded,guardState:'unchanged',
		protection:{state:'unchanged',active:false}}).stage,'complete');
	for (const extra of [
		{components:{}}, {components:[null]}, {components:[{name:'service',status:'failed'},...good.components]},
		{loadedVerified:'false'}, {failure:{code:'START_FAILED'}}, {rollback:'failed'}, {guardState:'protected'},
		{guardState:'active'}, {guardState:'unknown'}, {guardActive:true}, {protection:null},
		{protection:{state:'unknown',active:false}}, {guardState:'restored',protection:{state:'unchanged',active:false}},
		{protection:{active:true}}, {loadedRevision:12}, {loadedRevision:null}, {serviceRunning:!running},
		{originalEnabled:!running}]) {
		const out = M.updateProgress(before,{...loaded,...extra});
		assert.equal(out.stage,'unknown');
		assert.equal(out.next,'query');
		assert.equal(out.businessWrites,0);
	}
	assert.equal(M.updateProgress({requestId:snap.requestId},good).stage,'unknown');
	const back = task('old_running','restored',{rollback:'restored',serviceRunning:running});
	assert.equal(M.updateProgress(before,back).stage,'restored');
	assert.equal(M.updateProgress(before,{...back,guardState:'protected'}).stage,'unknown');
	assert.equal(M.updateProgress(before,{...back,serviceRunning:!running}).stage,'unknown');
}
console.log('PASS #126 contradictory update evidence never reports completion');
