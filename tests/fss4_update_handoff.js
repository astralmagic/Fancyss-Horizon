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
