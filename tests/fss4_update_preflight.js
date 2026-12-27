'use strict';
const assert = require('node:assert/strict');
const {createMaintenanceCenter, inspectUpdatePreflight: inspect} = require('../fancyss/res/fss4-maintenance.js');
const hash = c => c.repeat(64);

function fixture(arch, edition, enabled, dataAvailable, scope) {
	const files = (scope === 'package' ? ['plugin', 'xray'] : [scope]).map(id => {
		const mount = id === 'xray' && dataAvailable ? '/data' : '/jffs';
		return {id, arch, present: true, currentPresent: true, executable: true, currentMount: mount, installMount: mount,
			currentBytes: 20, bytes: 30, sha256: hash('a'), expectedSha256: hash('a'),
			currentSha256: hash('b'), rollbackSha256: hash('b'), rollbackVerified: true};
	});
	return {
		scope, requestId: 'U_PRECHECK', dataAvailable, freeBytes: {'/tmp': 100, '/data': dataAvailable ? 50 : 0, '/jffs': 110},
		current: {arch, edition, version: '3.6.10', enabled, serviceRunning: enabled, websocketdRunning: true,
			configDigest: hash('c'), savedRevision: 12, configVerified: true},
		candidate: {arch, edition, version: '4.0.0', files, manifestVerified: true, fileCount: files.length,
			archiveBytes: 40, sha256: hash('d'), expectedSha256: hash('d')},
		recovery: {version: '3.6.10', verified: true, dependenciesVerified: true, configDigest: hash('c'), configBytes: 10, sha256: hash('e')}
	};
}
let count = 0;
for (const arch of ['hnd', 'hnd_v8']) for (const edition of ['full', 'lite']) {
	for (const enabled of [false, true]) for (const data of [false, true]) for (const scope of ['package', 'xray', 'rules']) {
		const input = fixture(arch, edition, enabled, data, scope);
		const initial = structuredClone(input);
		const result = inspect(input);
		assert.equal(result.ok, true, JSON.stringify(result.errors));
		assert.deepEqual(result.operations, []);
		assert.equal(result.snapshot.enabled, enabled);
		assert.equal(result.nextAction, 'review');
		const {volumes} = result.snapshot;
		const n = scope === 'package' ? 2 : 1, moved = data && scope !== 'rules' ? 1 : 0;
		assert.equal(volumes['/tmp'].peakBytes, 40 + n * 30);
		assert.equal(volumes['/jffs'].peakBytes, 10 + (n - moved) * 50);
		assert.equal(volumes['/data'].rollbackBytes, moved * 20);
		assert.equal(volumes['/data'].peakBytes, moved * 50);
		for (const [path, row] of Object.entries(volumes)) {
			if (!row.peakBytes) continue;
			const insufficient = structuredClone(input);
			insufficient.freeBytes[path] = row.peakBytes - 1;
			assert.ok(inspect(insufficient).errors.includes('NO_SPACE:' + path));
		}
		assert.deepEqual(input, initial);
		assert.deepEqual(inspect(input), result);
		count++;
	}
}

const original = fixture('hnd', 'full', false, true, 'package');
for (const [code, mutate] of [
	['ARCH_MISMATCH', x => x.candidate.arch = 'hnd_v8'],
	['EDITION_MISMATCH', x => x.candidate.edition = 'lite'],
	['INPUT_INCOMPLETE', x => delete x.requestId],
	['CONFIG_UNVERIFIED', x => x.current.configVerified = false],
	['PROCESS_UNKNOWN', x => delete x.current.websocketdRunning],
	['MANIFEST_INCOMPLETE', x => x.candidate.files.pop()],
	['FILE_MISSING', x => x.candidate.files[1].present = false],
	['FILE_MISSING', x => x.candidate.files[1].currentPresent = false],
	['FILE_MISMATCH', x => x.candidate.files[1].sha256 = hash('f')],
	['CORE_INCOMPATIBLE', x => x.candidate.files[1].arch = 'hnd_v8'],
	['ARCHIVE_MISMATCH', x => x.candidate.sha256 = hash('a')],
	['ROLLBACK_MISSING', x => delete x.candidate.files[1].rollbackSha256],
	['RECOVERY_UNVERIFIED', x => x.recovery.dependenciesVerified = false],
	['RECOVERY_UNVERIFIED', x => x.recovery.configDigest = hash('a')],
	['SCOPE_MISMATCH', x => x.scope = 'xray'],
	['INVALID_FILE_ID', x => x.candidate.files[0].id = 'xray'],
	['MOUNT_UNAVAILABLE', x => x.dataAvailable = false],
	['CAPACITY_UNKNOWN', x => delete x.freeBytes['/tmp']],
	['SIZE_OVERFLOW', x => x.candidate.archiveBytes = Number.MAX_SAFE_INTEGER]
]) {
	const broken = structuredClone(original);
	mutate(broken);
	const before = structuredClone(broken);
	const result = inspect(broken);
	assert.equal(result.ok, false);
	assert.ok(result.errors.includes(code), code);
	assert.deepEqual(result.operations, []);
	assert.equal(result.businessWrites, 0);
	assert.deepEqual(broken, before);
}
assert.equal(inspect(null).ok, false);
const options = {pkgType: 'full', updateEvidence: original, send() { throw Error('unexpected transport'); }};
const center = createMaintenanceCenter(options);
for (const mismatch of [{pkgType: 'lite'}, {pkgArch: 'hnd_v8'}]) {
	assert.equal(createMaintenanceCenter({...options, ...mismatch}).getViewModel('update').updatePreflight.ok, false);
}
const pinned = inspect(original).snapshotDigest;
original.current.enabled = true;
assert.notEqual(inspect(original).snapshotDigest, pinned);
assert.equal(center.getViewModel('update').updatePreflight.snapshotDigest, pinned);
assert.equal(center.getViewModel('main').updatePreflight, null);
assert.equal(createMaintenanceCenter({}).getViewModel('update').updatePreflight, null);
console.log('PASS #126 preflight', count, 'combinations and fault injection');

require('./fss4_update_handoff');
