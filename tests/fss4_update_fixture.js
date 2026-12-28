'use strict';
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
module.exports = {hash, fixture};
