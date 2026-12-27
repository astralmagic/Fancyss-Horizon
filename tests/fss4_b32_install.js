'use strict';
// Run the real BusyBox-compatible installer functions against a private filesystem.
const {execFileSync} = require('child_process');
if (process.platform !== 'win32') {
    for (const file of ['fancyss/install.sh', 'fancyss/scripts/ss_update.sh']) {
        execFileSync('sh', ['-n',file]);
        execFileSync('busybox', ['sh','-n',file]);
    }
    execFileSync('python3', ['tests/test_xray_install.py','-v'], {stdio:'inherit'});
}
