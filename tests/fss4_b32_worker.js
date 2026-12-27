'use strict';
if (process.platform !== 'win32') {
    require('child_process').execFileSync('python3', ['tests/test_fss4_worker.py','-v'], {stdio:'inherit'});
}
