// #292. The workspace holds a shared lock while writing a profile. A legacy
// subscription run must not unlink the lock just because it cannot find a PID.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const src=fs.readFileSync(path.join(__dirname,'../fancyss/scripts/ss_node_subscribe.sh'),'utf8').replace(/\r\n/g,'\n');
const begin=src.indexOf('\nset_lock(){'), end=src.indexOf('\ncount_start(){',begin);
assert(begin>0 && end>begin);
const lock=src.slice(begin,end);
assert.doesNotMatch(lock,/\brm\b|\bps\b/);
assert.match(src, /if \[ "\$\{_sub_day\}" = "0" \]; then/);
assert.match(src, /\[ "\$_sub_dow" != 7 \] \|\| _sub_dow=0/);
if (process.platform==='linux') {
    const dir=fs.mkdtempSync(path.join(require('node:os').tmpdir(),'fss4-lock-'));
    try {
        fs.writeFileSync(path.join(dir,'legacy.sh'),'LOCK_FILE=./node_subscribe.lock\nFSS_SUBSCRIBE_LOCK_WAIT=0\necho_date(){ :; }\n'+
            lock+'\nset_lock\necho entered >> writes\nunset_lock\n');
        const script=[
            'set -eu',
            'exec 8>>node_subscribe.lock',
            'flock -s -n 8',
            'inode="$(stat -c %i node_subscribe.lock)"',
            'if sh legacy.sh; then exit 40; fi',
            '[ ! -e writes ] && [ "$(stat -c %i node_subscribe.lock)" = "$inode" ] || exit 41',
            'flock -u 8',
            'sh legacy.sh && busybox ash legacy.sh',
            '[ "$(wc -l < writes)" -eq 2 ] && [ "$(stat -c %i node_subscribe.lock)" = "$inode" ]'
        ].join('\n');
        require('node:child_process').execFileSync('sh',['-c',script],{cwd:dir,timeout:6000});
        console.log('PASS legacy writer and profile lock contention in sh and BusyBox ash');
    } finally {fs.rmSync(dir,{recursive:true,force:true});}
} else console.log('PASS legacy lock source, SKIP Linux contention fixture');
