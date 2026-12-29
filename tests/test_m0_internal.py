"""The 4.0 development channel must not consume the stable plugin feed."""
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / 'fancyss'


class InternalChannel(unittest.TestCase):
    def test_stable_update_has_no_transport(self):
        self.assertRegex((ROOT/'ss/version').read_text().strip(), r'^4\.0\.0-dev\.[1-9]\d*$')
        js = (ROOT/'webs/Module_shadowsocks.asp').read_text()
        funcs = '\n'.join(re.search(r'(?ms)^function '+name+r'\(\) \{.*?^\}', js)[0]
                          for name in ('version_show', 'update_ss'))
        subprocess.run(['node', '-e', funcs + """
const assert = require('node:assert/strict');
const db_ss = {ss_basic_version_local:'3.6.13'};
let message = '';
function alert(s) { message=s; }
function $() { return {text(){return this},attr(){}}; }
version_show();
assert.equal(update_ss(),false);
assert.ok(message.includes('离线'));
assert.deepEqual(Object.keys(db_ss),['ss_basic_version_local']);
"""], check=True)
        s = (ROOT/'scripts/ss_update.sh').read_text()
        self.assertNotIn('/lts/packages', s)
        setup = re.search(r'(?m)^main_url=.*$', s)[0]
        func = re.search(r'(?ms)^update_ss\(\)\{.*?^\}', s)[0]
        proc = subprocess.run(['sh','-eu','-c',setup+'\necho_date(){ echo "$*"; }\n'+func+'\nupdate_ss'],
                              text=True,capture_output=True)
        self.assertEqual(proc.returncode, 1)
        self.assertIn('离线', proc.stdout)
        self.assertEqual(proc.stderr, '')


    def test_disabled_rpc_preserves_install_state(self):
        script = (ROOT/'scripts/ss_update.sh').read_text()
        stubs = """
get_pkg_arch() { echo hnd; }
get_pkg_type() { echo full; }
http_response() { echo "ack=$1"; }
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            script = script.replace('source /koolshare/scripts/ss_base.sh', stubs)
            script = script.replace('/tmp/', tmp + '/')
            paths = [root/'upload/ss_log.txt', root/'fancyss_self_update_installing',
                     root/'fancyss_deferred_websocketd/marker']
            for path in paths:
                path.parent.mkdir(exist_ok=True)
                path.write_text('original')
            before = sorted(root.rglob('*'))
            proc = subprocess.run(['sh', '-c', script, 'ss_update.sh', '17', 'update'],
                                  capture_output=True, text=True, timeout=10)
            self.assertEqual(proc.returncode, 1)
            self.assertIn('ack=17', proc.stdout)
            self.assertIn('离线', proc.stdout)
            self.assertEqual(sorted(root.rglob('*')), before)
            self.assertTrue(all(p.read_text() == 'original' for p in paths))


if __name__ == '__main__':
    unittest.main()
