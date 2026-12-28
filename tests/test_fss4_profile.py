"""S107-10 via the #107 plugin registry, transaction lock and task ledger."""
import copy
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from test_fss4_backup import Scenario, EXEC_SH, make_store

MODULE = Path(__file__).resolve().parent / 'fixtures/fss4_profile.sh'


def request(store, op):
    return dict(baseRevision=store['savedRevision'], epoch=store['epoch'], scope=['profile:A'],
                op=op, grantId=None, inputHandle=None,
                changes=[] if op=='sync' else [dict(field='profile:A.weekday',before='1',after='3')])


class ProfileCase(unittest.TestCase):
    def setup_store(self, schema):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        doc = make_store(schema)
        doc['kv'].update({'profile:A.weekday':'1','profile:B.weekday':'5'})
        sc = Scenario(Path(tmp.name),shutil.which('jq'),shutil.which('sha256sum'),
                      os.environ.get('FSS_TEST_BUSYBOX',''),schema,doc,
                      os.environ.get('FSS4_BUSYBOX_APPLETS')=='1')
        sc.scope = sc.dir/'profile-state.json'
        sc.scope.write_text(json.dumps(dict(profileJobs=[],pending6=41)))
        sc.scope.chmod(0o600)
        sc.env['FSS4_MOCK_SCOPE_STATE_FILE']=str(sc.scope)
        for tool in ['curl','wget','curl-fancyss']:
            (sc.bin_dir/tool).symlink_to('dbus')
        self.assertEqual(sc.preview(request(doc,'save'))['out']['data']['code'],'SCOPE_DENIED')
        subprocess.run(['sh',str(EXEC_SH),'register','profile:A',str(MODULE),
                        'profile_exec','profile_preview','profile_precheck'],
                       env=sc.env,check=True,capture_output=True)
        return sc

    def test_save_sync_isolation_and_replay(self):
        for schema in (1,2):
            with self.subTest(schema=schema):
                sc = self.setup_store(schema)
                before = sc.read_store()
                state = json.loads(sc.scope.read_text())
                unrelated = 0
                for op in ('save','sync'):
                    rid = 'U_ONLY_A_'+op
                    pv = sc.preview(request(before,op))['out']
                    self.assertEqual(pv['kind'],'response',pv)
                    self.assertEqual(sc.read_store(),before)
                    self.assertEqual(json.loads(sc.scope.read_text()),state)
                    plan = pv['data']
                    res = sc.confirm(plan,rid)['out']
                    self.assertEqual(res['data'].get('state'),'saved_only',res)
                    expected = copy.deepcopy(before)
                    if op=='save':
                        expected['kv']['profile:A.weekday']='3'
                        expected['savedRevision']=expected['epoch']['savedRevision']=13
                        self.assertEqual(res['data']['components']['download'],'skipped')
                    else:
                        state['profileJobs']=[dict(scope='profile:A',requestId=rid,state='queued')]
                        self.assertEqual(res['data']['components']['download'],'pending')
                    self.assertEqual((res['data']['savedRevision'],res['data']['loadedRevision']),(13,12))
                    self.assertEqual(sc.query(rid)['out']['data'],res['data'])
                    self.assertEqual(sc.confirm(plan,rid)['out']['data'],res['data'])
                    actual = sc.read_store()
                    unrelated += sum(actual['kv'].get(k) != before['kv'].get(k)
                                     for k in set(actual['kv']) | set(before['kv'])
                                     if op=='sync' or k!='profile:A.weekday')
                    self.assertEqual(actual,expected)
                    self.assertEqual(json.loads(sc.scope.read_text()),state)
                    self.assertEqual(sc.task_by_rid(rid)['execAdapter'],'plugin')
                    before=expected
                matrix=json.loads((MODULE.parents[2]/'doc/implementation/fss4-acceptance-matrix.json').read_text())
                case=next(x for x in matrix['phase0Cases'] if x['id']=='S107-10')
                self.assertEqual(case['expected'],dict(saveDownloads=len(sc.spies_log.read_bytes()),
                    syncJobs=len(state['profileJobs']),unrelatedWrites=unrelated,pending6=state['pending6']))

    def test_deny_other_profiles_hidden_fields_and_stale_preview(self):
        sc = self.setup_store(2)
        before = sc.read_store()
        disabled = sc.preview(request(before,'sync'),extra_env={'FSS4_TEST_MODE':'0'})['out']
        self.assertEqual(disabled['kind'],'error')
        for change in (dict(scope=['profile:B']),dict(scope=['profile:A','dns.plan']),
                       dict(changes=[dict(field='ipv6',before='41',after='2')]),
                       dict(op='sync'),dict(op='apply'),dict(extra='hidden')):
            data = request(before,'save')
            data.update(change)
            self.assertEqual(sc.preview(data)['out']['data']['code'],'SCOPE_DENIED')
        self.assertEqual(sc.task_files(),[])
        self.assertEqual(sc.read_store(),before)
        plan=sc.preview(request(before,'sync'))['out']['data']
        before['kv']['profile:A.weekday']='6'
        sc.write_store(before)
        self.assertEqual(sc.confirm(plan,'U_DRIFT')['out']['kind'],'error')
        self.assertEqual(sc.read_store(),before)
        self.assertEqual(sc.task_files(),[])


if __name__=='__main__':
    unittest.main()
