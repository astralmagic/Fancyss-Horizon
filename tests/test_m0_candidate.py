"""Dry-run only. The positive records below are generated in memory and never uploaded."""
import copy
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
import fss4_candidate as C


class Rehearsal(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.version = '4.0.0-dev.37'
        manifest = dict(version=self.version,name='fancyss')
        for i,key in enumerate(C.PACKAGES):
            path = self.dir / ('fancyss_'+key+'.tar.gz')
            with tarfile.open(path,'w:gz') as archive:
                item = tarfile.TarInfo('shadowsocks/ss/version')
                item.mtime = i
                item.size = len(self.version)
                archive.addfile(item,io.BytesIO(self.version.encode()))
                arch,edition = key.rsplit('_',1)
                page = f'var PKG_ARCH="{arch}"\nvar PKG_TYPE="{edition}"'.encode()
                asp = tarfile.TarInfo("shadowsocks/webs/Module_shadowsocks.asp")
                asp.size = len(page)
                archive.addfile(asp,io.BytesIO(page))
            manifest['md5_'+key] = C.file_digest(path,'md5')
        (self.dir/'version.json.js').write_text(json.dumps(manifest))
        commit = hashlib.sha1(b'simulation').hexdigest()
        expected = C.inspect_packages(self.dir,self.version,C.REPO,C.REF,commit,'123')
        checks = {n:dict(commit=commit,ref=C.REF,repository=C.REPO,conclusion='success',run=r)
                  for n,r in [('linux','123'),('anytls','124')]}
        approval = dict(issue=93,reviewer='fixture',releaseReady=True,verdict='READY',blockingReasons=[],
                        checks=copy.deepcopy(checks),candidate=copy.deepcopy(expected),
                        evidenceDigest=hashlib.sha256(b'fixture').hexdigest())
        self.args = dict(directory=self.dir,expected=expected,tag='v'+self.version,checks=checks,approval=approval)

    def test_checklist_only(self):
        self.assertIs(C.rehearse(**self.args)['publish'],False)

    def test_wrong_origin_receipt_or_signoff(self):
        for change in (
            lambda a:a.update(tag='v4.0.0'),
            lambda a:a.update(tag='v3.6.13'),
            lambda a:a['expected'].update(ref='refs/heads/lts'),
            lambda a:a['expected'].update(repository='other/fork'),
            lambda a:a['expected'].update(version='4.0.0-rc.2'),
            lambda a:a['expected']['packages'].update(hnd_full='0'*64),
            lambda a:a['checks'].pop('anytls'),
            lambda a:a['checks']['anytls'].update(conclusion='skipped'),
            lambda a:a['checks']['anytls'].update(commit='f'*40),
            lambda a:a['checks']['linux'].update(conclusion='failure'),
            lambda a:a['approval'].clear(),
            lambda a:a['approval'].update(releaseReady=False),
            lambda a:a['approval'].update(blockingReasons=['hardware']),
            lambda a:a['approval']['candidate'].update(run='120'),
        ):
            args = copy.deepcopy(self.args)
            change(args)
            with self.assertRaises(ValueError):
                C.rehearse(**args)

    def test_wrong_bytes_and_missing_package(self):
        f = self.dir/'fancyss_hnd_lite.tar.gz'
        f.write_bytes(f.read_bytes()+b'drift')
        with self.assertRaisesRegex(ValueError,'manifest mismatch'):
            C.rehearse(**self.args)
        f.unlink()
        with self.assertRaisesRegex(ValueError,'missing'):
            C.rehearse(**self.args)

    def test_no_publish_capability(self):
        wf = (ROOT/'.github/workflows/build-release.yml').read_text()
        for phrase in ('gh release ', 'contents: write', 'GH_TOKEN:', '--clobber'):
            self.assertNotIn(phrase,wf)
        self.assertIn('python3 scripts/fss4_candidate.py packages',wf)
        self.assertIn('refs/tags/',wf)


if __name__ == '__main__':
    unittest.main()
