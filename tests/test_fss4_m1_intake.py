"""The intake checks completeness only. It must never record successful hardware tests."""
import copy
import hashlib
import json
import unittest

import fss4_m1_intake as m
import test_m0_candidate as fixture


class Intake(unittest.TestCase):
    def setUp(self):
        source = fixture.Rehearsal()
        self.addCleanup(source.doCleanups)
        source.setUp()
        self.root = source.dir
        self.build = source.args['expected']
        self.name = 'hnd_full'
        self.intake = m.template(self.build)

    def review(self, data):
        return m.preflight(self.build, data, self.name, self.build['commit'], self.build['run'])

    def test_unmeasured_rows_bound_to_reference_and_current_package(self):
        self.assertEqual(len(self.intake['clauses']), 50)
        rows = list(m.samples(self.build))
        self.assertEqual(len(rows), 320)
        for row in rows:
            expected = m.BASE if row['version'] == '3.6.10' else self.build
            self.assertEqual(row['commit'], expected['commit'])
            self.assertEqual(row['packageDigest'], expected['packages'][row['package']])
            self.assertTrue(all(row[key] is None for key in m.perf.IDENTITY + tuple(m.perf.METRICS)))
        with self.assertRaisesRegex(ValueError, 'deviceId'):
            self.review(self.intake)

    def test_recovery_record_and_empty_or_wrong_inputs(self):
        data = copy.deepcopy(self.intake)
        device = data['devices'][self.name]
        for field in m.PROOFS:
            device[field] = hashlib.sha256(field.encode()).hexdigest()
        device.update(originalEnabled=False, approvedTolerancePercent=0)
        self.assertEqual(self.review(data), dict(package=self.name, status='review_required',
                                                 hardware='untested', releaseBlocked=True))
        for field in device:
            broken = copy.deepcopy(data)
            broken['devices'][self.name][field] = None
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.review(broken)
        for change in (
                lambda d: d['clauses'].pop(),
                lambda d: d['reference'].update(commit=self.build['commit']),
                lambda d: d['candidate']['packages'].pop('hnd_v8_lite'),
                lambda d: d['devices'][self.name].update(originalEnabled=0),
                lambda d: d['devices'][self.name].update(approvedTolerancePercent=True),
                lambda d: d['devices'][self.name].update(approvedTolerancePercent=float('nan')),
                lambda d: d['devices'][self.name].update(configurationBackupDigest='0'*64),
                lambda d: d.update(hardware='pass')):
            broken = copy.deepcopy(data)
            change(broken)
            with self.assertRaises(ValueError):
                self.review(broken)
        for bad in (dict(ref='refs/pull/1/merge'), dict(repository='other/repo'),
                    dict(commit='1'*40), dict(run='456')):
            with self.assertRaisesRegex(ValueError, 'wrong source'):
                m.preflight(dict(self.build, **bad), data, self.name, self.build['commit'], self.build['run'])

    def test_recompute_package_identity(self):
        info = dict(mode='inventory', publish=False, candidate=self.build)
        (self.root/'m0-candidate.json').write_text(json.dumps(info))
        self.assertEqual(m.inventory(self.root), self.build)
        path = self.root/'fancyss_hnd_full.tar.gz'
        path.write_bytes(path.read_bytes() + b'drift')
        with self.assertRaisesRegex(ValueError, 'manifest mismatch'):
            m.inventory(self.root)
        with self.assertRaisesRegex(ValueError, 'wrong 3.6.10 manifest'):
            m.reference_check(self.root, [self.name])


if __name__ == '__main__':
    unittest.main()
