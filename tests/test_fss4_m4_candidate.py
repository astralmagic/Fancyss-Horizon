"""M4 rejection tests, no router or artifact downloads."""
import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import fss4_m4_candidate as gate


class Candidate(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = dict(repository=gate.builds.REPO, ref=gate.builds.REF,
                          commit='ab' * 20, run='123')
        cls.candidate = dict(cls.source, version=(gate.ROOT / 'fancyss/ss/version').read_text().strip(),
                             packages={p: gate.digest(p) for p in gate.PACKAGES})
        cls.matrix = gate.m1.read(gate.baseline.MATRIX_JSON)

    def test_origin(self):
        gate.check_source(self.candidate, self.source, dict(source=self.source))
        for key, bad in [('commit', 'ba' * 20), ('run', '124'), ('repository', 'fork/repo'),
                         ('ref', 'refs/heads/lts')]:
            stale = dict(self.source, **{key: bad})
            with self.assertRaisesRegex(ValueError, 'browser origin'):
                gate.check_source(self.candidate, self.source, dict(source=stale))
            with self.assertRaisesRegex(ValueError, 'candidate origin'):
                gate.check_source(dict(self.candidate, **stale), self.source, dict(source=self.source))
        with self.assertRaisesRegex(ValueError, 'unexpected CI origin'):
            gate.check_source(self.candidate, dict(self.source, ref='refs/tags/v4'), {})

    def test_browser_incomplete(self):
        required = (
            {'canonical page #' + p + ' renders visible active page only' for p in gate.CANONICAL_PAGES} |
            {'schema1 canonical page #' + p + ' renders visible active page only' for p in gate.CANONICAL_PAGES} |
            {'legacy link #' + p + ' resolves to canonical page' for p in gate.LEGACY_PAGES} |
            {'view=classic boots workspace without classic DOM',
             'zero view=classic links across all 13 pages',
             'keyboard modal stack and focus trap work'})
        self.assertEqual(len(required), 62)
        checks = [{'name': n, 'pass': True} for n in sorted(required)]
        cases = list(gate.CROSS_PAGE_JOURNEYS)
        shots = gate.browser_screenshot_names('hnd_full')
        report = dict(key='hnd_full', checks=checks, crossPage=cases, screenshots=shots)
        for name, bad in [('navigation', dict(report, checks=checks[:-1] + checks[:1])),
                          ('navigation', dict(report, checks=checks[:-1] + [dict(checks[-1], **{'pass': 1})])),
                          ('page coverage', dict(report, checks=checks[1:] + [{'name': 'extra', 'pass': True}])),
                          ('page coverage', dict(report, checks=checks[:-1] + [{'name': 'extra', 'pass': True}])),
                          ('cross-page', dict(report, crossPage=cases[1:] + cases[-1:])),
                          ('screenshots', dict(report, screenshots=[]))]:
            with self.assertRaisesRegex(ValueError, name):
                gate.check_browser('hnd_full', bad, Path('.'))

    def test_legacy_identity_and_mode(self):
        ids = {'ss_basic_mode', 'ss_node_table_mode'}
        pairs = [['ss_basic_f%d' % n, 'ss_node_table_f%d' % n] for n in range(90)]
        ids.update(k for pair in pairs for k in pair)
        with patch.dict(gate.LEGACY, full=gate.digest(sorted(ids))):
            self.assertEqual(len(gate.legacy_pairs(ids, pairs, 'full')), 90)
            l3_extra = [['ss_basic_l3_f%d' % n, 'ss_node_table_l3_f%d' % n] for n in range(28)]
            self.assertEqual(len(gate.legacy_pairs(ids, pairs + l3_extra, 'full')), 90)
            with self.assertRaisesRegex(ValueError, 'L3 synonym drift'):
                gate.legacy_pairs(ids, pairs + [['ss_basic_extra_x', 'ss_node_table_extra_x']], 'full')
            with self.assertRaisesRegex(ValueError, 'ID drift'):
                gate.legacy_pairs((ids - {'ss_basic_mode'}) | {'unexpected'}, pairs, 'full')
            with self.assertRaisesRegex(ValueError, 'synonym drift'):
                gate.legacy_pairs(ids, pairs[1:] + [['ss_basic_mode', 'ss_node_table_mode']], 'full')

    def test_pair(self):
        rows = [dict(schema=schema, op=op, saved=13, loaded=12 + n, runEpoch=7 + n,
                     confirmedOnce=True, stale='CONFLICT', staleWrites=0, httpQueries=2,
                     changedKeys=['ss_basic_dns_plan'], reloads=n)
                for schema in ('schema1', 'schema2') for n, op in enumerate(('save', 'apply'))]
        pair = dict(mode='offline', hardware='untested', rows=rows)
        gate.check_pair(pair)
        for change in [dict(reloads=1), dict(loaded=13), dict(staleWrites=1), dict(confirmedOnce=1),
                       dict(httpQueries=1), dict(changedKeys=['ss_basic_mode'])]:
            with self.assertRaises(ValueError):
                gate.check_pair(dict(pair, rows=[dict(rows[0], **change)] + rows[1:]))
        with self.assertRaises(ValueError):
            gate.check_pair(dict(pair, rows=rows[:2] * 2))

    def test_workloads(self):
        report = gate.workload(self.candidate)
        self.assertEqual(len(report['cells']), 32)
        self.assertEqual(report['measured'], 0)
        self.assertIsNone(report['tolerance'])
        self.assertTrue(all(c['pairedRuns'] == 0 for c in report['cells']))
        with patch.object(gate.m1.perf, 'CELLS', gate.m1.perf.CELLS[:16]):
            with self.assertRaisesRegex(ValueError, 'performance grid'):
                gate.workload(self.candidate)

    def test_coverage(self):
        index = gate.m1.index.index()
        accepted = gate.scope(index, self.matrix)
        self.assertEqual(len(accepted['requirements']), 255)
        for group in accepted['views'].values():
            self.assertFalse(any(r['signedOff'] for r in group.values()))
        changed = copy.deepcopy(self.matrix)
        next(i for i in changed['subIssues'] if i['issue'] == 93)['predecessors'].pop()
        with self.assertRaisesRegex(ValueError, 'predecessors'):
            gate.scope(index, changed)
        index['views']['decisions'].pop()
        with self.assertRaisesRegex(ValueError, 'decisions'):
            gate.scope(index, self.matrix)

    def test_lifecycle_dimensions(self):
        # This unit test checks only the grid; CI runs the real read-only snapshot helper separately.
        with patch.object(gate, 'snapshot', return_value={}) as read:
            cases, compat = gate.lifecycle(self.matrix, self.candidate)
            self.assertEqual(read.call_count, 44)
            self.assertEqual(len({c['id'] for c in cases}), 32)
            self.assertEqual(len({c['id'] for c in compat}), 16)
            self.assertEqual({(c['package'], c['schema'], c['enabled']) for c in compat},
                             {(p, s, e) for p in gate.PACKAGES for s in gate.fixtures.SCHEMAS for e in (True, False)})
            self.assertTrue(all(c['rollback'] == 'untested' for c in compat))
            with self.assertRaisesRegex(ValueError, 'lifecycle inputs'):
                gate.lifecycle(dict(self.matrix, packageSchemaLifecycleMatrix=[]), self.candidate)

    def test_replay_module_inventory(self):
        scripts = gate.m2.module_sources()
        self.assertEqual(len(scripts), 43)
        self.assertIn('shunt_manifest.json.js', scripts)
        self.assertEqual(sum(k.startswith('fss4-ux') for k in scripts), 9)
        rows = gate.m1.index.requirements()
        evidence = {'m1-intake.json': gate.m1.template(self.candidate),
                    'm1-comparison.json': list(gate.m1.samples(self.candidate))}
        for name, module in [('m2', gate.m2), ('m3', gate.m3)]:
            scoped = [r['id'] for r in rows if r['issue'] in module.ISSUES or r['id'] in module.XP]
            results = {}
            for key in gate.PACKAGES:
                results[key] = dict(matchedModules=43, passedBySchema={'1': list(module.CASES), '2': list(module.CASES)})
                if name == 'm3':
                    results[key]['suites'] = list(module.SUITES)
            evidence[name + '-rehearsal.json'] = dict(candidate=self.candidate, mode='offline', publish=False,
                                                     scopeIds=scoped, runtime_loaded='untested', hardware='untested',
                                                     results=results)
        with patch.object(gate.m1, 'read', side_effect=lambda path: evidence[path.name]):
            gate.check_replays(Path('.'), self.candidate, rows)
            for name in ('m2', 'm3'):
                result = evidence[name + '-rehearsal.json']['results']['hnd_full']
                for bad in (34, 42, 44):
                    result['matchedModules'] = bad
                    with self.assertRaisesRegex(ValueError, name + ' scope or results'):
                        gate.check_replays(Path('.'), self.candidate, rows)
                result['matchedModules'] = 43
        assets = {'res/' + k: '' for k in scripts}
        for k in ('webs/Module_shadowsocks.asp', 'res/dns_servers.json.js', 'res/ss-menu.js', 'res/fss4-nav.css',
                  'res/fss4-ux.css', 'res/fss4-ux-paths.css', 'res/fss4-ux-network.css', 'res/fss4-ux-nodes.css'):
            assets[k] = ''
        del assets['res/fss4-ux-tasks.js']
        with self.assertRaisesRegex(ValueError, 'browser asset inventory'):
            gate.check_assets(Path('missing.tar.gz'), assets)

    def test_stale_m2_evidence(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name, record in [('m1-intake', gate.m1.template(self.candidate)),
                                 ('m1-comparison', list(gate.m1.samples(self.candidate))),
                                 ('m2-rehearsal', {'candidate': self.candidate, 'results': {}})]:
                (root / (name + '.json')).write_text(json.dumps(record))
            with self.assertRaisesRegex(ValueError, 'm2 scope or results'):
                gate.check_replays(root, self.candidate, gate.m1.index.requirements())


if __name__ == '__main__':
    unittest.main()
