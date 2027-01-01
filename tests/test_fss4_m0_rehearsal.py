"""#82 offline rehearsal. Only generated R12 fixtures enter the kit."""
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

import fss4_baseline_fixtures as fixtures
import fss4_device_comparison as perf
import test_fss4_acceptance_baseline as baseline
import test_fss4_txn as txn

ROOT = Path(__file__).resolve().parents[1]
PAGES = ROOT / 'doc/implementation/fss4-m0-pages.md'
JQ = shutil.which('jq')
SHA = shutil.which('sha256sum')
SCHEMAS = ('schema1', 'schema2')

# Use the actual draft write set after exiting the role editor, not a canned DNS payload.
EDIT = """
const assert = require('node:assert/strict');
const s = JSON.parse(require('fs').readFileSync(0, 'utf8'));
const before = JSON.stringify(s);
const session = require('./fancyss/res/fss4-drafts.js').createDraftSession({
    ...s, schema: Number(s.schema.slice(-1)), loadedKv: s.kv, baseRevision: 12
});
const nodes = require('./fancyss/res/fss4-nodes.js').createNodeLibraryStore({
    ...s, loadedKv: s.kv, metaPresent: true, draftSession: session
});
const opening = nodes.openRoleAction('setSystem', 'A:u8');
assert.ok(opening.ok && opening.editor.open && !opening.editor.blocked);
assert.equal(opening.editor.locator, 8);
const cancel = nodes.cancelRoleAction();
assert.ok(cancel.ok && cancel.restored && cancel.writes === 0);
assert.equal(session.getDraftCount(), 0);
assert.deepEqual(session.buildWriteSet().fields, []);
session.setFieldDraft('ss_basic_dns_plan', '2');
assert.deepEqual(session.buildWriteSet().fields, ['ss_basic_dns_plan']);
assert.equal(JSON.stringify(s), before);
process.stdout.write(JSON.stringify(['save', 'apply'].map(op => session.buildPreviewData(op))));
"""


def kit():
    out = {schema: fixtures.build_r12_baseline(schema) for schema in SCHEMAS}
    out['comparison'] = list(perf.template())
    out['capture'] = dict(status='untested', **dict.fromkeys((
        'requirementId requirementDigest commit package packageDigest firmwareId deviceId schema '
        'inputDigest browser operator reviewer capturedAt requestId transport previewDigest '
        'beforeEpoch afterEpoch changedKeys writes executorCount udp tcp query guardState '
        'expected observed recoveryPointDigest recoveryResult sanitizedAttachmentDigest'
    ).split()))
    return out


class Rehearsal(unittest.TestCase):
    def test_page_coverage(self):
        js = (ROOT / 'fancyss/res/fss4-nav.js').read_text()
        rows = json.loads(re.search(r'var PAGE_ROWS = (\[.*?\n\]);', js, re.S).group(1))
        table = [line.strip('|').split('|') for line in PAGES.read_text().splitlines()
                 if line.startswith('| #')]
        self.assertEqual(len(rows), 13)
        self.assertEqual(len(table), 33, 'historical M0 table preserved as legacy mapping baseline')
        hashes = [row[2] for row in rows]
        self.assertEqual(len(set(hashes)), 13)
        legacy_map_keys = set(re.findall(r'^\t([a-z]+): \{ to:', js, re.M))
        for row in table:
            cells = row[0].strip()
            legacy_hash = cells.split()[0].lstrip('#')
            self.assertTrue(legacy_hash in hashes or legacy_hash in legacy_map_keys,
                            f'legacy M0 route {legacy_hash} unmapped in canonical routes')
        for row in table:
            self.assertEqual(len(row), 7)
            self.assertTrue(all(field.strip() for field in row))
            self.assertTrue(set(row[1].strip().split('、')) <=
                            {'只读', '模拟', '复用旧路径', '受控写入', '尚未接通'})

    def test_synthetic_only(self):
        data = kit()
        self.assertEqual(fixtures.scan_secrets(data, strict_rfc5737_only=True), [])
        self.assertEqual(len(data['comparison']), 320)
        self.assertEqual(data['capture']['status'], 'untested')
        for schema in SCHEMAS:
            s = data[schema]
            self.assertEqual((s['schema'], s['snapshotId']), (schema, 'R12'))
            self.assertEqual(s['identities'], ['A:u2', 'A:u8', 'A:u41'])

    def test_preflight(self):
        for schema in SCHEMAS:
            with self.subTest(schema=schema), tempfile.TemporaryDirectory() as temp:
                s = fixtures.build_r12_baseline(schema)
                env, _ = baseline.Fss4AcceptanceBaselineTests()._run_shell_helper(
                    Path(temp), s['kv'], s['uidMap'], jq_bin=JQ, sha_bin=SHA,
                    epoch=s['epoch'], with_refs_sim=True)
                before = txn.tree_snapshot(Path(temp))
                req = fixtures.build_phase0_method_envelopes()['refs.plan']['request']
                proc = subprocess.run(['sh', 'fancyss/scripts/ss_fss4_refs.sh', 'refs.plan'],
                                      input=json.dumps(req), cwd=ROOT, env=env, check=True,
                                      capture_output=True, text=True, timeout=30)
                data = json.loads(proc.stdout)['data']
                self.assertIs(data['allowed'], False)
                self.assertEqual(txn.tree_snapshot(Path(temp)), before)
                self.assertCountEqual(
                    [(i['view'], i['owner'], i['family'], i['path'], i['reason']) for i in data['impacts']],
                    [(view, owner, family, ['A:u2'], 'IN_USE') for view in ('saved', 'loaded')
                     for owner, family in [('sys', 'both'), ('def', 'both'), ('video', '4'), ('rtc', '4')]])

    def test_isolated_transactions(self):
        for schema in SCHEMAS:
            s = fixtures.build_r12_baseline(schema)
            plans = json.loads(subprocess.check_output(['node', '-e', EDIT], input=json.dumps(s),
                                                       text=True, cwd=ROOT, timeout=30))
            for op, fault, state, loaded, run in [('save', '', 'saved_only', 12, 7),
                                                  ('apply', '', 'loaded', 13, 8),
                                                  ('apply', 'loading', 'protected', None, 7)]:
                with self.subTest(schema=schema, op=op, fault=fault), tempfile.TemporaryDirectory() as temp:
                    store = txn.make_store(int(schema[-1]), kv=s['kv'], loadedKv=s['kv'], epoch=s['epoch'])
                    sc = txn.Scenario(Path(temp), JQ, SHA, '', store_doc=store)
                    req = txn.preview_req(op=op)
                    self.assertEqual(plans[int(op == 'apply')], req['data'])
                    req['data'] = plans[int(op == 'apply')]
                    plan = sc.preview(req)['data']
                    self.assertEqual(sc.read_store(), store)
                    confirm = txn.confirm_req(plan, 'U17')
                    ack = sc.confirm(confirm, extra_env={'FSS4_FAULT': fault})
                    receipt = txn.Fss4TxnTests().assert_receipt(ack, 'change.confirm', state, 13, loaded, run)
                    after = sc.read_store()
                    self.assertEqual(after['kv'], dict(s['kv'], ss_basic_dns_plan='2'))
                    if fault:
                        self.assertEqual((receipt['guardState'], receipt['nextAction']), ('active', 'reconcile'))
                        self.assertFalse(sc.task_by_rid('U17')['autoRetry'])
                    else:
                        self.assertEqual(after['loadedKv'], after['kv'] if loaded == 13 else s['kv'])
                    self.assertEqual(sc.query('U17')['data'], receipt)
                    self.assertEqual(sc.confirm(confirm), ack)
                    self.assertEqual(sc.read_store(), after)
                    self.assertEqual(sc.executor_runs(), 1)


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == '--kit':
        destination = Path(sys.argv[2])
        suite = unittest.main(argv=sys.argv[:1], exit=False, verbosity=2)
        if not suite.result.wasSuccessful():
            sys.exit(1)
        destination.mkdir(parents=True, exist_ok=True)
        for key, payload in kit().items():
            (destination / (key + '.json')).write_text(json.dumps(payload, indent=2) + '\n')
        shutil.copyfile(PAGES, destination / PAGES.name)
    else:
        unittest.main()
