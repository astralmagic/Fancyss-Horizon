"""#93 offline M4 inventory. Consume the two artifacts from ONE trusted CI run."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

import fss4_baseline_fixtures as fixtures
import fss4_m2_rehearsal as m2
import fss4_m3_rehearsal as m3
import test_fss4_acceptance_baseline as baseline
from fss4_evidence_gate import digest

m1 = m2.intake
builds = m1.builds
ROOT = builds.ROOT
PACKAGES = builds.PACKAGES
require = builds.require
# Release 499775972, GitHub asset SHA-256 values. These identify rollback media,
# not a completed install, and never replace the 3.6.10 performance reference.
LTS = {
    "version": "3.6.13",
    "commit": "612bf9d843ad3d24733aa0ca41a4a8ac2187df7b",
    "manifestSha256": "5d812fd5e12825454ecf91b103962e14d8a1637f0e6a678ae1f729cc88490e23",
    "packages": {
        "hnd_full": "d0af00247ca82f2d0b8d4a53ae70838ae8d36a49a626b11748a4706321ed6129",
        "hnd_lite": "c9bb035e4b1b09a78b042eb3a01cac27d1d6a1d33bbe01fcf9fe8f4f693df4d7",
        "hnd_v8_full": "368ab860f71614163a7b7a60802622195e1c98de723ca772cb31273c132c96f0",
        "hnd_v8_lite": "2b0ba9bad9a93cf80f7370e8fce678c41914e37292f30fbaddf8837602432eef"
    }
}
CANONICAL_PAGES = set('home rules lists nodes subscriptions speed devices network dns diag logs protection system'.split())
LEGACY_PAGES = set('home status welcome help rules library custom flow nodes config profiles imports defaults '
                   'speed prefs devices acl wan dns china smart dual rtc diag fail checks dig logs main update '
                   'backup cron core'.split())
PAGES = CANONICAL_PAGES
CROSS_PAGE_JOURNEYS = [
    'J01-home-device-details',
    'J02-pathmap-stack-roundtrip',
    'J03-rule-editor-fields',
    'J04-presets-tab-merge',
    'J05-nodes-icon-view-detail',
    'J06-subscriptions-import-modal',
    'J07-dns-engine-draft-discard',
    'J08-network-ipv6-rtc-samepage',
    'J09-devices-acl-inline',
    'J10-protection-checks-merged',
    'J11-system-sections',
    'J12-diag-tabs',
    'J13-legacy-hash-redirects',
    'J14-help-search-results',
    'J15-view-classic-retired',
    'J16-compact-380-reflow',
]


def browser_screenshot_names(key):
    return [key + '_' + s + '.png' for s in (
        'wide_overview', 'wide_path_map', 'wide_help_search',
        'panel760_rules', 'panel760_dns', 'compact_home')]


def match(actual, expected, label):
    # bool/int equality must not turn a malformed result into a pass.
    require(digest(actual) == digest(expected), label)


def check_source(candidate, source, browser):
    require(source['repository'] == builds.REPO and
            (source['ref'] == builds.REF or re.fullmatch(r'refs/pull/[1-9]\d*/merge', source['ref'])),
            'unexpected CI origin')
    match({k: candidate[k] for k in source}, source, 'candidate origin')
    match(browser['source'], source, 'browser origin')
    require(candidate['version'] == (ROOT / 'fancyss/ss/version').read_text().strip(), 'version drift')


def check_replays(packages, candidate, rows):
    match(m1.read(packages / 'm1-intake.json'), m1.template(candidate), 'M1 intake')
    match(m1.read(packages / 'm1-comparison.json'), list(m1.samples(candidate)), 'M1 pairs')
    module_count = len(m2.module_sources())
    for name, module in [('m2', m2), ('m3', m3)]:
        ids = [r['id'] for r in rows if r['issue'] in module.ISSUES or r['id'] in module.XP]
        result = dict(matchedModules=module_count, passedBySchema={s: list(module.CASES) for s in ('1', '2')})
        if module is m3:
            result['suites'] = list(m3.SUITES)
        expected = dict(candidate=candidate, mode='offline', publish=False, scopeIds=ids,
                        runtime_loaded='untested', hardware='untested',
                        results=dict.fromkeys(PACKAGES, result))
        match(m1.read(packages / (name + '-rehearsal.json')), expected, name + ' scope or results')


def check_pair(pair):
    expected = []
    for schema in fixtures.SCHEMAS:
        for op in ('save', 'apply'):
            apply = op == 'apply'
            expected.append(dict(schema=schema, op=op, saved=13, loaded=13 if apply else 12,
                                 runEpoch=8 if apply else 7, confirmedOnce=True, stale='CONFLICT',
                                 staleWrites=0, changedKeys=['ss_basic_dns_plan'], reloads=int(apply)))
    for row in pair['rows']:
        require(type(row['httpQueries']) is int and row['httpQueries'] >= 2, 'missing task readback')
    clean = dict(pair, rows=[{k: v for k, v in r.items() if k != 'httpQueries'} for r in pair['rows']])
    match(clean, dict(mode='offline', hardware='untested', rows=expected), 'R12 browser pair')


def check_browser(key, report, directory):
    checks = report['checks']
    names = {c['name'] for c in checks if c.get('pass') is True}
    require(report['key'] == key and len(checks) == len(names) == 62, 'navigation ' + key)
    required = (
        {'canonical page #' + p + ' renders visible active page only' for p in CANONICAL_PAGES} |
        {'schema1 canonical page #' + p + ' renders visible active page only' for p in CANONICAL_PAGES} |
        {'legacy link #' + p + ' resolves to canonical page' for p in LEGACY_PAGES} |
        {'view=classic boots workspace without classic DOM',
         'zero view=classic links across all 13 pages',
         'keyboard modal stack and focus trap work'}
    )
    require(required <= names, 'page coverage ' + key)
    cases = report['crossPage']
    require(len(cases) == len(CROSS_PAGE_JOURNEYS) and set(cases) == set(CROSS_PAGE_JOURNEYS), 'cross-page ' + key)
    files = browser_screenshot_names(key)
    match(sorted(Path(p).name for p in report['screenshots']), sorted(files), 'screenshots ' + key)
    hashes = {}
    for name in files:
        path = directory / name
        require(path.is_file() and not path.is_symlink(), 'missing ' + name)
        with path.open('rb') as stream:
            require(stream.read(8) == b'\x89PNG\r\n\x1a\n', 'invalid PNG ' + name)
            stream.seek(-12, 2)
            require(stream.read() == b'\x00\x00\x00\x00IEND\xaeB\x60\x82', 'incomplete PNG ' + name)
        hashes[name] = builds.file_digest(path)
    return dict(checks=len(names), pages=sorted(CANONICAL_PAGES), crossPage=cases, screenshots=hashes)


def check_assets(path, assets):
    # Hash the actual members, never extract or execute an archive. The scripts
    # run below are the version-controlled copies after exact digest comparison.
    fixed = {'webs/Module_shadowsocks.asp', 'res/dns_servers.json.js',
             'res/ss-menu.js', 'res/fss4-nav.css',
             'res/fss4-ux.css', 'res/fss4-ux-paths.css', 'res/fss4-ux-network.css', 'res/fss4-ux-nodes.css'}
    js = {'res/' + name for name in m2.module_sources()}
    # Retain an independent inventory check: 42 workbench scripts plus the manifest.
    require(len(js) == 43 and 'res/shunt_manifest.json.js' in js and set(assets) == fixed | js, 'browser asset inventory')
    expected = dict(assets)
    for script in ('common', 'snapshot'):
        name = 'scripts/ss_fss4_' + script + '.sh'
        expected[name] = builds.file_digest(ROOT / 'fancyss' / name)
    seen = {}
    with tarfile.open(path, 'r:gz') as tar:
        for member in tar:
            name = member.name.removeprefix('shadowsocks/')
            if name not in expected:
                continue
            require(member.name == 'shadowsocks/' + name and name not in seen
                    and member.isfile() and 0 < member.size < 5_000_000, 'invalid member ' + name)
            seen[name] = hashlib.sha256(tar.extractfile(member).read()).hexdigest()
            require(seen[name] == expected[name], 'asset mismatch ' + path.name + ' ' + name)
    require(seen.keys() == expected.keys(), 'missing member ' + path.name)
    return seen


# Canonical sorted legacy ID lists from 4bb0f04 (see the M4 guide).
LEGACY = {
    'full': '02e3f7b8c8c9e3ac410c1cdf5bbbb1d18368542c9002d48b6533d823f6a2f1b4',
    'lite': '8f49f3eb48d28752d60ac5b9130dd2256aa3357c27e935da9a1c52a0d3fbbb39',
}


def legacy_pairs(ids, pairs, edition):
    require(digest(sorted(ids)) == LEGACY[edition], '3.6.10 ID drift ' + edition)
    # The plan mode and per-node mode have different owners, even with the same suffix.
    expected = sorted([k, 'ss_node_table_' + k[9:]] for k in ids
                      if k.startswith('ss_basic_') and k != 'ss_basic_mode'
                      and 'ss_node_table_' + k[9:] in ids)
    legacy_only = sorted(p for p in pairs if p[0] in ids or p[1] in ids)
    extra_l3 = sorted(p for p in pairs if p[0] not in ids and p[1] not in ids)
    require(len(expected) == (90 if edition == 'full' else 79) and legacy_only == expected,
            'legacy synonym drift ' + edition)
    if extra_l3:
        require(len(extra_l3) == 28 and all(
            p[0].startswith(('ss_basic_l3_', 'ss_basic_wg_', 'ss_basic_masque_'))
            and p[1] == 'ss_node_table_' + p[0][9:]
            for p in extra_l3
        ), 'L3 synonym drift ' + edition)
    return dict(expected)


def fields(matrix):
    raw = subprocess.check_output(['node', '-e', baseline.NODE_ASP_LIVE_AUDIT_SCRIPT,
                                   str(ROOT), 'inventory'], cwd=ROOT, timeout=90)
    audit = json.loads(raw, object_pairs_hook=builds.unique)
    spec = matrix['fieldAndPresetCoverage']['liveAuditedNext40']
    delta = spec['liveDomVs3610Delta']
    omit = set(delta['nonPersistedControls'] + delta['addedPersistedControls'])
    result = {}
    for key in PACKAGES:
        row = audit['perPkg'][key]
        full = key.endswith('_full')
        ids = set(row['fields'])
        require(not row['stranded'] and not row['dupActiveIds'] and omit <= ids and
                len(ids) == len(row['fields']) == (331 if full else 309), 'ASP fields ' + key)
        legacy = {name: row['locations'][name] for name in sorted(ids - omit)}
        require(len(legacy) == (323 if full else 301) and all(legacy.values()), 'unmapped ' + key)
        pairs = legacy_pairs(legacy, row['synonyms'], key.rsplit('_', 1)[1])
        protocols = audit['nav']['protocols' if full else 'liteProtocols']
        match(protocols, sorted(list(fixtures.FULL_PROTOCOL_TYPES if full else fixtures.LITE_PROTOCOL_TYPES) + ['10']),
              'protocols ' + key)
        result[key] = dict(located=legacy, synonyms=pairs, items=len(legacy) - len(pairs),
                           protocols=protocols, operable='untested',
                           submitted='untested', recovery='untested')
    for edition in ('full', 'lite'):
        match(result['hnd_' + edition], result['hnd_v8_' + edition], 'field drift ' + edition)
    a, b = (set(result[k]['located']) for k in ('hnd_full', 'hnd_lite'))
    require(not b - a and sorted(a - b) == spec['fullOnlyPrunedControls'], 'Lite pruning')
    return result


def snapshot(entry):
    """Only the local dbus stub. No installer, live router or real configuration."""
    epoch = fixtures.build_r12_baseline()['epoch']
    with tempfile.TemporaryDirectory() as td:
        directory = Path(td)
        env, metadata = baseline.Fss4AcceptanceBaselineTests()._run_shell_helper(
            directory, entry['kv'], entry['uidMap'], jq_bin=shutil.which('jq'),
            sha_bin=shutil.which('sha256sum'), epoch=epoch)
        initial = builds.file_digest(metadata)
        request = dict(v=1, method='snapshot.read', kind='request',
                       data=dict(schema=int(entry['schema'][-1]), edition=entry['edition'],
                                 view='saved', snapshotId=entry['id'], epoch=epoch))
        raw = subprocess.check_output(['sh', env['FSS4_SNAPSHOT_SH'], 'snapshot.read'],
                                      input=json.dumps(request).encode(), env=env, cwd=ROOT, timeout=30)
        require(not (directory / 'q/denied').exists() and builds.file_digest(metadata) == initial,
                'snapshot write ' + entry['id'])
    response = json.loads(raw, object_pairs_hook=builds.unique)
    data = response['data']
    state = {'fresh_install': 'empty', 'upgrade_369': 'needs_review'}.get(entry['lifecycle'], 'ready')
    require(response['kind'] == 'response' and data['state'] == state and
            len(data['nodes']) == entry['nodeCount'], 'snapshot ' + entry['id'])
    if state == 'ready':
        match(sorted(n['uid'] for n in data['nodes']), sorted(n['uid'] for n in entry['uidMap']),
              'identity ' + entry['id'])
    return dict(state=state, nodes=len(data['nodes']), dbusWriteAttempts=0,
                identityAndRefs=digest([[n.get('uid') for n in data['nodes']], data['refs']]))


def lifecycle(matrix, candidate):
    entries = fixtures.build_package_schema_lifecycle_matrix()
    frozen = matrix['packageSchemaLifecycleMatrix']
    match({r['id']: r['datasetDigest'] for r in frozen},
          {r['id']: r['datasetDigest'] for r in entries}, 'lifecycle inputs')
    require(len(frozen) == len(entries) == 32, 'lifecycle inventory')
    cases, compat = [], []
    for entry in entries:
        key = entry['package']
        row = dict(id=entry['id'], package=key, packageDigest=candidate['packages'][key],
                   schema=entry['schema'], inputDigest=entry['datasetDigest'])
        if not entry['applicable']:
            cases.append(dict(row, hardware='not_applicable', reason=entry['notApplicableReason']))
            continue
        read = snapshot(entry)
        cases.append(dict(row, snapshot=read, hardware='untested'))
        if entry['lifecycle'] != 'upgrade_3610':
            continue
        # Vary service intent and the 3.6.11+ preference. Keep old ACL and dual-stack references.
        for enabled in (False, True):
            kv = dict(entry['kv'], ss_basic_version_local=LTS['version'],
                      ss_basic_enable=str(int(enabled)), ss_basic_xray_node_hot_switch=str(int(enabled)))
            case = fixtures.attach_digest(dict(entry, kv=kv, lifecycle='upgrade_3613',
                                              id=entry['id'].replace('3610', '3613') + '_' + str(int(enabled))))
            current = snapshot(case)
            match(current, read, '3.6.13 projection drift ' + key)
            compat.append(dict(row, id=case['id'], inputDigest=case['datasetDigest'], enabled=enabled,
                               originalDigest=LTS['packages'][key], snapshot=current,
                               upgrade='untested', use='untested', rollback='untested'))
    require(sum('snapshot' in row for row in cases) == 28 and len(compat) == 16, 'lifecycle coverage')
    return cases, compat


def workload(candidate):
    cells = []
    for package, schema, nodes in m1.perf.CELLS:
        sample = fixtures.build_scale_dataset('scale_' + str(nodes), schema=schema,
                                              edition=package.rsplit('_', 1)[1])
        require(sample['nodeCount'] == nodes, 'workload scale')
        cells.append(dict(package=package, schema=schema, nodes=nodes, inputDigest=sample['datasetDigest'],
                          baseline=m1.BASE['packages'][package], candidate=candidate['packages'][package],
                          pairedRuns=0, hardware='untested'))
    require(len(cells) == 32 and set(m1.perf.CELLS) == {
        (p, s, n) for p in PACKAGES for s in fixtures.SCHEMAS for n in (0, 1, 50, 500)
    } and m1.perf.SPEC['minRuns'] == 5, 'performance grid')
    return dict(cells=cells, pairsRequired=160, tolerance=None, measured=0,
                ceiling={s: fixtures.build_shunt_ceiling_dataset(s)['datasetDigest'] for s in fixtures.SCHEMAS})


def scope(index, matrix):
    rows = index['requirements']
    deps = next(i['predecessors'] for i in matrix['subIssues'] if i['issue'] == 93)
    require(len(deps) == 29 and set(deps) == {r['issue'] for r in rows} - {80, 93}, 'predecessors')
    views = {}
    for key, ids in [('canvasScenarios', ['SC-%02d' % n for n in range(1, 10)]),
                     ('decisions', list('ABCDEFG')),
                     ('epicCrossPageChecks', ['XP-%02d' % n for n in range(1, 11)])]:
        match([r['id'] for r in index['views'][key]], ids, key)
        views[key] = {i: dict(replay=[name for name, mod in [('M2', m2), ('M3', m3)] if i in mod.CASES],
                              signedOff=False) for i in ids}
    manifest = baseline.parse_shunt_manifest_js(baseline.SHUNT_MANIFEST_JS)
    presets = [p['id'] for p in manifest]
    require(len(presets) == len(set(presets)) == 40, 'preset count')
    match(presets, [p['id'] for p in matrix['fieldAndPresetCoverage']['shuntPresetCoverage']], 'presets')
    return dict(predecessors=deps, matrixSha256=builds.file_digest(baseline.MATRIX_JSON),
                existingLayerSummary=matrix['releaseGate']['summaryCountsByLayer'], views=views,
                requirements=[dict(id=r['id'], sha256=r['sha256'], layers=r['layers'],
                                   partialBrowserCases=[b['case'] for b in r['browser']]) for r in rows],
                presetIds=presets, presetApplyAndRecovery='untested')


def inventory(directory, source):
    packages, nav = directory / 'packages', directory / 'browser'
    candidate = m1.inventory(packages)
    browser = m1.read(nav / 'browser-evidence.json')
    check_source(candidate, source, browser)
    index = m1.index.index()
    matrix = m1.read(baseline.MATRIX_JSON)
    match(m1.read(nav / 'requirements.json'), index, 'requirement index')
    check_replays(packages, candidate, index['requirements'])
    check_pair(m1.read(nav / 'r12/browser-pair.json'))
    reports = browser['packages']
    require(set(reports) == set(PACKAGES), 'browser packages')
    checks = {}
    for key in PACKAGES:
        checks[key] = check_browser(key, reports[key], nav)
        checks[key]['assets'] = check_assets(packages / ('fancyss_' + key + '.tar.gz'), reports[key]['assets'])
    match(sorted(Path(p).name for p in browser['screenshots']),
          sorted(name for result in checks.values() for name in result['screenshots']), 'screenshot index')
    paths = [packages / (n + '.json') for n in ('m0-candidate', 'm1-intake', 'm1-comparison',
                                               'm2-rehearsal', 'm3-rehearsal')]
    paths += [nav / n for n in ('browser-evidence.json', 'requirements.json', 'r12/browser-pair.json')]
    results = scope(index, matrix)
    coverage = fields(matrix)
    cases, compat = lifecycle(matrix, candidate)
    return dict(mode='offline', origin='integration' if source['ref'] == builds.REF else 'pr-preview',
                candidate=candidate, performanceBaseline=m1.BASE, rollbackMedia=LTS,
                reports={p.relative_to(directory).as_posix(): builds.file_digest(p) for p in paths},
                browser=checks, scope=results, fields=coverage, lifecycle=cases, compatibility=compat,
                performance=workload(candidate), runtime_loaded='untested', hardware='untested',
                stability='untested', editionRoundTrip='untested', publish=False, releaseReady=False,
                verdict='BLOCKED')


if __name__ == '__main__':
    identity = dict(repository=os.environ['GITHUB_REPOSITORY'], ref=os.environ['GITHUB_REF'],
                    commit=os.environ['GITHUB_SHA'], run=os.environ['GITHUB_RUN_ID'])
    report = inventory(Path(sys.argv[1]), identity)
    print(json.dumps(report, sort_keys=True, ensure_ascii=False, indent=2, allow_nan=False))
    print('M4 offline checks OK. 4 packages, 336 navigation, 188 cross-page, 28 lifecycle and '
          '16 compatibility snapshots. Hardware and performance untested. BLOCKED.', file=sys.stderr)
    for name, sha in report['candidate']['packages'].items():
        print(name, sha, file=sys.stderr)
    print('M4 canonical SHA-256', digest(report), file=sys.stderr)
