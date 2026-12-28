"""Exercise exact packaged M3 modules. A rehearsal is never a device receipt."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

import fss4_m2_rehearsal as m2

intake = m2.intake
require = m2.require
ISSUES = (126, 83, 85, 91, 103)
XP = ('XP-02', 'XP-05', 'XP-06', 'XP-09', 'XP-10')
CASES = ('SC-02', 'SC-04', 'SC-06', 'SC-09') + XP
# Independent suites run once per package. They are not per-schema counts.
SUITES = {
    'b32_overview': 'PASS #85 overview',
    'b32_failover': 'PASS #83 failover',
    'b32_diagnostics': 'PASS #91 single-flight probe',
    'b32_logs': 'PASS #103 fixed history sources',
    'backup_reconnect': 'PASS #104 pending files and mismatched restore plans',
}


def exercise(root, key):
    res = root / 'fancyss' / 'res'
    tests = root / 'tests'
    tests.mkdir()
    shutil.copyfile(Path(__file__).with_name('fss4_dom_harness.js'), tests / 'fss4_dom_harness.js')
    for suite, marker in SUITES.items():
        name = 'fss4_' + suite + '.js'
        shutil.copyfile(Path(__file__).with_name(name), tests / name)
        output = subprocess.check_output(['node', str(tests / name)], cwd=root, text=True, timeout=90)
        require(marker in output.splitlines(), 'incomplete suite ' + suite)
    # The M2 fixtures and the scenario driver load modules only from res.
    output = subprocess.check_output(
        ['node', str(Path(__file__).resolve().with_suffix('.js')), str(res), key],
        cwd=root, text=True, timeout=90)
    result = json.loads(output, object_pairs_hook=intake.builds.unique)
    require(result == {'1': list(CASES), '2': list(CASES)}, 'incomplete M3 rehearsal ' + key)
    return dict(passedBySchema=result, suites=list(SUITES))


def rehearse(directory):
    candidate = intake.inventory(directory)
    clauses = [r['id'] for r in intake.index.requirements() if r['issue'] in ISSUES or r['id'] in XP]
    require(len(clauses) == len(set(clauses)) == 47 and set(XP) <= set(clauses), 'M3 scope drift')
    results = {}
    for key in intake.builds.PACKAGES:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            dest = root / 'fancyss' / 'res'
            dest.mkdir(parents=True)
            count = m2.resources(directory / ('fancyss_' + key + '.tar.gz'), dest)
            results[key] = dict(matchedModules=count, **exercise(root, key))
    return dict(candidate=candidate, mode='offline', publish=False, scopeIds=clauses,
                runtime_loaded='untested', hardware='untested', results=results)


if __name__ == '__main__':
    print(json.dumps(rehearse(Path(sys.argv[1])), indent=2, sort_keys=True))
