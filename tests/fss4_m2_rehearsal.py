"""Replay M2 models from exact candidate bytes. No router, install, or release operations."""
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile

import fss4_m1_intake as intake

ROOT = Path(__file__).resolve().parents[1]
ISSUES = (104, 86, 96, 98, 99, 87, 88, 90, 100, 101, 102, 97, 105, 124, 125)
XP = ('XP-01', 'XP-07', 'XP-08')
CASES = ('RESTORE-104', 'NODE-86-96-99', 'TASK-97-105', 'XP-07', 'XP-08', 'WB-101',
         'HOT-124', 'SC-01', 'SC-03', 'SC-05', 'SC-07', 'SC-08', 'XP-01')
require = intake.builds.require


def module_sources():
    """Source inventory shared by M2, M3 and the independent M4 evidence checks."""
    source = ROOT / 'fancyss' / 'res'
    wanted = {p.name: p for p in source.glob('fss4-*.js')}
    wanted['shunt_manifest.json.js'] = source / 'shunt_manifest.json.js'
    return wanted


def resources(archive, dest):
    # No extractall or arbitrary archive paths. Match before running any packaged module.
    wanted = module_sources()
    with tarfile.open(archive, 'r:gz') as tar:
        seen = set()
        for member in tar:
            name = member.name.removeprefix('shadowsocks/res/')
            if name not in wanted or member.name != 'shadowsocks/res/' + name:
                continue
            data = wanted[name].read_bytes()
            require(name not in seen and member.isfile() and member.size == len(data)
                    and tar.extractfile(member).read() == data, 'module mismatch ' + name)
            seen.add(name)
            (dest / name).write_bytes(data)
    require(seen == wanted.keys(), 'missing JS ' + str(sorted(wanted.keys() - seen)))
    return len(seen)


def rehearse(directory):
    candidate = intake.inventory(directory)
    clauses = [r['id'] for r in intake.index.requirements() if r['issue'] in ISSUES or r['id'] in XP]
    require(len(clauses) == 124 and set(XP) <= set(clauses), 'M2 scope drift')
    results = {}
    for key in intake.builds.PACKAGES:
        with tempfile.TemporaryDirectory() as temp:
            count = resources(directory / ('fancyss_' + key + '.tar.gz'), Path(temp))
            output = subprocess.check_output(
                ['node', str(Path(__file__).with_suffix('.js')), temp, key.rsplit('_', 1)[1]],
                cwd=temp, text=True, timeout=90)
            result = json.loads(output, object_pairs_hook=intake.builds.unique)
            require(result == {'1': list(CASES), '2': list(CASES)}, 'incomplete replay ' + key)
            results[key] = dict(matchedModules=count, passedBySchema=result)
    return dict(candidate=candidate, mode='offline', publish=False, scopeIds=clauses,
                runtime_loaded='untested', hardware='untested', results=results)


if __name__ == '__main__':
    print(json.dumps(rehearse(Path(sys.argv[1])), indent=2, sort_keys=True))
