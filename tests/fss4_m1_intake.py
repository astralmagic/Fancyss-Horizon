"""Offline M1 evidence preparation. Never connects to a router or grants access."""
import argparse
import json
import math
from pathlib import Path
import sys

import fss4_device_comparison as perf
import fss4_m0_index as index

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import fss4_candidate as builds

# Git tag v3.6.10, peeled to the source commit. These are package bytes, not performance data.
BASE = {
    'version': '3.6.10',
    'commit': '4bb0f0438b830e814964aba52c98d6b62d3bb252',
    'manifestSha256': 'e1baf3c9be660caf84c83997dd159c007999610d1eec8148e5ecd83c9b11a4d0',
    'packages': {
        'hnd_full': '5a83b3bf4340033fadc450967e6b7251a280d797f1e757d946b5151fe95d3273',
        'hnd_lite': 'eaf7c6b9296b259fb2aa882c109725d9095724201d98ebc8f1f08330971f4494',
        'hnd_v8_full': 'f96a87987c62054fa5d71b172b671a4528395444b4ff2f8e1b018861e79c25bc',
        'hnd_v8_lite': '79175bda7964001322abb6e630ee8bfb6192e4cb8699028dddb153568c18e482',
    },
}
PROOFS = ('deviceId', 'firmwareId', 'authorizationDigest', 'outOfBandDigest',
          'configurationBackupDigest', 'originalPathDigest', 'recoveryDrillDigest',
          'toleranceApprovalDigest')
WORKBENCHES = (84, 81, 82, 89, 92)


def read(path):
    return json.loads(path.read_text(encoding='utf-8'), object_pairs_hook=builds.unique)


def reference_check(directory, packages):
    manifest = directory / 'version.json.js'
    builds.require(not manifest.is_symlink() and builds.file_digest(manifest) == BASE['manifestSha256'],
                   'wrong 3.6.10 manifest')
    legacy = read(manifest)
    for name in packages:
        path = directory / ('fancyss_' + name + '.tar.gz')
        builds.require(path.is_file() and not path.is_symlink() and
                       builds.file_digest(path) == BASE['packages'][name] and
                       builds.file_digest(path, 'md5') == legacy['md5_' + name],
                       'wrong 3.6.10 package ' + name)


def inventory(directory):
    info = read(directory / 'm0-candidate.json')
    identity = info['candidate']
    actual = builds.inspect_packages(directory, **{k: identity[k] for k in
                                      ('version', 'repository', 'ref', 'commit', 'run')})
    builds.require(info == dict(mode='inventory', publish=False, candidate=actual), 'candidate mismatch')
    return actual


def template(candidate):
    clauses = [r for r in index.requirements() if r['issue'] in WORKBENCHES]
    builds.require(len(clauses) == 50, 'M1 scope drift')
    return dict(reference=BASE, candidate=candidate, clauses=clauses,
                devices={key: dict.fromkeys((*PROOFS, 'originalEnabled', 'approvedTolerancePercent'))
                         for key in builds.PACKAGES})


def samples(candidate):
    for row in perf.template():
        build = BASE if row['version'] == '3.6.10' else candidate
        yield dict(row, commit=build['commit'], packageDigest=build['packages'][row['package']])


def preflight(candidate, intake, package, commit, run):
    builds.require(candidate['repository'] == builds.REPO and candidate['ref'] == builds.REF and
                   candidate['commit'] == commit and candidate['run'] == run, 'wrong source, commit or run')
    expected = template(candidate)
    builds.require(set(intake) == set(expected) and all(intake[key] == expected[key]
                   for key in ('reference', 'candidate', 'clauses')), 'stale intake or changed scope')
    devices = intake['devices']
    builds.require(set(devices) == set(expected['devices']), 'wrong packages')
    device = devices[package]
    builds.require(set(device) == set(expected['devices'][package]), 'wrong device fields')
    for field in PROOFS:
        value = device[field]
        builds.require(isinstance(value, str) and len(value) == 64 and len(set(value)) > 1 and
                       all(c in '0123456789abcdef' for c in value), 'missing or invalid ' + field)
    builds.require(type(device['originalEnabled']) is bool, 'original service state missing')
    tolerance = device['approvedTolerancePercent']
    builds.require(type(tolerance) in (int, float) and 0 <= tolerance < math.inf, 'unconfirmed tolerance')
    return dict(package=package, status='review_required', hardware='untested', releaseBlocked=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path, help='unpacked four-package CI artifact')
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument('--prepare', action='store_true', help='emit blank templates in the build directory')
    action.add_argument('--review', choices=builds.PACKAGES)
    parser.add_argument('--reference', type=Path)
    parser.add_argument('--intake', type=Path)
    parser.add_argument('--commit')
    parser.add_argument('--run')
    args = parser.parse_args()
    if args.review and not all((args.reference, args.intake, args.commit, args.run)):
        parser.error('review needs --reference, --intake, --commit and --run')
    try:
        candidate = inventory(args.directory)
        if args.prepare:
            # Never overwrite an operator's notes.
            for name, data in [('m1-intake', template(candidate)), ('m1-comparison', list(samples(candidate)))]:
                with (args.directory / (name + '.json')).open('x', encoding='utf-8') as f:
                    json.dump(data, f, ensure_ascii=False, indent=2)
                    f.write('\n')
        else:
            reference_check(args.reference, [args.review])
            print(json.dumps(preflight(candidate, read(args.intake), args.review, args.commit, args.run)))
    except (OSError, KeyError, TypeError, ValueError) as e:
        parser.exit(1, 'M1 blocked: ' + (str(e) if type(e) is ValueError else type(e).__name__) + '\n')


if __name__ == '__main__':
    main()
