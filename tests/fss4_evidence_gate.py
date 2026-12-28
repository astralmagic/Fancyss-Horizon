"""Release evidence checks. The approved document hash comes from outside the submission."""
import hashlib
import json
import re
from fss4_device_comparison import summarize, METRICS

PACKAGES = ('hnd_full', 'hnd_lite', 'hnd_v8_full', 'hnd_v8_lite')


def digest(doc):
    raw = json.dumps(doc, sort_keys=True, ensure_ascii=False, separators=(',', ':'), allow_nan=False)
    return hashlib.sha256(raw.encode()).hexdigest()


def hex_id(value, length=64):
    return (isinstance(value, str) and len(value) == length and len(set(value)) > 1
            and re.fullmatch('[a-f0-9]+', value) is not None)


def valid_identity(value):
    return type(value) is str and value.strip().lower() not in ('', 'tbd', 'unknown', 'pending', 'n/a')


def validate_binding(item, key, candidate):
    evidence = item.get(key)
    if (not isinstance(evidence, dict) or not isinstance(candidate, dict)
            or not isinstance(candidate.get("packages"), dict)):
        return False
    package = evidence.get('package')
    if not (package in PACKAGES and hex_id(candidate.get('commit'), 40) and
            evidence.get('commit') == candidate['commit'] and
            evidence.get('packageDigest') == candidate.get('packages', {}).get(package) and
            hex_id(evidence.get('packageDigest')) and hex_id(evidence.get('inputDigest')) and
            hex_id(evidence.get('evidenceSha256')) and
            evidence.get('schema') in ('schema1','schema2') and
            all(valid_identity(evidence.get(k)) for k in ('device','firmware','requestId','evidencePath'))):
        return False
    if key == 'runtimeEvidence':
        revision = evidence.get('loadedRevision')
        if type(revision) is not int or revision < 0:
            return False
    return (item.get('package', package) == package and
            item.get('schema', evidence['schema']) == evidence['schema'])


def check_performance(perf, candidate):
    """Recompute 32 paired cells. Legacy 16-row summaries alone confer no credit."""
    limit = perf.get('approvedTolerancePercent')
    if type(limit) not in (int, float) or not 0 <= limit < float('inf') or not valid_identity(perf.get('approvalId')):
        return False
    if perf.get('tolerance') != f'+{limit}%':
        return False
    rows = perf.get('samples')
    if not isinstance(rows, list) or not rows:
        return False
    try:
        summary = summarize(rows)
        if summary['complete'] != 32:
            return False
        reference = perf['referenceBuild']
        if reference['version'] != '3.6.10':
            return False
        for row in rows:
            build = candidate if row['version']=='candidate' else reference
            if row['commit'] != build['commit'] or row['packageDigest'] != build['packages'][row['package']]:
                return False
        # Rows in the old view are summaries only. Never accept them as substitutes for raw pairs.
        for cell in summary['cells']:
            if cell['pairedRuns'] < perf['minRuns']:
                return False
            for name in METRICS:
                m = cell['metrics'][name]
                for k,b in [('median','baseline3610Median'), ('max','baseline3610Max')]:
                    if m[k]*100 > m[b]*(100+limit):
                        return False
        return all(r['packageDigest'] == candidate['packages'][r['package']]
                   and r['tolerance'] == perf['tolerance'] for r in perf['matrix'])
    except (KeyError, TypeError, ValueError, OverflowError):
        return False


def release_errors(doc, reviewed_sha256):
    errors = []
    gate = doc['releaseGate']
    candidate = gate.get('candidate', {})
    if not isinstance(candidate, dict):
        return ['invalid candidate']
    packages = candidate.get('packages', {})
    if (not hex_id(candidate.get('commit'),40) or not isinstance(packages,dict) or
            set(packages) != set(PACKAGES) or not all(map(hex_id, packages.values())) or
            len(set(packages.values())) != 4):
        return ['candidate identity or four distinct package digests missing']
    # Never treat a flag or a checksum embedded in the document as independent approval.
    try:
        matched = hex_id(reviewed_sha256) and reviewed_sha256 == digest(doc)
    except (ValueError, TypeError):
        matched = False
    if not matched:
        errors.append('missing or stale independent review of the exact evidence document')
    if not check_performance(doc['performanceBenchmarks'], candidate):
        errors.append('missing or invalid paired measurements or tolerance approval')
    return errors
