"""Inspect an internal build. No credentials, network or release operations."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import tarfile

PACKAGES = ('hnd_full','hnd_lite','hnd_v8_full','hnd_v8_lite')
ROOT = Path(__file__).resolve().parents[1]
REPO = 'astralmagic/Fancyss-Horizon'
REF = 'refs/heads/next/4.0'


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), 'duplicate field')
    return result


def file_digest(path, algorithm='sha256'):
    h = hashlib.new(algorithm)
    with path.open('rb') as f:
        for data in iter(lambda: f.read(256*1024), b''):
            h.update(data)
    return h.hexdigest()


def inspect_packages(directory, version, repository, ref, commit, run):
    require(re.fullmatch(r'4\.0\.0-(?:dev|alpha|beta|rc)\.[1-9]\d*', version), 'not an internal 4.0 version')
    require(re.fullmatch(r'[0-9a-f]{40}',commit) and len(set(commit))>1, 'missing source commit')
    require(re.fullmatch(r'[1-9][0-9]*',run), 'missing CI run')
    path = directory / 'version.json.js'
    require(path.is_file() and not path.is_symlink(), 'missing manifest')
    manifest = json.loads(path.read_text(),object_pairs_hook=unique)
    require(set(manifest)=={'name','version',*('md5_'+p for p in PACKAGES)}, 'wrong manifest fields')
    require(manifest['version']==version and manifest['name']=='fancyss', 'wrong version')
    packages = {}
    for p in PACKAGES:
        filename = 'fancyss_'+p+'.tar.gz'
        package = directory/filename
        require(package.is_file() and not package.is_symlink(), 'missing '+filename)
        require(file_digest(package,'md5') == manifest['md5_'+p], 'manifest mismatch '+filename)
        with tarfile.open(package,'r:gz') as archive:
            files = [m for m in archive if m.name=='shadowsocks/ss/version']
            require(len(files)==1 and files[0].isfile() and files[0].size<=64, 'invalid inner version')
            require(archive.extractfile(files[0]).read().decode().strip()==version, 'inner version mismatch')
            pages = [m for m in archive if m.name=='shadowsocks/webs/Module_shadowsocks.asp']
            require(len(pages)==1 and pages[0].isfile() and pages[0].size<5_000_000, 'invalid ASP')
            page = archive.extractfile(pages[0]).read().decode()
            for field,part in zip(('ARCH','TYPE'),p.rsplit('_',1)):
                require(re.findall(r'^var PKG_'+field+r'="([^"]+)"',page,re.M)==[part], 'wrong platform or edition')
        packages[p] = file_digest(package)
    require(len(set(packages.values()))==4, 'repeated package')
    return dict(repository=repository, ref=ref, commit=commit, version=version, run=run,
                manifestSha256=file_digest(path), packages=packages)


def rehearse(directory, expected, tag, checks, approval):
    """Only a checklist. All arguments supplied by the caller are untrusted for publication."""
    require(expected['repository']==REPO and expected['ref']==REF, 'wrong source')
    require(tag=='v'+expected['version'], 'wrong tag')
    observed = inspect_packages(directory, **{k:expected[k] for k in ('version','repository','ref','commit','run')})
    require(observed==expected, 'candidate bytes changed')
    for name in ('linux','anytls'):
        check = checks.get(name,{})
        require(check.get('conclusion')=='success' and check.get('commit')==observed['commit'] and
                check.get('ref')==REF and check.get('repository')==REPO and
                re.fullmatch(r'[1-9][0-9]*',str(check.get('run',''))), 'missing or stale '+name)
    require(checks['linux']['run']==observed['run'] and checks['anytls']['run']!=observed['run'], 'wrong runs')
    require(approval.get('issue')==93 and approval.get('verdict')=='READY' and
            approval.get('releaseReady') is True and approval.get('blockingReasons')==[] and
            approval.get('candidate')==observed and approval.get('checks')==checks and
            re.fullmatch(r'[a-f0-9]{64}',approval.get('evidenceDigest','')) and
            len(set(approval['evidenceDigest']))>1 and approval.get('reviewer','').strip(),
            'no matching #93 review')
    return dict(mode='dry-run', publish=False, candidate=observed, checks=checks, tag=tag)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('directory', type=Path)
    args = ap.parse_args()
    version = (ROOT/'fancyss/ss/version').read_text().strip()
    identity = inspect_packages(args.directory, version, os.environ['GITHUB_REPOSITORY'],
                                os.environ['GITHUB_REF'], os.environ['GITHUB_SHA'], os.environ['GITHUB_RUN_ID'])
    # Build-time data cannot assert the outcome of the current job or the independent workflow.
    report = dict(mode='inventory', publish=False, candidate=identity)
    print(json.dumps(report,sort_keys=True,indent=2))


if __name__=='__main__':
    main()
