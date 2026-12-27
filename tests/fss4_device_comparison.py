"""Offline #93 evidence pairing. Never promotes the release gate."""
import argparse
import itertools
import json
import math
import re
import statistics
from pathlib import Path

MATRIX = Path(__file__).resolve().parents[1] / "doc/implementation/fss4-acceptance-matrix.json"
SPEC = json.loads(MATRIX.read_text(encoding="utf-8"))["performanceBenchmarks"]
METRICS = SPEC["metrics"]
VERSIONS = ("3.6.10", "candidate")
CELLS = [(row["package"], schema, row["nodeCount"])
         for row in SPEC["matrix"] for schema in ("schema1", "schema2")]
IDENTITY = ("deviceId", "firmwareId", "inputDigest")
BUILD = ("commit", "packageDigest")


def template():
    for cell, version, run in itertools.product(CELLS, VERSIONS, range(1, SPEC["minRuns"] + 1)):
        yield dict(package=cell[0], schema=cell[1], nodes=cell[2], version=version, run=run,
                   **dict.fromkeys(IDENTITY + BUILD + tuple(METRICS)))


def require(valid, row, field):
    if not valid:
        raise ValueError(f"Invalid or mixed evidence at row {row} ({field})")


def summarize(rows):
    fields = set(next(template()))
    records = {k: {v: {} for v in VERSIONS} for k in CELLS}
    hosts, builds, inputs, revisions = {}, {}, {}, {}
    for i, row in enumerate(rows, start=1):
        require(type(row) is dict and set(row) == fields, i, "fields")
        package, schema, nodes, version, run = (row[k] for k in ("package", "schema", "nodes", "version", "run"))
        cell = (package, schema, nodes)
        require(type(nodes) is int and cell in CELLS and version in VERSIONS, i, "cell")
        require(type(run) is int and run > 0 and run not in records[cell][version], i, "run")
        for name in IDENTITY + BUILD:
            length = 40 if name == "commit" else 64
            require(type(row[name]) is str and re.fullmatch("[a-f0-9]{%d}" % length, row[name]) and
                    len(set(row[name])) > 1, i, name)
        for name in METRICS:
            v = row[name]
            require(type(v) in (float, int) and 0 <= v <= 2**53 - 1 and math.isfinite(v), i, name)
        # HND and HND v8 may use different devices. The paired runs must share a host.
        for mapping, key, value in (
                (hosts, package, (row["deviceId"], row["firmwareId"])),
                (inputs, cell, row["inputDigest"]),
                (builds, (package, version), row["packageDigest"]),
                (revisions, version, row["commit"])):
            require(mapping.setdefault(key, value) == value, i, "fingerprint")
        records[cell][version][run] = row
    require(len(set(revisions.values())) == len(revisions), 0, "identical revisions")
    report = []
    for (package, schema, count), by_version in records.items():
        old, new = (by_version[v] for v in VERSIONS)
        runs = set(old).intersection(new)
        item = dict(package=package, schema=schema, nodes=count, pairedRuns=len(runs),
                    status="untested", metrics={})
        if old and new:
            require(builds[package, VERSIONS[0]] != builds[package, VERSIONS[1]], 0, "identical packages")
        if len(runs) >= SPEC["minRuns"] and set(old) == set(new):
            item["status"] = "awaiting_review"
            for metric in METRICS:
                baseline = [old[k][metric] for k in runs]
                sample = [new[k][metric] for k in runs]
                item["metrics"][metric] = dict(baseline3610Median=statistics.median(baseline),
                    baseline3610Max=max(baseline), median=statistics.median(sample), max=max(sample))
        report.append(item)
    return {"cells": report, "complete": sum(r["status"] == "awaiting_review" for r in report),
            "releaseBlocked": True, "hardwarePasses": 0}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rows", nargs="?", type=Path)
    parser.add_argument("--template", action="store_true")
    args = parser.parse_args()
    if args.template == bool(args.rows):
        parser.error("choose --template or a JSON file")
    if args.template:
        result = list(template())
    else:
        rows = json.loads(args.rows.read_text(encoding="utf-8"))
        require(type(rows) is list, 0, "list")
        result = summarize(rows)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
