#!/usr/bin/env python3
"""Automated 4.0 acceptance baseline auditor & regression suite (#93 PR1).

Audits without mutating tracked files or packages/:
  1. Fixed dataset determinism, deduplication (32 combos), 0/1/50/500 scale tiers, shunt ceiling, R12, and 10 Phase 0 method envelopes.
  2. Live POSIX shell execution of all 28 applicable lifecycle KVs + R12 via ss_fss4_snapshot.sh,
     and shunt_ceiling valid 8-hop vs invalid 9-hop (CHAIN_DEPTH) & cycle (CHAIN_CYCLE) via ss_fss4_refs.sh.
  3. Live 4-package field, protocol, real build.sh gen_folder Lite pruning, and 40-preset shunt manifest coverage.
  4. Machine-validated layered acceptance matrix structure, 7-field row/case completeness, on-disk test references,
     and full anti-inflation gate across all 29 #93 predecessors (P0 + P1), 80 cases, scenarios, decisions, and perf matrix.
  5. Zero-secret (strict RFC 5737 + base64 + proxy URI + :: IPv6), sanitize_record redaction, and LF line-ending hygiene.
  6. CI registration inside fss4-tests (maintenance shard) with total PR concurrent jobs <= 20.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import fss4_evidence_gate as gate_checks
from fss4_device_comparison import template
import fss4_baseline_fixtures as F  # noqa: E402

MATRIX_JSON = ROOT / "doc/implementation/fss4-acceptance-matrix.json"
MATRIX_MD = ROOT / "doc/implementation/fss4-acceptance-matrix.md"
SHUNT_MANIFEST_JS = ROOT / "fancyss/res/shunt_manifest.json.js"
RULES_NG2_ROOT = ROOT / "fancyss/ss/rules_ng2"
BUILD_SH = ROOT / "build.sh"
WORKFLOW_YML = ROOT / ".github/workflows/build-release.yml"
PACKAGES_VERSION_JSON = ROOT / "packages/version.json.js"

VALID_STATUSES = frozenset({"pass", "fail", "untested", "not_applicable"})
VALID_LAYERS = ("source", "packaged", "runtime_loaded", "hardware")
EXPECTED_30_ISSUES = frozenset(list(range(81, 94)) + list(range(96, 110)) + [124, 125, 126])
EXPECTED_80_CASES = [
    f"S{issue}-{idx:02d}"
    for issue in (106, 107, 108, 109)
    for idx in range(1, 21)
]
RUNTIME_REQUIRED_FIELDS = ("commit", "device", "firmware", "loadedRevision", "evidencePath")
HARDWARE_REQUIRED_FIELDS = ("commit", "packageDigest", "device", "firmware", "evidencePath")
PSL_REQUIRED_FIELDS = ("firmware", "packageDigest", "resourceDigest", "operation", "expected", "observed", "evidence")
CASE80_REQUIRED_FIELDS = ("applicablePackages", "applicableSchemas", "input", "expected", "observed", "diff", "evidence")
CASE80_VERIFICATION_COLUMNS = ("schemaValidation", "adapterUnit", "packagedRegression", "hardware")
FAULT_KEYS = frozenset({"code", "path", "retry", "writes", "requestId", "expected", "observed"})


def load_json_unique(path: Path) -> Any:
    """Parse JSON rejecting any duplicate object keys."""

    def unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key in {path}: {k}")
            out[k] = v
        return out

    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_pairs)


def parse_shunt_manifest_js(path: Path) -> list[dict[str, Any]]:
    raw = path.read_text(encoding="utf-8")
    m = re.search(r"var\s+SHUNT_PRESET_MANIFEST\s*=\s*(\[.*\]);", raw, re.S)
    if not m:
        raise AssertionError(f"SHUNT_PRESET_MANIFEST array not found in {path}")
    return json.loads(m.group(1))


def _layer_ready_for_release(ly: dict[str, Any], *, allow_packaged_na: bool = False) -> bool:
    pkg_ok = ly.get("packaged") == "pass" or (allow_packaged_na and ly.get("packaged") == "not_applicable")
    return (
        ly.get("source") == "pass"
        and pkg_ok
        and ly.get("runtime_loaded") == "pass"
        and ly.get("hardware") == "pass"
    )


def validate_acceptance_matrix(doc: dict[str, Any], *, repo_root: Path | None = None, reviewed_sha256: str | None = None) -> list[str]:
    """Validate layered acceptance matrix schema, references, and full anti-inflation invariants.

    Returns a list of error strings (empty list means valid).
    """
    errors: list[str] = []

    if doc.get("schemaVersion") != 1:
        errors.append(f"unexpected schemaVersion: {doc.get('schemaVersion')!r}")
    if doc.get("statusEnum") != ["pass", "fail", "untested", "not_applicable"]:
        errors.append(f"invalid statusEnum: {doc.get('statusEnum')!r}")
    if doc.get("evidenceLayers") != list(VALID_LAYERS):
        errors.append(f"invalid evidenceLayers: {doc.get('evidenceLayers')!r}")

    def check_evidence_block(item_label: str, field_name: str, req_fields: tuple[str, ...], item: dict[str, Any]) -> None:
        ev = item.get(field_name)
        if not isinstance(ev, dict):
            errors.append(f"{item_label}: missing {field_name} object")
            return
        for req in req_fields:
            v = str(ev.get(req, "") if ev.get(req) is not None else "").strip()
            if not v or v.upper() == "TBD":
                errors.append(f"{item_label}: requires non-empty non-TBD {field_name}.{req}")

    def check_layers(item_label: str, item: dict[str, Any]) -> None:
        ly = item.get("layers")
        if not isinstance(ly, dict):
            errors.append(f"{item_label}: missing layers object")
            return
        if set(ly.keys()) != set(VALID_LAYERS):
            errors.append(f"{item_label}: layer keys mismatch {sorted(ly.keys())}")
            return
        for lname in VALID_LAYERS:
            val = ly[lname]
            if val == "skipped" or val not in VALID_STATUSES:
                errors.append(f"{item_label}.{lname}: illegal status {val!r}")
        for layer, key in (("runtime_loaded", "runtimeEvidence"), ("hardware", "hardwareEvidence")):
            if ly.get(layer) == "pass":
                candidate = doc.get("releaseGate", {}).get("candidate", {})
                if not gate_checks.validate_binding(item, key, candidate):
                    errors.append(f"{item_label}: missing or stale {key}")
        if ly.get("runtime_loaded") == "pass":
            check_evidence_block(item_label, "runtimeEvidence", RUNTIME_REQUIRED_FIELDS, item)
        if ly.get("hardware") == "pass":
            check_evidence_block(item_label, "hardwareEvidence", HARDWARE_REQUIRED_FIELDS, item)

    # 1. Sub-issues (exact 30)
    sub_issues = doc.get("subIssues")
    if not isinstance(sub_issues, list):
        errors.append("subIssues must be a list")
        sub_issues = []
    seen_issues: set[int] = set()
    by_issue: dict[int, dict[str, Any]] = {}
    for it in sub_issues:
        num = it.get("issue")
        if not isinstance(num, int):
            errors.append(f"non-integer issue id: {num!r}")
            continue
        if num in seen_issues:
            errors.append(f"duplicate subIssue: #{num}")
        seen_issues.add(num)
        by_issue[num] = it
        if it.get("priority") not in ("P0", "P1"):
            errors.append(f"#{num}: invalid priority {it.get('priority')!r}")
        if it.get("phase") not in (0, 1, 2, 3, 4):
            errors.append(f"#{num}: invalid phase {it.get('phase')!r}")
        check_layers(f"subIssue#{num}", it)
        if it.get("layers", {}).get("packaged") == "not_applicable" and num not in (107,109):
            errors.append(f"#{num}: applicable package cannot be skipped")
        if it.get("layers", {}).get("source") == "pass" and not it.get("evidenceTests") and num != 93:
            errors.append(f"#{num}: no source evidence")
        if repo_root is not None:
            for tpath in it.get("evidenceTests", []):
                if not isinstance(tpath, str) or not tpath.startswith("tests/"):
                    errors.append(f"#{num}: invalid evidenceTest path {tpath!r}")
                elif not (repo_root / tpath).is_file():
                    errors.append(f"#{num}: missing evidenceTest on disk: {tpath}")

    if seen_issues != EXPECTED_30_ISSUES:
        errors.append(f"subIssues set mismatch: missing={sorted(EXPECTED_30_ISSUES - seen_issues)} extra={sorted(seen_issues - EXPECTED_30_ISSUES)}")

    for num, it in by_issue.items():
        for pred in it.get("predecessors", []):
            if pred not in by_issue:
                errors.append(f"#{num}: unknown predecessor #{pred}")
            if pred == num:
                errors.append(f"#{num}: self predecessor")
    if 93 in by_issue:
        preds_93 = set(by_issue[93].get("predecessors", []))
        expected_preds_93 = EXPECTED_30_ISSUES - {93}
        if preds_93 != expected_preds_93:
            errors.append(f"#93 predecessors mismatch: missing={sorted(expected_preds_93 - preds_93)} extra={sorted(preds_93 - expected_preds_93)}")

    # 2. Phase 0 80 cases (all 7 spec fields + 4 verification columns + layers)
    cases80 = doc.get("phase0Cases")
    if not isinstance(cases80, list):
        errors.append("phase0Cases must be a list")
        cases80 = []
    case_ids = [c.get("id") for c in cases80]
    if case_ids != EXPECTED_80_CASES:
        errors.append(f"phase0Cases IDs mismatch: count={len(case_ids)} expected=80")
    for c in cases80:
        cid = c.get("id", "?")
        check_layers(f"case:{cid}", c)
        if (c.get("layers", {}).get("packaged") == "not_applicable" and
                not (cid.startswith(("S107-", "S109-")) or cid in ("S108-05","S108-06","S108-07","S108-08","S108-20"))):
            errors.append(f"{cid}: applicable package cannot be skipped")
        for req in CASE80_REQUIRED_FIELDS:
            if req not in c:
                errors.append(f"case:{cid}: missing required field {req}")
        vc = c.get("verificationColumns")
        if not isinstance(vc, dict) or set(vc.keys()) != set(CASE80_VERIFICATION_COLUMNS):
            errors.append(f"case:{cid}: invalid verificationColumns")
        else:
            for col in CASE80_VERIFICATION_COLUMNS:
                if vc[col] not in VALID_STATUSES:
                    errors.append(f"case:{cid}.verificationColumns.{col}: illegal status {vc[col]!r}")
        tests_list = c.get("evidenceTests", [])
        if not tests_list:
            errors.append(f"case:{cid}: empty evidenceTests")
        if repo_root is not None:
            for tpath in tests_list:
                if not isinstance(tpath, str) or not tpath.startswith("tests/"):
                    errors.append(f"case:{cid}: invalid evidenceTest {tpath!r}")
                elif not (repo_root / tpath).is_file():
                    errors.append(f"case:{cid}: missing evidenceTest on disk: {tpath}")

    # 2b. 10 Phase 0 method envelopes index
    envelopes_idx = doc.get("phase0MethodEnvelopes", [])
    if [e.get("method") for e in envelopes_idx] != list(F.PHASE0_METHODS):
        errors.append(f"phase0MethodEnvelopes methods mismatch: {[e.get('method') for e in envelopes_idx]}")
    for e in envelopes_idx:
        if e.get("variants") != ["request", "response", "error", "rejection"]:
            errors.append(f"envelope:{e.get('method')}: missing 4 variants")

    # 3. 9 Canvas scenarios, 7 Decisions A-G, 10 Epic cross-page checks
    scenarios = doc.get("canvasScenarios", [])
    if [s.get("number") for s in scenarios] != [f"{i:02d}" for i in range(1, 10)]:
        errors.append(f"canvasScenarios numbers mismatch: {[s.get('number') for s in scenarios]}")
    for s in scenarios:
        check_layers(f"scenario:{s.get('id')}", s)

    decisions = doc.get("decisions", [])
    if [d.get("id") for d in decisions] != list("ABCDEFG"):
        errors.append(f"decisions IDs mismatch: {[d.get('id') for d in decisions]}")
    for d in decisions:
        check_layers(f"decision:{d.get('id')}", d)

    xp = doc.get("epicCrossPageChecks", [])
    if [x.get("id") for x in xp] != [f"XP-{i:02d}" for i in range(1, 11)]:
        errors.append(f"epicCrossPageChecks IDs mismatch: {[x.get('id') for x in xp]}")
    for x in xp:
        check_layers(f"crossPage:{x.get('id')}", x)

    # 4. 32 Package x Schema x Lifecycle matrix (with all 7 #93 template fields)
    psl = doc.get("packageSchemaLifecycleMatrix", [])
    if len(psl) != 32:
        errors.append(f"packageSchemaLifecycleMatrix expected 32 entries, got {len(psl)}")
    lifecycle = {row["id"]: row for row in F.build_package_schema_lifecycle_matrix()}
    psl_ids = set(lifecycle)
    if {row.get("id") for row in psl} != psl_ids:
        errors.append("packageSchemaLifecycleMatrix must cover each lifecycle exactly once")
    for entry in psl:
        source = lifecycle.get(entry.get("id"), {})
        if any(entry.get(k) != source.get(k) for k in ("applicable", "schema", "package", "datasetDigest")):
            errors.append("lifecycle identity or applicability changed")
        check_layers(f"psl:{entry.get('id')}", entry)
        for req in PSL_REQUIRED_FIELDS:
            if req not in entry:
                errors.append(f"psl:{entry.get('id')}: missing required field {req}")
        if not entry.get("applicable") and not str(entry.get("notApplicableReason", "")).strip():
            errors.append(f"psl:{entry.get('id')}: not_applicable entry missing non-empty notApplicableReason")

    # 5. Per-preset 40-entry coverage table
    fpc = doc.get("fieldAndPresetCoverage", {})
    preset_cov = fpc.get("shuntPresetCoverage", [])
    if len(preset_cov) != 40:
        errors.append(f"fieldAndPresetCoverage.shuntPresetCoverage expected 40 entries, got {len(preset_cov)}")
    if {pc.get("id") for pc in preset_cov} != {row["id"] for row in parse_shunt_manifest_js(SHUNT_MANIFEST_JS)}:
        errors.append("shuntPresetCoverage IDs must match the installed manifest")
    for pc in preset_cov:
        for k in ("located", "operable", "commit", "recovery"):
            if pc.get(k) not in VALID_STATUSES:
                errors.append(f"presetCoverage:{pc.get('id')}.{k}: illegal status {pc.get(k)!r}")

    # 6. Performance benchmarks
    perf = doc.get("performanceBenchmarks", {})
    if perf.get("status") not in VALID_STATUSES:
        errors.append(f"performanceBenchmarks.status illegal: {perf.get('status')!r}")
    if perf.get("minRuns", 0) < 5:
        errors.append(f"performanceBenchmarks.minRuns must be >= 5, got {perf.get('minRuns')!r}")
    if perf.get("metrics") != ["firstPaintMs", "peakMemoryKb", "applyInterruptionMs", "dnsLatencyMs"]:
        errors.append(f"performanceBenchmarks.metrics mismatch: {perf.get('metrics')!r}")
    if perf.get("scaleTiers") != [0, 1, 50, 500]:
        errors.append(f"performanceBenchmarks.scaleTiers mismatch: {perf.get('scaleTiers')!r}")
    if len(perf.get("matrix", [])) != 16:
        errors.append(f"performanceBenchmarks.matrix expected 16 (4 pkg x 4 scale), got {len(perf.get('matrix', []))}")
    expected_tiers = {(pkg, n) for pkg in ("hnd_full", "hnd_lite", "hnd_v8_full", "hnd_v8_lite") for n in (0, 1, 50, 500)}
    if {(row.get("package"), row.get("nodeCount")) for row in perf.get("matrix", [])} != expected_tiers:
        errors.append("performanceBenchmarks.matrix duplicate or missing package/scale pair")
    for row in perf.get("matrix", []):
        if row.get("status") not in VALID_STATUSES:
            errors.append(f"perf:{row.get('id')}: illegal status {row.get('status')!r}")

    # 7. Hardened anti-inflation release gate check (all 29 predecessors P0+P1, all layers, cases, scenarios, decisions, cross-page, lifecycle, perf)
    gate = doc.get("releaseGate", {})
    summary = gate.get("summaryCountsByLayer", {})
    for lname in VALID_LAYERS:
        expected_counts = {s: 0 for s in VALID_STATUSES}
        for it in sub_issues:
            st = (it.get("layers") or {}).get(lname)
            if st in expected_counts:
                expected_counts[st] += 1
        if summary.get(lname) != expected_counts:
            errors.append(f"releaseGate.summaryCountsByLayer.{lname} mismatch: {summary.get(lname)} != {expected_counts}")

    if type(gate.get("releaseReady")) is not bool or gate.get("verdict") != ("READY" if gate.get("releaseReady") else "BLOCKED"):
        errors.append("inconsistent release decision")
    if gate.get("releaseReady") is True:
        errors.extend(gate_checks.release_errors(doc, reviewed_sha256))
        blockers: list[str] = []
        if gate.get("blockingReasons") or gate.get("verdict") == "BLOCKED":
            blockers.append("releaseGate")
        for pc in preset_cov:
            if any(pc.get(k) != "pass" for k in ("located", "operable", "commit", "recovery")):
                blockers.append(f"preset:{pc.get('id')}")
        for it in sub_issues:
            ly = it.get("layers") or {}
            if not _layer_ready_for_release(ly, allow_packaged_na=True):
                blockers.append(f"subIssue#{it.get('issue')}({it.get('priority')})")
        for c in cases80:
            if not _layer_ready_for_release(c.get("layers") or {}, allow_packaged_na=True):
                blockers.append(f"case:{c.get('id')}")
            columns = c.get("verificationColumns") or {}
            for col in CASE80_VERIFICATION_COLUMNS:
                if col == "packagedRegression" and c.get("layers", {}).get("packaged") == "not_applicable":
                    if columns.get(col) == "not_applicable":
                        continue
                if columns.get(col) != "pass":
                    blockers.append(f"case:{c.get('id')}.{col}")
        for s in scenarios:
            if not _layer_ready_for_release(s.get("layers") or {}, allow_packaged_na=False):
                blockers.append(f"scenario:{s.get('id')}")
        for d in decisions:
            if not _layer_ready_for_release(d.get("layers") or {}, allow_packaged_na=False):
                blockers.append(f"decision:{d.get('id')}")
        for x in xp:
            if not _layer_ready_for_release(x.get("layers") or {}, allow_packaged_na=False):
                blockers.append(f"crossPage:{x.get('id')}")
        for entry in psl:
            if entry.get("applicable") and not _layer_ready_for_release(entry.get("layers") or {}, allow_packaged_na=False):
                blockers.append(f"psl:{entry.get('id')}")
        def confirmed(value: Any) -> bool:
            return isinstance(value, str) and value.strip().upper() not in ("", "TBD")

        if perf.get("status") != "pass" or not all(confirmed(perf.get(k)) for k in ("device", "firmware", "tolerance")):
            blockers.append("performanceBenchmarks")
        for row in perf.get("matrix", []):
            runs, minimum = row.get("runsRecorded"), row.get("minRuns")
            if (row.get("status") != "pass" or type(runs) is not int or type(minimum) is not int
                    or runs < minimum or minimum < perf.get("minRuns", 5)
                    or not all(confirmed(row.get(k)) for k in ("device", "firmware", "tolerance", "packageDigest"))):
                blockers.append(f"performance:{row.get('id')}")
            for name in perf.get("metrics", []):
                metric = (row.get("metrics") or {}).get(name) or {}
                for mid, high in (("median", "max"), ("baseline3610Median", "baseline3610Max")):
                    values = metric.get(mid), metric.get(high)
                    if (not all(type(v) in (int, float) and math.isfinite(v) and v >= 0 for v in values)
                            or values[0] > values[1]):
                        blockers.append(f"performance:{row.get('id')}.{name}")
        if blockers:
            errors.append(f"anti-inflation violation: releaseReady=true with incomplete gates: {blockers[:10]}")

    return errors


# Uses tests/fss4_nav.js::stagePackages() to run REAL build.sh gen_folder Lite pruning across all 4 packages!
NODE_ASP_LIVE_AUDIT_SCRIPT = r"""
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = process.argv[1];
const H = require(path.join(root, 'tests', 'fss4_dom_harness.js'));
const Nav = require(path.join(root, 'fancyss', 'res', 'fss4-nav.js'));
const NavTest = require(path.join(root, 'tests', 'fss4_nav.js'));

function auditStagedPackage(stageDir, arch, edition) {
    const aspSrc = fs.readFileSync(path.join(stageDir, 'webs', 'Module_shadowsocks.asp'), 'utf8');
    const menuSrc = fs.readFileSync(path.join(stageDir, 'res', 'ss-menu.js'), 'utf8');
    const dnsSrc = fs.readFileSync(path.join(stageDir, 'res', 'dns_servers.json.js'), 'utf8');
    const shuntSrc = fs.readFileSync(path.join(stageDir, 'res', 'shunt_manifest.json.js'), 'utf8');

    const { win, doc, scheduler } = H.createMiniWindow({ hash: '#home' });
    win.window = win; win.document = doc; win.self = win; win.top = win;
    win.PKG_TYPE = edition; win.PKG_ARCH = arch; win.PKG_NAME = 'fancyss'; win.PKG_EXTA = '';
    const $ = H.createJQueryLite(win, doc);
    win.$ = win.jQuery = $;
    win.E = id => (typeof id === 'string' ? doc.getElementById(id) : id);
    win.showhide = (id, show) => { const el = doc.getElementById(id); if (el) el.style.display = show ? '' : 'none'; };
    win.Base64 = { encode: s => Buffer.from(String(s)).toString('base64'), decode: s => Buffer.from(String(s), 'base64').toString('utf8') };
    win.nvram = {}; win.layer = { open() { return 1; }, close() {}, msg() {}, closeAll() {} }; win.show_menu = () => {};
    win.pkg_name = 'fancyss_' + arch + '_' + edition; win.MODEL = 'TEST';
    win.render_allow_insecure_notice = () => '<b>warn</b>'; win.isArray = Array.isArray;
    win.gfwl = 5728; win.cdnn = 1234; win.chnl = 5728; win.chnn = 1000;
    win.db_ss = { ss_basic_enable: '1', ss_basic_mode: '7', ss_basic_version_local: '3.6.10', ssconf_basic_node: '1', ss_basic_dns_plan: '1' };
    win.db_fss = { fss_data_schema: '2' };
    win.confs = { 1: { name: 'Node-1', type: '4' } };
    win.ss_nodes = ['1']; win.node_nu = 1; win.node_max = 1;
    win.shuntRulesState = []; win.shuntCustomPresetsState = []; win.subscribeProfilesState = [];
    win.textFilePollStates = {}; win.current_log_view = 'plugin';
    const ctx = vm.createContext(win);
    for (const src of [menuSrc, dnsSrc, shuntSrc]) vm.runInContext(src, ctx);
    const scope = new Proxy({}, {
        has(t, k) { return k === Symbol.unscopables || (typeof k === 'string' && (k in t || k.startsWith('option_') || k.startsWith('ph') || k === 'validator')); },
        get(t, k) {
            if (k === Symbol.unscopables) return undefined;
            if (k in t) return t[k];
            if (typeof k === 'string') {
                if (k.startsWith('option_')) return [['0', '关闭'], ['1', '开启'], ['7', 'xray分流模式']];
                if (k.startsWith('ph')) return 'example';
                if (k === 'validator') return new Proxy({}, { get: () => () => true });
            }
            return undefined;
        }
    });
    ctx.__scope = scope;
    const bodyStart = aspSrc.lastIndexOf('<table class="content"', aspSrc.indexOf('<table width="760px"'));
    const frag = H.parseHTMLFragment(doc, aspSrc.slice(bodyStart));
    for (const c of frag._childNodes.slice()) doc.body.appendChild(c);
    for (const sc of doc.body.getElementsByTagName('script')) {
        const code = sc.textContent.replace(/<%[^%]*%>/g, 'test');
        if (code.trim()) vm.runInContext('with(__scope){\n' + code + '\n}', ctx);
    }
    for (const sc of doc.getElementsByTagName('script').slice()) sc.remove ? sc.remove() : sc.parentNode.removeChild(sc);

    const allControls = [];
    const nonButtons = [];
    let buttons = 0;
    for (const tag of ['input', 'select', 'textarea']) {
        for (const el of doc.getElementsByTagName(tag)) {
            if (!el.id) continue;
            allControls.push(el.id);
            const t = (el.getAttribute('type') || '').toLowerCase();
            if (tag === 'input' && (t === 'button' || t === 'submit')) buttons++;
            else nonButtons.push(el.id);
        }
    }
    const basicSet = new Set(nonButtons.filter(id => id.startsWith('ss_basic_')).map(id => id.slice('ss_basic_'.length)));
    const tableSet = new Set(nonButtons.filter(id => id.startsWith('ss_node_table_')).map(id => id.slice('ss_node_table_'.length)));
    const dupPairs = [...basicSet].filter(s => tableSet.has(s)).sort();

    win.verifyFields = () => {}; win.update_visibility = () => {}; win.refresh_shunt_ui = () => {};
    win.stop_front_status_runtime = () => {}; win.stop_shunt_stats_runtime = () => {}; win.stop_node_latency_live_runtime = () => {};
    win.stop_shunt_uptime_tick = () => {}; win.close_optional_socket = () => {}; win.htmlEscape = s => String(s || '');
    // Route table mapping integrity plus real rendered workspace DOM checks across all 13 canonical pages.
    const canonicalHashes = new Set(Nav.PAGES.map(p => p.hash));
    const stranded = [];
    const locations = {};
    for (const key of Object.keys(Nav.LEGACY_ROUTE_MAP || {})) {
        const r = Nav.resolveRoute('#' + key);
        const ok = !r.unknown && canonicalHashes.has(r.canonicalHash.slice(1));
        if (!ok) stranded.push(key);
    }
    for (const p of Nav.PAGES) {
        const r = Nav.resolveRoute('#' + p.hash);
        if (r.unknown || r.canonicalHash !== '#' + p.hash) stranded.push(p.hash);
    }
    const overlayIds = new Set([
        'add_fancyss_node', 'latency_test_settings', 'ss_switch_table', 'fss4-apply-dock',
        'detail_status', 'ssf_status_div', 'ssc_status_div', 'dns_status_div', 'qrcode_show'
    ]);
    for (const id of nonButtons) {
        if (id.startsWith('show_btn')) continue;
        let cur = doc.getElementById(id), loc = '';
        while (cur) {
            const cid = cur.id || (cur.getAttribute && cur.getAttribute('id'));
            if (cur.getAttribute && cur.getAttribute('data-fss4-page')) { loc = cur.getAttribute('data-fss4-page'); break; }
            if (cid && overlayIds.has(cid)) { loc = cid; break; }
            cur = cur.parentNode;
        }
        if (!loc) {
            const hits = typeof Nav.searchHelp === 'function' ? Nav.searchHelp(id, { edition }) : [];
            const exact = hits.find(h => h.fieldId === id);
            loc = exact && exact.href ? exact.href : ('#asp-form:' + id);
        }
        locations[id] = loc;
    }

    // Load the staged UX shell and plugins into this package window without booting snapshot reload.
    win.Fss4Nav = Nav;
    win.requestAnimationFrame = fn => fn();
    win.sessionStorage = { getItem() { return null; }, setItem() {}, removeItem() {} };
    doc.contains = n => doc.body.contains(n);
    doc.createElementNS = (_, name) => doc.createElement(name);
    win.XMLHttpRequest = class {
        constructor() { this.headers = {}; this.readyState = 0; }
        open(method, url) { this.method = method; this.url = url; }
        setRequestHeader(k, v) { this.headers[k] = v; }
        send() { this.readyState = 4; this.status = 200; this.responseText = JSON.stringify({ result: [{}] }); if (this.onload) this.onload(); }
        abort() {}
    };
    win.$.ajax = function (req) {
        if (req && typeof req.success === 'function') req.success({ result: [{}] });
        return { done() { return this; }, fail() { return this; }, always() { return this; } };
    };
    const services = {
        Health: 'health', Network: 'network', Logs: 'logs', Failover: 'failover', Wblist: 'wblist',
        Acl: 'acl', AclEditor: 'acl-editor', DnsConfig: 'dns-config', ShuntRules: 'shunt-rules', Dualstack: 'dualstack',
        Routes: 'routes', Nodes: 'nodes', NodeEditor: 'node-editor', Latency: 'latency', Imports: 'imports',
        Subscribe: 'subscribe', BackupUi: 'backup-ui', CronCore: 'cron-core', Maintenance: 'maintenance', Overview: 'overview'
    };
    for (const [globalName, modName] of Object.entries(services)) {
        win['Fss4' + globalName] = require(path.join(stageDir, 'res', 'fss4-' + modName + '.js'));
    }
    vm.runInContext(fs.readFileSync(path.join(stageDir, 'res', 'fss4-ux.js'), 'utf8'), ctx, { filename: 'fss4-ux.js' });
    for (const key of ['fields', 'tasks', 'tools', 'maintenance', 'diagnostics', 'paths', 'network', 'nodes']) {
        const file = 'fss4-ux-' + key + '.js';
        vm.runInContext(fs.readFileSync(path.join(stageDir, 'res', file), 'utf8'), ctx, { filename: file });
    }
    if (!win.Fss4UX || typeof win.Fss4UX.create !== 'function') throw new Error('staged fss4-ux.js did not define window.Fss4UX');

    const uxRoot = doc.createElement('div');
    uxRoot.id = 'fss4-workspace';
    uxRoot.className = 'ux4 ux-panel';
    doc.body.appendChild(uxRoot);
    const u = win.Fss4UX.create(win, uxRoot);
    const dupActiveIds = [];
    for (const p of Nav.PAGES) {
        win.location.hash = '#' + p.hash;
        if (u.route() !== p.hash) {
            u.go(p.hash);
            if (u.route() !== p.hash) { stranded.push('route:' + p.hash); continue; }
        }
        const seenIds = new Set(), pageDups = new Set();
        for (const el of [uxRoot].concat(uxRoot.getElementsByTagName('*'))) {
            const id = el.getAttribute('id');
            if (!id) continue;
            if (seenIds.has(id)) pageDups.add(id);
            seenIds.add(id);
        }
        for (const id of [...pageDups].sort()) dupActiveIds.push(p.id + ':' + id);
        const bodyEl = uxRoot.querySelector('.ux-body');
        if (!bodyEl || bodyEl.getAttribute('data-page') !== p.hash) stranded.push('unrendered-page:' + p.hash);
        for (const btn of uxRoot.getElementsByTagName('button')) {
            const name = String(btn.textContent || '').trim() || String(btn.getAttribute('aria-label') || '').trim();
            if (!name) { stranded.push('unnamed-button:' + p.hash); break; }
        }
    }
    u.closeAllModals();
    return {
        arch,
        edition,
        allControls,
        locations,
        nonButtons,
        totalControls: allControls.length,
        nonButtonControls: nonButtons.length,
        buttonControls: buttons,
        basicTablePairs: dupPairs.length,
        stranded,
        dupActiveIds
    };
}

const staged = NavTest.stagePackages();
try {
    const perPkg = {};
    for (const [arch, edition] of [['hnd', 'full'], ['hnd', 'lite'], ['hnd_v8', 'full'], ['hnd_v8', 'lite']]) {
        const key = arch + '_' + edition;
        perPkg[key] = auditStagedPackage(staged.dirs[key], arch, edition);
    }
    const fullSet = new Set(perPkg.hnd_full.allControls);
    const liteSet = new Set(perPkg.hnd_lite.allControls);
    const onlyFull = [...fullSet].filter(x => !liteSet.has(x)).sort();
    const onlyLite = [...liteSet].filter(x => !fullSet.has(x)).sort();
    const liteRestrictedCheck = {};
    for (const fid of onlyFull) {
        const hits = Nav.searchHelp(fid, { edition: 'lite' });
        const exact = hits.find(r => r.fieldId === fid);
        liteRestrictedCheck[fid] = exact ? { availability: exact.availability, focusId: exact.focusId, href: exact.href } : null;
    }
    const editor = process.argv[2] === 'inventory'
        ? require(path.join(root, 'fancyss', 'res', 'fss4-node-editor.js')) : null;
    const pkgSummary = {};
    for (const [k, v] of Object.entries(perPkg)) {
        pkgSummary[k] = {
            ...(editor ? {locations: v.locations, fields: v.nonButtons,
                synonyms: editor.getSynonymFieldMap(v.edition).map(f => [f.basicId, f.tableId])} : {}),
            totalControls: v.totalControls,
            hasNodeHotSwitch: v.nonButtons.includes("ss_basic_xray_node_hot_switch"),
            nonButtonControls: v.nonButtonControls,
            buttonControls: v.buttonControls,
            basicTablePairs: v.basicTablePairs,
            stranded: v.stranded,
            dupActiveIds: v.dupActiveIds,
            hasAllNonPersistedDelta: [
                'continue_add_box', 'log_content1', 'log_content_c', 'log_content_dns',
                'log_content_f', 'proc_status', 'ss_file'
            ].every(id => v.nonButtons.includes(id))
        };
    }
    process.stdout.write(JSON.stringify({
        perPkg: pkgSummary,
        onlyFull,
        onlyLite,
        liteRestrictedCheck,
        nav: {
            groups: Nav.GROUPS.length,
            pages: Nav.PAGES.length,
            legacyTabs: Nav.LEGACY_TABS.length,
            protocols: Object.keys(Nav.PROTOCOLS).sort(),
            liteProtocols: Object.keys(Nav.PROTOCOLS).filter(k => !Nav.PROTOCOLS[k].fullOnly).sort(),
            fullOnlyProtocols: Object.keys(Nav.PROTOCOLS).filter(k => Nav.PROTOCOLS[k].fullOnly).sort()
        },
        legacyFieldRoutes: Object.fromEntries(
            ['ss_basic_xray_network_security', 'ss_basic_port'].map(fid => {
                const r = Nav.resolveRoute('#config?field=' + fid);
                return [fid, { unknown: r.unknown, canonicalHash: r.canonicalHash, field: (r.params && r.params.field) || null }];
            })
        )
    }));
} finally {
    if (staged.tmp) fs.rmSync(staged.tmp, { recursive: true, force: true });
}
"""


class Fss4AcceptanceBaselineTests(unittest.TestCase):
    def test_01_matrix_32_combinations_dedup_and_determinism(self) -> None:
        m1 = F.build_package_schema_lifecycle_matrix()
        m2 = F.build_package_schema_lifecycle_matrix()
        self.assertEqual(len(m1), 32)
        self.assertEqual(
            [e["datasetDigest"] for e in m1],
            [e["datasetDigest"] for e in m2],
            "canonical SHA-256 digests must be deterministic across calls",
        )
        combos = {(e["package"], e["schema"], e["lifecycle"]) for e in m1}
        expected = {(p, s, lc) for p in F.PACKAGES for s in F.SCHEMAS for lc in F.LIFECYCLES}
        self.assertEqual(combos, expected)

        not_applicable = [e for e in m1 if not e["applicable"]]
        applicable = [e for e in m1 if e["applicable"]]
        self.assertEqual(len(not_applicable), 4)
        self.assertEqual(len(applicable), 28)
        for e in not_applicable:
            self.assertEqual(e["lifecycle"], "fresh_install")
            self.assertEqual(e["schema"], "schema1")
            self.assertTrue(e["notApplicableReason"].strip(), f"{e['id']} missing reason")
            self.assertEqual(e["kv"], {})

        # Explicit literal list of 3.6.9 absent keys (non-tautological check against real repo keys).
        explicit_369_absent = (
            "ss_acl_match_1",
            "ss_basic_node_ipv4_only",
            "ss_basic_shunt_rules",
            "ss_basic_fw_batch_restore",
            "ss_basic_fp_reuse_dnsmasq",
            "ss_basic_fp_reuse_chnroute",
            "ss_basic_fp_reuse_xray",
            "ss_basic_fp_reuse_airport_dns",
        )
        explicit_opt_keys = (
            "ss_basic_fw_batch_restore",
            "ss_basic_fp_reuse_dnsmasq",
            "ss_basic_fp_reuse_chnroute",
            "ss_basic_fp_reuse_xray",
            "ss_basic_fp_reuse_airport_dns",
        )

        for e in applicable:
            self.assertRegex(e["datasetDigest"], r"^[0-9a-f]{64}$")
            kv = e["kv"]
            self.assertIsInstance(kv, dict)
            self.assertGreater(len(kv), 0)
            if e["schema"] == "schema2":
                self.assertEqual(kv.get("fss_data_schema"), "2")
                self.assertIn("fss_node_order", kv)
                if e["nodeCount"] > 0:
                    order_ids = [x for x in kv["fss_node_order"].split(",") if x]
                    self.assertEqual(len(order_ids), e["nodeCount"])
                    for nid in order_ids:
                        raw_node = json.loads(base64.b64decode(kv[f"fss_node_{nid}"]).decode("utf-8"))
                        self.assertEqual(raw_node["_id"], nid)
                        if e["edition"] == "lite":
                            self.assertNotIn(raw_node["type"], F.FULL_ONLY_PROTOCOL_TYPES)
            else:
                if e["nodeCount"] > 0:
                    self.assertTrue(any(k.startswith("ssconf_basic_type_") for k in kv))
                    if e["edition"] == "lite":
                        for k, v in kv.items():
                            if k.startswith("ssconf_basic_type_"):
                                self.assertNotIn(v, F.FULL_ONLY_PROTOCOL_TYPES)

            if e["lifecycle"] == "upgrade_369":
                self.assertEqual(kv.get("ss_basic_version_local"), "3.6.9")
                for absent in explicit_369_absent:
                    self.assertNotIn(absent, kv, f"{e['id']} must omit 3.6.10/opt key {absent}")
            elif e["lifecycle"] == "upgrade_3610":
                self.assertEqual(kv.get("ss_basic_version_local"), "3.6.10")
                self.assertIn("ss_basic_node_ipv4_only", kv)
                self.assertIn("ss_basic_shunt_rules", kv)
                acl_matches = {kv[f"ss_acl_match_{i}"] for i in range(1, 5)}
                self.assertEqual(acl_matches, {"", "mac", "ip", "ip_mac"})
            elif e["lifecycle"] == "clear_and_restore":
                self.assertTrue(e["scope"])
                self.assertTrue(e.get("dedupNote"))
                self.assertTrue(e["recoveryPoint"]["verified"])
                self.assertEqual(e["beforeClearKv"], e["expectedAfterRestoreKv"])
                self.assertEqual(e["afterClearKv"]["ss_basic_enable"], "0")
                for opt_k in explicit_opt_keys:
                    self.assertEqual(e["afterClearKv"].get(opt_k), "0", f"{e['id']} post-clear must reset {opt_k}='0'")
                if e["schema"] == "schema1":
                    self.assertNotIn("fss_data_schema", e["afterClearKv"], "Schema 1 clear removes fss_data_schema")
                else:
                    self.assertEqual(e["afterClearKv"].get("fss_data_schema"), "2")

    def test_02_scale_tiers_shunt_ceiling_r12_and_phase0_envelopes(self) -> None:
        # 4 scale tiers across Full and Lite; verify real SSR/Trojan fields!
        for edition in ("full", "lite"):
            for tier, expected_count in F.SCALE_TIERS.items():
                ds1 = F.build_scale_dataset(tier, edition=edition, schema="schema2")
                ds2 = F.build_scale_dataset(tier, edition=edition, schema="schema2")
                self.assertEqual(ds1["datasetDigest"], ds2["datasetDigest"])
                self.assertEqual(ds1["nodeCount"], expected_count)
                self.assertEqual(len(ds1["uidMap"]), expected_count)
                used_types = set(ds1["protocolCounts"].keys())
                if edition == "lite":
                    self.assertFalse(used_types & set(F.FULL_ONLY_PROTOCOL_TYPES), f"Lite {tier} leaked Full-only protocol")
                if expected_count >= 50:
                    expected_types = set(F.FULL_PROTOCOL_TYPES if edition == "full" else F.LITE_PROTOCOL_TYPES)
                    self.assertEqual(used_types, expected_types, f"{edition} {tier} protocol coverage mismatch")
                    self.assertEqual(ds1["subscriptionProfiles"], ["A", "B"])
                elif expected_count == 1:
                    self.assertEqual(used_types, {"4"})

        # Verify SSR uses rss_protocol/rss_obfs and Trojan uses trojan_uuid matching ss_fss4_snapshot.sh
        ssr = F.make_synthetic_node(11, "u11", "1")
        self.assertEqual(ssr["rss_protocol"], "origin")
        self.assertEqual(ssr["rss_obfs"], "plain")
        self.assertNotIn("protocol", ssr)
        self.assertNotIn("obfs", ssr)
        trojan = F.make_synthetic_node(15, "u15", "5")
        self.assertIn("trojan_uuid", trojan)
        self.assertNotIn("password", trojan)

        # Shunt ceiling: 16 active rules, 8 distinct target nodes (counting v4+v6), live 8-hop _dialer_proxy chain + negatives
        manifest_ids = {e["id"] for e in parse_shunt_manifest_js(SHUNT_MANIFEST_JS)}
        for schema in F.SCHEMAS:
            ceil = F.build_shunt_ceiling_dataset(schema=schema)
            self.assertEqual(ceil["activeRuleCount"], 16)
            self.assertEqual(ceil["distinctTargetCount"], 8)
            self.assertEqual(len(ceil["rules"]), 16)
            for r in ceil["rules"]:
                self.assertIn(r["preset"], manifest_ids, f"ceiling preset {r['preset']} missing from manifest")
            self.assertEqual(ceil["frontChainValid8Hops"]["depth"], 8)
            self.assertTrue(ceil["frontChainValid8Hops"]["allowed"])
            self.assertEqual(len(set(ceil["frontChainValid8Hops"]["hops"])), 8)
            self.assertEqual(ceil["frontChainInvalid9Hops"]["depth"], 9)
            self.assertFalse(ceil["frontChainInvalid9Hops"]["allowed"])
            self.assertEqual(ceil["frontChainInvalid9Hops"]["expectedCode"], "CHAIN_DEPTH")
            self.assertIn("kv", ceil["frontChainInvalid9Hops"])
            self.assertFalse(ceil["frontChainInvalidCycle"]["allowed"])
            self.assertEqual(ceil["frontChainInvalidCycle"]["expectedCode"], "CHAIN_CYCLE")
            self.assertIn("kv", ceil["frontChainInvalidCycle"])
            self.assertEqual(ceil["ruleLimitCounterexample"]["ruleCount"], 17)
            self.assertEqual(ceil["ruleLimitCounterexample"]["expectedCode"], "ROW_LIMIT")
            self.assertEqual(ceil["targetLimitCounterexample"]["distinctTargetCount"], 9)
            self.assertEqual(ceil["targetLimitCounterexample"]["expectedCode"], "TARGET_LIMIT")
            if schema == "schema2":
                self.assertIn("fss_node_109", ceil["targetLimitCounterexample"]["kv"])
            else:
                self.assertIn("ssconf_basic_type_109", ceil["targetLimitCounterexample"]["kv"])

        # Exact Epic #80 R12 baseline invariants (including real TV ACL entry in kv!)
        for schema in F.SCHEMAS:
            r12 = F.build_r12_baseline(schema=schema, edition="full")
            self.assertEqual(r12["snapshotId"], "R12")
            self.assertEqual(r12["baselineVersion"], "3.6.10")
            self.assertEqual(r12["identities"], ["A:u2", "A:u8", "A:u41"])
            self.assertEqual(r12["roles"]["system"]["locator"], 2)
            self.assertEqual(r12["roles"]["backup"]["locator"], 8)
            self.assertEqual(r12["roles"]["fallback"]["locator"], 2)
            self.assertEqual(r12["roles"]["video4"]["locator"], 2)
            self.assertEqual(r12["roles"]["video6"]["locator"], 41)
            self.assertEqual(r12["roles"]["webrtc4"]["binding"], "follow")
            self.assertEqual(r12["epoch"]["savedRevision"], 12)
            self.assertEqual(r12["epoch"]["loadedRevision"], 12)
            self.assertEqual(r12["epoch"]["bootId"], "B1")
            self.assertEqual(r12["epoch"]["wanEpoch"], 4)
            self.assertEqual(r12["epoch"]["runEpoch"], 7)
            self.assertEqual(r12["deviceTv"]["ip"], "192.0.2.26")
            self.assertEqual(r12["deviceTv"]["mac"], "02:00:00:00:00:26")
            self.assertEqual(r12["deviceTv"]["mode"], 7)
            self.assertEqual(r12["deviceTv"]["transport"], "tcp")
            self.assertEqual(r12["deviceTv"]["port"], 443)
            self.assertEqual(r12["deviceTv"]["domain"], "video.invalid")
            self.assertEqual(r12["kv"]["ss_acl_ip_1"], "192.0.2.26")
            self.assertEqual(r12["kv"]["ss_acl_mac_1"], "02:00:00:00:00:26")
            self.assertEqual(r12["kv"]["ss_acl_mode_1"], "7")
            self.assertEqual(r12["kv"]["ss_acl_port_1"], "443")
            self.assertEqual(r12["kv"]["ss_acl_name_1"], "TV")

        # 10 Phase 0 method sample envelopes: strict v1 shape & 4 variants each
        envs = F.build_phase0_method_envelopes()
        self.assertEqual(list(envs.keys()), list(F.PHASE0_METHODS))
        for method, pack in envs.items():
            self.assertRegex(pack["datasetDigest"], r"^[0-9a-f]{64}$")
            for variant, expected_kind in (("request", "request"), ("response", "response"), ("error", "error"), ("rejection", "error")):
                ev = pack[variant]
                self.assertEqual(ev["v"], 1, f"{method}.{variant}")
                self.assertEqual(ev["method"], method, f"{method}.{variant}")
                self.assertEqual(ev["kind"], expected_kind, f"{method}.{variant}")
                self.assertIsInstance(ev["data"], dict, f"{method}.{variant}")
                if expected_kind == "error":
                    self.assertEqual(set(ev["data"].keys()), FAULT_KEYS, f"{method}.{variant} fault keys")
                    self.assertEqual(ev["data"]["writes"], 0)
            self.assertNotEqual(pack["error"]["data"]["code"], pack["rejection"]["data"]["code"])

        # CLI --summary and --dump-digests smoke check
        cli_sum = subprocess.run(
            [sys.executable, str(ROOT / "tests/fss4_baseline_fixtures.py"), "--summary"],
            capture_output=True, text=True, check=True, timeout=30,
        )
        sum_obj = json.loads(cli_sum.stdout)
        self.assertEqual(sum_obj["matrixTotal"], 32)
        self.assertEqual(sum_obj["matrixApplicable"], 28)
        self.assertEqual(sum_obj["matrixNotApplicable"], 4)
        self.assertEqual(sum_obj["phase0MethodEnvelopes"]["count"], 10)
        self.assertEqual(sum_obj["secretLeakCount"], 0)

        cli_dig = subprocess.run(
            [sys.executable, str(ROOT / "tests/fss4_baseline_fixtures.py"), "--dump-digests"],
            capture_output=True, text=True, check=True, timeout=30,
        )
        dig_obj = json.loads(cli_dig.stdout)
        self.assertEqual(len(dig_obj), 32 + 8 + 4 + 10)

    def _run_shell_helper(
        self,
        tdir: Path,
        kv: dict[str, str],
        uid_map: list[dict[str, Any]],
        *,
        jq_bin: str,
        sha_bin: str,
        epoch: dict[str, Any],
        with_refs_sim: bool = False,
    ) -> tuple[dict[str, str], Path]:
        bin_dir = tdir / "bin"
        bin_dir.mkdir(exist_ok=True)
        qdir = tdir / "q"
        if qdir.exists():
            shutil.rmtree(qdir)
        qdir.mkdir()

        # Precompute dbus list/get files so the /bin/sh shim avoids per-call Python startup overhead.
        list_prefixes = (
            "fss_node_", "ssconf_basic_", "ss_basic_", "ss_failover_", "ss_acl_",
            "fss_data_schema", "fss_current_node_identity", "fss_failover_node_identity",
            "fss4_saved_revision", "fss_node_order", "fss_node_current", "fss_node_failover_backup",
        )
        for pref in list_prefixes:
            body = "".join(f"{k}={kv[k]}\n" for k in sorted(kv) if k.startswith(pref))
            (qdir / f"list_{pref}.txt").write_text(body, encoding="utf-8")
        for k, v in kv.items():
            if re.match(r"^[A-Za-z0-9_]+$", k):
                (qdir / f"get_{k}.txt").write_text(str(v), encoding="utf-8")

        dbus_shim = bin_dir / "dbus"
        if not dbus_shim.exists():
            dbus_shim.write_text(
                "#!/bin/sh\n"
                'if [ "${1:-}" = "list" ]; then\n'
                '  f="$MOCK_QDIR/list_${2:-}.txt"\n'
                '  [ -f "$f" ] && cat "$f"\n'
                '  exit 0\n'
                'fi\n'
                'if [ "${1:-}" = "get" ]; then\n'
                '  f="$MOCK_QDIR/get_${2:-}.txt"\n'
                '  [ -f "$f" ] && cat "$f"\n'
                '  exit 0\n'
                'fi\n'
                'echo denied >> "$MOCK_QDIR/denied"\n'
                'exit 2\n',
                encoding="utf-8",
            )
            dbus_shim.chmod(0o755)

        env = dict(os.environ)
        env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
        env["MOCK_QDIR"] = str(qdir)
        env["FSS4_JQ_BIN"] = jq_bin
        env["FSS4_SHA256SUM_BIN"] = sha_bin
        env["FSS4_COMMON_SH"] = str(ROOT / "fancyss/scripts/ss_fss4_common.sh")
        env["FSS4_SNAPSHOT_SH"] = str(ROOT / "fancyss/scripts/ss_fss4_snapshot.sh")
        env["LC_ALL"] = "C"

        snapshot_sh = ROOT / "fancyss/scripts/ss_fss4_snapshot.sh"
        collect_dir = tdir / "collect"
        if collect_dir.exists():
            shutil.rmtree(collect_dir)
        dig_proc = subprocess.run(
            [
                "sh", "-c",
                '. "$1" && fss4_collect_kv "$2" "$FSS4_JQ_BIN" >/dev/null && fss4_sha256_stdin "$FSS4_SHA256SUM_BIN" < "$2/allkv.json"',
                "sh", str(snapshot_sh), str(collect_dir),
            ],
            cwd=str(ROOT), capture_output=True, text=True, env=env, timeout=30,
        )
        self.assertEqual(dig_proc.returncode, 0, f"storage digest failed: {dig_proc.stderr}")
        meta_file = tdir / "metadata-v1.json"
        meta_file.write_text(
            json.dumps({
                "revision": epoch["savedRevision"],
                "storageDigest": dig_proc.stdout.strip(),
                "uidMap": uid_map,
            }, ensure_ascii=False),
            encoding="utf-8",
        )
        env["FSS4_METADATA_FILE"] = str(meta_file)

        if with_refs_sim:
            jq_norm = subprocess.run(
                [jq_bin, "-cS", "."],
                input=json.dumps(kv, ensure_ascii=False).encode("utf-8"),
                capture_output=True, timeout=30,
            )
            self.assertEqual(jq_norm.returncode, 0, jq_norm.stderr.decode("utf-8", "replace"))
            kv_dig = hashlib.sha256(jq_norm.stdout).hexdigest()
            sim_file = tdir / "refs-sim.json"
            sim_file.write_text(
                json.dumps({
                    "loadedKv": kv,
                    "loadedEvidence": {
                        "loadedRevision": epoch["loadedRevision"],
                        "runEpoch": epoch["runEpoch"],
                        "bootId": epoch["bootId"],
                        "wanEpoch": epoch["wanEpoch"],
                        "kvDigest": kv_dig,
                        "verified": True,
                    },
                }, ensure_ascii=False),
                encoding="utf-8",
            )
            env["FSS4_REFS_SIM_FILE"] = str(sim_file)
        else:
            env.pop("FSS4_REFS_SIM_FILE", None)

        return env, meta_file

    def test_03_live_shell_matrix_r12_and_shunt_ceiling(self) -> None:
        """On POSIX with jq/sha256sum, verify all 28 applicable lifecycle KVs + R12 via real ss_fss4_snapshot.sh,
        and shunt_ceiling valid 8-hop vs invalid 9-hop (CHAIN_DEPTH) & cycle (CHAIN_CYCLE) via real ss_fss4_refs.sh."""
        jq_bin = shutil.which("jq")
        sha_bin = shutil.which("sha256sum")
        if os.name != "posix" or not jq_bin or not sha_bin:
            self.skipTest("requires POSIX shell + jq + sha256sum")

        snapshot_sh = ROOT / "fancyss/scripts/ss_fss4_snapshot.sh"
        refs_sh = ROOT / "fancyss/scripts/ss_fss4_refs.sh"
        self.assertTrue(snapshot_sh.is_file())
        self.assertTrue(refs_sh.is_file())

        r12 = F.build_r12_baseline("schema2", "full")
        epoch = r12["epoch"]

        with tempfile.TemporaryDirectory(prefix="fss4_live_shell_") as td:
            tdir = Path(td)

            # 1. Verify R12 Schema 2 via real ss_fss4_snapshot.sh
            env, _ = self._run_shell_helper(tdir, r12["kv"], r12["uidMap"], jq_bin=jq_bin, sha_bin=sha_bin, epoch=epoch)
            req_r12 = {
                "v": 1, "method": "snapshot.read", "kind": "request",
                "data": {"schema": 2, "edition": "full", "view": "saved", "snapshotId": "R12", "epoch": epoch},
            }
            proc = subprocess.run(
                ["sh", str(snapshot_sh), "snapshot.read"],
                cwd=str(ROOT), input=json.dumps(req_r12, ensure_ascii=False),
                text=True, capture_output=True, env=env, timeout=30,
            )
            self.assertEqual(proc.returncode, 0, f"R12 snapshot.read failed: {proc.stderr}\n{proc.stdout}")
            resp = json.loads(proc.stdout)
            self.assertEqual(resp["kind"], "response", resp)
            self.assertEqual(resp["data"]["state"], "ready", resp)
            self.assertEqual([n["uid"] for n in resp["data"]["nodes"]], ["A:u2", "A:u8", "A:u41"])
            ref_owners = {(r["owner"], r["role"], r["family"], r["binding"]) for r in resp["data"]["refs"]}
            self.assertEqual(
                ref_owners,
                {
                    ("sys", "system", "both", "fixed"),
                    ("def", "fallback", "both", "fixed"),
                    ("bk", "backup", "both", "fixed"),
                    ("video", "service", "4", "fixed"),
                    ("video", "service", "6", "fixed"),
                    ("rtc", "webrtc", "4", "follow"),
                },
            )

            # 2. Verify ALL 28 applicable Package x Schema x Lifecycle KVs via real ss_fss4_snapshot.sh!
            matrix = F.build_package_schema_lifecycle_matrix()
            checked = 0
            for entry in matrix:
                if not entry["applicable"]:
                    continue
                schema_int = 2 if entry["schema"] == "schema2" else 1
                env_m, _ = self._run_shell_helper(
                    tdir, entry["kv"], entry["uidMap"], jq_bin=jq_bin, sha_bin=sha_bin, epoch=epoch,
                )
                req_m = {
                    "v": 1, "method": "snapshot.read", "kind": "request",
                    "data": {
                        "schema": schema_int, "edition": entry["edition"], "view": "saved",
                        "snapshotId": entry["id"], "epoch": epoch,
                    },
                }
                pm = subprocess.run(
                    ["sh", str(snapshot_sh), "snapshot.read"],
                    cwd=str(ROOT), input=json.dumps(req_m, ensure_ascii=False),
                    text=True, capture_output=True, env=env_m, timeout=30,
                )
                self.assertEqual(pm.returncode, 0, f"{entry['id']} snapshot.read exit {pm.returncode}: {pm.stderr}")
                rm = json.loads(pm.stdout)
                self.assertEqual(rm["kind"], "response", f"{entry['id']} error: {rm}")
                if entry["lifecycle"] == "fresh_install":
                    self.assertEqual(rm["data"]["state"], "empty", entry["id"])
                elif entry["lifecycle"] == "upgrade_369":
                    self.assertEqual(rm["data"]["state"], "needs_review", entry["id"])
                else:
                    self.assertEqual(rm["data"]["state"], "ready", f"{entry['id']}: {rm['data'].get('issues')}")
                self.assertEqual(len(rm["data"]["nodes"]), entry["nodeCount"], entry["id"])
                checked += 1
            self.assertEqual(checked, 28)

            # 3. Verify shunt_ceiling live 8-hop (allowed) vs 9-hop (CHAIN_DEPTH) vs cycle (CHAIN_CYCLE) via real ss_fss4_refs.sh!
            ceil = F.build_shunt_ceiling_dataset("schema2")
            refs_req = {
                "v": 1, "method": "refs.plan", "kind": "request",
                "data": {
                    "snapshotId": "CEIL", "epoch": epoch, "op": "edition.change",
                    "subjects": [], "candidateId": None, "nextEdition": "full", "draftRefs": [],
                },
            }

            # 3a. Valid 8-hop chain -> allowed=True
            env_c8, _ = self._run_shell_helper(tdir, ceil["kv"], ceil["uidMap"], jq_bin=jq_bin, sha_bin=sha_bin, epoch=epoch, with_refs_sim=True)
            p8 = subprocess.run(
                ["sh", str(refs_sh), "refs.plan"],
                cwd=str(ROOT), input=json.dumps(refs_req, ensure_ascii=False),
                text=True, capture_output=True, env=env_c8, timeout=30,
            )
            self.assertEqual(p8.returncode, 0, f"8-hop refs.plan failed: {p8.stderr}\n{p8.stdout}")
            r8 = json.loads(p8.stdout)
            self.assertEqual(r8["kind"], "response", r8)
            self.assertTrue(r8["data"]["allowed"], f"valid 8-hop chain blocked unexpectedly: {r8['data']}")

            # 3b. Invalid 9-hop chain -> allowed=False + CHAIN_DEPTH
            c9 = ceil["frontChainInvalid9Hops"]
            env_c9, _ = self._run_shell_helper(tdir, c9["kv"], c9["uidMap"], jq_bin=jq_bin, sha_bin=sha_bin, epoch=epoch, with_refs_sim=True)
            p9 = subprocess.run(
                ["sh", str(refs_sh), "refs.plan"],
                cwd=str(ROOT), input=json.dumps(refs_req, ensure_ascii=False),
                text=True, capture_output=True, env=env_c9, timeout=30,
            )
            self.assertEqual(p9.returncode, 0, f"9-hop refs.plan failed: {p9.stderr}\n{p9.stdout}")
            r9 = json.loads(p9.stdout)
            self.assertEqual(r9["kind"], "response", r9)
            self.assertFalse(r9["data"]["allowed"])
            self.assertIn("CHAIN_DEPTH", [i["code"] for i in r9["data"]["issues"]])

            # 3c. Cyclic chain -> allowed=False + CHAIN_CYCLE
            cc = ceil["frontChainInvalidCycle"]
            env_cc, _ = self._run_shell_helper(tdir, cc["kv"], cc["uidMap"], jq_bin=jq_bin, sha_bin=sha_bin, epoch=epoch, with_refs_sim=True)
            pc = subprocess.run(
                ["sh", str(refs_sh), "refs.plan"],
                cwd=str(ROOT), input=json.dumps(refs_req, ensure_ascii=False),
                text=True, capture_output=True, env=env_cc, timeout=30,
            )
            self.assertEqual(pc.returncode, 0, f"cycle refs.plan failed: {pc.stderr}\n{pc.stdout}")
            rc = json.loads(pc.stdout)
            self.assertEqual(rc["kind"], "response", rc)
            self.assertFalse(rc["data"]["allowed"])
            self.assertIn("CHAIN_CYCLE", [i["code"] for i in rc["data"]["issues"]])

    def test_04_live_four_package_field_protocol_and_preset_audit(self) -> None:
        node_bin = shutil.which("node")
        self.assertTrue(node_bin, "node is required for live ASP/fss4-nav audit")
        proc = subprocess.run(
            [node_bin, "-e", NODE_ASP_LIVE_AUDIT_SCRIPT, str(ROOT)],
            cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8", timeout=60,
        )
        self.assertEqual(proc.returncode, 0, f"node audit failed: {proc.stderr}")
        audit = json.loads(proc.stdout)

        # Verify ALL 4 staged packages (from real build.sh gen_folder!): legacy/canonical route integrity
        # plus 13-page rendered workspace DOM checks (unnamed buttons and duplicate element IDs).
        for pkg in F.PACKAGES:
            pkg_audit = audit["perPkg"][pkg]
            self.assertEqual(pkg_audit["stranded"], [], f"stranded route/unnameable button entries in {pkg}")
            self.assertEqual(pkg_audit["dupActiveIds"], [], f"duplicate element IDs in rendered workspace in {pkg}")

        # Legacy #config entry with field param must resolve to canonical #nodes while preserving field.
        for fid in ("ss_basic_xray_network_security", "ss_basic_port"):
            mapped = audit["legacyFieldRoutes"][fid]
            self.assertFalse(mapped["unknown"], f"#config?field={fid} resolved as unknown")
            self.assertEqual(mapped["canonicalHash"], "#nodes", f"#config?field={fid} canonical target")
            self.assertEqual(mapped["field"], fid, f"#config?field={fid} did not preserve field param")
            self.assertTrue(pkg_audit["hasAllNonPersistedDelta"], f"{pkg} missing expected 7 non-persisted controls")

        # hnd_full == hnd_v8_full and hnd_lite == hnd_v8_lite in ASP control sets
        self.assertEqual(audit["perPkg"]["hnd_full"], audit["perPkg"]["hnd_v8_full"])
        self.assertEqual(audit["perPkg"]["hnd_lite"], audit["perPkg"]["hnd_v8_lite"])

        # Protocol counts: 3.6.10 baseline (Full 9 / Lite 6) + Next 4.0 native type=10 L3 Tunnel (Full 10 / Lite 7); Full-only stays 3 (6=NaïveProxy, 7=TUIC, 9=AnyTLS)
        self.assertEqual(audit["nav"]["groups"], 5)
        self.assertEqual(audit["nav"]["pages"], 13)
        self.assertEqual(audit["nav"]["legacyTabs"], 10)
        self.assertEqual(audit["nav"]["protocols"], sorted(list(F.FULL_PROTOCOL_TYPES) + ["10"]))
        self.assertEqual(audit["nav"]["liteProtocols"], sorted(list(F.LITE_PROTOCOL_TYPES) + ["10"]))
        self.assertEqual(audit["nav"]["fullOnlyProtocols"], list(F.FULL_ONLY_PROTOCOL_TYPES))

        # Exact 22 Full-only controls pruned in Lite and restricted in Nav.searchHelp
        self.assertEqual(audit["onlyLite"], [])
        self.assertEqual(len(audit["onlyFull"]), 22)
        for fid, res in audit["liteRestrictedCheck"].items():
            self.assertIsNotNone(res, f"Full-only ASP field {fid} missing from fss4-nav.js FULL_ONLY_FIELDS")
            self.assertEqual(res["availability"], "restricted", f"{fid} not restricted in Lite help")
            self.assertTrue(res["focusId"], f"{fid} empty focusId in Lite help")
            self.assertTrue(res["href"].startswith("#nodes"), f"{fid} Lite help does not land on canonical nodes page: {res['href']}")

        # Cross-check live audit numbers + 8-control delta against acceptance matrix JSON
        matrix = load_json_unique(MATRIX_JSON)
        fpc = matrix["fieldAndPresetCoverage"]
        live = fpc["liveAuditedNext40"]
        denom = fpc["epic3610Denominator"]
        full_a = audit["perPkg"]["hnd_full"]
        lite_a = audit["perPkg"]["hnd_lite"]
        self.assertEqual(full_a["totalControls"], live["fullTotalDomControls"])
        self.assertEqual(full_a["nonButtonControls"], live["fullNonButtonControls"])
        self.assertEqual(full_a["buttonControls"], live["fullButtonControls"])
        self.assertEqual(full_a["basicTablePairs"], live["fullBasicTablePairs"])
        self.assertEqual(lite_a["totalControls"], live["liteTotalDomControls"])
        self.assertEqual(lite_a["nonButtonControls"], live["liteNonButtonControls"])
        self.assertEqual(lite_a["buttonControls"], live["liteButtonControls"])
        self.assertEqual(lite_a["basicTablePairs"], live["liteBasicTablePairs"])
        self.assertEqual(audit["onlyFull"], live["fullOnlyPrunedControls"])
        self.assertEqual(len(audit["onlyFull"]), live["fullOnlyPrunedControlsCount"])
        delta = live["liveDomVs3610Delta"]
        self.assertEqual(full_a["nonButtonControls"] - denom["fullFormIds"], delta["deltaCount"])
        self.assertEqual(lite_a["nonButtonControls"] - denom["liteFormIds"], delta["deltaCount"])
        self.assertEqual(len(delta["nonPersistedControls"]), 7)
        self.assertEqual(delta["addedPersistedControls"], ["ss_basic_xray_node_hot_switch"])
        self.assertEqual(len(delta["nonPersistedControls"]) + len(delta["addedPersistedControls"]), delta["deltaCount"])
        for pkg in F.PACKAGES:
            self.assertTrue(audit["perPkg"][pkg]["hasNodeHotSwitch"], pkg)

        # build.sh Lite binary/block pruning, 4-package build, manifest template, and each Phase 1 read-only script check
        bsh = BUILD_SH.read_text(encoding="utf-8")
        for token in (
            "rm -rf ./shadowsocks/bin/naive",
            "rm -rf ./shadowsocks/bin/tuic-client",
            "rm -rf ./shadowsocks/bin/anytls-zig",
            "fancyss_full_1",
            "fancyss_naive_1",
            "fancyss_tuic_1",
            "fancyss_anytls_1",
            "ss_fss4_common.sh",
            "ss_fss4_snapshot.sh",
            "ss_fss4_refs.sh",
            "ss_fss4_acl.sh",
            "ss_fss4_routes.sh",
            "ss_fss4_roles.sh",
            "ss_fss4_ref_lifecycle.sh",
            "pack hnd full release",
            "pack hnd lite release",
            "pack hnd_v8 full release",
            "pack hnd_v8 lite release",
            '"name":"fancyss"',
            '"version":"${VERSION}"',
            '"md5_${platform}_${pkgtype}":"${md5value}"',
        ):
            self.assertIn(token, bsh, f"build.sh missing expected pruning/packaging rule: {token}")

        # 40 shunt presets live audit against fancyss/ss/rules_ng2 AND matrix per-preset table
        manifest = parse_shunt_manifest_js(SHUNT_MANIFEST_JS)
        presets_meta = load_json_unique(RULES_NG2_ROOT / "meta/presets.json")
        counts_meta = load_json_unique(RULES_NG2_ROOT / "meta/rule_counts.json")
        self.assertEqual(len(manifest), 40)
        self.assertEqual(len(presets_meta), 40)
        self.assertEqual(len(counts_meta["preset"]), 40)
        ids = [e["id"] for e in manifest]
        self.assertEqual(len(ids), len(set(ids)), "duplicate shunt preset IDs in manifest")
        self.assertEqual(set(ids), {p["id"] for p in presets_meta})
        self.assertEqual([p["id"] for p in fpc["shuntPresetCoverage"]], ids)
        for entry, cov in zip(manifest, fpc["shuntPresetCoverage"]):
            eid = entry["id"]
            pc = counts_meta["preset"][eid]
            self.assertEqual(entry["count"], pc["total"], f"preset {eid} total mismatch")
            self.assertEqual(entry["site_count"], pc["site_count"], f"preset {eid} site_count mismatch")
            self.assertEqual(entry["ip_count"], pc["ip_count"], f"preset {eid} ip_count mismatch")
            self.assertEqual(cov["count"], entry["count"])
            self.assertEqual(cov["siteCount"], entry["site_count"])
            self.assertEqual(cov["ipCount"], entry["ip_count"])
            for key in ("commit","recovery"):
                self.assertIn(cov[key], VALID_STATUSES)
            for sa in entry.get("site_assets", []):
                p = RULES_NG2_ROOT / "site" / f"{sa}.txt"
                self.assertTrue(p.is_file() and p.stat().st_size > 0, f"missing/empty site asset {p}")
            for ia in entry.get("ip_assets", []):
                p = RULES_NG2_ROOT / "ip" / f"{ia}.txt"
                self.assertTrue(p.is_file() and p.stat().st_size > 0, f"missing/empty ip asset {p}")

        # When packages/version.json.js exists, verify key schema & MD5 format (without failing on pre-release version lag).
        expected_vkeys = set(live["versionManifestSchemaKeys"])
        if PACKAGES_VERSION_JSON.is_file():
            vdoc = load_json_unique(PACKAGES_VERSION_JSON)
            self.assertEqual(set(vdoc.keys()), expected_vkeys)
            self.assertTrue(str(vdoc["version"]).strip())
            for md5_k in ("md5_hnd_full", "md5_hnd_lite", "md5_hnd_v8_full", "md5_hnd_v8_lite"):
                self.assertRegex(str(vdoc[md5_k]), r"^[0-9a-f]{32}$", f"invalid MD5 in {md5_k}")

    def test_05_acceptance_matrix_validation_and_anti_inflation_gate(self) -> None:
        doc = load_json_unique(MATRIX_JSON)
        errors = validate_acceptance_matrix(doc, repo_root=ROOT)
        self.assertEqual(errors, [], f"acceptance matrix validation failed: {errors}")

        # The historical state is a regression fixture, never the expected live verdict.
        snapshot = load_json_unique(ROOT / "tests/fss4_b36_snapshot.json")
        self.assertEqual(snapshot["releaseGate"]["verdict"], "BLOCKED")
        self.assertEqual(snapshot["S107-10"]["source"], "untested")
        self.assertTrue(all(v == ["untested","untested"] for v in snapshot["preset"].values()))
        cases_by_id = {c["id"]: c for c in doc["phase0Cases"]}
        self.assertIn("tests/test_fss4_shunt.py", cases_by_id["S107-05"]["evidenceTests"])
        self.assertIn("tests/test_fss4_shunt.py", cases_by_id["S107-06"]["evidenceTests"])
        for cid in ("S108-05", "S108-06", "S108-07", "S108-08", "S108-20"):
            self.assertEqual(cases_by_id[cid]["layers"]["packaged"], "not_applicable", cid)

        # Verify 10-method envelope digests match fss4_baseline_fixtures.py
        live_envs = F.build_phase0_method_envelopes()
        for entry in doc["phase0MethodEnvelopes"]:
            self.assertEqual(entry["envelopeDigest"], live_envs[entry["method"]]["datasetDigest"])

        for it in doc["subIssues"]:
            old = snapshot["issues"][str(it["issue"])]
            if it["phase"] in (2,3,4):
                reviewed = it["phase"] == 2 or it["issue"] in (104,105,124,125)
                for layer in VALID_LAYERS:
                    self.assertEqual(old[layer], "pass" if reviewed and layer in ("source","packaged") else "untested")

        # Verify 32 matrix entries match fss4_baseline_fixtures.py digests 1-to-1
        live_32 = {e["id"]: e for e in F.build_package_schema_lifecycle_matrix()}
        self.assertEqual(len(doc["packageSchemaLifecycleMatrix"]), 32)
        for row in doc["packageSchemaLifecycleMatrix"]:
            ref = live_32[row["id"]]
            self.assertEqual(row["applicable"], ref["applicable"])
            self.assertEqual(row["notApplicableReason"], ref["notApplicableReason"])
            self.assertEqual(row["datasetDigest"], ref["datasetDigest"])
        self.assertEqual(
            doc["performanceBenchmarks"]["ceilingWorkload"]["datasetDigestSchema2"],
            F.build_shunt_ceiling_dataset("schema2")["datasetDigest"],
        )

        # Negative counterexamples proving anti-inflation validator catches EVERY loophole!
        bad_skipped = copy.deepcopy(doc)
        bad_skipped["subIssues"][0]["layers"]["hardware"] = "skipped"
        self.assertTrue(validate_acceptance_matrix(bad_skipped), "validator must reject 'skipped' status")

        bad_rt = copy.deepcopy(doc)
        bad_rt["subIssues"][0]["layers"]["runtime_loaded"] = "pass"
        self.assertTrue(validate_acceptance_matrix(bad_rt), "validator must reject runtime_loaded='pass' without runtimeEvidence")

        bad_hw = copy.deepcopy(doc)
        bad_hw["subIssues"][0]["layers"]["hardware"] = "pass"
        self.assertTrue(validate_acceptance_matrix(bad_hw), "validator must reject hardware='pass' without evidence")

        bad_hw_tbd = copy.deepcopy(doc)
        bad_hw_tbd["subIssues"][0]["layers"]["hardware"] = "pass"
        bad_hw_tbd["subIssues"][0]["hardwareEvidence"] = {
            "commit": "30c6264", "packageDigest": "TBD", "device": "AX86U", "firmware": "388", "evidencePath": "doc/x.md",
        }
        self.assertTrue(validate_acceptance_matrix(bad_hw_tbd), "validator must reject TBD in hardwareEvidence")

        # Construct a synthetic "almost-complete" matrix to verify EACH single remaining incomplete gate blocks releaseReady=True!
        def make_all_green_clone() -> dict[str, Any]:
            g = copy.deepcopy(doc)
            def build(version):
                return dict(version=version, commit=gate_checks.digest(version)[:40],
                            packages={p:gate_checks.digest([p,version]) for p in gate_checks.PACKAGES})
            target, old = build("synthetic"), build("3.6.10")
            g["releaseGate"]["candidate"] = target
            for it in g["subIssues"]:
                if not it["evidenceTests"]:
                    it["evidenceTests"] = it.get("partialEvidence", []) or ["tests/test_fss4_acceptance_baseline.py"]
            samples = list(template())
            for row in samples:
                version = old if row["version"] == "3.6.10" else target
                row.update(commit=version["commit"], packageDigest=version["packages"][row["package"]],
                           firmwareId=gate_checks.digest("firmware"), deviceId=gate_checks.digest("device"),
                           inputDigest=gate_checks.digest([row["schema"],row["nodes"]]),
                           **dict.fromkeys(gate_checks.METRICS,1))
            g["performanceBenchmarks"].update(samples=samples, approvedTolerancePercent=5,
                                               approvalId="fixture", referenceBuild=old)
            for collection in (g["subIssues"], g["phase0Cases"], g["canvasScenarios"], g["decisions"], g["epicCrossPageChecks"], g["packageSchemaLifecycleMatrix"]):
                for item in collection:
                    if item.get("applicable", True) is False:
                        continue
                    item["layers"] = {"source": "pass", "packaged": "pass", "runtime_loaded": "pass", "hardware": "pass"}
                    pkg = item.get("package","hnd_full")
                    evidence = dict(commit=target["commit"], package=pkg, packageDigest=target["packages"][pkg],
                                    device="simulated", firmware="388.8", schema=item.get("schema","schema1"),
                                    inputDigest=gate_checks.digest(item.get("id",item.get("issue"))),
                                    requestId="simulated", evidenceSha256=gate_checks.digest("fixture"),
                                    evidencePath="fixture.json")
                    item["runtimeEvidence"] = dict(evidence, loadedRevision=13)
                    item["hardwareEvidence"] = evidence
            for case in g["phase0Cases"]:
                case["verificationColumns"] = dict.fromkeys(CASE80_VERIFICATION_COLUMNS, "pass")
            for preset in g["fieldAndPresetCoverage"]["shuntPresetCoverage"]:
                preset.update(located="pass", operable="pass", commit="pass", recovery="pass")
            g["releaseGate"].update(verdict="READY", blockingReasons=[])
            g["performanceBenchmarks"]["firmware"] = "388.8"
            g["performanceBenchmarks"]["status"] = "pass"
            g["performanceBenchmarks"]["device"] = "AX86U"
            g["performanceBenchmarks"]["tolerance"] = "+5%"
            for row in g["performanceBenchmarks"]["matrix"]:
                row["status"] = "pass"
                row["runsRecorded"] = 5
                row.update(device="AX86U", firmware="388.8", tolerance="+5%", packageDigest=target["packages"][row["package"]])
                for metric in row["metrics"].values():
                    metric.update(median=1, max=1, baseline3610Median=1, baseline3610Max=1)
            g["releaseGate"]["releaseReady"] = True
            for ln in VALID_LAYERS:
                g["releaseGate"]["summaryCountsByLayer"][ln] = {"pass": 30, "fail": 0, "untested": 0, "not_applicable": 0}
            return g

        green = make_all_green_clone()
        def checked(candidate):
            # This pin exists exclusively in the synthetic unit test. Re-pin negatives to exercise each check.
            return validate_acceptance_matrix(candidate, reviewed_sha256=gate_checks.digest(candidate))
        self.assertTrue(validate_acceptance_matrix(green))
        self.assertTrue(validate_acceptance_matrix(green, reviewed_sha256=gate_checks.digest(doc)))
        for mutate in (
            lambda x: x["performanceBenchmarks"].pop("approvalId"),
            lambda x: x["performanceBenchmarks"]["samples"].pop(),
            lambda x: x["performanceBenchmarks"]["samples"][-1].update(dnsLatencyMs=99),
            lambda x: x["performanceBenchmarks"]["samples"][-1].update(schema="schema1"),
            lambda x: x["performanceBenchmarks"]["samples"][0].update(commit=gate_checks.digest("stale")[:40]),
            lambda x: x["releaseGate"]["candidate"]["packages"].pop("hnd_lite"),
            lambda x: x["subIssues"][0]["hardwareEvidence"].update(firmware=""),
            lambda x: x["subIssues"][0]["runtimeEvidence"].update(packageDigest=gate_checks.digest("old")),
            lambda x: x["subIssues"][0]["runtimeEvidence"].pop("requestId"),
            lambda x: x["subIssues"].pop(),
            lambda x: x["packageSchemaLifecycleMatrix"][1].update(applicable=False),
        ):
            bad = copy.deepcopy(green)
            mutate(bad)
            self.assertTrue(checked(bad))
        self.assertEqual(checked(green), [], "synthetic all-green clone must pass baseline validator")
        for key in ("located", "operable", "commit", "recovery"):
            incomplete = copy.deepcopy(green)
            incomplete["fieldAndPresetCoverage"]["shuntPresetCoverage"][-1][key] = "untested"
            self.assertTrue(checked(incomplete), key)
        for key in CASE80_VERIFICATION_COLUMNS:
            incomplete = copy.deepcopy(green)
            incomplete["phase0Cases"][-1]["verificationColumns"][key] = "fail"
            self.assertTrue(checked(incomplete), key)
        for group in ("packageSchemaLifecycleMatrix", "performanceBenchmarks", "fieldAndPresetCoverage"):
            duplicate = copy.deepcopy(green)
            rows = duplicate[group]
            if group == "performanceBenchmarks":
                rows = rows["matrix"]
            elif group == "fieldAndPresetCoverage":
                rows = rows["shuntPresetCoverage"]
            rows[1] = copy.deepcopy(rows[0])
            self.assertTrue(checked(duplicate), group)
        for key, value in (("packageDigest", "TBD"), ("minRuns", 0), ("metrics", {})):
            incomplete = copy.deepcopy(green)
            incomplete["performanceBenchmarks"]["matrix"][0][key] = value
            self.assertTrue(checked(incomplete), key)
        contradictory = copy.deepcopy(green)
        contradictory["releaseGate"]["blockingReasons"] = ["hardware_pending"]
        self.assertTrue(checked(contradictory))

        # 1) Single P1 predecessor incomplete blocks releaseReady=True
        p1_inc = make_all_green_clone()
        p1_item = next(it for it in p1_inc["subIssues"] if it["priority"] == "P1")
        p1_item["layers"]["hardware"] = "untested"
        p1_inc["releaseGate"]["summaryCountsByLayer"]["hardware"]["pass"] -= 1
        p1_inc["releaseGate"]["summaryCountsByLayer"]["hardware"]["untested"] += 1
        self.assertTrue(checked(p1_inc), "incomplete P1 predecessor must block releaseReady=true")

        # 2) Single packaged layer untested blocks releaseReady=True
        pkg_inc = make_all_green_clone()
        pkg_inc["subIssues"][4]["layers"]["packaged"] = "untested"
        pkg_inc["releaseGate"]["summaryCountsByLayer"]["packaged"]["pass"] -= 1
        pkg_inc["releaseGate"]["summaryCountsByLayer"]["packaged"]["untested"] += 1
        self.assertTrue(checked(pkg_inc), "incomplete packaged layer must block releaseReady=true")

        # 3) Single phase0Case incomplete blocks releaseReady=True
        case_inc = make_all_green_clone()
        case_inc["phase0Cases"][0]["layers"]["source"] = "untested"
        self.assertTrue(checked(case_inc), "incomplete phase0Cases must block releaseReady=true")

        # 4) Single perf matrix row with runsRecorded < minRuns blocks releaseReady=True
        perf_inc = make_all_green_clone()
        perf_inc["performanceBenchmarks"]["matrix"][0]["runsRecorded"] = 3
        self.assertTrue(checked(perf_inc), "incomplete perf matrix runs must block releaseReady=true")

        # Companion markdown sanity check
        md_text = MATRIX_MD.read_text(encoding="utf-8")
        for needle in (
            "fss4-acceptance-matrix.json",
            "fss4_baseline_fixtures.py",
            "test_fss4_acceptance_baseline.py",
            "build_phase0_method_envelopes",
            "BLOCKED",
            "not_applicable",
            "skipped",
        ):
            self.assertIn(needle, md_text, f"companion markdown missing {needle}")

    def test_06_zero_secret_sanitize_and_lf_hygiene_audit(self) -> None:
        # 1. Scan all generated datasets (strict RFC 5737 only, zero live HTTP URLs, decode base64, incl. scale_500 schema1!)
        all_fixtures = {
            "matrix32": F.build_package_schema_lifecycle_matrix(),
            "scales_s2": [
                F.build_scale_dataset(tier, edition=ed, schema="schema2")
                for ed in ("full", "lite")
                for tier in F.SCALE_TIERS
            ],
            "scales_s1": [
                F.build_scale_dataset(tier, edition=ed, schema="schema1")
                for ed in ("full", "lite")
                for tier in F.SCALE_TIERS
            ],
            "ceiling": [F.build_shunt_ceiling_dataset(s) for s in F.SCHEMAS],
            "r12": [F.build_r12_baseline(s, "full") for s in F.SCHEMAS],
            "envelopes": F.build_phase0_method_envelopes(),
        }
        leaks = F.scan_secrets(all_fixtures, allow_repo_urls=False, decode_base64=True, strict_rfc5737_only=True)
        self.assertEqual(leaks, [], f"secret leaks found in generated fixtures: {leaks[:5]}")

        # 2. Scan parsed MATRIX_JSON with decode_base64=True + strict_rfc5737_only=True, and MATRIX_MD
        parsed_matrix = load_json_unique(MATRIX_JSON)
        self.assertEqual(
            F.scan_secrets(parsed_matrix, allow_repo_urls=True, decode_base64=True, strict_rfc5737_only=True),
            [],
        )
        md_text = MATRIX_MD.read_text(encoding="utf-8")
        self.assertEqual(
            F.scan_secrets(md_text, allow_repo_urls=True, decode_base64=False, strict_rfc5737_only=True),
            [],
        )

        # 3. Verify sanitize_record recursively redacts plain, Schema 1, and base64 Schema 2 node secrets!
        secret_node = {
            "_id": "99",
            "password": "my_ss_password_xyz",
            "trojan_uuid": "my_trojan_secret",
            "hy2_obfs_pass": "my_hy2_obfs_secret",
            "sub_url": "https://user:pass@sub.example.invalid/feed",
        }
        sample_rec = {
            "fss_node_99": F.b64e(F.canonical_json(secret_node)),
            "ssconf_basic_password_99": F.b64e("my_ss_password_xyz"),
            "ssconf_basic_trojan_uuid_99": "my_trojan_secret",
            "ssconf_basic_hy2_obfs_pass_99": "my_hy2_obfs_secret",
            "safe_key": "keep_me",
        }
        sanitized = F.sanitize_record(sample_rec)
        self.assertEqual(sanitized["safe_key"], "keep_me")
        self.assertEqual(sanitized["ssconf_basic_password_99"], "<REDACTED>")
        self.assertEqual(sanitized["ssconf_basic_trojan_uuid_99"], "<REDACTED>")
        self.assertEqual(sanitized["ssconf_basic_hy2_obfs_pass_99"], "<REDACTED>")
        decoded_node = json.loads(base64.b64decode(sanitized["fss_node_99"]).decode("utf-8"))
        for sk in ("password", "trojan_uuid", "hy2_obfs_pass", "sub_url"):
            self.assertEqual(decoded_node[sk], "<REDACTED>", f"sanitize_record failed to redact {sk} inside fss_node_99")
        for leaked in ("my_ss_password_xyz", "my_trojan_secret", "my_hy2_obfs_secret"):
            self.assertNotIn(leaked, json.dumps(sanitized))

        # 4. Positive counterexamples proving secret scanner catches EVERY leak class (using .invalid/.example domains only!)
        self.assertTrue(F.scan_secrets("-----BEGIN RSA PRIVATE KEY-----\nabc"))
        self.assertTrue(F.scan_secrets(F.b64e("-----BEGIN EC PRIVATE KEY-----"), decode_base64=True))
        self.assertTrue(F.scan_secrets(F.b64e("ghp_1234567890abcdefghij1234567890"), decode_base64=True))
        self.assertTrue(F.scan_secrets("https://user:secretpass@sub.example.invalid/link"))
        self.assertTrue(F.scan_secrets("https://sub.example.invalid/feed?token=real_tok_12345"))
        self.assertTrue(F.scan_secrets("vless://user-token@node.example.invalid:443?security=tls"))
        self.assertTrue(F.scan_secrets("hy2://secret@node.example.invalid:443"))
        self.assertTrue(F.scan_secrets("https://github.com/other-org/unrelated-repo", allow_repo_urls=True))
        self.assertEqual(F.scan_secrets("https://github.com/astralmagic/Fancyss-Horizon/issues/93", allow_repo_urls=True), [])
        self.assertTrue(F.scan_secrets("8.8.8.8", strict_rfc5737_only=True))
        self.assertTrue(F.scan_secrets("192.168.50.1", strict_rfc5737_only=True))
        self.assertTrue(F.scan_secrets("2606:4700:4700::1111"))
        self.assertTrue(F.scan_secrets("::2606:4700:1"))
        self.assertTrue(F.scan_secrets(F.b64e('{"sub_url":"https://u:p@sub.example.invalid/sub"}'), decode_base64=True))

        # 5. LF-only line endings on all owned files + workflow
        for p in (
            ROOT / "tests/fss4_baseline_fixtures.py",
            ROOT / "tests/test_fss4_acceptance_baseline.py",
            MATRIX_JSON,
            MATRIX_MD,
            WORKFLOW_YML,
        ):
            self.assertNotIn(b"\r\n", p.read_bytes(), f"CRLF detected in {p}")

    def test_07_ci_registration_and_pr_concurrency_cap(self) -> None:
        wf_text = WORKFLOW_YML.read_text(encoding="utf-8")
        jobs_section = wf_text.split("\njobs:\n", 1)[1]
        top_jobs = re.findall(r"^  ([a-zA-Z0-9_-]+):\s*$", jobs_section, re.M)
        self.assertIn("build", top_jobs)
        self.assertIn("fss4-tests", top_jobs)

        m = re.search(r"matrix:\s*\n\s+suite:\s*\n((?:\s+-\s+[a-z0-9-]+\s*\n)+)", wf_text)
        self.assertIsNotNone(m, "fss4-tests matrix.suite not found")
        suites = re.findall(r"-\s+([a-z0-9-]+)", m.group(1))
        self.assertIn("maintenance", suites)

        # Count PR-triggered jobs (release is tag-only: startsWith(github.ref, 'refs/tags/')).
        self.assertIn("if: startsWith(github.ref, 'refs/tags/')", wf_text)
        non_matrix_pr_jobs = len([j for j in top_jobs if j not in ("fss4-tests", "release")])
        pr_concurrent_jobs = non_matrix_pr_jobs + len(suites)
        self.assertLessEqual(pr_concurrent_jobs, 20, f"PR concurrent jobs {pr_concurrent_jobs} exceeds cap 20")

        maint_arm = re.search(r"\n\s+maintenance\)\n([\s\S]*?)\n\s+;;", wf_text)
        self.assertIsNotNone(maint_arm, "maintenance case arm not found in build-release.yml")
        self.assertIn("python3 tests/test_fss4_acceptance_baseline.py -v", maint_arm.group(1))


if __name__ == "__main__":
    unittest.main()
