# Fancyss 4.0 Layered Acceptance Matrix & 3.6.10 Baseline Guide (`#93` PR1)

This companion guide documents the machine-validated acceptance matrix in
`doc/implementation/fss4-acceptance-matrix.json` and the deterministic fixed dataset
library in `tests/fss4_baseline_fixtures.py` for **Epic `#80` / Issue `#93`**
(baseline `next/4.0 @ b015d19`, compatibility target **3.6.10** across
`hnd_full`, `hnd_lite`, `hnd_v8_full`, `hnd_v8_lite`).

## 1. Fixed Dataset Library (`tests/fss4_baseline_fixtures.py`)

Run the CLI to inspect deterministic counts, digests, and strict zero-secret status:

```bash
python3 tests/fss4_baseline_fixtures.py --summary
python3 tests/fss4_baseline_fixtures.py --dump-digests
```

Datasets provided (every dataset carries a canonical key-sorted UTF-8 SHA-256 `datasetDigest`):

- **32-Combination Package x Schema x Lifecycle Matrix** (`4 x 2 x 4`):
  - Packages: `hnd_full`, `hnd_lite`, `hnd_v8_full`, `hnd_v8_lite`.
  - Storage schemas: `schema1` (`ssconf_basic_*_<id>`), `schema2` (`fss_node_<id>` + `fss_node_order` + `fss_data_schema="2"`).
  - Lifecycles: `fresh_install`, `upgrade_369`, `upgrade_3610`, `clear_and_restore`.
  - **Deduplication (`#93`)**: `fresh_install` + `schema1` (4 entries) is marked `not_applicable` with reason `"4.0 fresh install initializes Schema 2 directly; Schema 1 is legacy upgrade/restore only."` All remaining **28 entries** are `applicable` and verified live against `fancyss/scripts/ss_fss4_snapshot.sh`.
  - `upgrade_369` keeps 3.6.10-added keys (`ss_acl_match_1`, `ss_basic_node_ipv4_only`, `ss_basic_shunt_rules`) and the 5 real internal optimization keys (`ss_basic_fw_batch_restore`, `ss_basic_fp_reuse_dnsmasq`, `ss_basic_fp_reuse_chnroute`, `ss_basic_fp_reuse_xray`, `ss_basic_fp_reuse_airport_dns`) strictly absent.
  - `upgrade_3610` covers all four `ss_acl_match` modes (`""`, `"mac"`, `"ip"`, `"ip_mac"`), `ss_basic_node_ipv4_only`, and base64 `ss_basic_shunt_rules`.
  - `clear_and_restore` retains both schemas because 4.0 supports clearing and restoring both legacy Schema 1 and native Schema 2 backups; post-clear Schema 1 removes `fss_data_schema` (matching `ss_node_common.sh`) and both schemas reset the 5 internal optimization keys to `"0"` (matching `ss_fss4_backup.sh`).
- **4 Scale Tiers** (`scale_0`, `scale_1`, `scale_50`, `scale_500`):
  - `0`, `1` (shunt-compatible VLESS), `50` (mixed manual + 2 synthetic profiles), and `500` nodes across Full (9 protocols: `0,1,3,4,5,6,7,8,9`) and Lite (6 protocols: `0,1,3,4,5,8`; strictly excludes Full-only `6` NaïveProxy, `7` TUIC, `9` AnyTLS). SSR uses `rss_protocol`/`rss_obfs` and Trojan uses `trojan_uuid` matching `ss_fss4_snapshot.sh`.
- **Shunt Ceiling Fixture** (`shunt_ceiling`):
  - 16 active shunt rules referencing real `SHUNT_PRESET_MANIFEST` IDs, 8 distinct targets (counting both IPv4 `target_node_id` and explicit IPv6 `ipv6_node_id`), a live 8-hop `_dialer_proxy` front-dialer chain verified via `ss_fss4_refs.sh`, plus runnable negative fixtures for 9-hop depth (`CHAIN_DEPTH`), cycle (`CHAIN_CYCLE`), 17 rules (`ROW_LIMIT`), and 9 targets (`TARGET_LIMIT`).
- **Epic `#80` R12 Shared Baseline** (`r12_baseline`):
  - `3.6.10 Full`, identities `A:u2`/`A:u8`/`A:u41`, system `2`, backup `8`, fixed fallback `2`, `video` IPv4 `2` + IPv6 `41`, WebRTC IPv4 follow system, saved/loaded revision `12`, boot `B1`, WAN `4`, runEpoch `7`, TV ACL entry (`192.0.2.26` / `02:00:00:00:00:26`, mode `7`, TCP `443`, `video.invalid`).
- **10 Phase 0 Internal Method Sample Envelopes** (`build_phase0_method_envelopes()`):
  - Deterministic, zero-secret v1 `request`, `response`, `error`, and `rejection` envelopes for all 10 methods (`snapshot.read`, `refs.plan`, `input.stage`, `change.preview`, `change.confirm`, `change.query`, `routes.compile`, `routes.trace`, `health.evaluate`, `health.handoff`), indexed by canonical SHA-256 digest in `fss4-acceptance-matrix.json`.
- **Zero-Secret Hygiene**:
  - Hosts and IPs strictly use RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), RFC 3849 (`2001:db8::/32`), and RFC 2606 (`*.invalid`). Scanner detects PEM keys, credential/token URLs, proxy URIs (`ss://`, `vless://`, etc.), `::`-prefixed public IPv6, non-RFC5737 IPv4, live UUIDv4s, and base64-encoded secrets.

## 2. Automated Baseline & Coverage Audit Command

```bash
python3 tests/test_fss4_acceptance_baseline.py -v
```

Registered in `.github/workflows/build-release.yml` inside the existing `fss4-tests` `maintenance` shard (keeps total PR concurrent jobs `<= 20`). Live checks include:

1. Deterministic digest reproducibility & completeness for all 32 matrix entries, 4 scale tiers (Full/Lite), `shunt_ceiling`, `r12_baseline`, and all 10 Phase 0 method envelopes.
2. Live shell verification of all 28 applicable lifecycle KVs + `r12_baseline` through real `ss_fss4_snapshot.sh`, and `shunt_ceiling` valid 8-hop vs 9-hop `CHAIN_DEPTH` & `CHAIN_CYCLE` through real `ss_fss4_refs.sh`.
3. Live 4-package field & preset audit using `build.sh`'s real `gen_folder` Lite pruning (via `tests/fss4_nav.js::stagePackages()`), auditing 9 vs 6 protocols, 22 Full-only controls matching `FULL_ONLY_FIELDS`, the `+7` non-persisted DOM control delta (`330/308` live non-button controls vs `323/301` persisted form IDs), per-preset coverage for all 40 `SHUNT_PRESET_MANIFEST` entries (`located`/`operable`/`commit`/`recovery`), 0 stranded controls, and 0 duplicate active IDs.
4. Strict JSON validation (duplicate-key rejection), on-disk existence check for every referenced test across all 30 sub-issues and 80 Phase 0 cases (`S106-01..S109-20`), full 7-field matrix/case schema check, and anti-inflation enforcement across all 29 `#93` predecessors (P0 + P1), 80 cases, scenarios, decisions, cross-page checks, 32 lifecycle rows, and 16 performance benchmark cells.
5. Recursive secret scan (strict RFC 5737 + base64 decode) across all generated datasets and matrix documents, plus `sanitize_record` redaction checks.

## 3. Layered Acceptance Rubric & Anti-Inflation Rules

Every tracked item reports four independent evidence layers (and Phase 0 cases additionally separate `schemaValidation`, `adapterUnit`, `packagedRegression`, and `hardware`):

| Layer | Meaning |
| --- | --- |
| `source` | Unit / contract / BusyBox / Node / shell CI verification against source tree |
| `packaged` | Built into `fancyss_{hnd,hnd_v8}_{full,lite}.tar.gz`, Lite pruning & manifest verified |
| `runtime_loaded` | Real router daemon/component reload & readback evidence (`loadedRevision` proven) |
| `hardware` | Authorized HND / HND v8 router real-client end-to-end & rollback verification |

Allowed status values are strictly `pass`, `fail`, `untested`, and `not_applicable`:

- **`skipped` is illegal** and never accepted or rolled into pass counts.
- **Design/source pass != runtime or hardware pass**: `runtime_loaded: "pass"` requires non-empty non-TBD `runtimeEvidence` (`commit`, `device`, `firmware`, `loadedRevision`, `evidencePath`); `hardware: "pass"` requires non-empty non-TBD `hardwareEvidence` (`commit`, `packageDigest`, `device`, `firmware`, `evidencePath`).
- **`releaseReady` stays `false` (`BLOCKED`)** until ALL 29 `#93` predecessors (P0 + P1), all 80 Phase 0 cases, all 9 scenarios, 7 decisions, 10 cross-page checks, 28 applicable lifecycle rows, confirmed 3.6.10 performance thresholds (`minRuns >= 5`), and authorized router hardware checks pass.

### Snapshot Summary at `next/4.0 @ b015d19`

| Scope | `source` | `packaged` | `runtime_loaded` | `hardware` |
| --- | --- | --- | --- | --- |
| Phase 0 (`#106`–`#109`, 4 issues / 80 cases) | 4 pass | 2 pass, 2 N/A | 4 untested | 4 untested |
| Phase 1 (`#84`, `#81`, `#82`, `#89`, `#92`) | 5 pass | 5 pass | 5 untested | 5 untested |
| Phase 2 (11 issues: `#86`–`#88`, `#90`, `#96`–`#102`) | 11 pass | 11 pass | 11 untested | 11 untested |
| Phase 3 (9 issues: `#83`, `#85`, `#91`, `#103`–`#105`, `#124`–`#126`) | 9 untested | 9 untested | 9 untested | 9 untested |
| Phase 4 (`#93` release gate; PR1 scaffold + cross-page CI pass) | 1 untested | 1 untested | 1 untested | 1 untested |
| **Total (30 sub-issues)** | **20 pass / 10 untested** | **18 pass / 2 N/A / 10 untested** | **30 untested** | **30 untested** |

Note: Within the 80 Phase 0 cases, `S107-10` (`profile:A` save/sync) remains honestly marked `untested` for the shell executor (`ss_fss4_change.sh` mock scope) even though the `#98` JS workbench (`tests/fss4_subscribe.js`) passes; `S108-05..08` / `S108-20` mark `packaged: "not_applicable"` because live DNS/shunt execution exercises unpackaged mock executors (`ss_fss4_dns.sh`/`ss_fss4_shunt.sh`).

Release Gate Verdict: **`BLOCKED`** (`phase3_incomplete`, `real_router_hardware_untested`, `performance_thresholds_unconfirmed`).

## 4. Authorized Router Hardware & Performance Record Template

Fill in only after authorized real-device execution; redact all credentials, real tokens, proxy URIs, and live subscription URLs before committing evidence.

### Hardware Functional Verification Template

| Case / Matrix ID | Commit | Package & MD5 Digest | Resource Digest | Device & Firmware | Schema | Entry / Client | Expected Path | Observed Path & Recovery Time | Redacted Evidence Path | Status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `hnd_v8_full__schema2__upgrade_3610` | `TBD` | `fancyss_hnd_v8_full.tar.gz` (`TBD`) | `TBD` | `TBD` | `schema2` | `192.0.2.26` (`02:00:00:00:00:26`) | `TBD` | `TBD` | `TBD` | `untested` |

### 3.6.10 Performance Comparison Template (`minRuns >= 5`, `device: TBD`, `tolerance: TBD`)

| Package | Scale Tier | Runs | First Paint ms (Med / Max vs 3.6.10) | Peak Memory KB (Med / Max vs 3.6.10) | Apply Interruption ms (Med / Max vs 3.6.10) | DNS Latency ms (Med / Max vs 3.6.10) | Package Digest | Status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `hnd_full` / `hnd_lite` / `hnd_v8_full` / `hnd_v8_lite` | `0` / `1` / `50` / `500` | `0/5` | `TBD` | `TBD` | `TBD` | `TBD` | `TBD` | `untested` |
