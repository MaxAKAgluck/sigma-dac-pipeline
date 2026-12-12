# Project overview: problem, architecture, design choices, and sample run

This page explains why `sigma-dac-pipeline` is put together the way it is, what broke while building it, and what a local run outputs.

## The problem

When security teams edit detection rules directly in a SIEM web UI, a few predictable problems show up:

1. There is no history or code review explaining why an exclusion was added or what blind spot it opened.
2. Editing a rule to quiet a false positive can silently break detection of the attack it was written to catch.
3. Queries written straight in SPL or Lucene/EQL lock you into one SIEM and break quietly when log pipeline field names shift.
4. Running `sigma check` alone only verifies YAML syntax. A rule can pass linting and still miss common attacker command lines or compile into broken SIEM syntax after field-mapping pipelines run.
5. Coloring a MITRE ATT&CK matrix by raw rule count makes a single disabled or experimental rule look like active production coverage.

This project practices a Git-based workflow for a small set of 5 Sigma rules to learn how those failure modes are caught in CI.

## Architecture

The repo splits Sigma content into three directories (`rules/`, `filters/`, `pipelines/`), runs four test layers in `pytest`, and compiles deployable bundles for Elastic and Splunk into `dist/`.

```mermaid
flowchart TD
    subgraph Source["Git source files"]
        R["rules/\nWindows Sysmon EID 1 (x2)\nWindows PowerShell EID 4104\nRaw Linux auditd EXECVE\nOrdered temporal correlation"]
        F["filters/\nExternalized org exclusions\n(SCCM CcmExec.exe)"]
        P["pipelines/\nElastic ECS + raw auditd\nSplunk indexes + raw auditd"]
        FX["tests/fixtures/\nPaired YAML telemetry\n(TP, TN, filtered, sequences)"]
    end

    subgraph Gates["Local and CI checks"]
        G1["1. ruff check + ruff format"]
        G2["2. sigma check --policy safe\n--fail-on-error --fail-on-issues"]
        G3["3. scripts/validate_metadata.py\nUUIDv4, ATT&CK v20.1, dates, pairing"]
        G4["4. pytest (26 tests)\nL1: SigmaMatcher TP/TN/Filters + cross-rule TN\nL2: SQLite + google-re2 + EventID guard\nL3: Elastic ECS pipeline + event.code guard\nL4: Ordered correlation replay + script tests"]
    end

    subgraph Build["Generated outputs (dist/, git-ignored)"]
        E1["Elastic Detection Engine\ndist/elastic/siem_rules.ndjson (Lucene)\ndist/elastic/correlations.ndjson (EQL)"]
        S1["Splunk\ndist/splunk/savedsearches.conf\n(SPL + multisearch correlation)"]
        M1["MITRE ATT&CK Navigator v4.5\ndist/attack-navigator-layer.json\n(Shadow vs prod maturity scoring)"]
    end

    R --> G2
    R --> G3
    F --> G3
    FX --> G3
    R & F & P & FX --> G4
    G1 & G2 & G3 & G4 --> E1 & S1 & M1
```

## Core design choices

### Keeping `rules/`, `filters/`, and `pipelines/` separate
Base detections live in `rules/` with vendor-neutral Sigma field names. Organization-specific false-positive suppressions live in `filters/` (for example, `filters/filter_win_sccm_powershell.yml`), and SIEM field/index mappings live in `pipelines/`. When `pySigma` loads `rules/` and `filters/` together, it injects the filter's `NOT (...)` clause into the compiled query without editing the base rule.

### Targeting raw Linux `auditd` (`a0` through `a4`)
`pySigma` ships built-in Windows pipelines (`sysmon`, `ecs_windows`, `splunk_windows`), with no built-in pipeline for raw Linux `auditd`. Raw `auditd` `EXECVE` records split arguments into `a0`, `a1`, `a2`, `a3`, `a4` instead of a single `CommandLine` string. Writing the SUID/SGID `chmod` rule against `a0`..`a4` and building `pipelines/elastic_auditd_ecs.yml` and `pipelines/splunk_auditd.yml` made the pipeline layer actually necessary.

### Four-layer testing and checking compiled outputs
Behavioral tests caught real bugs that `sigma check` missed:
- Matching `' irm '` with a leading space missed quoted PowerShell cradles like `-c "irm https://..."`.
- Inner regex anchors `(^|,)` compiled into empty Lucene groups `()`, which Elasticsearch rejects at parse time. Rewriting the regex with outer-only `^...$` anchors fixed it, and `tests/test_scripts.py` now asserts `"()" not in combined_elastic_queries`.
- Chaining `splunk_windows_pipeline() + sysmon_pipeline()` ran left-to-right (ignoring `priority`), leaving `EventID=1` instead of `EventCode=1`. Reordering `sysmon_pipeline()` first fixed it, and `tests/test_scripts.py` asserts `EventCode=1`, `EventCode=4104`, and zero `EventID=`.
- Adding a second `windows/process_creation` rule (`proc_creation_win_powershell_encoded_command.yml`) fixed dead `-EncodedCommand` logic in the cradle rule and gave `test_cross_rule_negative_regression` real cross-rule pairs to test.

### Two contrasting SIEM outputs with shadow defaults
`scripts/compile_rules.py` emits Elastic Detection Engine NDJSON (Lucene for single-event rules, EQL `sequence by host.name, user.name with maxspan=5m` for ordered correlations) and Splunk `savedsearches.conf` stanzas. Every rule has a `deployment:` block (`ring`, `schedule`, `dedup_by`, `runbook`). Rules in `ring: shadow` compile disabled (`enabled: false` / `enableSched = 0`), get prefixed with `[SHADOW]`, and add lookback overlap (`now-6m` for single-event rules, `now-11m` / `-11m` for the 5-minute correlation).

### Honest ATT&CK Navigator scoring
`scripts/generate_attack_layer.py` scores disabled `shadow` rules as score 1 (slate `#94a3b8`) separately from active `prod` rules (scores 2 to 4 for `experimental`, `test`, and `stable`). That keeps disabled lab rules from looking like active production coverage in ATT&CK Navigator.

### Known caveats
- Elastic Lucene queries are case-sensitive on `keyword`/`wildcard` fields, and Winlogbeat splits `user.domain` and `user.name`. Live Elastic deployment would need case-insensitive mappings and a split-user filter.
- `pySigma`'s Splunk backend uses fixed `bin _time span=5m` buckets for temporal correlations, which can miss events that straddle a 5-minute clock boundary.

## Sample run

Commands run from the repository root using the Python 3.13 virtual environment:

```powershell
ruff check scripts/ tests/ lab/
ruff format --check scripts/ tests/ lab/
sigma check --policy safe --fail-on-error --fail-on-issues rules/
python scripts/validate_metadata.py
pytest
python scripts/compile_rules.py --output dist/
python scripts/generate_attack_layer.py --output dist/attack-navigator-layer.json
```

Observed output:

```text
All checks passed!
8 files already formatted
Parsing Sigma rules
Checking Sigma rules

=== Summary ===
Found 0 errors, 0 condition errors and 0 issues.
No rule errors found.
No condition errors found.
No validation issues found.
[validate_metadata] OK — validated 5 rule(s) and 1 filter(s) against ATT&CK v20.1.
============================= test session starts =============================
platform win32 -- Python 3.13.16, pytest-9.2.0, pluggy-1.7.0
collected 26 items

tests/test_rules.py::test_repository_skeleton_exists PASSED
tests/test_rules.py::test_sigma_rule_behavioral_positive_negative_and_filters[...] x4 PASSED
tests/test_rules.py::test_cross_rule_negative_regression PASSED
tests/test_rules.py::test_post_pipeline_sqlite_execution[...] x4 PASSED
tests/test_rules.py::test_post_pipeline_elastic_ecs_matching[...] x4 PASSED
tests/test_rules.py::test_correlation_rule_sequences[...] PASSED
tests/test_rules.py::test_all_loaded_rules_have_valid_sigma_types PASSED
tests/test_scripts.py (10 validator, compiler, ATT&CK, and lab unit tests) PASSED

============================= 26 passed in 1.66s ==============================
[compile_rules] OK — compiled 4 detection rule(s) + 1 correlation rule(s) with 1 external filter(s) into dist
[generate_attack_layer] OK — mapped 5 ATT&CK technique(s) (ATT&CK v20.1) -> dist/attack-navigator-layer.json
```

### Sample compiled outputs (`dist/`)

Splunk PowerShell download cradle stanza with the externalized SCCM filter applied (`dist/splunk/savedsearches.conf`):

```ini
[[SHADOW] PowerShell Suspicious Download and Execution Cradle]
search = index="win_sysmon" source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 (Image IN ("*\\powershell.exe", "*\\pwsh.exe") OR OriginalFileName IN ("PowerShell.EXE", "pwsh.dll")) (CommandLine IN ("*Net.WebClient*", "*DownloadString*", ...)) (CommandLine IN ("*Invoke-Expression*", "*IEX*", "*FromBase64String*", "*Invoke-Command*")) NOT (ParentImage="*\\CCM\\CcmExec.exe" User="NT AUTHORITY\\SYSTEM" CommandLine="*https://sccm.corp.internal/scripts/*")
enableSched = 0
cron_schedule = */5 * * * *
dispatch.earliest_time = -6m
dispatch.latest_time = now
alert.suppress = 1
alert.suppress.period = 15m
alert.suppress.fields = host,user
```

Elastic EQL ordered correlation rule (`dist/elastic/correlations.ndjson`, formatted for readability):

```json
{
  "name": "[SHADOW] SIGMA - PowerShell Download Cradle Followed by AMSI Bypass on Same Host",
  "rule_id": "8d5c2a19-4f7e-4b63-9c1a-7e3d5f8b2a14",
  "type": "eql",
  "language": "eql",
  "enabled": false,
  "interval": "5m",
  "from": "now-11m",
  "query": "sequence by host.name, user.name with maxspan=5m \n [any where winlog.channel:\"Microsoft-Windows-Sysmon/Operational\" and (event.code:\"1\" and ...)] \n [any where (winlog.channel:\"Microsoft-Windows-PowerShell/Operational\" and event.code:\"4104\") and ...]"
}
```
