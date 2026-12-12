![sigma-dac-pipeline banner](assets/banner.jpg)

# sigma-dac-pipeline

A small Detection-as-Code practice project I built for my bachelor's portfolio to learn how blue teams version, test, tune, and compile Sigma rules in Git.

This is a learning repository with 5 rules and sanitized/synthetic test logs. It is not meant to be dropped straight into a production SOC, and every rule defaults to a disabled `shadow` ring on purpose.

## Why I built this

Most intro security projects stop at writing a few Sigma YAML files and running `sigma check`. I wanted to see what breaks when you actually treat detections like code: mapping generic fields to two different SIEM schemas (Elastic ECS and Splunk), keeping org-specific exclusions out of the base rules, checking rules against both attack and benign logs, and letting CI fail when something drifts.

Building it forced me to debug several real `pySigma` quirks, including pipeline ordering (`EventID` vs `EventCode` in Splunk), Apache Lucene rejecting empty regex groups `()` from inner anchors, and `temporal` vs `temporal_ordered` correlations in Elastic EQL. Notes on the design and a full sample run live in [docs/project-overview.md](docs/project-overview.md).

## What is in the repo

- `rules/` holds 4 single-event Sigma rules (Windows Sysmon PowerShell download cradle, Windows Sysmon encoded PowerShell, Windows PowerShell Event ID 4104 AMSI bypass, and raw Linux `auditd` `EXECVE` SUID/SGID `chmod`) plus 1 ordered temporal correlation rule linking the cradle and AMSI bypass.
- `filters/` has an externalized Sigma filter (`filter_win_sccm_powershell.yml`) that suppresses benign SCCM `CcmExec.exe` compliance scripts at compile time, documented with its residual evasion risk in [docs/tuning-log.md](docs/tuning-log.md).
- `pipelines/` contains custom `pySigma` YAML pipelines for raw Linux `auditd` (`a0` through `a4`), Splunk index/logsource routing, and Elastic ECS Windows adjustments.
- `tests/` runs 25 `pytest` checks covering raw Sigma matching, cross-rule benign regressions across shared logsources, compiled SQLite queries executed with `google-re2`, Elastic ECS post-pipeline matching, multi-event correlation sequences, and unit tests for the scripts themselves.
- `scripts/` includes `validate_metadata.py` (UUIDv4 uniqueness, MITRE ATT&CK v20.1 tags, fixture pairing, and deployment fields), `compile_rules.py` (outputs Elastic NDJSON, Elastic EQL correlation NDJSON, and Splunk `savedsearches.conf` into `dist/`), and `generate_attack_layer.py` (exports a MITRE ATT&CK Navigator v4.5 JSON layer that separates disabled `shadow` rules from active `prod` rules).
- `.github/workflows/ci.yml` runs `ruff`, `sigma check --policy safe --fail-on-error --fail-on-issues`, `validate_metadata.py`, `pytest`, compilation, and Navigator export on every push and PR.
- `.github/workflows/live-elastic-lab.yml` and `lab/validate_live_elastic.py` spin up a single-node Elasticsearch 8.17 container on GitHub Actions, index the fixtures, and run the compiled Lucene and EQL queries against a live Elasticsearch instance.

## Running it locally

Requires Python 3.11 to 3.13 (the repo pins `3.13` in `.python-version` to match GitHub Actions and avoid missing Windows wheels for `google-re2` and `jq`). No Docker stack is needed for local testing.

```bash
uv venv --python 3.13 .venv
uv pip install --python .venv/Scripts/python.exe -e ".[dev]"
```

Run the same checks as CI:

```bash
ruff check scripts/ tests/
ruff format --check scripts/ tests/
sigma check --policy safe --fail-on-error --fail-on-issues rules/
python scripts/validate_metadata.py
pytest
python scripts/compile_rules.py --output dist/
python scripts/generate_attack_layer.py --output dist/attack-navigator-layer.json
```

Compiled SIEM bundles and the Navigator JSON layer are written to `dist/`, which is git-ignored so generated files do not drift from the YAML source.

## Known limitations

I want to be upfront about where this stops short of a real enterprise pipeline:

- The test fixtures are sanitized examples modeled on Atomic Red Team, EVTX-ATTACK-SAMPLES, and raw Linux `auditd` captures, not live telemetry from a running fleet.
- Compiled Elastic Lucene queries are case-sensitive on `keyword` and `wildcard` fields, and Winlogbeat splits `NT AUTHORITY\SYSTEM` into `user.domain` and `user.name`. Deploying the Elastic bundle against a live cluster would need case-insensitive field mappings (or KQL/ES|QL) and split user fields in the SCCM filter.
- `pySigma`'s Splunk correlation backend groups events using fixed 5-minute buckets (`bin _time span=5m`), which can split two events that fall across a clock boundary (for example `12:04:50` and `12:05:10`).
- Only 5 rules exist right now, and all of them stay in `ring: shadow` (`enabled: false` / `enableSched = 0`). The live Elasticsearch validation runs on GitHub Actions (`lab/README.md`) without requiring local Docker.

## Docs

- [docs/project-overview.md](docs/project-overview.md) covers the problem, architecture diagram, design choices, and sample run output.
- [docs/tuning-log.md](docs/tuning-log.md) records false-positive tuning decisions and accepted blind spots.
- [tests/fixtures/README.md](tests/fixtures/README.md) documents the YAML fixture format.
