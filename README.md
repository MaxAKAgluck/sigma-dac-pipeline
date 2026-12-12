![sigma-dac-pipeline banner](assets/banner.jpg)

# sigma-dac-pipeline

A small Detection-as-Code practice project for my bachelor's portfolio. I built it to learn how blue teams version, test, tune, and compile Sigma rules in Git.

There are 5 rules in here and sanitized sample logs to test them. Every rule defaults to a disabled `shadow` ring because this is a learning repo, not something meant to drop straight into a production SOC.

## Why I built this

I wanted to see what breaks when Sigma rules go through a CI pipeline: mapping generic fields to Elastic ECS and Splunk, keeping org exclusions out of base rules, testing against both attack and benign logs, and catching drift before merge.

Along the way I hit a few real `pySigma` quirks, like pipeline ordering emitting `EventID` instead of `EventCode` in Splunk, and Apache Lucene rejecting empty `()` regex groups from inner anchors. Design notes and sample output are in [docs/project-overview.md](docs/project-overview.md).

## What is in the repo

- `rules/` has 4 single-event Sigma rules (Windows Sysmon PowerShell download cradle, Windows Sysmon encoded PowerShell, Windows PowerShell Event ID 4104 AMSI bypass, and raw Linux `auditd` `EXECVE` SUID/SGID `chmod`) plus 1 ordered temporal correlation rule linking the cradle and AMSI bypass.
- `filters/` has an externalized Sigma filter (`filter_win_sccm_powershell.yml`) that suppresses benign SCCM `CcmExec.exe` compliance scripts at compile time. Its accepted blind spot is recorded in [docs/tuning-log.md](docs/tuning-log.md).
- `pipelines/` has custom `pySigma` YAML pipelines for raw Linux `auditd` (`a0` through `a4`), Splunk index and logsource routing, and Elastic ECS Windows adjustments.
- `tests/` runs 26 `pytest` checks covering raw Sigma matching, cross-rule benign regressions on shared logsources, compiled SQLite queries run with `google-re2`, Elastic ECS post-pipeline matching, correlation sequences, and unit tests for the scripts.
- `scripts/` contains `validate_metadata.py` (UUIDv4 uniqueness, MITRE ATT&CK v20.1 tags, fixture pairing, deployment fields), `compile_rules.py` (Elastic NDJSON, Elastic EQL correlation NDJSON, and Splunk `savedsearches.conf` written to `dist/`), and `generate_attack_layer.py` (a MITRE ATT&CK Navigator v4.5 JSON layer that separates disabled `shadow` rules from active `prod` rules).
- `.github/workflows/ci.yml` runs `ruff`, `sigma check --policy safe --fail-on-error --fail-on-issues`, `validate_metadata.py`, `pytest`, compilation, and Navigator export on pushes and PRs.
- `.github/workflows/live-elastic-lab.yml` and `lab/validate_live_elastic.py` spin up a single-node Elasticsearch 8.17 container on GitHub Actions, index the fixtures, and execute the compiled Lucene and EQL queries against it.

## Running it locally

You need Python 3.11 to 3.13. The repo pins `3.13` in `.python-version` to match GitHub Actions and get prebuilt Windows wheels for `google-re2` and `jq`. Local tests run without Docker.

```bash
uv venv --python 3.13 .venv
uv pip install --python .venv/Scripts/python.exe -e ".[dev]"
```

Run the same checks as CI:

```bash
ruff check scripts/ tests/ lab/
ruff format --check scripts/ tests/ lab/
sigma check --policy safe --fail-on-error --fail-on-issues rules/
python scripts/validate_metadata.py
pytest
python scripts/compile_rules.py --output dist/
python scripts/generate_attack_layer.py --output dist/attack-navigator-layer.json
```

Compiled SIEM bundles and the Navigator JSON layer go to `dist/`, which is git-ignored so generated output stays in sync with the YAML source.

## Known limitations

- The test fixtures are sanitized examples based on Atomic Red Team, EVTX-ATTACK-SAMPLES, and raw Linux `auditd` captures, so they do not capture the volume or noise of a live fleet.
- Compiled Elastic Lucene queries are case-sensitive on `keyword` and `wildcard` fields, and Winlogbeat splits `NT AUTHORITY\SYSTEM` into `user.domain` and `user.name`. Deploying the Elastic bundle to a live cluster would need case-insensitive mappings (or KQL/ES|QL) and split user fields in the SCCM filter.
- `pySigma`'s Splunk correlation backend groups events in fixed 5-minute buckets (`bin _time span=5m`), which can split two events that fall across a clock boundary (such as `12:04:50` and `12:05:10`).
- Only 5 rules exist right now, and all of them stay in `ring: shadow` (`enabled: false` / `enableSched = 0`). The live Elasticsearch check runs on GitHub Actions ([lab/README.md](lab/README.md)) without local Docker.

## Docs

- [docs/project-overview.md](docs/project-overview.md) covers the problem, architecture diagram, design choices, and sample run output.
- [docs/tuning-log.md](docs/tuning-log.md) records false-positive tuning decisions and accepted blind spots.
- [lab/README.md](lab/README.md) explains the GitHub Actions live Elasticsearch 8.17 container check.
- [tests/fixtures/README.md](tests/fixtures/README.md) documents the YAML fixture format.
