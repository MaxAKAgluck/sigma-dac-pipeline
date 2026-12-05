# Sigma Rules (`rules/`)

This directory is the **source of truth** for all detection logic, organized by target OS and Sigma `logsource` (following SigmaHQ conventions):

- `windows/process_creation/` — Sysmon Event ID 1 (`Microsoft-Windows-Sysmon/Operational`) / Security Event ID 4688
- `windows/powershell/` — PowerShell Script Block Logging (`Microsoft-Windows-PowerShell/Operational`, Event ID 4104)
- `linux/auditd/` — **Raw Linux `auditd`** (`service: auditd`) targeting native `type=EXECVE` (`a0`, `a1`, `a2`, `argc`) and `type=SYSCALL` (`exe`, `comm`, `uid`, `auid`, `key`) records rather than pre-normalized Auditbeat/Sysmon-for-Linux fields
- `correlations/` — Sigma `correlation` rules (multi-event thresholds / temporal sequences referencing base rule IDs)

## Naming Convention
`<category>_<platform>_<concise_behavior>.yml`

Examples:
- `proc_creation_win_powershell_download_cradle.yml`
- `auditd_lnx_suspicious_crontab_persistence.yml`

## Mandatory Metadata (Enforced by `scripts/validate_metadata.py`)
Every detection rule must include:
- `title`, `id` (unique UUIDv4), `status` (`experimental` | `test` | `stable`), `description`
- `author`, `date`, `references` (non-empty list of ATT&CK / vendor / research URLs)
- `logsource` (`product`, plus `category` or `service`)
- `tags` including at least one MITRE ATT&CK tactic (`attack.<tactic>`) and technique (`attack.tXXXX`)
- `falsepositives` and `level`
- Operational deployment metadata under a top-level `deployment:` block (stored in pySigma `custom_attributes`):
  - `ring`: `shadow` | `prod`
  - `schedule`: e.g., `5m` (interval + lookback overlap)
  - `dedup_by`: alert grouping/throttling fields (e.g., `["host", "user"]`)
  - `runbook`: link or doc reference for Tier-1 triage
- A paired YAML fixture file at the mirrored path under `tests/fixtures/` (see `tests/fixtures/README.md`)
