## Detection Summary
<!-- What adversary behavior does this rule detect, and why does it matter? -->

## MITRE ATT&CK Mapping
- **Tactic(s):** e.g., `attack.execution`
- **Technique(s):** e.g., `attack.t1059.001`

## Telemetry Requirements
- **Log Source:** e.g., Sysmon EID 1 (`windows/process_creation`), PowerShell EID 4104 (`windows/powershell`), or raw Linux `auditd` (`EXECVE`/`SYSCALL`)
- **Required Fields:** e.g., `Channel`, `EventID`, `Image`, `ParentImage`, `CommandLine` (or `type`, `a0`, `a1`, `exe`, `comm`)

## Operational Deployment Metadata
- **Deployment Ring:** `shadow` (recommended default) | `prod`
- **Schedule / Lookback:** e.g., every `5m` (with overlap)
- **Dedup / Throttle Keys:** e.g., `host`, `user`
- **Triage Runbook Reference:** <!-- Link or short triage steps -->

## Testing & Validation
- [ ] Passes `sigma check --fail-on-error` (valid Sigma specification)
- [ ] Passes `scripts/validate_metadata.py` (UUID, author, status, references, logsource, ATT&CK tags, operational metadata, paired fixture)
- [ ] Paired YAML fixture added under `tests/fixtures/` with **positive** (attack) and **negative** (benign) cases including realistic logsource fields
- [ ] Passes `pytest` (including **cross-rule negative regression** across shared logsources and post-pipeline validation)
- [ ] Compiles cleanly into Elastic ECS NDJSON & Splunk `savedsearches.conf` (`scripts/compile_rules.py`)

## False Positive & Evasion Notes
- **Expected False Positives:** <!-- Which admin tools, scripts, or IT workflows could trigger this? -->
- **Tuning Approach:** Externalized filter in `filters/` vs. inline exclusion (logged in `docs/tuning-log.md`)
- **Known Blind Spots / Evasions:** <!-- What wouldn't this rule catch (e.g., LOLBin variants, obfuscation)? -->
