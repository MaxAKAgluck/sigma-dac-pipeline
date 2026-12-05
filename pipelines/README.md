# pySigma Processing Pipelines (`pipelines/`)

Processing pipelines translate generic Sigma rule fields and log sources into your organization's real SIEM schema **without polluting the Sigma rules themselves**.

## Why This Matters
A generic Sigma rule checks `CommandLine` and `Image` under `logsource: {product: windows, category: process_creation}` (or `type: EXECVE`, `a0`, `a1` under `logsource: {product: linux, service: auditd}`).
- **Elastic (ECS):** Maps Windows Sysmon to `process.command_line`, `process.executable`, `event.code: 1`, and maps raw Linux `auditd` fields into Elastic's `auditd.data.*` / `event.module: auditd` fields.
- **Splunk (SPL + Sysmon):** Maps Windows Sysmon to `index=sysmon EventCode=1` with `CommandLine` / `Image`, and raw Linux `auditd` to `index=linux sourcetype=linux:audit`.
- **SQLite (Local Post-Pipeline Eval):** Uses `pySigma-pipeline-sysmon` + `pySigma-pipeline-windows` (and a custom `auditd` SQLite pipeline) to test translated queries locally against realistic telemetry fixtures.

In Step 4, we will author custom YAML processing pipelines here and chain them with `pySigma-pipeline-sysmon` / `pySigma-pipeline-windows` during compilation and post-pipeline testing.
