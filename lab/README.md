# Live Elasticsearch validation lab (`lab/`)

Local unit tests (`pytest`) run fast in Python with `SigmaMatcher` and SQLite, so you do not need Docker installed to develop rules. To test the compiled Elastic Lucene queries and EQL sequences against a real Elasticsearch 8.x engine, this folder pairs with `.github/workflows/live-elastic-lab.yml`.

## How it works

1. GitHub Actions starts a single-node `elasticsearch:8.17.0` service container on `ubuntu-latest` (`xpack.security.enabled=false`, 512 MB JVM heap).
2. The workflow compiles `dist/elastic/siem_rules.ndjson` and `dist/elastic/correlations.ndjson` with `scripts/compile_rules.py`.
3. `lab/validate_live_elastic.py` creates `winlogbeat-lab` and `auditbeat-lab` indices with ECS field mappings, bulk-indexes the YAML fixture events, and executes every compiled Lucene query (`/_search`) and EQL `sequence by` query (`/_eql/search`).
4. The script fails the workflow if Elasticsearch rejects a query syntax (for example, an invalid Apache Lucene regex), misses a positive case, or triggers on a negative or SCCM-filtered case. It also writes a JSON summary to `dist/live-elastic-report.json` and uploads it as a workflow artifact.

## Running it

- **In GitHub Actions (no local Docker required):** Push to `main`, open a PR, or go to the **Actions** tab, select **Live Elasticsearch Lab**, and click **Run workflow**.
- **Locally (if you install Docker later):** Point `lab/validate_live_elastic.py --es-url http://localhost:9200` at any local single-node Elasticsearch 8.x container after running `python scripts/compile_rules.py --output dist/`.

## Index mapping note

`build_winlog_index_body()` attaches a `lowercase` keyword normalizer to Windows text and path fields (`process.command_line`, `process.executable`, `process.parent.executable`, `process.pe.original_file_name`, `powershell.file.script_block_text`) so Lucene `query_string` wildcards behave case-insensitively like Windows. Linux `auditd` fields stay case-sensitive `keyword` fields.
