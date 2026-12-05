# Detection-as-Code Architecture

## Why Detection-as-Code?
In traditional SOCs, detection rules are edited directly inside a SIEM web UI. That causes:
- **No version history or peer review** (hard to know *why* an exclusion was added 6 months ago)
- **Vendor lock-in** (rules written directly in SPL or KQL cannot be migrated or shared cleanly)
- **Silent regressions** (editing a rule to suppress a false positive accidentally breaks detection of the real attack—or breaks another rule's behavior)

Detection-as-Code solves this by treating detection logic like production software: declarative source rules in Git, externalized tuning filters, automated behavioral & post-pipeline testing, and repeatable CI builds emitting deployable SIEM bundles.

## Pipeline Lifecycle

```mermaid
flowchart LR
    A["Author Sigma Rules\n(rules/*.yml + correlations)"] --> B["Syntax & Policy Gate\nsigma check --fail-on-error\n+ validate_metadata.py"]
    F["Externalized Filters\n(filters/*.yml)"] --> D
    B --> C["Fast Logic Tests\npytest: TP + TN +\ncross-rule TN regression"]
    C --> D["Processing Pipelines\n(pipelines/*.yml)\nApply filters & map schemas"]
    D --> E["Post-Pipeline Validation\nSQLite eval + zero-error\nElastic & Splunk compile"]
    E --> G["Deployable SIEM Bundles\nElastic ECS NDJSON +\nSplunk savedsearches.conf\n(dist/)"]
    B --> H["Maturity-Weighted\nATT&CK Navigator Layer\n(dist/)"]
    G --> I["Shadow Ring -> Prod\n(or optional Docker lab)"]
```

## Key Design Decisions

1. **Three Clean Sigma Layers (`rules/`, `filters/`, `pipelines/`):**
   - `rules/` holds pure, vendor-neutral detection logic (including `rules/correlations/` for multi-event sequences).
   - `filters/` holds org-specific global exclusions (e.g., SCCM, scanners) applied at compile time so core rules stay clean.
   - `pipelines/` translates generic Sigma fields and log sources into target SIEM schemas.
2. **Test Both Rule Logic AND Post-Pipeline Output:**
   - Testing raw Sigma YAML alone misses real-world DaC bugs: broken field mappings in `pipelines/`, bad Windows backslash escaping in Lucene, or missing `Channel`/`EventID` logsource constraints.
   - Every rule is verified against its own positive/negative fixtures, **all negative fixtures sharing the same `logsource`** (cross-rule regression), AND post-pipeline SQLite/backend compilation.
3. **Depth Over Breadth (2 Contrasting SIEMs + Raw Linux `auditd`):**
   - Instead of compiling near-duplicate Lucene to 3 SIEMs, we target **2 genuinely contrasting stacks**: **Elastic (ECS)** and **Splunk (SPL + Sysmon)**, emitting **deployable rule packages** (with `deployment_ring`, `schedule`, `dedup_by`, and runbook links)—not bare query strings.
   - For Linux, we target **raw `auditd` (`EXECVE` `a0`–`aN` & `SYSCALL`)** to confront real Linux telemetry quirks rather than idealized normalized logs.
4. **Maturity-Weighted ATT&CK Coverage:**
   - The ATT&CK Navigator layer colors techniques by highest rule maturity (`experimental` / `test` / `stable`) and embeds rule IDs in Navigator metadata rather than painting techniques green off a single experimental rule.
5. **Build Artifacts Never Committed:**
   - Compiled SIEM bundles and ATT&CK Navigator JSON live in `dist/` (git-ignored) and are published as GitHub Actions build artifacts.
