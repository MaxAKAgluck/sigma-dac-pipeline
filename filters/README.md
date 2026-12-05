# Externalized Sigma Filter Rules (`filters/`)

In mature Detection-as-Code repositories, environment-specific false-positive exclusions are **decoupled from core detection rules** using [Sigma Filter rules](https://sigmahq.io/docs/basics/filters.html).

## Why Externalize Filters?
- **Clean core rules (`rules/`):** Detection logic stays focused on attacker tradecraft and remains shareable across environments.
- **Centralized org tuning (`filters/`):** Noise from legitimate IT/security tools (e.g., SCCM/Intune `CcmExec.exe`, vulnerability scanners, Ansible automation) is suppressed in one auditable place and applied at compile time.
- **Regression safety:** Every filter added here should be accompanied by:
  1. A true-negative test case in `tests/fixtures/` proving the benign tool no longer alerts.
  2. An entry in `docs/tuning-log.md` documenting the accepted blind spot / residual evasion risk.

In Step 4, we will author an externalized Sigma filter rule here and apply it during `scripts/compile_rules.py` compilation.
