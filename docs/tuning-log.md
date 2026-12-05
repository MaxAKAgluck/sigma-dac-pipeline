# False-Positive Tuning Log

Real detection engineering is rarely "write rule, done." This log tracks iterative tuning decisions—documenting **what noise occurred**, **whether it was handled via an externalized Sigma filter (`filters/`) or inline rule refinement**, and **what evasion risk was accepted**.

## Choosing Where to Tune
- **Use an externalized Sigma filter (`filters/`):** For environment-specific benign tools (SCCM/Intune `CcmExec.exe`, EDR agents, vulnerability scanners, Ansible) so core rules stay vendor- and org-agnostic.
- **Use an inline `filter_*` block (`rules/`):** Only when the exclusion is universally true across all environments (i.e., fixing an overly broad detection condition).

---

## Tuning Case Studies

### [2026-12-05] Rule: `proc_creation_win_powershell_download_cradle.yml` (`9c4e7f2a-3b8d-4e1a-9f6c-2d5b8a1e4c73`)
- **Triggering Benign Activity:** Microsoft Endpoint Configuration Manager (`C:\Windows\CCM\CcmExec.exe`) running as `NT AUTHORITY\SYSTEM` executes compliance inventory cradles fetching scripts from `https://sccm.corp.internal/scripts/compliance_check.ps1` via `IEX (New-Object Net.WebClient).DownloadString(...)`.
- **Root Cause:** The base detection rule intentionally flags any PowerShell process combining a download primitive with `IEX`, because that tradecraft is inherently high-risk outside narrowly scoped enterprise automation.
- **Tuning Mechanism:** Added externalized Sigma filter `filters/filter_win_sccm_powershell.yml` (`3f8d1a2e-6c4b-4f90-a7d2-1e5c8b3a9f04`) requiring **all three** constraints simultaneously:
  1. `ParentImage|endswith: '\CCM\CcmExec.exe'`
  2. `User: 'NT AUTHORITY\SYSTEM'`
  3. `CommandLine|contains: 'https://sccm.corp.internal/scripts/'`
  Added a dedicated `filtered_cases` regression test in `tests/fixtures/windows/process_creation/proc_creation_win_powershell_download_cradle.yml` asserting the base rule matches, while the filtered/compiled rule suppresses it.
- **Accepted Blind Spot / Residual Risk:**
  - If an adversary already has SYSTEM/admin privileges and **injects into `CcmExec.exe`** *and* hosts a payload behind a URL containing `https://sccm.corp.internal/scripts/` (e.g., via compromised SCCM server or URL query-string smuggling), this specific process-creation rule would be suppressed.
  - **Compensating Controls:** PowerShell Script Block Logging (`posh_ps_amsi_bypass_patching.yml`) still inspects executed script content independently of parent process, and SCCM server integrity + process injection detections (`CreateRemoteThread`, EID 8) cover the upstream compromise.
- **Verification:** Re-ran `pytest` — all 3 positive attack cradles still alert; the `CcmExec.exe` compliance event is suppressed after filter application; cross-rule negative regression suite remains 100% quiet.
