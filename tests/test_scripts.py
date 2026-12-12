"""Unit tests for Detection-as-Code automation tooling under `scripts/`.

Verifies:
- `validate_metadata.py` passes on the real repo AND reliably fails on bad UUIDs,
  duplicate IDs, bad dates, legacy/invalid ATT&CK tags, missing metadata, missing fixtures,
  filter/rule logsource mismatches, `group_by` typos, and dangling references.
- `compile_rules.py` emits valid Elastic ECS NDJSON (zero empty Lucene `()` regex groups,
  explicit `event.code` guards), importable Elastic EQL correlation NDJSON (`sequence by`,
  `with maxspan=5m`, `host.name`, `enabled: false`), and Splunk `savedsearches.conf`
  (`EventCode=1`, `EventCode=4104`, `-11m` correlation lookback).
- `generate_attack_layer.py` scores disabled `shadow` rules distinctly from active `prod`
  rules (`shadow` < `prod/experimental` < `prod/test` < `prod/stable`).
"""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from compile_rules import compile_repo  # noqa: E402
from generate_attack_layer import build_attack_layer, write_attack_layer  # noqa: E402
from validate_metadata import validate_repo  # noqa: E402


def _copy_repo_to_tmp(tmp_path: Path) -> Path:
    dest = tmp_path / "repo"
    for folder in ("rules", "filters", "pipelines", "docs"):
        shutil.copytree(REPO_ROOT / folder, dest / folder)
    shutil.copytree(REPO_ROOT / "tests" / "fixtures", dest / "tests" / "fixtures")
    return dest


def test_expected_scripts_exist() -> None:
    """Sanity check that core pipeline scripts are present."""
    for script_name in (
        "validate_metadata.py",
        "compile_rules.py",
        "generate_attack_layer.py",
    ):
        assert (SCRIPTS_DIR / script_name).is_file(), f"Missing script: {script_name}"


def test_validate_metadata_passes_on_real_repo() -> None:
    errors = validate_repo(REPO_ROOT)
    assert errors == [], f"Unexpected metadata validation errors: {errors}"


def test_validate_metadata_rejects_invalid_uuid_date_and_legacy_attack_tag(
    tmp_path: Path,
) -> None:
    repo = _copy_repo_to_tmp(tmp_path)
    rule_path = repo / "rules" / "windows" / "powershell" / "posh_ps_amsi_bypass_patching.yml"
    data = yaml.safe_load(rule_path.read_text(encoding="utf-8"))
    data["id"] = "not-a-valid-uuid"
    data["date"] = "not-a-date"
    data["tags"] = ["attack.defense_evasion", "attack.t1562.001"]
    rule_path.write_text(yaml.safe_dump(data), encoding="utf-8")

    errors = validate_repo(repo)
    joined = "\n".join(errors)
    assert "UUIDv4" in joined
    assert "ISO date" in joined
    assert "invalid MITRE ATT&CK" in joined


def test_validate_metadata_rejects_duplicate_rule_id(tmp_path: Path) -> None:
    repo = _copy_repo_to_tmp(tmp_path)
    r1 = repo / "rules" / "windows" / "powershell" / "posh_ps_amsi_bypass_patching.yml"
    r2 = repo / "rules" / "linux" / "auditd" / "auditd_lnx_suid_sgid_chmod.yml"
    d1 = yaml.safe_load(r1.read_text(encoding="utf-8"))
    d2 = yaml.safe_load(r2.read_text(encoding="utf-8"))
    d2["id"] = d1["id"]
    r2.write_text(yaml.safe_dump(d2), encoding="utf-8")

    errors = validate_repo(repo)
    assert any("duplicate rule `id`" in err for err in errors)


def test_validate_metadata_rejects_missing_fixture_and_deployment(tmp_path: Path) -> None:
    repo = _copy_repo_to_tmp(tmp_path)
    fixture_path = (
        repo / "tests" / "fixtures" / "linux" / "auditd" / "auditd_lnx_suid_sgid_chmod.yml"
    )
    fixture_path.unlink()

    rule_path = repo / "rules" / "linux" / "auditd" / "auditd_lnx_suid_sgid_chmod.yml"
    data = yaml.safe_load(rule_path.read_text(encoding="utf-8"))
    del data["deployment"]
    del data["references"]
    rule_path.write_text(yaml.safe_dump(data), encoding="utf-8")

    errors = validate_repo(repo)
    joined = "\n".join(errors)
    assert "missing paired fixture" in joined
    assert "deployment" in joined
    assert "references" in joined


def test_validate_metadata_rejects_filter_logsource_mismatch_and_group_by_typo(
    tmp_path: Path,
) -> None:
    repo = _copy_repo_to_tmp(tmp_path)
    flt_path = repo / "filters" / "filter_win_sccm_powershell.yml"
    flt = yaml.safe_load(flt_path.read_text(encoding="utf-8"))
    flt["logsource"] = {"product": "linux", "service": "auditd"}
    flt_path.write_text(yaml.safe_dump(flt), encoding="utf-8")

    corr_path = repo / "rules" / "correlations" / "corr_win_powershell_cradle_then_amsi_bypass.yml"
    corr = yaml.safe_load(corr_path.read_text(encoding="utf-8"))
    corr["correlation"]["group_by"] = ["Computer"]
    corr["correlation"]["type"] = "bogus_type"
    corr_path.write_text(yaml.safe_dump(corr), encoding="utf-8")

    errors = validate_repo(repo)
    joined = "\n".join(errors)
    assert "filter `logsource` does not match target rule" in joined
    assert "use `group-by`" in joined
    assert "`correlation.type` must be one of" in joined


def test_validate_metadata_rejects_dangling_filter_and_correlation_refs(tmp_path: Path) -> None:
    repo = _copy_repo_to_tmp(tmp_path)
    flt_path = repo / "filters" / "filter_win_sccm_powershell.yml"
    flt = yaml.safe_load(flt_path.read_text(encoding="utf-8"))
    flt["filter"]["rules"] = ["11111111-1111-4111-8111-111111111111"]
    flt_path.write_text(yaml.safe_dump(flt), encoding="utf-8")

    corr_path = repo / "rules" / "correlations" / "corr_win_powershell_cradle_then_amsi_bypass.yml"
    corr = yaml.safe_load(corr_path.read_text(encoding="utf-8"))
    corr["correlation"]["rules"].append("22222222-2222-4222-8222-222222222222")
    corr_path.write_text(yaml.safe_dump(corr), encoding="utf-8")

    errors = validate_repo(repo)
    joined = "\n".join(errors)
    assert "filter references unknown rule" in joined
    assert "correlation references unknown rule" in joined


def test_compile_rules_emits_valid_elastic_and_splunk_bundles(tmp_path: Path) -> None:
    out_dir = tmp_path / "dist"
    manifest = compile_repo(REPO_ROOT, out_dir)

    assert manifest["detection_rules_compiled"] == 4
    assert manifest["correlation_rules_compiled"] == 1
    assert manifest["external_filters_applied"] == 1
    assert "\\" not in manifest["targets"]["elastic"]["siem_rules_ndjson"]

    # 1. Verify Elastic Detection Engine single-event NDJSON
    ndjson_path = out_dir / "elastic" / "siem_rules.ndjson"
    lines = [line for line in ndjson_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(lines) == 4
    elastic_objs = [json.loads(line) for line in lines]
    combined_elastic_queries = "\n".join(obj["query"] for obj in elastic_objs)

    assert "process.command_line" in combined_elastic_queries
    assert "auditd.data.a0" in combined_elastic_queries
    assert "auditd.data.a4" in combined_elastic_queries
    assert "event.code:1" in combined_elastic_queries
    assert "event.code:4104" in combined_elastic_queries
    assert "CcmExec.exe" in combined_elastic_queries
    assert "()" not in combined_elastic_queries, (
        "Empty regex group `()` is invalid in Apache Lucene"
    )
    for obj in elastic_objs:
        assert obj["enabled"] is False
        assert "ring:shadow" in obj["tags"]
        assert obj["from"] == "now-6m"
        assert obj["name"].startswith("[SHADOW] ")

    # 2. Verify importable Elastic EQL correlation NDJSON
    corr_ndjson = (out_dir / "elastic" / "correlations.ndjson").read_text(encoding="utf-8")
    corr_objs = [json.loads(line) for line in corr_ndjson.splitlines() if line.strip()]
    assert len(corr_objs) == 1
    corr_obj = corr_objs[0]
    assert corr_obj["rule_id"] == "8d5c2a19-4f7e-4b63-9c1a-7e3d5f8b2a14"
    assert corr_obj["type"] == "eql"
    assert corr_obj["enabled"] is False
    assert corr_obj["name"].startswith("[SHADOW] ")
    assert corr_obj["from"] == "now-11m"
    assert "sequence by host.name, user.name with maxspan=5m" in corr_obj["query"]

    # 3. Verify Splunk savedsearches.conf
    splunk_conf = (out_dir / "splunk" / "savedsearches.conf").read_text(encoding="utf-8")
    assert 'index="win_sysmon"' in splunk_conf
    assert 'index="win_powershell"' in splunk_conf
    assert "EventCode=1" in splunk_conf
    assert "EventCode=4104" in splunk_conf
    assert "EventID=" not in splunk_conf, "Splunk pipeline must map Sysmon EventID -> EventCode"
    assert 'index="linux"' in splunk_conf
    assert 'sourcetype="linux:audit"' in splunk_conf
    assert "CcmExec.exe" in splunk_conf
    assert "| multisearch" in splunk_conf
    assert "dispatch.earliest_time = -11m" in splunk_conf
    assert "enableSched = 0" in splunk_conf
    assert "alert.suppress = 1" in splunk_conf
    for expected_stanza in (
        "[[SHADOW] PowerShell Suspicious Download and Execution Cradle]",
        "[[SHADOW] PowerShell Encoded Command Execution with Suspicious Flags]",
        "[[SHADOW] PowerShell AMSI Bypass via Reflection or Memory Patching]",
        "[[SHADOW] Linux SUID or SGID Bit Assignment via Chmod]",
        "[[SHADOW] PowerShell Download Cradle Followed by AMSI Bypass on Same Host]",
    ):
        assert expected_stanza in splunk_conf


def test_generate_attack_layer_distinguishes_shadow_from_prod_maturity(tmp_path: Path) -> None:
    out_file = tmp_path / "layer.json"
    layer = write_attack_layer(REPO_ROOT, out_file)

    assert out_file.is_file()
    assert layer["domain"] == "enterprise-attack"
    assert layer["versions"]["navigator"] == "4.5"

    # All rules currently start in `ring: shadow` -> score 1 (slate), never masquerading as prod.
    by_id = {t["techniqueID"]: t for t in layer["techniques"]}
    assert by_id["T1059.001"]["score"] == 1
    assert by_id["T1059.001"]["color"] == "#94a3b8"
    assert by_id["T1548.001"]["score"] == 1
    assert by_id["T1548.001"]["color"] == "#94a3b8"

    # Promoting a rule to `ring: prod` + `status: stable` must raise its score to 4 (green).
    repo = _copy_repo_to_tmp(tmp_path)
    auditd_rule = repo / "rules" / "linux" / "auditd" / "auditd_lnx_suid_sgid_chmod.yml"
    data = yaml.safe_load(auditd_rule.read_text(encoding="utf-8"))
    data["status"] = "stable"
    data["deployment"]["ring"] = "prod"
    auditd_rule.write_text(yaml.safe_dump(data), encoding="utf-8")

    promoted_layer = build_attack_layer(repo)
    promoted_by_id = {t["techniqueID"]: t for t in promoted_layer["techniques"]}
    assert promoted_by_id["T1548.001"]["score"] == 4
    assert promoted_by_id["T1548.001"]["color"] == "#22c55e"


def test_live_elastic_lab_helpers_build_valid_mappings_and_docs(tmp_path: Path) -> None:
    lab_dir = REPO_ROOT / "lab"
    if str(lab_dir) not in sys.path:
        sys.path.insert(0, str(lab_dir))

    from datetime import UTC, datetime  # noqa: PLC0415

    from validate_live_elastic import (  # noqa: PLC0415
        AUDIT_INDEX,
        WINLOG_INDEX,
        build_auditd_index_body,
        build_winlog_index_body,
        fixture_event_to_ecs_doc,
        load_compiled_ndjson,
    )

    win_body = build_winlog_index_body()
    assert "lowercase_norm" in win_body["settings"]["analysis"]["normalizer"]
    assert win_body["mappings"]["properties"]["@timestamp"]["type"] == "date"

    audit_body = build_auditd_index_body()
    assert audit_body["mappings"]["properties"]["auditd.data.a4"]["type"] == "keyword"

    idx, doc = fixture_event_to_ecs_doc(
        {"product": "windows", "category": "process_creation"},
        {"EventID": 1, "Channel": "Microsoft-Windows-Sysmon/Operational", "CommandLine": "iex"},
        timestamp=datetime(2026, 12, 12, 12, 0, tzinfo=UTC),
        lab_case_id="case-1",
    )
    assert idx == WINLOG_INDEX
    assert doc["event.code"] == "1"
    assert doc["event.category"] == "process"

    idx_a, doc_a = fixture_event_to_ecs_doc(
        {"product": "linux", "service": "auditd"},
        {"type": "EXECVE", "a0": "/usr/bin/chmod", "a1": "4755"},
        timestamp=datetime(2026, 12, 12, 12, 0, tzinfo=UTC),
        lab_case_id="case-2",
    )
    assert idx_a == AUDIT_INDEX
    assert doc_a["auditd.data.a1"] == "4755"

    out_dir = tmp_path / "dist"
    compile_repo(REPO_ROOT, out_dir)
    siem_rules = load_compiled_ndjson(out_dir / "elastic" / "siem_rules.ndjson")
    corr_rules = load_compiled_ndjson(out_dir / "elastic" / "correlations.ndjson")
    assert len(siem_rules) == 4
    assert len(corr_rules) == 1
