"""Validate compiled Elastic Lucene and EQL rules against a live Elasticsearch 8.x instance.

Workflow:
1. Wait for Elasticsearch HTTP readiness (`/_cluster/health`).
2. Create fresh ECS-aligned lab indices (`winlogbeat-lab`, `auditbeat-lab`).
3. Bulk-index positive, negative, cross-rule negative, filtered, logsource-guard, and
   multi-event correlation fixture documents with unique `lab_case_id` / `lab_seq_id` tags.
4. Execute the compiled queries from `dist/elastic/siem_rules.ndjson` (`/_search` Lucene
   `query_string`) and `dist/elastic/correlations.ndjson` (`/_eql/search` EQL `sequence`).
5. Exit non-zero if any rule syntax fails, misses a positive case, or false-positives.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import requests
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
RULES_DIR = REPO_ROOT / "rules"
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures"

WINLOG_INDEX = "winlogbeat-lab"
AUDIT_INDEX = "auditbeat-lab"


def build_winlog_index_body() -> dict[str, Any]:
    """Return ECS-aligned mapping for Windows Sysmon & PowerShell lab events.

    Windows text/path fields use a lowercase keyword normalizer so Lucene `query_string`
    wildcards match case-insensitively (e.g. `| iex` matching `*IEX*`), while `host.name`,
    `user.name`, `winlog.channel`, and `event.code` stay standard `keyword` fields for EQL.
    """
    ci_kw = {"type": "keyword", "normalizer": "lowercase_norm", "ignore_above": 8192}
    return {
        "settings": {
            "number_of_shards": 1,
            "number_of_replicas": 0,
            "analysis": {
                "normalizer": {
                    "lowercase_norm": {
                        "type": "custom",
                        "filter": ["lowercase"],
                    }
                }
            },
        },
        "mappings": {
            "properties": {
                "@timestamp": {"type": "date"},
                "lab_case_id": {"type": "keyword"},
                "lab_seq_id": {"type": "keyword"},
                "event.category": {"type": "keyword"},
                "event.code": {"type": "keyword"},
                "winlog.channel": {"type": "keyword"},
                "host.name": {"type": "keyword"},
                "user.name": {"type": "keyword"},
                "process.executable": ci_kw,
                "process.pe.original_file_name": ci_kw,
                "process.parent.executable": ci_kw,
                "process.command_line": ci_kw,
                "powershell.file.script_block_text": ci_kw,
                "file.path": ci_kw,
            }
        },
    }


def build_auditd_index_body() -> dict[str, Any]:
    """Return ECS-aligned mapping for raw Linux auditd lab events (case-sensitive keywords)."""
    kw = {"type": "keyword"}
    return {
        "settings": {
            "number_of_shards": 1,
            "number_of_replicas": 0,
        },
        "mappings": {
            "properties": {
                "@timestamp": {"type": "date"},
                "lab_case_id": kw,
                "event.category": kw,
                "event.module": kw,
                "auditd.message_type": kw,
                "auditd.data.argc": {"type": "integer"},
                "auditd.data.a0": kw,
                "auditd.data.a1": kw,
                "auditd.data.a2": kw,
                "auditd.data.a3": kw,
                "auditd.data.a4": kw,
                "process.executable": kw,
                "process.name": kw,
                "user.audit.id": kw,
                "user.id": kw,
                "host.name": kw,
            }
        },
    }


def fixture_event_to_ecs_doc(
    logsource: dict[str, Any],
    raw: dict[str, Any],
    *,
    timestamp: datetime,
    lab_case_id: str | None = None,
    lab_seq_id: str | None = None,
) -> tuple[str, dict[str, Any]]:
    """Convert a fixture event dict into (target_index, ECS document)."""
    product = logsource.get("product")
    category = logsource.get("category")
    service = logsource.get("service")

    doc: dict[str, Any] = {"@timestamp": timestamp.isoformat()}
    if lab_case_id:
        doc["lab_case_id"] = lab_case_id
    if lab_seq_id:
        doc["lab_seq_id"] = lab_seq_id

    if product == "windows" and category == "process_creation":
        doc.update(
            {
                "event.category": "process",
                "event.code": str(raw.get("EventID", "")),
                "winlog.channel": raw.get("Channel"),
                "host.name": raw.get("Computer"),
                "user.name": raw.get("User"),
                "process.executable": raw.get("Image"),
                "process.pe.original_file_name": raw.get("OriginalFileName"),
                "process.parent.executable": raw.get("ParentImage"),
                "process.command_line": raw.get("CommandLine"),
            }
        )
        return WINLOG_INDEX, {k: v for k, v in doc.items() if v is not None}

    if product == "windows" and category == "ps_script":
        doc.update(
            {
                "event.category": "process",
                "event.code": str(raw.get("EventID", "")),
                "winlog.channel": raw.get("Channel"),
                "host.name": raw.get("Computer"),
                "user.name": raw.get("User"),
                "powershell.file.script_block_text": raw.get("ScriptBlockText"),
                "file.path": raw.get("Path"),
            }
        )
        return WINLOG_INDEX, {k: v for k, v in doc.items() if v is not None}

    if product == "linux" and service == "auditd":
        doc.update(
            {
                "event.category": "process",
                "event.module": "auditd",
                "auditd.message_type": raw.get("type"),
                "auditd.data.argc": raw.get("argc"),
                "auditd.data.a0": raw.get("a0"),
                "auditd.data.a1": raw.get("a1"),
                "auditd.data.a2": raw.get("a2"),
                "auditd.data.a3": raw.get("a3"),
                "auditd.data.a4": raw.get("a4"),
                "process.executable": raw.get("exe"),
                "process.name": raw.get("comm"),
                "user.audit.id": raw.get("auid"),
                "user.id": raw.get("uid"),
                "host.name": raw.get("host"),
            }
        )
        return AUDIT_INDEX, {k: v for k, v in doc.items() if v is not None}

    raise ValueError(f"Unsupported fixture logsource: {logsource}")


def load_compiled_ndjson(path: Path) -> dict[str, dict[str, Any]]:
    """Load an NDJSON rule bundle indexed by `rule_id`."""
    rules: dict[str, dict[str, Any]] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        obj = json.loads(line)
        rule_id = str(obj.get("rule_id") or obj.get("id"))
        rules[rule_id] = obj
    return rules


def _wait_for_elasticsearch(es_url: str, timeout_seconds: int = 90) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_seconds
    last_error = ""
    while time.monotonic() < deadline:
        try:
            resp = requests.get(f"{es_url}/_cluster/health", timeout=5)
            if resp.status_code == 200:
                body = resp.json()
                if body.get("status") in {"green", "yellow"}:
                    return body
        except requests.RequestException as exc:
            last_error = str(exc)
        time.sleep(2)
    raise RuntimeError(
        f"Elasticsearch at {es_url} did not become ready in {timeout_seconds}s ({last_error})"
    )


def _recreate_index(es_url: str, index_name: str, body: dict[str, Any]) -> None:
    requests.delete(f"{es_url}/{index_name}", timeout=10)
    resp = requests.put(f"{es_url}/{index_name}", json=body, timeout=10)
    resp.raise_for_status()


def _bulk_index(es_url: str, docs: list[tuple[str, dict[str, Any]]]) -> None:
    if not docs:
        return
    lines: list[str] = []
    for index_name, doc in docs:
        lines.append(json.dumps({"index": {"_index": index_name}}))
        lines.append(json.dumps(doc))
    payload = "\n".join(lines) + "\n"
    resp = requests.post(
        f"{es_url}/_bulk?refresh=true",
        data=payload,
        headers={"Content-Type": "application/x-ndjson"},
        timeout=30,
    )
    resp.raise_for_status()
    body = resp.json()
    if body.get("errors"):
        failed = [item for item in body.get("items", []) if "error" in item.get("index", {})]
        raise RuntimeError(f"Bulk indexing errors: {failed[:3]}")


def _run_lucene_query(es_url: str, index_name: str, lucene_query: str, case_id: str) -> int:
    payload = {
        "query": {
            "bool": {
                "filter": [
                    {"term": {"lab_case_id": case_id}},
                    {"query_string": {"query": lucene_query}},
                ]
            }
        }
    }
    resp = requests.post(f"{es_url}/{index_name}/_search", json=payload, timeout=15)
    if resp.status_code != 200:
        raise RuntimeError(
            f"Elasticsearch Lucene query failed (HTTP {resp.status_code}): {resp.text}\n"
            f"Query: {lucene_query}"
        )
    return int(resp.json()["hits"]["total"]["value"])


def _run_eql_query(es_url: str, index_name: str, eql_query: str, seq_id: str) -> int:
    payload = {
        "query": eql_query,
        "filter": {"term": {"lab_seq_id": seq_id}},
        "timestamp_field": "@timestamp",
        "event_category_field": "event.category",
    }
    resp = requests.post(f"{es_url}/{index_name}/_eql/search", json=payload, timeout=15)
    if resp.status_code != 200:
        raise RuntimeError(
            f"Elasticsearch EQL query failed (HTTP {resp.status_code}): {resp.text}\n"
            f"Query: {eql_query}"
        )
    hits = resp.json().get("hits", {})
    return len(hits.get("sequences", []))


def validate_against_live_elastic(
    es_url: str, dist_dir: Path, report_path: Path | None = None
) -> dict[str, Any]:
    """Ingest all fixtures into Elasticsearch and validate compiled Lucene & EQL bundles."""
    es_url = es_url.rstrip("/")
    health = _wait_for_elasticsearch(es_url)
    print(
        f"[live-elastic] Connected to cluster `{health.get('cluster_name')}` "
        f"(status={health.get('status')})"
    )

    _recreate_index(es_url, WINLOG_INDEX, build_winlog_index_body())
    _recreate_index(es_url, AUDIT_INDEX, build_auditd_index_body())

    siem_rules = load_compiled_ndjson(dist_dir / "elastic" / "siem_rules.ndjson")
    corr_rules = load_compiled_ndjson(dist_dir / "elastic" / "correlations.ndjson")

    base_ts = datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC)
    docs_to_index: list[tuple[str, dict[str, Any]]] = []

    # Track checks: (rule_id, rule_name, index, query, case_id, label, expected_hits)
    lucene_checks: list[tuple[str, str, str, str, str, str, int]] = []
    # Track EQL checks: (rule_id, rule_name, query, seq_id, label, expected_hit)
    eql_checks: list[tuple[str, str, str, str, str, bool]] = []

    fixtures_by_ls: dict[tuple[Any, Any, Any], list[tuple[str, str, str, str]]] = {}
    parsed_det_fixtures: list[tuple[Path, dict[str, Any]]] = []

    case_counter = 0
    for fixture_path in sorted(FIXTURES_DIR.rglob("*.yml")):
        fixture = yaml.safe_load(fixture_path.read_text(encoding="utf-8"))
        if not isinstance(fixture, dict):
            continue

        rule_id = str(fixture["rule_id"])
        if fixture.get("type") == "correlation":
            corr_obj = corr_rules[rule_id]
            for seq_idx, seq in enumerate(fixture["positive_sequences"]):
                seq_id = f"corr-{rule_id[:8]}-pos-{seq_idx}"
                for ev in seq["events"]:
                    ts = base_ts + timedelta(seconds=int(ev["offset_seconds"]))
                    docs_to_index.append(
                        fixture_event_to_ecs_doc(
                            ev["logsource"], ev["data"], timestamp=ts, lab_seq_id=seq_id
                        )
                    )
                eql_checks.append(
                    (rule_id, corr_obj["name"], corr_obj["query"], seq_id, seq["name"], True)
                )

            for seq_idx, seq in enumerate(fixture["negative_sequences"]):
                seq_id = f"corr-{rule_id[:8]}-neg-{seq_idx}"
                for ev in seq["events"]:
                    ts = base_ts + timedelta(seconds=int(ev["offset_seconds"]))
                    docs_to_index.append(
                        fixture_event_to_ecs_doc(
                            ev["logsource"], ev["data"], timestamp=ts, lab_seq_id=seq_id
                        )
                    )
                eql_checks.append(
                    (rule_id, corr_obj["name"], corr_obj["query"], seq_id, seq["name"], False)
                )
            continue

        parsed_det_fixtures.append((fixture_path, fixture))
        rule_obj = siem_rules[rule_id]
        logsource = fixture["logsource"]
        ls_key = (logsource.get("product"), logsource.get("category"), logsource.get("service"))

        for case in fixture["positive_cases"]:
            case_counter += 1
            cid = f"case-{case_counter}"
            idx, doc = fixture_event_to_ecs_doc(
                logsource, case["event"], timestamp=base_ts, lab_case_id=cid
            )
            docs_to_index.append((idx, doc))
            lucene_checks.append(
                (rule_id, rule_obj["name"], idx, rule_obj["query"], cid, f"TP: {case['name']}", 1)
            )

        for case in fixture["negative_cases"]:
            case_counter += 1
            cid = f"case-{case_counter}"
            idx, doc = fixture_event_to_ecs_doc(
                logsource, case["event"], timestamp=base_ts, lab_case_id=cid
            )
            docs_to_index.append((idx, doc))
            lucene_checks.append(
                (rule_id, rule_obj["name"], idx, rule_obj["query"], cid, f"TN: {case['name']}", 0)
            )
            fixtures_by_ls.setdefault(ls_key, []).append(
                (fixture_path.stem, idx, cid, f"{fixture_path.stem}::{case['name']}")
            )

        for case in fixture.get("filtered_cases", []):
            case_counter += 1
            cid = f"case-{case_counter}"
            idx, doc = fixture_event_to_ecs_doc(
                logsource, case["event"], timestamp=base_ts, lab_case_id=cid
            )
            docs_to_index.append((idx, doc))
            lucene_checks.append(
                (
                    rule_id,
                    rule_obj["name"],
                    idx,
                    rule_obj["query"],
                    cid,
                    f"FILTERED: {case['name']}",
                    0,
                )
            )

        if logsource.get("product") == "windows":
            case_counter += 1
            cid = f"case-{case_counter}"
            mutated = dict(fixture["positive_cases"][0]["event"])
            mutated["EventID"] = 9999
            idx, doc = fixture_event_to_ecs_doc(
                logsource, mutated, timestamp=base_ts, lab_case_id=cid
            )
            docs_to_index.append((idx, doc))
            lucene_checks.append(
                (
                    rule_id,
                    rule_obj["name"],
                    idx,
                    rule_obj["query"],
                    cid,
                    "GUARD: wrong event.code=9999",
                    0,
                )
            )

    # Cross-rule negative checks on shared logsources
    for fixture_path, fixture in parsed_det_fixtures:
        rule_id = str(fixture["rule_id"])
        rule_obj = siem_rules[rule_id]
        logsource = fixture["logsource"]
        ls_key = (logsource.get("product"), logsource.get("category"), logsource.get("service"))
        for source_stem, idx, cid, label in fixtures_by_ls.get(ls_key, []):
            if source_stem != fixture_path.stem:
                lucene_checks.append(
                    (
                        rule_id,
                        rule_obj["name"],
                        idx,
                        rule_obj["query"],
                        cid,
                        f"CROSS-TN: {label}",
                        0,
                    )
                )

    _bulk_index(es_url, docs_to_index)
    print(f"[live-elastic] Indexed {len(docs_to_index)} ECS fixture document(s)")

    failures: list[str] = []
    results: list[dict[str, Any]] = []

    for rule_id, rule_name, idx, query, cid, label, expected in lucene_checks:
        actual = _run_lucene_query(es_url, idx, query, cid)
        passed = actual == expected
        results.append(
            {
                "engine": "lucene",
                "rule_id": rule_id,
                "rule_name": rule_name,
                "case": label,
                "expected": expected,
                "actual": actual,
                "passed": passed,
            }
        )
        if not passed:
            failures.append(
                f"[LUCENE FAIL] {rule_name} | {label}: expected {expected} hit(s), got {actual}"
            )

    for rule_id, rule_name, query, seq_id, label, expected_hit in eql_checks:
        actual_seqs = _run_eql_query(es_url, WINLOG_INDEX, query, seq_id)
        passed = (actual_seqs >= 1) if expected_hit else (actual_seqs == 0)
        results.append(
            {
                "engine": "eql",
                "rule_id": rule_id,
                "rule_name": rule_name,
                "case": label,
                "expected_match": expected_hit,
                "actual_sequences": actual_seqs,
                "passed": passed,
            }
        )
        if not passed:
            failures.append(
                f"[EQL FAIL] {rule_name} | {label}: expected match={expected_hit}, "
                f"got {actual_seqs} sequence(s)"
            )

    report = {
        "cluster_name": health.get("cluster_name"),
        "documents_indexed": len(docs_to_index),
        "lucene_checks": len(lucene_checks),
        "eql_checks": len(eql_checks),
        "failures": failures,
        "results": results,
    }
    if report_path is not None:
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(
        f"[live-elastic] Completed {len(lucene_checks)} Lucene check(s) and "
        f"{len(eql_checks)} EQL sequence check(s) — {len(failures)} failure(s)."
    )
    if failures:
        for msg in failures:
            print(f"  - {msg}")
        raise RuntimeError(f"Live Elasticsearch validation failed with {len(failures)} error(s)")

    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Execute compiled Elastic Lucene and EQL bundles against live Elasticsearch."
    )
    parser.add_argument(
        "--es-url",
        default="http://localhost:9200",
        help="Elasticsearch base URL (default: http://localhost:9200).",
    )
    parser.add_argument(
        "--dist",
        type=Path,
        default=REPO_ROOT / "dist",
        help="Directory containing compiled Elastic bundles (default: dist/).",
    )
    parser.add_argument(
        "--report",
        type=Path,
        default=REPO_ROOT / "dist" / "live-elastic-report.json",
        help="Path to write JSON validation report.",
    )
    args = parser.parse_args(argv)

    try:
        validate_against_live_elastic(args.es_url, args.dist, args.report)
    except Exception as exc:  # noqa: BLE001
        print(f"[live-elastic] ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
