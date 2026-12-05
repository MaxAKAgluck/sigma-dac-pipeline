"""Behavioral, cross-rule regression, post-pipeline, and correlation tests for Sigma rules.

Test layers:
1. Fast Sigma engine matching (`SigmaMatcher`): positive cases, negative cases, cross-rule
   negative regressions across shared logsources (asserting >=1 real cross-rule pair), and
   externalized `filters/` verification.
2. Post-pipeline SQLite execution (`sqliteBackend` + `sysmon_pipeline` + `windows_logsource`):
   runs compiled SQL queries against an in-memory SQLite `logs` table using RE2 `REGEXP`,
   verifying `Channel`/`EventID` logsource guards and query escaping.
3. Post-pipeline Elastic ECS matching (`SigmaMatcher` with `build_elastic_pipeline`):
   evaluates ECS-mapped events (`process.command_line`, `auditd.data.a0`, `event.code`,
   `winlog.channel`) AND enforces negative logsource guards (`event.code=9999` / wrong channel).
4. Multi-event correlation testing (`SigmaMatcher`): replays timestamped event sequences to
   verify `group-by` host+user isolation, `temporal_ordered` sequence ordering, filter
   interaction, and `timespan` windowing.
"""

from __future__ import annotations

import sqlite3
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import re2
import yaml
from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection
from sigma.correlations import SigmaCorrelationRule
from sigma.matching import Event, EventLogSource, SigmaMatcher
from sigma.pipelines.sysmon import sysmon_pipeline
from sigma.pipelines.windows import windows_logsource_pipeline
from sigma.rule import SigmaRule

REPO_ROOT = Path(__file__).resolve().parent.parent
RULES_DIR = REPO_ROOT / "rules"
FILTERS_DIR = REPO_ROOT / "filters"
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures"

if str(REPO_ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "scripts"))

from compile_rules import build_elastic_pipeline  # noqa: E402


def _load_yaml(path: Path) -> dict[str, Any]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(data, dict), f"Expected YAML dict in {path}"
    return data


def _discover_detection_pairs() -> list[tuple[Path, Path]]:
    pairs: list[tuple[Path, Path]] = []
    for rule_path in sorted(RULES_DIR.rglob("*.yml")):
        raw = _load_yaml(rule_path)
        if "correlation" in raw:
            continue
        rel = rule_path.relative_to(RULES_DIR)
        pairs.append((rule_path, FIXTURES_DIR / rel))
    return pairs


def _discover_correlation_pairs() -> list[tuple[Path, Path]]:
    pairs: list[tuple[Path, Path]] = []
    for rule_path in sorted(RULES_DIR.rglob("*.yml")):
        raw = _load_yaml(rule_path)
        if "correlation" not in raw:
            continue
        rel = rule_path.relative_to(RULES_DIR)
        pairs.append((rule_path, FIXTURES_DIR / rel))
    return pairs


def _make_event(
    logsource: dict[str, Any], data: dict[str, Any], ts: datetime | None = None
) -> Event:
    return Event(
        timestamp=ts or datetime(2026, 12, 5, 12, 0, 0, tzinfo=UTC),
        logsource=EventLogSource(
            category=logsource.get("category"),
            product=logsource.get("product"),
            service=logsource.get("service"),
        ),
        data=data,
    )


def _load_filtered_single_rule(rule_path: Path) -> SigmaCollection:
    paths = [str(rule_path)]
    if FILTERS_DIR.is_dir() and any(FILTERS_DIR.rglob("*.yml")):
        paths.append(str(FILTERS_DIR))
    return SigmaCollection.load_ruleset(paths)


def _sqlite_matches(sql_query: str, event: dict[str, Any]) -> bool:
    """Execute a pySigma-generated SQLite query against a single event row using RE2."""
    conn = sqlite3.connect(":memory:")

    def _re2_match(pattern: str | None, value: Any) -> int:
        if pattern is None or value is None:
            return 0
        return 1 if re2.search(pattern, str(value)) is not None else 0

    conn.create_function("REGEXP", 2, _re2_match)

    base_columns: dict[str, str] = {
        "Channel": "TEXT COLLATE NOCASE",
        "EventID": "INTEGER",
        "Computer": "TEXT COLLATE NOCASE",
        "User": "TEXT COLLATE NOCASE",
        "Image": "TEXT COLLATE NOCASE",
        "OriginalFileName": "TEXT COLLATE NOCASE",
        "ParentImage": "TEXT COLLATE NOCASE",
        "CommandLine": "TEXT COLLATE NOCASE",
        "ScriptBlockText": "TEXT COLLATE NOCASE",
        "Path": "TEXT COLLATE NOCASE",
        "type": "TEXT COLLATE NOCASE",
        "argc": "INTEGER",
        "a0": "TEXT COLLATE NOCASE",
        "a1": "TEXT COLLATE NOCASE",
        "a2": "TEXT COLLATE NOCASE",
        "a3": "TEXT COLLATE NOCASE",
        "a4": "TEXT COLLATE NOCASE",
        "a5": "TEXT COLLATE NOCASE",
        "exe": "TEXT COLLATE NOCASE",
        "comm": "TEXT COLLATE NOCASE",
        "auid": "TEXT COLLATE NOCASE",
        "uid": "TEXT COLLATE NOCASE",
        "host": "TEXT COLLATE NOCASE",
    }
    for key, val in event.items():
        if key not in base_columns:
            base_columns[key] = "INTEGER" if isinstance(val, int) else "TEXT COLLATE NOCASE"

    col_defs = ", ".join(f'"{k}" {t}' for k, t in base_columns.items())
    conn.execute(f"CREATE TABLE logs ({col_defs})")

    cols = list(event.keys())
    placeholders = ", ".join("?" for _ in cols)
    col_names = ", ".join(f'"{c}"' for c in cols)
    conn.execute(
        f"INSERT INTO logs ({col_names}) VALUES ({placeholders})", [event[c] for c in cols]
    )

    rows = conn.execute(sql_query).fetchall()
    conn.close()
    return len(rows) > 0


def _to_ecs_event(logsource: dict[str, Any], raw: dict[str, Any]) -> dict[str, Any]:
    """Map raw fixture fields to Elastic ECS field names to test post-pipeline matching."""
    product = logsource.get("product")
    category = logsource.get("category")
    service = logsource.get("service")

    if product == "windows" and category == "process_creation":
        return {
            "event.code": str(raw.get("EventID")),
            "winlog.channel": raw.get("Channel"),
            "host.name": raw.get("Computer"),
            "user.name": raw.get("User"),
            "process.executable": raw.get("Image"),
            "process.pe.original_file_name": raw.get("OriginalFileName"),
            "process.parent.executable": raw.get("ParentImage"),
            "process.command_line": raw.get("CommandLine"),
        }
    if product == "windows" and category == "ps_script":
        return {
            "event.code": str(raw.get("EventID")),
            "winlog.channel": raw.get("Channel"),
            "host.name": raw.get("Computer"),
            "user.name": raw.get("User"),
            "powershell.file.script_block_text": raw.get("ScriptBlockText"),
            "file.path": raw.get("Path"),
        }
    if product == "linux" and service == "auditd":
        return {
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
    return dict(raw)


def test_repository_skeleton_exists() -> None:
    """Sanity check that core Detection-as-Code directories exist."""
    for directory in (
        "rules",
        "rules/correlations",
        "filters",
        "pipelines",
        "tests/fixtures",
        "scripts",
        "docs",
        "lab",
    ):
        assert (REPO_ROOT / directory).is_dir(), f"Missing expected directory: {directory}"


DETECTION_PAIRS = _discover_detection_pairs()
CORRELATION_PAIRS = _discover_correlation_pairs()


@pytest.mark.parametrize(
    ("rule_path", "fixture_path"),
    DETECTION_PAIRS,
    ids=[p[0].stem for p in DETECTION_PAIRS],
)
def test_sigma_rule_behavioral_positive_negative_and_filters(
    rule_path: Path, fixture_path: Path
) -> None:
    """Layer 1: Verify TP hits, TN non-hits, and externalized filter suppression."""
    fixture = _load_yaml(fixture_path)
    logsource = fixture["logsource"]

    raw_col = SigmaCollection.load_ruleset([str(rule_path)])
    raw_matcher = SigmaMatcher(raw_col)

    filtered_col = _load_filtered_single_rule(rule_path)
    filtered_matcher = SigmaMatcher(filtered_col)

    for case in fixture["positive_cases"]:
        ev = _make_event(logsource, case["event"])
        assert raw_matcher.match(ev), f"Raw rule MISSED positive case: {case['name']}"
        assert filtered_matcher.match(ev), f"Filtered rule MISSED positive case: {case['name']}"

    for case in fixture["negative_cases"]:
        ev = _make_event(logsource, case["event"])
        assert not raw_matcher.match(ev), f"Raw rule FALSE-POSITIVED on: {case['name']}"
        assert not filtered_matcher.match(ev), f"Filtered rule FALSE-POSITIVED on: {case['name']}"

    for case in fixture.get("filtered_cases", []):
        ev = _make_event(logsource, case["event"])
        assert raw_matcher.match(ev), (
            f"Filtered case `{case['name']}` did not trigger raw base rule (test would be vacuous)"
        )
        assert not filtered_matcher.match(ev), (
            f"Externalized filter `{case['filter_id']}` failed to suppress: {case['name']}"
        )


def test_cross_rule_negative_regression() -> None:
    """Every rule must stay quiet on ALL benign fixtures sharing the same logsource."""
    negatives_by_ls: dict[tuple[Any, Any, Any], list[tuple[str, str, dict[str, Any]]]] = {}
    for _, fixture_path in DETECTION_PAIRS:
        fixture = _load_yaml(fixture_path)
        ls = fixture["logsource"]
        key = (ls.get("product"), ls.get("category"), ls.get("service"))
        for case in fixture["negative_cases"]:
            negatives_by_ls.setdefault(key, []).append(
                (fixture_path.stem, f"{fixture_path.stem}::{case['name']}", case["event"])
            )

    cross_pairs_tested = 0
    for rule_path, fixture_path in DETECTION_PAIRS:
        fixture = _load_yaml(fixture_path)
        ls = fixture["logsource"]
        key = (ls.get("product"), ls.get("category"), ls.get("service"))
        matcher = SigmaMatcher(_load_filtered_single_rule(rule_path))

        for source_stem, label, event_data in negatives_by_ls.get(key, []):
            if source_stem != rule_path.stem:
                cross_pairs_tested += 1
            matches = matcher.match(_make_event(ls, event_data))
            assert not matches, (
                f"Cross-rule regression: `{rule_path.stem}` false-positived on `{label}`"
            )

    assert cross_pairs_tested > 0, "Expected at least one shared-logsource cross-rule test pair"


@pytest.mark.parametrize(
    ("rule_path", "fixture_path"),
    DETECTION_PAIRS,
    ids=[p[0].stem for p in DETECTION_PAIRS],
)
def test_post_pipeline_sqlite_execution(rule_path: Path, fixture_path: Path) -> None:
    """Layer 2: Execute compiled post-pipeline SQLite queries against realistic log rows."""
    fixture = _load_yaml(fixture_path)
    logsource = fixture["logsource"]

    col = _load_filtered_single_rule(rule_path)
    backend = sqliteBackend(processing_pipeline=sysmon_pipeline() + windows_logsource_pipeline())
    queries = backend.convert(col)
    assert len(queries) == 1, f"Expected 1 SQL query for {rule_path.stem}, got {len(queries)}"
    sql = queries[0]

    for case in fixture["positive_cases"]:
        assert _sqlite_matches(sql, case["event"]), (
            f"SQLite post-pipeline query MISSED positive case `{case['name']}`:\n{sql}"
        )

    for case in fixture["negative_cases"]:
        assert not _sqlite_matches(sql, case["event"]), (
            f"SQLite post-pipeline query FALSE-POSITIVED on `{case['name']}`:\n{sql}"
        )

    for case in fixture.get("filtered_cases", []):
        assert not _sqlite_matches(sql, case["event"]), (
            f"SQLite post-pipeline query failed to apply filter for `{case['name']}`:\n{sql}"
        )

    if logsource.get("product") == "windows":
        mutated = dict(fixture["positive_cases"][0]["event"])
        mutated["EventID"] = 9999
        assert not _sqlite_matches(sql, mutated), (
            f"SQLite query matched wrong EventID=9999 — logsource guard not enforced:\n{sql}"
        )


@pytest.mark.parametrize(
    ("rule_path", "fixture_path"),
    DETECTION_PAIRS,
    ids=[p[0].stem for p in DETECTION_PAIRS],
)
def test_post_pipeline_elastic_ecs_matching(rule_path: Path, fixture_path: Path) -> None:
    """Layer 3: Evaluate rules transformed by Elastic ECS pipelines against ECS events."""
    fixture = _load_yaml(fixture_path)
    logsource = fixture["logsource"]

    col = _load_filtered_single_rule(rule_path)
    elastic_pipeline = build_elastic_pipeline(REPO_ROOT)
    matcher = SigmaMatcher(col, pipeline=elastic_pipeline)

    # sysmon_pipeline() adds service=sysmon while keeping category=process_creation.
    ecs_logsource = (
        {"product": "windows", "category": "process_creation", "service": "sysmon"}
        if logsource.get("product") == "windows" and logsource.get("category") == "process_creation"
        else logsource
    )

    for case in fixture["positive_cases"]:
        ecs_event = _to_ecs_event(logsource, case["event"])
        assert matcher.match(_make_event(ecs_logsource, ecs_event)), (
            f"Post-pipeline Elastic ECS matcher MISSED positive case `{case['name']}`"
        )

    for case in fixture["negative_cases"]:
        ecs_event = _to_ecs_event(logsource, case["event"])
        assert not matcher.match(_make_event(ecs_logsource, ecs_event)), (
            f"Post-pipeline Elastic ECS matcher FALSE-POSITIVED on `{case['name']}`"
        )

    for case in fixture.get("filtered_cases", []):
        ecs_event = _to_ecs_event(logsource, case["event"])
        assert not matcher.match(_make_event(ecs_logsource, ecs_event)), (
            f"Post-pipeline Elastic ECS matcher failed to suppress filtered case `{case['name']}`"
        )

    # Guardrail: verify Elastic ECS Windows rules actively enforce event.code & winlog.channel.
    if logsource.get("product") == "windows":
        wrong_code = _to_ecs_event(logsource, fixture["positive_cases"][0]["event"])
        wrong_code["event.code"] = "9999"
        assert not matcher.match(_make_event(ecs_logsource, wrong_code)), (
            f"Elastic ECS rule `{rule_path.stem}` matched wrong event.code=9999"
        )
        wrong_channel = _to_ecs_event(logsource, fixture["positive_cases"][0]["event"])
        wrong_channel["winlog.channel"] = "Application"
        assert not matcher.match(_make_event(ecs_logsource, wrong_channel)), (
            f"Elastic ECS rule `{rule_path.stem}` matched wrong winlog.channel=Application"
        )


@pytest.mark.parametrize(
    ("rule_path", "fixture_path"),
    CORRELATION_PAIRS,
    ids=[p[0].stem for p in CORRELATION_PAIRS],
)
def test_correlation_rule_sequences(rule_path: Path, fixture_path: Path) -> None:
    """Layer 4: Verify ordered temporal correlation matching, group-by, filters, and timespan."""
    fixture = _load_yaml(fixture_path)
    target_rule_id = fixture["rule_id"]
    base_time = datetime(2026, 12, 5, 14, 0, 0, tzinfo=UTC)

    def _run_sequence(events: list[dict[str, Any]]) -> list[Any]:
        col = SigmaCollection.load_ruleset([str(RULES_DIR), str(FILTERS_DIR)])
        matcher = SigmaMatcher(col)
        corr_matches = []
        for item in events:
            ts = base_time + timedelta(seconds=int(item["offset_seconds"]))
            ev = _make_event(item["logsource"], item["data"], ts=ts)
            for match in matcher.match(ev):
                if (
                    isinstance(match.rule, SigmaCorrelationRule)
                    and str(match.rule.id) == target_rule_id
                ):
                    corr_matches.append(match)
        return corr_matches

    for seq in fixture["positive_sequences"]:
        matches = _run_sequence(seq["events"])
        assert matches, f"Correlation rule MISSED positive sequence: {seq['name']}"

    for seq in fixture["negative_sequences"]:
        matches = _run_sequence(seq["events"])
        assert not matches, f"Correlation rule FALSE-POSITIVED on sequence: {seq['name']}"


def test_all_loaded_rules_have_valid_sigma_types() -> None:
    """Ensure SigmaCollection loads every rule and resolves references without error."""
    col = SigmaCollection.load_ruleset([str(RULES_DIR), str(FILTERS_DIR)])
    det_rules = [r for r in col.rules if isinstance(r, SigmaRule)]
    corr_rules = [r for r in col.rules if isinstance(r, SigmaCorrelationRule)]
    assert len(det_rules) >= 4
    assert len(corr_rules) >= 1
