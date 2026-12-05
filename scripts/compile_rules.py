"""Compile Sigma rules + externalized filters into deployable SIEM rule bundles.

Targets 2 contrasting SIEM stacks:
1. Elastic Detection Engine (`dist/elastic/siem_rules.ndjson` + `correlations.ndjson`)
   - Pipelines: `sysmon_pipeline()` -> `ecs_windows()` -> `elastic_windows_ecs_tuning.yml`
     -> `elastic_auditd_ecs.yml` (order matters: pySigma's `+` operator runs left-to-right).
   - Emits Kibana/Elastic Detection Engine NDJSON for both single-event Lucene rules and
     ordered EQL sequence correlation rules (`enabled: false` and `[SHADOW]` for shadow ring).
2. Splunk (`dist/splunk/savedsearches.conf`)
   - Pipelines: `sysmon_pipeline()` -> `splunk_windows_pipeline()` -> `splunk_auditd.yml`
     -> `splunk_org_indexes.yml` so Sysmon emits `EventCode=1` and PowerShell emits
     `EventCode=4104` + `source="WinEventLog:Microsoft-Windows-PowerShell/Operational"`.
   - Emits syntactically clean `savedsearches.conf` stanzas with safe lookback windows
     (`schedule + timespan + 1m` for correlations).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

from sigma.backends.elasticsearch import EqlBackend, LuceneBackend
from sigma.backends.splunk import SplunkBackend
from sigma.collection import SigmaCollection
from sigma.correlations import SigmaCorrelationRule
from sigma.pipelines.elasticsearch import ecs_windows
from sigma.pipelines.splunk import splunk_windows_pipeline
from sigma.pipelines.sysmon import sysmon_pipeline
from sigma.processing.pipeline import ProcessingPipeline
from sigma.rule import SigmaRule

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_yaml_pipeline(path: Path) -> ProcessingPipeline:
    return ProcessingPipeline.from_yaml(path.read_text(encoding="utf-8"))


def build_elastic_pipeline(repo_root: Path) -> ProcessingPipeline:
    """Build combined Elastic ECS pipeline in left-to-right execution order."""
    win_tuning = _load_yaml_pipeline(repo_root / "pipelines" / "elastic_windows_ecs_tuning.yml")
    auditd_pipe = _load_yaml_pipeline(repo_root / "pipelines" / "elastic_auditd_ecs.yml")
    return sysmon_pipeline() + ecs_windows() + win_tuning + auditd_pipe


def build_splunk_pipeline(repo_root: Path) -> ProcessingPipeline:
    """Build combined Splunk pipeline so Sysmon EventID is mapped to EventCode."""
    auditd_pipe = _load_yaml_pipeline(repo_root / "pipelines" / "splunk_auditd.yml")
    org_indexes = _load_yaml_pipeline(repo_root / "pipelines" / "splunk_org_indexes.yml")
    return sysmon_pipeline() + splunk_windows_pipeline() + auditd_pipe + org_indexes


def _load_filtered_collection(
    repo_root: Path, *, include_correlations: bool = True
) -> tuple[SigmaCollection, int]:
    """Load rules + filters into a SigmaCollection (automatically applying SigmaFilter rules)."""
    rules_dir = repo_root / "rules"
    if include_correlations:
        paths: list[str] = [str(rules_dir)]
    else:
        paths = [
            str(p)
            for p in sorted(rules_dir.rglob("*.yml"))
            if "correlations" not in p.relative_to(rules_dir).parts
        ]
    filters_dir = repo_root / "filters"
    filter_files = sorted(filters_dir.rglob("*.yml")) if filters_dir.is_dir() else []
    if filter_files:
        paths.append(str(filters_dir))

    collection = SigmaCollection.load_ruleset(paths)
    return collection, len(filter_files)


def _duration_to_minutes(duration: str, default: int = 5) -> int:
    match = re.match(r"^(\d+)([smhd])$", duration)
    if not match:
        return default
    amount, unit = int(match.group(1)), match.group(2)
    return {"s": max(1, amount // 60), "m": amount, "h": amount * 60, "d": amount * 1440}[unit]


def _lookback_minutes(rule: SigmaRule | SigmaCorrelationRule, schedule: str) -> int:
    sched_min = _duration_to_minutes(schedule, default=5)
    if isinstance(rule, SigmaCorrelationRule):
        span_min = max(1, int(rule.timespan.seconds // 60))
        return sched_min + span_min + 1  # schedule + correlation window + 1m ingest lag
    return sched_min + 1


def _schedule_to_cron(schedule: str) -> str:
    match = re.match(r"^(\d+)([smhd])$", schedule)
    if not match:
        return "*/5 * * * *"
    amount, unit = int(match.group(1)), match.group(2)
    if unit == "m":
        return f"*/{max(1, min(amount, 59))} * * * *"
    if unit == "h":
        return f"0 */{max(1, min(amount, 23))} * * *"
    if unit == "d":
        return "0 0 * * *"
    return "*/1 * * * *"


def _get_deployment(rule: SigmaRule | SigmaCorrelationRule) -> dict[str, Any]:
    dep = rule.custom_attributes.get("deployment", {})
    return dep if isinstance(dep, dict) else {}


def _enrich_elastic_ndjson(
    raw_output: str | list[Any], rules_by_id: dict[str, SigmaRule]
) -> tuple[str, list[dict[str, Any]]]:
    raw_items: list[dict[str, Any]] = []
    if isinstance(raw_output, str):
        for line in raw_output.splitlines():
            if line.strip():
                raw_items.append(json.loads(line))
    else:
        for item in raw_output:
            if isinstance(item, str):
                if item.strip():
                    raw_items.append(json.loads(item))
            elif isinstance(item, dict):
                raw_items.append(dict(item))

    enriched_lines: list[str] = []
    parsed_rules: list[dict[str, Any]] = []
    for obj in raw_items:
        rule_id = obj.get("rule_id") or obj.get("id")
        sigma_rule = rules_by_id.get(rule_id)
        if sigma_rule is not None:
            dep = _get_deployment(sigma_rule)
            ring = dep.get("ring", "shadow")
            schedule = dep.get("schedule", "5m")
            dedup_by = dep.get("dedup_by", [])
            runbook = dep.get("runbook", "docs/tuning-log.md")
            lookback_min = _lookback_minutes(sigma_rule, schedule)

            obj["enabled"] = ring == "prod"
            obj["interval"] = schedule
            obj["from"] = f"now-{lookback_min}m"
            tags = list(obj.get("tags", []))
            for extra_tag in (f"ring:{ring}", "managed-by:sigma-dac-pipeline"):
                if extra_tag not in tags:
                    tags.append(extra_tag)
            obj["tags"] = tags
            obj["note"] = (
                f"Deployment ring: {ring} | Dedup keys: {', '.join(dedup_by)} | Runbook: {runbook}"
            )
            if ring == "shadow" and not str(obj.get("name", "")).startswith("[SHADOW] "):
                obj["name"] = f"[SHADOW] {obj['name']}"

        parsed_rules.append(obj)
        enriched_lines.append(json.dumps(obj, sort_keys=True))
    return "\n".join(enriched_lines) + ("\n" if enriched_lines else ""), parsed_rules


def _build_elastic_eql_rule(corr: SigmaCorrelationRule, eql_query: str) -> dict[str, Any]:
    """Emit an importable Elastic Detection Engine EQL rule object."""
    dep = _get_deployment(corr)
    ring = dep.get("ring", "shadow")
    schedule = dep.get("schedule", "5m")
    dedup_by = dep.get("dedup_by", [])
    runbook = dep.get("runbook", "docs/tuning-log.md")
    lookback_min = _lookback_minutes(corr, schedule)
    severity = corr.level.name.lower() if corr.level else "medium"
    risk_map = {"low": 21, "medium": 47, "high": 73, "critical": 99}

    name = f"SIGMA - {corr.title}"
    if ring == "shadow":
        name = f"[SHADOW] {name}"

    return {
        "rule_id": str(corr.id),
        "id": str(corr.id),
        "name": name,
        "description": " ".join((corr.description or "").split()),
        "type": "eql",
        "language": "eql",
        "query": eql_query.strip(),
        "enabled": ring == "prod",
        "severity": severity,
        "risk_score": risk_map.get(severity, 47),
        "interval": schedule,
        "from": f"now-{lookback_min}m",
        "to": "now",
        "index": ["winlogbeat-*", "logs-windows.*"],
        "tags": [f"ring:{ring}", "managed-by:sigma-dac-pipeline", "correlation"],
        "references": list(corr.references or []),
        "false_positives": list(corr.falsepositives or []),
        "author": [corr.author] if corr.author else [],
        "note": (
            f"Deployment ring: {ring} | Dedup keys: {', '.join(dedup_by)} | Runbook: {runbook}"
        ),
    }


def _format_splunk_stanza(rule: SigmaRule | SigmaCorrelationRule, spl_query: str) -> str:
    """Render a single syntactically valid Splunk savedsearches.conf stanza."""
    dep = _get_deployment(rule)
    ring = dep.get("ring", "shadow")
    schedule = dep.get("schedule", "5m")
    dedup_by = dep.get("dedup_by", [])
    runbook = dep.get("runbook", "docs/tuning-log.md")
    lookback_min = _lookback_minutes(rule, schedule)
    cron = _schedule_to_cron(schedule)

    stanza_name = f"[SHADOW] {rule.title}" if ring == "shadow" else rule.title
    description = " ".join((rule.description or "").split())

    spl_lines = [line.rstrip() for line in spl_query.strip().splitlines() if line.strip()]
    if len(spl_lines) == 1:
        formatted_search = spl_lines[0]
    else:
        formatted_search = " \\\n".join(
            line if idx == 0 else f"  {line.lstrip()}" for idx, line in enumerate(spl_lines)
        )

    lines = [
        f"[{stanza_name}]",
        f"description = {description}",
        f"search = {formatted_search}",
        f"enableSched = {1 if ring == 'prod' else 0}",
        f"cron_schedule = {cron}",
        f"dispatch.earliest_time = -{lookback_min}m",
        "dispatch.latest_time = now",
        "alert.suppress = 1",
        "alert.suppress.period = 15m",
        f"alert.suppress.fields = {','.join(dedup_by)}",
        f"# rule_id = {rule.id}",
        f"# deployment_ring = {ring}",
        f"# runbook = {runbook}",
    ]
    return "\n".join(lines) + "\n"


def compile_repo(repo_root: Path, output_dir: Path) -> dict[str, Any]:
    """Compile all rules & filters into Elastic ECS and Splunk deployable bundles."""
    output_dir.mkdir(parents=True, exist_ok=True)
    elastic_dir = output_dir / "elastic"
    splunk_dir = output_dir / "splunk"
    elastic_dir.mkdir(parents=True, exist_ok=True)
    splunk_dir.mkdir(parents=True, exist_ok=True)

    elastic_det_col, filter_count = _load_filtered_collection(repo_root, include_correlations=False)
    elastic_corr_col, _ = _load_filtered_collection(repo_root, include_correlations=True)
    splunk_det_col, _ = _load_filtered_collection(repo_root, include_correlations=False)
    splunk_corr_col, _ = _load_filtered_collection(repo_root, include_correlations=True)

    detection_rules = [r for r in elastic_det_col.rules if isinstance(r, SigmaRule)]
    correlation_rules = [r for r in elastic_corr_col.rules if isinstance(r, SigmaCorrelationRule)]

    # 1a. Elastic Detection Engine single-event rules (Lucene NDJSON)
    elastic_pipeline = build_elastic_pipeline(repo_root)
    elastic_backend = LuceneBackend(processing_pipeline=elastic_pipeline)
    raw_ndjson = elastic_backend.convert(elastic_det_col, output_format="siem_rule_ndjson")
    rules_by_id = {str(r.id): r for r in detection_rules}
    enriched_ndjson, elastic_rule_objs = _enrich_elastic_ndjson(raw_ndjson, rules_by_id)
    elastic_ndjson_path = elastic_dir / "siem_rules.ndjson"
    elastic_ndjson_path.write_text(enriched_ndjson, encoding="utf-8")

    # 1b. Elastic Detection Engine correlation rules (importable EQL NDJSON)
    elastic_corr_backend = EqlBackend(processing_pipeline=build_elastic_pipeline(repo_root))
    elastic_corr_backend.convert(elastic_corr_col)
    elastic_corr_objs: list[dict[str, Any]] = []
    for corr in [r for r in elastic_corr_col.rules if isinstance(r, SigmaCorrelationRule)]:
        for eql_query in corr.get_conversion_result():
            elastic_corr_objs.append(_build_elastic_eql_rule(corr, str(eql_query)))
    elastic_corr_path = elastic_dir / "correlations.ndjson"
    elastic_corr_path.write_text(
        "\n".join(json.dumps(o, sort_keys=True) for o in elastic_corr_objs)
        + ("\n" if elastic_corr_objs else ""),
        encoding="utf-8",
    )

    # 2. Splunk savedsearches.conf (standalone rules + correlations)
    splunk_det_backend = SplunkBackend(processing_pipeline=build_splunk_pipeline(repo_root))
    splunk_det_backend.convert(splunk_det_col)

    splunk_corr_backend = SplunkBackend(processing_pipeline=build_splunk_pipeline(repo_root))
    splunk_corr_backend.convert(splunk_corr_col)

    stanza_blocks: list[str] = [
        "# Generated by sigma-dac-pipeline (scripts/compile_rules.py)\n"
        "# Do not edit manually; update rules/, filters/, or pipelines/ in Git.\n",
        "[default]\ndispatch.earliest_time = -6m\ndispatch.latest_time = now\n",
    ]
    for rule in splunk_det_col.rules:
        if isinstance(rule, SigmaRule):
            for query in rule.get_conversion_result():
                stanza_blocks.append(_format_splunk_stanza(rule, str(query)))
    for corr in splunk_corr_col.rules:
        if isinstance(corr, SigmaCorrelationRule):
            for query in corr.get_conversion_result():
                stanza_blocks.append(_format_splunk_stanza(corr, str(query)))

    splunk_conf_path = splunk_dir / "savedsearches.conf"
    splunk_conf_path.write_text("\n".join(stanza_blocks), encoding="utf-8")

    manifest: dict[str, Any] = {
        "detection_rules_compiled": len(detection_rules),
        "correlation_rules_compiled": len(correlation_rules),
        "external_filters_applied": filter_count,
        "targets": {
            "elastic": {
                "siem_rules_ndjson": elastic_ndjson_path.relative_to(output_dir).as_posix(),
                "siem_rule_count": len(elastic_rule_objs),
                "correlations_ndjson": elastic_corr_path.relative_to(output_dir).as_posix(),
                "correlation_count": len(elastic_corr_objs),
            },
            "splunk": {
                "savedsearches_conf": splunk_conf_path.relative_to(output_dir).as_posix(),
                "stanza_count": len(detection_rules) + len(correlation_rules),
            },
        },
    }
    (output_dir / "manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
    )
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Compile Sigma rules + filters into deployable SIEM bundles."
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=REPO_ROOT,
        help="Repository root directory.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=REPO_ROOT / "dist",
        help="Output directory for compiled SIEM bundles (default: dist/).",
    )
    args = parser.parse_args(argv)

    manifest = compile_repo(args.repo_root, args.output)
    print(
        f"[compile_rules] OK — compiled {manifest['detection_rules_compiled']} detection rule(s) "
        f"+ {manifest['correlation_rules_compiled']} correlation rule(s) "
        f"with {manifest['external_filters_applied']} external filter(s) into {args.output}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
