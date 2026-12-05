"""Enforce organizational Detection-as-Code metadata, ATT&CK, and fixture policies.

Validates:
- Unique, valid UUIDv4 `id` across all rules (`rules/`) and filters (`filters/`)
- Mandatory Sigma metadata fields (`title`, `status`, `description`, `author`, ISO `date`,
  `references`, `logsource`, `level`, `falsepositives`)
- Valid MITRE ATT&CK v20.1 tags (via pySigma taxonomy: >=1 tactic + >=1 technique)
- Operational `deployment` metadata (`ring`, `schedule`, `dedup_by`, `runbook`)
- Mirrored YAML fixtures under `tests/fixtures/` for every detection & correlation rule
- Referential and logsource integrity for correlation rules and externalized Sigma filters
"""

from __future__ import annotations

import argparse
import datetime
import re
import sys
import uuid
from pathlib import Path
from typing import Any

import yaml
from sigma.data import mitre_attack

REPO_ROOT = Path(__file__).resolve().parent.parent

VALID_STATUSES = {"experimental", "test", "stable"}
VALID_LEVELS = {"informational", "low", "medium", "high", "critical"}
VALID_RINGS = {"shadow", "prod"}
VALID_CORRELATION_TYPES = {"event_count", "value_count", "temporal", "temporal_ordered"}
SCHEDULE_RE = re.compile(r"^\d+[smhd]$")
TECHNIQUE_TAG_RE = re.compile(r"^t\d{4}(?:\.\d{3})?$")

VALID_TACTICS = set(mitre_attack.mitre_attack_tactics.values())
VALID_TECHNIQUES = set(mitre_attack.mitre_attack_techniques.keys())


def _load_yaml(path: Path) -> tuple[dict[str, Any] | None, str | None]:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        return None, f"{path}: invalid YAML ({exc})"
    if not isinstance(data, dict):
        return None, f"{path}: expected top-level YAML mapping"
    return data, None


def _is_valid_uuidv4(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        parsed = uuid.UUID(value)
    except ValueError:
        return False
    return parsed.version == 4 and str(parsed) == value.lower()


def _is_valid_date(value: Any) -> bool:
    if isinstance(value, datetime.datetime):
        return True
    if isinstance(value, datetime.date):
        return True
    if isinstance(value, str):
        try:
            datetime.date.fromisoformat(value)
            return True
        except ValueError:
            return False
    return False


def _validate_attack_tags(tags: Any, label: str) -> list[str]:
    errors: list[str] = []
    if not isinstance(tags, list) or not tags:
        return [f"{label}: `tags` must be a non-empty list"]

    tactics_found = 0
    techniques_found = 0
    for tag in tags:
        if not isinstance(tag, str):
            errors.append(f"{label}: tag must be a string, got {type(tag).__name__}")
            continue
        if not tag.startswith("attack."):
            continue
        suffix = tag.removeprefix("attack.")
        if suffix in VALID_TACTICS:
            tactics_found += 1
        elif TECHNIQUE_TAG_RE.match(suffix) and suffix.upper() in VALID_TECHNIQUES:
            techniques_found += 1
        else:
            errors.append(
                f"{label}: invalid MITRE ATT&CK v{mitre_attack.mitre_attack_version} tag `{tag}`"
            )

    if tactics_found == 0:
        errors.append(f"{label}: must include at least one valid MITRE ATT&CK tactic tag")
    if techniques_found == 0:
        errors.append(f"{label}: must include at least one valid MITRE ATT&CK technique tag")
    return errors


def _validate_deployment(deployment: Any, repo_root: Path, label: str) -> list[str]:
    errors: list[str] = []
    if not isinstance(deployment, dict):
        return [f"{label}: missing or invalid `deployment` mapping"]

    ring = deployment.get("ring")
    if ring not in VALID_RINGS:
        errors.append(f"{label}: `deployment.ring` must be one of {sorted(VALID_RINGS)}")

    schedule = deployment.get("schedule")
    if not isinstance(schedule, str) or not SCHEDULE_RE.match(schedule):
        errors.append(
            f"{label}: `deployment.schedule` must match `<int><s|m|h|d>` "
            f"(e.g. `5m`), got `{schedule}`"
        )

    dedup_by = deployment.get("dedup_by")
    if (
        not isinstance(dedup_by, list)
        or not dedup_by
        or not all(isinstance(k, str) and k.strip() for k in dedup_by)
    ):
        errors.append(f"{label}: `deployment.dedup_by` must be a non-empty list of field names")

    runbook = deployment.get("runbook")
    if not isinstance(runbook, str) or not runbook.strip():
        errors.append(f"{label}: `deployment.runbook` must be a non-empty path or URL")
    elif not runbook.startswith(("http://", "https://")) and not (repo_root / runbook).exists():
        errors.append(f"{label}: `deployment.runbook` path does not exist: `{runbook}`")

    return errors


def _validate_detection_fixture(
    fixture_path: Path,
    rule_id: str,
    rule_logsource: dict[str, Any],
    known_filter_ids: set[str],
    label: str,
) -> list[str]:
    if not fixture_path.is_file():
        return [f"{label}: missing paired fixture at `{fixture_path}`"]

    fixture, err = _load_yaml(fixture_path)
    if err or fixture is None:
        return [err or f"{fixture_path}: unreadable fixture"]

    errors: list[str] = []
    if fixture.get("rule_id") != rule_id:
        errors.append(
            f"{fixture_path}: `rule_id` ({fixture.get('rule_id')}) != rule `id` ({rule_id})"
        )
    if fixture.get("logsource") != rule_logsource:
        errors.append(f"{fixture_path}: `logsource` does not match rule `logsource`")

    pos_cases = fixture.get("positive_cases")
    if not isinstance(pos_cases, list) or not pos_cases:
        errors.append(f"{fixture_path}: must contain at least one entry in `positive_cases`")
    else:
        for idx, case in enumerate(pos_cases):
            if not isinstance(case, dict):
                errors.append(f"{fixture_path}: positive_cases[{idx}] must be a mapping")
                continue
            for key in ("name", "source"):
                if not isinstance(case.get(key), str) or not case[key].strip():
                    errors.append(f"{fixture_path}: positive_cases[{idx}] missing `{key}`")
            if not isinstance(case.get("event"), dict) or not case["event"]:
                errors.append(f"{fixture_path}: positive_cases[{idx}] missing non-empty `event`")

    neg_cases = fixture.get("negative_cases")
    if not isinstance(neg_cases, list) or not neg_cases:
        errors.append(f"{fixture_path}: must contain at least one entry in `negative_cases`")
    else:
        for idx, case in enumerate(neg_cases):
            if not isinstance(case, dict):
                errors.append(f"{fixture_path}: negative_cases[{idx}] must be a mapping")
                continue
            for key in ("name", "source", "rationale"):
                if not isinstance(case.get(key), str) or not case[key].strip():
                    errors.append(f"{fixture_path}: negative_cases[{idx}] missing `{key}`")
            if not isinstance(case.get("event"), dict) or not case["event"]:
                errors.append(f"{fixture_path}: negative_cases[{idx}] missing non-empty `event`")

    filtered_cases = fixture.get("filtered_cases", [])
    if filtered_cases is not None:
        if not isinstance(filtered_cases, list):
            errors.append(f"{fixture_path}: `filtered_cases` must be a list when provided")
        else:
            for idx, case in enumerate(filtered_cases):
                if not isinstance(case, dict):
                    errors.append(f"{fixture_path}: filtered_cases[{idx}] must be a mapping")
                    continue
                for key in ("name", "source", "rationale", "filter_id"):
                    if not isinstance(case.get(key), str) or not case[key].strip():
                        errors.append(f"{fixture_path}: filtered_cases[{idx}] missing `{key}`")
                if case.get("filter_id") and case["filter_id"] not in known_filter_ids:
                    errors.append(
                        f"{fixture_path}: filtered_cases[{idx}] references unknown filter_id "
                        f"`{case['filter_id']}`"
                    )
                if not isinstance(case.get("event"), dict) or not case["event"]:
                    errors.append(
                        f"{fixture_path}: filtered_cases[{idx}] missing non-empty `event`"
                    )

    return errors


def _validate_correlation_fixture(fixture_path: Path, rule_id: str, label: str) -> list[str]:
    if not fixture_path.is_file():
        return [f"{label}: missing paired correlation fixture at `{fixture_path}`"]

    fixture, err = _load_yaml(fixture_path)
    if err or fixture is None:
        return [err or f"{fixture_path}: unreadable correlation fixture"]

    errors: list[str] = []
    if fixture.get("rule_id") != rule_id:
        errors.append(
            f"{fixture_path}: `rule_id` ({fixture.get('rule_id')}) != rule `id` ({rule_id})"
        )
    if fixture.get("type") != "correlation":
        errors.append(f"{fixture_path}: correlation fixture must set `type: correlation`")

    for section in ("positive_sequences", "negative_sequences"):
        seqs = fixture.get(section)
        if not isinstance(seqs, list) or not seqs:
            errors.append(f"{fixture_path}: must contain at least one entry in `{section}`")
            continue
        for idx, seq in enumerate(seqs):
            if not isinstance(seq, dict) or not seq.get("name"):
                errors.append(f"{fixture_path}: {section}[{idx}] must be a mapping with `name`")
                continue
            events = seq.get("events")
            if not isinstance(events, list) or len(events) < 2:
                errors.append(f"{fixture_path}: {section}[{idx}] must have >= 2 events")

    return errors


def validate_repo(repo_root: Path) -> list[str]:
    """Validate all Sigma rules, correlation rules, filters, and paired fixtures."""
    errors: list[str] = []
    rules_dir = repo_root / "rules"
    filters_dir = repo_root / "filters"
    fixtures_dir = repo_root / "tests" / "fixtures"

    rule_files = sorted(rules_dir.rglob("*.yml")) if rules_dir.is_dir() else []
    filter_files = sorted(filters_dir.rglob("*.yml")) if filters_dir.is_dir() else []

    if not rule_files:
        return [f"No Sigma rule files (*.yml) found under {rules_dir}"]

    seen_ids: dict[str, Path] = {}
    parsed_rules: list[tuple[Path, dict[str, Any]]] = []
    parsed_filters: list[tuple[Path, dict[str, Any]]] = []

    for path in rule_files:
        data, err = _load_yaml(path)
        if err or data is None:
            errors.append(err or f"{path}: failed to parse")
            continue
        parsed_rules.append((path, data))
        rule_id = data.get("id")
        if isinstance(rule_id, str):
            if rule_id in seen_ids:
                errors.append(
                    f"{path}: duplicate rule `id` `{rule_id}` (already in {seen_ids[rule_id]})"
                )
            else:
                seen_ids[rule_id] = path

    known_filter_ids: set[str] = set()
    for path in filter_files:
        data, err = _load_yaml(path)
        if err or data is None:
            errors.append(err or f"{path}: failed to parse")
            continue
        parsed_filters.append((path, data))
        filter_id = data.get("id")
        if isinstance(filter_id, str):
            if filter_id in seen_ids:
                errors.append(
                    f"{path}: duplicate `id` `{filter_id}` (already in {seen_ids[filter_id]})"
                )
            else:
                seen_ids[filter_id] = path
                known_filter_ids.add(filter_id)

    detection_rules_by_id: dict[str, dict[str, Any]] = {
        str(data["id"]): data
        for _, data in parsed_rules
        if "correlation" not in data and isinstance(data.get("id"), str)
    }

    for path, data in parsed_rules:
        rel_path = path.relative_to(rules_dir)
        label = str(rel_path)

        rule_id = data.get("id")
        if not _is_valid_uuidv4(rule_id):
            errors.append(f"{label}: `id` must be a valid lowercase UUIDv4, got `{rule_id}`")

        for field in ("title", "description", "author"):
            if not isinstance(data.get(field), str) or not data[field].strip():
                errors.append(f"{label}: missing non-empty `{field}`")

        if not _is_valid_date(data.get("date")):
            errors.append(f"{label}: `date` must be a valid ISO date (YYYY-MM-DD)")

        if data.get("status") not in VALID_STATUSES:
            errors.append(
                f"{label}: `status` must be one of {sorted(VALID_STATUSES)}, "
                f"got `{data.get('status')}`"
            )

        if data.get("level") not in VALID_LEVELS:
            errors.append(
                f"{label}: `level` must be one of {sorted(VALID_LEVELS)}, got `{data.get('level')}`"
            )

        refs = data.get("references")
        if not isinstance(refs, list) or not refs or not all(isinstance(r, str) for r in refs):
            errors.append(f"{label}: `references` must be a non-empty list of URLs/strings")

        fps = data.get("falsepositives")
        if not isinstance(fps, list) or not fps or not all(isinstance(f, str) for f in fps):
            errors.append(f"{label}: `falsepositives` must be a non-empty list")

        errors.extend(_validate_attack_tags(data.get("tags"), label))
        errors.extend(_validate_deployment(data.get("deployment"), repo_root, label))

        fixture_path = fixtures_dir / rel_path
        if "correlation" in data:
            corr = data["correlation"]
            if not isinstance(corr, dict):
                errors.append(f"{label}: `correlation` must be a mapping")
            else:
                corr_type = corr.get("type")
                if corr_type not in VALID_CORRELATION_TYPES:
                    errors.append(
                        f"{label}: `correlation.type` must be one of "
                        f"{sorted(VALID_CORRELATION_TYPES)}, got `{corr_type}`"
                    )
                if "group_by" in corr:
                    errors.append(f"{label}: use `group-by` (hyphenated), not `group_by`")
                timespan = corr.get("timespan")
                if not isinstance(timespan, str) or not SCHEDULE_RE.match(timespan):
                    errors.append(
                        f"{label}: `correlation.timespan` must match `<int><s|m|h|d>`, "
                        f"got `{timespan}`"
                    )
                corr_rules = corr.get("rules")
                if not isinstance(corr_rules, list) or not corr_rules:
                    errors.append(f"{label}: `correlation.rules` must be a non-empty list")
                else:
                    for ref_id in corr_rules:
                        if ref_id not in detection_rules_by_id:
                            errors.append(
                                f"{label}: correlation references unknown rule `{ref_id}`"
                            )
            if isinstance(rule_id, str):
                errors.extend(_validate_correlation_fixture(fixture_path, rule_id, label))
        else:
            logsource = data.get("logsource")
            if (
                not isinstance(logsource, dict)
                or not logsource.get("product")
                or not (logsource.get("category") or logsource.get("service"))
            ):
                errors.append(
                    f"{label}: `logsource` must include `product` and (`category` or `service`)"
                )
            detection = data.get("detection")
            if not isinstance(detection, dict) or not detection.get("condition"):
                errors.append(f"{label}: `detection` must be a mapping with `condition`")
            if isinstance(rule_id, str) and isinstance(logsource, dict):
                errors.extend(
                    _validate_detection_fixture(
                        fixture_path, rule_id, logsource, known_filter_ids, label
                    )
                )

    for path, data in parsed_filters:
        label = str(path.relative_to(repo_root))
        filter_id = data.get("id")
        if not _is_valid_uuidv4(filter_id):
            errors.append(f"{label}: `id` must be a valid lowercase UUIDv4, got `{filter_id}`")
        for field in ("title", "description", "author"):
            if not isinstance(data.get(field), str) or not data[field].strip():
                errors.append(f"{label}: missing non-empty `{field}`")
        if not _is_valid_date(data.get("date")):
            errors.append(f"{label}: `date` must be a valid ISO date (YYYY-MM-DD)")
        flt_logsource = data.get("logsource")
        if not isinstance(flt_logsource, dict):
            errors.append(f"{label}: missing `logsource` mapping")
        flt = data.get("filter")
        if not isinstance(flt, dict) or not flt.get("condition"):
            errors.append(f"{label}: `filter` must be a mapping with `condition`")
        else:
            target_rules = flt.get("rules")
            if isinstance(target_rules, str):
                target_rules = [target_rules]
            if not isinstance(target_rules, list) or not target_rules:
                errors.append(
                    f"{label}: `filter.rules` must be a non-empty list of target rule UUIDs"
                )
            else:
                for ref_id in target_rules:
                    if ref_id == "any":
                        continue
                    target_rule = detection_rules_by_id.get(ref_id)
                    if target_rule is None:
                        errors.append(f"{label}: filter references unknown rule `{ref_id}`")
                    elif isinstance(flt_logsource, dict) and (
                        target_rule.get("logsource") != flt_logsource
                    ):
                        errors.append(
                            f"{label}: filter `logsource` does not match target rule `{ref_id}`"
                        )

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate Sigma rule metadata and fixtures.")
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=REPO_ROOT,
        help="Path to repository root (default: auto-detected).",
    )
    args = parser.parse_args(argv)

    errors = validate_repo(args.repo_root)
    if errors:
        print(f"[validate_metadata] FAILED with {len(errors)} policy violation(s):")
        for err in errors:
            print(f"  - {err}")
        return 1

    rule_count = len(list((args.repo_root / "rules").rglob("*.yml")))
    filter_count = len(list((args.repo_root / "filters").rglob("*.yml")))
    print(
        f"[validate_metadata] OK — validated {rule_count} rule(s) and {filter_count} filter(s) "
        f"against ATT&CK v{mitre_attack.mitre_attack_version}."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
