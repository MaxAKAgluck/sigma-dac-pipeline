"""Generate a ring- and maturity-weighted MITRE ATT&CK Navigator v4.5 JSON layer.

Disabled `shadow` rules are scored separately from active `prod` rules so a lab or
audit-only rule never renders like active production alerting:
  - shadow (any status)  -> score 1, slate (#94a3b8)
  - prod + experimental  -> score 2, amber (#f59e0b)
  - prod + test          -> score 3, blue  (#3b82f6)
  - prod + stable        -> score 4, green (#22c55e)
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

import yaml
from sigma.data import mitre_attack

REPO_ROOT = Path(__file__).resolve().parent.parent
TECHNIQUE_TAG_RE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$")

PROD_MATURITY_TIERS: dict[str, tuple[int, str, str]] = {
    "experimental": (2, "#f59e0b", "prod / experimental"),
    "test": (3, "#3b82f6", "prod / test"),
    "stable": (4, "#22c55e", "prod / stable"),
}
SHADOW_TIER: tuple[int, str, str] = (1, "#94a3b8", "shadow (disabled)")


def _score_rule(ring: str, status: str) -> tuple[int, str, str]:
    if ring != "prod":
        return SHADOW_TIER
    return PROD_MATURITY_TIERS.get(status, PROD_MATURITY_TIERS["experimental"])


def build_attack_layer(repo_root: Path) -> dict[str, Any]:
    """Scan Sigma rules and build a valid ATT&CK Navigator v4.5 layer dictionary."""
    rules_dir = repo_root / "rules"
    technique_rules: dict[str, list[dict[str, str]]] = {}

    for rule_path in sorted(rules_dir.rglob("*.yml")):
        data = yaml.safe_load(rule_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            continue

        status = str(data.get("status", "experimental")).lower()
        if status not in PROD_MATURITY_TIERS:
            status = "experimental"

        deployment = data.get("deployment", {})
        ring = (
            str(deployment.get("ring", "shadow")).lower()
            if isinstance(deployment, dict)
            else "shadow"
        )
        rule_info = {
            "id": str(data.get("id", "")),
            "title": str(data.get("title", rule_path.stem)),
            "status": status,
            "ring": ring,
        }

        for tag in data.get("tags", []):
            if not isinstance(tag, str):
                continue
            match = TECHNIQUE_TAG_RE.match(tag.lower())
            if match:
                tid = match.group(1).upper()
                technique_rules.setdefault(tid, []).append(rule_info)

    techniques_payload: list[dict[str, Any]] = []
    for tid in sorted(technique_rules):
        entries = technique_rules[tid]
        best = max(entries, key=lambda r: _score_rule(r["ring"], r["status"])[0])
        score, color, tier_label = _score_rule(best["ring"], best["status"])
        technique_name = mitre_attack.mitre_attack_techniques.get(tid, tid)

        techniques_payload.append(
            {
                "techniqueID": tid,
                "score": score,
                "color": color,
                "enabled": True,
                "comment": f"{technique_name} — {len(entries)} rule(s); highest tier: {tier_label}",
                "metadata": [
                    {
                        "name": f"{r['title']} ({r['status']} / {r['ring']})",
                        "value": r["id"],
                    }
                    for r in entries
                ],
            }
        )

    return {
        "name": "sigma-dac-pipeline Detection Coverage",
        "versions": {
            "attack": str(mitre_attack.mitre_attack_version),
            "navigator": "4.5",
            "layer": "4.5",
        },
        "domain": "enterprise-attack",
        "description": (
            "Deployment-ring and maturity-weighted MITRE ATT&CK coverage from Sigma rules. "
            "Slate = shadow (disabled), Amber = prod experimental, "
            "Blue = prod test, Green = prod stable."
        ),
        "sorting": 3,
        "layout": {
            "layout": "side",
            "aggregateFunction": "max",
            "showID": True,
            "showName": True,
        },
        "hideDisabled": False,
        "techniques": techniques_payload,
        "gradient": {
            "colors": ["#94a3b8", "#f59e0b", "#3b82f6", "#22c55e"],
            "minValue": 1,
            "maxValue": 4,
        },
        "legendItems": [
            {"label": "Shadow / disabled rule only (score 1)", "color": "#94a3b8"},
            {"label": "Active prod: experimental (score 2)", "color": "#f59e0b"},
            {"label": "Active prod: test (score 3)", "color": "#3b82f6"},
            {"label": "Active prod: stable (score 4)", "color": "#22c55e"},
        ],
    }


def write_attack_layer(repo_root: Path, output_path: Path) -> dict[str, Any]:
    layer = build_attack_layer(repo_root)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(layer, indent=2) + "\n", encoding="utf-8")
    return layer


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate a ring- and maturity-weighted MITRE ATT&CK Navigator layer JSON."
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
        default=REPO_ROOT / "dist" / "attack-navigator-layer.json",
        help="Destination path for the Navigator JSON layer.",
    )
    args = parser.parse_args(argv)

    layer = write_attack_layer(args.repo_root, args.output)
    print(
        f"[generate_attack_layer] OK — mapped {len(layer['techniques'])} ATT&CK technique(s) "
        f"(ATT&CK v{layer['versions']['attack']}) -> {args.output}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
