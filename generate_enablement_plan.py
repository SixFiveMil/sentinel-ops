#!/usr/bin/env python3
"""Generate a reusable enablement plan from a Sentinel assessment JSON.

Methodology:
- Use only missing_templates_filtered (connectors satisfied).
- Optionally filter to templates whose required data tables exist in the workspace.
- Rank by severity (High > Medium > Low > Informational > unknown).
- Break ties by tactic coverage (prefer templates with more tactics).
- Then by display name for stable output.
- Output a CSV and an optional JSON summary for reuse.
"""
from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
from typing import Any, Dict, Iterable, List, Tuple

SEVERITY_RANK = {
    "high": 4,
    "medium": 3,
    "low": 2,
    "informational": 1,
}

CONNECTOR_TABLE_GROUPS: Dict[str, List[Dict[str, Iterable[str]]]] = {
    "AzureActiveDirectory": [
        {"label": "SigninLogs", "tables": ["SigninLogs"]},
        {
            "label": "AADSignIns",
            "tables": [
                "AADNonInteractiveUserSignInLogs",
                "AADManagedIdentitySignInLogs",
                "AADServicePrincipalSignInLogs",
                "AADProvisioningLogs",
            ],
        },
    ],
    "AzureDevOpsAuditing": [{"label": "AzureDevOpsAuditing", "tables": ["AzureDevOpsAuditing"]}],
    "BehaviorAnalytics": [{"label": "BehaviorAnalytics", "tables": ["BehaviorAnalytics"]}],
    "SecurityEvents": [{"label": "SecurityEvent", "tables": ["SecurityEvent"]}],
    "WindowsSecurityEvents": [{"label": "SecurityEvent", "tables": ["SecurityEvent", "WindowsEvent"]}],
    "WindowsForwardedEvents": [{"label": "WindowsEvent", "tables": ["WindowsEvent"]}],
    "Syslog": [{"label": "Syslog", "tables": ["Syslog"]}],
    "MicrosoftThreatProtection": [
        {
            "label": "DeviceEvents",
            "tables": [
                "DeviceEvents",
                "DeviceFileEvents",
                "DeviceProcessEvents",
                "DeviceNetworkEvents",
                "DeviceRegistryEvents",
                "DeviceImageLoadEvents",
            ],
        }
    ],
    "MicrosoftDefenderForEndpoint": [
        {
            "label": "DeviceEvents",
            "tables": [
                "DeviceEvents",
                "DeviceFileEvents",
                "DeviceProcessEvents",
                "DeviceNetworkEvents",
                "DeviceRegistryEvents",
                "DeviceImageLoadEvents",
            ],
        }
    ],
}


def _severity_key(value: str | None) -> Tuple[int, str]:
    if not value:
        return (0, "unknown")
    lowered = str(value).strip().lower()
    return (SEVERITY_RANK.get(lowered, 0), lowered)


def _load_assessment(path: Path) -> Dict[str, Any]:
    if not path.exists():
        raise FileNotFoundError(f"Assessment file not found: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def _load_workspace_tables(path: Path) -> Dict[str, str]:
    if not path.exists():
        raise FileNotFoundError(f"Workspace file not found: {path}")
    payload = json.loads(path.read_text(encoding="utf-8"))
    tables = payload.get("tables", []) if isinstance(payload, dict) else []
    return {str(t.get("name")).lower(): str(t.get("name")) for t in tables if t.get("name")}


def _load_content_mapping(path: Path) -> Dict[str, str]:
    if not path.exists():
        raise FileNotFoundError(f"Content mapping not found: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def _rank_templates(templates: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    def rank_key(entry: Dict[str, Any]) -> Tuple[int, int, str]:
        severity_rank, _ = _severity_key(entry.get("severity"))
        tactics = entry.get("tactics") or []
        tactic_count = len([t for t in tactics if t])
        name = str(entry.get("display_name") or entry.get("name") or "").lower()
        return (-severity_rank, -tactic_count, name)

    return sorted(templates, key=rank_key)


def _infer_table_groups(entry: Dict[str, Any]) -> List[Dict[str, Iterable[str]]]:
    groups: List[Dict[str, Iterable[str]]] = []
    display_name = str(entry.get("display_name") or "").lower()
    solution = str(entry.get("solution") or "").lower()
    required_connectors = entry.get("required_connectors") or []

    for connector in required_connectors:
        groups.extend(CONNECTOR_TABLE_GROUPS.get(str(connector), []))

    if "normalized file" in display_name or "asim" in display_name and "file" in display_name:
        groups.append({"label": "ASimFileEventLogs", "tables": ["ASimFileEventLogs"]})
    if "normalized process" in display_name:
        groups.append({"label": "ASimProcessEventLogs", "tables": ["ASimProcessEventLogs"]})
    if "authentication normalization" in display_name or "normalized authentication" in display_name:
        groups.append({"label": "ASimAuthenticationEventLogs", "tables": ["ASimAuthenticationEventLogs"]})
    if "normalized registry" in display_name:
        groups.append({"label": "ASimRegistryEventLogs", "tables": ["ASimRegistryEventLogs"]})
    if "normalized dns" in display_name:
        groups.append({"label": "ASimDnsActivityLogs", "tables": ["ASimDnsActivityLogs"]})
    if "normalized network" in display_name:
        groups.append({"label": "ASimNetworkSessionLogs", "tables": ["ASimNetworkSessionLogs"]})
    if "normalized audit" in display_name:
        groups.append({"label": "ASimAuditEventLogs", "tables": ["ASimAuditEventLogs"]})
    if "normalized user" in display_name and "management" in display_name:
        groups.append({"label": "ASimUserManagementActivityLogs", "tables": ["ASimUserManagementActivityLogs"]})
    if "heartbeat" in display_name:
        groups.append({"label": "Heartbeat", "tables": ["Heartbeat"]})
    if "sunburst" in display_name or "supernova" in display_name:
        groups.append({"label": "DeviceFileEvents", "tables": ["DeviceFileEvents"]})

    if "vulnerable machines" in display_name or "log4j" in display_name or "omigod" in display_name:
        groups.append(
            {
                "label": "DeviceTvmSoftwareVulnerabilities",
                "tables": ["DeviceTvmSoftwareVulnerabilities", "DeviceTvmSoftwareVulnerabilitiesV2"],
            }
        )

    if solution in {"azuredevopsauditing", "azure devops auditing"}:
        groups.append({"label": "AzureDevOpsAuditing", "tables": ["AzureDevOpsAuditing"]})
    if "defender for endpoint" in solution or solution == "microsoftdefenderforendpoint":
        groups.append(
            {
                "label": "DeviceEvents",
                "tables": [
                    "DeviceEvents",
                    "DeviceFileEvents",
                    "DeviceProcessEvents",
                    "DeviceNetworkEvents",
                    "DeviceRegistryEvents",
                    "DeviceImageLoadEvents",
                ],
            }
        )

    return groups


def _filter_by_workspace(
    templates: List[Dict[str, Any]],
    workspace_tables: Dict[str, str],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    if not workspace_tables:
        return templates, []

    available = set(workspace_tables.keys())
    kept: List[Dict[str, Any]] = []
    excluded: List[Dict[str, Any]] = []

    for entry in templates:
        groups = _infer_table_groups(entry)
        if not groups:
            excluded.append(
                {
                    "name": entry.get("name"),
                    "display_name": entry.get("display_name"),
                    "reason": "no_supported_tables_inferred",
                }
            )
            continue
        missing = []
        for group in groups:
            tables = {str(t).lower() for t in group.get("tables", [])}
            if not (tables & available):
                missing.append(group.get("label") or ",".join(sorted(tables)))
        if missing:
            excluded.append(
                {
                    "name": entry.get("name"),
                    "display_name": entry.get("display_name"),
                    "reason": "missing_tables",
                    "missing": missing,
                }
            )
            continue
        kept.append(entry)

    return kept, excluded


def _write_csv(path: Path, templates: List[Dict[str, Any]]) -> None:
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=[
                "rank",
                "display_name",
                "template_id",
                "severity",
                "tactics",
                "solution",
                "required_connectors",
            ],
        )
        writer.writeheader()
        for idx, entry in enumerate(templates, start=1):
            writer.writerow(
                {
                    "rank": idx,
                    "display_name": entry.get("display_name") or "",
                    "template_id": entry.get("name") or "",
                    "severity": entry.get("severity") or "",
                    "tactics": ",".join(entry.get("tactics") or []),
                    "solution": entry.get("solution") or "",
                    "required_connectors": ",".join(entry.get("required_connectors") or []),
                }
            )


def _write_summary(
    path: Path,
    *,
    assessment_path: Path,
    workspace_path: Path | None,
    content_mapping_path: Path | None,
    source: str,
    templates: List[Dict[str, Any]],
    excluded: List[Dict[str, Any]],
) -> None:
    summary = {
        "generated_from": str(assessment_path),
        "workspace_source": str(workspace_path) if workspace_path else None,
        "content_mapping": str(content_mapping_path) if content_mapping_path else None,
        "recommendation_source": source,
        "count": len(templates),
        "excluded": excluded,
    }
    path.write_text(json.dumps(summary, indent=2), encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate a Sentinel enablement plan from an assessment JSON.")
    parser.add_argument("--assessment", required=True, help="Path to assessment JSON (results/assessment_<ws>.json)")
    parser.add_argument("--limit", type=int, default=10, help="Number of templates to include (default: 10)")
    parser.add_argument(
        "--workspace",
        help="Path to workspace tables JSON (results/workspace_<id>.json). If set, only include templates with data present.",
    )
    parser.add_argument(
        "--content-mapping",
        help="Optional path to content_repo_mapping.json for solution enrichment.",
    )
    parser.add_argument(
        "--installed-only",
        action="store_true",
        help="Only include templates marked installed in the assessment output.",
    )
    parser.add_argument("--out-csv", default="results/enablement_plan.csv", help="Output CSV path")
    parser.add_argument(
        "--out-summary",
        default="results/enablement_plan_summary.json",
        help="Output summary JSON path",
    )
    args = parser.parse_args()

    assessment_path = Path(args.assessment)
    assessment = _load_assessment(assessment_path)

    content_mapping = None
    if args.content_mapping:
        content_mapping = _load_content_mapping(Path(args.content_mapping))

    missing = assessment.get("missing_templates_filtered", [])
    installed_template_ids = set(assessment.get("installed_template_ids", []) or [])
    if args.installed_only:
        if installed_template_ids:
            missing = [entry for entry in missing if entry.get("name") in installed_template_ids]
        else:
            missing = [entry for entry in missing if str(entry.get("status")) == "Installed"]
    if content_mapping:
        for entry in missing:
            if not entry.get("solution") or entry.get("solution") == "unknown":
                template_id = entry.get("name")
                if template_id and template_id in content_mapping:
                    entry["solution"] = content_mapping[template_id]

    workspace_tables: Dict[str, str] = {}
    excluded: List[Dict[str, Any]] = []
    workspace_path = Path(args.workspace) if args.workspace else None
    if workspace_path:
        workspace_tables = _load_workspace_tables(workspace_path)
        missing, excluded = _filter_by_workspace(missing, workspace_tables)

    ranked = _rank_templates(missing)[: max(args.limit, 0)]

    csv_path = Path(args.out_csv)
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    _write_csv(csv_path, ranked)

    if args.out_summary:
        summary_path = Path(args.out_summary)
        summary_path.parent.mkdir(parents=True, exist_ok=True)
        source = "installed_only" if args.installed_only else "assessment_templates"
        _write_summary(
            summary_path,
            assessment_path=assessment_path,
            workspace_path=workspace_path,
            content_mapping_path=Path(args.content_mapping) if args.content_mapping else None,
            source=source,
            templates=ranked,
            excluded=excluded,
        )

    print(f"Wrote enablement plan to {csv_path}")


if __name__ == "__main__":
    main()
