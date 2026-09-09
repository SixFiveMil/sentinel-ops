"""
Unified Command Line Interface (CLI) for the Sentinel Operationalization Toolkit.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path
from typing import List, Optional

from sentinel_ops.config import SentinelConfig
from sentinel_ops.core.auth import AuthManager
from sentinel_ops.core.client import LogsQueryWrapper, RestClient
from sentinel_ops.core.sanitization import Sanitizer
from sentinel_ops.ioc.analyzer import IOCAnalyzer, IOCPostureReport
from sentinel_ops.ioc.collector import IOCCollector
from sentinel_ops.ioc.hunter import IOCHunter, WorkspaceHuntingPlan
from sentinel_ops.ioc.models import IOCType
from sentinel_ops.notify.collector import NotificationCollector
from sentinel_ops.notify.gap_analyzer import NotificationGapAnalyzer, NotificationGapReport
from sentinel_ops.notify.recommender import NotificationRecommender
from sentinel_ops.report.generator import ReportGenerator
from sentinel_ops.schema.assessor import SchemaAssessor, SchemaHealthAssessment
from sentinel_ops.schema.collector import ColumnSchema, SchemaCollector, TableInfo, WorkspaceSchemaReport

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("sentinel_ops")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinel-ops",
        description="Microsoft Sentinel Operationalization Toolkit: Schemas, IOC Hunting, and Notification Gaps.",
    )
    parser.add_argument("--subscription-id", help="Azure subscription ID (GUID)")
    parser.add_argument("--resource-group", help="Resource group name containing Sentinel workspace")
    parser.add_argument("--workspace-name", help="Log Analytics workspace name")
    parser.add_argument("--workspace-id", help="Log Analytics Workspace Customer ID (GUID)")
    parser.add_argument("--output-dir", default="output", help="Directory to save generated reports (default: output)")
    parser.add_argument("--sanitize", action="store_true", help="Mask GUIDs, tenant/subscription IDs, and emails")
    parser.add_argument("--debug", action="store_true", help="Enable verbose debug logging")

    subparsers = parser.add_subparsers(dest="command", help="Operational pillar subcommands")

    # 1. Schema subcommand
    p_schema = subparsers.add_parser("schema", help="Assess workspace tables, schemas, and data connectors")
    p_schema.add_argument("--discover", action="store_true", help="Discover all workspaces in the subscription")

    # 2. IOC subcommand
    p_ioc = subparsers.add_parser("ioc", help="Analyze Threat Intelligence IOCs and generate KQL hunting queries")
    p_ioc.add_argument("--lookback-days", type=int, default=7, help="Hunting lookback window in days (default: 7)")

    # 3. Notify subcommand
    p_notify = subparsers.add_parser("notify", help="Assess alert rules, notification automation, and gaps")

    # 4. Assess subcommand (all 3 pillars)
    p_assess = subparsers.add_parser("assess", help="Run full operational assessment across all 3 pillars")
    p_assess.add_argument("--lookback-days", type=int, default=7, help="Lookback window in days (default: 7)")

    # 5. Demo subcommand (offline synthetic run)
    subparsers.add_parser("demo", help="Generate an offline synthetic assessment report without cloud credentials")

    return parser


def run_demo(output_dir: Path, sanitize: bool) -> None:
    """Generates an offline demonstration assessment report with representative Sentinel data."""
    logger.info("Running offline demonstration assessment...")

    # Synthetic tables
    tables = [
        TableInfo(
            name="SigninLogs",
            domain="Identity",
            connectors=["Microsoft Entra ID (Azure AD)"],
            column_count=35,
            columns=[
                ColumnSchema("TimeGenerated", "datetime", "datetime"),
                ColumnSchema("UserPrincipalName", "string", "string"),
                ColumnSchema("IPAddress", "string", "string"),
                ColumnSchema("Location", "string", "string"),
                ColumnSchema("ResultType", "string", "string"),
            ],
            ingestion_mb_7d=1420.5,
            last_ingested="2026-09-09T12:00:00Z",
            has_time_generated=True,
        ),
        TableInfo(
            name="CommonSecurityLog",
            domain="Network",
            connectors=["Common Event Format (CEF)"],
            column_count=48,
            columns=[
                ColumnSchema("TimeGenerated", "datetime", "datetime"),
                ColumnSchema("DestinationIP", "string", "string"),
                ColumnSchema("SourceIP", "string", "string"),
                ColumnSchema("RequestURL", "string", "string"),
                ColumnSchema("DeviceVendor", "string", "string"),
            ],
            ingestion_mb_7d=8940.2,
            last_ingested="2026-09-09T12:30:00Z",
            has_time_generated=True,
        ),
        TableInfo(
            name="DeviceProcessEvents",
            domain="Endpoint",
            connectors=["Microsoft Defender for Endpoint"],
            column_count=42,
            columns=[
                ColumnSchema("TimeGenerated", "datetime", "datetime"),
                ColumnSchema("FileName", "string", "string"),
                ColumnSchema("ProcessCommandLine", "string", "string"),
                ColumnSchema("SHA256", "string", "string"),
                ColumnSchema("AccountName", "string", "string"),
            ],
            ingestion_mb_7d=3210.0,
            last_ingested="2026-09-09T12:15:00Z",
            has_time_generated=True,
        ),
        TableInfo(
            name="DnsEvents",
            domain="Network",
            connectors=["Windows DNS Analytics"],
            column_count=22,
            columns=[
                ColumnSchema("TimeGenerated", "datetime", "datetime"),
                ColumnSchema("QueryName", "string", "string"),
                ColumnSchema("ClientIP", "string", "string"),
            ],
            ingestion_mb_7d=1850.3,
            last_ingested="2026-09-09T12:10:00Z",
            has_time_generated=True,
        ),
        TableInfo(
            name="ThreatIntelligenceIndicator",
            domain="SecOps",
            connectors=["Microsoft Sentinel Threat Intelligence (TAXII / Upload API)"],
            column_count=30,
            columns=[
                ColumnSchema("TimeGenerated", "datetime", "datetime"),
                ColumnSchema("IndicatorId", "string", "string"),
                ColumnSchema("NetworkIP", "string", "string"),
                ColumnSchema("DomainName", "string", "string"),
                ColumnSchema("Url", "string", "string"),
                ColumnSchema("FileHashValue", "string", "string"),
            ],
            ingestion_mb_7d=12.4,
            last_ingested="2026-09-09T11:00:00Z",
            has_time_generated=True,
        ),
    ]

    schema_report = WorkspaceSchemaReport(
        workspace_id="00000000-1111-2222-3333-444444444444",
        workspace_name="sec-ops-workspace-prod",
        resource_group="rg-sentinel-prod",
        subscription_id="99999999-8888-7777-6666-555555555555",
        total_tables=len(tables),
        tables=tables,
        domain_breakdown={"Identity": 1, "Network": 2, "Endpoint": 1, "SecOps": 1},
    )

    health = SchemaAssessor.assess(schema_report)

    ioc_report = IOCPostureReport(
        total_indicators=5420,
        active_indicators=4810,
        expired_indicators=610,
        high_confidence_count=1240,
        medium_confidence_count=2300,
        low_confidence_count=1270,
        by_type={
            "ipv4-addr": 2400,
            "domain-name": 1850,
            "url": 720,
            "file-sha256": 450,
        },
        threat_types={"malware": 2100, "c2": 1600, "phishing": 1110},
        observations=["IOC distribution is healthy with high endpoint and network coverage."],
    )

    hunting_plan = IOCHunter.generate_hunting_plan(
        existing_tables=[t.name for t in tables],
        active_ioc_types=[IOCType.IPV4, IOCType.DOMAIN, IOCType.URL, IOCType.FILE_HASH_SHA256],
        lookback_days=7,
    )

    from sentinel_ops.notify.collector import AlertRuleInfo, AutomationRuleInfo

    alert_rules = [
        AlertRuleInfo(
            rule_id="rule-01",
            display_name="Anomalous Sign-in Location",
            rule_type="Scheduled",
            enabled=True,
            severity="High",
            tactics=["InitialAccess"],
            query="SigninLogs | where ResultType == '0'",
            creates_incident=True,
        ),
    ]
    automation_rules = [
        AutomationRuleInfo(
            rule_id="auto-01",
            display_name="Tag High Incidents",
            order=1,
            triggering_logic="IncidentCreated",
            actions=[{"actionType": "AddTag"}],
            has_playbook_action=False,
        )
    ]

    gap_report = NotificationGapAnalyzer.analyze_gaps(
        tables=tables,
        alert_rules=alert_rules,
        automation_rules=automation_rules,
        active_ioc_types=[IOCType.IPV4, IOCType.DOMAIN, IOCType.URL, IOCType.FILE_HASH_SHA256],
    )

    recommendations = NotificationRecommender.recommend(gap_report)

    gen = ReportGenerator()
    out_files = gen.write_report_files(
        output_dir=output_dir,
        schema_report=schema_report,
        health=health,
        ioc_report=ioc_report,
        hunting_plan=hunting_plan,
        gap_report=gap_report,
        recommendations=recommendations,
        sanitize=sanitize,
    )

    print("\n" + "=" * 70)
    print("DEMO ASSESSMENT COMPLETED SUCCESSFULLY")
    print("=" * 70)
    print(f"  Markdown Report: {out_files['markdown']}")
    print(f"  JSON Artifact:   {out_files['json']}")
    print("=" * 70 + "\n")


def main() -> None:
    parser = _build_parser()
    args = parser.parse_args()

    if args.debug:
        logging.getLogger().setLevel(logging.DEBUG)

    cfg = SentinelConfig.from_env()
    # CLI args override environment
    if args.subscription_id:
        cfg.subscription_id = args.subscription_id
    if args.resource_group:
        cfg.resource_group = args.resource_group
    if args.workspace_name:
        cfg.workspace_name = args.workspace_name
    if args.workspace_id:
        cfg.workspace_id = args.workspace_id
    if args.output_dir:
        cfg.output_dir = Path(args.output_dir)
    if args.sanitize:
        cfg.sanitize = True

    cmd = args.command or "assess"

    if cmd == "demo":
        run_demo(output_dir=cfg.output_dir, sanitize=cfg.sanitize)
        return

    # For live Azure operations, initialize AuthManager
    auth = AuthManager(tenant_id=cfg.tenant_id, client_id=cfg.client_id, client_secret=cfg.client_secret)
    try:
        cred = auth.get_credential()
    except Exception as e:
        logger.error(
            "Authentication failed or Azure SDK is missing.\n"
            "To test the tool offline, run: python -m sentinel_ops.cli demo\n"
            "To install Azure dependencies, run: pip install -r requirements.txt\n"
            "Error details: %s",
            e,
        )
        sys.exit(1)

    rest_client = RestClient(token_getter=auth.get_token)
    logs_wrapper = LogsQueryWrapper(credential=cred)

    if not cfg.workspace_id and not (cfg.subscription_id and cfg.resource_group and cfg.workspace_name):
        logger.error(
            "Please provide --workspace-id (GUID) or "
            "--subscription-id, --resource-group, and --workspace-name."
        )
        sys.exit(1)

    target_ws = cfg.workspace_id or cfg.workspace_name or "default-workspace"

    # Execute selected command
    schema_collector = SchemaCollector(logs_wrapper=logs_wrapper, rest_client=rest_client)
    schema_report = schema_collector.assess_workspace(
        workspace_id=target_ws,
        workspace_name=cfg.workspace_name,
        resource_group=cfg.resource_group,
        subscription_id=cfg.subscription_id,
    )
    health = SchemaAssessor.assess(schema_report)

    ioc_report = None
    hunting_plan = None
    if cmd in ("ioc", "assess"):
        ioc_collector = IOCCollector(logs_wrapper=logs_wrapper)
        ioc_analyzer = IOCAnalyzer(collector=ioc_collector)
        ioc_report = ioc_analyzer.analyze(target_ws)
        active_types = [IOCType(t) for t in ioc_report.by_type.keys() if t in IOCType.__members__.values()]
        if not active_types:
            active_types = [IOCType.IPV4, IOCType.DOMAIN, IOCType.URL, IOCType.FILE_HASH_SHA256]
        hunting_plan = IOCHunter.generate_hunting_plan(
            existing_tables=[t.name for t in schema_report.tables],
            active_ioc_types=active_types,
            lookback_days=getattr(args, "lookback_days", 7),
        )

    gap_report = None
    recommendations = None
    if cmd in ("notify", "assess") and cfg.subscription_id and cfg.resource_group and cfg.workspace_name:
        notify_collector = NotificationCollector(rest_client=rest_client, logs_wrapper=logs_wrapper)
        alert_rules = notify_collector.get_alert_rules(cfg.subscription_id, cfg.resource_group, cfg.workspace_name)
        auto_rules = notify_collector.get_automation_rules(cfg.subscription_id, cfg.resource_group, cfg.workspace_name)
        active_types = [IOCType(t) for t in (ioc_report.by_type.keys() if ioc_report else []) if t in IOCType.__members__.values()]
        gap_report = NotificationGapAnalyzer.analyze_gaps(
            tables=schema_report.tables,
            alert_rules=alert_rules,
            automation_rules=auto_rules,
            active_ioc_types=active_types,
        )
        recommendations = NotificationRecommender.recommend(gap_report)

    generator = ReportGenerator()
    out = generator.write_report_files(
        output_dir=cfg.output_dir,
        schema_report=schema_report,
        health=health,
        ioc_report=ioc_report,
        hunting_plan=hunting_plan,
        gap_report=gap_report,
        recommendations=recommendations,
        sanitize=cfg.sanitize,
    )

    print("\n" + "=" * 70)
    print("SENTINEL OPERATIONALIZATION ASSESSMENT COMPLETE")
    print("=" * 70)
    print(f"  Markdown Report: {out['markdown']}")
    print(f"  JSON Artifact:   {out['json']}")
    print("=" * 70 + "\n")


if __name__ == "__main__":
    main()
