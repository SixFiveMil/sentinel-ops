#!/usr/bin/env python3
"""
Azure Log Analytics data collector.

Collects table names, schema and sample rows from a Log Analytics workspace
and writes results into a JSON structure for downstream analysis.

Usage examples:
  python datacollector.py --workspace-id <workspace-id>
  python datacollector.py --subscription-id <subscription-id> --discover
    python datacollector.py --assess --subscription-id <subscription-id> --resource-group <rg> --workspace-name <name>

Authentication:
  - Uses DefaultAzureCredential. Set AZURE_CLIENT_ID, AZURE_TENANT_ID,
    AZURE_CLIENT_SECRET for a service principal, or sign-in via Azure CLI.

This tool is intentionally minimal and product-agnostic: it discovers
table names via a workspace query and retrieves schema via Kusto's
`getschema` operator and samples via `take`.
"""
import argparse
import base64
import json
import math
import os
import random
import sys
import time
from datetime import date, datetime, time as datetime_time, timezone
from decimal import Decimal
from typing import Any, Dict, List, Optional
from uuid import UUID

# Use lazy imports for Azure SDK packages so `--help` can run without them.
DEFAULT_AZURE_IMPORT_HINT = (
    "Missing Azure SDK packages. Please run: python -m pip install -r requirements.txt"
)

KUSTO_TYPE_MAP = {
    "string": "string",
    "char": "string",
    "int": "integer",
    "int16": "integer",
    "int32": "integer",
    "int64": "integer",
    "long": "integer",
    "short": "integer",
    "uint16": "integer",
    "uint32": "integer",
    "uint64": "integer",
    "byte": "integer",
    "sbyte": "integer",
    "real": "number",
    "double": "number",
    "decimal": "number",
    "single": "number",
    "float": "number",
    "bool": "boolean",
    "boolean": "boolean",
    "datetime": "datetime",
    "date": "date",
    "timespan": "duration",
    "guid": "guid",
    "object": "dynamic",
    "byte[]": "bytes",
    "datetime": "datetime",
    "date": "date",
    "timespan": "duration",
    "guid": "guid",
    "dynamic": "dynamic",
    "bytes": "bytes",
}


def get_credential():
    try:
        from azure.identity import AzureCliCredential, InteractiveBrowserCredential
    except Exception:
        print(DEFAULT_AZURE_IMPORT_HINT)
        raise

    # Try Azure CLI credential first (used by VS Code Azure Tools)
    try:
        cred = AzureCliCredential()
        # Test the credential
        cred.get_token("https://management.azure.com/.default")
        print("✓ Using Azure CLI credentials")
        return cred
    except Exception as e:
        print(f"Azure CLI credential failed: {e}")
        print("Falling back to interactive browser login...")

    # Fall back to interactive browser login
    try:
        cred = InteractiveBrowserCredential()
        print("✓ Using interactive browser login")
        return cred
    except Exception:
        print(DEFAULT_AZURE_IMPORT_HINT)
        raise


def warn_if_system_certs_missing():
    try:
        import pip_system_certs  # noqa: F401
    except Exception:
        print(
            "WARNING: pip-system-certs is not installed. "
            "If you see TLS certificate errors, run: python -m pip install pip-system-certs"
        )


def normalize_schema_type(kusto_type: str) -> str:
    if not kusto_type:
        return "unknown"
    raw = str(kusto_type).strip()
    lower = raw.lower()
    if lower.startswith("system."):
        lower = lower.split("system.", 1)[1]
    return KUSTO_TYPE_MAP.get(lower, "unknown")


def normalize_value(value: Any) -> Any:
    if value is None:
        return None
    if isinstance(value, (str, int, bool)):
        return value
    if isinstance(value, float):
        if math.isnan(value):
            return "NaN"
        if math.isinf(value):
            return "Infinity" if value > 0 else "-Infinity"
        return value
    if isinstance(value, Decimal):
        return float(value)
    if isinstance(value, (datetime, date, datetime_time)):
        return value.isoformat()
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, bytes):
        return "base64:" + base64.b64encode(value).decode("ascii")
    if isinstance(value, (list, tuple)):
        return [normalize_value(item) for item in value]
    if isinstance(value, dict):
        return {str(k): normalize_value(v) for k, v in value.items()}
    return str(value)


def _table_columns_map(tables: List[Dict[str, Any]]) -> Dict[str, List[str]]:
    mapping = {}
    for table in tables:
        name = table.get("name")
        cols = table.get("columns") or []
        if not name:
            continue
        mapping[name] = [str(c.get("name")) for c in cols if c.get("name")]
    return mapping


def build_recommendations(tables: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    table_columns = _table_columns_map(tables)
    recommendations = []

    def add_rec(rec_id: str, title: str, rationale: str, evidence_tables: List[str], evidence_cols: List[str]):
        if any(r["id"] == rec_id for r in recommendations):
            return
        recommendations.append(
            {
                "id": rec_id,
                "title": title,
                "rationale": rationale,
                "evidence": {
                    "tables": evidence_tables,
                    "columns": evidence_cols,
                },
            }
        )

    for table_name, cols in table_columns.items():
        lower_cols = {c.lower() for c in cols}
        lower_name = table_name.lower()

        if lower_name in {"securityevent", "sysmon", "deviceprocessevents"} or {
            "processname",
            "commandline",
            "parentprocessname",
        } & lower_cols:
            add_rec(
                rec_id="suspicious-process-exec",
                title="Detect suspicious process execution",
                rationale="Process and command-line fields allow detections for rare or high-risk execution patterns.",
                evidence_tables=[table_name],
                evidence_cols=[c for c in cols if c.lower() in {"processname", "commandline", "parentprocessname"}],
            )

        if lower_name in {"signinlogs", "aadnoninteractiveusersigninlogs"} or {
            "userprincipalname",
            "ipaddress",
            "clientipaddress",
            "location",
        } & lower_cols:
            add_rec(
                rec_id="anomalous-signin",
                title="Flag anomalous sign-ins",
                rationale="Identity and IP/location fields support detections for impossible travel or unfamiliar locations.",
                evidence_tables=[table_name],
                evidence_cols=[
                    c
                    for c in cols
                    if c.lower()
                    in {"userprincipalname", "ipaddress", "clientipaddress", "location"}
                ],
            )

        if lower_name in {"auditlogs", "azureactivity"} or {
            "operationname",
            "result",
            "category",
            "activitystatus",
        } & lower_cols:
            add_rec(
                rec_id="privileged-ops",
                title="Monitor privileged or risky operations",
                rationale="Operation and result fields enable alerts on sensitive changes or repeated failures.",
                evidence_tables=[table_name],
                evidence_cols=[
                    c
                    for c in cols
                    if c.lower() in {"operationname", "result", "category", "activitystatus"}
                ],
            )

        if lower_name in {"securityalert"} or {
            "alertname",
            "alertseverity",
            "tactic",
            "technique",
        } & lower_cols:
            add_rec(
                rec_id="alert-enrichment",
                title="Enrich and correlate security alerts",
                rationale="Alert fields enable correlation and aggregation across detections.",
                evidence_tables=[table_name],
                evidence_cols=[
                    c
                    for c in cols
                    if c.lower() in {"alertname", "alertseverity", "tactic", "technique"}
                ],
            )

        if {
            "remoteip",
            "destinationip",
            "ipaddress",
            "url",
            "remoteurl",
        } & lower_cols:
            add_rec(
                rec_id="external-destination",
                title="Identify unusual external destinations",
                rationale="Network and URL fields support detections for rare or risky external connections.",
                evidence_tables=[table_name],
                evidence_cols=[
                    c
                    for c in cols
                    if c.lower() in {"remoteip", "destinationip", "ipaddress", "url", "remoteurl"}
                ],
            )

    return recommendations


def discover_workspaces(subscription_id: str, credential) -> List[Dict[str, Any]]:
    try:
        from azure.mgmt.loganalytics import LogAnalyticsManagementClient
    except Exception:
        print(DEFAULT_AZURE_IMPORT_HINT)
        raise

    client = LogAnalyticsManagementClient(credential, subscription_id)
    workspaces = []
    for w in client.workspaces.list():
        workspace = {
            "name": w.name,
            "id": w.customer_id if getattr(w, "customer_id", None) else None,
            "resource_id": w.id,
            "location": w.location,
        }
        workspaces.append(workspace)
    return workspaces


def resolve_workspace_by_customer_id(
    subscription_id: str,
    credential,
    workspace_customer_id: str,
) -> Optional[Dict[str, Any]]:
    workspaces = discover_workspaces(subscription_id, credential)
    for ws in workspaces:
        if ws.get("id") and str(ws.get("id")).lower() == str(workspace_customer_id).lower():
            return ws
    return None


def _sleep_with_backoff(attempt: int, base_delay: float, max_delay: float) -> None:
    delay = min(max_delay, base_delay * (2 ** attempt))
    jitter = random.uniform(0, delay * 0.25)
    time.sleep(delay + jitter)


def _query_with_retries(
    logs_client,
    workspace_id: str,
    query: str,
    timespan=None,
    *,
    max_retries: int,
    base_delay: float,
    max_delay: float,
    operation: str,
):
    last_error: Optional[Exception] = None
    for attempt in range(max_retries + 1):
        try:
            return logs_client.query_workspace(workspace_id, query, timespan=timespan)
        except Exception as e:
            last_error = e
            if attempt >= max_retries:
                break
            print(f"  retrying {operation} after error: {e}")
            _sleep_with_backoff(attempt, base_delay, max_delay)
    raise last_error


def query_tables(
    logs_client,
    workspace_id: str,
    *,
    page_size: int,
    max_pages: int,
    max_retries: int,
    base_delay: float,
    max_delay: float,
) -> List[str]:
    # Find table names by summarizing by $table
    tables = []
    offset = 0
    pages = 0
    while True:
        q = (
            "search * | summarize Count=count() by $table "
            "| project Table=$table "
            "| order by Table asc "
            f"| serialize rn = row_number() "
            f"| where rn > {offset} and rn <= {offset + page_size}"
        )
        res = _query_with_retries(
            logs_client,
            workspace_id,
            q,
            timespan=None,
            max_retries=max_retries,
            base_delay=base_delay,
            max_delay=max_delay,
            operation="table discovery",
        )
        if not res.tables:
            break
        table0 = res.tables[0]
        if not table0.rows:
            break
        for row in table0.rows:
            try:
                tname = row[0]
                tables.append(tname)
            except Exception:
                continue
        if len(table0.rows) < page_size:
            break
        offset += page_size
        pages += 1
        if max_pages and pages >= max_pages:
            print("Reached table pagination limit; stopping early.")
            break
    return tables


def get_schema_for_table(
    logs_client,
    workspace_id: str,
    table_name: str,
    *,
    max_retries: int,
    base_delay: float,
    max_delay: float,
) -> List[Dict[str, str]]:
    q = f"{table_name} | getschema"
    res = _query_with_retries(
        logs_client,
        workspace_id,
        q,
        timespan=None,
        max_retries=max_retries,
        base_delay=base_delay,
        max_delay=max_delay,
        operation=f"schema for {table_name}",
    )
    columns = []
    if not res.tables:
        return columns
    # getschema returns a table with columns 'ColumnName' and 'DataType' typically
    table = res.tables[0]
    col_names = [c.name if hasattr(c, "name") else str(c) for c in table.columns]
    name_idx = next((i for i, c in enumerate(col_names) if str(c).lower() in {"columnname", "name"}), None)
    type_idx = next(
        (i for i, c in enumerate(col_names) if str(c).lower() in {"datatype", "columntype", "type"}),
        None,
    )
    for row in table.rows:
        if not row:
            continue
        name_value = row[name_idx] if name_idx is not None and name_idx < len(row) else row[0]
        if name_value is None:
            continue
        type_value = None
        if type_idx is not None and type_idx < len(row):
            type_value = row[type_idx]
        elif len(row) >= 2:
            type_value = row[1]
        columns.append(
            {
                "name": name_value,
                "type": type_value,
                "normalized_type": normalize_schema_type(type_value),
            }
        )
    return columns


def get_sample_rows(
    logs_client,
    workspace_id: str,
    table_name: str,
    limit: int = 10,
    *,
    max_retries: int,
    base_delay: float,
    max_delay: float,
) -> List[Dict[str, Any]]:
    q = f"{table_name} | take {limit}"
    res = _query_with_retries(
        logs_client,
        workspace_id,
        q,
        timespan=None,
        max_retries=max_retries,
        base_delay=base_delay,
        max_delay=max_delay,
        operation=f"sample rows for {table_name}",
    )
    samples = []
    if not res.tables:
        return samples
    t = res.tables[0]
    cols = [c.name if hasattr(c, "name") else str(c) for c in t.columns]
    for row in t.rows:
        doc = {cols[i]: normalize_value(row[i]) for i in range(len(cols))}
        samples.append(doc)
    return samples


def collect_workspace(
    credential,
    workspace_customer_id: str,
    output_dir: str,
    *,
    name_hint: str = None,
    tables_page_size: int,
    tables_max_pages: int,
    max_retries: int,
    retry_base_delay: float,
    retry_max_delay: float,
):
    try:
        from azure.monitor.query import LogsQueryClient

        logs_client = LogsQueryClient(credential)
    except Exception:
        print(DEFAULT_AZURE_IMPORT_HINT)
        raise
    workspace_id = workspace_customer_id
    out: Dict[str, Any] = {
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "workspace": {"customer_id": workspace_customer_id, "name_hint": name_hint},
        "tables": [],
        "recommendations": [],
    }

    print(f"Querying tables in workspace {workspace_id} ...")
    try:
        tables = query_tables(
            logs_client,
            workspace_id,
            page_size=tables_page_size,
            max_pages=tables_max_pages,
            max_retries=max_retries,
            base_delay=retry_base_delay,
            max_delay=retry_max_delay,
        )
    except Exception as e:
        print("Failed to list tables:", e)
        tables = []

    for t in tables:
        print(f"- Inspecting table: {t}")
        schema = []
        samples = []
        try:
            schema = get_schema_for_table(
                logs_client,
                workspace_id,
                t,
                max_retries=max_retries,
                base_delay=retry_base_delay,
                max_delay=retry_max_delay,
            )
        except Exception as e:
            print(f"  schema error for {t}: {e}")
        try:
            samples = get_sample_rows(
                logs_client,
                workspace_id,
                t,
                limit=100,
                max_retries=max_retries,
                base_delay=retry_base_delay,
                max_delay=retry_max_delay,
            )
        except Exception as e:
            print(f"  sample error for {t}: {e}")

        out["tables"].append({"name": t, "columns": schema, "samples": samples})

    out["recommendations"] = build_recommendations(out["tables"])

    # Save JSON
    os.makedirs(output_dir, exist_ok=True)
    fname = f"workspace_{workspace_id}.json"
    path = os.path.join(output_dir, fname)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2, default=str)
    print(f"Saved results to {path}")
    return path


def main():
    p = argparse.ArgumentParser(description="Collect Log Analytics workspace table schemas and samples")
    p.add_argument("--workspace-id", help="Log Analytics workspace customerId (GUID)")
    p.add_argument("--subscription-id", help="Azure subscription id to discover workspaces")
    p.add_argument("--discover", action="store_true", help="Discover workspaces in subscription")
    p.add_argument("--assess", action="store_true", help="Assess Sentinel analytics rules and templates")
    p.add_argument("--build-content-mapping", action="store_true", help="Build content repo mapping cache")
    p.add_argument("--resource-group", help="Azure resource group containing the workspace")
    p.add_argument("--workspace-name", help="Log Analytics workspace name for assessment")
    p.add_argument("--assessment-api-version", default="2023-11-01", help="SecurityInsights API version")
    p.add_argument("--content-api-version", default=None, help="Content hub API version override")
    p.add_argument("--content-repo-owner", default="Azure", help="Content repo owner for template mapping")
    p.add_argument("--content-repo-name", default="Azure-Sentinel", help="Content repo name for template mapping")
    p.add_argument("--content-repo-cache", default=None, help="Path to cached content repo mapping JSON")
    p.add_argument("--content-repo-refresh", action="store_true", help="Refresh content repo mapping cache")
    p.add_argument("--content-repo-max-templates", type=int, default=0, help="Max templates to search in content repo")
    p.add_argument("--content-repo-from-assessment", help="Path to assessment JSON to extract template IDs")
    p.add_argument("--github-token", default=None, help="GitHub token for content repo API access")
    p.add_argument("--output-dir", default="results", help="Directory to write JSON results")
    p.add_argument("--tables-page-size", type=int, default=200, help="Table list page size")
    p.add_argument("--tables-max-pages", type=int, default=0, help="Max table pages to read (0 = no limit)")
    p.add_argument("--max-retries", type=int, default=4, help="Max retries for Log Analytics queries")
    p.add_argument("--retry-base-delay", type=float, default=1.0, help="Base delay for retries in seconds")
    p.add_argument("--retry-max-delay", type=float, default=16.0, help="Max delay for retries in seconds")
    args = p.parse_args()

    warn_if_system_certs_missing()

    if args.build_content_mapping:
        from sentinel_assessment import load_content_repo_mapping, set_github_token

        cache_path = args.content_repo_cache or os.path.join(args.output_dir, "content_repo_mapping.json")
        template_ids = None
        if args.content_repo_from_assessment:
            with open(args.content_repo_from_assessment, "r", encoding="utf-8") as handle:
                assessment = json.load(handle)
            template_ids = [t.get("name") for t in assessment.get("templates", []) if t.get("name")]
        if not template_ids:
            print("Search mapping requires --content-repo-from-assessment with template IDs.")
            sys.exit(2)
        set_github_token(args.github_token)
        load_content_repo_mapping(
            cache_path,
            owner=args.content_repo_owner,
            repo=args.content_repo_name,
            refresh=True,
            template_ids=template_ids,
            max_templates=args.content_repo_max_templates,
        )
        print(f"Saved content repo mapping to {cache_path}")
        return

    cred = get_credential()

    workspace_id = args.workspace_id
    subscription_id = args.subscription_id

    if args.assess:
        if not subscription_id:
            print("Assessment requires --subscription-id")
            sys.exit(2)
        resource_group = args.resource_group
        workspace_name = args.workspace_name
        if not resource_group or not workspace_name:
            if not workspace_id:
                print("Assessment requires --resource-group and --workspace-name, or --workspace-id to look up")
                sys.exit(2)
            ws = resolve_workspace_by_customer_id(subscription_id, cred, workspace_id)
            if not ws or not ws.get("resource_id"):
                print("Could not resolve workspace by customer id. Provide --resource-group and --workspace-name.")
                sys.exit(2)
            from sentinel_assessment import _parse_resource_id

            parsed = _parse_resource_id(ws["resource_id"])
            resource_group = parsed.get("resourcegroups")
            workspace_name = parsed.get("workspaces")
            if not resource_group or not workspace_name:
                print("Failed to parse workspace resource ID. Provide --resource-group and --workspace-name.")
                sys.exit(2)
        from sentinel_assessment import assess_workspace
        from sentinel_assessment import set_github_token

        set_github_token(args.github_token)

        assess_workspace(
            cred,
            subscription_id,
            resource_group,
            workspace_name,
            args.output_dir,
            api_version=args.assessment_api_version,
            content_api_version=args.content_api_version,
            content_repo_owner=args.content_repo_owner,
            content_repo_name=args.content_repo_name,
            content_repo_cache=args.content_repo_cache,
            content_repo_refresh=args.content_repo_refresh,
            content_repo_max_templates=args.content_repo_max_templates,
            max_retries=args.max_retries,
            base_delay=args.retry_base_delay,
            max_delay=args.retry_max_delay,
        )
        return

    # Prompt for workspace ID if not provided
    if not workspace_id and not subscription_id:
        print("\n=== Log Analytics Data Collector ===\n")
        choice = input("Would you like to:\n1. Enter a specific workspace ID\n2. Discover workspaces in a subscription\n\nEnter 1 or 2: ").strip()
        
        if choice == "1":
            workspace_id = input("Enter Log Analytics workspace customer ID (GUID): ").strip()
        elif choice == "2":
            subscription_id = input("Enter Azure subscription ID: ").strip()
            args.discover = True
        else:
            print("Invalid choice.")
            sys.exit(1)

    if workspace_id:
        collect_workspace(
            cred,
            workspace_id,
            args.output_dir,
            tables_page_size=args.tables_page_size,
            tables_max_pages=args.tables_max_pages,
            max_retries=args.max_retries,
            retry_base_delay=args.retry_base_delay,
            retry_max_delay=args.retry_max_delay,
        )
        return

    if args.discover and subscription_id:
        print("Discovering workspaces in subscription", subscription_id)
        wlist = discover_workspaces(subscription_id, cred)
        if not wlist:
            print("No workspaces found or insufficient permissions.")
            return
        for w in wlist:
            cid = w.get("id") or None
            if not cid:
                print("Skipping workspace with no customer id:", w)
                continue
            collect_workspace(
                cred,
                cid,
                args.output_dir,
                name_hint=w.get("name"),
                tables_page_size=args.tables_page_size,
                tables_max_pages=args.tables_max_pages,
                max_retries=args.max_retries,
                retry_base_delay=args.retry_base_delay,
                retry_max_delay=args.retry_max_delay,
            )
        return

    print("You must provide either --workspace-id or both --subscription-id and --discover")
    sys.exit(2)


if __name__ == "__main__":
    main()
