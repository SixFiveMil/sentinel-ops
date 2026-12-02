"""
Orchestrator for comprehensive discovery workflow.

Coordinates all discovery modules and outputs JSON files
for Security Copilot agent development.
"""

import json
import sys
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, List, Dict, Any

from .table_quality import (
    TableQualityCollector,
    SampleTableQualityProvider,
)
from .analytics_rules import (
    AnalyticsRulesCollector,
    SampleAnalyticsRulesProvider,
)
from .automation_inventory import (
    AutomationInventoryCollector,
    SampleAutomationProvider,
)
from .incident_baseline import (
    IncidentBaselineCollector,
    SampleIncidentProvider,
)
from .environment_context import (
    EnvironmentContextCollector,
    SampleEnvironmentContextProvider,
)
from .schemas import SchemaValidator, validate_json_file
from .live_providers import (
    LiveTableQualityProvider,
    LiveAnalyticsRulesProvider,
    LiveAutomationInventoryProvider,
    LiveIncidentBaselineProvider,
    LiveEnvironmentContextProvider,
)


class DiscoveryOrchestrator:
    """Orchestrates comprehensive Sentinel discovery workflow."""
    
    def __init__(
        self,
        output_directory: Optional[Path] = None,
        use_sample_data: bool = True,
        workspace_id: Optional[str] = None,
        subscription_id: Optional[str] = None,
        resource_group: Optional[str] = None,
        workspace_name: Optional[str] = None,
    ):
        """
        Initialize discovery orchestrator.
        
        Args:
            output_directory: Directory for JSON output files
            use_sample_data: Use sample data providers (for testing)
            workspace_id: Log Analytics workspace ID (for live mode)
            subscription_id: Azure subscription ID (for live mode)
            resource_group: Resource group containing workspace (for live mode)
            workspace_name: Workspace name (for live mode)
        """
        self.output_dir = output_directory or Path("discovery/output")
        self.output_dir.mkdir(parents=True, exist_ok=True)
        
        self.use_sample_data = use_sample_data
        self.workspace_id = workspace_id
        self.subscription_id = subscription_id
        self.resource_group = resource_group
        self.workspace_name = workspace_name
        
        # Initialize collectors
        self._init_collectors()
    
    def _init_collectors(self):
        """Initialize all collectors with appropriate providers."""
        if self.use_sample_data:
            # Use sample providers for demonstration
            self.table_quality_collector = TableQualityCollector(
                SampleTableQualityProvider()
            )
            self.analytics_rules_collector = AnalyticsRulesCollector(
                SampleAnalyticsRulesProvider()
            )
            self.automation_collector = AutomationInventoryCollector(
                SampleAutomationProvider()
            )
            self.incident_collector = IncidentBaselineCollector(
                SampleIncidentProvider()
            )
            self.environment_collector = EnvironmentContextCollector(
                SampleEnvironmentContextProvider()
            )
        else:
            # Validate required parameters for live mode
            if not all([self.workspace_id, self.subscription_id, self.resource_group, self.workspace_name]):
                raise ValueError(
                    "Live mode requires: workspace_id, subscription_id, "
                    "resource_group, workspace_name"
                )
            
            try:
                # Use live Azure providers
                self.table_quality_collector = TableQualityCollector(
                    LiveTableQualityProvider(
                        workspace_id=self.workspace_id,
                        subscription_id=self.subscription_id,
                        resource_group=self.resource_group,
                        workspace_name=self.workspace_name,
                    )
                )
                self.analytics_rules_collector = AnalyticsRulesCollector(
                    LiveAnalyticsRulesProvider(
                        subscription_id=self.subscription_id,
                        resource_group=self.resource_group,
                        workspace_name=self.workspace_name,
                    )
                )
                self.automation_collector = AutomationInventoryCollector(
                    LiveAutomationInventoryProvider(
                        subscription_id=self.subscription_id,
                        resource_group=self.resource_group,
                        workspace_name=self.workspace_name,
                    )
                )
                self.incident_collector = IncidentBaselineCollector(
                    LiveIncidentBaselineProvider(
                        workspace_id=self.workspace_id,
                        subscription_id=self.subscription_id,
                        resource_group=self.resource_group,
                        workspace_name=self.workspace_name,
                    )
                )
                self.environment_collector = EnvironmentContextCollector(
                    LiveEnvironmentContextProvider(
                        workspace_id=self.workspace_id,
                        subscription_id=self.subscription_id,
                        resource_group=self.resource_group,
                        workspace_name=self.workspace_name,
                    )
                )
            except ImportError as e:
                raise RuntimeError(
                    f"Azure SDK libraries required for live providers. "
                    f"Install with: pip install azure-identity azure-monitor-query "
                    f"azure-mgmt-loganalytics azure-mgmt-securityinsights\n"
                    f"Error: {str(e)}"
                )
    
    def run_discovery(
        self,
        workspace_id: str,
        workspace_name: str,
        incident_lookback_days: int = 30,
    ) -> Dict[str, Any]:
        """
        Run complete discovery workflow.
        
        Args:
            workspace_id: Log Analytics workspace ID
            workspace_name: Log Analytics workspace name
            incident_lookback_days: Number of days for incident analysis
            
        Returns:
            Dictionary with paths to all generated files and summary
        """
        print(f"\n{'='*70}")
        print(f"Sentinel Discovery Orchestrator")
        print(f"Workspace: {workspace_name} ({workspace_id})")
        print(f"Output Directory: {self.output_dir}")
        print(f"{'='*70}\n")
        
        results = {
            "timestamp": datetime.now(timezone.utc).isoformat() + "Z",
            "workspace_id": workspace_id,
            "workspace_name": workspace_name,
            "files_generated": {},
            "summary": {},
            "validation_results": {},
            "errors": [],
        }
        
        # 1. Table Quality Discovery
        print("1. Collecting table quality metrics...")
        try:
            tq_output = self.table_quality_collector.collect(workspace_id, workspace_name)
            tq_file = self._write_json(
                "table-quality.json",
                asdict(tq_output),
            )
            results["files_generated"]["table_quality"] = str(tq_file)
            results["summary"]["tables_profiled"] = tq_output.tables_profiled
            print(f"   [OK] Table quality: {tq_output.tables_profiled} tables profiled")
        except Exception as e:
            results["errors"].append({"module": "table_quality", "error": str(e)})
            print(f"   [ERROR] {e}")
        
        # 2. Analytics Rules Discovery
        print("2. Collecting analytics rules...")
        try:
            ar_output = self.analytics_rules_collector.collect(workspace_id, workspace_name)
            ar_file = self._write_json(
                "analytics-rules.json",
                asdict(ar_output),
            )
            results["files_generated"]["analytics_rules"] = str(ar_file)
            results["summary"]["rules_discovered"] = ar_output.rules_discovered
            results["summary"]["rules_enabled"] = ar_output.rules_enabled
            print(f"   [OK] Analytics rules: {ar_output.rules_discovered} discovered "
                  f"({ar_output.rules_enabled} enabled)")
        except Exception as e:
            results["errors"].append({"module": "analytics_rules", "error": str(e)})
            print(f"   [ERROR] {e}")
        
        # 3. Automation Inventory
        print("3. Collecting automation rules and playbooks...")
        try:
            auto_output = self.automation_collector.collect(workspace_id, workspace_name)
            auto_file = self._write_json(
                "automation-inventory.json",
                asdict(auto_output),
            )
            results["files_generated"]["automation_inventory"] = str(auto_file)
            results["summary"]["automation_rules"] = auto_output.automation_rules_discovered
            results["summary"]["playbooks"] = auto_output.playbooks_discovered
            print(f"   [OK] Automation: {auto_output.automation_rules_discovered} rules, "
                  f"{auto_output.playbooks_discovered} playbooks")
        except Exception as e:
            results["errors"].append({"module": "automation_inventory", "error": str(e)})
            print(f"   [ERROR] {e}")
        
        # 4. Incident Baseline
        print(f"4. Collecting incident baseline ({incident_lookback_days}d)...")
        try:
            inc_output = self.incident_collector.collect(
                workspace_id,
                workspace_name,
                incident_lookback_days,
            )
            inc_file = self._write_json(
                "incident-baseline.json",
                asdict(inc_output),
            )
            results["files_generated"]["incident_baseline"] = str(inc_file)
            results["summary"]["total_incidents"] = inc_output.metrics.total_incidents
            results["summary"]["total_alerts"] = inc_output.metrics.total_alerts
            print(f"   [OK] Incidents: {inc_output.metrics.total_incidents} incidents, "
                  f"{inc_output.metrics.total_alerts} alerts")
        except Exception as e:
            results["errors"].append({"module": "incident_baseline", "error": str(e)})
            print(f"   [ERROR] {e}")
        
        # 5. Environment Context
        print("5. Collecting environment context...")
        try:
            env_output = self.environment_collector.collect(workspace_id, workspace_name)
            env_file = self._write_json(
                "environment-context.json",
                asdict(env_output),
            )
            results["files_generated"]["environment_context"] = str(env_file)
            results["summary"]["systems_defined"] = env_output.systems_defined
            results["summary"]["approved_accounts"] = env_output.accounts_defined
            print(f"   [OK] Environment: {env_output.systems_defined} systems, "
                  f"{env_output.accounts_defined} approved accounts")
        except Exception as e:
            results["errors"].append({"module": "environment_context", "error": str(e)})
            print(f"   [ERROR] {e}")
        
        # Validate all generated files
        print("\n6. Validating output files...")
        try:
            self._validate_outputs(results)
            print("   [OK] All files validated successfully")
        except Exception as e:
            results["errors"].append({"module": "validation", "error": str(e)})
            print(f"   [ERROR] Validation error: {e}")
        
        # Print summary
        print(f"\n{'='*70}")
        print("Discovery Complete")
        print(f"{'='*70}")
        print(f"Files generated: {len(results['files_generated'])}")
        for name, path in results['files_generated'].items():
            print(f"  • {name}: {Path(path).name}")
        
        if results['errors']:
            print(f"\nErrors encountered: {len(results['errors'])}")
            for error in results['errors']:
                print(f"  • {error['module']}: {error['error']}")
        
        return results
    
    def _write_json(self, filename: str, data: Dict[str, Any]) -> Path:
        """
        Write data to JSON file.
        
        Args:
            filename: Output filename
            data: Data to serialize
            
        Returns:
            Path to output file
        """
        output_path = self.output_dir / filename
        with open(output_path, 'w') as f:
            json.dump(data, f, indent=2, default=str)
        return output_path
    
    def _validate_outputs(self, results: Dict[str, Any]) -> None:
        """
        Validate all generated output files.
        
        Args:
            results: Results dictionary to update with validation results
        """
        validators = {
            "table_quality": SchemaValidator.validate_table_quality,
            "analytics_rules": SchemaValidator.validate_analytics_rules,
            "automation_inventory": SchemaValidator.validate_automation_inventory,
            "incident_baseline": SchemaValidator.validate_incident_baseline,
            "environment_context": SchemaValidator.validate_environment_context,
        }
        
        validation_results = {}
        
        for key, file_path in results["files_generated"].items():
            if key in validators:
                is_valid, errors = validate_json_file(
                    Path(file_path),
                    validators[key],
                )
                validation_results[key] = {
                    "valid": is_valid,
                    "errors": errors,
                }
        
        results["validation_results"] = validation_results
    
    def generate_summary_report(self, results: Dict[str, Any]) -> str:
        """
        Generate a markdown summary report.
        
        Args:
            results: Results from run_discovery
            
        Returns:
            Markdown-formatted summary
        """
        md = []
        md.append("# Sentinel Discovery Report\n")
        md.append(f"**Generated:** {results['timestamp']}\n")
        md.append(f"**Workspace:** {results['workspace_name']} ({results['workspace_id']})\n\n")
        
        md.append("## Summary\n")
        for key, value in results.get("summary", {}).items():
            md.append(f"- **{key.replace('_', ' ').title()}:** {value}\n")
        
        md.append("\n## Generated Files\n")
        for name, path in results.get("files_generated", {}).items():
            md.append(f"- [{Path(path).name}]({path})\n")
        
        if results.get("errors"):
            md.append("\n## Errors\n")
            for error in results["errors"]:
                md.append(f"- **{error['module']}:** {error['error']}\n")
        
        return "".join(md)


def main():
    """CLI entry point for discovery orchestrator."""
    import argparse
    
    parser = argparse.ArgumentParser(
        description="Sentinel discovery orchestrator for Security Copilot agents"
    )
    parser.add_argument(
        "--workspace-id",
        required=True,
        help="Log Analytics workspace ID (GUID)",
    )
    parser.add_argument(
        "--workspace-name",
        required=True,
        help="Log Analytics workspace name",
    )
    parser.add_argument(
        "--subscription-id",
        help="Azure subscription ID (required for --live)",
    )
    parser.add_argument(
        "--resource-group",
        help="Resource group containing workspace (required for --live)",
    )
    parser.add_argument(
        "--output-dir",
        default="discovery/output",
        help="Output directory for JSON files",
    )
    parser.add_argument(
        "--incident-lookback",
        type=int,
        choices=[30, 60, 90],
        default=30,
        help="Days to look back for incident analysis",
    )
    parser.add_argument(
        "--live",
        action="store_true",
        help="Use live workspace (requires Azure authentication)",
    )
    
    args = parser.parse_args()
    
    # Validate live mode requirements
    if args.live:
        if not args.subscription_id or not args.resource_group:
            parser.error(
                "--live mode requires --subscription-id and --resource-group"
            )
    
    # Create orchestrator
    orchestrator = DiscoveryOrchestrator(
        output_directory=Path(args.output_dir),
        use_sample_data=not args.live,
        workspace_id=args.workspace_id,
        subscription_id=args.subscription_id,
        resource_group=args.resource_group,
        workspace_name=args.workspace_name,
    )
    
    # Run discovery
    results = orchestrator.run_discovery(
        workspace_id=args.workspace_id,
        workspace_name=args.workspace_name,
        incident_lookback_days=args.incident_lookback,
    )
    
    # Generate summary report
    report = orchestrator.generate_summary_report(results)
    report_path = Path(args.output_dir) / "discovery-summary.md"
    report_path.write_text(report)
    
    print(f"\nSummary report: {report_path}")
    
    # Exit with error code if there were errors
    if results.get("errors"):
        sys.exit(1)


if __name__ == "__main__":
    main()
