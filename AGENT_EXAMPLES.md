# Security Copilot Agent Examples

This guide provides concrete examples of how to build Security Copilot agents using the discovery data model.

## Example 1: Sentinel Telemetry Analyst

**Purpose:** Monitor data quality and freshness, alert on ingestion issues

**Uses:** `table-quality.json`

```python
import json
from pathlib import Path
from datetime import datetime, timezone, timedelta


class SentinelTelemetryAnalyst:
    """Analyzes table quality and data freshness."""
    
    def __init__(self, discovery_path: Path):
        with open(discovery_path) as f:
            self.data = json.load(f)
        self.priority_tables = self._get_priority_tables()
    
    def _get_priority_tables(self):
        """Return priority table names for monitoring."""
        return [
            "SecurityEvent",
            "WindowsEvent",
            "SigninLogs",
            "AuditLogs",
            "OfficeActivity",
            "ASimProcessEventLogs",
            "ASimDnsActivityLogs",
        ]
    
    def check_data_freshness(self, alert_threshold_minutes: int = 60) -> list:
        """
        Check if tables have recent data.
        
        Returns:
            List of alerts for stale tables
        """
        alerts = []
        now = datetime.now(timezone.utc)
        
        for table in self.data["tables"]:
            table_name = table["table_name"]
            if table_name not in self.priority_tables:
                continue
            
            last_event = datetime.fromisoformat(
                table["last_event_utc"].replace("Z", "+00:00")
            )
            
            age_minutes = (now - last_event).total_seconds() / 60
            
            if age_minutes > alert_threshold_minutes:
                alerts.append({
                    "severity": "High" if age_minutes > 240 else "Medium",
                    "table": table_name,
                    "last_event": table["last_event_utc"],
                    "age_minutes": age_minutes,
                    "message": f"{table_name} has not received data for {age_minutes:.0f} minutes",
                    "recommendation": self._get_remediation(table_name),
                })
        
        return alerts
    
    def check_field_population(self, alert_threshold_percent: float = 50.0) -> list:
        """
        Check if important fields are populated.
        
        Returns:
            List of alerts for low-population fields
        """
        alerts = []
        
        for table in self.data["tables"]:
            table_name = table["table_name"]
            if table_name not in self.priority_tables:
                continue
            
            for field in table.get("important_fields", []):
                if field["population_percent"] < alert_threshold_percent:
                    alerts.append({
                        "severity": "Medium",
                        "table": table_name,
                        "field": field["name"],
                        "population": f"{field['population_percent']:.1f}%",
                        "message": f"{table_name}.{field['name']} is only {field['population_percent']:.1f}% populated",
                        "impact": self._get_field_impact(table_name, field["name"]),
                    })
        
        return alerts
    
    def check_ingestion_latency(self, alert_threshold_minutes: float = 30.0) -> list:
        """
        Check if ingestion latency is acceptable.
        
        Returns:
            List of alerts for high latency
        """
        alerts = []
        
        for table in self.data["tables"]:
            table_name = table["table_name"]
            if table_name not in self.priority_tables:
                continue
            
            latency = table["latency_minutes"]
            if latency["p95"] > alert_threshold_minutes:
                alerts.append({
                    "severity": "Low",
                    "table": table_name,
                    "latency_p95": f"{latency['p95']:.1f}m",
                    "message": f"{table_name}: 95% of events arrive within {latency['p95']:.1f} minutes",
                    "detail": f"P50: {latency['p50']:.1f}m, P99: {latency['p99']:.1f}m",
                })
        
        return alerts
    
    def _get_remediation(self, table_name: str) -> str:
        """Get remediation steps for stale tables."""
        remediations = {
            "SecurityEvent": "1. Verify Windows Event Collector service is running\n2. Check Log Analytics agent connectivity\n3. Review Security event log on domain controllers\n4. Check Windows Firewall rules",
            "SigninLogs": "1. Verify Azure AD is sync'ing to this workspace\n2. Check if Entra ID P2 license is active\n3. Review Microsoft Graph Data Connect status",
            "OfficeActivity": "1. Verify Office 365 audit is enabled\n2. Check Microsoft 365 Compliance Center\n3. Verify service principal permissions for data export",
        }
        return remediations.get(table_name, "1. Check connector configuration\n2. Verify source connectivity\n3. Review connector diagnostics")
    
    def _get_field_impact(self, table_name: str, field_name: str) -> str:
        """Describe which rules are impacted by field population loss."""
        # This would load from analytics-rules.json
        # For now, return generic impact
        return f"This field is used in entity mapping for incident correlation. Low population will reduce incident grouping quality."


# Usage example
if __name__ == "__main__":
    analyst = SentinelTelemetryAnalyst(Path("output/discovery/table-quality.json"))
    
    print("=== Freshness Alerts ===")
    for alert in analyst.check_data_freshness(alert_threshold_minutes=60):
        print(f"[{alert['severity']}] {alert['message']}")
        print(f"      Recommendation: {alert['recommendation']}\n")
    
    print("\n=== Field Population Alerts ===")
    for alert in analyst.check_field_population(alert_threshold_percent=50):
        print(f"[{alert['severity']}] {alert['message']}")
        print(f"      Impact: {alert['impact']}\n")
    
    print("\n=== Latency Alerts ===")
    for alert in analyst.check_ingestion_latency(alert_threshold_minutes=30):
        print(f"[{alert['severity']}] {alert['message']}")
        print(f"      Detail: {alert['detail']}\n")
```

---

## Example 2: Detection Coverage Reviewer

**Purpose:** Assess rule quality and identify tuning opportunities

**Uses:** `analytics-rules.json` + `incident-baseline.json`

```python
import json
from pathlib import Path
from dataclasses import dataclass


@dataclass
class RuleQualityReport:
    rule_id: str
    rule_name: str
    severity: str
    
    # Metrics
    alerts_30d: int
    incidents_30d: int
    conversion_rate: float
    false_positive_rate: float
    
    # Ratings
    conversion_rating: str  # Excellent, Good, Fair, Poor
    fp_rating: str  # Excellent, Good, Fair, Poor
    overall_rating: str  # Excellent, Good, Fair, Poor
    
    # Recommendations
    recommendations: list


class DetectionCoverageReviewer:
    """Reviews detection rule quality and coverage."""
    
    def __init__(self, rules_path: Path, baseline_path: Path):
        with open(rules_path) as f:
            self.rules_data = json.load(f)
        with open(baseline_path) as f:
            self.baseline_data = json.load(f)
        self.top_generators = {
            r["rule_id"]: r for r in self.baseline_data.get("top_rule_generators", [])
        }
    
    def assess_rule_quality(self) -> list:
        """Assess quality of all enabled rules."""
        reports = []
        
        for rule in self.rules_data["rules"]:
            if not rule["enabled"]:
                continue
            
            rule_id = rule["rule_id"]
            stats = self.top_generators.get(rule_id, {})
            
            alerts = stats.get("alerts_generated", 0)
            incidents = stats.get("incidents_created", 0)
            fp_rate = rule.get("false_positive_rate", 0.0)
            
            # Calculate conversion rate
            conversion = (incidents / alerts * 100) if alerts > 0 else 0
            
            # Rate conversion
            if conversion > 20:
                conversion_rating = "Excellent"
            elif conversion > 10:
                conversion_rating = "Good"
            elif conversion > 5:
                conversion_rating = "Fair"
            else:
                conversion_rating = "Poor"
            
            # Rate false-positive rate
            if fp_rate < 0.05:
                fp_rating = "Excellent"
            elif fp_rate < 0.15:
                fp_rating = "Good"
            elif fp_rate < 0.30:
                fp_rating = "Fair"
            else:
                fp_rating = "Poor"
            
            # Overall rating
            if conversion_rating == "Excellent" and fp_rating in ["Excellent", "Good"]:
                overall_rating = "Excellent"
            elif conversion_rating in ["Good", "Fair"] and fp_rating in ["Good", "Fair"]:
                overall_rating = "Good"
            elif conversion_rating == "Poor" or fp_rating == "Poor":
                overall_rating = "Poor"
            else:
                overall_rating = "Fair"
            
            # Generate recommendations
            recommendations = self._get_recommendations(
                rule,
                conversion,
                fp_rate,
                alerts,
            )
            
            report = RuleQualityReport(
                rule_id=rule_id,
                rule_name=rule["name"],
                severity=rule["severity"],
                alerts_30d=alerts,
                incidents_30d=incidents,
                conversion_rate=conversion,
                false_positive_rate=fp_rate,
                conversion_rating=conversion_rating,
                fp_rating=fp_rating,
                overall_rating=overall_rating,
                recommendations=recommendations,
            )
            
            reports.append(report)
        
        return reports
    
    def _get_recommendations(self, rule: dict, conversion: float, fp_rate: float, alert_count: int) -> list:
        """Generate specific recommendations for rule tuning."""
        recommendations = []
        
        # Low conversion recommendation
        if conversion < 5 and alert_count > 100:
            recommendations.append(
                f"Low incident conversion ({conversion:.1f}%). Consider: "
                "1) Adjusting trigger threshold higher, "
                "2) Reviewing entity mappings (currently: {})".format(
                    ", ".join(em["entity_type"] for em in rule.get("entity_mappings", []))
                )
            )
        
        # High false-positive recommendation
        if fp_rate > 0.25:
            recommendations.append(
                f"High false-positive rate ({fp_rate*100:.1f}%). Consider: "
                "1) Adding exclusions for known-benign activity, "
                "2) Using watchlist for approved accounts/IPs, "
                "3) Increasing alert threshold or refining KQL conditions"
            )
        
        # No incidents recommendation
        if alert_count > 0 and conversion == 0:
            recommendations.append(
                "No incidents created. Rule may need tuning or entity mappings adjusted. "
                "Review recent alerts manually to understand why they're not grouping into incidents."
            )
        
        # Great quality
        if rule.get("overall_rating") == "Excellent":
            recommendations.append("✓ This rule is performing well. No tuning needed.")
        
        return recommendations
    
    def generate_report(self) -> str:
        """Generate a summary report of all rules."""
        reports = self.assess_rule_quality()
        
        lines = ["# Detection Coverage Report\n"]
        
        # Summary stats
        excellent = sum(1 for r in reports if r.overall_rating == "Excellent")
        good = sum(1 for r in reports if r.overall_rating == "Good")
        fair = sum(1 for r in reports if r.overall_rating == "Fair")
        poor = sum(1 for r in reports if r.overall_rating == "Poor")
        
        lines.append(f"## Summary\n")
        lines.append(f"- **Excellent:** {excellent} rules")
        lines.append(f"- **Good:** {good} rules")
        lines.append(f"- **Fair:** {fair} rules")
        lines.append(f"- **Poor:** {poor} rules\n")
        
        # Detailed reports
        lines.append(f"## Rules Needing Attention\n")
        
        for report in sorted(reports, key=lambda r: (
            {"Excellent": 0, "Good": 1, "Fair": 2, "Poor": 3}[r.overall_rating]
        )):
            if report.overall_rating in ["Fair", "Poor"]:
                lines.append(f"\n### {report.rule_name}")
                lines.append(f"- **Severity:** {report.severity}")
                lines.append(f"- **Conversion:** {report.conversion_rate:.1f}% ({report.conversion_rating})")
                lines.append(f"- **False-Positive Rate:** {report.false_positive_rate*100:.1f}% ({report.fp_rating})")
                lines.append(f"- **30-Day Metrics:** {report.alerts_30d} alerts → {report.incidents_30d} incidents\n")
                
                for rec in report.recommendations:
                    lines.append(f"⚠ {rec}\n")
        
        return "".join(lines)


# Usage example
if __name__ == "__main__":
    reviewer = DetectionCoverageReviewer(
        Path("output/discovery/analytics-rules.json"),
        Path("output/discovery/incident-baseline.json"),
    )
    
    report = reviewer.generate_report()
    print(report)
    
    # Save to file
    with open("detection-coverage-report.md", "w") as f:
        f.write(report)
```

---

## Example 3: Incident Pattern Analyzer

**Purpose:** Identify anomalies and trends in incident patterns

**Uses:** `incident-baseline.json` + `automation-inventory.json`

```python
import json
from pathlib import Path
from datetime import datetime, timezone


class IncidentPatternAnalyzer:
    """Analyzes incident patterns and identifies anomalies."""
    
    def __init__(self, baseline_path: Path, automation_path: Path):
        with open(baseline_path) as f:
            self.baseline = json.load(f)
        with open(automation_path) as f:
            self.automation = json.load(f)
    
    def analyze_incidents(self) -> dict:
        """Analyze incident metrics and return insights."""
        metrics = self.baseline["metrics"]
        
        analysis = {
            "timestamp": datetime.now(timezone.utc).isoformat() + "Z",
            "total_incidents": metrics["total_incidents"],
            "closure_rate": self._calc_closure_rate(metrics),
            "severity_distribution": self._analyze_severity(metrics),
            "classification": self._analyze_classification(metrics),
            "response_times": self._analyze_response_times(metrics),
            "automation_effectiveness": self._analyze_automation(),
            "anomalies": self._detect_anomalies(metrics),
            "recommendations": self._get_recommendations(metrics),
        }
        
        return analysis
    
    def _calc_closure_rate(self, metrics: dict) -> dict:
        """Calculate incident closure rate."""
        total = metrics["total_incidents"]
        closed = metrics["closed_incidents"]
        
        return {
            "total": total,
            "closed": closed,
            "rate_percent": (closed / total * 100) if total > 0 else 0,
            "open": total - closed,
        }
    
    def _analyze_severity(self, metrics: dict) -> dict:
        """Analyze severity distribution."""
        total = metrics["total_incidents"]
        
        return {
            "critical": {"count": metrics["critical_incidents"], "percent": metrics["critical_incidents"] / total * 100},
            "high": {"count": metrics["high_incidents"], "percent": metrics["high_incidents"] / total * 100},
            "medium": {"count": metrics.get("medium_incidents", 0), "percent": metrics.get("medium_incidents", 0) / total * 100},
            "low": {"count": metrics.get("low_incidents", 0), "percent": metrics.get("low_incidents", 0) / total * 100},
        }
    
    def _analyze_classification(self, metrics: dict) -> dict:
        """Analyze incident classification."""
        total = metrics["total_incidents"]
        
        return {
            "true_positive_rate": metrics.get("true_positive_count", 0) / total * 100 if total > 0 else 0,
            "false_positive_rate": metrics.get("false_positive_count", 0) / total * 100 if total > 0 else 0,
            "benign_rate": metrics.get("benign_positive_count", 0) / total * 100 if total > 0 else 0,
            "unclassified": metrics.get("unclassified_count", 0),
        }
    
    def _analyze_response_times(self, metrics: dict) -> dict:
        """Analyze MTTK (Mean Time To Know) and MTTR."""
        return {
            "mean_ack_minutes": metrics.get("mean_acknowledgment_time_minutes"),
            "median_ack_minutes": metrics.get("median_acknowledgment_time_minutes"),
            "mean_closure_hours": metrics.get("mean_closure_time_hours"),
            "median_closure_hours": metrics.get("median_closure_time_hours"),
        }
    
    def _analyze_automation(self) -> dict:
        """Analyze automation effectiveness."""
        rules = self.automation.get("automation_rules", [])
        
        total_executions = sum(r.get("executions_30d", 0) for r in rules)
        total_successes = sum(r.get("successful_executions_30d", 0) for r in rules)
        total_failures = sum(r.get("failed_executions_30d", 0) for r in rules)
        
        success_rate = (total_successes / total_executions * 100) if total_executions > 0 else 0
        
        return {
            "total_automation_rules": len(rules),
            "enabled": sum(1 for r in rules if r.get("enabled", False)),
            "total_executions_30d": total_executions,
            "successful_30d": total_successes,
            "failed_30d": total_failures,
            "success_rate": success_rate,
            "average_duration_ms": sum(r.get("avg_execution_duration_ms", 0) for r in rules) / len(rules) if rules else 0,
        }
    
    def _detect_anomalies(self, metrics: dict) -> list:
        """Detect anomalies in incident patterns."""
        anomalies = []
        
        # Check closure rate
        closure_rate = (metrics["closed_incidents"] / metrics["total_incidents"] * 100) if metrics["total_incidents"] > 0 else 0
        if closure_rate < 80:
            anomalies.append({
                "type": "low_closure_rate",
                "severity": "High",
                "message": f"Closure rate is only {closure_rate:.1f}%. Expected >80%.",
                "possible_causes": [
                    "Backlog of incidents waiting for investigation",
                    "Analyst capacity issues",
                    "Incidents blocked by dependencies",
                ],
            })
        
        # Check true positive rate
        total = metrics["total_incidents"]
        tp_rate = (metrics.get("true_positive_count", 0) / total * 100) if total > 0 else 0
        if tp_rate < 70:
            anomalies.append({
                "type": "low_true_positive_rate",
                "severity": "Medium",
                "message": f"True-positive rate is {tp_rate:.1f}%. Rule quality or tuning needs review.",
                "possible_causes": [
                    "Rules have high false-positive rates",
                    "Missing watchlist exclusions",
                    "Maintenance windows not being used",
                ],
            })
        
        # Check response time
        mttk = metrics.get("mean_acknowledgment_time_minutes")
        if mttk and mttk > 120:
            anomalies.append({
                "type": "slow_response",
                "severity": "Medium",
                "message": f"Mean acknowledgment time is {mttk:.0f} minutes. Expected <60 minutes.",
                "possible_causes": [
                    "Insufficient staffing",
                    "Alert volume too high",
                    "On-call notification issues",
                ],
            })
        
        return anomalies
    
    def _get_recommendations(self, metrics: dict) -> list:
        """Generate actionable recommendations."""
        recommendations = []
        
        # Rule review
        if metrics.get("false_positive_count", 0) > metrics.get("true_positive_count", 0):
            recommendations.append(
                "⚠ False-positive count exceeds true-positives. "
                "Recommend comprehensive rule tuning review and enabling watchlist exclusions."
            )
        
        # Automation review
        auto_success = sum(r.get("successful_executions_30d", 0) for r in self.automation.get("automation_rules", []))
        if auto_success == 0:
            recommendations.append(
                "⚠ No automation rules have executed in the past 30 days. "
                "Check if automation rules are enabled and triggering appropriately."
            )
        
        # Classification review
        unclassified = metrics.get("unclassified_count", 0)
        if unclassified > 10:
            recommendations.append(
                f"⚠ {unclassified} incidents still unclassified. "
                "Establish SLA for incident classification and periodic review process."
            )
        
        return recommendations


# Usage example
if __name__ == "__main__":
    analyzer = IncidentPatternAnalyzer(
        Path("output/discovery/incident-baseline.json"),
        Path("output/discovery/automation-inventory.json"),
    )
    
    analysis = analyzer.analyze_incidents()
    
    print("# Incident Pattern Analysis\n")
    print(f"**Analysis Date:** {analysis['timestamp']}\n")
    print(f"**Total Incidents:** {analysis['total_incidents']}")
    print(f"**Closure Rate:** {analysis['closure_rate']['rate_percent']:.1f}% ({analysis['closure_rate']['closed']} closed)\n")
    
    print("## Severity Distribution")
    for severity, data in analysis['severity_distribution'].items():
        print(f"- **{severity.capitalize()}:** {data['count']} ({data['percent']:.1f}%)")
    
    print("\n## Classification")
    print(f"- **True Positive Rate:** {analysis['classification']['true_positive_rate']:.1f}%")
    print(f"- **False Positive Rate:** {analysis['classification']['false_positive_rate']:.1f}%")
    
    if analysis['anomalies']:
        print("\n## Detected Anomalies")
        for anomaly in analysis['anomalies']:
            print(f"\n⚠ [{anomaly['severity']}] {anomaly['message']}")
            print("   Possible causes:")
            for cause in anomaly['possible_causes']:
                print(f"   - {cause}")
    
    if analysis['recommendations']:
        print("\n## Recommendations")
        for rec in analysis['recommendations']:
            print(f"- {rec}")
```

---

## Running the Examples

```bash
# Generate discovery data first
python -m sentinel_ops.discovery.orchestrator \
    --workspace-id "12345678-1234-1234-1234-123456789abc" \
    --workspace-name "sec-ops-workspace-prod"

# Run telemetry analyst
python example_agents.py SentinelTelemetryAnalyst

# Run coverage reviewer
python example_agents.py DetectionCoverageReviewer

# Run pattern analyzer
python example_agents.py IncidentPatternAnalyzer
```

## Key Patterns

All these agents follow the same pattern:

1. **Load** discovery JSON file
2. **Parse** to extract relevant metrics
3. **Analyze** using business logic (thresholds, ratings, etc.)
4. **Generate** structured recommendations
5. **Report** with clear, actionable insights

You can extend these agents with:
- Database lookups for historical trends
- API calls to fetch current status
- Machine learning for anomaly detection
- Integration with ticketing systems
- Automated remediation actions (read-only agents first!)

---

## References

- [Discovery Module README](./README.md)
- [Discovery Guide](./DISCOVERY_GUIDE.md)
- [Assessment Report Guide](./RUNBOOK.md)
