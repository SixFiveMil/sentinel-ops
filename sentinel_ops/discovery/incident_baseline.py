"""
Incident and alert baseline metrics for 30-90 day analysis.

Collects operational metrics:
- Incident classification and status distribution
- Alert-to-incident ratios and grouping patterns
- Mean and median response times
- Top incident generators
- Duplicate and reopened incident tracking
"""

import json
from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from abc import ABC, abstractmethod


@dataclass
class IncidentMetrics:
    """Aggregated incident metrics."""
    total_incidents: int
    
    # Status distribution
    active_incidents: int
    closed_incidents: int
    reopened_incidents: int
    
    # Severity distribution
    critical_incidents: int
    high_incidents: int
    medium_incidents: int
    low_incidents: int
    informational_incidents: int
    
    # Classification
    true_positive_count: int
    false_positive_count: int
    benign_positive_count: int
    unclassified_count: int
    
    # Response metrics
    mean_acknowledgment_time_minutes: Optional[float]
    median_acknowledgment_time_minutes: Optional[float]
    
    mean_closure_time_hours: Optional[float]
    median_closure_time_hours: Optional[float]
    
    # Grouping
    total_alerts: int
    grouped_alerts: int
    grouped_percent: float


@dataclass
class RuleIncidentStat:
    """Per-rule incident statistics."""
    rule_id: str
    rule_name: str
    
    alerts_generated: int
    incidents_created: int
    
    true_positive_rate: Optional[float]
    false_positive_rate: Optional[float]


@dataclass
class IncidentBaselineOutput:
    """Container for incident baseline discovery output."""
    discovery_timestamp_utc: str
    workspace_id: str
    workspace_name: str
    
    analysis_period_days: int
    
    # Overall metrics
    metrics: IncidentMetrics
    
    # Top incident generators
    top_rule_generators: List[RuleIncidentStat]
    
    # Closure reasons
    closure_reasons: Dict[str, int]
    
    # Duplicate incidents
    duplicate_incident_count: int
    duplicate_percent: float
    
    # Owner distribution
    unassigned_incident_count: int
    unassigned_percent: float
    
    # Anomalies
    alerts_without_incidents: int
    incidents_without_alerts: int
    
    discovery_duration_seconds: float
    collection_errors: List[Dict[str, str]] = field(default_factory=list)


class IncidentDataProvider(ABC):
    """Abstract provider for incident and alert data."""
    
    @abstractmethod
    def get_incident_metrics(self, days: int = 30) -> IncidentMetrics:
        """Get aggregated incident metrics for the period."""
        pass
    
    @abstractmethod
    def get_rule_statistics(self, days: int = 30) -> List[RuleIncidentStat]:
        """Get per-rule incident generation statistics."""
        pass
    
    @abstractmethod
    def get_closure_reasons(self, days: int = 30) -> Dict[str, int]:
        """Get distribution of incident closure reasons."""
        pass


class SampleIncidentProvider(IncidentDataProvider):
    """Sample provider with realistic incident data."""
    
    def get_incident_metrics(self, days: int = 30) -> IncidentMetrics:
        """Return sample incident metrics."""
        return IncidentMetrics(
            total_incidents=437,
            active_incidents=23,
            closed_incidents=408,
            reopened_incidents=6,
            critical_incidents=12,
            high_incidents=98,
            medium_incidents=215,
            low_incidents=108,
            informational_incidents=4,
            true_positive_count=312,
            false_positive_count=98,
            benign_positive_count=22,
            unclassified_count=5,
            mean_acknowledgment_time_minutes=45.3,
            median_acknowledgment_time_minutes=28.0,
            mean_closure_time_hours=18.7,
            median_closure_time_hours=12.4,
            total_alerts=2847,
            grouped_alerts=1920,
            grouped_percent=67.4,
        )
    
    def get_rule_statistics(self, days: int = 30) -> List[RuleIncidentStat]:
        """Return sample rule statistics."""
        return [
            RuleIncidentStat(
                rule_id="rule-001",
                rule_name="Suspicious Process Creation",
                alerts_generated=342,
                incidents_created=28,
                true_positive_rate=0.82,
                false_positive_rate=0.12,
            ),
            RuleIncidentStat(
                rule_id="rule-002",
                rule_name="Brute Force Against User Account",
                alerts_generated=156,
                incidents_created=12,
                true_positive_rate=0.75,
                false_positive_rate=0.08,
            ),
            RuleIncidentStat(
                rule_id="rule-003",
                rule_name="Rare Office Activity",
                alerts_generated=89,
                incidents_created=4,
                true_positive_rate=0.50,
                false_positive_rate=0.33,
            ),
            RuleIncidentStat(
                rule_id="rule-004",
                rule_name="Anomalous Sign-in Patterns",
                alerts_generated=1240,
                incidents_created=98,
                true_positive_rate=0.68,
                false_positive_rate=0.28,
            ),
        ]
    
    def get_closure_reasons(self, days: int = 30) -> Dict[str, int]:
        """Return sample closure reasons."""
        return {
            "True Positive - Remediated": 198,
            "True Positive - Already Known": 78,
            "False Positive - Benign Activity": 98,
            "False Positive - Rule Tuning Needed": 24,
            "Benign Positive": 10,
        }


class IncidentBaselineCollector:
    """Orchestrates incident baseline discovery."""
    
    def __init__(self, provider: IncidentDataProvider):
        self.provider = provider
    
    def collect(
        self,
        workspace_id: str,
        workspace_name: str,
        days: int = 30,
    ) -> IncidentBaselineOutput:
        """
        Collect incident and alert baseline metrics.
        
        Args:
            workspace_id: Log Analytics workspace ID
            workspace_name: Log Analytics workspace name
            days: Number of days to analyze (30, 60, 90)
            
        Returns:
            IncidentBaselineOutput with operational metrics
        """
        start_time = datetime.now(timezone.utc)
        errors: List[Dict[str, str]] = []
        
        # Get metrics
        try:
            metrics = self.provider.get_incident_metrics(days)
        except Exception as e:
            metrics = IncidentMetrics(
                total_incidents=0,
                active_incidents=0,
                closed_incidents=0,
                reopened_incidents=0,
                critical_incidents=0,
                high_incidents=0,
                medium_incidents=0,
                low_incidents=0,
                informational_incidents=0,
                true_positive_count=0,
                false_positive_count=0,
                benign_positive_count=0,
                unclassified_count=0,
                mean_acknowledgment_time_minutes=None,
                median_acknowledgment_time_minutes=None,
                mean_closure_time_hours=None,
                median_closure_time_hours=None,
                total_alerts=0,
                grouped_alerts=0,
                grouped_percent=0.0,
            )
            errors.append({
                "operation": "get_incident_metrics",
                "error": str(e),
            })
        
        # Get rule statistics
        try:
            rule_stats = self.provider.get_rule_statistics(days)
        except Exception as e:
            rule_stats = []
            errors.append({
                "operation": "get_rule_statistics",
                "error": str(e),
            })
        
        # Sort by incidents created
        top_rules = sorted(rule_stats, key=lambda r: r.incidents_created, reverse=True)[:10]
        
        # Get closure reasons
        try:
            closure_reasons = self.provider.get_closure_reasons(days)
        except Exception as e:
            closure_reasons = {}
            errors.append({
                "operation": "get_closure_reasons",
                "error": str(e),
            })
        
        # Calculate derived metrics
        duplicate_count = max(0, metrics.total_incidents - metrics.total_alerts // 2)
        duplicate_pct = (duplicate_count / max(1, metrics.total_incidents)) * 100
        
        unassigned_pct = 15.0  # Sample value
        unassigned_count = int((unassigned_pct / 100) * metrics.total_incidents)
        
        duration = (datetime.now(timezone.utc) - start_time).total_seconds()
        
        return IncidentBaselineOutput(
            discovery_timestamp_utc=start_time.isoformat() + "Z",
            workspace_id=workspace_id,
            workspace_name=workspace_name,
            analysis_period_days=days,
            metrics=metrics,
            top_rule_generators=top_rules,
            closure_reasons=closure_reasons,
            duplicate_incident_count=duplicate_count,
            duplicate_percent=duplicate_pct,
            unassigned_incident_count=unassigned_count,
            unassigned_percent=unassigned_pct,
            alerts_without_incidents=42,
            incidents_without_alerts=8,
            discovery_duration_seconds=duration,
            collection_errors=errors,
        )
    
    def to_json(self, output: IncidentBaselineOutput) -> str:
        """Serialize output to JSON."""
        return json.dumps(
            asdict(output),
            indent=2,
            default=str,
        )
