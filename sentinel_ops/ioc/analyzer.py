"""
Analyzes Threat Intelligence inventory posture and health.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List

from sentinel_ops.ioc.collector import IOCCollector


@dataclass
class IOCPostureReport:
    total_indicators: int
    active_indicators: int
    expired_indicators: int
    high_confidence_count: int
    medium_confidence_count: int
    low_confidence_count: int
    by_type: Dict[str, int] = field(default_factory=dict)
    threat_types: Dict[str, int] = field(default_factory=dict)
    observations: List[str] = field(default_factory=list)


class IOCAnalyzer:
    """Evaluates IOC inventory health, expiration, and coverage."""

    def __init__(self, collector: IOCCollector) -> None:
        self.collector = collector

    def analyze(self, workspace_id: str) -> IOCPostureReport:
        summary = self.collector.get_indicator_summary(workspace_id)
        by_type = self.collector.get_indicators_by_type(workspace_id)
        threat_types = self.collector.get_threat_types(workspace_id)

        total = int(summary.get("Total", 0))
        active = int(summary.get("Active", 0))
        expired = int(summary.get("Expired", 0))
        high_conf = int(summary.get("HighConfidence", 0))
        med_conf = int(summary.get("MedConfidence", 0))
        low_conf = int(summary.get("LowConfidence", 0))

        observations: List[str] = []

        if total == 0:
            observations.append(
                "No Threat Intelligence Indicators found. Consider enabling Microsoft Defender TI or TAXII feeds."
            )
        else:
            if expired > active:
                observations.append(
                    f"High expiration rate: {expired} of {total} indicators are expired. Consider reviewing feed TTL."
                )
            if high_conf == 0 and active > 0:
                observations.append(
                    "No indicators have High Confidence (>= 70). Ensure threat feeds include confidence scoring."
                )

        return IOCPostureReport(
            total_indicators=total,
            active_indicators=active,
            expired_indicators=expired,
            high_confidence_count=high_conf,
            medium_confidence_count=med_conf,
            low_confidence_count=low_conf,
            by_type=by_type,
            threat_types=threat_types,
            observations=observations,
        )
