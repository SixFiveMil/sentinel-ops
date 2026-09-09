"""
Collector for Microsoft Sentinel Threat Intelligence indicators (IOCs).
Pulls IOC schemas, active indicators, and health statistics from ThreatIntelligenceIndicator table.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from sentinel_ops.core.client import LogsQueryWrapper
from sentinel_ops.ioc.models import IOCType, IndicatorRecord

logger = logging.getLogger(__name__)


def parse_ioc_type(raw: Optional[str]) -> IOCType:
    if not raw:
        return IOCType.UNKNOWN
    r = str(raw).lower().strip()
    if "ipv4" in r or "ip" in r:
        return IOCType.IPV4
    if "ipv6" in r:
        return IOCType.IPV6
    if "domain" in r:
        return IOCType.DOMAIN
    if "url" in r:
        return IOCType.URL
    if "sha256" in r:
        return IOCType.FILE_HASH_SHA256
    if "sha1" in r:
        return IOCType.FILE_HASH_SHA1
    if "md5" in r:
        return IOCType.FILE_HASH_MD5
    if "email" in r:
        return IOCType.EMAIL
    return IOCType.UNKNOWN


class IOCCollector:
    """Collects IOC schema and metadata from ThreatIntelligenceIndicator table."""

    def __init__(self, logs_wrapper: LogsQueryWrapper) -> None:
        self.logs_wrapper = logs_wrapper

    def get_indicator_summary(self, workspace_id: str) -> Dict[str, Any]:
        """
        Queries ThreatIntelligenceIndicator table for aggregated summary:
        total indicators, count by type, confidence, and expiration status.
        """
        query = (
            "ThreatIntelligenceIndicator "
            "| summarize arg_max(TimeGenerated, *) by IndicatorId "
            "| summarize "
            "    Total = count(), "
            "    Active = countif(Active == true and (isnull(ExpirationDateTime) or ExpirationDateTime > now())), "
            "    Expired = countif(Active == false or ExpirationDateTime <= now()), "
            "    HighConfidence = countif(ConfidenceScore >= 70), "
            "    MedConfidence = countif(ConfidenceScore >= 40 and ConfidenceScore < 70), "
            "    LowConfidence = countif(ConfidenceScore < 40 or isnull(ConfidenceScore))"
        )
        try:
            rows = self.logs_wrapper.query(workspace_id, query, operation="IOC overall summary")
            if rows:
                return rows[0]
        except Exception as e:
            logger.warning("Could not query ThreatIntelligenceIndicator overall summary: %s", e)

        return {
            "Total": 0,
            "Active": 0,
            "Expired": 0,
            "HighConfidence": 0,
            "MedConfidence": 0,
            "LowConfidence": 0,
        }

    def get_indicators_by_type(self, workspace_id: str) -> Dict[str, int]:
        """Counts indicators categorized by indicator type (IP, Domain, URL, Hash, etc.)."""
        query = (
            "ThreatIntelligenceIndicator "
            "| summarize arg_max(TimeGenerated, *) by IndicatorId "
            "| where Active == true and (isnull(ExpirationDateTime) or ExpirationDateTime > now()) "
            "| extend Type = case("
            "    isnotempty(NetworkIP) or isnotempty(NetworkDestinationIP) or isnotempty(NetworkSourceIP), 'ipv4-addr', "
            "    isnotempty(DomainName), 'domain-name', "
            "    isnotempty(Url), 'url', "
            "    isnotempty(FileHashValue), 'file-hash', "
            "    isnotempty(EmailSenderAddress), 'email-addr', "
            "    'other') "
            "| summarize Count = count() by Type "
            "| order by Count desc"
        )
        result: Dict[str, int] = {}
        try:
            rows = self.logs_wrapper.query(workspace_id, query, operation="IOC type distribution")
            for r in rows:
                t = str(r.get("Type", "other"))
                c = int(r.get("Count", 0))
                result[t] = c
        except Exception as e:
            logger.warning("Could not query IOC counts by type: %s", e)

        return result

    def get_threat_types(self, workspace_id: str) -> Dict[str, int]:
        """Counts indicators by threat type (e.g. Botnet, C2, Phishing, Ransomware)."""
        query = (
            "ThreatIntelligenceIndicator "
            "| summarize arg_max(TimeGenerated, *) by IndicatorId "
            "| where Active == true "
            "| summarize Count = count() by ThreatType "
            "| order by Count desc"
        )
        result: Dict[str, int] = {}
        try:
            rows = self.logs_wrapper.query(workspace_id, query, operation="IOC threat types")
            for r in rows:
                tt = str(r.get("ThreatType", "Unknown"))
                result[tt] = int(r.get("Count", 0))
        except Exception as e:
            logger.debug("Could not query IOC threat types: %s", e)

        return result
