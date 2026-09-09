"""
Data models and mappings for Threat Intelligence Indicators (IOCs).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class IOCType(str, Enum):
    IPV4 = "ipv4-addr"
    IPV6 = "ipv6-addr"
    DOMAIN = "domain-name"
    URL = "url"
    FILE_HASH_SHA256 = "file-sha256"
    FILE_HASH_SHA1 = "file-sha1"
    FILE_HASH_MD5 = "file-md5"
    EMAIL = "email-addr"
    UNKNOWN = "unknown"


@dataclass
class IndicatorRecord:
    indicator_id: str
    ioc_type: IOCType
    value: str
    threat_type: Optional[str] = None
    confidence: Optional[int] = None
    description: Optional[str] = None
    valid_until: Optional[str] = None
    source: Optional[str] = None
    tags: List[str] = field(default_factory=list)
    is_active: bool = True


@dataclass
class TelemetrySearchTarget:
    table: str
    target_column: str
    timestamp_column: str = "TimeGenerated"
    entity_type: str = "Host"  # Host, Account, IP, etc.
    description: str = ""


# Telemetry mappings: maps each IOC type to corresponding tables and columns in Sentinel
IOC_TELEMETRY_MAPPINGS: Dict[IOCType, List[TelemetrySearchTarget]] = {
    IOCType.IPV4: [
        TelemetrySearchTarget(
            table="CommonSecurityLog",
            target_column="DestinationIP",
            description="Firewall/Proxy outbound connection destinations",
        ),
        TelemetrySearchTarget(
            table="DeviceNetworkEvents",
            target_column="RemoteIP",
            description="Endpoint network connection outbound IPs",
        ),
        TelemetrySearchTarget(
            table="SigninLogs",
            target_column="IPAddress",
            description="Entra ID sign-in source IP addresses",
        ),
        TelemetrySearchTarget(
            table="AzureActivity",
            target_column="CallerIpAddress",
            description="Azure control-plane caller IP addresses",
        ),
        TelemetrySearchTarget(
            table="W3CIISLog",
            target_column="cIP",
            description="IIS web server client IP addresses",
        ),
    ],
    IOCType.DOMAIN: [
        TelemetrySearchTarget(
            table="DnsEvents",
            target_column="QueryName",
            description="Windows DNS query names",
        ),
        TelemetrySearchTarget(
            table="DeviceNetworkEvents",
            target_column="RemoteUrl",
            description="Endpoint network connection remote hostnames/URLs",
        ),
        TelemetrySearchTarget(
            table="CommonSecurityLog",
            target_column="DestinationHostName",
            description="Proxy and firewall destination hostnames",
        ),
    ],
    IOCType.URL: [
        TelemetrySearchTarget(
            table="CommonSecurityLog",
            target_column="RequestURL",
            description="Proxy / Web security gateway request URLs",
        ),
        TelemetrySearchTarget(
            table="EmailUrlInfo",
            target_column="Url",
            description="URLs delivered via incoming emails",
        ),
        TelemetrySearchTarget(
            table="DeviceNetworkEvents",
            target_column="RemoteUrl",
            description="Endpoint browser and process outbound URLs",
        ),
    ],
    IOCType.FILE_HASH_SHA256: [
        TelemetrySearchTarget(
            table="DeviceFileEvents",
            target_column="SHA256",
            description="Endpoint file creation, modification, and write events",
        ),
        TelemetrySearchTarget(
            table="DeviceProcessEvents",
            target_column="SHA256",
            description="Endpoint process execution binary SHA256 hashes",
        ),
        TelemetrySearchTarget(
            table="CommonSecurityLog",
            target_column="FileHash",
            description="Firewall/AV sandboxing and malware detection file hashes",
        ),
    ],
    IOCType.FILE_HASH_MD5: [
        TelemetrySearchTarget(
            table="DeviceFileEvents",
            target_column="MD5",
            description="Endpoint file creation/modification MD5 hashes",
        ),
        TelemetrySearchTarget(
            table="DeviceProcessEvents",
            target_column="MD5",
            description="Endpoint process execution MD5 hashes",
        ),
    ],
    IOCType.EMAIL: [
        TelemetrySearchTarget(
            table="EmailEvents",
            target_column="SenderFromAddress",
            description="Incoming email message sender addresses",
        ),
    ],
}
