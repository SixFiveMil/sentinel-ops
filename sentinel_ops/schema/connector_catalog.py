"""
Comprehensive catalog mapping Microsoft Sentinel tables to data connectors,
Content Hub solutions, and security domains.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Set


@dataclass
class ConnectorMetadata:
    connector_id: str
    display_name: str
    domain: str  # Identity, Endpoint, Network, Cloud, SecOps, SaaS
    tables: List[str]
    description: str


# Comprehensive catalog of standard Sentinel data connectors and their associated tables
CONNECTOR_CATALOG: Dict[str, ConnectorMetadata] = {
    "AzureActiveDirectory": ConnectorMetadata(
        connector_id="AzureActiveDirectory",
        display_name="Microsoft Entra ID (Azure AD)",
        domain="Identity",
        tables=[
            "SigninLogs",
            "AADNonInteractiveUserSignInLogs",
            "AADServicePrincipalSignInLogs",
            "AADManagedIdentitySignInLogs",
            "AADProvisioningLogs",
            "AuditLogs",
        ],
        description="User sign-ins, audit logs, service principal activity, and directory provisioning.",
    ),
    "MicrosoftDefenderForEndpoint": ConnectorMetadata(
        connector_id="MicrosoftDefenderForEndpoint",
        display_name="Microsoft Defender for Endpoint",
        domain="Endpoint",
        tables=[
            "DeviceEvents",
            "DeviceFileEvents",
            "DeviceProcessEvents",
            "DeviceNetworkEvents",
            "DeviceRegistryEvents",
            "DeviceLogonEvents",
            "DeviceImageLoadEvents",
            "DeviceInfo",
            "DeviceFileCertificateInfo",
        ],
        description="Endpoint detection and response telemetry including process execution and network connections.",
    ),
    "MicrosoftDefenderForIdentity": ConnectorMetadata(
        connector_id="MicrosoftDefenderForIdentity",
        display_name="Microsoft Defender for Identity",
        domain="Identity",
        tables=["IdentityLogonEvents", "IdentityDirectoryEvents", "IdentityQueryEvents"],
        description="On-premises Active Directory security events, Kerberos/NTLM authentication, and LDAP queries.",
    ),
    "MicrosoftDefenderForCloud": ConnectorMetadata(
        connector_id="MicrosoftDefenderForCloud",
        display_name="Microsoft Defender for Cloud",
        domain="Cloud",
        tables=["SecurityAlert", "SecurityRecommendation"],
        description="Cloud security posture and workload protection alerts across Azure, AWS, and GCP.",
    ),
    "MicrosoftDefenderForCloudApps": ConnectorMetadata(
        connector_id="MicrosoftDefenderForCloudApps",
        display_name="Microsoft Defender for Cloud Apps",
        domain="SaaS",
        tables=["CloudAppEvents"],
        description="Cloud discovery and SaaS application activity.",
    ),
    "MicrosoftDefenderForOffice365": ConnectorMetadata(
        connector_id="MicrosoftDefenderForOffice365",
        display_name="Microsoft Defender for Office 365",
        domain="SaaS",
        tables=["EmailEvents", "EmailUrlInfo", "EmailAttachmentInfo", "EmailPostDeliveryEvents"],
        description="Email security telemetry, attachment analysis, and URL clicks.",
    ),
    "WindowsSecurityEvents": ConnectorMetadata(
        connector_id="WindowsSecurityEvents",
        display_name="Windows Security Events (AMA / MMA)",
        domain="Endpoint",
        tables=["SecurityEvent", "WindowsEvent"],
        description="Windows security event log collection via Azure Monitor Agent.",
    ),
    "Syslog": ConnectorMetadata(
        connector_id="Syslog",
        display_name="Syslog (Linux / Appliances)",
        domain="Network",
        tables=["Syslog"],
        description="Standard Linux and appliance syslog event streaming.",
    ),
    "CommonSecurityLog": ConnectorMetadata(
        connector_id="CommonSecurityLog",
        display_name="Common Event Format (CEF)",
        domain="Network",
        tables=["CommonSecurityLog"],
        description="CEF log streams from firewalls, proxies, and network appliances (Palo Alto, Fortinet, Check Point).",
    ),
    "AzureActivity": ConnectorMetadata(
        connector_id="AzureActivity",
        display_name="Azure Activity",
        domain="Cloud",
        tables=["AzureActivity"],
        description="Azure subscription-level events, resource creation, role assignments, and service health.",
    ),
    "Office365": ConnectorMetadata(
        connector_id="Office365",
        display_name="Office 365 Activity",
        domain="SaaS",
        tables=["OfficeActivity"],
        description="User and admin operations in Exchange, SharePoint, OneDrive, and Microsoft Teams.",
    ),
    "ThreatIntelligence": ConnectorMetadata(
        connector_id="ThreatIntelligence",
        display_name="Microsoft Sentinel Threat Intelligence (TAXII / Upload API)",
        domain="SecOps",
        tables=["ThreatIntelligenceIndicator"],
        description="Threat indicators (IPs, domains, hashes, URLs) ingested from STIX/TAXII and threat feeds.",
    ),
    "AWSCloudTrail": ConnectorMetadata(
        connector_id="AWSCloudTrail",
        display_name="Amazon Web Services (CloudTrail)",
        domain="Cloud",
        tables=["AWSCloudTrail"],
        description="AWS account activity, API calls, and IAM modifications.",
    ),
    "DnsEvents": ConnectorMetadata(
        connector_id="DnsEvents",
        display_name="Windows DNS Analytics",
        domain="Network",
        tables=["DnsEvents"],
        description="DNS queries, answers, and lookup resolutions.",
    ),
}

# Reverse index: table name (lowercase) -> list of ConnectorMetadata
_TABLE_TO_CONNECTORS: Dict[str, List[ConnectorMetadata]] = {}
for conn in CONNECTOR_CATALOG.values():
    for tbl in conn.tables:
        _TABLE_TO_CONNECTORS.setdefault(tbl.lower(), []).append(conn)


def get_connectors_for_table(table_name: str) -> List[ConnectorMetadata]:
    """Find known connectors associated with a table name."""
    return _TABLE_TO_CONNECTORS.get(table_name.lower(), [])


def identify_domain(table_name: str) -> str:
    """Classify the security domain of a table based on catalog or naming conventions."""
    connectors = get_connectors_for_table(table_name)
    if connectors:
        return connectors[0].domain

    name_lower = table_name.lower()
    if any(k in name_lower for k in ["signin", "identity", "aad", "user", "logon"]):
        return "Identity"
    if any(k in name_lower for k in ["device", "process", "registry", "file", "securityevent", "sysmon"]):
        return "Endpoint"
    if any(k in name_lower for k in ["net", "dns", "firewall", "csl", "cef", "syslog", "traffic", "proxy"]):
        return "Network"
    if any(k in name_lower for k in ["azure", "aws", "gcp", "cloud"]):
        return "Cloud"
    if any(k in name_lower for k in ["alert", "incident", "threat", "ti", "hunting"]):
        return "SecOps"
    return "Custom/Other"
