"""
Environment context and suppression configuration.

Collects and maintains:
- Known systems and infrastructure classification
- Approved accounts and service principals
- Maintenance windows
- Existing watchlists and enrichment data
- Suppression context for detection rules
"""

import json
from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from abc import ABC, abstractmethod


@dataclass
class EnvironmentSystem:
    """Definition of a known system or infrastructure element."""
    system_id: str
    name: str
    tier: str  # Tier0, Tier1, Tier2, Operational, Development, Test
    classification: str  # DomainController, ADFSServer, ExchangeServer, SQLServer, WebServer, etc.
    
    # Network identifiers
    computer_names: List[str] = field(default_factory=list)
    ipv4_addresses: List[str] = field(default_factory=list)
    ipv6_addresses: List[str] = field(default_factory=list)
    dns_names: List[str] = field(default_factory=list)
    
    # Service accounts and identifiers
    service_accounts: List[str] = field(default_factory=list)
    
    # Metadata
    description: Optional[str] = None
    owner: Optional[str] = None
    is_critical: bool = False


@dataclass
class ApprovedAccount:
    """Definition of an approved user or service account."""
    account_id: str
    account_name: str
    account_type: str  # User, ServicePrincipal, ManagedIdentity, AppID
    
    purpose: Optional[str] = None
    owner: Optional[str] = None
    
    # Classification
    is_service_account: bool = False
    is_break_glass: bool = False
    is_break_glass_admin: bool = False
    is_penetration_tester: bool = False
    
    # Metadata
    created_utc: Optional[str] = None
    expires_utc: Optional[str] = None


@dataclass
class ApprovedNetwork:
    """Definition of approved network ranges."""
    network_id: str
    name: str
    
    # Network specification
    ipv4_cidrs: List[str] = field(default_factory=list)
    ipv6_cidrs: List[str] = field(default_factory=list)
    
    purpose: Optional[str] = None  # NAT, VPN, Partner, Datacenter, CDN
    
    # Metadata
    is_internal: bool = True
    owner: Optional[str] = None


@dataclass
class MaintenanceWindow:
    """Definition of a maintenance window."""
    window_id: str
    name: str
    
    start_utc: str
    end_utc: str
    
    # Scope
    affected_systems: List[str] = field(default_factory=list)  # System IDs
    affected_services: List[str] = field(default_factory=list)  # e.g., "Exchange", "AD Sync"
    affected_rules: List[str] = field(default_factory=list)  # Rules to suppress
    
    # Metadata
    description: Optional[str] = None
    owner: Optional[str] = None
    is_recurring: bool = False
    recurrence_pattern: Optional[str] = None  # cron-style


@dataclass
class WatchlistReference:
    """Reference to an existing watchlist."""
    watchlist_name: str
    watchlist_id: str
    
    purpose: str  # AllowList, BlockList, ThreatList, etc.
    
    # Content
    item_count: int
    item_type: str  # IPv4, IPv6, Domain, URL, Hash, Email, Account, etc.
    
    # Metadata
    description: Optional[str] = None
    source: Optional[str] = None
    last_updated_utc: Optional[str] = None


@dataclass
class EnvironmentContextOutput:
    """Container for environment context discovery output."""
    discovery_timestamp_utc: str
    workspace_id: str
    workspace_name: str
    
    # Counts
    systems_defined: int
    accounts_defined: int
    networks_defined: int
    maintenance_windows_active: int
    maintenance_windows_upcoming: int
    watchlists_referenced: int
    
    # Content
    systems: List[EnvironmentSystem]
    approved_accounts: List[ApprovedAccount]
    approved_networks: List[ApprovedNetwork]
    maintenance_windows: List[MaintenanceWindow]
    watchlists: List[WatchlistReference]
    
    # Schema for extending
    schema_version: str = "1.0"
    
    # Metadata
    last_updated_utc: str = ""
    maintained_by: Optional[str] = None
    
    discovery_duration_seconds: float = 0.0
    collection_errors: List[Dict[str, str]] = field(default_factory=list)


class EnvironmentContextDataProvider(ABC):
    """Abstract provider for environment context."""
    
    @abstractmethod
    def get_systems(self) -> List[EnvironmentSystem]:
        """Get known systems and infrastructure."""
        pass
    
    @abstractmethod
    def get_approved_accounts(self) -> List[ApprovedAccount]:
        """Get approved accounts."""
        pass
    
    @abstractmethod
    def get_approved_networks(self) -> List[ApprovedNetwork]:
        """Get approved network ranges."""
        pass
    
    @abstractmethod
    def get_maintenance_windows(self) -> List[MaintenanceWindow]:
        """Get maintenance windows."""
        pass
    
    @abstractmethod
    def get_watchlists(self) -> List[WatchlistReference]:
        """Get watchlist references."""
        pass


class SampleEnvironmentContextProvider(EnvironmentContextDataProvider):
    """Sample provider with realistic environment data."""
    
    def get_systems(self) -> List[EnvironmentSystem]:
        """Return sample systems."""
        return [
            EnvironmentSystem(
                system_id="sys-dc-001",
                name="Primary Domain Controller",
                tier="Tier0",
                classification="DomainController",
                computer_names=["DC-PRIMARY-01"],
                ipv4_addresses=["192.168.1.10"],
                dns_names=["dc-primary-01.contoso.com"],
                is_critical=True,
                owner="Infrastructure Team",
            ),
            EnvironmentSystem(
                system_id="sys-adfs-001",
                name="AD FS Server",
                tier="Tier1",
                classification="ADFSServer",
                computer_names=["ADFS-01"],
                ipv4_addresses=["192.168.2.20"],
                dns_names=["adfs.contoso.com"],
                is_critical=True,
                owner="Identity Team",
            ),
            EnvironmentSystem(
                system_id="sys-sql-001",
                name="Production SQL Server",
                tier="Tier1",
                classification="SQLServer",
                computer_names=["SQL-PROD-01"],
                ipv4_addresses=["192.168.3.30"],
                dns_names=["sql-prod-01.contoso.com"],
                is_critical=True,
                owner="Database Team",
            ),
        ]
    
    def get_approved_accounts(self) -> List[ApprovedAccount]:
        """Return sample approved accounts."""
        return [
            ApprovedAccount(
                account_id="acc-001",
                account_name="CONTOSO\\ADSync",
                account_type="ServicePrincipal",
                purpose="AD-to-Cloud synchronization",
                is_service_account=True,
                owner="Identity Team",
            ),
            ApprovedAccount(
                account_id="acc-002",
                account_name="CONTOSO\\VulnScanner",
                account_type="ServicePrincipal",
                purpose="Vulnerability scanning",
                owner="Security Team",
            ),
            ApprovedAccount(
                account_id="acc-003",
                account_name="admin.breakglass",
                account_type="User",
                purpose="Emergency access",
                is_break_glass_admin=True,
                owner="IT Operations",
            ),
        ]
    
    def get_approved_networks(self) -> List[ApprovedNetwork]:
        """Return sample approved networks."""
        return [
            ApprovedNetwork(
                network_id="net-001",
                name="Internal RFC1918",
                ipv4_cidrs=["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
                purpose="Internal network",
                is_internal=True,
            ),
            ApprovedNetwork(
                network_id="net-002",
                name="VPN Egress",
                ipv4_cidrs=["203.0.113.0/24"],
                purpose="VPN",
                is_internal=False,
                owner="Network Team",
            ),
        ]
    
    def get_maintenance_windows(self) -> List[MaintenanceWindow]:
        """Return sample maintenance windows."""
        now = datetime.now(timezone.utc)
        start_time = now.replace(hour=2, minute=0, second=0, microsecond=0)
        end_time = now.replace(hour=4, minute=0, second=0, microsecond=0)
        
        return [
            MaintenanceWindow(
                window_id="maint-001",
                name="Monthly Patch Tuesday",
                start_utc=start_time.isoformat().replace("+00:00", "") + "Z",
                end_utc=end_time.isoformat().replace("+00:00", "") + "Z",
                affected_systems=["sys-sql-001"],
                affected_services=["SQL Server"],
                affected_rules=["rule-001", "rule-002"],
                is_recurring=True,
                recurrence_pattern="0 2 ? * TUE *",
                owner="Change Management",
            ),
        ]
    
    def get_watchlists(self) -> List[WatchlistReference]:
        """Return sample watchlist references."""
        return [
            WatchlistReference(
                watchlist_name="AllowedDomains",
                watchlist_id="wl-001",
                purpose="AllowList",
                item_count=250,
                item_type="Domain",
                description="Approved external domains",
                last_updated_utc=datetime.now(timezone.utc).isoformat() + "Z",
            ),
            WatchlistReference(
                watchlist_name="KnownVendorIPs",
                watchlist_id="wl-002",
                purpose="AllowList",
                item_count=180,
                item_type="IPv4",
                description="Vendor infrastructure",
                last_updated_utc=datetime.now(timezone.utc).isoformat() + "Z",
            ),
        ]


class EnvironmentContextCollector:
    """Orchestrates environment context discovery."""
    
    def __init__(self, provider: EnvironmentContextDataProvider):
        self.provider = provider
    
    def collect(
        self,
        workspace_id: str,
        workspace_name: str,
    ) -> EnvironmentContextOutput:
        """
        Collect environment context and suppression configuration.
        
        Args:
            workspace_id: Log Analytics workspace ID
            workspace_name: Log Analytics workspace name
            
        Returns:
            EnvironmentContextOutput with environment definitions
        """
        start_time = datetime.now(timezone.utc)
        errors: List[Dict[str, str]] = []
        
        # Collect all data
        systems: List[EnvironmentSystem] = []
        try:
            systems = self.provider.get_systems()
        except Exception as e:
            errors.append({"operation": "get_systems", "error": str(e)})
        
        accounts: List[ApprovedAccount] = []
        try:
            accounts = self.provider.get_approved_accounts()
        except Exception as e:
            errors.append({"operation": "get_approved_accounts", "error": str(e)})
        
        networks: List[ApprovedNetwork] = []
        try:
            networks = self.provider.get_approved_networks()
        except Exception as e:
            errors.append({"operation": "get_approved_networks", "error": str(e)})
        
        windows: List[MaintenanceWindow] = []
        try:
            windows = self.provider.get_maintenance_windows()
        except Exception as e:
            errors.append({"operation": "get_maintenance_windows", "error": str(e)})
        
        watchlists: List[WatchlistReference] = []
        try:
            watchlists = self.provider.get_watchlists()
        except Exception as e:
            errors.append({"operation": "get_watchlists", "error": str(e)})
        
        # Count upcoming vs active maintenance windows
        now = datetime.now(timezone.utc)
        active_windows = sum(1 for w in windows if datetime.fromisoformat(w.start_utc.replace("Z", "+00:00")) <= now)
        upcoming_windows = len(windows) - active_windows
        
        duration = (datetime.now(timezone.utc) - start_time).total_seconds()
        
        return EnvironmentContextOutput(
            discovery_timestamp_utc=start_time.isoformat() + "Z",
            workspace_id=workspace_id,
            workspace_name=workspace_name,
            systems_defined=len(systems),
            accounts_defined=len(accounts),
            networks_defined=len(networks),
            maintenance_windows_active=active_windows,
            maintenance_windows_upcoming=upcoming_windows,
            watchlists_referenced=len(watchlists),
            systems=systems,
            approved_accounts=accounts,
            approved_networks=networks,
            maintenance_windows=windows,
            watchlists=watchlists,
            last_updated_utc=datetime.now(timezone.utc).isoformat() + "Z",
            discovery_duration_seconds=duration,
            collection_errors=errors,
        )
    
    def to_json(self, output: EnvironmentContextOutput) -> str:
        """Serialize output to JSON."""
        return json.dumps(
            asdict(output),
            indent=2,
            default=str,
        )
