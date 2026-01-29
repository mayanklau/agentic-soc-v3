"""
Data Enrichment Pipeline
Enriches normalized security events with threat intelligence, geolocation, and context.
"""

import asyncio
import hashlib
import ipaddress
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from functools import lru_cache
from typing import Any, Optional
from uuid import uuid4

from .normalization import OCSFEvent, SeverityLevel


# =============================================================================
# Enrichment Types
# =============================================================================

class EnrichmentType(Enum):
    """Types of enrichment"""
    THREAT_INTEL = "threat_intel"
    GEOLOCATION = "geolocation"
    ASN = "asn"
    WHOIS = "whois"
    DNS = "dns"
    REPUTATION = "reputation"
    ASSET = "asset"
    USER = "user"
    VULNERABILITY = "vulnerability"
    MITRE_ATTACK = "mitre_attack"


class ThreatCategory(Enum):
    """Threat categories for IOCs"""
    MALWARE = "malware"
    PHISHING = "phishing"
    BOTNET = "botnet"
    C2 = "command_and_control"
    SPAM = "spam"
    SCANNER = "scanner"
    BRUTEFORCE = "brute_force"
    EXPLOIT = "exploit"
    APT = "apt"
    RANSOMWARE = "ransomware"
    CRYPTOMINER = "cryptominer"
    TOR_EXIT = "tor_exit"
    VPN = "vpn"
    PROXY = "proxy"
    UNKNOWN = "unknown"


class IndicatorType(Enum):
    """Types of indicators"""
    IP = "ip"
    DOMAIN = "domain"
    URL = "url"
    EMAIL = "email"
    HASH_MD5 = "hash_md5"
    HASH_SHA1 = "hash_sha1"
    HASH_SHA256 = "hash_sha256"
    FILE_NAME = "file_name"
    REGISTRY = "registry"
    CVE = "cve"
    USER_AGENT = "user_agent"


# =============================================================================
# Enrichment Results
# =============================================================================

@dataclass
class ThreatIntelResult:
    """Result from threat intelligence lookup"""
    indicator: str
    indicator_type: IndicatorType
    is_malicious: bool
    confidence: float  # 0.0 - 1.0
    categories: list[ThreatCategory] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    tags: list[str] = field(default_factory=list)
    related_indicators: list[str] = field(default_factory=list)
    mitre_techniques: list[str] = field(default_factory=list)
    description: Optional[str] = None
    raw_data: dict = field(default_factory=dict)
    
    def to_dict(self) -> dict:
        return {
            "indicator": self.indicator,
            "indicator_type": self.indicator_type.value,
            "is_malicious": self.is_malicious,
            "confidence": self.confidence,
            "categories": [c.value for c in self.categories],
            "sources": self.sources,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "tags": self.tags,
            "related_indicators": self.related_indicators,
            "mitre_techniques": self.mitre_techniques,
            "description": self.description
        }


@dataclass
class GeoLocation:
    """Geographic location information"""
    country_code: Optional[str] = None
    country_name: Optional[str] = None
    region: Optional[str] = None
    city: Optional[str] = None
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    timezone: Optional[str] = None
    isp: Optional[str] = None
    organization: Optional[str] = None
    
    def to_dict(self) -> dict:
        return {
            "country_code": self.country_code,
            "country_name": self.country_name,
            "region": self.region,
            "city": self.city,
            "latitude": self.latitude,
            "longitude": self.longitude,
            "timezone": self.timezone,
            "isp": self.isp,
            "organization": self.organization
        }


@dataclass
class ASNInfo:
    """Autonomous System Number information"""
    asn: int
    name: Optional[str] = None
    description: Optional[str] = None
    country: Optional[str] = None
    registry: Optional[str] = None
    
    def to_dict(self) -> dict:
        return {
            "asn": self.asn,
            "name": self.name,
            "description": self.description,
            "country": self.country,
            "registry": self.registry
        }


@dataclass
class AssetInfo:
    """Internal asset information"""
    asset_id: str
    hostname: Optional[str] = None
    ip_addresses: list[str] = field(default_factory=list)
    mac_addresses: list[str] = field(default_factory=list)
    asset_type: Optional[str] = None  # server, workstation, network_device, etc.
    criticality: int = 5  # 1-10
    owner: Optional[str] = None
    department: Optional[str] = None
    location: Optional[str] = None
    os: Optional[str] = None
    applications: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    last_seen: Optional[datetime] = None
    vulnerabilities: list[str] = field(default_factory=list)
    
    def to_dict(self) -> dict:
        return {
            "asset_id": self.asset_id,
            "hostname": self.hostname,
            "ip_addresses": self.ip_addresses,
            "mac_addresses": self.mac_addresses,
            "asset_type": self.asset_type,
            "criticality": self.criticality,
            "owner": self.owner,
            "department": self.department,
            "location": self.location,
            "os": self.os,
            "applications": self.applications,
            "tags": self.tags,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "vulnerabilities": self.vulnerabilities
        }


@dataclass
class UserInfo:
    """User context information"""
    user_id: str
    username: Optional[str] = None
    display_name: Optional[str] = None
    email: Optional[str] = None
    department: Optional[str] = None
    title: Optional[str] = None
    manager: Optional[str] = None
    groups: list[str] = field(default_factory=list)
    privileged: bool = False
    service_account: bool = False
    risk_score: float = 0.0
    last_login: Optional[datetime] = None
    location: Optional[str] = None
    
    def to_dict(self) -> dict:
        return {
            "user_id": self.user_id,
            "username": self.username,
            "display_name": self.display_name,
            "email": self.email,
            "department": self.department,
            "title": self.title,
            "manager": self.manager,
            "groups": self.groups,
            "privileged": self.privileged,
            "service_account": self.service_account,
            "risk_score": self.risk_score,
            "last_login": self.last_login.isoformat() if self.last_login else None,
            "location": self.location
        }


@dataclass
class MitreAttackInfo:
    """MITRE ATT&CK mapping information"""
    technique_id: str
    technique_name: str
    tactic: str
    sub_technique_id: Optional[str] = None
    sub_technique_name: Optional[str] = None
    description: Optional[str] = None
    platforms: list[str] = field(default_factory=list)
    data_sources: list[str] = field(default_factory=list)
    detection: Optional[str] = None
    
    def to_dict(self) -> dict:
        return {
            "technique_id": self.technique_id,
            "technique_name": self.technique_name,
            "tactic": self.tactic,
            "sub_technique_id": self.sub_technique_id,
            "sub_technique_name": self.sub_technique_name,
            "description": self.description,
            "platforms": self.platforms,
            "data_sources": self.data_sources,
            "detection": self.detection
        }


@dataclass
class EnrichmentResult:
    """Combined enrichment result"""
    event_id: str
    enrichment_time: datetime = field(default_factory=datetime.utcnow)
    threat_intel: list[ThreatIntelResult] = field(default_factory=list)
    src_geo: Optional[GeoLocation] = None
    dst_geo: Optional[GeoLocation] = None
    src_asn: Optional[ASNInfo] = None
    dst_asn: Optional[ASNInfo] = None
    src_asset: Optional[AssetInfo] = None
    dst_asset: Optional[AssetInfo] = None
    user_context: Optional[UserInfo] = None
    mitre_mappings: list[MitreAttackInfo] = field(default_factory=list)
    risk_score_adjustment: float = 0.0
    severity_adjustment: int = 0
    tags: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    
    def to_dict(self) -> dict:
        return {
            "event_id": self.event_id,
            "enrichment_time": self.enrichment_time.isoformat(),
            "threat_intel": [t.to_dict() for t in self.threat_intel],
            "src_geo": self.src_geo.to_dict() if self.src_geo else None,
            "dst_geo": self.dst_geo.to_dict() if self.dst_geo else None,
            "src_asn": self.src_asn.to_dict() if self.src_asn else None,
            "dst_asn": self.dst_asn.to_dict() if self.dst_asn else None,
            "src_asset": self.src_asset.to_dict() if self.src_asset else None,
            "dst_asset": self.dst_asset.to_dict() if self.dst_asset else None,
            "user_context": self.user_context.to_dict() if self.user_context else None,
            "mitre_mappings": [m.to_dict() for m in self.mitre_mappings],
            "risk_score_adjustment": self.risk_score_adjustment,
            "severity_adjustment": self.severity_adjustment,
            "tags": self.tags,
            "errors": self.errors
        }


# =============================================================================
# Enrichment Providers (Abstract)
# =============================================================================

class BaseEnricher(ABC):
    """Base class for enrichment providers"""
    
    @property
    @abstractmethod
    def enrichment_type(self) -> EnrichmentType:
        pass
    
    @abstractmethod
    async def enrich(self, value: str, value_type: str) -> Optional[dict]:
        pass
    
    @property
    def cache_ttl(self) -> int:
        """Cache TTL in seconds"""
        return 3600


# =============================================================================
# Mock Enrichment Providers (For demonstration)
# =============================================================================

class MockThreatIntelProvider(BaseEnricher):
    """Mock threat intelligence provider"""
    
    # Simulated threat intel database
    KNOWN_MALICIOUS_IPS = {
        "185.220.101.1": {"categories": [ThreatCategory.TOR_EXIT], "confidence": 0.95},
        "45.33.32.156": {"categories": [ThreatCategory.SCANNER], "confidence": 0.8},
        "198.51.100.1": {"categories": [ThreatCategory.BOTNET, ThreatCategory.C2], "confidence": 0.9},
        "203.0.113.50": {"categories": [ThreatCategory.MALWARE], "confidence": 0.85},
    }
    
    KNOWN_MALICIOUS_DOMAINS = {
        "evil.com": {"categories": [ThreatCategory.MALWARE], "confidence": 0.95},
        "phishing-site.net": {"categories": [ThreatCategory.PHISHING], "confidence": 0.9},
        "c2-server.xyz": {"categories": [ThreatCategory.C2], "confidence": 0.88},
        "cryptominer.io": {"categories": [ThreatCategory.CRYPTOMINER], "confidence": 0.85},
    }
    
    KNOWN_MALICIOUS_HASHES = {
        "e99a18c428cb38d5f260853678922e03": {"categories": [ThreatCategory.MALWARE], "confidence": 0.99, "name": "Emotet"},
        "5d41402abc4b2a76b9719d911017c592": {"categories": [ThreatCategory.RANSOMWARE], "confidence": 0.95, "name": "WannaCry"},
    }
    
    @property
    def enrichment_type(self) -> EnrichmentType:
        return EnrichmentType.THREAT_INTEL
    
    async def enrich(self, value: str, value_type: str) -> Optional[ThreatIntelResult]:
        await asyncio.sleep(0.01)  # Simulate API call
        
        value_lower = value.lower()
        indicator_type = self._get_indicator_type(value_type)
        
        if value_type == "ip" and value in self.KNOWN_MALICIOUS_IPS:
            info = self.KNOWN_MALICIOUS_IPS[value]
            return ThreatIntelResult(
                indicator=value,
                indicator_type=indicator_type,
                is_malicious=True,
                confidence=info["confidence"],
                categories=info["categories"],
                sources=["MockThreatIntel"],
                first_seen=datetime.utcnow() - timedelta(days=30),
                last_seen=datetime.utcnow() - timedelta(hours=2),
                tags=["known_bad"]
            )
        
        if value_type == "domain" and value_lower in self.KNOWN_MALICIOUS_DOMAINS:
            info = self.KNOWN_MALICIOUS_DOMAINS[value_lower]
            return ThreatIntelResult(
                indicator=value,
                indicator_type=indicator_type,
                is_malicious=True,
                confidence=info["confidence"],
                categories=info["categories"],
                sources=["MockThreatIntel"],
                first_seen=datetime.utcnow() - timedelta(days=60),
                last_seen=datetime.utcnow() - timedelta(hours=1),
                tags=["known_bad"]
            )
        
        if value_type in ["hash_md5", "hash_sha1", "hash_sha256"]:
            if value_lower in self.KNOWN_MALICIOUS_HASHES:
                info = self.KNOWN_MALICIOUS_HASHES[value_lower]
                return ThreatIntelResult(
                    indicator=value,
                    indicator_type=indicator_type,
                    is_malicious=True,
                    confidence=info["confidence"],
                    categories=info["categories"],
                    sources=["MockThreatIntel"],
                    description=f"Known malware: {info.get('name', 'Unknown')}",
                    tags=["known_malware", info.get("name", "").lower()]
                )
        
        # Not found - return clean result
        return ThreatIntelResult(
            indicator=value,
            indicator_type=indicator_type,
            is_malicious=False,
            confidence=0.0,
            sources=["MockThreatIntel"]
        )
    
    def _get_indicator_type(self, value_type: str) -> IndicatorType:
        mapping = {
            "ip": IndicatorType.IP,
            "domain": IndicatorType.DOMAIN,
            "url": IndicatorType.URL,
            "hash_md5": IndicatorType.HASH_MD5,
            "hash_sha1": IndicatorType.HASH_SHA1,
            "hash_sha256": IndicatorType.HASH_SHA256
        }
        return mapping.get(value_type, IndicatorType.IP)


class MockGeoLocationProvider(BaseEnricher):
    """Mock geolocation provider"""
    
    # Simulated geolocation database
    GEO_DATA = {
        "8.8.8.8": GeoLocation(country_code="US", country_name="United States", city="Mountain View", 
                               region="California", latitude=37.386, longitude=-122.084,
                               isp="Google LLC", organization="Google"),
        "1.1.1.1": GeoLocation(country_code="AU", country_name="Australia", city="Sydney",
                               latitude=-33.869, longitude=151.209,
                               isp="Cloudflare", organization="Cloudflare Inc"),
        "185.220.101.1": GeoLocation(country_code="DE", country_name="Germany", city="Frankfurt",
                                     latitude=50.1109, longitude=8.6821,
                                     isp="Tor Exit Node", organization="Anonymous"),
    }
    
    @property
    def enrichment_type(self) -> EnrichmentType:
        return EnrichmentType.GEOLOCATION
    
    async def enrich(self, value: str, value_type: str) -> Optional[GeoLocation]:
        await asyncio.sleep(0.01)
        
        if value in self.GEO_DATA:
            return self.GEO_DATA[value]
        
        # Generate fake data for unknown IPs
        try:
            ip = ipaddress.ip_address(value)
            if ip.is_private:
                return GeoLocation(
                    country_code="--",
                    country_name="Private Network",
                    organization="Internal"
                )
            
            # Simulate based on IP range
            first_octet = int(str(ip).split('.')[0])
            if first_octet < 50:
                return GeoLocation(country_code="US", country_name="United States")
            elif first_octet < 100:
                return GeoLocation(country_code="EU", country_name="Europe")
            elif first_octet < 150:
                return GeoLocation(country_code="CN", country_name="China")
            else:
                return GeoLocation(country_code="XX", country_name="Unknown")
        except:
            return None


class MockASNProvider(BaseEnricher):
    """Mock ASN provider"""
    
    ASN_DATA = {
        "8.8.8.8": ASNInfo(asn=15169, name="GOOGLE", description="Google LLC", country="US"),
        "1.1.1.1": ASNInfo(asn=13335, name="CLOUDFLARENET", description="Cloudflare Inc", country="US"),
        "185.220.101.1": ASNInfo(asn=0, name="TOR", description="Tor Exit Node", country="XX"),
    }
    
    @property
    def enrichment_type(self) -> EnrichmentType:
        return EnrichmentType.ASN
    
    async def enrich(self, value: str, value_type: str) -> Optional[ASNInfo]:
        await asyncio.sleep(0.01)
        
        if value in self.ASN_DATA:
            return self.ASN_DATA[value]
        
        # Generate mock ASN
        try:
            ip = ipaddress.ip_address(value)
            if ip.is_private:
                return ASNInfo(asn=64512, name="PRIVATE", description="Private Network")
            return ASNInfo(asn=12345, name="UNKNOWN", description="Unknown Provider")
        except:
            return None


class MockAssetProvider(BaseEnricher):
    """Mock internal asset database provider"""
    
    ASSETS = {
        "192.168.1.10": AssetInfo(
            asset_id="ASSET-001",
            hostname="dc01.corp.local",
            ip_addresses=["192.168.1.10"],
            asset_type="server",
            criticality=10,
            owner="IT Operations",
            department="IT",
            os="Windows Server 2019",
            tags=["domain_controller", "critical"],
            applications=["Active Directory", "DNS", "DHCP"]
        ),
        "192.168.1.50": AssetInfo(
            asset_id="ASSET-050",
            hostname="ws-john.corp.local",
            ip_addresses=["192.168.1.50"],
            asset_type="workstation",
            criticality=5,
            owner="John Smith",
            department="Engineering",
            os="Windows 11",
            tags=["developer"],
            applications=["Visual Studio", "Docker"]
        ),
        "192.168.1.100": AssetInfo(
            asset_id="ASSET-100",
            hostname="db01.corp.local",
            ip_addresses=["192.168.1.100"],
            asset_type="server",
            criticality=9,
            owner="DBA Team",
            department="IT",
            os="Linux Ubuntu 22.04",
            tags=["database", "production"],
            applications=["PostgreSQL", "Redis"]
        ),
    }
    
    @property
    def enrichment_type(self) -> EnrichmentType:
        return EnrichmentType.ASSET
    
    async def enrich(self, value: str, value_type: str) -> Optional[AssetInfo]:
        await asyncio.sleep(0.01)
        
        if value in self.ASSETS:
            return self.ASSETS[value]
        
        # Check by hostname
        for asset in self.ASSETS.values():
            if asset.hostname and value.lower() == asset.hostname.lower():
                return asset
        
        return None


class MockUserProvider(BaseEnricher):
    """Mock user database provider"""
    
    USERS = {
        "jsmith": UserInfo(
            user_id="U001",
            username="jsmith",
            display_name="John Smith",
            email="john.smith@corp.com",
            department="Engineering",
            title="Senior Developer",
            groups=["developers", "git-admins"],
            privileged=False,
            risk_score=0.2
        ),
        "admin": UserInfo(
            user_id="U000",
            username="admin",
            display_name="Administrator",
            email="admin@corp.com",
            department="IT",
            title="System Administrator",
            groups=["domain-admins", "server-admins"],
            privileged=True,
            risk_score=0.1
        ),
        "svc-backup": UserInfo(
            user_id="S001",
            username="svc-backup",
            display_name="Backup Service",
            department="IT",
            groups=["backup-operators"],
            privileged=True,
            service_account=True,
            risk_score=0.3
        ),
    }
    
    @property
    def enrichment_type(self) -> EnrichmentType:
        return EnrichmentType.USER
    
    async def enrich(self, value: str, value_type: str) -> Optional[UserInfo]:
        await asyncio.sleep(0.01)
        
        value_lower = value.lower()
        
        # Direct lookup
        if value_lower in self.USERS:
            return self.USERS[value_lower]
        
        # Check by email
        for user in self.USERS.values():
            if user.email and value_lower == user.email.lower():
                return user
        
        return None


class MitreAttackEnricher(BaseEnricher):
    """MITRE ATT&CK mapping enricher"""
    
    # Simplified MITRE ATT&CK mappings based on event patterns
    TECHNIQUE_PATTERNS = {
        # Process patterns
        r"powershell.*-enc": MitreAttackInfo(
            technique_id="T1059.001",
            technique_name="PowerShell",
            tactic="Execution",
            description="PowerShell commands and scripts"
        ),
        r"cmd\.exe.*/c": MitreAttackInfo(
            technique_id="T1059.003",
            technique_name="Windows Command Shell",
            tactic="Execution"
        ),
        r"wmic.*process.*call.*create": MitreAttackInfo(
            technique_id="T1047",
            technique_name="Windows Management Instrumentation",
            tactic="Execution"
        ),
        r"psexec|paexec": MitreAttackInfo(
            technique_id="T1569.002",
            technique_name="Service Execution",
            tactic="Execution"
        ),
        
        # Persistence patterns
        r"schtasks.*/create": MitreAttackInfo(
            technique_id="T1053.005",
            technique_name="Scheduled Task",
            tactic="Persistence"
        ),
        r"reg.*add.*run": MitreAttackInfo(
            technique_id="T1547.001",
            technique_name="Registry Run Keys",
            tactic="Persistence"
        ),
        
        # Credential patterns
        r"mimikatz|sekurlsa": MitreAttackInfo(
            technique_id="T1003.001",
            technique_name="LSASS Memory",
            tactic="Credential Access"
        ),
        r"sam.*dump|hashdump": MitreAttackInfo(
            technique_id="T1003.002",
            technique_name="Security Account Manager",
            tactic="Credential Access"
        ),
        
        # Lateral movement
        r"net.*use.*\\\\": MitreAttackInfo(
            technique_id="T1021.002",
            technique_name="SMB/Windows Admin Shares",
            tactic="Lateral Movement"
        ),
        r"rdp|mstsc": MitreAttackInfo(
            technique_id="T1021.001",
            technique_name="Remote Desktop Protocol",
            tactic="Lateral Movement"
        ),
        
        # Discovery
        r"whoami|net\s+user": MitreAttackInfo(
            technique_id="T1033",
            technique_name="System Owner/User Discovery",
            tactic="Discovery"
        ),
        r"net\s+(group|localgroup)": MitreAttackInfo(
            technique_id="T1069",
            technique_name="Permission Groups Discovery",
            tactic="Discovery"
        ),
        r"ipconfig|ifconfig|netstat": MitreAttackInfo(
            technique_id="T1016",
            technique_name="System Network Configuration Discovery",
            tactic="Discovery"
        ),
        
        # Defense evasion
        r"del.*\\windows\\.*\.evtx": MitreAttackInfo(
            technique_id="T1070.001",
            technique_name="Clear Windows Event Logs",
            tactic="Defense Evasion"
        ),
        r"(disable|stop).*defender": MitreAttackInfo(
            technique_id="T1562.001",
            technique_name="Disable or Modify Tools",
            tactic="Defense Evasion"
        ),
        
        # Exfiltration
        r"curl.*-d.*@|wget.*--post-file": MitreAttackInfo(
            technique_id="T1048.003",
            technique_name="Exfiltration Over Unencrypted Protocol",
            tactic="Exfiltration"
        ),
    }
    
    @property
    def enrichment_type(self) -> EnrichmentType:
        return EnrichmentType.MITRE_ATTACK
    
    async def enrich(self, value: str, value_type: str) -> list[MitreAttackInfo]:
        """Match event content against MITRE patterns"""
        matches = []
        value_lower = value.lower()
        
        for pattern, technique in self.TECHNIQUE_PATTERNS.items():
            if re.search(pattern, value_lower, re.IGNORECASE):
                matches.append(technique)
        
        return matches


# =============================================================================
# Enrichment Cache
# =============================================================================

class EnrichmentCache:
    """Simple in-memory cache for enrichment results"""
    
    def __init__(self, default_ttl: int = 3600):
        self._cache: dict[str, tuple[Any, datetime]] = {}
        self._default_ttl = default_ttl
    
    def get(self, key: str) -> Optional[Any]:
        """Get cached value if not expired"""
        if key in self._cache:
            value, expiry = self._cache[key]
            if datetime.utcnow() < expiry:
                return value
            del self._cache[key]
        return None
    
    def set(self, key: str, value: Any, ttl: Optional[int] = None) -> None:
        """Cache a value"""
        ttl = ttl or self._default_ttl
        expiry = datetime.utcnow() + timedelta(seconds=ttl)
        self._cache[key] = (value, expiry)
    
    def invalidate(self, key: str) -> None:
        """Remove a cached value"""
        self._cache.pop(key, None)
    
    def clear(self) -> None:
        """Clear all cached values"""
        self._cache.clear()
    
    def cleanup(self) -> int:
        """Remove expired entries, return count removed"""
        now = datetime.utcnow()
        expired = [k for k, (_, exp) in self._cache.items() if now >= exp]
        for k in expired:
            del self._cache[k]
        return len(expired)


# =============================================================================
# Enrichment Engine
# =============================================================================

class EnrichmentEngine:
    """Main engine for enriching security events"""
    
    def __init__(self):
        # Initialize providers
        self.threat_intel = MockThreatIntelProvider()
        self.geolocation = MockGeoLocationProvider()
        self.asn_provider = MockASNProvider()
        self.asset_provider = MockAssetProvider()
        self.user_provider = MockUserProvider()
        self.mitre_enricher = MitreAttackEnricher()
        
        # Cache
        self.cache = EnrichmentCache()
        
        # Statistics
        self.stats = {
            "total_enriched": 0,
            "cache_hits": 0,
            "cache_misses": 0,
            "threat_intel_hits": 0,
            "enrichment_errors": 0
        }
        
        # Configuration
        self.config = {
            "enable_threat_intel": True,
            "enable_geolocation": True,
            "enable_asn": True,
            "enable_asset_lookup": True,
            "enable_user_lookup": True,
            "enable_mitre_mapping": True,
            "parallel_enrichment": True
        }
    
    async def enrich_event(self, event: OCSFEvent) -> EnrichmentResult:
        """Enrich a single OCSF event"""
        self.stats["total_enriched"] += 1
        
        result = EnrichmentResult(
            event_id=event.metadata.uid
        )
        
        try:
            # Extract indicators from event
            indicators = self._extract_indicators(event)
            
            if self.config["parallel_enrichment"]:
                # Run enrichments in parallel
                await self._parallel_enrich(event, indicators, result)
            else:
                # Run enrichments sequentially
                await self._sequential_enrich(event, indicators, result)
            
            # Calculate risk adjustments
            self._calculate_risk_adjustments(result)
            
        except Exception as e:
            self.stats["enrichment_errors"] += 1
            result.errors.append(f"Enrichment failed: {str(e)}")
        
        return result
    
    async def enrich_events(self, events: list[OCSFEvent]) -> list[EnrichmentResult]:
        """Enrich multiple events"""
        tasks = [self.enrich_event(e) for e in events]
        return await asyncio.gather(*tasks)
    
    def _extract_indicators(self, event: OCSFEvent) -> dict[str, list[tuple[str, str]]]:
        """Extract indicators from event"""
        indicators = {
            "ips": [],
            "domains": [],
            "hashes": [],
            "users": [],
            "content": []
        }
        
        # Extract IPs
        if event.src_endpoint and event.src_endpoint.ip:
            indicators["ips"].append((event.src_endpoint.ip, "src"))
        if event.dst_endpoint and event.dst_endpoint.ip:
            indicators["ips"].append((event.dst_endpoint.ip, "dst"))
        if event.device and event.device.ip:
            indicators["ips"].append((event.device.ip, "device"))
        
        # Extract domains
        if event.dst_endpoint and event.dst_endpoint.hostname:
            indicators["domains"].append((event.dst_endpoint.hostname, "dst"))
        
        # Extract users
        if event.user and event.user.name:
            indicators["users"].append((event.user.name, "user"))
        
        # Extract content for MITRE mapping
        content_parts = []
        if event.message:
            content_parts.append(event.message)
        if event.process and event.process.cmd_line:
            content_parts.append(event.process.cmd_line)
        if event.raw_data:
            content_parts.append(event.raw_data[:1000])
        
        indicators["content"] = [(" ".join(content_parts), "content")]
        
        # Extract hashes from file info
        if event.file and event.file.hashes:
            for h in event.file.hashes:
                if isinstance(h, dict):
                    hash_value = h.get("value", "")
                    hash_type = h.get("algorithm", "").lower()
                    if len(hash_value) == 32:
                        indicators["hashes"].append((hash_value, "hash_md5"))
                    elif len(hash_value) == 40:
                        indicators["hashes"].append((hash_value, "hash_sha1"))
                    elif len(hash_value) == 64:
                        indicators["hashes"].append((hash_value, "hash_sha256"))
        
        return indicators
    
    async def _parallel_enrich(self, event: OCSFEvent, indicators: dict, result: EnrichmentResult) -> None:
        """Run enrichments in parallel"""
        tasks = []
        
        # Threat intel for IPs
        if self.config["enable_threat_intel"]:
            for ip, location in indicators["ips"]:
                tasks.append(self._enrich_threat_intel(ip, "ip", result))
            for domain, _ in indicators["domains"]:
                tasks.append(self._enrich_threat_intel(domain, "domain", result))
            for hash_val, hash_type in indicators["hashes"]:
                tasks.append(self._enrich_threat_intel(hash_val, hash_type, result))
        
        # Geolocation
        if self.config["enable_geolocation"]:
            for ip, location in indicators["ips"]:
                tasks.append(self._enrich_geolocation(ip, location, result))
        
        # ASN
        if self.config["enable_asn"]:
            for ip, location in indicators["ips"]:
                tasks.append(self._enrich_asn(ip, location, result))
        
        # Asset lookup
        if self.config["enable_asset_lookup"]:
            for ip, location in indicators["ips"]:
                tasks.append(self._enrich_asset(ip, location, result))
        
        # User lookup
        if self.config["enable_user_lookup"]:
            for user, _ in indicators["users"]:
                tasks.append(self._enrich_user(user, result))
        
        # MITRE mapping
        if self.config["enable_mitre_mapping"]:
            for content, _ in indicators["content"]:
                tasks.append(self._enrich_mitre(content, result))
        
        await asyncio.gather(*tasks, return_exceptions=True)
    
    async def _sequential_enrich(self, event: OCSFEvent, indicators: dict, result: EnrichmentResult) -> None:
        """Run enrichments sequentially"""
        # Similar logic but awaited one by one
        for ip, location in indicators["ips"]:
            if self.config["enable_threat_intel"]:
                await self._enrich_threat_intel(ip, "ip", result)
            if self.config["enable_geolocation"]:
                await self._enrich_geolocation(ip, location, result)
            if self.config["enable_asn"]:
                await self._enrich_asn(ip, location, result)
            if self.config["enable_asset_lookup"]:
                await self._enrich_asset(ip, location, result)
        
        for domain, _ in indicators["domains"]:
            if self.config["enable_threat_intel"]:
                await self._enrich_threat_intel(domain, "domain", result)
        
        for hash_val, hash_type in indicators["hashes"]:
            if self.config["enable_threat_intel"]:
                await self._enrich_threat_intel(hash_val, hash_type, result)
        
        for user, _ in indicators["users"]:
            if self.config["enable_user_lookup"]:
                await self._enrich_user(user, result)
        
        for content, _ in indicators["content"]:
            if self.config["enable_mitre_mapping"]:
                await self._enrich_mitre(content, result)
    
    async def _enrich_threat_intel(self, value: str, value_type: str, result: EnrichmentResult) -> None:
        """Enrich with threat intelligence"""
        cache_key = f"ti:{value_type}:{value}"
        cached = self.cache.get(cache_key)
        
        if cached:
            self.stats["cache_hits"] += 1
            if cached.is_malicious:
                result.threat_intel.append(cached)
            return
        
        self.stats["cache_misses"] += 1
        ti_result = await self.threat_intel.enrich(value, value_type)
        
        if ti_result:
            self.cache.set(cache_key, ti_result)
            if ti_result.is_malicious:
                self.stats["threat_intel_hits"] += 1
                result.threat_intel.append(ti_result)
                result.tags.append(f"threat_intel:{ti_result.categories[0].value if ti_result.categories else 'unknown'}")
    
    async def _enrich_geolocation(self, ip: str, location: str, result: EnrichmentResult) -> None:
        """Enrich with geolocation"""
        cache_key = f"geo:{ip}"
        cached = self.cache.get(cache_key)
        
        if cached:
            self.stats["cache_hits"] += 1
            geo = cached
        else:
            self.stats["cache_misses"] += 1
            geo = await self.geolocation.enrich(ip, "ip")
            if geo:
                self.cache.set(cache_key, geo)
        
        if geo:
            if location == "src":
                result.src_geo = geo
            elif location == "dst":
                result.dst_geo = geo
    
    async def _enrich_asn(self, ip: str, location: str, result: EnrichmentResult) -> None:
        """Enrich with ASN information"""
        cache_key = f"asn:{ip}"
        cached = self.cache.get(cache_key)
        
        if cached:
            self.stats["cache_hits"] += 1
            asn = cached
        else:
            self.stats["cache_misses"] += 1
            asn = await self.asn_provider.enrich(ip, "ip")
            if asn:
                self.cache.set(cache_key, asn)
        
        if asn:
            if location == "src":
                result.src_asn = asn
            elif location == "dst":
                result.dst_asn = asn
    
    async def _enrich_asset(self, ip: str, location: str, result: EnrichmentResult) -> None:
        """Enrich with internal asset information"""
        cache_key = f"asset:{ip}"
        cached = self.cache.get(cache_key)
        
        if cached:
            self.stats["cache_hits"] += 1
            asset = cached
        else:
            self.stats["cache_misses"] += 1
            asset = await self.asset_provider.enrich(ip, "ip")
            if asset:
                self.cache.set(cache_key, asset, ttl=300)  # Shorter TTL for assets
        
        if asset:
            if location == "src":
                result.src_asset = asset
            elif location == "dst":
                result.dst_asset = asset
            
            # Add criticality tag
            if asset.criticality >= 8:
                result.tags.append("critical_asset")
    
    async def _enrich_user(self, username: str, result: EnrichmentResult) -> None:
        """Enrich with user information"""
        cache_key = f"user:{username}"
        cached = self.cache.get(cache_key)
        
        if cached:
            self.stats["cache_hits"] += 1
            user = cached
        else:
            self.stats["cache_misses"] += 1
            user = await self.user_provider.enrich(username, "user")
            if user:
                self.cache.set(cache_key, user, ttl=300)
        
        if user:
            result.user_context = user
            
            # Add tags based on user context
            if user.privileged:
                result.tags.append("privileged_user")
            if user.service_account:
                result.tags.append("service_account")
    
    async def _enrich_mitre(self, content: str, result: EnrichmentResult) -> None:
        """Enrich with MITRE ATT&CK mappings"""
        mappings = await self.mitre_enricher.enrich(content, "content")
        if mappings:
            result.mitre_mappings.extend(mappings)
            for mapping in mappings:
                result.tags.append(f"mitre:{mapping.technique_id}")
    
    def _calculate_risk_adjustments(self, result: EnrichmentResult) -> None:
        """Calculate risk score and severity adjustments"""
        risk_adjustment = 0.0
        severity_adjustment = 0
        
        # Threat intel adjustments
        for ti in result.threat_intel:
            if ti.is_malicious:
                risk_adjustment += ti.confidence * 30
                severity_adjustment = max(severity_adjustment, 2)
                
                # Additional adjustments for specific categories
                if ThreatCategory.APT in ti.categories:
                    risk_adjustment += 20
                    severity_adjustment = max(severity_adjustment, 3)
                if ThreatCategory.RANSOMWARE in ti.categories:
                    risk_adjustment += 15
        
        # Asset criticality adjustments
        for asset in [result.src_asset, result.dst_asset]:
            if asset and asset.criticality >= 8:
                risk_adjustment += asset.criticality * 2
                severity_adjustment = max(severity_adjustment, 1)
        
        # User context adjustments
        if result.user_context:
            if result.user_context.privileged:
                risk_adjustment += 10
            if result.user_context.risk_score > 0.5:
                risk_adjustment += result.user_context.risk_score * 20
        
        # MITRE technique adjustments
        high_severity_tactics = ["Credential Access", "Lateral Movement", "Exfiltration", "Impact"]
        for mapping in result.mitre_mappings:
            risk_adjustment += 5
            if mapping.tactic in high_severity_tactics:
                risk_adjustment += 10
                severity_adjustment = max(severity_adjustment, 1)
        
        # Geographic risk adjustments (high-risk countries)
        high_risk_countries = ["CN", "RU", "KP", "IR"]
        for geo in [result.src_geo, result.dst_geo]:
            if geo and geo.country_code in high_risk_countries:
                risk_adjustment += 10
        
        result.risk_score_adjustment = min(risk_adjustment, 100)  # Cap at 100
        result.severity_adjustment = min(severity_adjustment, 3)  # Cap at 3 levels
    
    def get_stats(self) -> dict:
        """Get enrichment statistics"""
        return self.stats.copy()
    
    def reset_stats(self) -> None:
        """Reset statistics"""
        self.stats = {
            "total_enriched": 0,
            "cache_hits": 0,
            "cache_misses": 0,
            "threat_intel_hits": 0,
            "enrichment_errors": 0
        }


# =============================================================================
# Convenience Functions
# =============================================================================

# Global engine instance
enrichment_engine = EnrichmentEngine()


async def enrich_event(event: OCSFEvent) -> EnrichmentResult:
    """Convenience function to enrich an event"""
    return await enrichment_engine.enrich_event(event)


async def enrich_events(events: list[OCSFEvent]) -> list[EnrichmentResult]:
    """Convenience function to enrich multiple events"""
    return await enrichment_engine.enrich_events(events)


def apply_enrichment_to_event(event: OCSFEvent, enrichment: EnrichmentResult) -> OCSFEvent:
    """Apply enrichment results back to an OCSF event"""
    # Update observables with threat intel
    for ti in enrichment.threat_intel:
        event.observables.append({
            "type": "threat_indicator",
            "value": ti.indicator,
            "reputation": {
                "is_malicious": ti.is_malicious,
                "confidence": ti.confidence,
                "categories": [c.value for c in ti.categories]
            }
        })
    
    # Add enrichment to unmapped data
    event.unmapped["enrichment"] = enrichment.to_dict()
    
    # Adjust severity if needed
    if enrichment.severity_adjustment > 0:
        new_severity = min(event.severity_id + enrichment.severity_adjustment, SeverityLevel.CRITICAL.value)
        event.severity_id = new_severity
    
    # Add enrichment tags
    event.metadata.labels.extend(enrichment.tags)
    
    return event
