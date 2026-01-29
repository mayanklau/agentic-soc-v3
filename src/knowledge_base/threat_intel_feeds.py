"""
Threat Intelligence Feeds Management
Manages multiple threat intelligence feeds, IOC storage, and correlation.
"""

import asyncio
import hashlib
import json
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from typing import Any, Callable, Optional
from uuid import uuid4


# =============================================================================
# Enums and Types
# =============================================================================

class FeedType(Enum):
    """Types of threat intelligence feeds"""
    IP_REPUTATION = "ip_reputation"
    DOMAIN_REPUTATION = "domain_reputation"
    URL_FEED = "url_feed"
    HASH_FEED = "hash_feed"
    YARA_RULES = "yara_rules"
    SIGMA_RULES = "sigma_rules"
    MITRE_ATTACK = "mitre_attack"
    CVE_FEED = "cve_feed"
    APT_INTELLIGENCE = "apt_intelligence"
    ABUSE_FEED = "abuse_feed"


class FeedStatus(Enum):
    """Status of a feed"""
    ACTIVE = "active"
    INACTIVE = "inactive"
    ERROR = "error"
    UPDATING = "updating"
    STALE = "stale"


class ConfidenceLevel(Enum):
    """Confidence levels for IOCs"""
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CONFIRMED = 4


class ThreatType(Enum):
    """Types of threats"""
    MALWARE = "malware"
    PHISHING = "phishing"
    BOTNET = "botnet"
    C2 = "c2"
    SPAM = "spam"
    SCANNER = "scanner"
    BRUTEFORCE = "bruteforce"
    RANSOMWARE = "ransomware"
    APT = "apt"
    EXPLOIT = "exploit"
    CRYPTOMINER = "cryptominer"
    RAT = "rat"
    TROJAN = "trojan"
    DROPPER = "dropper"
    BACKDOOR = "backdoor"


# =============================================================================
# Data Models
# =============================================================================

@dataclass
class IOC:
    """Indicator of Compromise"""
    id: str = field(default_factory=lambda: str(uuid4()))
    indicator_type: str = ""  # ip, domain, url, hash_md5, hash_sha1, hash_sha256, email
    value: str = ""
    threat_types: list[ThreatType] = field(default_factory=list)
    confidence: ConfidenceLevel = ConfidenceLevel.MEDIUM
    severity: int = 5  # 1-10
    first_seen: datetime = field(default_factory=datetime.utcnow)
    last_seen: datetime = field(default_factory=datetime.utcnow)
    expiration: Optional[datetime] = None
    sources: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    mitre_techniques: list[str] = field(default_factory=list)
    related_iocs: list[str] = field(default_factory=list)
    context: dict = field(default_factory=dict)
    
    def is_expired(self) -> bool:
        if self.expiration:
            return datetime.utcnow() > self.expiration
        return False
    
    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "indicator_type": self.indicator_type,
            "value": self.value,
            "threat_types": [t.value for t in self.threat_types],
            "confidence": self.confidence.value,
            "severity": self.severity,
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "expiration": self.expiration.isoformat() if self.expiration else None,
            "sources": self.sources,
            "tags": self.tags,
            "mitre_techniques": self.mitre_techniques,
            "related_iocs": self.related_iocs,
            "context": self.context
        }
    
    @classmethod
    def from_dict(cls, data: dict) -> "IOC":
        return cls(
            id=data.get("id", str(uuid4())),
            indicator_type=data.get("indicator_type", ""),
            value=data.get("value", ""),
            threat_types=[ThreatType(t) for t in data.get("threat_types", [])],
            confidence=ConfidenceLevel(data.get("confidence", 2)),
            severity=data.get("severity", 5),
            first_seen=datetime.fromisoformat(data["first_seen"]) if data.get("first_seen") else datetime.utcnow(),
            last_seen=datetime.fromisoformat(data["last_seen"]) if data.get("last_seen") else datetime.utcnow(),
            expiration=datetime.fromisoformat(data["expiration"]) if data.get("expiration") else None,
            sources=data.get("sources", []),
            tags=data.get("tags", []),
            mitre_techniques=data.get("mitre_techniques", []),
            related_iocs=data.get("related_iocs", []),
            context=data.get("context", {})
        )


@dataclass
class ThreatFeed:
    """Configuration for a threat intelligence feed"""
    id: str = field(default_factory=lambda: str(uuid4()))
    name: str = ""
    description: str = ""
    feed_type: FeedType = FeedType.IP_REPUTATION
    url: Optional[str] = None
    api_key: Optional[str] = None
    enabled: bool = True
    status: FeedStatus = FeedStatus.ACTIVE
    update_interval: int = 3600  # seconds
    last_updated: Optional[datetime] = None
    next_update: Optional[datetime] = None
    ioc_count: int = 0
    error_count: int = 0
    last_error: Optional[str] = None
    config: dict = field(default_factory=dict)
    
    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "feed_type": self.feed_type.value,
            "url": self.url,
            "enabled": self.enabled,
            "status": self.status.value,
            "update_interval": self.update_interval,
            "last_updated": self.last_updated.isoformat() if self.last_updated else None,
            "next_update": self.next_update.isoformat() if self.next_update else None,
            "ioc_count": self.ioc_count,
            "error_count": self.error_count,
            "last_error": self.last_error,
            "config": self.config
        }


@dataclass
class ThreatActor:
    """Threat actor profile"""
    id: str = field(default_factory=lambda: str(uuid4()))
    name: str = ""
    aliases: list[str] = field(default_factory=list)
    description: str = ""
    motivation: str = ""  # financial, espionage, hacktivism, etc.
    sophistication: str = ""  # low, medium, high, advanced
    country: Optional[str] = None
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    target_sectors: list[str] = field(default_factory=list)
    target_regions: list[str] = field(default_factory=list)
    ttps: list[str] = field(default_factory=list)  # MITRE techniques
    associated_malware: list[str] = field(default_factory=list)
    associated_tools: list[str] = field(default_factory=list)
    indicators: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    
    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "aliases": self.aliases,
            "description": self.description,
            "motivation": self.motivation,
            "sophistication": self.sophistication,
            "country": self.country,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "target_sectors": self.target_sectors,
            "target_regions": self.target_regions,
            "ttps": self.ttps,
            "associated_malware": self.associated_malware,
            "associated_tools": self.associated_tools,
            "indicators": self.indicators,
            "references": self.references
        }


@dataclass
class MalwareProfile:
    """Malware family profile"""
    id: str = field(default_factory=lambda: str(uuid4()))
    name: str = ""
    aliases: list[str] = field(default_factory=list)
    description: str = ""
    malware_type: str = ""  # ransomware, rat, trojan, etc.
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    capabilities: list[str] = field(default_factory=list)
    delivery_methods: list[str] = field(default_factory=list)
    persistence_methods: list[str] = field(default_factory=list)
    c2_protocols: list[str] = field(default_factory=list)
    file_hashes: list[str] = field(default_factory=list)
    yara_rules: list[str] = field(default_factory=list)
    mitre_techniques: list[str] = field(default_factory=list)
    associated_actors: list[str] = field(default_factory=list)
    
    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "aliases": self.aliases,
            "description": self.description,
            "malware_type": self.malware_type,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "capabilities": self.capabilities,
            "delivery_methods": self.delivery_methods,
            "persistence_methods": self.persistence_methods,
            "c2_protocols": self.c2_protocols,
            "file_hashes": self.file_hashes,
            "yara_rules": self.yara_rules,
            "mitre_techniques": self.mitre_techniques,
            "associated_actors": self.associated_actors
        }


# =============================================================================
# Feed Parsers
# =============================================================================

class BaseFeedParser(ABC):
    """Base class for feed parsers"""
    
    @property
    @abstractmethod
    def feed_type(self) -> FeedType:
        pass
    
    @abstractmethod
    def parse(self, content: str, feed: ThreatFeed) -> list[IOC]:
        pass


class PlainTextIPParser(BaseFeedParser):
    """Parser for plain text IP lists"""
    
    @property
    def feed_type(self) -> FeedType:
        return FeedType.IP_REPUTATION
    
    def parse(self, content: str, feed: ThreatFeed) -> list[IOC]:
        iocs = []
        ip_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
        
        for line in content.split('\n'):
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            
            match = re.search(ip_pattern, line)
            if match:
                iocs.append(IOC(
                    indicator_type="ip",
                    value=match.group(),
                    sources=[feed.name],
                    confidence=ConfidenceLevel(feed.config.get("confidence", 2)),
                    threat_types=[ThreatType(t) for t in feed.config.get("threat_types", ["malware"])],
                    expiration=datetime.utcnow() + timedelta(days=feed.config.get("expiration_days", 30))
                ))
        
        return iocs


class PlainTextDomainParser(BaseFeedParser):
    """Parser for plain text domain lists"""
    
    @property
    def feed_type(self) -> FeedType:
        return FeedType.DOMAIN_REPUTATION
    
    def parse(self, content: str, feed: ThreatFeed) -> list[IOC]:
        iocs = []
        domain_pattern = r'^[a-zA-Z0-9][-a-zA-Z0-9]*(\.[a-zA-Z0-9][-a-zA-Z0-9]*)+$'
        
        for line in content.split('\n'):
            line = line.strip().lower()
            if not line or line.startswith('#'):
                continue
            
            if re.match(domain_pattern, line):
                iocs.append(IOC(
                    indicator_type="domain",
                    value=line,
                    sources=[feed.name],
                    confidence=ConfidenceLevel(feed.config.get("confidence", 2)),
                    threat_types=[ThreatType(t) for t in feed.config.get("threat_types", ["malware"])],
                    expiration=datetime.utcnow() + timedelta(days=feed.config.get("expiration_days", 30))
                ))
        
        return iocs


class CSVParser(BaseFeedParser):
    """Parser for CSV format feeds"""
    
    @property
    def feed_type(self) -> FeedType:
        return FeedType.IP_REPUTATION
    
    def parse(self, content: str, feed: ThreatFeed) -> list[IOC]:
        iocs = []
        lines = content.strip().split('\n')
        
        # Get column mapping from config
        column_map = feed.config.get("column_map", {
            "indicator": 0,
            "type": 1,
            "threat_type": 2
        })
        
        for line in lines[1:]:  # Skip header
            if not line.strip():
                continue
            
            parts = line.split(',')
            if len(parts) < 2:
                continue
            
            indicator_col = column_map.get("indicator", 0)
            type_col = column_map.get("type", 1)
            
            if indicator_col < len(parts):
                iocs.append(IOC(
                    indicator_type=parts[type_col].strip() if type_col < len(parts) else "ip",
                    value=parts[indicator_col].strip(),
                    sources=[feed.name],
                    confidence=ConfidenceLevel(feed.config.get("confidence", 2)),
                    threat_types=[ThreatType(t) for t in feed.config.get("threat_types", ["malware"])]
                ))
        
        return iocs


class STIXParser(BaseFeedParser):
    """Parser for STIX 2.0/2.1 format feeds"""
    
    @property
    def feed_type(self) -> FeedType:
        return FeedType.APT_INTELLIGENCE
    
    def parse(self, content: str, feed: ThreatFeed) -> list[IOC]:
        iocs = []
        
        try:
            data = json.loads(content)
            objects = data.get("objects", [])
            
            for obj in objects:
                if obj.get("type") == "indicator":
                    pattern = obj.get("pattern", "")
                    
                    # Extract indicator from STIX pattern
                    indicator_type, value = self._parse_stix_pattern(pattern)
                    if indicator_type and value:
                        iocs.append(IOC(
                            indicator_type=indicator_type,
                            value=value,
                            sources=[feed.name],
                            tags=obj.get("labels", []),
                            context={
                                "stix_id": obj.get("id"),
                                "name": obj.get("name"),
                                "description": obj.get("description")
                            }
                        ))
        except json.JSONDecodeError:
            pass
        
        return iocs
    
    def _parse_stix_pattern(self, pattern: str) -> tuple[Optional[str], Optional[str]]:
        """Parse STIX pattern to extract indicator type and value"""
        patterns = {
            r"\[ipv4-addr:value\s*=\s*'([^']+)'\]": "ip",
            r"\[domain-name:value\s*=\s*'([^']+)'\]": "domain",
            r"\[url:value\s*=\s*'([^']+)'\]": "url",
            r"\[file:hashes\.MD5\s*=\s*'([^']+)'\]": "hash_md5",
            r"\[file:hashes\.'SHA-1'\s*=\s*'([^']+)'\]": "hash_sha1",
            r"\[file:hashes\.'SHA-256'\s*=\s*'([^']+)'\]": "hash_sha256",
        }
        
        for regex, ioc_type in patterns.items():
            match = re.search(regex, pattern, re.IGNORECASE)
            if match:
                return ioc_type, match.group(1)
        
        return None, None


class MISPParser(BaseFeedParser):
    """Parser for MISP format feeds"""
    
    @property
    def feed_type(self) -> FeedType:
        return FeedType.APT_INTELLIGENCE
    
    def parse(self, content: str, feed: ThreatFeed) -> list[IOC]:
        iocs = []
        
        try:
            data = json.loads(content)
            events = data if isinstance(data, list) else [data]
            
            for event in events:
                event_data = event.get("Event", event)
                attributes = event_data.get("Attribute", [])
                
                for attr in attributes:
                    indicator_type = self._map_misp_type(attr.get("type", ""))
                    if indicator_type:
                        iocs.append(IOC(
                            indicator_type=indicator_type,
                            value=attr.get("value", ""),
                            sources=[feed.name],
                            tags=[t.get("name") for t in attr.get("Tag", [])],
                            context={
                                "misp_uuid": attr.get("uuid"),
                                "event_id": event_data.get("id"),
                                "category": attr.get("category")
                            }
                        ))
        except json.JSONDecodeError:
            pass
        
        return iocs
    
    def _map_misp_type(self, misp_type: str) -> Optional[str]:
        """Map MISP attribute types to IOC types"""
        mapping = {
            "ip-dst": "ip",
            "ip-src": "ip",
            "domain": "domain",
            "hostname": "domain",
            "url": "url",
            "md5": "hash_md5",
            "sha1": "hash_sha1",
            "sha256": "hash_sha256",
            "email-src": "email",
            "email-dst": "email"
        }
        return mapping.get(misp_type)


# =============================================================================
# IOC Store
# =============================================================================

class IOCStore:
    """In-memory IOC storage with indexing"""
    
    def __init__(self):
        self._iocs: dict[str, IOC] = {}
        self._index_by_type: dict[str, set[str]] = {}
        self._index_by_value: dict[str, str] = {}
        self._index_by_source: dict[str, set[str]] = {}
    
    def add(self, ioc: IOC) -> bool:
        """Add or update an IOC"""
        # Check for existing IOC with same value
        existing_id = self._index_by_value.get(f"{ioc.indicator_type}:{ioc.value}")
        
        if existing_id:
            # Update existing IOC
            existing = self._iocs[existing_id]
            existing.last_seen = datetime.utcnow()
            existing.sources = list(set(existing.sources + ioc.sources))
            existing.tags = list(set(existing.tags + ioc.tags))
            existing.confidence = max(existing.confidence, ioc.confidence, key=lambda x: x.value)
            return False
        
        # Add new IOC
        self._iocs[ioc.id] = ioc
        
        # Update indexes
        if ioc.indicator_type not in self._index_by_type:
            self._index_by_type[ioc.indicator_type] = set()
        self._index_by_type[ioc.indicator_type].add(ioc.id)
        
        self._index_by_value[f"{ioc.indicator_type}:{ioc.value}"] = ioc.id
        
        for source in ioc.sources:
            if source not in self._index_by_source:
                self._index_by_source[source] = set()
            self._index_by_source[source].add(ioc.id)
        
        return True
    
    def get(self, ioc_id: str) -> Optional[IOC]:
        """Get IOC by ID"""
        return self._iocs.get(ioc_id)
    
    def lookup(self, indicator_type: str, value: str) -> Optional[IOC]:
        """Lookup IOC by type and value"""
        ioc_id = self._index_by_value.get(f"{indicator_type}:{value}")
        if ioc_id:
            return self._iocs.get(ioc_id)
        return None
    
    def search(
        self,
        indicator_type: Optional[str] = None,
        source: Optional[str] = None,
        threat_type: Optional[ThreatType] = None,
        min_confidence: Optional[ConfidenceLevel] = None,
        include_expired: bool = False
    ) -> list[IOC]:
        """Search IOCs with filters"""
        # Start with all IOCs or filtered by type
        if indicator_type:
            ioc_ids = self._index_by_type.get(indicator_type, set())
        else:
            ioc_ids = set(self._iocs.keys())
        
        # Filter by source
        if source:
            source_ids = self._index_by_source.get(source, set())
            ioc_ids = ioc_ids.intersection(source_ids)
        
        results = []
        for ioc_id in ioc_ids:
            ioc = self._iocs.get(ioc_id)
            if not ioc:
                continue
            
            # Filter expired
            if not include_expired and ioc.is_expired():
                continue
            
            # Filter by threat type
            if threat_type and threat_type not in ioc.threat_types:
                continue
            
            # Filter by confidence
            if min_confidence and ioc.confidence.value < min_confidence.value:
                continue
            
            results.append(ioc)
        
        return results
    
    def remove(self, ioc_id: str) -> bool:
        """Remove an IOC"""
        ioc = self._iocs.pop(ioc_id, None)
        if not ioc:
            return False
        
        # Update indexes
        self._index_by_type.get(ioc.indicator_type, set()).discard(ioc_id)
        self._index_by_value.pop(f"{ioc.indicator_type}:{ioc.value}", None)
        for source in ioc.sources:
            self._index_by_source.get(source, set()).discard(ioc_id)
        
        return True
    
    def cleanup_expired(self) -> int:
        """Remove expired IOCs"""
        expired = [ioc_id for ioc_id, ioc in self._iocs.items() if ioc.is_expired()]
        for ioc_id in expired:
            self.remove(ioc_id)
        return len(expired)
    
    def count(self) -> int:
        """Get total IOC count"""
        return len(self._iocs)
    
    def stats(self) -> dict:
        """Get IOC statistics"""
        by_type = {t: len(ids) for t, ids in self._index_by_type.items()}
        by_source = {s: len(ids) for s, ids in self._index_by_source.items()}
        
        return {
            "total": len(self._iocs),
            "by_type": by_type,
            "by_source": by_source
        }


# =============================================================================
# Threat Intelligence Manager
# =============================================================================

class ThreatIntelManager:
    """Main threat intelligence management class"""
    
    def __init__(self):
        self.ioc_store = IOCStore()
        self.feeds: dict[str, ThreatFeed] = {}
        self.threat_actors: dict[str, ThreatActor] = {}
        self.malware_profiles: dict[str, MalwareProfile] = {}
        
        self.parsers: dict[FeedType, BaseFeedParser] = {
            FeedType.IP_REPUTATION: PlainTextIPParser(),
            FeedType.DOMAIN_REPUTATION: PlainTextDomainParser(),
            FeedType.APT_INTELLIGENCE: STIXParser(),
        }
        
        # Initialize with built-in feeds
        self._init_builtin_feeds()
        self._init_builtin_actors()
        self._init_builtin_malware()
    
    def _init_builtin_feeds(self):
        """Initialize built-in threat feeds"""
        builtin_feeds = [
            ThreatFeed(
                id="feed-abuse-ch-feodo",
                name="Abuse.ch Feodo Tracker",
                description="Feodo Tracker tracks botnet C2 servers",
                feed_type=FeedType.IP_REPUTATION,
                url="https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
                update_interval=3600,
                config={"threat_types": ["botnet", "c2"], "confidence": 3}
            ),
            ThreatFeed(
                id="feed-abuse-ch-urlhaus",
                name="Abuse.ch URLhaus",
                description="URLhaus tracks malware distribution URLs",
                feed_type=FeedType.URL_FEED,
                url="https://urlhaus.abuse.ch/downloads/csv/",
                update_interval=3600,
                config={"threat_types": ["malware"], "confidence": 3}
            ),
            ThreatFeed(
                id="feed-emergingthreats",
                name="Emerging Threats",
                description="Proofpoint Emerging Threats blocklist",
                feed_type=FeedType.IP_REPUTATION,
                url="https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
                update_interval=3600,
                config={"threat_types": ["malware"], "confidence": 2}
            ),
            ThreatFeed(
                id="feed-tor-exit",
                name="Tor Exit Nodes",
                description="List of Tor exit nodes",
                feed_type=FeedType.IP_REPUTATION,
                url="https://check.torproject.org/torbulkexitlist",
                update_interval=7200,
                config={"threat_types": [], "confidence": 4, "tags": ["tor"]}
            ),
        ]
        
        for feed in builtin_feeds:
            self.feeds[feed.id] = feed
    
    def _init_builtin_actors(self):
        """Initialize built-in threat actor profiles"""
        actors = [
            ThreatActor(
                id="actor-apt28",
                name="APT28",
                aliases=["Fancy Bear", "Sofacy", "Sednit", "STRONTIUM"],
                description="Russian state-sponsored threat group",
                motivation="espionage",
                sophistication="advanced",
                country="RU",
                target_sectors=["government", "military", "aerospace", "defense"],
                ttps=["T1566", "T1059.001", "T1003", "T1078"],
                associated_malware=["X-Agent", "Zebrocy", "Seduploader"]
            ),
            ThreatActor(
                id="actor-apt29",
                name="APT29",
                aliases=["Cozy Bear", "The Dukes", "CozyDuke"],
                description="Russian state-sponsored threat group",
                motivation="espionage",
                sophistication="advanced",
                country="RU",
                target_sectors=["government", "think_tanks", "healthcare"],
                ttps=["T1566.001", "T1059.001", "T1078", "T1105"],
                associated_malware=["WellMess", "WellMail", "SUNBURST"]
            ),
            ThreatActor(
                id="actor-lazarus",
                name="Lazarus Group",
                aliases=["HIDDEN COBRA", "Zinc", "APT38"],
                description="North Korean state-sponsored threat group",
                motivation="financial",
                sophistication="high",
                country="KP",
                target_sectors=["financial", "cryptocurrency", "defense"],
                ttps=["T1566", "T1204", "T1059.001", "T1486"],
                associated_malware=["WannaCry", "FASTCash", "Manuscrypt"]
            ),
        ]
        
        for actor in actors:
            self.threat_actors[actor.id] = actor
    
    def _init_builtin_malware(self):
        """Initialize built-in malware profiles"""
        malware = [
            MalwareProfile(
                id="malware-emotet",
                name="Emotet",
                aliases=["Geodo", "Mealybug"],
                description="Banking trojan turned malware distribution platform",
                malware_type="trojan",
                capabilities=["credential_theft", "spam", "loader"],
                delivery_methods=["phishing", "malspam"],
                persistence_methods=["registry_run_keys", "services"],
                c2_protocols=["http", "https"],
                mitre_techniques=["T1566.001", "T1059.005", "T1547.001"]
            ),
            MalwareProfile(
                id="malware-cobalt-strike",
                name="Cobalt Strike",
                aliases=["Beacon"],
                description="Commercial adversary simulation tool often abused by attackers",
                malware_type="rat",
                capabilities=["c2", "credential_theft", "lateral_movement"],
                c2_protocols=["http", "https", "dns", "smb"],
                mitre_techniques=["T1071.001", "T1055", "T1003", "T1021"]
            ),
            MalwareProfile(
                id="malware-ryuk",
                name="Ryuk",
                description="Enterprise-targeting ransomware",
                malware_type="ransomware",
                capabilities=["encryption", "backup_deletion"],
                delivery_methods=["emotet", "trickbot", "bazarloader"],
                mitre_techniques=["T1486", "T1490", "T1489"],
                associated_actors=["Wizard Spider"]
            ),
        ]
        
        for m in malware:
            self.malware_profiles[m.id] = m
    
    # Feed Management
    def add_feed(self, feed: ThreatFeed) -> str:
        """Add a new feed"""
        self.feeds[feed.id] = feed
        return feed.id
    
    def remove_feed(self, feed_id: str) -> bool:
        """Remove a feed"""
        if feed_id in self.feeds:
            del self.feeds[feed_id]
            return True
        return False
    
    def get_feed(self, feed_id: str) -> Optional[ThreatFeed]:
        """Get feed by ID"""
        return self.feeds.get(feed_id)
    
    def list_feeds(self, enabled_only: bool = False) -> list[ThreatFeed]:
        """List all feeds"""
        feeds = list(self.feeds.values())
        if enabled_only:
            feeds = [f for f in feeds if f.enabled]
        return feeds
    
    async def update_feed(self, feed_id: str, content: str) -> int:
        """Update feed with new content"""
        feed = self.feeds.get(feed_id)
        if not feed:
            return 0
        
        feed.status = FeedStatus.UPDATING
        
        try:
            parser = self.parsers.get(feed.feed_type)
            if not parser:
                feed.status = FeedStatus.ERROR
                feed.last_error = f"No parser for feed type: {feed.feed_type}"
                return 0
            
            iocs = parser.parse(content, feed)
            
            added = 0
            for ioc in iocs:
                if self.ioc_store.add(ioc):
                    added += 1
            
            feed.ioc_count = len(iocs)
            feed.last_updated = datetime.utcnow()
            feed.next_update = datetime.utcnow() + timedelta(seconds=feed.update_interval)
            feed.status = FeedStatus.ACTIVE
            feed.error_count = 0
            
            return added
            
        except Exception as e:
            feed.status = FeedStatus.ERROR
            feed.error_count += 1
            feed.last_error = str(e)
            return 0
    
    # IOC Operations
    def lookup_ioc(self, indicator_type: str, value: str) -> Optional[IOC]:
        """Lookup a specific IOC"""
        return self.ioc_store.lookup(indicator_type, value)
    
    def search_iocs(
        self,
        indicator_type: Optional[str] = None,
        source: Optional[str] = None,
        threat_type: Optional[ThreatType] = None,
        min_confidence: Optional[ConfidenceLevel] = None
    ) -> list[IOC]:
        """Search IOCs"""
        return self.ioc_store.search(
            indicator_type=indicator_type,
            source=source,
            threat_type=threat_type,
            min_confidence=min_confidence
        )
    
    def add_manual_ioc(self, ioc: IOC) -> str:
        """Add a manually created IOC"""
        if "manual" not in ioc.sources:
            ioc.sources.append("manual")
        self.ioc_store.add(ioc)
        return ioc.id
    
    def bulk_lookup(self, indicators: list[tuple[str, str]]) -> dict[str, Optional[IOC]]:
        """Bulk lookup multiple indicators"""
        results = {}
        for indicator_type, value in indicators:
            key = f"{indicator_type}:{value}"
            results[key] = self.ioc_store.lookup(indicator_type, value)
        return results
    
    # Threat Actor Operations
    def get_threat_actor(self, actor_id: str) -> Optional[ThreatActor]:
        """Get threat actor by ID"""
        return self.threat_actors.get(actor_id)
    
    def search_threat_actors(
        self,
        name: Optional[str] = None,
        country: Optional[str] = None,
        motivation: Optional[str] = None
    ) -> list[ThreatActor]:
        """Search threat actors"""
        results = []
        for actor in self.threat_actors.values():
            if name and name.lower() not in actor.name.lower():
                if not any(name.lower() in alias.lower() for alias in actor.aliases):
                    continue
            if country and actor.country != country:
                continue
            if motivation and actor.motivation != motivation:
                continue
            results.append(actor)
        return results
    
    # Malware Operations
    def get_malware_profile(self, malware_id: str) -> Optional[MalwareProfile]:
        """Get malware profile by ID"""
        return self.malware_profiles.get(malware_id)
    
    def search_malware(
        self,
        name: Optional[str] = None,
        malware_type: Optional[str] = None
    ) -> list[MalwareProfile]:
        """Search malware profiles"""
        results = []
        for malware in self.malware_profiles.values():
            if name and name.lower() not in malware.name.lower():
                if not any(name.lower() in alias.lower() for alias in malware.aliases):
                    continue
            if malware_type and malware.malware_type != malware_type:
                continue
            results.append(malware)
        return results
    
    # Statistics
    def get_stats(self) -> dict:
        """Get threat intelligence statistics"""
        return {
            "feeds": {
                "total": len(self.feeds),
                "active": sum(1 for f in self.feeds.values() if f.status == FeedStatus.ACTIVE),
                "error": sum(1 for f in self.feeds.values() if f.status == FeedStatus.ERROR)
            },
            "iocs": self.ioc_store.stats(),
            "threat_actors": len(self.threat_actors),
            "malware_profiles": len(self.malware_profiles)
        }
    
    def cleanup(self) -> dict:
        """Cleanup expired IOCs"""
        removed = self.ioc_store.cleanup_expired()
        return {"expired_iocs_removed": removed}


# Global instance
threat_intel_manager = ThreatIntelManager()


# Convenience functions
def lookup_indicator(indicator_type: str, value: str) -> Optional[IOC]:
    """Lookup a single indicator"""
    return threat_intel_manager.lookup_ioc(indicator_type, value)


def bulk_lookup_indicators(indicators: list[tuple[str, str]]) -> dict[str, Optional[IOC]]:
    """Bulk lookup indicators"""
    return threat_intel_manager.bulk_lookup(indicators)


def get_threat_actor(name_or_alias: str) -> Optional[ThreatActor]:
    """Get threat actor by name or alias"""
    actors = threat_intel_manager.search_threat_actors(name=name_or_alias)
    return actors[0] if actors else None


def get_malware_info(name: str) -> Optional[MalwareProfile]:
    """Get malware profile by name"""
    profiles = threat_intel_manager.search_malware(name=name)
    return profiles[0] if profiles else None
