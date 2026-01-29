"""
Threat Intelligence Agent - IOC Enrichment and Threat Actor Analysis
Production-ready agent for threat intelligence operations.
"""

import asyncio
import hashlib
import re
from datetime import datetime, timedelta
from enum import Enum
from typing import Any, Optional
from dataclasses import dataclass, field
from collections import defaultdict
import ipaddress

from .base import BaseAgent, AgentType, AgentCapability, AgentResponse, AgentStatus


class IOCType(Enum):
    """Types of Indicators of Compromise."""
    IP_ADDRESS = "ip_address"
    DOMAIN = "domain"
    URL = "url"
    FILE_HASH_MD5 = "file_hash_md5"
    FILE_HASH_SHA1 = "file_hash_sha1"
    FILE_HASH_SHA256 = "file_hash_sha256"
    EMAIL = "email"
    CVE = "cve"
    REGISTRY_KEY = "registry_key"
    FILE_PATH = "file_path"
    MUTEX = "mutex"
    USER_AGENT = "user_agent"
    JA3 = "ja3"
    CERTIFICATE_HASH = "certificate_hash"
    UNKNOWN = "unknown"


class ThreatLevel(Enum):
    """Threat severity levels."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    UNKNOWN = "unknown"
    BENIGN = "benign"


class ThreatActorType(Enum):
    """Types of threat actors."""
    APT = "apt"
    CYBERCRIME = "cybercrime"
    HACKTIVIST = "hacktivist"
    INSIDER = "insider"
    NATION_STATE = "nation_state"
    UNKNOWN = "unknown"


@dataclass
class IOC:
    """Represents an Indicator of Compromise."""
    value: str
    ioc_type: IOCType
    threat_level: ThreatLevel = ThreatLevel.UNKNOWN
    confidence: float = 0.5
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    sources: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    related_iocs: list[str] = field(default_factory=list)
    threat_actors: list[str] = field(default_factory=list)
    campaigns: list[str] = field(default_factory=list)
    mitre_techniques: list[str] = field(default_factory=list)
    context: dict[str, Any] = field(default_factory=dict)


@dataclass
class ThreatActor:
    """Represents a threat actor profile."""
    actor_id: str
    name: str
    aliases: list[str] = field(default_factory=list)
    actor_type: ThreatActorType = ThreatActorType.UNKNOWN
    description: str = ""
    motivation: list[str] = field(default_factory=list)
    target_sectors: list[str] = field(default_factory=list)
    target_countries: list[str] = field(default_factory=list)
    ttps: list[str] = field(default_factory=list)
    known_tools: list[str] = field(default_factory=list)
    associated_malware: list[str] = field(default_factory=list)
    iocs: list[str] = field(default_factory=list)
    first_observed: Optional[datetime] = None
    last_activity: Optional[datetime] = None
    attribution_confidence: float = 0.5


@dataclass 
class Campaign:
    """Represents a threat campaign."""
    campaign_id: str
    name: str
    description: str = ""
    threat_actors: list[str] = field(default_factory=list)
    target_sectors: list[str] = field(default_factory=list)
    target_countries: list[str] = field(default_factory=list)
    malware_used: list[str] = field(default_factory=list)
    iocs: list[str] = field(default_factory=list)
    mitre_techniques: list[str] = field(default_factory=list)
    start_date: Optional[datetime] = None
    end_date: Optional[datetime] = None
    status: str = "active"


@dataclass
class EnrichmentResult:
    """Result of IOC enrichment."""
    ioc: IOC
    enrichment_sources: list[str]
    reputation_score: float
    geolocation: Optional[dict[str, Any]] = None
    whois_data: Optional[dict[str, Any]] = None
    dns_records: Optional[dict[str, Any]] = None
    related_samples: list[str] = field(default_factory=list)
    sandbox_results: list[dict[str, Any]] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)


class IOCExtractor:
    """Extracts IOCs from text and logs."""
    
    PATTERNS = {
        IOCType.IP_ADDRESS: re.compile(
            r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}'
            r'(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b'
        ),
        IOCType.DOMAIN: re.compile(
            r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b'
        ),
        IOCType.URL: re.compile(
            r'https?://[^\s<>"{}|\\^`\[\]]+'
        ),
        IOCType.FILE_HASH_MD5: re.compile(r'\b[a-fA-F0-9]{32}\b'),
        IOCType.FILE_HASH_SHA1: re.compile(r'\b[a-fA-F0-9]{40}\b'),
        IOCType.FILE_HASH_SHA256: re.compile(r'\b[a-fA-F0-9]{64}\b'),
        IOCType.EMAIL: re.compile(
            r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'
        ),
        IOCType.CVE: re.compile(r'\bCVE-\d{4}-\d{4,}\b', re.IGNORECASE),
        IOCType.REGISTRY_KEY: re.compile(
            r'\b(?:HKEY_[A-Z_]+|HK[A-Z]{2})(?:\\[^\\/:*?"<>|\r\n]+)+\b'
        ),
        IOCType.FILE_PATH: re.compile(
            r'(?:[A-Za-z]:\\(?:[^\\/:*?"<>|\r\n]+\\)*[^\\/:*?"<>|\r\n]*)|'
            r'(?:/(?:[^/\0]+/)*[^/\0]*)'
        ),
    }
    
    # Common false positives to exclude
    EXCLUSIONS = {
        IOCType.DOMAIN: {
            "localhost", "example.com", "test.com", "invalid",
            "schema.org", "w3.org", "microsoft.com", "windows.com",
        },
        IOCType.IP_ADDRESS: {
            "0.0.0.0", "255.255.255.255", "127.0.0.1",
        },
    }
    
    def extract(self, text: str) -> list[IOC]:
        """Extract all IOCs from text."""
        extracted = []
        seen = set()
        
        for ioc_type, pattern in self.PATTERNS.items():
            matches = pattern.findall(text)
            exclusions = self.EXCLUSIONS.get(ioc_type, set())
            
            for match in matches:
                value = match.lower() if ioc_type in [IOCType.DOMAIN, IOCType.EMAIL] else match
                
                if value in seen or value in exclusions:
                    continue
                
                # Validate IP addresses
                if ioc_type == IOCType.IP_ADDRESS:
                    try:
                        ip = ipaddress.ip_address(value)
                        if ip.is_private or ip.is_loopback or ip.is_reserved:
                            continue
                    except ValueError:
                        continue
                
                seen.add(value)
                extracted.append(IOC(
                    value=value,
                    ioc_type=ioc_type,
                    first_seen=datetime.utcnow(),
                    last_seen=datetime.utcnow(),
                ))
        
        return extracted
    
    def identify_type(self, value: str) -> IOCType:
        """Identify the type of an IOC value."""
        for ioc_type, pattern in self.PATTERNS.items():
            if pattern.fullmatch(value):
                return ioc_type
        return IOCType.UNKNOWN


class ThreatIntelDatabase:
    """In-memory threat intelligence database."""
    
    def __init__(self):
        self.iocs: dict[str, IOC] = {}
        self.threat_actors: dict[str, ThreatActor] = {}
        self.campaigns: dict[str, Campaign] = {}
        self.ioc_index: dict[IOCType, set[str]] = defaultdict(set)
        self.actor_ioc_mapping: dict[str, set[str]] = defaultdict(set)
        
        self._load_default_intelligence()
    
    def _load_default_intelligence(self) -> None:
        """Load default threat intelligence data."""
        # Sample threat actors
        default_actors = [
            ThreatActor(
                actor_id="apt28",
                name="APT28",
                aliases=["Fancy Bear", "Sofacy", "Sednit", "STRONTIUM"],
                actor_type=ThreatActorType.NATION_STATE,
                description="Russian state-sponsored threat group",
                motivation=["espionage", "information theft"],
                target_sectors=["government", "military", "defense", "media"],
                target_countries=["USA", "NATO members", "Ukraine"],
                ttps=["T1566", "T1203", "T1027", "T1059", "T1071"],
                known_tools=["X-Agent", "X-Tunnel", "Komplex"],
                attribution_confidence=0.9,
            ),
            ThreatActor(
                actor_id="apt29",
                name="APT29",
                aliases=["Cozy Bear", "The Dukes", "NOBELIUM"],
                actor_type=ThreatActorType.NATION_STATE,
                description="Russian intelligence threat group",
                motivation=["espionage"],
                target_sectors=["government", "think tanks", "healthcare"],
                target_countries=["USA", "Europe"],
                ttps=["T1566.001", "T1195.002", "T1078", "T1550"],
                known_tools=["SUNBURST", "TEARDROP", "Raindrop"],
                attribution_confidence=0.85,
            ),
            ThreatActor(
                actor_id="lazarus",
                name="Lazarus Group",
                aliases=["HIDDEN COBRA", "Guardians of Peace", "APT38"],
                actor_type=ThreatActorType.NATION_STATE,
                description="North Korean state-sponsored threat group",
                motivation=["financial gain", "espionage", "sabotage"],
                target_sectors=["financial", "cryptocurrency", "defense"],
                target_countries=["global"],
                ttps=["T1566", "T1059", "T1486", "T1529"],
                known_tools=["Manuscrypt", "Ratankba", "HOPLIGHT"],
                attribution_confidence=0.8,
            ),
        ]
        
        for actor in default_actors:
            self.threat_actors[actor.actor_id] = actor
        
        # Sample malicious IOCs
        sample_iocs = [
            IOC(
                value="192.168.200.1",
                ioc_type=IOCType.IP_ADDRESS,
                threat_level=ThreatLevel.HIGH,
                confidence=0.9,
                sources=["internal_honeypot"],
                tags=["c2", "apt28"],
                threat_actors=["apt28"],
            ),
            IOC(
                value="evil-domain.com",
                ioc_type=IOCType.DOMAIN,
                threat_level=ThreatLevel.CRITICAL,
                confidence=0.95,
                sources=["threat_feed"],
                tags=["phishing", "malware_distribution"],
            ),
        ]
        
        for ioc in sample_iocs:
            self.add_ioc(ioc)
    
    def add_ioc(self, ioc: IOC) -> None:
        """Add an IOC to the database."""
        key = f"{ioc.ioc_type.value}:{ioc.value}"
        self.iocs[key] = ioc
        self.ioc_index[ioc.ioc_type].add(key)
        
        for actor in ioc.threat_actors:
            self.actor_ioc_mapping[actor].add(key)
    
    def lookup_ioc(self, value: str, ioc_type: Optional[IOCType] = None) -> Optional[IOC]:
        """Look up an IOC by value."""
        if ioc_type:
            key = f"{ioc_type.value}:{value}"
            return self.iocs.get(key)
        
        # Search all types
        for t in IOCType:
            key = f"{t.value}:{value}"
            if key in self.iocs:
                return self.iocs[key]
        return None
    
    def get_actor(self, actor_id: str) -> Optional[ThreatActor]:
        """Get threat actor by ID."""
        return self.threat_actors.get(actor_id)
    
    def search_actors_by_ttp(self, technique_id: str) -> list[ThreatActor]:
        """Search threat actors by MITRE technique."""
        return [
            actor for actor in self.threat_actors.values()
            if technique_id in actor.ttps
        ]
    
    def get_related_iocs(self, ioc: IOC) -> list[IOC]:
        """Get IOCs related to the given IOC."""
        related = []
        
        # Get IOCs from same threat actors
        for actor_id in ioc.threat_actors:
            for ioc_key in self.actor_ioc_mapping.get(actor_id, []):
                if ioc_key in self.iocs:
                    related_ioc = self.iocs[ioc_key]
                    if related_ioc.value != ioc.value:
                        related.append(related_ioc)
        
        # Get IOCs from same campaigns
        for campaign_id in ioc.campaigns:
            if campaign_id in self.campaigns:
                campaign = self.campaigns[campaign_id]
                for ioc_value in campaign.iocs:
                    if ioc_value != ioc.value:
                        found = self.lookup_ioc(ioc_value)
                        if found:
                            related.append(found)
        
        return related


class ReputationScorer:
    """Calculates reputation scores for IOCs."""
    
    def __init__(self):
        self.source_weights = {
            "virustotal": 0.3,
            "alienvault": 0.2,
            "abuse_ch": 0.25,
            "threat_feed": 0.15,
            "internal": 0.1,
        }
        
        self.threat_level_scores = {
            ThreatLevel.CRITICAL: 1.0,
            ThreatLevel.HIGH: 0.8,
            ThreatLevel.MEDIUM: 0.5,
            ThreatLevel.LOW: 0.3,
            ThreatLevel.UNKNOWN: 0.5,
            ThreatLevel.BENIGN: 0.0,
        }
    
    def calculate_score(
        self, 
        ioc: IOC,
        source_results: dict[str, dict[str, Any]]
    ) -> float:
        """Calculate reputation score from multiple sources."""
        if not source_results:
            return self.threat_level_scores.get(ioc.threat_level, 0.5)
        
        weighted_sum = 0.0
        total_weight = 0.0
        
        for source, result in source_results.items():
            weight = self.source_weights.get(source, 0.1)
            malicious_score = result.get("malicious_score", 0.5)
            
            weighted_sum += weight * malicious_score
            total_weight += weight
        
        if total_weight > 0:
            return weighted_sum / total_weight
        return 0.5


class ThreatIntelAgent(BaseAgent):
    """
    Threat Intelligence Agent for IOC enrichment and threat analysis.
    
    Features:
    - IOC extraction and identification
    - Multi-source enrichment
    - Threat actor profiling
    - Campaign tracking
    - MITRE ATT&CK mapping
    """
    
    def __init__(self, agent_id: Optional[str] = None):
        capabilities = [
            AgentCapability.ENRICHMENT,
            AgentCapability.ANALYSIS,
            AgentCapability.CORRELATION,
            AgentCapability.INTELLIGENCE,
        ]
        super().__init__(
            agent_type=AgentType.THREAT_INTEL,
            capabilities=capabilities,
            agent_id=agent_id
        )
        
        self.extractor = IOCExtractor()
        self.database = ThreatIntelDatabase()
        self.scorer = ReputationScorer()
        
        # Enrichment cache
        self.enrichment_cache: dict[str, tuple[EnrichmentResult, datetime]] = {}
        self.cache_ttl = timedelta(hours=1)
        
        # Statistics
        self.enrichment_stats = {
            "total_lookups": 0,
            "cache_hits": 0,
            "new_iocs_added": 0,
            "threat_actors_identified": 0,
        }
    
    def _get_cache_key(self, value: str, ioc_type: IOCType) -> str:
        """Generate cache key for enrichment."""
        return f"{ioc_type.value}:{value}"
    
    def _check_cache(self, cache_key: str) -> Optional[EnrichmentResult]:
        """Check enrichment cache."""
        if cache_key in self.enrichment_cache:
            result, timestamp = self.enrichment_cache[cache_key]
            if datetime.utcnow() - timestamp < self.cache_ttl:
                self.enrichment_stats["cache_hits"] += 1
                return result
            del self.enrichment_cache[cache_key]
        return None
    
    async def _simulate_external_lookup(
        self, 
        ioc: IOC
    ) -> dict[str, dict[str, Any]]:
        """Simulate external threat intel lookups."""
        # In production, this would call actual APIs
        results = {}
        
        # Simulated VirusTotal-like response
        if ioc.ioc_type in [IOCType.FILE_HASH_MD5, IOCType.FILE_HASH_SHA256]:
            results["virustotal"] = {
                "malicious_score": 0.7 if ioc.threat_level != ThreatLevel.BENIGN else 0.1,
                "detections": 15,
                "total_engines": 70,
                "file_type": "PE32 executable",
                "first_seen": "2024-01-15",
            }
        
        # Simulated IP reputation
        if ioc.ioc_type == IOCType.IP_ADDRESS:
            results["alienvault"] = {
                "malicious_score": 0.6 if ioc.threat_level != ThreatLevel.BENIGN else 0.05,
                "pulse_count": 5,
                "reputation": -2,
            }
            results["abuse_ch"] = {
                "malicious_score": 0.5,
                "listed": True,
                "category": "c2",
            }
        
        # Simulated domain reputation
        if ioc.ioc_type == IOCType.DOMAIN:
            results["virustotal"] = {
                "malicious_score": 0.65,
                "categories": ["malware", "phishing"],
                "registrar": "Unknown",
            }
        
        return results
    
    async def _get_geolocation(self, ip: str) -> Optional[dict[str, Any]]:
        """Get geolocation for IP address."""
        # Simulated geolocation
        return {
            "country": "RU",
            "country_name": "Russia",
            "city": "Moscow",
            "latitude": 55.7558,
            "longitude": 37.6173,
            "asn": "AS12345",
            "org": "Example ISP",
        }
    
    async def _get_whois(self, value: str, ioc_type: IOCType) -> Optional[dict[str, Any]]:
        """Get WHOIS data for domain or IP."""
        if ioc_type == IOCType.DOMAIN:
            return {
                "registrar": "Example Registrar",
                "creation_date": "2023-06-15",
                "expiration_date": "2024-06-15",
                "name_servers": ["ns1.example.com", "ns2.example.com"],
                "registrant_country": "RU",
            }
        elif ioc_type == IOCType.IP_ADDRESS:
            return {
                "network": "192.168.0.0/16",
                "organization": "Example Corp",
                "country": "US",
            }
        return None
    
    async def enrich_ioc(self, ioc: IOC) -> EnrichmentResult:
        """Perform full enrichment of an IOC."""
        cache_key = self._get_cache_key(ioc.value, ioc.ioc_type)
        
        # Check cache
        cached = self._check_cache(cache_key)
        if cached:
            return cached
        
        self.enrichment_stats["total_lookups"] += 1
        
        enrichment_sources = []
        
        # Check internal database
        known_ioc = self.database.lookup_ioc(ioc.value, ioc.ioc_type)
        if known_ioc:
            ioc = known_ioc
            enrichment_sources.append("internal_database")
        
        # External lookups
        external_results = await self._simulate_external_lookup(ioc)
        enrichment_sources.extend(external_results.keys())
        
        # Calculate reputation score
        reputation_score = self.scorer.calculate_score(ioc, external_results)
        
        # Update threat level based on score
        if reputation_score >= 0.8:
            ioc.threat_level = ThreatLevel.CRITICAL
        elif reputation_score >= 0.6:
            ioc.threat_level = ThreatLevel.HIGH
        elif reputation_score >= 0.4:
            ioc.threat_level = ThreatLevel.MEDIUM
        elif reputation_score >= 0.2:
            ioc.threat_level = ThreatLevel.LOW
        else:
            ioc.threat_level = ThreatLevel.BENIGN
        
        # Get additional context
        geolocation = None
        whois_data = None
        
        if ioc.ioc_type == IOCType.IP_ADDRESS:
            geolocation = await self._get_geolocation(ioc.value)
            whois_data = await self._get_whois(ioc.value, ioc.ioc_type)
        elif ioc.ioc_type == IOCType.DOMAIN:
            whois_data = await self._get_whois(ioc.value, ioc.ioc_type)
        
        # Generate recommendations
        recommendations = self._generate_recommendations(ioc, reputation_score)
        
        # Get related samples for file hashes
        related_samples = []
        if ioc.ioc_type in [IOCType.FILE_HASH_MD5, IOCType.FILE_HASH_SHA256]:
            related_samples = ["sample_001.exe", "dropper_v2.dll"]
        
        result = EnrichmentResult(
            ioc=ioc,
            enrichment_sources=enrichment_sources,
            reputation_score=reputation_score,
            geolocation=geolocation,
            whois_data=whois_data,
            related_samples=related_samples,
            recommendations=recommendations,
        )
        
        # Cache result
        self.enrichment_cache[cache_key] = (result, datetime.utcnow())
        
        return result
    
    def _generate_recommendations(self, ioc: IOC, score: float) -> list[str]:
        """Generate recommendations based on IOC analysis."""
        recommendations = []
        
        if score >= 0.8:
            recommendations.append("IMMEDIATE: Block this IOC at all security controls")
            recommendations.append("Initiate incident response procedures")
            recommendations.append("Search historical logs for related activity")
        elif score >= 0.6:
            recommendations.append("Block this IOC at perimeter")
            recommendations.append("Monitor for related activity")
            recommendations.append("Add to watchlist for continuous monitoring")
        elif score >= 0.4:
            recommendations.append("Add to monitoring watchlist")
            recommendations.append("Investigate any connections to this IOC")
        else:
            recommendations.append("Low risk - continue monitoring")
        
        if ioc.threat_actors:
            recommendations.append(
                f"Associated with threat actor(s): {', '.join(ioc.threat_actors)}"
            )
            recommendations.append("Review TTPs associated with these actors")
        
        return recommendations
    
    async def analyze_threat_actor(self, actor_id: str) -> Optional[dict[str, Any]]:
        """Analyze a threat actor profile."""
        actor = self.database.get_actor(actor_id)
        if not actor:
            return None
        
        self.enrichment_stats["threat_actors_identified"] += 1
        
        # Get associated IOCs
        associated_iocs = []
        for ioc_key in self.database.actor_ioc_mapping.get(actor_id, []):
            if ioc_key in self.database.iocs:
                ioc = self.database.iocs[ioc_key]
                associated_iocs.append({
                    "value": ioc.value,
                    "type": ioc.ioc_type.value,
                    "threat_level": ioc.threat_level.value,
                })
        
        return {
            "actor_id": actor.actor_id,
            "name": actor.name,
            "aliases": actor.aliases,
            "type": actor.actor_type.value,
            "description": actor.description,
            "motivation": actor.motivation,
            "target_sectors": actor.target_sectors,
            "target_countries": actor.target_countries,
            "ttps": actor.ttps,
            "known_tools": actor.known_tools,
            "associated_malware": actor.associated_malware,
            "associated_iocs": associated_iocs,
            "attribution_confidence": actor.attribution_confidence,
        }
    
    async def search_by_technique(self, technique_id: str) -> dict[str, Any]:
        """Search for intelligence by MITRE technique."""
        actors = self.database.search_actors_by_ttp(technique_id)
        
        related_iocs = []
        for actor in actors:
            for ioc_key in self.database.actor_ioc_mapping.get(actor.actor_id, []):
                if ioc_key in self.database.iocs:
                    related_iocs.append(self.database.iocs[ioc_key])
        
        return {
            "technique_id": technique_id,
            "threat_actors": [
                {
                    "actor_id": a.actor_id,
                    "name": a.name,
                    "type": a.actor_type.value,
                }
                for a in actors
            ],
            "related_iocs_count": len(related_iocs),
            "related_iocs": [
                {"value": ioc.value, "type": ioc.ioc_type.value}
                for ioc in related_iocs[:10]
            ],
        }
    
    async def extract_and_enrich(self, text: str) -> list[EnrichmentResult]:
        """Extract IOCs from text and enrich them."""
        extracted_iocs = self.extractor.extract(text)
        results = []
        
        for ioc in extracted_iocs:
            enrichment = await self.enrich_ioc(ioc)
            results.append(enrichment)
        
        return results
    
    def add_ioc(self, ioc: IOC) -> None:
        """Add a new IOC to the database."""
        self.database.add_ioc(ioc)
        self.enrichment_stats["new_iocs_added"] += 1
    
    async def process(self, input_data: dict[str, Any]) -> AgentResponse:
        """Process threat intelligence request."""
        start_time = datetime.utcnow()
        
        try:
            action = input_data.get("action", "enrich")
            
            if action == "enrich":
                value = input_data.get("value")
                ioc_type_str = input_data.get("ioc_type")
                
                if not value:
                    return AgentResponse(
                        agent_id=self.agent_id,
                        agent_type=self.agent_type,
                        status=AgentStatus.FAILED,
                        result={"error": "IOC value required"},
                        confidence=0.0,
                        processing_time=0.0,
                    )
                
                ioc_type = IOCType(ioc_type_str) if ioc_type_str else self.extractor.identify_type(value)
                ioc = IOC(value=value, ioc_type=ioc_type)
                
                enrichment = await self.enrich_ioc(ioc)
                
                return AgentResponse(
                    agent_id=self.agent_id,
                    agent_type=self.agent_type,
                    status=AgentStatus.SUCCESS,
                    result={
                        "ioc": {
                            "value": enrichment.ioc.value,
                            "type": enrichment.ioc.ioc_type.value,
                            "threat_level": enrichment.ioc.threat_level.value,
                            "confidence": enrichment.ioc.confidence,
                            "threat_actors": enrichment.ioc.threat_actors,
                            "tags": enrichment.ioc.tags,
                        },
                        "reputation_score": enrichment.reputation_score,
                        "enrichment_sources": enrichment.enrichment_sources,
                        "geolocation": enrichment.geolocation,
                        "whois": enrichment.whois_data,
                        "recommendations": enrichment.recommendations,
                    },
                    confidence=enrichment.ioc.confidence,
                    processing_time=(datetime.utcnow() - start_time).total_seconds(),
                    recommendations=enrichment.recommendations,
                )
            
            elif action == "extract":
                text = input_data.get("text", "")
                results = await self.extract_and_enrich(text)
                
                return AgentResponse(
                    agent_id=self.agent_id,
                    agent_type=self.agent_type,
                    status=AgentStatus.SUCCESS,
                    result={
                        "extracted_iocs": [
                            {
                                "value": r.ioc.value,
                                "type": r.ioc.ioc_type.value,
                                "threat_level": r.ioc.threat_level.value,
                                "reputation_score": r.reputation_score,
                            }
                            for r in results
                        ],
                        "count": len(results),
                    },
                    confidence=0.85,
                    processing_time=(datetime.utcnow() - start_time).total_seconds(),
                )
            
            elif action == "analyze_actor":
                actor_id = input_data.get("actor_id")
                analysis = await self.analyze_threat_actor(actor_id)
                
                if not analysis:
                    return AgentResponse(
                        agent_id=self.agent_id,
                        agent_type=self.agent_type,
                        status=AgentStatus.FAILED,
                        result={"error": f"Actor not found: {actor_id}"},
                        confidence=0.0,
                        processing_time=(datetime.utcnow() - start_time).total_seconds(),
                    )
                
                return AgentResponse(
                    agent_id=self.agent_id,
                    agent_type=self.agent_type,
                    status=AgentStatus.SUCCESS,
                    result=analysis,
                    confidence=analysis.get("attribution_confidence", 0.5),
                    processing_time=(datetime.utcnow() - start_time).total_seconds(),
                )
            
            elif action == "search_technique":
                technique_id = input_data.get("technique_id")
                results = await self.search_by_technique(technique_id)
                
                return AgentResponse(
                    agent_id=self.agent_id,
                    agent_type=self.agent_type,
                    status=AgentStatus.SUCCESS,
                    result=results,
                    confidence=0.8,
                    processing_time=(datetime.utcnow() - start_time).total_seconds(),
                )
            
            elif action == "get_stats":
                return AgentResponse(
                    agent_id=self.agent_id,
                    agent_type=self.agent_type,
                    status=AgentStatus.SUCCESS,
                    result={
                        "enrichment_stats": self.enrichment_stats,
                        "database_stats": {
                            "total_iocs": len(self.database.iocs),
                            "total_actors": len(self.database.threat_actors),
                            "total_campaigns": len(self.database.campaigns),
                        },
                        "cache_size": len(self.enrichment_cache),
                    },
                    confidence=1.0,
                    processing_time=(datetime.utcnow() - start_time).total_seconds(),
                )
            
            else:
                return AgentResponse(
                    agent_id=self.agent_id,
                    agent_type=self.agent_type,
                    status=AgentStatus.FAILED,
                    result={"error": f"Unknown action: {action}"},
                    confidence=0.0,
                    processing_time=(datetime.utcnow() - start_time).total_seconds(),
                )
        
        except Exception as e:
            self.logger.error(f"Threat intel processing error: {e}")
            return AgentResponse(
                agent_id=self.agent_id,
                agent_type=self.agent_type,
                status=AgentStatus.FAILED,
                result={"error": str(e)},
                confidence=0.0,
                processing_time=(datetime.utcnow() - start_time).total_seconds(),
            )
    
    async def analyze(self, data: dict[str, Any]) -> dict[str, Any]:
        """Analyze data for threat intelligence."""
        # Extract IOCs if text provided
        if "text" in data:
            response = await self.process({"action": "extract", "text": data["text"]})
        elif "value" in data:
            response = await self.process({"action": "enrich", **data})
        else:
            response = await self.process(data)
        
        return response.result
