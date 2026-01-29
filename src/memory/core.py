"""
Advanced Memory Architecture for Agentic SOC Platform
======================================================
Implements multi-tier memory system with:
- Short-term Memory (STM): Session/conversation context
- Working Memory (WM): Active investigation state
- Episodic Memory (EM): Historical incidents and patterns
- Semantic Memory (SM): Knowledge base and threat intelligence
- Bead Memory (BM): Attack chain correlation and temporal linking
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple, TypeVar, Generic
from collections import deque
import asyncio
import hashlib
import json
import logging
import numpy as np
from pydantic import BaseModel, Field
import uuid

logger = logging.getLogger(__name__)

T = TypeVar('T')


class MemoryType(str, Enum):
    SHORT_TERM = "short_term"
    WORKING = "working"
    EPISODIC = "episodic"
    SEMANTIC = "semantic"
    BEAD = "bead"
    PROCEDURAL = "procedural"


class MemoryPriority(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class ThreatSeverity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class MemoryMetadata:
    """Metadata for memory entries"""
    created_at: datetime = field(default_factory=datetime.utcnow)
    updated_at: datetime = field(default_factory=datetime.utcnow)
    access_count: int = 0
    last_accessed: Optional[datetime] = None
    ttl_seconds: Optional[int] = None
    source_agent: Optional[str] = None
    confidence_score: float = 1.0
    tags: Set[str] = field(default_factory=set)
    related_ids: Set[str] = field(default_factory=set)


@dataclass
class MemoryEntry(Generic[T]):
    """Generic memory entry with content and metadata"""
    id: str
    content: T
    memory_type: MemoryType
    priority: MemoryPriority
    metadata: MemoryMetadata
    embedding: Optional[np.ndarray] = None
    
    def update_access(self):
        self.metadata.access_count += 1
        self.metadata.last_accessed = datetime.utcnow()
    
    def is_expired(self) -> bool:
        if self.metadata.ttl_seconds is None:
            return False
        age = (datetime.utcnow() - self.metadata.created_at).total_seconds()
        return age > self.metadata.ttl_seconds
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "content": self.content if not isinstance(self.content, np.ndarray) else self.content.tolist(),
            "memory_type": self.memory_type.value,
            "priority": self.priority.value,
            "metadata": {
                "created_at": self.metadata.created_at.isoformat(),
                "updated_at": self.metadata.updated_at.isoformat(),
                "access_count": self.metadata.access_count,
                "confidence_score": self.metadata.confidence_score,
                "tags": list(self.metadata.tags),
                "source_agent": self.metadata.source_agent,
            }
        }


# =============================================================================
# BEAD MEMORY SYSTEM - Attack Chain Correlation
# =============================================================================

@dataclass
class Bead:
    """
    A Bead represents a single security event/observation in an attack chain.
    Beads are linked together to form attack narratives.
    """
    id: str
    timestamp: datetime
    event_type: str
    source_ip: Optional[str] = None
    dest_ip: Optional[str] = None
    source_port: Optional[int] = None
    dest_port: Optional[int] = None
    protocol: Optional[str] = None
    user: Optional[str] = None
    hostname: Optional[str] = None
    process_name: Optional[str] = None
    file_path: Optional[str] = None
    mitre_tactic: Optional[str] = None
    mitre_technique: Optional[str] = None
    severity: ThreatSeverity = ThreatSeverity.INFO
    raw_data: Dict[str, Any] = field(default_factory=dict)
    embedding: Optional[np.ndarray] = None
    confidence: float = 1.0
    
    # Linking attributes
    previous_bead_ids: Set[str] = field(default_factory=set)
    next_bead_ids: Set[str] = field(default_factory=set)
    chain_id: Optional[str] = None
    
    def compute_signature(self) -> str:
        """Compute a unique signature for correlation"""
        sig_data = f"{self.event_type}:{self.source_ip}:{self.dest_ip}:{self.user}:{self.hostname}"
        return hashlib.sha256(sig_data.encode()).hexdigest()[:16]
    
    def similarity_score(self, other: 'Bead') -> float:
        """Compute similarity with another bead for chain correlation"""
        score = 0.0
        weights = {
            'source_ip': 0.15,
            'dest_ip': 0.15,
            'user': 0.20,
            'hostname': 0.15,
            'mitre_tactic': 0.15,
            'mitre_technique': 0.10,
            'process_name': 0.10,
        }
        
        for attr, weight in weights.items():
            self_val = getattr(self, attr)
            other_val = getattr(other, attr)
            if self_val and other_val and self_val == other_val:
                score += weight
        
        # Temporal proximity bonus (events within 1 hour)
        time_diff = abs((self.timestamp - other.timestamp).total_seconds())
        if time_diff < 3600:
            score += 0.1 * (1 - time_diff / 3600)
        
        return min(score, 1.0)


@dataclass
class BeadChain:
    """
    A chain of beads representing a correlated attack sequence.
    Implements the Bead Memory concept for attack chain correlation.
    """
    id: str
    beads: List[Bead] = field(default_factory=list)
    created_at: datetime = field(default_factory=datetime.utcnow)
    updated_at: datetime = field(default_factory=datetime.utcnow)
    severity: ThreatSeverity = ThreatSeverity.INFO
    confidence: float = 0.0
    mitre_tactics: Set[str] = field(default_factory=set)
    mitre_techniques: Set[str] = field(default_factory=set)
    affected_hosts: Set[str] = field(default_factory=set)
    affected_users: Set[str] = field(default_factory=set)
    iocs: Dict[str, Set[str]] = field(default_factory=lambda: {
        "ips": set(),
        "domains": set(),
        "hashes": set(),
        "urls": set(),
    })
    is_active: bool = True
    classification: Optional[str] = None
    
    def add_bead(self, bead: Bead):
        """Add a bead to the chain and update metadata"""
        if self.beads:
            # Link beads
            last_bead = self.beads[-1]
            last_bead.next_bead_ids.add(bead.id)
            bead.previous_bead_ids.add(last_bead.id)
        
        bead.chain_id = self.id
        self.beads.append(bead)
        self.updated_at = datetime.utcnow()
        
        # Update chain metadata
        if bead.mitre_tactic:
            self.mitre_tactics.add(bead.mitre_tactic)
        if bead.mitre_technique:
            self.mitre_techniques.add(bead.mitre_technique)
        if bead.hostname:
            self.affected_hosts.add(bead.hostname)
        if bead.user:
            self.affected_users.add(bead.user)
        if bead.source_ip:
            self.iocs["ips"].add(bead.source_ip)
        if bead.dest_ip:
            self.iocs["ips"].add(bead.dest_ip)
        
        # Update severity (highest wins)
        severity_order = [ThreatSeverity.INFO, ThreatSeverity.LOW, 
                        ThreatSeverity.MEDIUM, ThreatSeverity.HIGH, 
                        ThreatSeverity.CRITICAL]
        if severity_order.index(bead.severity) > severity_order.index(self.severity):
            self.severity = bead.severity
        
        self._update_confidence()
    
    def _update_confidence(self):
        """Update chain confidence based on beads and correlations"""
        if not self.beads:
            self.confidence = 0.0
            return
        
        # Base confidence from bead count
        bead_count_score = min(len(self.beads) / 10, 1.0) * 0.3
        
        # MITRE coverage score
        mitre_score = min(len(self.mitre_tactics) / 5, 1.0) * 0.3
        
        # Average bead confidence
        avg_bead_conf = sum(b.confidence for b in self.beads) / len(self.beads) * 0.2
        
        # Host/user correlation score
        correlation_score = 0.0
        if len(self.affected_hosts) == 1:
            correlation_score += 0.1
        if len(self.affected_users) == 1:
            correlation_score += 0.1
        
        self.confidence = bead_count_score + mitre_score + avg_bead_conf + correlation_score
    
    def get_timeline(self) -> List[Dict[str, Any]]:
        """Get chronological timeline of the attack chain"""
        return [
            {
                "timestamp": bead.timestamp.isoformat(),
                "event_type": bead.event_type,
                "mitre_tactic": bead.mitre_tactic,
                "mitre_technique": bead.mitre_technique,
                "severity": bead.severity.value,
                "description": f"{bead.event_type} on {bead.hostname or 'unknown'} by {bead.user or 'unknown'}",
            }
            for bead in sorted(self.beads, key=lambda b: b.timestamp)
        ]
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "bead_count": len(self.beads),
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
            "severity": self.severity.value,
            "confidence": self.confidence,
            "mitre_tactics": list(self.mitre_tactics),
            "mitre_techniques": list(self.mitre_techniques),
            "affected_hosts": list(self.affected_hosts),
            "affected_users": list(self.affected_users),
            "iocs": {k: list(v) for k, v in self.iocs.items()},
            "is_active": self.is_active,
            "classification": self.classification,
            "timeline": self.get_timeline(),
        }


class BeadMemoryStore:
    """
    Bead Memory Store - Manages attack chain correlation and temporal linking.
    Core component of the Bead Memory architecture.
    """
    
    def __init__(
        self,
        max_chains: int = 10000,
        chain_timeout_hours: int = 24,
        correlation_threshold: float = 0.5,
    ):
        self.chains: Dict[str, BeadChain] = {}
        self.bead_index: Dict[str, str] = {}  # bead_id -> chain_id
        self.host_index: Dict[str, Set[str]] = {}  # hostname -> chain_ids
        self.user_index: Dict[str, Set[str]] = {}  # user -> chain_ids
        self.ip_index: Dict[str, Set[str]] = {}  # ip -> chain_ids
        self.max_chains = max_chains
        self.chain_timeout_hours = chain_timeout_hours
        self.correlation_threshold = correlation_threshold
        self._lock = asyncio.Lock()
    
    async def add_bead(self, bead: Bead) -> Tuple[BeadChain, bool]:
        """
        Add a bead to the memory store.
        Returns the chain it was added to and whether it's a new chain.
        """
        async with self._lock:
            # Find candidate chains for correlation
            candidates = await self._find_candidate_chains(bead)
            
            if candidates:
                # Find best matching chain
                best_chain, best_score = max(
                    [(chain, self._chain_correlation_score(chain, bead)) 
                     for chain in candidates],
                    key=lambda x: x[1]
                )
                
                if best_score >= self.correlation_threshold:
                    best_chain.add_bead(bead)
                    self._update_indices(bead, best_chain.id)
                    return best_chain, False
            
            # Create new chain
            new_chain = BeadChain(id=str(uuid.uuid4()))
            new_chain.add_bead(bead)
            self.chains[new_chain.id] = new_chain
            self._update_indices(bead, new_chain.id)
            
            # Cleanup old chains if needed
            await self._cleanup_old_chains()
            
            return new_chain, True
    
    async def _find_candidate_chains(self, bead: Bead) -> List[BeadChain]:
        """Find chains that might correlate with the new bead"""
        candidate_ids: Set[str] = set()
        
        # Check host index
        if bead.hostname and bead.hostname in self.host_index:
            candidate_ids.update(self.host_index[bead.hostname])
        
        # Check user index
        if bead.user and bead.user in self.user_index:
            candidate_ids.update(self.user_index[bead.user])
        
        # Check IP index
        for ip in [bead.source_ip, bead.dest_ip]:
            if ip and ip in self.ip_index:
                candidate_ids.update(self.ip_index[ip])
        
        # Filter to active chains within timeout window
        cutoff = datetime.utcnow() - timedelta(hours=self.chain_timeout_hours)
        return [
            self.chains[cid] for cid in candidate_ids 
            if cid in self.chains 
            and self.chains[cid].is_active 
            and self.chains[cid].updated_at > cutoff
        ]
    
    def _chain_correlation_score(self, chain: BeadChain, bead: Bead) -> float:
        """Calculate correlation score between a chain and a new bead"""
        if not chain.beads:
            return 0.0
        
        # Get the most recent beads for comparison
        recent_beads = chain.beads[-5:]
        scores = [bead.similarity_score(rb) for rb in recent_beads]
        
        # Weight recent beads more heavily
        weights = [0.1, 0.15, 0.2, 0.25, 0.3][:len(scores)]
        weights = weights[::-1]  # Most recent gets highest weight
        
        weighted_score = sum(s * w for s, w in zip(scores, weights)) / sum(weights)
        
        # Bonus for MITRE alignment
        if bead.mitre_tactic and bead.mitre_tactic in chain.mitre_tactics:
            weighted_score += 0.1
        
        return min(weighted_score, 1.0)
    
    def _update_indices(self, bead: Bead, chain_id: str):
        """Update search indices"""
        self.bead_index[bead.id] = chain_id
        
        if bead.hostname:
            if bead.hostname not in self.host_index:
                self.host_index[bead.hostname] = set()
            self.host_index[bead.hostname].add(chain_id)
        
        if bead.user:
            if bead.user not in self.user_index:
                self.user_index[bead.user] = set()
            self.user_index[bead.user].add(chain_id)
        
        for ip in [bead.source_ip, bead.dest_ip]:
            if ip:
                if ip not in self.ip_index:
                    self.ip_index[ip] = set()
                self.ip_index[ip].add(chain_id)
    
    async def _cleanup_old_chains(self):
        """Remove old/inactive chains"""
        if len(self.chains) <= self.max_chains:
            return
        
        cutoff = datetime.utcnow() - timedelta(hours=self.chain_timeout_hours * 2)
        expired = [
            cid for cid, chain in self.chains.items()
            if chain.updated_at < cutoff or not chain.is_active
        ]
        
        for cid in expired[:len(self.chains) - self.max_chains]:
            del self.chains[cid]
    
    async def get_chain(self, chain_id: str) -> Optional[BeadChain]:
        """Get a chain by ID"""
        return self.chains.get(chain_id)
    
    async def get_chains_for_host(self, hostname: str) -> List[BeadChain]:
        """Get all chains affecting a specific host"""
        chain_ids = self.host_index.get(hostname, set())
        return [self.chains[cid] for cid in chain_ids if cid in self.chains]
    
    async def get_active_chains(
        self, 
        min_severity: ThreatSeverity = ThreatSeverity.LOW,
        min_confidence: float = 0.3,
    ) -> List[BeadChain]:
        """Get active chains above severity and confidence thresholds"""
        severity_order = [ThreatSeverity.INFO, ThreatSeverity.LOW, 
                        ThreatSeverity.MEDIUM, ThreatSeverity.HIGH, 
                        ThreatSeverity.CRITICAL]
        min_sev_idx = severity_order.index(min_severity)
        
        return [
            chain for chain in self.chains.values()
            if chain.is_active
            and severity_order.index(chain.severity) >= min_sev_idx
            and chain.confidence >= min_confidence
        ]
    
    async def merge_chains(self, chain_ids: List[str]) -> Optional[BeadChain]:
        """Merge multiple chains into one"""
        if len(chain_ids) < 2:
            return None
        
        async with self._lock:
            chains_to_merge = [
                self.chains[cid] for cid in chain_ids 
                if cid in self.chains
            ]
            
            if len(chains_to_merge) < 2:
                return None
            
            # Create merged chain
            merged = BeadChain(id=str(uuid.uuid4()))
            
            # Collect and sort all beads
            all_beads = []
            for chain in chains_to_merge:
                all_beads.extend(chain.beads)
            
            all_beads.sort(key=lambda b: b.timestamp)
            
            for bead in all_beads:
                merged.add_bead(bead)
            
            # Remove old chains and add merged
            for cid in chain_ids:
                if cid in self.chains:
                    del self.chains[cid]
            
            self.chains[merged.id] = merged
            
            # Update indices
            for bead in merged.beads:
                self.bead_index[bead.id] = merged.id
            
            return merged
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get memory store statistics"""
        return {
            "total_chains": len(self.chains),
            "active_chains": sum(1 for c in self.chains.values() if c.is_active),
            "total_beads": sum(len(c.beads) for c in self.chains.values()),
            "indexed_hosts": len(self.host_index),
            "indexed_users": len(self.user_index),
            "indexed_ips": len(self.ip_index),
            "severity_distribution": {
                sev.value: sum(1 for c in self.chains.values() if c.severity == sev)
                for sev in ThreatSeverity
            },
        }


# =============================================================================
# SHORT-TERM MEMORY - Session/Conversation Context
# =============================================================================

class ShortTermMemory:
    """
    Short-term memory for session/conversation context.
    Implements a sliding window with decay.
    """
    
    def __init__(
        self,
        max_entries: int = 100,
        default_ttl_seconds: int = 3600,
        decay_rate: float = 0.1,
    ):
        self.entries: deque[MemoryEntry] = deque(maxlen=max_entries)
        self.default_ttl = default_ttl_seconds
        self.decay_rate = decay_rate
        self._lock = asyncio.Lock()
    
    async def add(
        self,
        content: Any,
        priority: MemoryPriority = MemoryPriority.MEDIUM,
        tags: Optional[Set[str]] = None,
        source_agent: Optional[str] = None,
        ttl_seconds: Optional[int] = None,
    ) -> MemoryEntry:
        """Add entry to short-term memory"""
        async with self._lock:
            entry = MemoryEntry(
                id=str(uuid.uuid4()),
                content=content,
                memory_type=MemoryType.SHORT_TERM,
                priority=priority,
                metadata=MemoryMetadata(
                    tags=tags or set(),
                    source_agent=source_agent,
                    ttl_seconds=ttl_seconds or self.default_ttl,
                ),
            )
            self.entries.append(entry)
            return entry
    
    async def get_recent(
        self,
        n: int = 10,
        tags: Optional[Set[str]] = None,
    ) -> List[MemoryEntry]:
        """Get n most recent entries, optionally filtered by tags"""
        async with self._lock:
            # Remove expired entries
            self.entries = deque(
                [e for e in self.entries if not e.is_expired()],
                maxlen=self.entries.maxlen
            )
            
            entries = list(self.entries)
            
            if tags:
                entries = [e for e in entries if tags & e.metadata.tags]
            
            return entries[-n:]
    
    async def get_by_agent(self, agent_name: str) -> List[MemoryEntry]:
        """Get entries from a specific agent"""
        async with self._lock:
            return [
                e for e in self.entries 
                if e.metadata.source_agent == agent_name
            ]
    
    async def clear(self):
        """Clear all short-term memory"""
        async with self._lock:
            self.entries.clear()


# =============================================================================
# WORKING MEMORY - Active Investigation State
# =============================================================================

@dataclass
class InvestigationContext:
    """Context for an active investigation"""
    id: str
    alert_id: str
    created_at: datetime = field(default_factory=datetime.utcnow)
    status: str = "active"
    hypothesis: Optional[str] = None
    findings: List[Dict[str, Any]] = field(default_factory=list)
    evidence: List[Dict[str, Any]] = field(default_factory=list)
    actions_taken: List[Dict[str, Any]] = field(default_factory=list)
    related_alerts: Set[str] = field(default_factory=set)
    affected_assets: Set[str] = field(default_factory=set)
    iocs_found: Dict[str, Set[str]] = field(default_factory=lambda: {
        "ips": set(), "domains": set(), "hashes": set(), "urls": set()
    })
    current_step: str = "initial_triage"
    next_steps: List[str] = field(default_factory=list)


class WorkingMemory:
    """
    Working memory for active investigation state.
    Maintains context for ongoing investigations.
    """
    
    def __init__(self, max_investigations: int = 50):
        self.investigations: Dict[str, InvestigationContext] = {}
        self.max_investigations = max_investigations
        self._lock = asyncio.Lock()
    
    async def create_investigation(
        self,
        alert_id: str,
        initial_hypothesis: Optional[str] = None,
    ) -> InvestigationContext:
        """Create a new investigation context"""
        async with self._lock:
            investigation = InvestigationContext(
                id=str(uuid.uuid4()),
                alert_id=alert_id,
                hypothesis=initial_hypothesis,
            )
            self.investigations[investigation.id] = investigation
            
            # Cleanup if too many
            await self._cleanup()
            
            return investigation
    
    async def get_investigation(
        self, 
        investigation_id: str
    ) -> Optional[InvestigationContext]:
        """Get investigation by ID"""
        return self.investigations.get(investigation_id)
    
    async def update_investigation(
        self,
        investigation_id: str,
        **updates: Any,
    ) -> Optional[InvestigationContext]:
        """Update investigation context"""
        async with self._lock:
            if investigation_id not in self.investigations:
                return None
            
            inv = self.investigations[investigation_id]
            
            for key, value in updates.items():
                if hasattr(inv, key):
                    if isinstance(getattr(inv, key), list):
                        getattr(inv, key).extend(value if isinstance(value, list) else [value])
                    elif isinstance(getattr(inv, key), set):
                        getattr(inv, key).update(value if isinstance(value, set) else {value})
                    elif isinstance(getattr(inv, key), dict):
                        getattr(inv, key).update(value)
                    else:
                        setattr(inv, key, value)
            
            return inv
    
    async def add_finding(
        self,
        investigation_id: str,
        finding: Dict[str, Any],
    ) -> bool:
        """Add a finding to an investigation"""
        async with self._lock:
            if investigation_id not in self.investigations:
                return False
            
            finding["timestamp"] = datetime.utcnow().isoformat()
            self.investigations[investigation_id].findings.append(finding)
            return True
    
    async def add_evidence(
        self,
        investigation_id: str,
        evidence: Dict[str, Any],
    ) -> bool:
        """Add evidence to an investigation"""
        async with self._lock:
            if investigation_id not in self.investigations:
                return False
            
            evidence["timestamp"] = datetime.utcnow().isoformat()
            self.investigations[investigation_id].evidence.append(evidence)
            return True
    
    async def get_active_investigations(self) -> List[InvestigationContext]:
        """Get all active investigations"""
        return [
            inv for inv in self.investigations.values()
            if inv.status == "active"
        ]
    
    async def close_investigation(
        self,
        investigation_id: str,
        resolution: str,
    ) -> Optional[InvestigationContext]:
        """Close an investigation with resolution"""
        async with self._lock:
            if investigation_id not in self.investigations:
                return None
            
            inv = self.investigations[investigation_id]
            inv.status = "closed"
            inv.findings.append({
                "type": "resolution",
                "content": resolution,
                "timestamp": datetime.utcnow().isoformat(),
            })
            
            return inv
    
    async def _cleanup(self):
        """Remove old completed investigations"""
        if len(self.investigations) <= self.max_investigations:
            return
        
        closed = [
            (iid, inv) for iid, inv in self.investigations.items()
            if inv.status != "active"
        ]
        closed.sort(key=lambda x: x[1].created_at)
        
        for iid, _ in closed[:len(self.investigations) - self.max_investigations]:
            del self.investigations[iid]


# =============================================================================
# EPISODIC MEMORY - Historical Incidents
# =============================================================================

@dataclass
class Incident:
    """Historical incident record"""
    id: str
    title: str
    description: str
    severity: ThreatSeverity
    created_at: datetime
    resolved_at: Optional[datetime] = None
    classification: Optional[str] = None
    mitre_tactics: Set[str] = field(default_factory=set)
    mitre_techniques: Set[str] = field(default_factory=set)
    affected_assets: Set[str] = field(default_factory=set)
    iocs: Dict[str, Set[str]] = field(default_factory=dict)
    timeline: List[Dict[str, Any]] = field(default_factory=list)
    lessons_learned: List[str] = field(default_factory=list)
    similar_incident_ids: Set[str] = field(default_factory=set)
    embedding: Optional[np.ndarray] = None


class EpisodicMemory:
    """
    Episodic memory for historical incidents and patterns.
    Supports similarity search for related incidents.
    """
    
    def __init__(
        self,
        max_incidents: int = 10000,
        embedding_dim: int = 768,
    ):
        self.incidents: Dict[str, Incident] = {}
        self.max_incidents = max_incidents
        self.embedding_dim = embedding_dim
        self.embeddings_matrix: Optional[np.ndarray] = None
        self.id_to_idx: Dict[str, int] = {}
        self._lock = asyncio.Lock()
    
    async def add_incident(
        self,
        incident: Incident,
        embedding: Optional[np.ndarray] = None,
    ) -> str:
        """Add an incident to episodic memory"""
        async with self._lock:
            self.incidents[incident.id] = incident
            
            if embedding is not None:
                incident.embedding = embedding
                self._update_embedding_index(incident.id, embedding)
            
            return incident.id
    
    def _update_embedding_index(self, incident_id: str, embedding: np.ndarray):
        """Update the embedding index for similarity search"""
        if self.embeddings_matrix is None:
            self.embeddings_matrix = embedding.reshape(1, -1)
            self.id_to_idx[incident_id] = 0
        else:
            self.embeddings_matrix = np.vstack([
                self.embeddings_matrix, 
                embedding.reshape(1, -1)
            ])
            self.id_to_idx[incident_id] = len(self.id_to_idx)
    
    async def find_similar(
        self,
        query_embedding: np.ndarray,
        k: int = 5,
        min_similarity: float = 0.5,
    ) -> List[Tuple[Incident, float]]:
        """Find similar incidents using embedding similarity"""
        if self.embeddings_matrix is None or len(self.incidents) == 0:
            return []
        
        # Cosine similarity
        query_norm = query_embedding / np.linalg.norm(query_embedding)
        matrix_norm = self.embeddings_matrix / np.linalg.norm(
            self.embeddings_matrix, axis=1, keepdims=True
        )
        
        similarities = np.dot(matrix_norm, query_norm)
        
        # Get top-k
        top_indices = np.argsort(similarities)[::-1][:k]
        
        idx_to_id = {v: k for k, v in self.id_to_idx.items()}
        results = []
        
        for idx in top_indices:
            sim = similarities[idx]
            if sim >= min_similarity:
                incident_id = idx_to_id.get(idx)
                if incident_id and incident_id in self.incidents:
                    results.append((self.incidents[incident_id], float(sim)))
        
        return results
    
    async def find_by_mitre(
        self,
        tactics: Optional[Set[str]] = None,
        techniques: Optional[Set[str]] = None,
    ) -> List[Incident]:
        """Find incidents by MITRE ATT&CK tactics/techniques"""
        results = []
        
        for incident in self.incidents.values():
            if tactics and not tactics & incident.mitre_tactics:
                continue
            if techniques and not techniques & incident.mitre_techniques:
                continue
            results.append(incident)
        
        return results
    
    async def find_by_ioc(
        self,
        ioc_type: str,
        ioc_value: str,
    ) -> List[Incident]:
        """Find incidents containing a specific IOC"""
        results = []
        
        for incident in self.incidents.values():
            if ioc_type in incident.iocs:
                if ioc_value in incident.iocs[ioc_type]:
                    results.append(incident)
        
        return results
    
    async def get_statistics(self) -> Dict[str, Any]:
        """Get episodic memory statistics"""
        return {
            "total_incidents": len(self.incidents),
            "severity_distribution": {
                sev.value: sum(
                    1 for i in self.incidents.values() 
                    if i.severity == sev
                )
                for sev in ThreatSeverity
            },
            "has_embeddings": self.embeddings_matrix is not None,
        }


# =============================================================================
# SEMANTIC MEMORY - Knowledge Base
# =============================================================================

@dataclass
class KnowledgeEntity:
    """Entity in the semantic knowledge base"""
    id: str
    entity_type: str  # threat_actor, malware, vulnerability, technique, tool
    name: str
    aliases: Set[str] = field(default_factory=set)
    description: Optional[str] = None
    attributes: Dict[str, Any] = field(default_factory=dict)
    relationships: List[Dict[str, str]] = field(default_factory=list)
    sources: List[str] = field(default_factory=list)
    confidence: float = 1.0
    last_updated: datetime = field(default_factory=datetime.utcnow)
    embedding: Optional[np.ndarray] = None


class SemanticMemory:
    """
    Semantic memory for threat intelligence and domain knowledge.
    Implements a knowledge graph with entity relationships.
    """
    
    def __init__(self, embedding_dim: int = 768):
        self.entities: Dict[str, KnowledgeEntity] = {}
        self.type_index: Dict[str, Set[str]] = {}
        self.name_index: Dict[str, str] = {}  # lowercase name -> entity_id
        self.embedding_dim = embedding_dim
        self._lock = asyncio.Lock()
    
    async def add_entity(
        self,
        entity: KnowledgeEntity,
        embedding: Optional[np.ndarray] = None,
    ) -> str:
        """Add entity to semantic memory"""
        async with self._lock:
            if embedding is not None:
                entity.embedding = embedding
            
            self.entities[entity.id] = entity
            
            # Update indices
            if entity.entity_type not in self.type_index:
                self.type_index[entity.entity_type] = set()
            self.type_index[entity.entity_type].add(entity.id)
            
            self.name_index[entity.name.lower()] = entity.id
            for alias in entity.aliases:
                self.name_index[alias.lower()] = entity.id
            
            return entity.id
    
    async def get_entity(self, entity_id: str) -> Optional[KnowledgeEntity]:
        """Get entity by ID"""
        return self.entities.get(entity_id)
    
    async def find_by_name(self, name: str) -> Optional[KnowledgeEntity]:
        """Find entity by name or alias"""
        entity_id = self.name_index.get(name.lower())
        if entity_id:
            return self.entities.get(entity_id)
        return None
    
    async def find_by_type(self, entity_type: str) -> List[KnowledgeEntity]:
        """Find all entities of a given type"""
        entity_ids = self.type_index.get(entity_type, set())
        return [self.entities[eid] for eid in entity_ids if eid in self.entities]
    
    async def add_relationship(
        self,
        from_entity_id: str,
        to_entity_id: str,
        relationship_type: str,
    ) -> bool:
        """Add a relationship between entities"""
        async with self._lock:
            if from_entity_id not in self.entities:
                return False
            if to_entity_id not in self.entities:
                return False
            
            self.entities[from_entity_id].relationships.append({
                "type": relationship_type,
                "target": to_entity_id,
            })
            
            return True
    
    async def get_related_entities(
        self,
        entity_id: str,
        relationship_type: Optional[str] = None,
    ) -> List[KnowledgeEntity]:
        """Get entities related to the given entity"""
        entity = self.entities.get(entity_id)
        if not entity:
            return []
        
        related = []
        for rel in entity.relationships:
            if relationship_type and rel["type"] != relationship_type:
                continue
            target = self.entities.get(rel["target"])
            if target:
                related.append(target)
        
        return related
    
    async def search(
        self,
        query: str,
        entity_types: Optional[List[str]] = None,
    ) -> List[KnowledgeEntity]:
        """Search entities by text query"""
        query_lower = query.lower()
        results = []
        
        for entity in self.entities.values():
            if entity_types and entity.entity_type not in entity_types:
                continue
            
            # Check name and aliases
            if query_lower in entity.name.lower():
                results.append(entity)
                continue
            
            if any(query_lower in alias.lower() for alias in entity.aliases):
                results.append(entity)
                continue
            
            # Check description
            if entity.description and query_lower in entity.description.lower():
                results.append(entity)
        
        return results


# =============================================================================
# PROCEDURAL MEMORY - Playbooks and Workflows
# =============================================================================

@dataclass
class PlaybookStep:
    """A step in a security playbook"""
    id: str
    name: str
    description: str
    action_type: str  # query, enrich, contain, notify, escalate, etc.
    parameters: Dict[str, Any] = field(default_factory=dict)
    conditions: List[Dict[str, Any]] = field(default_factory=list)
    next_steps: List[str] = field(default_factory=list)
    timeout_seconds: int = 300
    required_permissions: Set[str] = field(default_factory=set)


@dataclass
class Playbook:
    """Security playbook/workflow"""
    id: str
    name: str
    description: str
    trigger_conditions: List[Dict[str, Any]]
    steps: List[PlaybookStep]
    created_at: datetime = field(default_factory=datetime.utcnow)
    updated_at: datetime = field(default_factory=datetime.utcnow)
    version: str = "1.0.0"
    is_active: bool = True
    execution_count: int = 0
    success_rate: float = 0.0
    avg_execution_time_seconds: float = 0.0


class ProceduralMemory:
    """
    Procedural memory for playbooks and learned workflows.
    Supports playbook matching and execution tracking.
    """
    
    def __init__(self):
        self.playbooks: Dict[str, Playbook] = {}
        self.trigger_index: Dict[str, Set[str]] = {}  # trigger_type -> playbook_ids
        self._lock = asyncio.Lock()
    
    async def add_playbook(self, playbook: Playbook) -> str:
        """Add a playbook to procedural memory"""
        async with self._lock:
            self.playbooks[playbook.id] = playbook
            
            # Index by trigger types
            for condition in playbook.trigger_conditions:
                trigger_type = condition.get("type", "unknown")
                if trigger_type not in self.trigger_index:
                    self.trigger_index[trigger_type] = set()
                self.trigger_index[trigger_type].add(playbook.id)
            
            return playbook.id
    
    async def find_matching_playbooks(
        self,
        event: Dict[str, Any],
    ) -> List[Playbook]:
        """Find playbooks that match the given event"""
        matching = []
        
        for playbook in self.playbooks.values():
            if not playbook.is_active:
                continue
            
            if self._matches_conditions(event, playbook.trigger_conditions):
                matching.append(playbook)
        
        return matching
    
    def _matches_conditions(
        self,
        event: Dict[str, Any],
        conditions: List[Dict[str, Any]],
    ) -> bool:
        """Check if event matches trigger conditions"""
        for condition in conditions:
            cond_type = condition.get("type")
            cond_field = condition.get("field")
            cond_operator = condition.get("operator", "equals")
            cond_value = condition.get("value")
            
            event_value = event.get(cond_field)
            
            if cond_operator == "equals":
                if event_value != cond_value:
                    return False
            elif cond_operator == "contains":
                if cond_value not in str(event_value):
                    return False
            elif cond_operator == "in":
                if event_value not in cond_value:
                    return False
            elif cond_operator == "regex":
                import re
                if not re.match(cond_value, str(event_value)):
                    return False
        
        return True
    
    async def record_execution(
        self,
        playbook_id: str,
        success: bool,
        execution_time_seconds: float,
    ):
        """Record playbook execution metrics"""
        async with self._lock:
            if playbook_id not in self.playbooks:
                return
            
            playbook = self.playbooks[playbook_id]
            
            # Update metrics with exponential moving average
            alpha = 0.1
            playbook.execution_count += 1
            
            playbook.success_rate = (
                alpha * (1.0 if success else 0.0) + 
                (1 - alpha) * playbook.success_rate
            )
            
            playbook.avg_execution_time_seconds = (
                alpha * execution_time_seconds + 
                (1 - alpha) * playbook.avg_execution_time_seconds
            )


# =============================================================================
# UNIFIED MEMORY MANAGER
# =============================================================================

class UnifiedMemoryManager:
    """
    Unified memory manager that coordinates all memory subsystems.
    Provides a single interface for agent memory operations.
    """
    
    def __init__(
        self,
        config: Optional[Dict[str, Any]] = None,
    ):
        config = config or {}
        
        # Initialize all memory subsystems
        self.short_term = ShortTermMemory(
            max_entries=config.get("stm_max_entries", 100),
            default_ttl_seconds=config.get("stm_ttl", 3600),
        )
        
        self.working = WorkingMemory(
            max_investigations=config.get("wm_max_investigations", 50),
        )
        
        self.episodic = EpisodicMemory(
            max_incidents=config.get("em_max_incidents", 10000),
            embedding_dim=config.get("embedding_dim", 768),
        )
        
        self.semantic = SemanticMemory(
            embedding_dim=config.get("embedding_dim", 768),
        )
        
        self.bead = BeadMemoryStore(
            max_chains=config.get("bead_max_chains", 10000),
            chain_timeout_hours=config.get("bead_timeout_hours", 24),
            correlation_threshold=config.get("bead_correlation_threshold", 0.5),
        )
        
        self.procedural = ProceduralMemory()
        
        logger.info("Unified Memory Manager initialized")
    
    async def process_security_event(
        self,
        event: Dict[str, Any],
        source_agent: str,
    ) -> Dict[str, Any]:
        """
        Process a security event through all relevant memory systems.
        Returns enriched context from memory.
        """
        results = {
            "event_id": event.get("id", str(uuid.uuid4())),
            "timestamp": datetime.utcnow().isoformat(),
        }
        
        # Add to short-term memory
        await self.short_term.add(
            content=event,
            source_agent=source_agent,
            tags=set(event.get("tags", [])),
        )
        
        # Process through bead memory for attack chain correlation
        bead = self._event_to_bead(event)
        chain, is_new = await self.bead.add_bead(bead)
        
        results["bead_chain"] = {
            "chain_id": chain.id,
            "is_new_chain": is_new,
            "chain_severity": chain.severity.value,
            "chain_confidence": chain.confidence,
            "bead_count": len(chain.beads),
        }
        
        # Check for matching playbooks
        matching_playbooks = await self.procedural.find_matching_playbooks(event)
        if matching_playbooks:
            results["matching_playbooks"] = [
                {"id": pb.id, "name": pb.name}
                for pb in matching_playbooks
            ]
        
        # Search semantic memory for related threat intelligence
        if "threat_actor" in event or "malware" in event:
            threat_name = event.get("threat_actor") or event.get("malware")
            if threat_name:
                entity = await self.semantic.find_by_name(threat_name)
                if entity:
                    results["threat_intel"] = {
                        "entity_id": entity.id,
                        "entity_type": entity.entity_type,
                        "name": entity.name,
                        "description": entity.description,
                    }
        
        return results
    
    def _event_to_bead(self, event: Dict[str, Any]) -> Bead:
        """Convert a security event to a Bead"""
        return Bead(
            id=event.get("id", str(uuid.uuid4())),
            timestamp=datetime.fromisoformat(event.get("timestamp", datetime.utcnow().isoformat())),
            event_type=event.get("event_type", "unknown"),
            source_ip=event.get("source_ip") or event.get("src_ip"),
            dest_ip=event.get("dest_ip") or event.get("dst_ip"),
            source_port=event.get("source_port") or event.get("src_port"),
            dest_port=event.get("dest_port") or event.get("dst_port"),
            protocol=event.get("protocol"),
            user=event.get("user") or event.get("username"),
            hostname=event.get("hostname") or event.get("host"),
            process_name=event.get("process_name") or event.get("process"),
            file_path=event.get("file_path") or event.get("file"),
            mitre_tactic=event.get("mitre_tactic"),
            mitre_technique=event.get("mitre_technique"),
            severity=ThreatSeverity(event.get("severity", "info")),
            raw_data=event,
        )
    
    async def get_context_for_agent(
        self,
        agent_name: str,
        context_type: str = "full",
    ) -> Dict[str, Any]:
        """
        Get memory context tailored for a specific agent.
        """
        context = {
            "agent": agent_name,
            "timestamp": datetime.utcnow().isoformat(),
        }
        
        if context_type in ["full", "short_term"]:
            recent = await self.short_term.get_recent(n=20)
            context["recent_events"] = [e.to_dict() for e in recent]
        
        if context_type in ["full", "working"]:
            active_investigations = await self.working.get_active_investigations()
            context["active_investigations"] = [
                {
                    "id": inv.id,
                    "alert_id": inv.alert_id,
                    "status": inv.status,
                    "current_step": inv.current_step,
                }
                for inv in active_investigations
            ]
        
        if context_type in ["full", "bead"]:
            active_chains = await self.bead.get_active_chains(
                min_severity=ThreatSeverity.MEDIUM,
                min_confidence=0.4,
            )
            context["active_attack_chains"] = [
                chain.to_dict() for chain in active_chains[:10]
            ]
        
        return context
    
    async def get_statistics(self) -> Dict[str, Any]:
        """Get comprehensive memory statistics"""
        return {
            "short_term": {
                "entries": len(self.short_term.entries),
            },
            "working": {
                "active_investigations": len(await self.working.get_active_investigations()),
                "total_investigations": len(self.working.investigations),
            },
            "episodic": await self.episodic.get_statistics(),
            "semantic": {
                "entities": len(self.semantic.entities),
                "entity_types": list(self.semantic.type_index.keys()),
            },
            "bead": self.bead.get_statistics(),
            "procedural": {
                "playbooks": len(self.procedural.playbooks),
            },
        }
