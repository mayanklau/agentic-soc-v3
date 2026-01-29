"""
Forensics Agent - Digital Forensics and Evidence Analysis

This agent handles digital forensics operations including evidence collection,
chain of custody management, artifact analysis, and forensic reporting.
"""

import asyncio
import hashlib
import json
import os
import re
import struct
from abc import ABC, abstractmethod
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum, auto
from typing import Any, Callable, Dict, List, Optional, Set, Tuple, Union
from uuid import uuid4
import logging
import base64

logger = logging.getLogger(__name__)


class ForensicCaseStatus(Enum):
    """Status of a forensic case."""
    INITIATED = "initiated"
    COLLECTION = "collection"
    PRESERVATION = "preservation"
    ANALYSIS = "analysis"
    REPORTING = "reporting"
    CLOSED = "closed"
    ON_HOLD = "on_hold"


class EvidenceStatus(Enum):
    """Status of evidence."""
    IDENTIFIED = "identified"
    COLLECTED = "collected"
    PRESERVED = "preserved"
    ANALYZED = "analyzed"
    ARCHIVED = "archived"
    RELEASED = "released"
    DESTROYED = "destroyed"


class EvidenceType(Enum):
    """Types of digital evidence."""
    DISK_IMAGE = "disk_image"
    MEMORY_DUMP = "memory_dump"
    NETWORK_CAPTURE = "network_capture"
    LOG_FILE = "log_file"
    REGISTRY_HIVE = "registry_hive"
    FILE_ARTIFACT = "file_artifact"
    EMAIL = "email"
    BROWSER_ARTIFACT = "browser_artifact"
    DATABASE = "database"
    MOBILE_BACKUP = "mobile_backup"
    CLOUD_DATA = "cloud_data"
    VIRTUAL_MACHINE = "virtual_machine"
    CONTAINER_IMAGE = "container_image"
    MALWARE_SAMPLE = "malware_sample"
    VOLATILE_DATA = "volatile_data"


class ArtifactType(Enum):
    """Types of forensic artifacts."""
    PREFETCH = "prefetch"
    AMCACHE = "amcache"
    SHIMCACHE = "shimcache"
    USERASSIST = "userassist"
    SHELLBAGS = "shellbags"
    JUMP_LISTS = "jump_lists"
    LNK_FILES = "lnk_files"
    MFT = "mft"
    USN_JOURNAL = "usn_journal"
    EVENT_LOGS = "event_logs"
    REGISTRY = "registry"
    BROWSER_HISTORY = "browser_history"
    BROWSER_COOKIES = "browser_cookies"
    BROWSER_CACHE = "browser_cache"
    RECYCLE_BIN = "recycle_bin"
    SCHEDULED_TASKS = "scheduled_tasks"
    SERVICES = "services"
    STARTUP_ITEMS = "startup_items"
    NETWORK_CONNECTIONS = "network_connections"
    PROCESS_LIST = "process_list"
    LOADED_DLLS = "loaded_dlls"
    HANDLES = "handles"
    MEMORY_STRINGS = "memory_strings"
    INJECTED_CODE = "injected_code"


class AcquisitionMethod(Enum):
    """Methods for evidence acquisition."""
    LIVE_ACQUISITION = "live_acquisition"
    DEAD_ACQUISITION = "dead_acquisition"
    TARGETED_COLLECTION = "targeted_collection"
    FULL_DISK_IMAGE = "full_disk_image"
    LOGICAL_IMAGE = "logical_image"
    MEMORY_ACQUISITION = "memory_acquisition"
    NETWORK_CAPTURE = "network_capture"
    CLOUD_EXPORT = "cloud_export"
    API_COLLECTION = "api_collection"
    REMOTE_ACQUISITION = "remote_acquisition"


@dataclass
class ChainOfCustodyEntry:
    """An entry in the chain of custody."""
    entry_id: str = field(default_factory=lambda: str(uuid4()))
    evidence_id: str = ""
    action: str = ""  # collected, transferred, analyzed, stored, released
    from_custodian: str = ""
    to_custodian: str = ""
    location: str = ""
    timestamp: datetime = field(default_factory=datetime.utcnow)
    reason: str = ""
    notes: str = ""
    verification_hash: str = ""
    signature: str = ""  # Digital signature of custodian
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "entry_id": self.entry_id,
            "evidence_id": self.evidence_id,
            "action": self.action,
            "from_custodian": self.from_custodian,
            "to_custodian": self.to_custodian,
            "location": self.location,
            "timestamp": self.timestamp.isoformat(),
            "reason": self.reason,
            "notes": self.notes,
            "verification_hash": self.verification_hash,
            "signature": self.signature
        }


@dataclass
class ForensicEvidence:
    """A piece of digital evidence."""
    evidence_id: str = field(default_factory=lambda: str(uuid4()))
    case_id: str = ""
    name: str = ""
    description: str = ""
    evidence_type: EvidenceType = EvidenceType.FILE_ARTIFACT
    status: EvidenceStatus = EvidenceStatus.IDENTIFIED
    source_system: str = ""
    source_path: str = ""
    acquisition_method: AcquisitionMethod = AcquisitionMethod.TARGETED_COLLECTION
    acquisition_timestamp: Optional[datetime] = None
    acquired_by: str = ""
    file_size_bytes: int = 0
    md5_hash: str = ""
    sha1_hash: str = ""
    sha256_hash: str = ""
    storage_location: str = ""
    chain_of_custody: List[ChainOfCustodyEntry] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    analysis_results: List[Dict[str, Any]] = field(default_factory=list)
    related_evidence: List[str] = field(default_factory=list)
    created_at: datetime = field(default_factory=datetime.utcnow)
    
    def add_custody_entry(
        self,
        action: str,
        from_custodian: str,
        to_custodian: str,
        location: str,
        reason: str = "",
        notes: str = ""
    ):
        """Add a chain of custody entry."""
        entry = ChainOfCustodyEntry(
            evidence_id=self.evidence_id,
            action=action,
            from_custodian=from_custodian,
            to_custodian=to_custodian,
            location=location,
            reason=reason,
            notes=notes,
            verification_hash=self.sha256_hash
        )
        self.chain_of_custody.append(entry)
    
    def verify_integrity(self, current_hash: str) -> bool:
        """Verify evidence integrity against stored hash."""
        return current_hash == self.sha256_hash
    
    def get_custody_history(self) -> List[Dict[str, Any]]:
        """Get the full custody history."""
        return [entry.to_dict() for entry in self.chain_of_custody]


@dataclass
class ForensicArtifact:
    """A forensic artifact extracted from evidence."""
    artifact_id: str = field(default_factory=lambda: str(uuid4()))
    evidence_id: str = ""
    artifact_type: ArtifactType = ArtifactType.FILE_ARTIFACT
    name: str = ""
    description: str = ""
    source_path: str = ""
    extracted_data: Dict[str, Any] = field(default_factory=dict)
    timestamps: Dict[str, datetime] = field(default_factory=dict)
    relevance_score: float = 0.5
    is_suspicious: bool = False
    indicators: List[Dict[str, Any]] = field(default_factory=list)
    related_artifacts: List[str] = field(default_factory=list)
    notes: str = ""
    extracted_at: datetime = field(default_factory=datetime.utcnow)
    
    def add_indicator(self, ioc_type: str, value: str, context: str = ""):
        """Add an IOC from this artifact."""
        self.indicators.append({
            "type": ioc_type,
            "value": value,
            "context": context,
            "source_artifact": self.artifact_id
        })


@dataclass
class TimelineEvent:
    """An event in the forensic timeline."""
    event_id: str = field(default_factory=lambda: str(uuid4()))
    timestamp: datetime = field(default_factory=datetime.utcnow)
    event_type: str = ""
    source: str = ""  # Which artifact/evidence
    description: str = ""
    entities: Dict[str, Any] = field(default_factory=dict)  # users, hosts, files involved
    metadata: Dict[str, Any] = field(default_factory=dict)
    is_significant: bool = False
    tags: List[str] = field(default_factory=list)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp.isoformat(),
            "event_type": self.event_type,
            "source": self.source,
            "description": self.description,
            "entities": self.entities,
            "metadata": self.metadata,
            "is_significant": self.is_significant,
            "tags": self.tags
        }


@dataclass
class ForensicCase:
    """A forensic investigation case."""
    case_id: str = field(default_factory=lambda: str(uuid4()))
    case_number: str = ""
    title: str = ""
    description: str = ""
    status: ForensicCaseStatus = ForensicCaseStatus.INITIATED
    priority: int = 3  # 1-5, 1 is highest
    classification: str = "internal"  # internal, confidential, legal, law_enforcement
    incident_id: Optional[str] = None  # Related incident
    lead_investigator: str = ""
    team_members: List[str] = field(default_factory=list)
    evidence: List[ForensicEvidence] = field(default_factory=list)
    artifacts: List[ForensicArtifact] = field(default_factory=list)
    timeline: List[TimelineEvent] = field(default_factory=list)
    findings: List[Dict[str, Any]] = field(default_factory=list)
    scope: Dict[str, Any] = field(default_factory=dict)
    legal_hold: bool = False
    legal_hold_details: Optional[str] = None
    created_at: datetime = field(default_factory=datetime.utcnow)
    started_at: Optional[datetime] = None
    closed_at: Optional[datetime] = None
    notes: List[Dict[str, Any]] = field(default_factory=list)
    attachments: List[Dict[str, Any]] = field(default_factory=list)
    
    def start_investigation(self):
        """Start the investigation."""
        self.status = ForensicCaseStatus.COLLECTION
        self.started_at = datetime.utcnow()
    
    def add_evidence(self, evidence: ForensicEvidence):
        """Add evidence to the case."""
        evidence.case_id = self.case_id
        self.evidence.append(evidence)
    
    def add_artifact(self, artifact: ForensicArtifact):
        """Add an artifact to the case."""
        self.artifacts.append(artifact)
    
    def add_timeline_event(self, event: TimelineEvent):
        """Add an event to the timeline."""
        self.timeline.append(event)
        # Keep timeline sorted
        self.timeline.sort(key=lambda e: e.timestamp)
    
    def add_finding(
        self,
        title: str,
        description: str,
        severity: str,
        evidence_refs: List[str],
        recommendations: List[str] = None
    ):
        """Add a finding to the case."""
        self.findings.append({
            "finding_id": str(uuid4()),
            "title": title,
            "description": description,
            "severity": severity,
            "evidence_references": evidence_refs,
            "recommendations": recommendations or [],
            "created_at": datetime.utcnow().isoformat()
        })
    
    def add_note(self, note: str, author: str = "system"):
        """Add a note to the case."""
        self.notes.append({
            "timestamp": datetime.utcnow().isoformat(),
            "author": author,
            "note": note
        })
    
    def close_case(self, closure_notes: str = ""):
        """Close the case."""
        self.status = ForensicCaseStatus.CLOSED
        self.closed_at = datetime.utcnow()
        if closure_notes:
            self.add_note(f"Case closed: {closure_notes}", "system")


class EvidenceCollector:
    """Handles evidence collection and preservation."""
    
    def __init__(self):
        self.collection_stats = {
            "total_collections": 0,
            "successful_collections": 0,
            "failed_collections": 0,
            "total_bytes_collected": 0
        }
    
    async def collect_evidence(
        self,
        source: str,
        evidence_type: EvidenceType,
        method: AcquisitionMethod,
        collector: str,
        target_path: Optional[str] = None
    ) -> ForensicEvidence:
        """Collect digital evidence from a source."""
        evidence = ForensicEvidence(
            name=f"Evidence from {source}",
            description=f"Collected via {method.value}",
            evidence_type=evidence_type,
            source_system=source,
            source_path=target_path or source,
            acquisition_method=method,
            acquired_by=collector
        )
        
        try:
            # Simulate evidence collection
            await asyncio.sleep(0.1)
            
            # Generate simulated hashes
            content_hash = hashlib.sha256(
                f"{source}{evidence_type.value}{datetime.utcnow().isoformat()}".encode()
            ).hexdigest()
            
            evidence.md5_hash = hashlib.md5(content_hash.encode()).hexdigest()
            evidence.sha1_hash = hashlib.sha1(content_hash.encode()).hexdigest()
            evidence.sha256_hash = content_hash
            evidence.file_size_bytes = hash(content_hash) % 10000000 + 1000000
            evidence.acquisition_timestamp = datetime.utcnow()
            evidence.status = EvidenceStatus.COLLECTED
            
            # Add initial custody entry
            evidence.add_custody_entry(
                action="collected",
                from_custodian="source_system",
                to_custodian=collector,
                location="evidence_locker",
                reason="Initial collection"
            )
            
            self.collection_stats["total_collections"] += 1
            self.collection_stats["successful_collections"] += 1
            self.collection_stats["total_bytes_collected"] += evidence.file_size_bytes
            
            logger.info(f"Collected evidence: {evidence.evidence_id} from {source}")
            
        except Exception as e:
            self.collection_stats["total_collections"] += 1
            self.collection_stats["failed_collections"] += 1
            logger.error(f"Evidence collection failed: {e}")
            evidence.status = EvidenceStatus.IDENTIFIED
        
        return evidence
    
    async def collect_memory_dump(
        self,
        hostname: str,
        collector: str
    ) -> ForensicEvidence:
        """Collect memory dump from a system."""
        return await self.collect_evidence(
            source=hostname,
            evidence_type=EvidenceType.MEMORY_DUMP,
            method=AcquisitionMethod.MEMORY_ACQUISITION,
            collector=collector,
            target_path=f"/forensics/memory/{hostname}_memory.raw"
        )
    
    async def collect_disk_image(
        self,
        hostname: str,
        drive: str,
        collector: str
    ) -> ForensicEvidence:
        """Collect disk image from a system."""
        return await self.collect_evidence(
            source=hostname,
            evidence_type=EvidenceType.DISK_IMAGE,
            method=AcquisitionMethod.FULL_DISK_IMAGE,
            collector=collector,
            target_path=f"/forensics/disk/{hostname}_{drive}.dd"
        )
    
    async def collect_logs(
        self,
        hostname: str,
        log_type: str,
        collector: str
    ) -> ForensicEvidence:
        """Collect log files from a system."""
        return await self.collect_evidence(
            source=hostname,
            evidence_type=EvidenceType.LOG_FILE,
            method=AcquisitionMethod.TARGETED_COLLECTION,
            collector=collector,
            target_path=f"/forensics/logs/{hostname}_{log_type}.evtx"
        )
    
    async def collect_network_capture(
        self,
        source: str,
        collector: str,
        duration_seconds: int = 300
    ) -> ForensicEvidence:
        """Collect network capture."""
        evidence = await self.collect_evidence(
            source=source,
            evidence_type=EvidenceType.NETWORK_CAPTURE,
            method=AcquisitionMethod.NETWORK_CAPTURE,
            collector=collector,
            target_path=f"/forensics/network/{source}_capture.pcap"
        )
        evidence.metadata["capture_duration"] = duration_seconds
        return evidence


class ArtifactAnalyzer:
    """Analyzes forensic artifacts from evidence."""
    
    def __init__(self):
        self.analysis_stats = {
            "total_analyses": 0,
            "artifacts_extracted": 0,
            "suspicious_artifacts": 0,
            "iocs_extracted": 0
        }
    
    async def analyze_evidence(
        self,
        evidence: ForensicEvidence
    ) -> List[ForensicArtifact]:
        """Analyze evidence and extract artifacts."""
        artifacts = []
        
        if evidence.evidence_type == EvidenceType.DISK_IMAGE:
            artifacts.extend(await self._analyze_disk_image(evidence))
        elif evidence.evidence_type == EvidenceType.MEMORY_DUMP:
            artifacts.extend(await self._analyze_memory_dump(evidence))
        elif evidence.evidence_type == EvidenceType.LOG_FILE:
            artifacts.extend(await self._analyze_logs(evidence))
        elif evidence.evidence_type == EvidenceType.REGISTRY_HIVE:
            artifacts.extend(await self._analyze_registry(evidence))
        elif evidence.evidence_type == EvidenceType.NETWORK_CAPTURE:
            artifacts.extend(await self._analyze_network_capture(evidence))
        
        self.analysis_stats["total_analyses"] += 1
        self.analysis_stats["artifacts_extracted"] += len(artifacts)
        
        # Count suspicious artifacts
        suspicious_count = len([a for a in artifacts if a.is_suspicious])
        self.analysis_stats["suspicious_artifacts"] += suspicious_count
        
        # Count IOCs
        ioc_count = sum(len(a.indicators) for a in artifacts)
        self.analysis_stats["iocs_extracted"] += ioc_count
        
        # Update evidence status
        evidence.status = EvidenceStatus.ANALYZED
        evidence.analysis_results.append({
            "timestamp": datetime.utcnow().isoformat(),
            "artifacts_found": len(artifacts),
            "suspicious_artifacts": suspicious_count,
            "iocs_extracted": ioc_count
        })
        
        return artifacts
    
    async def _analyze_disk_image(
        self,
        evidence: ForensicEvidence
    ) -> List[ForensicArtifact]:
        """Analyze disk image for artifacts."""
        await asyncio.sleep(0.1)  # Simulate analysis time
        
        artifacts = []
        
        # Simulate prefetch analysis
        prefetch = ForensicArtifact(
            evidence_id=evidence.evidence_id,
            artifact_type=ArtifactType.PREFETCH,
            name="Prefetch Files Analysis",
            description="Execution evidence from prefetch",
            source_path="C:\\Windows\\Prefetch\\",
            extracted_data={
                "executable_count": 145,
                "recent_executions": [
                    {"name": "POWERSHELL.EXE-1A2B3C4D.pf", "last_run": datetime.utcnow().isoformat(), "run_count": 15},
                    {"name": "CMD.EXE-2B3C4D5E.pf", "last_run": datetime.utcnow().isoformat(), "run_count": 42},
                    {"name": "MIMIKATZ.EXE-9Z8Y7X6W.pf", "last_run": datetime.utcnow().isoformat(), "run_count": 1}
                ]
            },
            timestamps={"last_modified": datetime.utcnow()},
            relevance_score=0.9,
            is_suspicious=True
        )
        prefetch.add_indicator("filename", "MIMIKATZ.EXE", "Known credential dumping tool")
        artifacts.append(prefetch)
        
        # Simulate registry analysis
        registry = ForensicArtifact(
            evidence_id=evidence.evidence_id,
            artifact_type=ArtifactType.REGISTRY,
            name="Registry Run Keys Analysis",
            description="Persistence mechanisms in registry",
            source_path="HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            extracted_data={
                "entries": [
                    {"name": "SecurityUpdate", "value": "C:\\Users\\Public\\update.exe", "suspicious": True},
                    {"name": "OneDrive", "value": "C:\\Users\\user\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe", "suspicious": False}
                ]
            },
            timestamps={"last_modified": datetime.utcnow()},
            relevance_score=0.85,
            is_suspicious=True
        )
        registry.add_indicator("filepath", "C:\\Users\\Public\\update.exe", "Suspicious persistence entry")
        artifacts.append(registry)
        
        # Simulate browser history
        browser = ForensicArtifact(
            evidence_id=evidence.evidence_id,
            artifact_type=ArtifactType.BROWSER_HISTORY,
            name="Browser History Analysis",
            description="Web browsing artifacts",
            source_path="C:\\Users\\user\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\History",
            extracted_data={
                "total_urls": 1523,
                "suspicious_urls": [
                    {"url": "https://pastebin.com/raw/abc123", "visits": 5, "last_visit": datetime.utcnow().isoformat()},
                    {"url": "http://evil-download.com/payload.exe", "visits": 1, "last_visit": datetime.utcnow().isoformat()}
                ]
            },
            timestamps={"last_modified": datetime.utcnow()},
            relevance_score=0.7,
            is_suspicious=True
        )
        browser.add_indicator("url", "http://evil-download.com/payload.exe", "Malware download site")
        artifacts.append(browser)
        
        # Simulate MFT analysis
        mft = ForensicArtifact(
            evidence_id=evidence.evidence_id,
            artifact_type=ArtifactType.MFT,
            name="MFT Analysis",
            description="Master File Table analysis for file activity",
            source_path="\\$MFT",
            extracted_data={
                "total_entries": 524288,
                "deleted_files_recovered": 156,
                "suspicious_files": [
                    {"filename": "payload.exe", "path": "C:\\Users\\Public\\", "created": datetime.utcnow().isoformat(), "deleted": True},
                    {"filename": "data.zip", "path": "C:\\Users\\user\\Documents\\", "created": datetime.utcnow().isoformat(), "size": 524288000}
                ]
            },
            timestamps={"parsed_at": datetime.utcnow()},
            relevance_score=0.8,
            is_suspicious=True
        )
        mft.add_indicator("filename", "payload.exe", "Suspicious deleted executable")
        artifacts.append(mft)
        
        return artifacts
    
    async def _analyze_memory_dump(
        self,
        evidence: ForensicEvidence
    ) -> List[ForensicArtifact]:
        """Analyze memory dump for artifacts."""
        await asyncio.sleep(0.1)
        
        artifacts = []
        
        # Process list
        processes = ForensicArtifact(
            evidence_id=evidence.evidence_id,
            artifact_type=ArtifactType.PROCESS_LIST,
            name="Process List",
            description="Running processes at time of capture",
            extracted_data={
                "total_processes": 89,
                "suspicious_processes": [
                    {"name": "powershell.exe", "pid": 4521, "ppid": 3892, "cmdline": "powershell.exe -enc SQBuAHYAbwBrAGUA..."},
                    {"name": "rundll32.exe", "pid": 5612, "ppid": 4521, "cmdline": "rundll32.exe C:\\Windows\\Temp\\evil.dll,DllMain"}
                ],
                "hidden_processes": []
            },
            timestamps={"capture_time": evidence.acquisition_timestamp or datetime.utcnow()},
            relevance_score=0.9,
            is_suspicious=True
        )
        processes.add_indicator("process", "powershell.exe -enc", "Encoded PowerShell execution")
        artifacts.append(processes)
        
        # Network connections
        network = ForensicArtifact(
            evidence_id=evidence.evidence_id,
            artifact_type=ArtifactType.NETWORK_CONNECTIONS,
            name="Network Connections",
            description="Active network connections at time of capture",
            extracted_data={
                "total_connections": 42,
                "suspicious_connections": [
                    {"local": "192.168.1.100:49521", "remote": "185.234.72.15:443", "state": "ESTABLISHED", "pid": 4521},
                    {"local": "192.168.1.100:49522", "remote": "45.33.32.156:4444", "state": "ESTABLISHED", "pid": 5612}
                ]
            },
            timestamps={"capture_time": evidence.acquisition_timestamp or datetime.utcnow()},
            relevance_score=0.85,
            is_suspicious=True
        )
        network.add_indicator("ip_address", "185.234.72.15", "Suspicious C2 connection")
        network.add_indicator("ip_address", "45.33.32.156", "Suspicious reverse shell connection")
        artifacts.append(network)
        
        # Injected code
        injected = ForensicArtifact(
            evidence_id=evidence.evidence_id,
            artifact_type=ArtifactType.INJECTED_CODE,
            name="Injected Code Detection",
            description="Detected code injection in processes",
            extracted_data={
                "injected_processes": [
                    {"name": "svchost.exe", "pid": 1234, "injection_type": "process_hollowing", "suspicious_region": "0x7FF0000-0x7FF5000"}
                ]
            },
            timestamps={"detection_time": datetime.utcnow()},
            relevance_score=0.95,
            is_suspicious=True
        )
        injected.add_indicator("technique", "process_hollowing", "Code injection detected in svchost.exe")
        artifacts.append(injected)
        
        # Memory strings
        strings = ForensicArtifact(
            evidence_id=evidence.evidence_id,
            artifact_type=ArtifactType.MEMORY_STRINGS,
            name="Suspicious Memory Strings",
            description="Interesting strings found in memory",
            extracted_data={
                "suspicious_strings": [
                    "http://malware.com/callback",
                    "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
                    "sekurlsa::logonpasswords",
                    "Invoke-Mimikatz"
                ],
                "credentials_found": [
                    {"type": "potential_password", "context": "cleartext in memory"}
                ]
            },
            timestamps={"extraction_time": datetime.utcnow()},
            relevance_score=0.8,
            is_suspicious=True
        )
        strings.add_indicator("command", "sekurlsa::logonpasswords", "Mimikatz command in memory")
        artifacts.append(strings)
        
        return artifacts
    
    async def _analyze_logs(
        self,
        evidence: ForensicEvidence
    ) -> List[ForensicArtifact]:
        """Analyze log files for artifacts."""
        await asyncio.sleep(0.1)
        
        artifacts = []
        
        event_logs = ForensicArtifact(
            evidence_id=evidence.evidence_id,
            artifact_type=ArtifactType.EVENT_LOGS,
            name="Windows Event Log Analysis",
            description="Security-relevant events from Windows logs",
            extracted_data={
                "total_events": 15234,
                "security_events": {
                    "4624": {"count": 523, "description": "Successful logon"},
                    "4625": {"count": 150, "description": "Failed logon"},
                    "4648": {"count": 12, "description": "Explicit credentials"},
                    "4672": {"count": 45, "description": "Special privileges assigned"},
                    "4688": {"count": 1234, "description": "Process creation"},
                    "4698": {"count": 3, "description": "Scheduled task created"}
                },
                "suspicious_events": [
                    {"event_id": 4625, "count": 150, "source_ip": "192.168.1.200", "target_user": "admin"},
                    {"event_id": 4648, "user": "john.doe", "target_user": "admin", "process": "runas.exe"}
                ]
            },
            timestamps={"analysis_time": datetime.utcnow()},
            relevance_score=0.85,
            is_suspicious=True
        )
        event_logs.add_indicator("event_pattern", "brute_force", "150 failed logons from single IP")
        artifacts.append(event_logs)
        
        return artifacts
    
    async def _analyze_registry(
        self,
        evidence: ForensicEvidence
    ) -> List[ForensicArtifact]:
        """Analyze registry hive for artifacts."""
        await asyncio.sleep(0.1)
        
        artifacts = []
        
        # UserAssist
        userassist = ForensicArtifact(
            evidence_id=evidence.evidence_id,
            artifact_type=ArtifactType.USERASSIST,
            name="UserAssist Analysis",
            description="Program execution history from UserAssist",
            extracted_data={
                "programs_executed": [
                    {"name": "cmd.exe", "run_count": 42, "last_run": datetime.utcnow().isoformat()},
                    {"name": "powershell.exe", "run_count": 15, "last_run": datetime.utcnow().isoformat()},
                    {"name": "mimikatz.exe", "run_count": 1, "last_run": datetime.utcnow().isoformat()}
                ]
            },
            timestamps={"analysis_time": datetime.utcnow()},
            relevance_score=0.9,
            is_suspicious=True
        )
        userassist.add_indicator("execution", "mimikatz.exe", "Credential dumping tool executed")
        artifacts.append(userassist)
        
        # ShimCache
        shimcache = ForensicArtifact(
            evidence_id=evidence.evidence_id,
            artifact_type=ArtifactType.SHIMCACHE,
            name="ShimCache Analysis",
            description="Application compatibility cache",
            extracted_data={
                "entries": [
                    {"path": "C:\\Users\\Public\\update.exe", "last_modified": datetime.utcnow().isoformat()},
                    {"path": "C:\\Windows\\Temp\\payload.dll", "last_modified": datetime.utcnow().isoformat()}
                ]
            },
            timestamps={"analysis_time": datetime.utcnow()},
            relevance_score=0.75,
            is_suspicious=True
        )
        artifacts.append(shimcache)
        
        return artifacts
    
    async def _analyze_network_capture(
        self,
        evidence: ForensicEvidence
    ) -> List[ForensicArtifact]:
        """Analyze network capture for artifacts."""
        await asyncio.sleep(0.1)
        
        artifacts = []
        
        network = ForensicArtifact(
            evidence_id=evidence.evidence_id,
            artifact_type=ArtifactType.NETWORK_CONNECTIONS,
            name="Network Capture Analysis",
            description="Analysis of captured network traffic",
            extracted_data={
                "total_packets": 125000,
                "total_bytes": 52428800,
                "protocols": {"TCP": 85000, "UDP": 35000, "ICMP": 5000},
                "suspicious_flows": [
                    {"src": "192.168.1.100", "dst": "185.234.72.15", "port": 443, "bytes": 1024000, "packets": 500},
                    {"src": "192.168.1.100", "dst": "evil.com", "port": 53, "bytes": 50000, "packets": 200, "note": "DNS tunneling suspected"}
                ],
                "extracted_files": [
                    {"filename": "download.exe", "md5": "d41d8cd98f00b204e9800998ecf8427e", "size": 245760}
                ]
            },
            timestamps={"capture_start": evidence.acquisition_timestamp or datetime.utcnow()},
            relevance_score=0.85,
            is_suspicious=True
        )
        network.add_indicator("ip_address", "185.234.72.15", "C2 communication")
        network.add_indicator("hash_md5", "d41d8cd98f00b204e9800998ecf8427e", "Suspicious downloaded file")
        artifacts.append(network)
        
        return artifacts


class TimelineBuilder:
    """Builds forensic timelines from artifacts."""
    
    def __init__(self):
        self.events: List[TimelineEvent] = []
    
    def build_timeline(
        self,
        artifacts: List[ForensicArtifact],
        evidence: List[ForensicEvidence]
    ) -> List[TimelineEvent]:
        """Build a comprehensive timeline from artifacts and evidence."""
        events = []
        
        # Add evidence collection events
        for ev in evidence:
            if ev.acquisition_timestamp:
                events.append(TimelineEvent(
                    timestamp=ev.acquisition_timestamp,
                    event_type="evidence_collection",
                    source=ev.evidence_id,
                    description=f"Evidence collected: {ev.name}",
                    metadata={"evidence_type": ev.evidence_type.value}
                ))
        
        # Extract timeline events from artifacts
        for artifact in artifacts:
            artifact_events = self._extract_events_from_artifact(artifact)
            events.extend(artifact_events)
        
        # Sort by timestamp
        events.sort(key=lambda e: e.timestamp)
        
        # Mark significant events
        self._mark_significant_events(events)
        
        self.events = events
        return events
    
    def _extract_events_from_artifact(
        self,
        artifact: ForensicArtifact
    ) -> List[TimelineEvent]:
        """Extract timeline events from an artifact."""
        events = []
        
        if artifact.artifact_type == ArtifactType.PREFETCH:
            for execution in artifact.extracted_data.get("recent_executions", []):
                events.append(TimelineEvent(
                    timestamp=datetime.fromisoformat(execution.get("last_run", datetime.utcnow().isoformat())),
                    event_type="process_execution",
                    source=artifact.artifact_id,
                    description=f"Program executed: {execution.get('name', 'Unknown')}",
                    entities={"executable": execution.get("name")},
                    metadata={"run_count": execution.get("run_count", 0)},
                    is_significant="MIMIKATZ" in execution.get("name", "").upper()
                ))
        
        elif artifact.artifact_type == ArtifactType.EVENT_LOGS:
            for event in artifact.extracted_data.get("suspicious_events", []):
                events.append(TimelineEvent(
                    timestamp=datetime.utcnow(),  # Would normally parse from event
                    event_type=f"security_event_{event.get('event_id', 'unknown')}",
                    source=artifact.artifact_id,
                    description=f"Security event {event.get('event_id', 'unknown')}",
                    entities={
                        "user": event.get("target_user"),
                        "source_ip": event.get("source_ip")
                    },
                    metadata=event,
                    is_significant=event.get("event_id") in [4648, 4672]
                ))
        
        elif artifact.artifact_type == ArtifactType.REGISTRY:
            for entry in artifact.extracted_data.get("entries", []):
                if entry.get("suspicious"):
                    events.append(TimelineEvent(
                        timestamp=artifact.timestamps.get("last_modified", datetime.utcnow()),
                        event_type="registry_persistence",
                        source=artifact.artifact_id,
                        description=f"Suspicious registry entry: {entry.get('name')}",
                        entities={"registry_value": entry.get("value")},
                        metadata=entry,
                        is_significant=True
                    ))
        
        elif artifact.artifact_type == ArtifactType.NETWORK_CONNECTIONS:
            for conn in artifact.extracted_data.get("suspicious_connections", []):
                events.append(TimelineEvent(
                    timestamp=artifact.timestamps.get("capture_time", datetime.utcnow()),
                    event_type="network_connection",
                    source=artifact.artifact_id,
                    description=f"Suspicious connection: {conn.get('local')} -> {conn.get('remote')}",
                    entities={
                        "local_addr": conn.get("local"),
                        "remote_addr": conn.get("remote"),
                        "pid": conn.get("pid")
                    },
                    metadata=conn,
                    is_significant=True
                ))
        
        elif artifact.artifact_type == ArtifactType.INJECTED_CODE:
            for injection in artifact.extracted_data.get("injected_processes", []):
                events.append(TimelineEvent(
                    timestamp=artifact.timestamps.get("detection_time", datetime.utcnow()),
                    event_type="code_injection",
                    source=artifact.artifact_id,
                    description=f"Code injection detected: {injection.get('injection_type')} in {injection.get('name')}",
                    entities={
                        "process": injection.get("name"),
                        "pid": injection.get("pid")
                    },
                    metadata=injection,
                    is_significant=True
                ))
        
        return events
    
    def _mark_significant_events(self, events: List[TimelineEvent]):
        """Mark events that are particularly significant."""
        # Look for patterns that indicate significance
        for i, event in enumerate(events):
            # Already marked
            if event.is_significant:
                continue
            
            # Process execution followed quickly by network activity
            if event.event_type == "process_execution":
                for j in range(i + 1, min(i + 5, len(events))):
                    if events[j].event_type == "network_connection":
                        time_diff = (events[j].timestamp - event.timestamp).total_seconds()
                        if time_diff < 60:
                            event.is_significant = True
                            events[j].is_significant = True
                            break
    
    def get_significant_events(self) -> List[TimelineEvent]:
        """Get only significant events."""
        return [e for e in self.events if e.is_significant]
    
    def get_events_by_type(self, event_type: str) -> List[TimelineEvent]:
        """Get events of a specific type."""
        return [e for e in self.events if e.event_type == event_type]
    
    def get_events_in_range(
        self,
        start: datetime,
        end: datetime
    ) -> List[TimelineEvent]:
        """Get events within a time range."""
        return [e for e in self.events if start <= e.timestamp <= end]


class ForensicReportGenerator:
    """Generates forensic investigation reports."""
    
    def generate_report(self, case: ForensicCase) -> Dict[str, Any]:
        """Generate a comprehensive forensic report."""
        report = {
            "report_id": str(uuid4()),
            "generated_at": datetime.utcnow().isoformat(),
            "case_information": {
                "case_id": case.case_id,
                "case_number": case.case_number,
                "title": case.title,
                "description": case.description,
                "status": case.status.value,
                "classification": case.classification,
                "lead_investigator": case.lead_investigator,
                "team_members": case.team_members,
                "created_at": case.created_at.isoformat(),
                "started_at": case.started_at.isoformat() if case.started_at else None,
                "closed_at": case.closed_at.isoformat() if case.closed_at else None
            },
            "executive_summary": self._generate_executive_summary(case),
            "scope": case.scope,
            "evidence_summary": self._summarize_evidence(case),
            "artifact_analysis": self._summarize_artifacts(case),
            "timeline_summary": self._summarize_timeline(case),
            "findings": case.findings,
            "indicators_of_compromise": self._extract_all_iocs(case),
            "conclusions": self._generate_conclusions(case),
            "recommendations": self._generate_recommendations(case),
            "appendices": {
                "chain_of_custody": self._generate_custody_appendix(case),
                "technical_details": self._generate_technical_appendix(case)
            }
        }
        
        return report
    
    def _generate_executive_summary(self, case: ForensicCase) -> str:
        """Generate executive summary."""
        finding_count = len(case.findings)
        evidence_count = len(case.evidence)
        artifact_count = len(case.artifacts)
        
        critical_findings = len([f for f in case.findings if f.get("severity") == "critical"])
        high_findings = len([f for f in case.findings if f.get("severity") == "high"])
        
        summary = f"This forensic investigation ({case.case_number}) analyzed {evidence_count} pieces of digital evidence "
        summary += f"and extracted {artifact_count} forensic artifacts. "
        summary += f"The investigation identified {finding_count} findings"
        
        if critical_findings or high_findings:
            summary += f", including {critical_findings} critical and {high_findings} high severity issues"
        
        summary += "."
        
        if case.legal_hold:
            summary += " This case is under legal hold."
        
        return summary
    
    def _summarize_evidence(self, case: ForensicCase) -> Dict[str, Any]:
        """Summarize evidence collected."""
        evidence_by_type = defaultdict(list)
        for ev in case.evidence:
            evidence_by_type[ev.evidence_type.value].append({
                "evidence_id": ev.evidence_id,
                "name": ev.name,
                "source": ev.source_system,
                "status": ev.status.value,
                "hash": ev.sha256_hash[:16] + "...",
                "size_bytes": ev.file_size_bytes
            })
        
        return {
            "total_evidence_items": len(case.evidence),
            "total_size_bytes": sum(e.file_size_bytes for e in case.evidence),
            "by_type": dict(evidence_by_type),
            "acquisition_methods": list(set(e.acquisition_method.value for e in case.evidence))
        }
    
    def _summarize_artifacts(self, case: ForensicCase) -> Dict[str, Any]:
        """Summarize artifacts analyzed."""
        artifacts_by_type = defaultdict(list)
        suspicious_artifacts = []
        
        for artifact in case.artifacts:
            artifacts_by_type[artifact.artifact_type.value].append({
                "artifact_id": artifact.artifact_id,
                "name": artifact.name,
                "relevance_score": artifact.relevance_score,
                "is_suspicious": artifact.is_suspicious
            })
            
            if artifact.is_suspicious:
                suspicious_artifacts.append({
                    "name": artifact.name,
                    "type": artifact.artifact_type.value,
                    "description": artifact.description,
                    "indicators": artifact.indicators
                })
        
        return {
            "total_artifacts": len(case.artifacts),
            "suspicious_artifacts": len(suspicious_artifacts),
            "by_type": dict(artifacts_by_type),
            "suspicious_details": suspicious_artifacts
        }
    
    def _summarize_timeline(self, case: ForensicCase) -> Dict[str, Any]:
        """Summarize the forensic timeline."""
        if not case.timeline:
            return {"total_events": 0, "significant_events": 0}
        
        significant_events = [e for e in case.timeline if e.is_significant]
        
        events_by_type = defaultdict(int)
        for event in case.timeline:
            events_by_type[event.event_type] += 1
        
        return {
            "total_events": len(case.timeline),
            "significant_events": len(significant_events),
            "time_range": {
                "start": case.timeline[0].timestamp.isoformat(),
                "end": case.timeline[-1].timestamp.isoformat()
            } if case.timeline else None,
            "events_by_type": dict(events_by_type),
            "key_events": [e.to_dict() for e in significant_events[:10]]
        }
    
    def _extract_all_iocs(self, case: ForensicCase) -> List[Dict[str, Any]]:
        """Extract all IOCs from artifacts."""
        all_iocs = []
        seen = set()
        
        for artifact in case.artifacts:
            for indicator in artifact.indicators:
                key = (indicator["type"], indicator["value"])
                if key not in seen:
                    seen.add(key)
                    all_iocs.append({
                        **indicator,
                        "source_artifact": artifact.name
                    })
        
        return all_iocs
    
    def _generate_conclusions(self, case: ForensicCase) -> List[str]:
        """Generate investigation conclusions."""
        conclusions = []
        
        if case.findings:
            critical_findings = [f for f in case.findings if f.get("severity") == "critical"]
            if critical_findings:
                conclusions.append(
                    f"The investigation identified {len(critical_findings)} critical security issues that require immediate attention."
                )
        
        suspicious_artifacts = [a for a in case.artifacts if a.is_suspicious]
        if suspicious_artifacts:
            conclusions.append(
                f"Analysis revealed {len(suspicious_artifacts)} suspicious artifacts indicating potential compromise."
            )
        
        # Check for specific threat patterns
        artifact_types = [a.artifact_type for a in case.artifacts if a.is_suspicious]
        
        if ArtifactType.INJECTED_CODE in artifact_types:
            conclusions.append("Evidence of code injection techniques was detected, indicating sophisticated attacker capabilities.")
        
        if ArtifactType.NETWORK_CONNECTIONS in artifact_types:
            conclusions.append("Suspicious network connections were identified, suggesting possible command and control activity.")
        
        if not conclusions:
            conclusions.append("The investigation did not identify significant security concerns.")
        
        return conclusions
    
    def _generate_recommendations(self, case: ForensicCase) -> List[str]:
        """Generate recommendations based on findings."""
        recommendations = []
        
        for finding in case.findings:
            recommendations.extend(finding.get("recommendations", []))
        
        # Add general recommendations based on artifact types
        artifact_types = set(a.artifact_type for a in case.artifacts if a.is_suspicious)
        
        if ArtifactType.REGISTRY in artifact_types:
            recommendations.append("Review and remove any suspicious registry persistence mechanisms.")
        
        if ArtifactType.NETWORK_CONNECTIONS in artifact_types:
            recommendations.append("Block identified malicious IP addresses at the network perimeter.")
        
        if ArtifactType.INJECTED_CODE in artifact_types:
            recommendations.append("Conduct memory forensics on additional systems to identify scope of compromise.")
        
        if ArtifactType.PROCESS_LIST in artifact_types:
            recommendations.append("Review endpoint detection capabilities for process monitoring.")
        
        # Deduplicate
        return list(set(recommendations))
    
    def _generate_custody_appendix(self, case: ForensicCase) -> List[Dict[str, Any]]:
        """Generate chain of custody appendix."""
        custody_records = []
        for evidence in case.evidence:
            custody_records.append({
                "evidence_id": evidence.evidence_id,
                "evidence_name": evidence.name,
                "hash": evidence.sha256_hash,
                "chain_of_custody": evidence.get_custody_history()
            })
        return custody_records
    
    def _generate_technical_appendix(self, case: ForensicCase) -> Dict[str, Any]:
        """Generate technical appendix."""
        return {
            "tools_used": [
                "Memory Analysis Framework",
                "Disk Forensics Suite",
                "Network Packet Analyzer",
                "Registry Analysis Tools",
                "Timeline Generation Tools"
            ],
            "analysis_methodology": [
                "Evidence collection and preservation",
                "Hash verification and chain of custody",
                "Artifact extraction and analysis",
                "Timeline reconstruction",
                "IOC extraction and correlation"
            ],
            "evidence_hashes": [
                {
                    "evidence_id": e.evidence_id,
                    "md5": e.md5_hash,
                    "sha1": e.sha1_hash,
                    "sha256": e.sha256_hash
                }
                for e in case.evidence
            ]
        }


class ForensicsAgent:
    """
    Forensics Agent - Digital Forensics and Evidence Analysis.
    
    This agent handles forensic investigations including:
    - Evidence collection and preservation
    - Chain of custody management
    - Artifact extraction and analysis
    - Timeline reconstruction
    - Forensic reporting
    """
    
    def __init__(
        self,
        memory_manager=None,
        slm_engine=None
    ):
        self.memory_manager = memory_manager
        self.slm_engine = slm_engine
        
        # Core components
        self.evidence_collector = EvidenceCollector()
        self.artifact_analyzer = ArtifactAnalyzer()
        self.timeline_builder = TimelineBuilder()
        self.report_generator = ForensicReportGenerator()
        
        # Case management
        self.active_cases: Dict[str, ForensicCase] = {}
        self.closed_cases: List[ForensicCase] = []
        
        # Case number counter
        self._case_counter = 1000
        
        # Metrics
        self.metrics = {
            "total_cases": 0,
            "active_cases": 0,
            "closed_cases": 0,
            "total_evidence_collected": 0,
            "total_artifacts_analyzed": 0,
            "total_findings": 0,
            "avg_case_duration_hours": 0
        }
        
        logger.info("ForensicsAgent initialized")
    
    async def create_case(
        self,
        title: str,
        description: str,
        priority: int = 3,
        classification: str = "internal",
        incident_id: Optional[str] = None,
        lead_investigator: str = "system"
    ) -> ForensicCase:
        """Create a new forensic case."""
        self._case_counter += 1
        case_number = f"FOR-{datetime.utcnow().year}-{self._case_counter:04d}"
        
        case = ForensicCase(
            case_number=case_number,
            title=title,
            description=description,
            priority=priority,
            classification=classification,
            incident_id=incident_id,
            lead_investigator=lead_investigator
        )
        
        self.active_cases[case.case_id] = case
        self.metrics["total_cases"] += 1
        self.metrics["active_cases"] = len(self.active_cases)
        
        logger.info(f"Created forensic case: {case_number}")
        return case
    
    async def start_investigation(self, case_id: str) -> Dict[str, Any]:
        """Start a forensic investigation."""
        case = self.active_cases.get(case_id)
        if not case:
            return {"error": "Case not found"}
        
        case.start_investigation()
        case.add_note("Investigation started", case.lead_investigator)
        
        return {
            "case_id": case_id,
            "case_number": case.case_number,
            "status": case.status.value,
            "started_at": case.started_at.isoformat()
        }
    
    async def collect_evidence(
        self,
        case_id: str,
        source: str,
        evidence_type: EvidenceType,
        acquisition_method: AcquisitionMethod,
        collector: str
    ) -> Dict[str, Any]:
        """Collect evidence for a case."""
        case = self.active_cases.get(case_id)
        if not case:
            return {"error": "Case not found"}
        
        evidence = await self.evidence_collector.collect_evidence(
            source=source,
            evidence_type=evidence_type,
            method=acquisition_method,
            collector=collector
        )
        
        case.add_evidence(evidence)
        self.metrics["total_evidence_collected"] += 1
        
        case.add_note(f"Evidence collected: {evidence.name}", collector)
        
        return {
            "evidence_id": evidence.evidence_id,
            "name": evidence.name,
            "type": evidence.evidence_type.value,
            "status": evidence.status.value,
            "hash": evidence.sha256_hash
        }
    
    async def collect_from_endpoint(
        self,
        case_id: str,
        hostname: str,
        collector: str,
        include_memory: bool = True,
        include_disk: bool = False,
        include_logs: bool = True
    ) -> Dict[str, Any]:
        """Collect evidence from an endpoint."""
        case = self.active_cases.get(case_id)
        if not case:
            return {"error": "Case not found"}
        
        collected = []
        
        if include_memory:
            memory_evidence = await self.evidence_collector.collect_memory_dump(
                hostname, collector
            )
            case.add_evidence(memory_evidence)
            collected.append({
                "type": "memory_dump",
                "evidence_id": memory_evidence.evidence_id
            })
        
        if include_disk:
            disk_evidence = await self.evidence_collector.collect_disk_image(
                hostname, "C:", collector
            )
            case.add_evidence(disk_evidence)
            collected.append({
                "type": "disk_image",
                "evidence_id": disk_evidence.evidence_id
            })
        
        if include_logs:
            for log_type in ["Security", "System", "Application"]:
                log_evidence = await self.evidence_collector.collect_logs(
                    hostname, log_type, collector
                )
                case.add_evidence(log_evidence)
                collected.append({
                    "type": f"log_{log_type.lower()}",
                    "evidence_id": log_evidence.evidence_id
                })
        
        self.metrics["total_evidence_collected"] += len(collected)
        
        return {
            "case_id": case_id,
            "hostname": hostname,
            "evidence_collected": collected
        }
    
    async def analyze_evidence(
        self,
        case_id: str,
        evidence_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """Analyze evidence and extract artifacts."""
        case = self.active_cases.get(case_id)
        if not case:
            return {"error": "Case not found"}
        
        # Get evidence to analyze
        if evidence_id:
            evidence_list = [e for e in case.evidence if e.evidence_id == evidence_id]
        else:
            evidence_list = [e for e in case.evidence if e.status == EvidenceStatus.COLLECTED]
        
        if not evidence_list:
            return {"error": "No evidence to analyze"}
        
        # Update case status
        case.status = ForensicCaseStatus.ANALYSIS
        
        all_artifacts = []
        for evidence in evidence_list:
            artifacts = await self.artifact_analyzer.analyze_evidence(evidence)
            for artifact in artifacts:
                artifact.evidence_id = evidence.evidence_id
                case.add_artifact(artifact)
                all_artifacts.append(artifact)
        
        self.metrics["total_artifacts_analyzed"] += len(all_artifacts)
        
        # Build timeline
        timeline_events = self.timeline_builder.build_timeline(
            case.artifacts,
            case.evidence
        )
        for event in timeline_events:
            case.add_timeline_event(event)
        
        # Generate findings from suspicious artifacts
        for artifact in all_artifacts:
            if artifact.is_suspicious:
                case.add_finding(
                    title=f"Suspicious {artifact.artifact_type.value} detected",
                    description=artifact.description,
                    severity="high" if artifact.relevance_score > 0.8 else "medium",
                    evidence_refs=[artifact.evidence_id],
                    recommendations=["Review and investigate the identified artifact"]
                )
        
        self.metrics["total_findings"] += len([a for a in all_artifacts if a.is_suspicious])
        
        return {
            "case_id": case_id,
            "evidence_analyzed": len(evidence_list),
            "artifacts_extracted": len(all_artifacts),
            "suspicious_artifacts": len([a for a in all_artifacts if a.is_suspicious]),
            "timeline_events": len(timeline_events),
            "findings_generated": len(case.findings)
        }
    
    async def analyze_memory(
        self,
        case_id: str,
        evidence_id: str
    ) -> Dict[str, Any]:
        """Perform detailed memory analysis."""
        case = self.active_cases.get(case_id)
        if not case:
            return {"error": "Case not found"}
        
        evidence = next((e for e in case.evidence if e.evidence_id == evidence_id), None)
        if not evidence:
            return {"error": "Evidence not found"}
        
        if evidence.evidence_type != EvidenceType.MEMORY_DUMP:
            return {"error": "Evidence is not a memory dump"}
        
        artifacts = await self.artifact_analyzer._analyze_memory_dump(evidence)
        
        for artifact in artifacts:
            artifact.evidence_id = evidence_id
            case.add_artifact(artifact)
        
        return {
            "evidence_id": evidence_id,
            "artifacts": [
                {
                    "type": a.artifact_type.value,
                    "name": a.name,
                    "suspicious": a.is_suspicious,
                    "indicators": len(a.indicators)
                }
                for a in artifacts
            ]
        }
    
    def get_timeline(
        self,
        case_id: str,
        significant_only: bool = False,
        event_type: Optional[str] = None
    ) -> Dict[str, Any]:
        """Get the forensic timeline for a case."""
        case = self.active_cases.get(case_id)
        if not case:
            case = next((c for c in self.closed_cases if c.case_id == case_id), None)
        
        if not case:
            return {"error": "Case not found"}
        
        events = case.timeline
        
        if significant_only:
            events = [e for e in events if e.is_significant]
        
        if event_type:
            events = [e for e in events if e.event_type == event_type]
        
        return {
            "case_id": case_id,
            "total_events": len(case.timeline),
            "filtered_events": len(events),
            "events": [e.to_dict() for e in events]
        }
    
    def get_chain_of_custody(
        self,
        case_id: str,
        evidence_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """Get chain of custody records."""
        case = self.active_cases.get(case_id)
        if not case:
            case = next((c for c in self.closed_cases if c.case_id == case_id), None)
        
        if not case:
            return {"error": "Case not found"}
        
        if evidence_id:
            evidence = next((e for e in case.evidence if e.evidence_id == evidence_id), None)
            if not evidence:
                return {"error": "Evidence not found"}
            return {
                "evidence_id": evidence_id,
                "evidence_name": evidence.name,
                "hash": evidence.sha256_hash,
                "custody_history": evidence.get_custody_history()
            }
        
        # Return all custody records
        custody_records = []
        for evidence in case.evidence:
            custody_records.append({
                "evidence_id": evidence.evidence_id,
                "evidence_name": evidence.name,
                "hash": evidence.sha256_hash,
                "custody_entries": len(evidence.chain_of_custody)
            })
        
        return {
            "case_id": case_id,
            "evidence_count": len(case.evidence),
            "custody_records": custody_records
        }
    
    def verify_evidence_integrity(
        self,
        case_id: str,
        evidence_id: str
    ) -> Dict[str, Any]:
        """Verify the integrity of evidence."""
        case = self.active_cases.get(case_id)
        if not case:
            return {"error": "Case not found"}
        
        evidence = next((e for e in case.evidence if e.evidence_id == evidence_id), None)
        if not evidence:
            return {"error": "Evidence not found"}
        
        # In a real implementation, this would recalculate the hash
        # For simulation, we'll verify against stored hash
        current_hash = evidence.sha256_hash  # Would actually recalculate
        is_valid = evidence.verify_integrity(current_hash)
        
        return {
            "evidence_id": evidence_id,
            "evidence_name": evidence.name,
            "integrity_valid": is_valid,
            "stored_hash": evidence.sha256_hash,
            "current_hash": current_hash,
            "verification_time": datetime.utcnow().isoformat()
        }
    
    async def generate_report(self, case_id: str) -> Dict[str, Any]:
        """Generate a forensic report for a case."""
        case = self.active_cases.get(case_id)
        if not case:
            case = next((c for c in self.closed_cases if c.case_id == case_id), None)
        
        if not case:
            return {"error": "Case not found"}
        
        # Update case status
        if case.status != ForensicCaseStatus.CLOSED:
            case.status = ForensicCaseStatus.REPORTING
        
        report = self.report_generator.generate_report(case)
        
        case.add_note("Forensic report generated", "system")
        
        return report
    
    async def close_case(
        self,
        case_id: str,
        closure_notes: str = ""
    ) -> Dict[str, Any]:
        """Close a forensic case."""
        case = self.active_cases.get(case_id)
        if not case:
            return {"error": "Case not found"}
        
        case.close_case(closure_notes)
        
        # Move to closed cases
        del self.active_cases[case_id]
        self.closed_cases.append(case)
        
        # Update metrics
        self.metrics["active_cases"] = len(self.active_cases)
        self.metrics["closed_cases"] += 1
        
        # Calculate average duration
        if case.started_at and case.closed_at:
            duration_hours = (case.closed_at - case.started_at).total_seconds() / 3600
            total_duration = self.metrics["avg_case_duration_hours"] * (self.metrics["closed_cases"] - 1)
            total_duration += duration_hours
            self.metrics["avg_case_duration_hours"] = total_duration / self.metrics["closed_cases"]
        
        logger.info(f"Closed forensic case: {case.case_number}")
        
        return {
            "case_id": case_id,
            "case_number": case.case_number,
            "status": case.status.value,
            "closed_at": case.closed_at.isoformat(),
            "findings_count": len(case.findings),
            "evidence_count": len(case.evidence),
            "artifacts_count": len(case.artifacts)
        }
    
    def set_legal_hold(
        self,
        case_id: str,
        hold_details: str
    ) -> Dict[str, Any]:
        """Set legal hold on a case."""
        case = self.active_cases.get(case_id)
        if not case:
            return {"error": "Case not found"}
        
        case.legal_hold = True
        case.legal_hold_details = hold_details
        case.add_note(f"Legal hold applied: {hold_details}", "system")
        
        return {
            "case_id": case_id,
            "legal_hold": True,
            "details": hold_details
        }
    
    def get_case_status(self, case_id: str) -> Dict[str, Any]:
        """Get the status of a forensic case."""
        case = self.active_cases.get(case_id)
        if not case:
            case = next((c for c in self.closed_cases if c.case_id == case_id), None)
        
        if not case:
            return {"error": "Case not found"}
        
        return {
            "case_id": case.case_id,
            "case_number": case.case_number,
            "title": case.title,
            "status": case.status.value,
            "priority": case.priority,
            "classification": case.classification,
            "lead_investigator": case.lead_investigator,
            "evidence_count": len(case.evidence),
            "artifacts_count": len(case.artifacts),
            "findings_count": len(case.findings),
            "timeline_events": len(case.timeline),
            "legal_hold": case.legal_hold,
            "created_at": case.created_at.isoformat(),
            "started_at": case.started_at.isoformat() if case.started_at else None,
            "closed_at": case.closed_at.isoformat() if case.closed_at else None
        }
    
    def get_metrics(self) -> Dict[str, Any]:
        """Get forensics agent metrics."""
        return {
            **self.metrics,
            **self.evidence_collector.collection_stats,
            **self.artifact_analyzer.analysis_stats
        }


# Export classes
__all__ = [
    "ForensicsAgent",
    "ForensicCase",
    "ForensicEvidence",
    "ForensicArtifact",
    "TimelineEvent",
    "ChainOfCustodyEntry",
    "ForensicCaseStatus",
    "EvidenceStatus",
    "EvidenceType",
    "ArtifactType",
    "AcquisitionMethod",
    "EvidenceCollector",
    "ArtifactAnalyzer",
    "TimelineBuilder",
    "ForensicReportGenerator"
]
