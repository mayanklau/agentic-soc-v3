"""
Forensics API Routes - Digital Forensics and Evidence Management
"""
from fastapi import APIRouter, HTTPException, Depends, Query, BackgroundTasks, UploadFile, File
from pydantic import BaseModel, Field
from typing import Optional, List, Dict, Any
from datetime import datetime
from enum import Enum
import uuid
import hashlib

router = APIRouter(prefix="/forensics", tags=["Forensics"])


# ============================================================================
# Enums
# ============================================================================

class EvidenceType(str, Enum):
    MEMORY_DUMP = "memory_dump"
    DISK_IMAGE = "disk_image"
    NETWORK_CAPTURE = "network_capture"
    LOG_FILE = "log_file"
    REGISTRY_HIVE = "registry_hive"
    FILE_ARTIFACT = "file_artifact"
    BROWSER_ARTIFACT = "browser_artifact"
    EMAIL_ARTIFACT = "email_artifact"
    PROCESS_DUMP = "process_dump"
    MALWARE_SAMPLE = "malware_sample"
    SCREENSHOT = "screenshot"
    TIMELINE = "timeline"
    OTHER = "other"


class EvidenceStatus(str, Enum):
    PENDING = "pending"
    COLLECTED = "collected"
    PROCESSING = "processing"
    ANALYZED = "analyzed"
    ARCHIVED = "archived"
    DELETED = "deleted"


class CaseStatus(str, Enum):
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    PENDING_REVIEW = "pending_review"
    CLOSED = "closed"
    ARCHIVED = "archived"


class CasePriority(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class ArtifactCategory(str, Enum):
    EXECUTION = "execution"
    PERSISTENCE = "persistence"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    CREDENTIAL_ACCESS = "credential_access"
    LATERAL_MOVEMENT = "lateral_movement"
    COLLECTION = "collection"
    EXFILTRATION = "exfiltration"
    COMMAND_CONTROL = "command_control"
    IMPACT = "impact"
    OTHER = "other"


# ============================================================================
# Request/Response Models
# ============================================================================

class CaseCreate(BaseModel):
    title: str = Field(..., min_length=5, max_length=200)
    description: str
    incident_id: Optional[str] = None
    priority: CasePriority = CasePriority.MEDIUM
    assigned_to: Optional[str] = None
    affected_systems: List[str] = Field(default_factory=list)
    classification: str = Field(default="internal", pattern="^(public|internal|confidential|restricted)$")
    tags: List[str] = Field(default_factory=list)


class CaseResponse(BaseModel):
    case_id: str
    title: str
    description: str
    incident_id: Optional[str]
    status: CaseStatus
    priority: CasePriority
    assigned_to: Optional[str]
    affected_systems: List[str]
    classification: str
    created_at: datetime
    updated_at: datetime
    created_by: str
    evidence_count: int
    artifacts_count: int
    timeline_entries: int
    tags: List[str]


class EvidenceCreate(BaseModel):
    case_id: str
    name: str = Field(..., min_length=3)
    description: str
    evidence_type: EvidenceType
    source_system: str
    source_path: Optional[str] = None
    collected_by: str
    collection_method: str
    original_hash_md5: Optional[str] = None
    original_hash_sha256: Optional[str] = None
    size_bytes: Optional[int] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)
    tags: List[str] = Field(default_factory=list)


class EvidenceResponse(BaseModel):
    evidence_id: str
    case_id: str
    name: str
    description: str
    evidence_type: EvidenceType
    status: EvidenceStatus
    source_system: str
    source_path: Optional[str]
    storage_path: Optional[str]
    collected_by: str
    collection_method: str
    collected_at: datetime
    original_hash_md5: Optional[str]
    original_hash_sha256: Optional[str]
    verified_hash: Optional[str]
    integrity_verified: bool
    size_bytes: Optional[int]
    metadata: Dict[str, Any]
    chain_of_custody: List[Dict[str, Any]]
    tags: List[str]


class ArtifactCreate(BaseModel):
    case_id: str
    evidence_id: Optional[str] = None
    name: str = Field(..., min_length=3)
    description: str
    category: ArtifactCategory
    artifact_type: str
    source_path: Optional[str] = None
    content: Optional[str] = None
    extracted_data: Dict[str, Any] = Field(default_factory=dict)
    mitre_techniques: List[str] = Field(default_factory=list)
    iocs: List[Dict[str, Any]] = Field(default_factory=list)
    significance: str = Field(default="medium", pattern="^(critical|high|medium|low)$")
    tags: List[str] = Field(default_factory=list)


class ArtifactResponse(BaseModel):
    artifact_id: str
    case_id: str
    evidence_id: Optional[str]
    name: str
    description: str
    category: ArtifactCategory
    artifact_type: str
    source_path: Optional[str]
    content: Optional[str]
    extracted_data: Dict[str, Any]
    mitre_techniques: List[str]
    iocs: List[Dict[str, Any]]
    significance: str
    created_at: datetime
    analyzed_by: Optional[str]
    analysis_notes: Optional[str]
    tags: List[str]


class TimelineEntryCreate(BaseModel):
    case_id: str
    timestamp: datetime
    event_type: str
    description: str
    source: str
    source_evidence_id: Optional[str] = None
    artifact_ids: List[str] = Field(default_factory=list)
    affected_systems: List[str] = Field(default_factory=list)
    actors: List[str] = Field(default_factory=list)
    mitre_techniques: List[str] = Field(default_factory=list)
    metadata: Dict[str, Any] = Field(default_factory=dict)


class TimelineEntryResponse(BaseModel):
    entry_id: str
    case_id: str
    timestamp: datetime
    event_type: str
    description: str
    source: str
    source_evidence_id: Optional[str]
    artifact_ids: List[str]
    affected_systems: List[str]
    actors: List[str]
    mitre_techniques: List[str]
    metadata: Dict[str, Any]
    created_at: datetime


class ChainOfCustodyEntry(BaseModel):
    action: str = Field(..., pattern="^(created|transferred|accessed|modified|exported|deleted)$")
    performed_by: str
    reason: str
    location: Optional[str] = None
    notes: Optional[str] = None


class AnalysisRequest(BaseModel):
    evidence_id: str
    analysis_type: str = Field(..., pattern="^(malware|memory|disk|network|timeline|full)$")
    parameters: Dict[str, Any] = Field(default_factory=dict)
    priority: str = Field(default="medium", pattern="^(critical|high|medium|low)$")


class AnalysisResult(BaseModel):
    analysis_id: str
    evidence_id: str
    analysis_type: str
    status: str
    started_at: datetime
    completed_at: Optional[datetime]
    findings: List[Dict[str, Any]]
    artifacts_extracted: int
    iocs_identified: int
    recommendations: List[str]


# ============================================================================
# In-Memory Storage
# ============================================================================

_cases: Dict[str, Dict[str, Any]] = {}
_evidence: Dict[str, Dict[str, Any]] = {}
_artifacts: Dict[str, Dict[str, Any]] = {}
_timeline: Dict[str, Dict[str, Any]] = {}
_analyses: Dict[str, Dict[str, Any]] = {}


# ============================================================================
# Case Endpoints
# ============================================================================

@router.post("/cases", response_model=CaseResponse, status_code=201)
async def create_case(request: CaseCreate):
    """Create a new forensics case."""
    case_id = f"case-{uuid.uuid4().hex[:8]}"
    now = datetime.utcnow()
    
    case = {
        "case_id": case_id,
        "title": request.title,
        "description": request.description,
        "incident_id": request.incident_id,
        "status": CaseStatus.OPEN,
        "priority": request.priority,
        "assigned_to": request.assigned_to,
        "affected_systems": request.affected_systems,
        "classification": request.classification,
        "created_at": now,
        "updated_at": now,
        "created_by": "api_user",
        "evidence_count": 0,
        "artifacts_count": 0,
        "timeline_entries": 0,
        "tags": request.tags
    }
    
    _cases[case_id] = case
    return CaseResponse(**case)


@router.get("/cases", response_model=List[CaseResponse])
async def list_cases(
    status: Optional[CaseStatus] = None,
    priority: Optional[CasePriority] = None,
    assigned_to: Optional[str] = None,
    incident_id: Optional[str] = None,
    search: Optional[str] = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0)
):
    """List forensics cases."""
    cases = list(_cases.values())
    
    if status:
        cases = [c for c in cases if c["status"] == status]
    if priority:
        cases = [c for c in cases if c["priority"] == priority]
    if assigned_to:
        cases = [c for c in cases if c["assigned_to"] == assigned_to]
    if incident_id:
        cases = [c for c in cases if c["incident_id"] == incident_id]
    if search:
        search_lower = search.lower()
        cases = [c for c in cases if search_lower in c["title"].lower() or search_lower in c["description"].lower()]
    
    cases.sort(key=lambda x: x["created_at"], reverse=True)
    
    return [CaseResponse(**c) for c in cases[offset:offset + limit]]


@router.get("/cases/{case_id}", response_model=CaseResponse)
async def get_case(case_id: str):
    """Get a specific case."""
    if case_id not in _cases:
        raise HTTPException(status_code=404, detail=f"Case {case_id} not found")
    return CaseResponse(**_cases[case_id])


@router.put("/cases/{case_id}/status", response_model=CaseResponse)
async def update_case_status(case_id: str, status: CaseStatus):
    """Update case status."""
    if case_id not in _cases:
        raise HTTPException(status_code=404, detail=f"Case {case_id} not found")
    
    case = _cases[case_id]
    case["status"] = status
    case["updated_at"] = datetime.utcnow()
    
    return CaseResponse(**case)


@router.put("/cases/{case_id}/assign", response_model=CaseResponse)
async def assign_case(case_id: str, assigned_to: str):
    """Assign case to an analyst."""
    if case_id not in _cases:
        raise HTTPException(status_code=404, detail=f"Case {case_id} not found")
    
    case = _cases[case_id]
    case["assigned_to"] = assigned_to
    case["updated_at"] = datetime.utcnow()
    
    if case["status"] == CaseStatus.OPEN:
        case["status"] = CaseStatus.IN_PROGRESS
    
    return CaseResponse(**case)


@router.get("/cases/{case_id}/report")
async def generate_case_report(case_id: str):
    """Generate a comprehensive case report."""
    if case_id not in _cases:
        raise HTTPException(status_code=404, detail=f"Case {case_id} not found")
    
    case = _cases[case_id]
    
    # Gather related data
    case_evidence = [e for e in _evidence.values() if e["case_id"] == case_id]
    case_artifacts = [a for a in _artifacts.values() if a["case_id"] == case_id]
    case_timeline = sorted(
        [t for t in _timeline.values() if t["case_id"] == case_id],
        key=lambda x: x["timestamp"]
    )
    
    # Aggregate IOCs
    all_iocs = []
    for artifact in case_artifacts:
        all_iocs.extend(artifact.get("iocs", []))
    
    # Aggregate MITRE techniques
    techniques = set()
    for artifact in case_artifacts:
        techniques.update(artifact.get("mitre_techniques", []))
    for entry in case_timeline:
        techniques.update(entry.get("mitre_techniques", []))
    
    return {
        "case": CaseResponse(**case),
        "summary": {
            "total_evidence": len(case_evidence),
            "total_artifacts": len(case_artifacts),
            "timeline_entries": len(case_timeline),
            "unique_iocs": len(set(str(ioc) for ioc in all_iocs)),
            "mitre_techniques": list(techniques),
            "affected_systems": case["affected_systems"]
        },
        "evidence_summary": [
            {"evidence_id": e["evidence_id"], "name": e["name"], "type": e["evidence_type"], "status": e["status"]}
            for e in case_evidence
        ],
        "key_findings": [
            {"artifact_id": a["artifact_id"], "name": a["name"], "significance": a["significance"], "category": a["category"]}
            for a in case_artifacts if a["significance"] in ["critical", "high"]
        ],
        "timeline_summary": {
            "start": case_timeline[0]["timestamp"].isoformat() if case_timeline else None,
            "end": case_timeline[-1]["timestamp"].isoformat() if case_timeline else None,
            "key_events": len([t for t in case_timeline if t.get("significance") == "high"])
        },
        "iocs": all_iocs[:50],  # Limit to 50 IOCs
        "recommendations": _generate_recommendations(case, case_artifacts)
    }


# ============================================================================
# Evidence Endpoints
# ============================================================================

@router.post("/evidence", response_model=EvidenceResponse, status_code=201)
async def create_evidence(request: EvidenceCreate):
    """Register new evidence."""
    if request.case_id not in _cases:
        raise HTTPException(status_code=404, detail=f"Case {request.case_id} not found")
    
    evidence_id = f"evd-{uuid.uuid4().hex[:8]}"
    now = datetime.utcnow()
    
    evidence = {
        "evidence_id": evidence_id,
        "case_id": request.case_id,
        "name": request.name,
        "description": request.description,
        "evidence_type": request.evidence_type,
        "status": EvidenceStatus.PENDING,
        "source_system": request.source_system,
        "source_path": request.source_path,
        "storage_path": f"/evidence/{request.case_id}/{evidence_id}",
        "collected_by": request.collected_by,
        "collection_method": request.collection_method,
        "collected_at": now,
        "original_hash_md5": request.original_hash_md5,
        "original_hash_sha256": request.original_hash_sha256,
        "verified_hash": None,
        "integrity_verified": False,
        "size_bytes": request.size_bytes,
        "metadata": request.metadata,
        "chain_of_custody": [
            {
                "action": "created",
                "performed_by": request.collected_by,
                "timestamp": now.isoformat(),
                "reason": "Initial evidence collection",
                "location": request.source_system,
                "hash_at_time": request.original_hash_sha256
            }
        ],
        "tags": request.tags
    }
    
    _evidence[evidence_id] = evidence
    _cases[request.case_id]["evidence_count"] += 1
    _cases[request.case_id]["updated_at"] = now
    
    return EvidenceResponse(**evidence)


@router.get("/evidence", response_model=List[EvidenceResponse])
async def list_evidence(
    case_id: Optional[str] = None,
    evidence_type: Optional[EvidenceType] = None,
    status: Optional[EvidenceStatus] = None,
    source_system: Optional[str] = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0)
):
    """List evidence items."""
    evidence_list = list(_evidence.values())
    
    if case_id:
        evidence_list = [e for e in evidence_list if e["case_id"] == case_id]
    if evidence_type:
        evidence_list = [e for e in evidence_list if e["evidence_type"] == evidence_type]
    if status:
        evidence_list = [e for e in evidence_list if e["status"] == status]
    if source_system:
        evidence_list = [e for e in evidence_list if source_system.lower() in e["source_system"].lower()]
    
    evidence_list.sort(key=lambda x: x["collected_at"], reverse=True)
    
    return [EvidenceResponse(**e) for e in evidence_list[offset:offset + limit]]


@router.get("/evidence/{evidence_id}", response_model=EvidenceResponse)
async def get_evidence(evidence_id: str):
    """Get specific evidence item."""
    if evidence_id not in _evidence:
        raise HTTPException(status_code=404, detail=f"Evidence {evidence_id} not found")
    return EvidenceResponse(**_evidence[evidence_id])


@router.post("/evidence/{evidence_id}/verify", response_model=EvidenceResponse)
async def verify_evidence_integrity(evidence_id: str):
    """Verify evidence integrity using hash comparison."""
    if evidence_id not in _evidence:
        raise HTTPException(status_code=404, detail=f"Evidence {evidence_id} not found")
    
    evidence = _evidence[evidence_id]
    now = datetime.utcnow()
    
    # Simulate hash verification (in production, would compute actual hash)
    evidence["verified_hash"] = evidence["original_hash_sha256"]
    evidence["integrity_verified"] = True
    evidence["status"] = EvidenceStatus.COLLECTED
    
    evidence["chain_of_custody"].append({
        "action": "accessed",
        "performed_by": "system",
        "timestamp": now.isoformat(),
        "reason": "Integrity verification",
        "hash_at_time": evidence["verified_hash"]
    })
    
    return EvidenceResponse(**evidence)


@router.post("/evidence/{evidence_id}/custody", response_model=EvidenceResponse)
async def add_custody_entry(evidence_id: str, entry: ChainOfCustodyEntry):
    """Add chain of custody entry."""
    if evidence_id not in _evidence:
        raise HTTPException(status_code=404, detail=f"Evidence {evidence_id} not found")
    
    evidence = _evidence[evidence_id]
    now = datetime.utcnow()
    
    custody_entry = {
        "action": entry.action,
        "performed_by": entry.performed_by,
        "timestamp": now.isoformat(),
        "reason": entry.reason,
        "location": entry.location,
        "notes": entry.notes,
        "hash_at_time": evidence.get("verified_hash") or evidence.get("original_hash_sha256")
    }
    
    evidence["chain_of_custody"].append(custody_entry)
    
    return EvidenceResponse(**evidence)


@router.post("/evidence/{evidence_id}/analyze", response_model=AnalysisResult)
async def analyze_evidence(evidence_id: str, request: AnalysisRequest, background_tasks: BackgroundTasks):
    """Start evidence analysis."""
    if evidence_id not in _evidence:
        raise HTTPException(status_code=404, detail=f"Evidence {evidence_id} not found")
    
    analysis_id = f"analysis-{uuid.uuid4().hex[:8]}"
    now = datetime.utcnow()
    
    analysis = {
        "analysis_id": analysis_id,
        "evidence_id": evidence_id,
        "analysis_type": request.analysis_type,
        "status": "running",
        "started_at": now,
        "completed_at": None,
        "findings": [],
        "artifacts_extracted": 0,
        "iocs_identified": 0,
        "recommendations": []
    }
    
    _analyses[analysis_id] = analysis
    _evidence[evidence_id]["status"] = EvidenceStatus.PROCESSING
    
    background_tasks.add_task(_run_analysis, analysis_id, evidence_id, request.analysis_type)
    
    return AnalysisResult(**analysis)


# ============================================================================
# Artifact Endpoints
# ============================================================================

@router.post("/artifacts", response_model=ArtifactResponse, status_code=201)
async def create_artifact(request: ArtifactCreate):
    """Create a new artifact."""
    if request.case_id not in _cases:
        raise HTTPException(status_code=404, detail=f"Case {request.case_id} not found")
    
    artifact_id = f"art-{uuid.uuid4().hex[:8]}"
    now = datetime.utcnow()
    
    artifact = {
        "artifact_id": artifact_id,
        "case_id": request.case_id,
        "evidence_id": request.evidence_id,
        "name": request.name,
        "description": request.description,
        "category": request.category,
        "artifact_type": request.artifact_type,
        "source_path": request.source_path,
        "content": request.content,
        "extracted_data": request.extracted_data,
        "mitre_techniques": request.mitre_techniques,
        "iocs": request.iocs,
        "significance": request.significance,
        "created_at": now,
        "analyzed_by": None,
        "analysis_notes": None,
        "tags": request.tags
    }
    
    _artifacts[artifact_id] = artifact
    _cases[request.case_id]["artifacts_count"] += 1
    _cases[request.case_id]["updated_at"] = now
    
    return ArtifactResponse(**artifact)


@router.get("/artifacts", response_model=List[ArtifactResponse])
async def list_artifacts(
    case_id: Optional[str] = None,
    evidence_id: Optional[str] = None,
    category: Optional[ArtifactCategory] = None,
    significance: Optional[str] = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0)
):
    """List artifacts."""
    artifacts = list(_artifacts.values())
    
    if case_id:
        artifacts = [a for a in artifacts if a["case_id"] == case_id]
    if evidence_id:
        artifacts = [a for a in artifacts if a["evidence_id"] == evidence_id]
    if category:
        artifacts = [a for a in artifacts if a["category"] == category]
    if significance:
        artifacts = [a for a in artifacts if a["significance"] == significance]
    
    artifacts.sort(key=lambda x: x["created_at"], reverse=True)
    
    return [ArtifactResponse(**a) for a in artifacts[offset:offset + limit]]


@router.get("/artifacts/{artifact_id}", response_model=ArtifactResponse)
async def get_artifact(artifact_id: str):
    """Get specific artifact."""
    if artifact_id not in _artifacts:
        raise HTTPException(status_code=404, detail=f"Artifact {artifact_id} not found")
    return ArtifactResponse(**_artifacts[artifact_id])


@router.put("/artifacts/{artifact_id}/analyze", response_model=ArtifactResponse)
async def add_artifact_analysis(artifact_id: str, analyzed_by: str, analysis_notes: str):
    """Add analysis notes to artifact."""
    if artifact_id not in _artifacts:
        raise HTTPException(status_code=404, detail=f"Artifact {artifact_id} not found")
    
    artifact = _artifacts[artifact_id]
    artifact["analyzed_by"] = analyzed_by
    artifact["analysis_notes"] = analysis_notes
    
    return ArtifactResponse(**artifact)


# ============================================================================
# Timeline Endpoints
# ============================================================================

@router.post("/timeline", response_model=TimelineEntryResponse, status_code=201)
async def create_timeline_entry(request: TimelineEntryCreate):
    """Create a timeline entry."""
    if request.case_id not in _cases:
        raise HTTPException(status_code=404, detail=f"Case {request.case_id} not found")
    
    entry_id = f"tl-{uuid.uuid4().hex[:8]}"
    now = datetime.utcnow()
    
    entry = {
        "entry_id": entry_id,
        "case_id": request.case_id,
        "timestamp": request.timestamp,
        "event_type": request.event_type,
        "description": request.description,
        "source": request.source,
        "source_evidence_id": request.source_evidence_id,
        "artifact_ids": request.artifact_ids,
        "affected_systems": request.affected_systems,
        "actors": request.actors,
        "mitre_techniques": request.mitre_techniques,
        "metadata": request.metadata,
        "created_at": now
    }
    
    _timeline[entry_id] = entry
    _cases[request.case_id]["timeline_entries"] += 1
    _cases[request.case_id]["updated_at"] = now
    
    return TimelineEntryResponse(**entry)


@router.get("/timeline", response_model=List[TimelineEntryResponse])
async def list_timeline(
    case_id: str,
    event_type: Optional[str] = None,
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    affected_system: Optional[str] = None,
    limit: int = Query(default=200, ge=1, le=1000),
    offset: int = Query(default=0, ge=0)
):
    """List timeline entries for a case."""
    entries = [t for t in _timeline.values() if t["case_id"] == case_id]
    
    if event_type:
        entries = [e for e in entries if e["event_type"] == event_type]
    if start_time:
        entries = [e for e in entries if e["timestamp"] >= start_time]
    if end_time:
        entries = [e for e in entries if e["timestamp"] <= end_time]
    if affected_system:
        entries = [e for e in entries if affected_system in e["affected_systems"]]
    
    # Sort by timestamp
    entries.sort(key=lambda x: x["timestamp"])
    
    return [TimelineEntryResponse(**e) for e in entries[offset:offset + limit]]


@router.get("/timeline/{entry_id}", response_model=TimelineEntryResponse)
async def get_timeline_entry(entry_id: str):
    """Get specific timeline entry."""
    if entry_id not in _timeline:
        raise HTTPException(status_code=404, detail=f"Timeline entry {entry_id} not found")
    return TimelineEntryResponse(**_timeline[entry_id])


@router.post("/timeline/auto-generate")
async def auto_generate_timeline(case_id: str, background_tasks: BackgroundTasks):
    """Auto-generate timeline from evidence and artifacts."""
    if case_id not in _cases:
        raise HTTPException(status_code=404, detail=f"Case {case_id} not found")
    
    # Get all artifacts for the case
    case_artifacts = [a for a in _artifacts.values() if a["case_id"] == case_id]
    
    generated_entries = []
    for artifact in case_artifacts:
        # Create timeline entry from artifact
        entry_id = f"tl-{uuid.uuid4().hex[:8]}"
        entry = {
            "entry_id": entry_id,
            "case_id": case_id,
            "timestamp": artifact["created_at"],
            "event_type": artifact["category"].value if hasattr(artifact["category"], "value") else artifact["category"],
            "description": f"Artifact detected: {artifact['name']}",
            "source": "auto-generated",
            "source_evidence_id": artifact.get("evidence_id"),
            "artifact_ids": [artifact["artifact_id"]],
            "affected_systems": [],
            "actors": [],
            "mitre_techniques": artifact.get("mitre_techniques", []),
            "metadata": {},
            "created_at": datetime.utcnow()
        }
        _timeline[entry_id] = entry
        generated_entries.append(entry_id)
    
    _cases[case_id]["timeline_entries"] += len(generated_entries)
    
    return {
        "case_id": case_id,
        "entries_generated": len(generated_entries),
        "entry_ids": generated_entries
    }


# ============================================================================
# IOC Endpoints
# ============================================================================

@router.get("/cases/{case_id}/iocs")
async def get_case_iocs(case_id: str):
    """Get all IOCs associated with a case."""
    if case_id not in _cases:
        raise HTTPException(status_code=404, detail=f"Case {case_id} not found")
    
    case_artifacts = [a for a in _artifacts.values() if a["case_id"] == case_id]
    
    iocs_by_type = {}
    for artifact in case_artifacts:
        for ioc in artifact.get("iocs", []):
            ioc_type = ioc.get("type", "unknown")
            if ioc_type not in iocs_by_type:
                iocs_by_type[ioc_type] = []
            iocs_by_type[ioc_type].append({
                **ioc,
                "source_artifact": artifact["artifact_id"]
            })
    
    return {
        "case_id": case_id,
        "total_iocs": sum(len(v) for v in iocs_by_type.values()),
        "iocs_by_type": iocs_by_type
    }


@router.post("/cases/{case_id}/iocs/export")
async def export_case_iocs(case_id: str, format: str = Query(default="stix", pattern="^(stix|csv|json|misp)$")):
    """Export case IOCs in various formats."""
    if case_id not in _cases:
        raise HTTPException(status_code=404, detail=f"Case {case_id} not found")
    
    case_artifacts = [a for a in _artifacts.values() if a["case_id"] == case_id]
    
    all_iocs = []
    for artifact in case_artifacts:
        all_iocs.extend(artifact.get("iocs", []))
    
    if format == "json":
        return {"iocs": all_iocs}
    elif format == "csv":
        # Return CSV-formatted data
        csv_lines = ["type,value,confidence,source"]
        for ioc in all_iocs:
            csv_lines.append(f"{ioc.get('type', '')},{ioc.get('value', '')},{ioc.get('confidence', '')},{ioc.get('source', '')}")
        return {"format": "csv", "data": "\n".join(csv_lines)}
    elif format == "stix":
        # Return STIX-formatted bundle (simplified)
        return {
            "type": "bundle",
            "id": f"bundle--{uuid.uuid4()}",
            "objects": [
                {
                    "type": "indicator",
                    "id": f"indicator--{uuid.uuid4()}",
                    "pattern": f"[{ioc.get('type', 'unknown')}:value = '{ioc.get('value', '')}']",
                    "valid_from": datetime.utcnow().isoformat()
                }
                for ioc in all_iocs
            ]
        }
    else:  # misp
        return {
            "Event": {
                "info": f"IOCs from case {case_id}",
                "Attribute": [
                    {"type": ioc.get("type", "unknown"), "value": ioc.get("value", "")}
                    for ioc in all_iocs
                ]
            }
        }


# ============================================================================
# Statistics Endpoints
# ============================================================================

@router.get("/stats")
async def get_forensics_stats():
    """Get forensics statistics."""
    cases = list(_cases.values())
    evidence_list = list(_evidence.values())
    artifacts = list(_artifacts.values())
    
    return {
        "cases": {
            "total": len(cases),
            "by_status": _count_by_field(cases, "status"),
            "by_priority": _count_by_field(cases, "priority"),
            "open": sum(1 for c in cases if c["status"] in [CaseStatus.OPEN, CaseStatus.IN_PROGRESS])
        },
        "evidence": {
            "total": len(evidence_list),
            "by_type": _count_by_field(evidence_list, "evidence_type"),
            "by_status": _count_by_field(evidence_list, "status"),
            "verified": sum(1 for e in evidence_list if e["integrity_verified"])
        },
        "artifacts": {
            "total": len(artifacts),
            "by_category": _count_by_field(artifacts, "category"),
            "by_significance": _count_by_field(artifacts, "significance"),
            "total_iocs": sum(len(a.get("iocs", [])) for a in artifacts)
        },
        "timeline": {
            "total_entries": len(_timeline)
        }
    }


# ============================================================================
# Helper Functions
# ============================================================================

def _count_by_field(items: List[Dict], field: str) -> Dict[str, int]:
    """Count items by a field value."""
    counts = {}
    for item in items:
        value = item.get(field)
        if hasattr(value, "value"):
            value = value.value
        counts[str(value)] = counts.get(str(value), 0) + 1
    return counts


def _generate_recommendations(case: Dict, artifacts: List[Dict]) -> List[str]:
    """Generate recommendations based on case and artifacts."""
    recommendations = []
    
    # Check for critical artifacts
    critical_artifacts = [a for a in artifacts if a["significance"] == "critical"]
    if critical_artifacts:
        recommendations.append("Critical artifacts identified - escalate to senior analyst")
    
    # Check for credential access
    cred_artifacts = [a for a in artifacts if a["category"] == ArtifactCategory.CREDENTIAL_ACCESS]
    if cred_artifacts:
        recommendations.append("Credential access detected - recommend password resets for affected accounts")
    
    # Check for persistence
    persistence_artifacts = [a for a in artifacts if a["category"] == ArtifactCategory.PERSISTENCE]
    if persistence_artifacts:
        recommendations.append("Persistence mechanisms found - complete remediation required")
    
    # Check for exfiltration
    exfil_artifacts = [a for a in artifacts if a["category"] == ArtifactCategory.EXFILTRATION]
    if exfil_artifacts:
        recommendations.append("Data exfiltration indicators - conduct data impact assessment")
    
    if not recommendations:
        recommendations.append("Continue monitoring affected systems")
    
    return recommendations


async def _run_analysis(analysis_id: str, evidence_id: str, analysis_type: str):
    """Run evidence analysis (simulated)."""
    import asyncio
    import random
    
    await asyncio.sleep(2)  # Simulate analysis time
    
    if analysis_id not in _analyses:
        return
    
    analysis = _analyses[analysis_id]
    evidence = _evidence.get(evidence_id)
    
    # Generate simulated findings
    findings = []
    num_findings = random.randint(1, 5)
    
    for i in range(num_findings):
        findings.append({
            "finding_id": f"find-{uuid.uuid4().hex[:8]}",
            "type": random.choice(["suspicious_file", "malware_indicator", "registry_modification", "network_connection"]),
            "description": f"Simulated finding {i + 1}",
            "severity": random.choice(["critical", "high", "medium", "low"]),
            "confidence": random.uniform(0.6, 1.0)
        })
    
    analysis["findings"] = findings
    analysis["artifacts_extracted"] = random.randint(0, 10)
    analysis["iocs_identified"] = random.randint(0, 20)
    analysis["recommendations"] = ["Review identified artifacts", "Cross-reference IOCs with threat intel"]
    analysis["status"] = "completed"
    analysis["completed_at"] = datetime.utcnow()
    
    if evidence:
        evidence["status"] = EvidenceStatus.ANALYZED
