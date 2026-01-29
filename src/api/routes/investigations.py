"""
Investigations API Router - Investigation lifecycle and evidence management.
"""

from datetime import datetime
from typing import Optional, List, Dict, Any
from uuid import uuid4
from enum import Enum

from fastapi import APIRouter, HTTPException, Query, Path, Body
from pydantic import BaseModel, Field

router = APIRouter(prefix="/investigations", tags=["investigations"])


# ============================================================================
# Pydantic Models
# ============================================================================

class InvestigationStatus(str, Enum):
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    PENDING_REVIEW = "pending_review"
    ESCALATED = "escalated"
    CLOSED_CONFIRMED = "closed_confirmed"
    CLOSED_FALSE_POSITIVE = "closed_false_positive"
    CLOSED_INCONCLUSIVE = "closed_inconclusive"


class InvestigationPriority(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class InvestigationType(str, Enum):
    ALERT = "alert"
    HUNT = "hunt"
    INCIDENT = "incident"
    COMPLIANCE = "compliance"
    PROACTIVE = "proactive"


class HypothesisStatus(str, Enum):
    PROPOSED = "proposed"
    TESTING = "testing"
    CONFIRMED = "confirmed"
    REFUTED = "refuted"
    INCONCLUSIVE = "inconclusive"


class InvestigationCreate(BaseModel):
    title: str = Field(..., min_length=5, max_length=500)
    description: str = Field(..., min_length=10)
    investigation_type: InvestigationType
    priority: InvestigationPriority
    source_alert_ids: Optional[List[str]] = None
    initial_hypothesis: Optional[str] = None
    scope: Optional[Dict[str, Any]] = None
    assigned_to: Optional[str] = None
    tags: Optional[List[str]] = None


class InvestigationUpdate(BaseModel):
    title: Optional[str] = Field(None, min_length=5, max_length=500)
    description: Optional[str] = None
    priority: Optional[InvestigationPriority] = None
    status: Optional[InvestigationStatus] = None
    assigned_to: Optional[str] = None
    tags: Optional[List[str]] = None
    summary: Optional[str] = None


class HypothesisCreate(BaseModel):
    statement: str = Field(..., min_length=10)
    rationale: str = Field(..., min_length=10)
    test_plan: Optional[str] = None
    supporting_evidence: Optional[List[str]] = None
    confidence: float = Field(0.5, ge=0, le=1)


class HypothesisUpdate(BaseModel):
    statement: Optional[str] = None
    status: Optional[HypothesisStatus] = None
    test_results: Optional[str] = None
    confidence: Optional[float] = Field(None, ge=0, le=1)
    conclusion: Optional[str] = None


class EvidenceCreate(BaseModel):
    evidence_type: str = Field(..., pattern="^(log|file|memory|network|endpoint|user|artifact)$")
    title: str = Field(..., min_length=3)
    description: Optional[str] = None
    source: str
    data: Dict[str, Any]
    tags: Optional[List[str]] = None
    relevance_score: float = Field(0.5, ge=0, le=1)


class TimelineEntryCreate(BaseModel):
    timestamp: datetime
    event_type: str
    description: str
    source: Optional[str] = None
    related_evidence: Optional[List[str]] = None
    confidence: float = Field(0.8, ge=0, le=1)


class FindingCreate(BaseModel):
    title: str = Field(..., min_length=5)
    description: str = Field(..., min_length=10)
    severity: str = Field(..., pattern="^(critical|high|medium|low|info)$")
    category: str
    affected_entities: List[str]
    evidence_ids: List[str]
    recommendations: Optional[List[str]] = None
    mitre_techniques: Optional[List[str]] = None


class InvestigationResponse(BaseModel):
    id: str
    title: str
    description: str
    investigation_type: InvestigationType
    priority: InvestigationPriority
    status: InvestigationStatus
    source_alert_ids: List[str]
    created_at: datetime
    updated_at: datetime
    started_at: Optional[datetime]
    closed_at: Optional[datetime]
    assigned_to: Optional[str]
    tags: List[str]
    scope: Dict[str, Any]
    hypotheses_count: int
    evidence_count: int
    findings_count: int
    timeline_entries: int
    summary: Optional[str]
    metadata: Dict[str, Any]


class InvestigationListResponse(BaseModel):
    investigations: List[InvestigationResponse]
    total: int
    page: int
    page_size: int


class HypothesisResponse(BaseModel):
    id: str
    investigation_id: str
    statement: str
    rationale: str
    test_plan: Optional[str]
    status: HypothesisStatus
    confidence: float
    supporting_evidence: List[str]
    test_results: Optional[str]
    conclusion: Optional[str]
    created_at: datetime
    updated_at: datetime


class EvidenceResponse(BaseModel):
    id: str
    investigation_id: str
    evidence_type: str
    title: str
    description: Optional[str]
    source: str
    data: Dict[str, Any]
    tags: List[str]
    relevance_score: float
    collected_at: datetime
    hash: str


class TimelineEntry(BaseModel):
    id: str
    investigation_id: str
    timestamp: datetime
    event_type: str
    description: str
    source: Optional[str]
    related_evidence: List[str]
    confidence: float


class FindingResponse(BaseModel):
    id: str
    investigation_id: str
    title: str
    description: str
    severity: str
    category: str
    affected_entities: List[str]
    evidence_ids: List[str]
    recommendations: List[str]
    mitre_techniques: List[str]
    created_at: datetime


class InvestigationStatistics(BaseModel):
    total_investigations: int
    open_investigations: int
    by_status: Dict[str, int]
    by_priority: Dict[str, int]
    by_type: Dict[str, int]
    avg_time_to_close_hours: float
    investigations_this_week: int
    top_findings_categories: List[Dict[str, Any]]


# ============================================================================
# In-Memory Storage
# ============================================================================

_investigations_store: Dict[str, Dict[str, Any]] = {}
_hypotheses_store: Dict[str, Dict[str, Any]] = {}
_evidence_store: Dict[str, Dict[str, Any]] = {}
_timeline_store: Dict[str, List[Dict[str, Any]]] = {}
_findings_store: Dict[str, Dict[str, Any]] = {}


def _create_investigation_response(inv: Dict[str, Any]) -> InvestigationResponse:
    """Convert internal investigation data to response model."""
    inv_id = inv["id"]
    return InvestigationResponse(
        id=inv["id"],
        title=inv["title"],
        description=inv["description"],
        investigation_type=inv["investigation_type"],
        priority=inv["priority"],
        status=inv["status"],
        source_alert_ids=inv.get("source_alert_ids", []),
        created_at=inv["created_at"],
        updated_at=inv["updated_at"],
        started_at=inv.get("started_at"),
        closed_at=inv.get("closed_at"),
        assigned_to=inv.get("assigned_to"),
        tags=inv.get("tags", []),
        scope=inv.get("scope", {}),
        hypotheses_count=sum(1 for h in _hypotheses_store.values() if h.get("investigation_id") == inv_id),
        evidence_count=sum(1 for e in _evidence_store.values() if e.get("investigation_id") == inv_id),
        findings_count=sum(1 for f in _findings_store.values() if f.get("investigation_id") == inv_id),
        timeline_entries=len(_timeline_store.get(inv_id, [])),
        summary=inv.get("summary"),
        metadata=inv.get("metadata", {})
    )


# ============================================================================
# Investigation CRUD Endpoints
# ============================================================================

@router.post("/", response_model=InvestigationResponse, status_code=201)
async def create_investigation(investigation: InvestigationCreate):
    """
    Create a new investigation.
    
    An investigation groups related alerts, evidence, hypotheses,
    and findings into a structured analysis workflow.
    """
    inv_id = f"INV-{uuid4().hex[:12].upper()}"
    now = datetime.utcnow()
    
    inv_data = {
        "id": inv_id,
        "title": investigation.title,
        "description": investigation.description,
        "investigation_type": investigation.investigation_type,
        "priority": investigation.priority,
        "status": InvestigationStatus.OPEN,
        "source_alert_ids": investigation.source_alert_ids or [],
        "created_at": now,
        "updated_at": now,
        "assigned_to": investigation.assigned_to,
        "tags": investigation.tags or [],
        "scope": investigation.scope or {},
        "metadata": {}
    }
    
    _investigations_store[inv_id] = inv_data
    _timeline_store[inv_id] = []
    
    # Add initial timeline entry
    _timeline_store[inv_id].append({
        "id": f"TL-{uuid4().hex[:8].upper()}",
        "investigation_id": inv_id,
        "timestamp": now,
        "event_type": "investigation_created",
        "description": f"Investigation created: {investigation.title}",
        "source": "system",
        "related_evidence": [],
        "confidence": 1.0
    })
    
    # Add initial hypothesis if provided
    if investigation.initial_hypothesis:
        hyp_id = f"HYP-{uuid4().hex[:8].upper()}"
        _hypotheses_store[hyp_id] = {
            "id": hyp_id,
            "investigation_id": inv_id,
            "statement": investigation.initial_hypothesis,
            "rationale": "Initial hypothesis from investigation creation",
            "test_plan": None,
            "status": HypothesisStatus.PROPOSED,
            "confidence": 0.5,
            "supporting_evidence": [],
            "test_results": None,
            "conclusion": None,
            "created_at": now,
            "updated_at": now
        }
    
    return _create_investigation_response(inv_data)


@router.get("/", response_model=InvestigationListResponse)
async def list_investigations(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    status: Optional[InvestigationStatus] = None,
    priority: Optional[InvestigationPriority] = None,
    investigation_type: Optional[InvestigationType] = None,
    assigned_to: Optional[str] = None,
    tag: Optional[str] = None,
    search: Optional[str] = None,
    created_after: Optional[datetime] = None,
    created_before: Optional[datetime] = None
):
    """List investigations with filtering and pagination."""
    investigations = list(_investigations_store.values())
    
    # Apply filters
    if status:
        investigations = [i for i in investigations if i["status"] == status]
    if priority:
        investigations = [i for i in investigations if i["priority"] == priority]
    if investigation_type:
        investigations = [i for i in investigations if i["investigation_type"] == investigation_type]
    if assigned_to:
        investigations = [i for i in investigations if i.get("assigned_to") == assigned_to]
    if tag:
        investigations = [i for i in investigations if tag in i.get("tags", [])]
    if created_after:
        investigations = [i for i in investigations if i["created_at"] >= created_after]
    if created_before:
        investigations = [i for i in investigations if i["created_at"] <= created_before]
    if search:
        search_lower = search.lower()
        investigations = [i for i in investigations if 
                         search_lower in i["title"].lower() or 
                         search_lower in i["description"].lower()]
    
    # Sort by priority and creation time
    priority_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    investigations.sort(key=lambda x: (
        priority_order.get(x["priority"].value, 4),
        x["created_at"]
    ), reverse=True)
    
    # Paginate
    total = len(investigations)
    start = (page - 1) * page_size
    end = start + page_size
    
    return InvestigationListResponse(
        investigations=[_create_investigation_response(i) for i in investigations[start:end]],
        total=total,
        page=page,
        page_size=page_size
    )


@router.get("/statistics", response_model=InvestigationStatistics)
async def get_investigation_statistics():
    """Get investigation statistics and metrics."""
    investigations = list(_investigations_store.values())
    now = datetime.utcnow()
    
    # Count by status
    by_status = {}
    for status in InvestigationStatus:
        by_status[status.value] = sum(1 for i in investigations if i["status"] == status)
    
    # Count by priority
    by_priority = {}
    for priority in InvestigationPriority:
        by_priority[priority.value] = sum(1 for i in investigations if i["priority"] == priority)
    
    # Count by type
    by_type = {}
    for inv_type in InvestigationType:
        by_type[inv_type.value] = sum(1 for i in investigations if i["investigation_type"] == inv_type)
    
    # Calculate average close time
    close_times = []
    for inv in investigations:
        if inv.get("closed_at") and inv.get("started_at"):
            delta = (inv["closed_at"] - inv["started_at"]).total_seconds() / 3600
            close_times.append(delta)
    avg_close_time = sum(close_times) / len(close_times) if close_times else 0
    
    # Count this week
    from datetime import timedelta
    week_ago = now - timedelta(days=7)
    this_week = sum(1 for i in investigations if i["created_at"] >= week_ago)
    
    # Top finding categories
    category_counts: Dict[str, int] = {}
    for finding in _findings_store.values():
        cat = finding.get("category", "unknown")
        category_counts[cat] = category_counts.get(cat, 0) + 1
    top_categories = sorted(
        [{"category": k, "count": v} for k, v in category_counts.items()],
        key=lambda x: x["count"],
        reverse=True
    )[:5]
    
    open_statuses = [InvestigationStatus.OPEN, InvestigationStatus.IN_PROGRESS, 
                    InvestigationStatus.PENDING_REVIEW, InvestigationStatus.ESCALATED]
    
    return InvestigationStatistics(
        total_investigations=len(investigations),
        open_investigations=sum(1 for i in investigations if i["status"] in open_statuses),
        by_status=by_status,
        by_priority=by_priority,
        by_type=by_type,
        avg_time_to_close_hours=avg_close_time,
        investigations_this_week=this_week,
        top_findings_categories=top_categories
    )


@router.get("/{investigation_id}", response_model=InvestigationResponse)
async def get_investigation(investigation_id: str = Path(..., pattern="^INV-[A-F0-9]{12}$")):
    """Get a specific investigation by ID."""
    if investigation_id not in _investigations_store:
        raise HTTPException(status_code=404, detail=f"Investigation {investigation_id} not found")
    
    return _create_investigation_response(_investigations_store[investigation_id])


@router.patch("/{investigation_id}", response_model=InvestigationResponse)
async def update_investigation(
    investigation_id: str = Path(..., pattern="^INV-[A-F0-9]{12}$"),
    update: InvestigationUpdate = Body(...)
):
    """Update an existing investigation."""
    if investigation_id not in _investigations_store:
        raise HTTPException(status_code=404, detail=f"Investigation {investigation_id} not found")
    
    inv_data = _investigations_store[investigation_id]
    now = datetime.utcnow()
    
    update_dict = update.model_dump(exclude_unset=True)
    old_status = inv_data["status"]
    
    for key, value in update_dict.items():
        if value is not None:
            inv_data[key] = value
    
    inv_data["updated_at"] = now
    
    # Track status changes
    if "status" in update_dict and update_dict["status"] != old_status:
        new_status = update_dict["status"]
        
        if new_status == InvestigationStatus.IN_PROGRESS and not inv_data.get("started_at"):
            inv_data["started_at"] = now
        elif new_status in [InvestigationStatus.CLOSED_CONFIRMED, 
                           InvestigationStatus.CLOSED_FALSE_POSITIVE,
                           InvestigationStatus.CLOSED_INCONCLUSIVE]:
            inv_data["closed_at"] = now
        
        _timeline_store.setdefault(investigation_id, []).append({
            "id": f"TL-{uuid4().hex[:8].upper()}",
            "investigation_id": investigation_id,
            "timestamp": now,
            "event_type": "status_changed",
            "description": f"Status changed from {old_status.value} to {new_status.value}",
            "source": "system",
            "related_evidence": [],
            "confidence": 1.0
        })
    
    return _create_investigation_response(inv_data)


@router.delete("/{investigation_id}", status_code=204)
async def delete_investigation(investigation_id: str = Path(..., pattern="^INV-[A-F0-9]{12}$")):
    """Delete an investigation and all associated data."""
    if investigation_id not in _investigations_store:
        raise HTTPException(status_code=404, detail=f"Investigation {investigation_id} not found")
    
    del _investigations_store[investigation_id]
    _timeline_store.pop(investigation_id, None)
    
    # Clean up related data
    hyp_ids = [h["id"] for h in _hypotheses_store.values() if h.get("investigation_id") == investigation_id]
    for hid in hyp_ids:
        del _hypotheses_store[hid]
    
    ev_ids = [e["id"] for e in _evidence_store.values() if e.get("investigation_id") == investigation_id]
    for eid in ev_ids:
        del _evidence_store[eid]
    
    find_ids = [f["id"] for f in _findings_store.values() if f.get("investigation_id") == investigation_id]
    for fid in find_ids:
        del _findings_store[fid]


# ============================================================================
# Hypothesis Endpoints
# ============================================================================

@router.post("/{investigation_id}/hypotheses", response_model=HypothesisResponse, status_code=201)
async def create_hypothesis(
    investigation_id: str = Path(..., pattern="^INV-[A-F0-9]{12}$"),
    hypothesis: HypothesisCreate = Body(...)
):
    """Add a hypothesis to an investigation."""
    if investigation_id not in _investigations_store:
        raise HTTPException(status_code=404, detail=f"Investigation {investigation_id} not found")
    
    hyp_id = f"HYP-{uuid4().hex[:8].upper()}"
    now = datetime.utcnow()
    
    hyp_data = {
        "id": hyp_id,
        "investigation_id": investigation_id,
        "statement": hypothesis.statement,
        "rationale": hypothesis.rationale,
        "test_plan": hypothesis.test_plan,
        "status": HypothesisStatus.PROPOSED,
        "confidence": hypothesis.confidence,
        "supporting_evidence": hypothesis.supporting_evidence or [],
        "test_results": None,
        "conclusion": None,
        "created_at": now,
        "updated_at": now
    }
    
    _hypotheses_store[hyp_id] = hyp_data
    
    return HypothesisResponse(**hyp_data)


@router.get("/{investigation_id}/hypotheses", response_model=List[HypothesisResponse])
async def list_hypotheses(
    investigation_id: str = Path(..., pattern="^INV-[A-F0-9]{12}$"),
    status: Optional[HypothesisStatus] = None
):
    """List all hypotheses for an investigation."""
    if investigation_id not in _investigations_store:
        raise HTTPException(status_code=404, detail=f"Investigation {investigation_id} not found")
    
    hypotheses = [h for h in _hypotheses_store.values() if h["investigation_id"] == investigation_id]
    
    if status:
        hypotheses = [h for h in hypotheses if h["status"] == status]
    
    return [HypothesisResponse(**h) for h in hypotheses]


@router.patch("/{investigation_id}/hypotheses/{hypothesis_id}", response_model=HypothesisResponse)
async def update_hypothesis(
    investigation_id: str = Path(..., pattern="^INV-[A-F0-9]{12}$"),
    hypothesis_id: str = Path(..., pattern="^HYP-[A-F0-9]{8}$"),
    update: HypothesisUpdate = Body(...)
):
    """Update a hypothesis."""
    if hypothesis_id not in _hypotheses_store:
        raise HTTPException(status_code=404, detail=f"Hypothesis {hypothesis_id} not found")
    
    hyp_data = _hypotheses_store[hypothesis_id]
    if hyp_data["investigation_id"] != investigation_id:
        raise HTTPException(status_code=404, detail="Hypothesis not in this investigation")
    
    update_dict = update.model_dump(exclude_unset=True)
    for key, value in update_dict.items():
        if value is not None:
            hyp_data[key] = value
    
    hyp_data["updated_at"] = datetime.utcnow()
    
    return HypothesisResponse(**hyp_data)


# ============================================================================
# Evidence Endpoints
# ============================================================================

@router.post("/{investigation_id}/evidence", response_model=EvidenceResponse, status_code=201)
async def add_evidence(
    investigation_id: str = Path(..., pattern="^INV-[A-F0-9]{12}$"),
    evidence: EvidenceCreate = Body(...)
):
    """Add evidence to an investigation."""
    if investigation_id not in _investigations_store:
        raise HTTPException(status_code=404, detail=f"Investigation {investigation_id} not found")
    
    import hashlib
    import json
    
    ev_id = f"EV-{uuid4().hex[:10].upper()}"
    now = datetime.utcnow()
    
    # Generate hash for evidence integrity
    data_str = json.dumps(evidence.data, sort_keys=True)
    data_hash = hashlib.sha256(data_str.encode()).hexdigest()
    
    ev_data = {
        "id": ev_id,
        "investigation_id": investigation_id,
        "evidence_type": evidence.evidence_type,
        "title": evidence.title,
        "description": evidence.description,
        "source": evidence.source,
        "data": evidence.data,
        "tags": evidence.tags or [],
        "relevance_score": evidence.relevance_score,
        "collected_at": now,
        "hash": data_hash
    }
    
    _evidence_store[ev_id] = ev_data
    
    # Update investigation
    _investigations_store[investigation_id]["updated_at"] = now
    
    return EvidenceResponse(**ev_data)


@router.get("/{investigation_id}/evidence", response_model=List[EvidenceResponse])
async def list_evidence(
    investigation_id: str = Path(..., pattern="^INV-[A-F0-9]{12}$"),
    evidence_type: Optional[str] = None,
    min_relevance: float = Query(0, ge=0, le=1)
):
    """List all evidence for an investigation."""
    if investigation_id not in _investigations_store:
        raise HTTPException(status_code=404, detail=f"Investigation {investigation_id} not found")
    
    evidence = [e for e in _evidence_store.values() if e["investigation_id"] == investigation_id]
    
    if evidence_type:
        evidence = [e for e in evidence if e["evidence_type"] == evidence_type]
    
    evidence = [e for e in evidence if e["relevance_score"] >= min_relevance]
    
    return [EvidenceResponse(**e) for e in sorted(evidence, key=lambda x: x["relevance_score"], reverse=True)]


@router.get("/{investigation_id}/evidence/{evidence_id}", response_model=EvidenceResponse)
async def get_evidence(
    investigation_id: str = Path(..., pattern="^INV-[A-F0-9]{12}$"),
    evidence_id: str = Path(..., pattern="^EV-[A-F0-9]{10}$")
):
    """Get specific evidence by ID."""
    if evidence_id not in _evidence_store:
        raise HTTPException(status_code=404, detail=f"Evidence {evidence_id} not found")
    
    ev_data = _evidence_store[evidence_id]
    if ev_data["investigation_id"] != investigation_id:
        raise HTTPException(status_code=404, detail="Evidence not in this investigation")
    
    return EvidenceResponse(**ev_data)


# ============================================================================
# Timeline Endpoints
# ============================================================================

@router.post("/{investigation_id}/timeline", response_model=TimelineEntry, status_code=201)
async def add_timeline_entry(
    investigation_id: str = Path(..., pattern="^INV-[A-F0-9]{12}$"),
    entry: TimelineEntryCreate = Body(...)
):
    """Add a timeline entry to an investigation."""
    if investigation_id not in _investigations_store:
        raise HTTPException(status_code=404, detail=f"Investigation {investigation_id} not found")
    
    entry_id = f"TL-{uuid4().hex[:8].upper()}"
    
    timeline_entry = {
        "id": entry_id,
        "investigation_id": investigation_id,
        "timestamp": entry.timestamp,
        "event_type": entry.event_type,
        "description": entry.description,
        "source": entry.source,
        "related_evidence": entry.related_evidence or [],
        "confidence": entry.confidence
    }
    
    _timeline_store.setdefault(investigation_id, []).append(timeline_entry)
    _timeline_store[investigation_id].sort(key=lambda x: x["timestamp"])
    
    return TimelineEntry(**timeline_entry)


@router.get("/{investigation_id}/timeline", response_model=List[TimelineEntry])
async def get_timeline(
    investigation_id: str = Path(..., pattern="^INV-[A-F0-9]{12}$"),
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    event_type: Optional[str] = None
):
    """Get investigation timeline."""
    if investigation_id not in _investigations_store:
        raise HTTPException(status_code=404, detail=f"Investigation {investigation_id} not found")
    
    entries = _timeline_store.get(investigation_id, [])
    
    if start_time:
        entries = [e for e in entries if e["timestamp"] >= start_time]
    if end_time:
        entries = [e for e in entries if e["timestamp"] <= end_time]
    if event_type:
        entries = [e for e in entries if e["event_type"] == event_type]
    
    return [TimelineEntry(**e) for e in entries]


# ============================================================================
# Findings Endpoints
# ============================================================================

@router.post("/{investigation_id}/findings", response_model=FindingResponse, status_code=201)
async def add_finding(
    investigation_id: str = Path(..., pattern="^INV-[A-F0-9]{12}$"),
    finding: FindingCreate = Body(...)
):
    """Add a finding to an investigation."""
    if investigation_id not in _investigations_store:
        raise HTTPException(status_code=404, detail=f"Investigation {investigation_id} not found")
    
    finding_id = f"FND-{uuid4().hex[:8].upper()}"
    now = datetime.utcnow()
    
    finding_data = {
        "id": finding_id,
        "investigation_id": investigation_id,
        "title": finding.title,
        "description": finding.description,
        "severity": finding.severity,
        "category": finding.category,
        "affected_entities": finding.affected_entities,
        "evidence_ids": finding.evidence_ids,
        "recommendations": finding.recommendations or [],
        "mitre_techniques": finding.mitre_techniques or [],
        "created_at": now
    }
    
    _findings_store[finding_id] = finding_data
    
    # Add timeline entry
    _timeline_store.setdefault(investigation_id, []).append({
        "id": f"TL-{uuid4().hex[:8].upper()}",
        "investigation_id": investigation_id,
        "timestamp": now,
        "event_type": "finding_added",
        "description": f"Finding added: {finding.title} ({finding.severity})",
        "source": "analyst",
        "related_evidence": finding.evidence_ids,
        "confidence": 1.0
    })
    
    return FindingResponse(**finding_data)


@router.get("/{investigation_id}/findings", response_model=List[FindingResponse])
async def list_findings(
    investigation_id: str = Path(..., pattern="^INV-[A-F0-9]{12}$"),
    severity: Optional[str] = None
):
    """List all findings for an investigation."""
    if investigation_id not in _investigations_store:
        raise HTTPException(status_code=404, detail=f"Investigation {investigation_id} not found")
    
    findings = [f for f in _findings_store.values() if f["investigation_id"] == investigation_id]
    
    if severity:
        findings = [f for f in findings if f["severity"] == severity]
    
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda x: severity_order.get(x["severity"], 5))
    
    return [FindingResponse(**f) for f in findings]


# ============================================================================
# Investigation Actions
# ============================================================================

@router.post("/{investigation_id}/start", response_model=InvestigationResponse)
async def start_investigation(investigation_id: str = Path(..., pattern="^INV-[A-F0-9]{12}$")):
    """Start an investigation - change status to in_progress."""
    if investigation_id not in _investigations_store:
        raise HTTPException(status_code=404, detail=f"Investigation {investigation_id} not found")
    
    inv = _investigations_store[investigation_id]
    now = datetime.utcnow()
    
    inv["status"] = InvestigationStatus.IN_PROGRESS
    inv["started_at"] = now
    inv["updated_at"] = now
    
    _timeline_store.setdefault(investigation_id, []).append({
        "id": f"TL-{uuid4().hex[:8].upper()}",
        "investigation_id": investigation_id,
        "timestamp": now,
        "event_type": "investigation_started",
        "description": "Investigation actively started",
        "source": "system",
        "related_evidence": [],
        "confidence": 1.0
    })
    
    return _create_investigation_response(inv)


@router.post("/{investigation_id}/close", response_model=InvestigationResponse)
async def close_investigation(
    investigation_id: str = Path(..., pattern="^INV-[A-F0-9]{12}$"),
    resolution: str = Body(..., pattern="^(confirmed|false_positive|inconclusive)$"),
    summary: str = Body(..., min_length=20)
):
    """Close an investigation with resolution and summary."""
    if investigation_id not in _investigations_store:
        raise HTTPException(status_code=404, detail=f"Investigation {investigation_id} not found")
    
    inv = _investigations_store[investigation_id]
    now = datetime.utcnow()
    
    status_map = {
        "confirmed": InvestigationStatus.CLOSED_CONFIRMED,
        "false_positive": InvestigationStatus.CLOSED_FALSE_POSITIVE,
        "inconclusive": InvestigationStatus.CLOSED_INCONCLUSIVE
    }
    
    inv["status"] = status_map[resolution]
    inv["closed_at"] = now
    inv["updated_at"] = now
    inv["summary"] = summary
    
    _timeline_store.setdefault(investigation_id, []).append({
        "id": f"TL-{uuid4().hex[:8].upper()}",
        "investigation_id": investigation_id,
        "timestamp": now,
        "event_type": "investigation_closed",
        "description": f"Investigation closed as {resolution}",
        "source": "system",
        "related_evidence": [],
        "confidence": 1.0
    })
    
    return _create_investigation_response(inv)


@router.post("/{investigation_id}/escalate", response_model=InvestigationResponse)
async def escalate_investigation(
    investigation_id: str = Path(..., pattern="^INV-[A-F0-9]{12}$"),
    reason: str = Body(..., min_length=10),
    escalate_to: Optional[str] = Body(None)
):
    """Escalate an investigation."""
    if investigation_id not in _investigations_store:
        raise HTTPException(status_code=404, detail=f"Investigation {investigation_id} not found")
    
    inv = _investigations_store[investigation_id]
    now = datetime.utcnow()
    
    inv["status"] = InvestigationStatus.ESCALATED
    inv["updated_at"] = now
    
    if escalate_to:
        inv["assigned_to"] = escalate_to
    
    _timeline_store.setdefault(investigation_id, []).append({
        "id": f"TL-{uuid4().hex[:8].upper()}",
        "investigation_id": investigation_id,
        "timestamp": now,
        "event_type": "investigation_escalated",
        "description": f"Escalated: {reason}",
        "source": "analyst",
        "related_evidence": [],
        "confidence": 1.0
    })
    
    return _create_investigation_response(inv)


@router.get("/{investigation_id}/report", response_model=Dict[str, Any])
async def generate_investigation_report(
    investigation_id: str = Path(..., pattern="^INV-[A-F0-9]{12}$"),
    format: str = Query("json", pattern="^(json|markdown|pdf)$")
):
    """Generate a comprehensive investigation report."""
    if investigation_id not in _investigations_store:
        raise HTTPException(status_code=404, detail=f"Investigation {investigation_id} not found")
    
    inv = _investigations_store[investigation_id]
    
    # Gather all related data
    hypotheses = [h for h in _hypotheses_store.values() if h["investigation_id"] == investigation_id]
    evidence = [e for e in _evidence_store.values() if e["investigation_id"] == investigation_id]
    findings = [f for f in _findings_store.values() if f["investigation_id"] == investigation_id]
    timeline = _timeline_store.get(investigation_id, [])
    
    report = {
        "report_generated_at": datetime.utcnow().isoformat(),
        "investigation": {
            "id": inv["id"],
            "title": inv["title"],
            "description": inv["description"],
            "type": inv["investigation_type"].value,
            "priority": inv["priority"].value,
            "status": inv["status"].value,
            "created_at": inv["created_at"].isoformat(),
            "closed_at": inv.get("closed_at", "").isoformat() if inv.get("closed_at") else None,
            "assigned_to": inv.get("assigned_to"),
            "summary": inv.get("summary")
        },
        "hypotheses": [
            {
                "statement": h["statement"],
                "status": h["status"].value,
                "confidence": h["confidence"],
                "conclusion": h.get("conclusion")
            }
            for h in hypotheses
        ],
        "evidence_summary": {
            "total_items": len(evidence),
            "by_type": {},
            "high_relevance_items": len([e for e in evidence if e["relevance_score"] > 0.7])
        },
        "findings": [
            {
                "title": f["title"],
                "severity": f["severity"],
                "category": f["category"],
                "affected_entities": f["affected_entities"],
                "recommendations": f["recommendations"]
            }
            for f in findings
        ],
        "timeline_events": len(timeline),
        "key_timeline_events": [
            {
                "timestamp": e["timestamp"].isoformat(),
                "event": e["event_type"],
                "description": e["description"]
            }
            for e in timeline[-10:]  # Last 10 events
        ]
    }
    
    # Count evidence by type
    for e in evidence:
        etype = e["evidence_type"]
        report["evidence_summary"]["by_type"][etype] = report["evidence_summary"]["by_type"].get(etype, 0) + 1
    
    return report
