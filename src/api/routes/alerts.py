"""
Alerts API Router - CRUD operations and management for security alerts.
"""

from datetime import datetime
from typing import Optional, List, Dict, Any
from uuid import uuid4
from enum import Enum

from fastapi import APIRouter, HTTPException, Query, Path, Body, Depends
from pydantic import BaseModel, Field

router = APIRouter(prefix="/alerts", tags=["alerts"])


# ============================================================================
# Pydantic Models
# ============================================================================

class AlertSeverity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class AlertStatus(str, Enum):
    NEW = "new"
    TRIAGED = "triaged"
    INVESTIGATING = "investigating"
    CONTAINED = "contained"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"
    ESCALATED = "escalated"


class AlertSource(str, Enum):
    SIEM = "siem"
    EDR = "edr"
    NDR = "ndr"
    FIREWALL = "firewall"
    IDS = "ids"
    WAF = "waf"
    CLOUD = "cloud"
    CUSTOM = "custom"


class AlertCreate(BaseModel):
    title: str = Field(..., min_length=5, max_length=500)
    description: str = Field(..., min_length=10)
    severity: AlertSeverity
    source: AlertSource
    source_id: Optional[str] = None
    raw_event: Optional[Dict[str, Any]] = None
    indicators: Optional[List[str]] = None
    affected_assets: Optional[List[str]] = None
    tags: Optional[List[str]] = None
    metadata: Optional[Dict[str, Any]] = None


class AlertUpdate(BaseModel):
    title: Optional[str] = Field(None, min_length=5, max_length=500)
    description: Optional[str] = None
    severity: Optional[AlertSeverity] = None
    status: Optional[AlertStatus] = None
    assigned_to: Optional[str] = None
    tags: Optional[List[str]] = None
    notes: Optional[str] = None


class AlertResponse(BaseModel):
    id: str
    title: str
    description: str
    severity: AlertSeverity
    status: AlertStatus
    source: AlertSource
    source_id: Optional[str]
    created_at: datetime
    updated_at: datetime
    triaged_at: Optional[datetime]
    resolved_at: Optional[datetime]
    assigned_to: Optional[str]
    indicators: List[str]
    affected_assets: List[str]
    tags: List[str]
    priority_score: float
    confidence_score: float
    investigation_id: Optional[str]
    incident_id: Optional[str]
    related_alerts: List[str]
    enrichment_data: Dict[str, Any]
    timeline: List[Dict[str, Any]]
    metadata: Dict[str, Any]


class AlertListResponse(BaseModel):
    alerts: List[AlertResponse]
    total: int
    page: int
    page_size: int
    has_more: bool


class AlertBulkAction(BaseModel):
    alert_ids: List[str]
    action: str = Field(..., pattern="^(assign|status|tag|merge|dismiss)$")
    value: Optional[str] = None
    values: Optional[List[str]] = None


class AlertCorrelation(BaseModel):
    alert_id: str
    correlation_type: str
    correlation_strength: float
    shared_indicators: List[str]
    shared_assets: List[str]


class AlertStatistics(BaseModel):
    total_alerts: int
    by_severity: Dict[str, int]
    by_status: Dict[str, int]
    by_source: Dict[str, int]
    avg_triage_time_seconds: float
    avg_resolution_time_seconds: float
    alerts_last_24h: int
    alerts_last_7d: int
    top_indicators: List[Dict[str, Any]]
    trend: List[Dict[str, Any]]


# ============================================================================
# In-Memory Storage (would be database in production)
# ============================================================================

_alerts_store: Dict[str, Dict[str, Any]] = {}


def _create_alert_response(alert_data: Dict[str, Any]) -> AlertResponse:
    """Convert internal alert data to response model."""
    return AlertResponse(
        id=alert_data["id"],
        title=alert_data["title"],
        description=alert_data["description"],
        severity=alert_data["severity"],
        status=alert_data["status"],
        source=alert_data["source"],
        source_id=alert_data.get("source_id"),
        created_at=alert_data["created_at"],
        updated_at=alert_data["updated_at"],
        triaged_at=alert_data.get("triaged_at"),
        resolved_at=alert_data.get("resolved_at"),
        assigned_to=alert_data.get("assigned_to"),
        indicators=alert_data.get("indicators", []),
        affected_assets=alert_data.get("affected_assets", []),
        tags=alert_data.get("tags", []),
        priority_score=alert_data.get("priority_score", 0.5),
        confidence_score=alert_data.get("confidence_score", 0.5),
        investigation_id=alert_data.get("investigation_id"),
        incident_id=alert_data.get("incident_id"),
        related_alerts=alert_data.get("related_alerts", []),
        enrichment_data=alert_data.get("enrichment_data", {}),
        timeline=alert_data.get("timeline", []),
        metadata=alert_data.get("metadata", {})
    )


# ============================================================================
# API Endpoints
# ============================================================================

@router.post("/", response_model=AlertResponse, status_code=201)
async def create_alert(alert: AlertCreate):
    """
    Create a new security alert.
    
    This endpoint accepts alert data from various sources and creates
    a new alert in the system for triage and investigation.
    """
    alert_id = f"ALT-{uuid4().hex[:12].upper()}"
    now = datetime.utcnow()
    
    alert_data = {
        "id": alert_id,
        "title": alert.title,
        "description": alert.description,
        "severity": alert.severity,
        "status": AlertStatus.NEW,
        "source": alert.source,
        "source_id": alert.source_id,
        "created_at": now,
        "updated_at": now,
        "indicators": alert.indicators or [],
        "affected_assets": alert.affected_assets or [],
        "tags": alert.tags or [],
        "raw_event": alert.raw_event,
        "metadata": alert.metadata or {},
        "priority_score": _calculate_priority(alert.severity),
        "confidence_score": 0.7,
        "timeline": [
            {
                "timestamp": now.isoformat(),
                "event": "alert_created",
                "details": f"Alert created from {alert.source.value}"
            }
        ],
        "enrichment_data": {},
        "related_alerts": []
    }
    
    _alerts_store[alert_id] = alert_data
    
    return _create_alert_response(alert_data)


@router.get("/", response_model=AlertListResponse)
async def list_alerts(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=500),
    severity: Optional[AlertSeverity] = None,
    status: Optional[AlertStatus] = None,
    source: Optional[AlertSource] = None,
    assigned_to: Optional[str] = None,
    tag: Optional[str] = None,
    indicator: Optional[str] = None,
    asset: Optional[str] = None,
    search: Optional[str] = None,
    created_after: Optional[datetime] = None,
    created_before: Optional[datetime] = None,
    sort_by: str = Query("created_at", pattern="^(created_at|updated_at|severity|priority_score)$"),
    sort_order: str = Query("desc", pattern="^(asc|desc)$")
):
    """
    List alerts with filtering, pagination, and sorting.
    
    Supports comprehensive filtering by severity, status, source,
    assignment, tags, indicators, and time range.
    """
    alerts = list(_alerts_store.values())
    
    # Apply filters
    if severity:
        alerts = [a for a in alerts if a["severity"] == severity]
    if status:
        alerts = [a for a in alerts if a["status"] == status]
    if source:
        alerts = [a for a in alerts if a["source"] == source]
    if assigned_to:
        alerts = [a for a in alerts if a.get("assigned_to") == assigned_to]
    if tag:
        alerts = [a for a in alerts if tag in a.get("tags", [])]
    if indicator:
        alerts = [a for a in alerts if indicator in a.get("indicators", [])]
    if asset:
        alerts = [a for a in alerts if asset in a.get("affected_assets", [])]
    if created_after:
        alerts = [a for a in alerts if a["created_at"] >= created_after]
    if created_before:
        alerts = [a for a in alerts if a["created_at"] <= created_before]
    if search:
        search_lower = search.lower()
        alerts = [a for a in alerts if 
                  search_lower in a["title"].lower() or 
                  search_lower in a["description"].lower()]
    
    # Sort
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    if sort_by == "severity":
        alerts.sort(key=lambda x: severity_order.get(x["severity"].value, 5), 
                   reverse=(sort_order == "desc"))
    elif sort_by == "priority_score":
        alerts.sort(key=lambda x: x.get("priority_score", 0), 
                   reverse=(sort_order == "desc"))
    else:
        alerts.sort(key=lambda x: x.get(sort_by, datetime.min), 
                   reverse=(sort_order == "desc"))
    
    # Paginate
    total = len(alerts)
    start = (page - 1) * page_size
    end = start + page_size
    page_alerts = alerts[start:end]
    
    return AlertListResponse(
        alerts=[_create_alert_response(a) for a in page_alerts],
        total=total,
        page=page,
        page_size=page_size,
        has_more=end < total
    )


@router.get("/statistics", response_model=AlertStatistics)
async def get_alert_statistics():
    """
    Get comprehensive alert statistics and trends.
    
    Returns aggregated statistics including counts by severity/status,
    average response times, and temporal trends.
    """
    alerts = list(_alerts_store.values())
    now = datetime.utcnow()
    
    # Count by severity
    by_severity = {}
    for sev in AlertSeverity:
        by_severity[sev.value] = sum(1 for a in alerts if a["severity"] == sev)
    
    # Count by status
    by_status = {}
    for status in AlertStatus:
        by_status[status.value] = sum(1 for a in alerts if a["status"] == status)
    
    # Count by source
    by_source = {}
    for source in AlertSource:
        by_source[source.value] = sum(1 for a in alerts if a["source"] == source)
    
    # Calculate average times
    triage_times = []
    resolution_times = []
    for alert in alerts:
        if alert.get("triaged_at"):
            delta = (alert["triaged_at"] - alert["created_at"]).total_seconds()
            triage_times.append(delta)
        if alert.get("resolved_at"):
            delta = (alert["resolved_at"] - alert["created_at"]).total_seconds()
            resolution_times.append(delta)
    
    avg_triage = sum(triage_times) / len(triage_times) if triage_times else 0
    avg_resolution = sum(resolution_times) / len(resolution_times) if resolution_times else 0
    
    # Time-based counts
    from datetime import timedelta
    alerts_24h = sum(1 for a in alerts 
                     if (now - a["created_at"]).total_seconds() < 86400)
    alerts_7d = sum(1 for a in alerts 
                    if (now - a["created_at"]).total_seconds() < 604800)
    
    # Top indicators
    indicator_counts: Dict[str, int] = {}
    for alert in alerts:
        for ind in alert.get("indicators", []):
            indicator_counts[ind] = indicator_counts.get(ind, 0) + 1
    top_indicators = sorted(
        [{"indicator": k, "count": v} for k, v in indicator_counts.items()],
        key=lambda x: x["count"],
        reverse=True
    )[:10]
    
    return AlertStatistics(
        total_alerts=len(alerts),
        by_severity=by_severity,
        by_status=by_status,
        by_source=by_source,
        avg_triage_time_seconds=avg_triage,
        avg_resolution_time_seconds=avg_resolution,
        alerts_last_24h=alerts_24h,
        alerts_last_7d=alerts_7d,
        top_indicators=top_indicators,
        trend=[]  # Would be populated with time-series data
    )


@router.get("/{alert_id}", response_model=AlertResponse)
async def get_alert(alert_id: str = Path(..., pattern="^ALT-[A-F0-9]{12}$")):
    """Get a specific alert by ID."""
    if alert_id not in _alerts_store:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found")
    
    return _create_alert_response(_alerts_store[alert_id])


@router.patch("/{alert_id}", response_model=AlertResponse)
async def update_alert(
    alert_id: str = Path(..., pattern="^ALT-[A-F0-9]{12}$"),
    update: AlertUpdate = Body(...)
):
    """
    Update an existing alert.
    
    Supports partial updates for title, description, severity,
    status, assignment, tags, and notes.
    """
    if alert_id not in _alerts_store:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found")
    
    alert_data = _alerts_store[alert_id]
    now = datetime.utcnow()
    
    # Apply updates
    update_dict = update.model_dump(exclude_unset=True)
    for key, value in update_dict.items():
        if value is not None:
            alert_data[key] = value
            
            # Track status changes
            if key == "status":
                alert_data["timeline"].append({
                    "timestamp": now.isoformat(),
                    "event": "status_changed",
                    "details": f"Status changed to {value.value}"
                })
                
                if value == AlertStatus.TRIAGED and not alert_data.get("triaged_at"):
                    alert_data["triaged_at"] = now
                elif value in [AlertStatus.RESOLVED, AlertStatus.FALSE_POSITIVE]:
                    alert_data["resolved_at"] = now
    
    alert_data["updated_at"] = now
    
    return _create_alert_response(alert_data)


@router.delete("/{alert_id}", status_code=204)
async def delete_alert(alert_id: str = Path(..., pattern="^ALT-[A-F0-9]{12}$")):
    """Delete an alert (soft delete in production)."""
    if alert_id not in _alerts_store:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found")
    
    del _alerts_store[alert_id]


@router.post("/{alert_id}/triage", response_model=AlertResponse)
async def triage_alert(
    alert_id: str = Path(..., pattern="^ALT-[A-F0-9]{12}$"),
    priority_override: Optional[float] = Body(None, ge=0, le=1),
    assigned_to: Optional[str] = Body(None),
    notes: Optional[str] = Body(None)
):
    """
    Triage an alert - assess priority and assign for investigation.
    
    This endpoint triggers the triage agent to analyze the alert,
    calculate priority, and optionally assign it to an analyst.
    """
    if alert_id not in _alerts_store:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found")
    
    alert_data = _alerts_store[alert_id]
    now = datetime.utcnow()
    
    # Update triage information
    alert_data["status"] = AlertStatus.TRIAGED
    alert_data["triaged_at"] = now
    alert_data["updated_at"] = now
    
    if priority_override is not None:
        alert_data["priority_score"] = priority_override
    if assigned_to:
        alert_data["assigned_to"] = assigned_to
    
    alert_data["timeline"].append({
        "timestamp": now.isoformat(),
        "event": "triaged",
        "details": f"Alert triaged with priority {alert_data['priority_score']:.2f}"
    })
    
    if notes:
        alert_data["timeline"].append({
            "timestamp": now.isoformat(),
            "event": "note_added",
            "details": notes
        })
    
    return _create_alert_response(alert_data)


@router.post("/{alert_id}/enrich", response_model=AlertResponse)
async def enrich_alert(alert_id: str = Path(..., pattern="^ALT-[A-F0-9]{12}$")):
    """
    Enrich an alert with threat intelligence and context.
    
    Triggers the threat intel agent to look up indicators
    and add enrichment data to the alert.
    """
    if alert_id not in _alerts_store:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found")
    
    alert_data = _alerts_store[alert_id]
    now = datetime.utcnow()
    
    # Simulate enrichment (would call ThreatIntelAgent in production)
    enrichment = {
        "enriched_at": now.isoformat(),
        "indicators_enriched": len(alert_data.get("indicators", [])),
        "threat_score": 0.65,
        "known_malicious": False,
        "related_campaigns": [],
        "ttps": []
    }
    
    alert_data["enrichment_data"] = enrichment
    alert_data["updated_at"] = now
    alert_data["timeline"].append({
        "timestamp": now.isoformat(),
        "event": "enriched",
        "details": f"Alert enriched with {enrichment['indicators_enriched']} indicators"
    })
    
    return _create_alert_response(alert_data)


@router.post("/{alert_id}/escalate", response_model=AlertResponse)
async def escalate_alert(
    alert_id: str = Path(..., pattern="^ALT-[A-F0-9]{12}$"),
    reason: str = Body(..., min_length=10),
    escalate_to: Optional[str] = Body(None)
):
    """
    Escalate an alert to higher tier or incident response.
    
    Creates an incident if needed and notifies appropriate personnel.
    """
    if alert_id not in _alerts_store:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found")
    
    alert_data = _alerts_store[alert_id]
    now = datetime.utcnow()
    
    alert_data["status"] = AlertStatus.ESCALATED
    alert_data["updated_at"] = now
    
    if escalate_to:
        alert_data["assigned_to"] = escalate_to
    
    alert_data["timeline"].append({
        "timestamp": now.isoformat(),
        "event": "escalated",
        "details": reason
    })
    
    return _create_alert_response(alert_data)


@router.get("/{alert_id}/correlations", response_model=List[AlertCorrelation])
async def get_alert_correlations(
    alert_id: str = Path(..., pattern="^ALT-[A-F0-9]{12}$")
):
    """
    Get correlated alerts for a specific alert.
    
    Returns alerts that share indicators, affected assets,
    or other correlation factors.
    """
    if alert_id not in _alerts_store:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found")
    
    alert = _alerts_store[alert_id]
    correlations = []
    
    alert_indicators = set(alert.get("indicators", []))
    alert_assets = set(alert.get("affected_assets", []))
    
    for other_id, other_alert in _alerts_store.items():
        if other_id == alert_id:
            continue
        
        other_indicators = set(other_alert.get("indicators", []))
        other_assets = set(other_alert.get("affected_assets", []))
        
        shared_inds = alert_indicators & other_indicators
        shared_assets = alert_assets & other_assets
        
        if shared_inds or shared_assets:
            # Calculate correlation strength
            strength = (len(shared_inds) * 0.6 + len(shared_assets) * 0.4) / \
                      max(len(alert_indicators) + len(alert_assets), 1)
            
            correlations.append(AlertCorrelation(
                alert_id=other_id,
                correlation_type="indicator" if shared_inds else "asset",
                correlation_strength=min(strength, 1.0),
                shared_indicators=list(shared_inds),
                shared_assets=list(shared_assets)
            ))
    
    return sorted(correlations, key=lambda x: x.correlation_strength, reverse=True)


@router.post("/bulk", response_model=Dict[str, Any])
async def bulk_action(action: AlertBulkAction):
    """
    Perform bulk actions on multiple alerts.
    
    Supports bulk assignment, status changes, tagging,
    merging, and dismissal of alerts.
    """
    results = {"success": [], "failed": []}
    now = datetime.utcnow()
    
    for alert_id in action.alert_ids:
        if alert_id not in _alerts_store:
            results["failed"].append({
                "alert_id": alert_id,
                "reason": "not_found"
            })
            continue
        
        alert_data = _alerts_store[alert_id]
        
        try:
            if action.action == "assign":
                alert_data["assigned_to"] = action.value
            elif action.action == "status":
                alert_data["status"] = AlertStatus(action.value)
            elif action.action == "tag":
                tags = alert_data.get("tags", [])
                if action.values:
                    tags.extend(action.values)
                elif action.value:
                    tags.append(action.value)
                alert_data["tags"] = list(set(tags))
            elif action.action == "dismiss":
                alert_data["status"] = AlertStatus.FALSE_POSITIVE
                alert_data["resolved_at"] = now
            
            alert_data["updated_at"] = now
            results["success"].append(alert_id)
            
        except Exception as e:
            results["failed"].append({
                "alert_id": alert_id,
                "reason": str(e)
            })
    
    return results


@router.post("/{alert_id}/investigate", response_model=Dict[str, Any])
async def create_investigation(
    alert_id: str = Path(..., pattern="^ALT-[A-F0-9]{12}$"),
    investigation_type: str = Body("standard", pattern="^(quick|standard|deep)$"),
    hypothesis: Optional[str] = Body(None)
):
    """
    Create an investigation from an alert.
    
    Triggers the investigation agent to begin analyzing the alert
    and gathering evidence.
    """
    if alert_id not in _alerts_store:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found")
    
    alert_data = _alerts_store[alert_id]
    now = datetime.utcnow()
    
    investigation_id = f"INV-{uuid4().hex[:12].upper()}"
    
    alert_data["status"] = AlertStatus.INVESTIGATING
    alert_data["investigation_id"] = investigation_id
    alert_data["updated_at"] = now
    alert_data["timeline"].append({
        "timestamp": now.isoformat(),
        "event": "investigation_started",
        "details": f"Investigation {investigation_id} created ({investigation_type})"
    })
    
    return {
        "investigation_id": investigation_id,
        "alert_id": alert_id,
        "type": investigation_type,
        "hypothesis": hypothesis,
        "status": "created",
        "created_at": now.isoformat()
    }


# ============================================================================
# Helper Functions
# ============================================================================

def _calculate_priority(severity: AlertSeverity) -> float:
    """Calculate initial priority score from severity."""
    severity_scores = {
        AlertSeverity.CRITICAL: 0.95,
        AlertSeverity.HIGH: 0.8,
        AlertSeverity.MEDIUM: 0.5,
        AlertSeverity.LOW: 0.25,
        AlertSeverity.INFO: 0.1
    }
    return severity_scores.get(severity, 0.5)
