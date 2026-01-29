"""
Threat Intelligence API Router - IOC management, feeds, and enrichment.
"""

from datetime import datetime
from typing import Optional, List, Dict, Any
from uuid import uuid4
from enum import Enum

from fastapi import APIRouter, HTTPException, Query, Path, Body
from pydantic import BaseModel, Field

router = APIRouter(prefix="/threat-intel", tags=["threat-intel"])


# ============================================================================
# Pydantic Models
# ============================================================================

class IOCType(str, Enum):
    IP_ADDRESS = "ip_address"
    DOMAIN = "domain"
    URL = "url"
    FILE_HASH_MD5 = "file_hash_md5"
    FILE_HASH_SHA1 = "file_hash_sha1"
    FILE_HASH_SHA256 = "file_hash_sha256"
    EMAIL = "email"
    CVE = "cve"
    USER_AGENT = "user_agent"
    MUTEX = "mutex"
    REGISTRY_KEY = "registry_key"
    FILE_PATH = "file_path"
    CERTIFICATE = "certificate"
    JA3 = "ja3"


class ThreatLevel(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    UNKNOWN = "unknown"


class IOCStatus(str, Enum):
    ACTIVE = "active"
    EXPIRED = "expired"
    REVOKED = "revoked"
    PENDING_REVIEW = "pending_review"


class FeedType(str, Enum):
    COMMERCIAL = "commercial"
    OPEN_SOURCE = "open_source"
    GOVERNMENT = "government"
    ISAC = "isac"
    INTERNAL = "internal"
    CUSTOM = "custom"


class IOCCreate(BaseModel):
    value: str = Field(..., min_length=1)
    ioc_type: IOCType
    threat_level: ThreatLevel = ThreatLevel.UNKNOWN
    source: str
    description: Optional[str] = None
    tags: Optional[List[str]] = None
    ttps: Optional[List[str]] = None
    campaigns: Optional[List[str]] = None
    threat_actors: Optional[List[str]] = None
    expires_at: Optional[datetime] = None
    confidence: float = Field(0.5, ge=0, le=1)
    metadata: Optional[Dict[str, Any]] = None


class IOCUpdate(BaseModel):
    threat_level: Optional[ThreatLevel] = None
    status: Optional[IOCStatus] = None
    description: Optional[str] = None
    tags: Optional[List[str]] = None
    ttps: Optional[List[str]] = None
    confidence: Optional[float] = Field(None, ge=0, le=1)
    expires_at: Optional[datetime] = None


class IOCResponse(BaseModel):
    id: str
    value: str
    ioc_type: IOCType
    threat_level: ThreatLevel
    status: IOCStatus
    source: str
    description: Optional[str]
    tags: List[str]
    ttps: List[str]
    campaigns: List[str]
    threat_actors: List[str]
    confidence: float
    first_seen: datetime
    last_seen: datetime
    expires_at: Optional[datetime]
    sightings_count: int
    related_iocs: List[str]
    enrichment: Dict[str, Any]
    metadata: Dict[str, Any]


class IOCListResponse(BaseModel):
    iocs: List[IOCResponse]
    total: int
    page: int
    page_size: int


class FeedCreate(BaseModel):
    name: str = Field(..., min_length=3, max_length=200)
    feed_type: FeedType
    url: Optional[str] = None
    description: Optional[str] = None
    format: str = Field("stix", pattern="^(stix|csv|json|taxii|misp)$")
    polling_interval_minutes: int = Field(60, ge=5)
    enabled: bool = True
    authentication: Optional[Dict[str, str]] = None
    filters: Optional[Dict[str, Any]] = None


class FeedResponse(BaseModel):
    id: str
    name: str
    feed_type: FeedType
    url: Optional[str]
    description: Optional[str]
    format: str
    polling_interval_minutes: int
    enabled: bool
    last_polled: Optional[datetime]
    last_success: Optional[datetime]
    ioc_count: int
    error_count: int
    status: str
    created_at: datetime


class EnrichmentRequest(BaseModel):
    indicator: str
    indicator_type: Optional[IOCType] = None
    sources: Optional[List[str]] = None
    include_related: bool = True


class EnrichmentResponse(BaseModel):
    indicator: str
    indicator_type: IOCType
    is_malicious: bool
    threat_level: ThreatLevel
    confidence: float
    sources_checked: List[str]
    enrichment_data: Dict[str, Any]
    related_indicators: List[Dict[str, Any]]
    ttps: List[str]
    campaigns: List[str]
    threat_actors: List[str]
    recommendations: List[str]


class ThreatReport(BaseModel):
    id: str
    title: str
    summary: str
    threat_actors: List[str]
    campaigns: List[str]
    ttps: List[str]
    ioc_count: int
    severity: str
    published_at: datetime
    source: str


class ThreatStatistics(BaseModel):
    total_iocs: int
    active_iocs: int
    by_type: Dict[str, int]
    by_threat_level: Dict[str, int]
    feeds_active: int
    feeds_total: int
    iocs_added_24h: int
    iocs_added_7d: int
    top_campaigns: List[Dict[str, Any]]
    top_threat_actors: List[Dict[str, Any]]


# ============================================================================
# In-Memory Storage
# ============================================================================

_iocs_store: Dict[str, Dict[str, Any]] = {}
_feeds_store: Dict[str, Dict[str, Any]] = {}
_reports_store: Dict[str, Dict[str, Any]] = {}


def _create_ioc_response(ioc: Dict[str, Any]) -> IOCResponse:
    """Convert internal IOC data to response model."""
    return IOCResponse(
        id=ioc["id"],
        value=ioc["value"],
        ioc_type=ioc["ioc_type"],
        threat_level=ioc["threat_level"],
        status=ioc["status"],
        source=ioc["source"],
        description=ioc.get("description"),
        tags=ioc.get("tags", []),
        ttps=ioc.get("ttps", []),
        campaigns=ioc.get("campaigns", []),
        threat_actors=ioc.get("threat_actors", []),
        confidence=ioc.get("confidence", 0.5),
        first_seen=ioc["first_seen"],
        last_seen=ioc["last_seen"],
        expires_at=ioc.get("expires_at"),
        sightings_count=ioc.get("sightings_count", 1),
        related_iocs=ioc.get("related_iocs", []),
        enrichment=ioc.get("enrichment", {}),
        metadata=ioc.get("metadata", {})
    )


# ============================================================================
# IOC Endpoints
# ============================================================================

@router.post("/iocs", response_model=IOCResponse, status_code=201)
async def create_ioc(ioc: IOCCreate):
    """
    Create a new Indicator of Compromise (IOC).
    
    IOCs can include IP addresses, domains, file hashes, URLs,
    and other indicator types used for threat detection.
    """
    ioc_id = f"IOC-{uuid4().hex[:12].upper()}"
    now = datetime.utcnow()
    
    ioc_data = {
        "id": ioc_id,
        "value": ioc.value,
        "ioc_type": ioc.ioc_type,
        "threat_level": ioc.threat_level,
        "status": IOCStatus.ACTIVE,
        "source": ioc.source,
        "description": ioc.description,
        "tags": ioc.tags or [],
        "ttps": ioc.ttps or [],
        "campaigns": ioc.campaigns or [],
        "threat_actors": ioc.threat_actors or [],
        "confidence": ioc.confidence,
        "first_seen": now,
        "last_seen": now,
        "expires_at": ioc.expires_at,
        "sightings_count": 1,
        "related_iocs": [],
        "enrichment": {},
        "metadata": ioc.metadata or {}
    }
    
    _iocs_store[ioc_id] = ioc_data
    
    return _create_ioc_response(ioc_data)


@router.post("/iocs/bulk", response_model=Dict[str, Any], status_code=201)
async def bulk_create_iocs(iocs: List[IOCCreate]):
    """Bulk create multiple IOCs at once."""
    created = []
    errors = []
    now = datetime.utcnow()
    
    for idx, ioc in enumerate(iocs):
        try:
            ioc_id = f"IOC-{uuid4().hex[:12].upper()}"
            ioc_data = {
                "id": ioc_id,
                "value": ioc.value,
                "ioc_type": ioc.ioc_type,
                "threat_level": ioc.threat_level,
                "status": IOCStatus.ACTIVE,
                "source": ioc.source,
                "description": ioc.description,
                "tags": ioc.tags or [],
                "ttps": ioc.ttps or [],
                "campaigns": ioc.campaigns or [],
                "threat_actors": ioc.threat_actors or [],
                "confidence": ioc.confidence,
                "first_seen": now,
                "last_seen": now,
                "expires_at": ioc.expires_at,
                "sightings_count": 1,
                "related_iocs": [],
                "enrichment": {},
                "metadata": ioc.metadata or {}
            }
            _iocs_store[ioc_id] = ioc_data
            created.append(ioc_id)
        except Exception as e:
            errors.append({"index": idx, "error": str(e)})
    
    return {
        "created_count": len(created),
        "created_ids": created,
        "error_count": len(errors),
        "errors": errors
    }


@router.get("/iocs", response_model=IOCListResponse)
async def list_iocs(
    page: int = Query(1, ge=1),
    page_size: int = Query(100, ge=1, le=1000),
    ioc_type: Optional[IOCType] = None,
    threat_level: Optional[ThreatLevel] = None,
    status: Optional[IOCStatus] = None,
    source: Optional[str] = None,
    tag: Optional[str] = None,
    campaign: Optional[str] = None,
    threat_actor: Optional[str] = None,
    search: Optional[str] = None,
    min_confidence: float = Query(0, ge=0, le=1),
    first_seen_after: Optional[datetime] = None
):
    """List IOCs with comprehensive filtering."""
    iocs = list(_iocs_store.values())
    
    # Apply filters
    if ioc_type:
        iocs = [i for i in iocs if i["ioc_type"] == ioc_type]
    if threat_level:
        iocs = [i for i in iocs if i["threat_level"] == threat_level]
    if status:
        iocs = [i for i in iocs if i["status"] == status]
    if source:
        iocs = [i for i in iocs if i["source"] == source]
    if tag:
        iocs = [i for i in iocs if tag in i.get("tags", [])]
    if campaign:
        iocs = [i for i in iocs if campaign in i.get("campaigns", [])]
    if threat_actor:
        iocs = [i for i in iocs if threat_actor in i.get("threat_actors", [])]
    if search:
        search_lower = search.lower()
        iocs = [i for i in iocs if search_lower in i["value"].lower()]
    if min_confidence > 0:
        iocs = [i for i in iocs if i.get("confidence", 0) >= min_confidence]
    if first_seen_after:
        iocs = [i for i in iocs if i["first_seen"] >= first_seen_after]
    
    # Sort by threat level and last seen
    threat_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "unknown": 4}
    iocs.sort(key=lambda x: (threat_order.get(x["threat_level"].value, 5), x["last_seen"]), reverse=True)
    
    # Paginate
    total = len(iocs)
    start = (page - 1) * page_size
    end = start + page_size
    
    return IOCListResponse(
        iocs=[_create_ioc_response(i) for i in iocs[start:end]],
        total=total,
        page=page,
        page_size=page_size
    )


@router.get("/iocs/search", response_model=List[IOCResponse])
async def search_ioc(value: str = Query(..., min_length=1)):
    """
    Search for a specific IOC value.
    
    Returns all IOCs that exactly match or contain the search value.
    """
    results = []
    value_lower = value.lower()
    
    for ioc in _iocs_store.values():
        if value_lower == ioc["value"].lower() or value_lower in ioc["value"].lower():
            results.append(_create_ioc_response(ioc))
    
    return results


@router.get("/iocs/{ioc_id}", response_model=IOCResponse)
async def get_ioc(ioc_id: str = Path(..., pattern="^IOC-[A-F0-9]{12}$")):
    """Get a specific IOC by ID."""
    if ioc_id not in _iocs_store:
        raise HTTPException(status_code=404, detail=f"IOC {ioc_id} not found")
    
    return _create_ioc_response(_iocs_store[ioc_id])


@router.patch("/iocs/{ioc_id}", response_model=IOCResponse)
async def update_ioc(
    ioc_id: str = Path(..., pattern="^IOC-[A-F0-9]{12}$"),
    update: IOCUpdate = Body(...)
):
    """Update an existing IOC."""
    if ioc_id not in _iocs_store:
        raise HTTPException(status_code=404, detail=f"IOC {ioc_id} not found")
    
    ioc_data = _iocs_store[ioc_id]
    
    update_dict = update.model_dump(exclude_unset=True)
    for key, value in update_dict.items():
        if value is not None:
            ioc_data[key] = value
    
    ioc_data["last_seen"] = datetime.utcnow()
    
    return _create_ioc_response(ioc_data)


@router.delete("/iocs/{ioc_id}", status_code=204)
async def delete_ioc(ioc_id: str = Path(..., pattern="^IOC-[A-F0-9]{12}$")):
    """Delete an IOC."""
    if ioc_id not in _iocs_store:
        raise HTTPException(status_code=404, detail=f"IOC {ioc_id} not found")
    
    del _iocs_store[ioc_id]


@router.post("/iocs/{ioc_id}/sighting", response_model=IOCResponse)
async def record_sighting(
    ioc_id: str = Path(..., pattern="^IOC-[A-F0-9]{12}$"),
    source: str = Body(...),
    context: Optional[Dict[str, Any]] = Body(None)
):
    """Record a sighting of an IOC in the environment."""
    if ioc_id not in _iocs_store:
        raise HTTPException(status_code=404, detail=f"IOC {ioc_id} not found")
    
    ioc_data = _iocs_store[ioc_id]
    ioc_data["sightings_count"] = ioc_data.get("sightings_count", 0) + 1
    ioc_data["last_seen"] = datetime.utcnow()
    
    # Store sighting in metadata
    sightings = ioc_data.get("metadata", {}).get("sightings", [])
    sightings.append({
        "timestamp": datetime.utcnow().isoformat(),
        "source": source,
        "context": context
    })
    ioc_data.setdefault("metadata", {})["sightings"] = sightings[-100:]  # Keep last 100
    
    return _create_ioc_response(ioc_data)


# ============================================================================
# Enrichment Endpoints
# ============================================================================

@router.post("/enrich", response_model=EnrichmentResponse)
async def enrich_indicator(request: EnrichmentRequest):
    """
    Enrich an indicator with threat intelligence from multiple sources.
    
    Queries internal IOC database and external feeds to provide
    comprehensive threat context for an indicator.
    """
    import random
    
    # Detect indicator type if not provided
    indicator_type = request.indicator_type
    if not indicator_type:
        indicator_type = _detect_indicator_type(request.indicator)
    
    # Check internal database
    internal_match = None
    for ioc in _iocs_store.values():
        if ioc["value"].lower() == request.indicator.lower():
            internal_match = ioc
            break
    
    # Simulate enrichment from external sources
    sources_checked = request.sources or ["internal", "virustotal", "alienvault", "shodan"]
    
    is_malicious = internal_match is not None or random.random() > 0.7
    
    enrichment_data = {
        "internal_database": {
            "found": internal_match is not None,
            "ioc_id": internal_match["id"] if internal_match else None
        },
        "reputation_score": random.uniform(0, 100) if is_malicious else random.uniform(60, 100),
        "first_seen_public": (datetime.utcnow().isoformat() if is_malicious else None),
        "geolocation": {"country": "Unknown", "asn": "Unknown"} if indicator_type == IOCType.IP_ADDRESS else None,
        "ssl_certificate": None,
        "whois": None,
        "dns_records": [] if indicator_type == IOCType.DOMAIN else None
    }
    
    related = []
    if request.include_related and is_malicious:
        related = [
            {"type": "ip_address", "value": f"192.168.{random.randint(1,254)}.{random.randint(1,254)}", "relationship": "connected_to"},
            {"type": "domain", "value": f"malware-c2-{random.randint(100,999)}.example.com", "relationship": "resolved_from"}
        ]
    
    threat_level = ThreatLevel.HIGH if is_malicious else ThreatLevel.LOW
    if internal_match:
        threat_level = internal_match["threat_level"]
    
    recommendations = []
    if is_malicious:
        recommendations = [
            "Block this indicator at perimeter",
            "Search for historical connections to this indicator",
            "Review affected systems for compromise indicators"
        ]
    
    return EnrichmentResponse(
        indicator=request.indicator,
        indicator_type=indicator_type,
        is_malicious=is_malicious,
        threat_level=threat_level,
        confidence=internal_match["confidence"] if internal_match else random.uniform(0.5, 0.9),
        sources_checked=sources_checked,
        enrichment_data=enrichment_data,
        related_indicators=related,
        ttps=internal_match.get("ttps", []) if internal_match else [],
        campaigns=internal_match.get("campaigns", []) if internal_match else [],
        threat_actors=internal_match.get("threat_actors", []) if internal_match else [],
        recommendations=recommendations
    )


@router.post("/enrich/bulk", response_model=List[EnrichmentResponse])
async def bulk_enrich(indicators: List[str] = Body(..., max_length=100)):
    """Bulk enrich multiple indicators."""
    results = []
    for indicator in indicators:
        request = EnrichmentRequest(indicator=indicator)
        result = await enrich_indicator(request)
        results.append(result)
    return results


# ============================================================================
# Feed Management Endpoints
# ============================================================================

@router.post("/feeds", response_model=FeedResponse, status_code=201)
async def create_feed(feed: FeedCreate):
    """Create a new threat intelligence feed."""
    feed_id = f"FEED-{uuid4().hex[:8].upper()}"
    now = datetime.utcnow()
    
    feed_data = {
        "id": feed_id,
        "name": feed.name,
        "feed_type": feed.feed_type,
        "url": feed.url,
        "description": feed.description,
        "format": feed.format,
        "polling_interval_minutes": feed.polling_interval_minutes,
        "enabled": feed.enabled,
        "authentication": feed.authentication,
        "filters": feed.filters,
        "last_polled": None,
        "last_success": None,
        "ioc_count": 0,
        "error_count": 0,
        "status": "configured",
        "created_at": now
    }
    
    _feeds_store[feed_id] = feed_data
    
    return FeedResponse(**feed_data)


@router.get("/feeds", response_model=List[FeedResponse])
async def list_feeds(
    feed_type: Optional[FeedType] = None,
    enabled: Optional[bool] = None
):
    """List all configured threat intelligence feeds."""
    feeds = list(_feeds_store.values())
    
    if feed_type:
        feeds = [f for f in feeds if f["feed_type"] == feed_type]
    if enabled is not None:
        feeds = [f for f in feeds if f["enabled"] == enabled]
    
    return [FeedResponse(**f) for f in feeds]


@router.get("/feeds/{feed_id}", response_model=FeedResponse)
async def get_feed(feed_id: str = Path(..., pattern="^FEED-[A-F0-9]{8}$")):
    """Get a specific feed by ID."""
    if feed_id not in _feeds_store:
        raise HTTPException(status_code=404, detail=f"Feed {feed_id} not found")
    
    return FeedResponse(**_feeds_store[feed_id])


@router.patch("/feeds/{feed_id}", response_model=FeedResponse)
async def update_feed(
    feed_id: str = Path(..., pattern="^FEED-[A-F0-9]{8}$"),
    enabled: Optional[bool] = Body(None),
    polling_interval_minutes: Optional[int] = Body(None),
    filters: Optional[Dict[str, Any]] = Body(None)
):
    """Update feed configuration."""
    if feed_id not in _feeds_store:
        raise HTTPException(status_code=404, detail=f"Feed {feed_id} not found")
    
    feed_data = _feeds_store[feed_id]
    
    if enabled is not None:
        feed_data["enabled"] = enabled
    if polling_interval_minutes is not None:
        feed_data["polling_interval_minutes"] = polling_interval_minutes
    if filters is not None:
        feed_data["filters"] = filters
    
    return FeedResponse(**feed_data)


@router.delete("/feeds/{feed_id}", status_code=204)
async def delete_feed(feed_id: str = Path(..., pattern="^FEED-[A-F0-9]{8}$")):
    """Delete a feed."""
    if feed_id not in _feeds_store:
        raise HTTPException(status_code=404, detail=f"Feed {feed_id} not found")
    
    del _feeds_store[feed_id]


@router.post("/feeds/{feed_id}/poll", response_model=Dict[str, Any])
async def poll_feed(feed_id: str = Path(..., pattern="^FEED-[A-F0-9]{8}$")):
    """Manually trigger a feed poll."""
    if feed_id not in _feeds_store:
        raise HTTPException(status_code=404, detail=f"Feed {feed_id} not found")
    
    import random
    
    feed_data = _feeds_store[feed_id]
    now = datetime.utcnow()
    
    # Simulate polling
    new_iocs = random.randint(0, 50)
    updated_iocs = random.randint(0, 20)
    
    feed_data["last_polled"] = now
    feed_data["last_success"] = now
    feed_data["ioc_count"] = feed_data.get("ioc_count", 0) + new_iocs
    feed_data["status"] = "active"
    
    return {
        "feed_id": feed_id,
        "polled_at": now.isoformat(),
        "status": "success",
        "new_iocs": new_iocs,
        "updated_iocs": updated_iocs,
        "duration_seconds": random.uniform(1, 10)
    }


# ============================================================================
# Threat Reports Endpoints
# ============================================================================

@router.get("/reports", response_model=List[ThreatReport])
async def list_threat_reports(
    severity: Optional[str] = None,
    threat_actor: Optional[str] = None,
    campaign: Optional[str] = None,
    limit: int = Query(20, ge=1, le=100)
):
    """List threat intelligence reports."""
    import random
    
    # Generate sample reports
    reports = [
        ThreatReport(
            id=f"RPT-{uuid4().hex[:8].upper()}",
            title="APT Group Targeting Financial Sector",
            summary="Analysis of recent campaign targeting financial institutions with spear-phishing",
            threat_actors=["APT41", "FIN7"],
            campaigns=["Operation GoldRush"],
            ttps=["T1566.001", "T1053.005", "T1078"],
            ioc_count=156,
            severity="high",
            published_at=datetime.utcnow(),
            source="Internal Research"
        ),
        ThreatReport(
            id=f"RPT-{uuid4().hex[:8].upper()}",
            title="Ransomware Evolution: New Variant Analysis",
            summary="Technical analysis of emerging ransomware variant with advanced evasion",
            threat_actors=["LockBit", "Unknown"],
            campaigns=["RansomCloud 2024"],
            ttps=["T1486", "T1490", "T1027"],
            ioc_count=89,
            severity="critical",
            published_at=datetime.utcnow(),
            source="Threat Intel Feed"
        )
    ]
    
    if severity:
        reports = [r for r in reports if r.severity == severity]
    if threat_actor:
        reports = [r for r in reports if threat_actor in r.threat_actors]
    if campaign:
        reports = [r for r in reports if campaign in r.campaigns]
    
    return reports[:limit]


@router.get("/reports/{report_id}", response_model=Dict[str, Any])
async def get_threat_report(report_id: str):
    """Get detailed threat report."""
    return {
        "id": report_id,
        "title": "Sample Threat Report",
        "executive_summary": "Comprehensive analysis of threat activity...",
        "threat_actors": ["APT41"],
        "campaigns": ["Operation Sample"],
        "ttps": [
            {"technique_id": "T1566.001", "name": "Spearphishing Attachment", "usage": "Initial access via malicious documents"},
            {"technique_id": "T1053.005", "name": "Scheduled Task", "usage": "Persistence mechanism"}
        ],
        "iocs": [],
        "recommendations": [
            "Implement email filtering for suspicious attachments",
            "Monitor for scheduled task creation",
            "Deploy endpoint detection rules"
        ],
        "references": [],
        "published_at": datetime.utcnow().isoformat(),
        "updated_at": datetime.utcnow().isoformat()
    }


# ============================================================================
# Statistics Endpoints
# ============================================================================

@router.get("/statistics", response_model=ThreatStatistics)
async def get_threat_statistics():
    """Get threat intelligence statistics."""
    import random
    from datetime import timedelta
    
    iocs = list(_iocs_store.values())
    feeds = list(_feeds_store.values())
    now = datetime.utcnow()
    
    # Count by type
    by_type = {}
    for ioc_type in IOCType:
        by_type[ioc_type.value] = sum(1 for i in iocs if i["ioc_type"] == ioc_type)
    
    # Count by threat level
    by_threat_level = {}
    for level in ThreatLevel:
        by_threat_level[level.value] = sum(1 for i in iocs if i["threat_level"] == level)
    
    # Time-based counts
    iocs_24h = sum(1 for i in iocs if (now - i["first_seen"]).total_seconds() < 86400)
    iocs_7d = sum(1 for i in iocs if (now - i["first_seen"]).total_seconds() < 604800)
    
    # Campaign counts
    campaign_counts: Dict[str, int] = {}
    for ioc in iocs:
        for campaign in ioc.get("campaigns", []):
            campaign_counts[campaign] = campaign_counts.get(campaign, 0) + 1
    top_campaigns = sorted(
        [{"campaign": k, "count": v} for k, v in campaign_counts.items()],
        key=lambda x: x["count"],
        reverse=True
    )[:5]
    
    # Threat actor counts
    actor_counts: Dict[str, int] = {}
    for ioc in iocs:
        for actor in ioc.get("threat_actors", []):
            actor_counts[actor] = actor_counts.get(actor, 0) + 1
    top_actors = sorted(
        [{"threat_actor": k, "count": v} for k, v in actor_counts.items()],
        key=lambda x: x["count"],
        reverse=True
    )[:5]
    
    return ThreatStatistics(
        total_iocs=len(iocs),
        active_iocs=sum(1 for i in iocs if i["status"] == IOCStatus.ACTIVE),
        by_type=by_type,
        by_threat_level=by_threat_level,
        feeds_active=sum(1 for f in feeds if f["enabled"]),
        feeds_total=len(feeds),
        iocs_added_24h=iocs_24h,
        iocs_added_7d=iocs_7d,
        top_campaigns=top_campaigns,
        top_threat_actors=top_actors
    )


# ============================================================================
# MITRE ATT&CK Endpoints
# ============================================================================

@router.get("/mitre/techniques", response_model=List[Dict[str, Any]])
async def list_mitre_techniques(
    tactic: Optional[str] = None,
    search: Optional[str] = None
):
    """List MITRE ATT&CK techniques with optional filtering."""
    techniques = [
        {"id": "T1566", "name": "Phishing", "tactic": "initial-access", "description": "Adversaries may send phishing messages to gain access"},
        {"id": "T1566.001", "name": "Spearphishing Attachment", "tactic": "initial-access", "description": "Malicious attachments in targeted emails"},
        {"id": "T1053", "name": "Scheduled Task/Job", "tactic": "persistence", "description": "Abuse task scheduling for persistence"},
        {"id": "T1078", "name": "Valid Accounts", "tactic": "persistence", "description": "Use of legitimate credentials"},
        {"id": "T1486", "name": "Data Encrypted for Impact", "tactic": "impact", "description": "Encrypt data to disrupt availability"},
        {"id": "T1027", "name": "Obfuscated Files or Information", "tactic": "defense-evasion", "description": "Obfuscate content to evade detection"}
    ]
    
    if tactic:
        techniques = [t for t in techniques if t["tactic"] == tactic]
    if search:
        search_lower = search.lower()
        techniques = [t for t in techniques if search_lower in t["name"].lower() or search_lower in t["id"].lower()]
    
    return techniques


@router.get("/mitre/techniques/{technique_id}/iocs", response_model=List[IOCResponse])
async def get_iocs_by_technique(technique_id: str):
    """Get IOCs associated with a specific MITRE technique."""
    iocs = [i for i in _iocs_store.values() if technique_id in i.get("ttps", [])]
    return [_create_ioc_response(i) for i in iocs]


# ============================================================================
# Helper Functions
# ============================================================================

def _detect_indicator_type(indicator: str) -> IOCType:
    """Attempt to detect the type of an indicator."""
    import re
    
    # IP address pattern
    ip_pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
    if re.match(ip_pattern, indicator):
        return IOCType.IP_ADDRESS
    
    # MD5 hash
    if re.match(r'^[a-fA-F0-9]{32}$', indicator):
        return IOCType.FILE_HASH_MD5
    
    # SHA1 hash
    if re.match(r'^[a-fA-F0-9]{40}$', indicator):
        return IOCType.FILE_HASH_SHA1
    
    # SHA256 hash
    if re.match(r'^[a-fA-F0-9]{64}$', indicator):
        return IOCType.FILE_HASH_SHA256
    
    # URL
    if indicator.startswith(('http://', 'https://')):
        return IOCType.URL
    
    # Email
    if '@' in indicator and '.' in indicator:
        return IOCType.EMAIL
    
    # CVE
    if indicator.upper().startswith('CVE-'):
        return IOCType.CVE
    
    # Default to domain
    return IOCType.DOMAIN
