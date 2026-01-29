"""
Hunting API Routes - Proactive Threat Hunting Operations
"""
from fastapi import APIRouter, HTTPException, Depends, Query, BackgroundTasks
from pydantic import BaseModel, Field
from typing import Optional, List, Dict, Any
from datetime import datetime
from enum import Enum
import uuid

router = APIRouter(prefix="/hunting", tags=["Threat Hunting"])


# ============================================================================
# Enums
# ============================================================================

class HuntStatus(str, Enum):
    DRAFT = "draft"
    SCHEDULED = "scheduled"
    IN_PROGRESS = "in_progress"
    PAUSED = "paused"
    COMPLETED = "completed"
    CANCELLED = "cancelled"


class HypothesisStatus(str, Enum):
    PROPOSED = "proposed"
    TESTING = "testing"
    CONFIRMED = "confirmed"
    REFUTED = "refuted"
    INCONCLUSIVE = "inconclusive"


class DataSourceType(str, Enum):
    EDR = "edr"
    SIEM = "siem"
    NETWORK = "network"
    FIREWALL = "firewall"
    PROXY = "proxy"
    DNS = "dns"
    CLOUD = "cloud"
    IDENTITY = "identity"
    EMAIL = "email"
    ENDPOINT = "endpoint"


class TechniqueCategory(str, Enum):
    INITIAL_ACCESS = "initial_access"
    EXECUTION = "execution"
    PERSISTENCE = "persistence"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    DEFENSE_EVASION = "defense_evasion"
    CREDENTIAL_ACCESS = "credential_access"
    DISCOVERY = "discovery"
    LATERAL_MOVEMENT = "lateral_movement"
    COLLECTION = "collection"
    COMMAND_AND_CONTROL = "command_and_control"
    EXFILTRATION = "exfiltration"
    IMPACT = "impact"


# ============================================================================
# Request/Response Models
# ============================================================================

class HypothesisCreate(BaseModel):
    title: str = Field(..., min_length=5, max_length=200)
    description: str = Field(..., min_length=20)
    threat_actor: Optional[str] = None
    mitre_techniques: List[str] = Field(default_factory=list)
    indicators: List[str] = Field(default_factory=list)
    data_sources_required: List[DataSourceType] = Field(default_factory=list)
    priority: int = Field(default=3, ge=1, le=5)
    tags: List[str] = Field(default_factory=list)


class HypothesisResponse(BaseModel):
    hypothesis_id: str
    title: str
    description: str
    threat_actor: Optional[str]
    mitre_techniques: List[str]
    indicators: List[str]
    data_sources_required: List[DataSourceType]
    status: HypothesisStatus
    priority: int
    confidence_score: float
    created_at: datetime
    updated_at: datetime
    created_by: str
    test_results: List[Dict[str, Any]]
    findings_count: int
    tags: List[str]


class HuntCreate(BaseModel):
    name: str = Field(..., min_length=3, max_length=100)
    description: str
    hypothesis_ids: List[str] = Field(default_factory=list)
    scope: Dict[str, Any] = Field(default_factory=dict)
    data_sources: List[DataSourceType] = Field(default_factory=list)
    queries: List[Dict[str, Any]] = Field(default_factory=list)
    schedule: Optional[Dict[str, Any]] = None
    time_range_hours: int = Field(default=24, ge=1, le=720)
    priority: int = Field(default=3, ge=1, le=5)
    tags: List[str] = Field(default_factory=list)


class HuntResponse(BaseModel):
    hunt_id: str
    name: str
    description: str
    hypothesis_ids: List[str]
    scope: Dict[str, Any]
    data_sources: List[DataSourceType]
    queries: List[Dict[str, Any]]
    status: HuntStatus
    schedule: Optional[Dict[str, Any]]
    time_range_hours: int
    priority: int
    created_at: datetime
    started_at: Optional[datetime]
    completed_at: Optional[datetime]
    created_by: str
    findings: List[Dict[str, Any]]
    findings_count: int
    events_analyzed: int
    coverage_score: float
    tags: List[str]


class QueryCreate(BaseModel):
    name: str = Field(..., min_length=3, max_length=100)
    description: str
    query_type: str = Field(..., pattern="^(kql|spl|sql|eql|sigma|yara)$")
    query_text: str = Field(..., min_length=10)
    data_source: DataSourceType
    mitre_techniques: List[str] = Field(default_factory=list)
    tags: List[str] = Field(default_factory=list)


class QueryResponse(BaseModel):
    query_id: str
    name: str
    description: str
    query_type: str
    query_text: str
    data_source: DataSourceType
    mitre_techniques: List[str]
    created_at: datetime
    updated_at: datetime
    created_by: str
    executions_count: int
    findings_count: int
    avg_execution_time_ms: float
    tags: List[str]


class FindingCreate(BaseModel):
    hunt_id: str
    title: str = Field(..., min_length=5)
    description: str
    severity: str = Field(..., pattern="^(critical|high|medium|low|informational)$")
    evidence: List[Dict[str, Any]] = Field(default_factory=list)
    affected_assets: List[str] = Field(default_factory=list)
    mitre_techniques: List[str] = Field(default_factory=list)
    recommendations: List[str] = Field(default_factory=list)
    iocs: List[Dict[str, Any]] = Field(default_factory=list)


class FindingResponse(BaseModel):
    finding_id: str
    hunt_id: str
    title: str
    description: str
    severity: str
    evidence: List[Dict[str, Any]]
    affected_assets: List[str]
    mitre_techniques: List[str]
    recommendations: List[str]
    iocs: List[Dict[str, Any]]
    status: str
    created_at: datetime
    reviewed_by: Optional[str]
    reviewed_at: Optional[datetime]
    escalated: bool
    escalation_id: Optional[str]


class TechniqueAnalysis(BaseModel):
    technique_id: str
    technique_name: str
    category: TechniqueCategory
    detection_coverage: float
    hunt_coverage: float
    findings_count: int
    last_hunted: Optional[datetime]
    recommended_queries: List[str]


# ============================================================================
# In-Memory Storage
# ============================================================================

_hypotheses: Dict[str, Dict[str, Any]] = {}
_hunts: Dict[str, Dict[str, Any]] = {}
_queries: Dict[str, Dict[str, Any]] = {}
_findings: Dict[str, Dict[str, Any]] = {}

# Initialize default hunting queries
_default_queries = [
    {
        "query_id": "hq-001",
        "name": "Suspicious PowerShell Execution",
        "description": "Detect encoded PowerShell commands and suspicious execution patterns",
        "query_type": "kql",
        "query_text": """DeviceProcessEvents
| where FileName =~ "powershell.exe" or FileName =~ "pwsh.exe"
| where ProcessCommandLine has_any ("-enc", "-encodedcommand", "-e ", "bypass", "hidden", "-nop")
| project Timestamp, DeviceName, AccountName, ProcessCommandLine, InitiatingProcessFileName""",
        "data_source": DataSourceType.EDR,
        "mitre_techniques": ["T1059.001", "T1027"],
        "created_at": datetime.utcnow(),
        "updated_at": datetime.utcnow(),
        "created_by": "system",
        "executions_count": 0,
        "findings_count": 0,
        "avg_execution_time_ms": 0.0,
        "tags": ["powershell", "execution", "evasion"]
    },
    {
        "query_id": "hq-002",
        "name": "Lateral Movement via WMI",
        "description": "Detect WMI-based lateral movement attempts",
        "query_type": "kql",
        "query_text": """DeviceProcessEvents
| where InitiatingProcessFileName =~ "wmiprvse.exe"
| where FileName in~ ("cmd.exe", "powershell.exe", "mshta.exe", "rundll32.exe")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine""",
        "data_source": DataSourceType.EDR,
        "mitre_techniques": ["T1047", "T1021.006"],
        "created_at": datetime.utcnow(),
        "updated_at": datetime.utcnow(),
        "created_by": "system",
        "executions_count": 0,
        "findings_count": 0,
        "avg_execution_time_ms": 0.0,
        "tags": ["wmi", "lateral-movement"]
    },
    {
        "query_id": "hq-003",
        "name": "Credential Dumping Indicators",
        "description": "Detect potential credential dumping activities",
        "query_type": "kql",
        "query_text": """DeviceProcessEvents
| where FileName in~ ("mimikatz.exe", "procdump.exe", "comsvcs.dll")
    or ProcessCommandLine has_any ("sekurlsa", "lsadump", "minidump", "MiniDumpWriteDump")
    or ProcessCommandLine has "lsass"
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine""",
        "data_source": DataSourceType.EDR,
        "mitre_techniques": ["T1003.001", "T1003.003"],
        "created_at": datetime.utcnow(),
        "updated_at": datetime.utcnow(),
        "created_by": "system",
        "executions_count": 0,
        "findings_count": 0,
        "avg_execution_time_ms": 0.0,
        "tags": ["credentials", "mimikatz", "lsass"]
    },
    {
        "query_id": "hq-004",
        "name": "Suspicious DNS Queries",
        "description": "Detect DNS tunneling and suspicious domain patterns",
        "query_type": "kql",
        "query_text": """DnsEvents
| where QueryType in ("TXT", "NULL", "CNAME")
| extend SubdomainLength = strlen(tostring(split(Name, ".")[0]))
| where SubdomainLength > 30 or Name matches regex @"^[a-z0-9]{20,}\."
| summarize QueryCount=count() by Name, ClientIP, bin(TimeGenerated, 1h)
| where QueryCount > 10""",
        "data_source": DataSourceType.DNS,
        "mitre_techniques": ["T1071.004", "T1048.003"],
        "created_at": datetime.utcnow(),
        "updated_at": datetime.utcnow(),
        "created_by": "system",
        "executions_count": 0,
        "findings_count": 0,
        "avg_execution_time_ms": 0.0,
        "tags": ["dns", "tunneling", "c2"]
    },
    {
        "query_id": "hq-005",
        "name": "Scheduled Task Persistence",
        "description": "Detect malicious scheduled task creation",
        "query_type": "kql",
        "query_text": """DeviceProcessEvents
| where FileName =~ "schtasks.exe"
| where ProcessCommandLine has "/create"
| where ProcessCommandLine has_any ("powershell", "cmd", "wscript", "mshta", "regsvr32")
| project Timestamp, DeviceName, AccountName, ProcessCommandLine""",
        "data_source": DataSourceType.EDR,
        "mitre_techniques": ["T1053.005"],
        "created_at": datetime.utcnow(),
        "updated_at": datetime.utcnow(),
        "created_by": "system",
        "executions_count": 0,
        "findings_count": 0,
        "avg_execution_time_ms": 0.0,
        "tags": ["persistence", "scheduled-task"]
    },
    {
        "query_id": "hq-006",
        "name": "Anomalous Outbound Traffic",
        "description": "Detect unusual outbound connections to rare destinations",
        "query_type": "spl",
        "query_text": """index=firewall action=allowed direction=outbound
| stats count by src_ip, dest_ip, dest_port
| eventstats avg(count) as avg_count, stdev(count) as stdev_count by src_ip
| where count > avg_count + (3 * stdev_count)
| table src_ip, dest_ip, dest_port, count""",
        "data_source": DataSourceType.FIREWALL,
        "mitre_techniques": ["T1071", "T1041"],
        "created_at": datetime.utcnow(),
        "updated_at": datetime.utcnow(),
        "created_by": "system",
        "executions_count": 0,
        "findings_count": 0,
        "avg_execution_time_ms": 0.0,
        "tags": ["network", "exfiltration", "anomaly"]
    }
]

for q in _default_queries:
    _queries[q["query_id"]] = q

# Initialize default hypotheses
_default_hypotheses = [
    {
        "hypothesis_id": "hyp-001",
        "title": "APT Actor Using Living-off-the-Land Techniques",
        "description": "Advanced threat actors may be using legitimate system tools to evade detection while maintaining persistence and moving laterally through the network.",
        "threat_actor": None,
        "mitre_techniques": ["T1059.001", "T1047", "T1218", "T1053.005"],
        "indicators": ["Encoded PowerShell", "WMI remote execution", "Scheduled tasks with suspicious commands"],
        "data_sources_required": [DataSourceType.EDR, DataSourceType.SIEM],
        "status": HypothesisStatus.PROPOSED,
        "priority": 2,
        "confidence_score": 0.0,
        "created_at": datetime.utcnow(),
        "updated_at": datetime.utcnow(),
        "created_by": "system",
        "test_results": [],
        "findings_count": 0,
        "tags": ["apt", "lotl", "evasion"]
    },
    {
        "hypothesis_id": "hyp-002",
        "title": "Data Exfiltration via DNS Tunneling",
        "description": "Attackers may be using DNS queries to exfiltrate sensitive data or maintain command and control communications, bypassing traditional network security controls.",
        "threat_actor": None,
        "mitre_techniques": ["T1071.004", "T1048.003"],
        "indicators": ["Long DNS queries", "High volume TXT records", "Unusual subdomains"],
        "data_sources_required": [DataSourceType.DNS, DataSourceType.NETWORK],
        "status": HypothesisStatus.PROPOSED,
        "priority": 2,
        "confidence_score": 0.0,
        "created_at": datetime.utcnow(),
        "updated_at": datetime.utcnow(),
        "created_by": "system",
        "test_results": [],
        "findings_count": 0,
        "tags": ["dns", "exfiltration", "tunneling"]
    }
]

for h in _default_hypotheses:
    _hypotheses[h["hypothesis_id"]] = h


# ============================================================================
# Hypothesis Endpoints
# ============================================================================

@router.post("/hypotheses", response_model=HypothesisResponse, status_code=201)
async def create_hypothesis(request: HypothesisCreate):
    """Create a new hunting hypothesis."""
    hypothesis_id = f"hyp-{uuid.uuid4().hex[:8]}"
    now = datetime.utcnow()
    
    hypothesis = {
        "hypothesis_id": hypothesis_id,
        "title": request.title,
        "description": request.description,
        "threat_actor": request.threat_actor,
        "mitre_techniques": request.mitre_techniques,
        "indicators": request.indicators,
        "data_sources_required": request.data_sources_required,
        "status": HypothesisStatus.PROPOSED,
        "priority": request.priority,
        "confidence_score": 0.0,
        "created_at": now,
        "updated_at": now,
        "created_by": "api_user",
        "test_results": [],
        "findings_count": 0,
        "tags": request.tags
    }
    
    _hypotheses[hypothesis_id] = hypothesis
    return HypothesisResponse(**hypothesis)


@router.get("/hypotheses", response_model=List[HypothesisResponse])
async def list_hypotheses(
    status: Optional[HypothesisStatus] = None,
    threat_actor: Optional[str] = None,
    technique: Optional[str] = None,
    priority: Optional[int] = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0)
):
    """List hunting hypotheses."""
    hypotheses = list(_hypotheses.values())
    
    if status:
        hypotheses = [h for h in hypotheses if h["status"] == status]
    if threat_actor:
        hypotheses = [h for h in hypotheses if h["threat_actor"] and threat_actor.lower() in h["threat_actor"].lower()]
    if technique:
        hypotheses = [h for h in hypotheses if technique in h["mitre_techniques"]]
    if priority:
        hypotheses = [h for h in hypotheses if h["priority"] == priority]
    
    hypotheses.sort(key=lambda x: x["created_at"], reverse=True)
    
    return [HypothesisResponse(**h) for h in hypotheses[offset:offset + limit]]


@router.get("/hypotheses/{hypothesis_id}", response_model=HypothesisResponse)
async def get_hypothesis(hypothesis_id: str):
    """Get a specific hypothesis."""
    if hypothesis_id not in _hypotheses:
        raise HTTPException(status_code=404, detail=f"Hypothesis {hypothesis_id} not found")
    return HypothesisResponse(**_hypotheses[hypothesis_id])


@router.put("/hypotheses/{hypothesis_id}/status", response_model=HypothesisResponse)
async def update_hypothesis_status(hypothesis_id: str, status: HypothesisStatus, confidence_score: float = Query(default=0.0, ge=0.0, le=1.0)):
    """Update hypothesis status and confidence score."""
    if hypothesis_id not in _hypotheses:
        raise HTTPException(status_code=404, detail=f"Hypothesis {hypothesis_id} not found")
    
    hypothesis = _hypotheses[hypothesis_id]
    hypothesis["status"] = status
    hypothesis["confidence_score"] = confidence_score
    hypothesis["updated_at"] = datetime.utcnow()
    
    return HypothesisResponse(**hypothesis)


# ============================================================================
# Hunt Endpoints
# ============================================================================

@router.post("/hunts", response_model=HuntResponse, status_code=201)
async def create_hunt(request: HuntCreate):
    """Create a new threat hunt."""
    hunt_id = f"hunt-{uuid.uuid4().hex[:8]}"
    now = datetime.utcnow()
    
    hunt = {
        "hunt_id": hunt_id,
        "name": request.name,
        "description": request.description,
        "hypothesis_ids": request.hypothesis_ids,
        "scope": request.scope,
        "data_sources": request.data_sources,
        "queries": request.queries,
        "status": HuntStatus.DRAFT,
        "schedule": request.schedule,
        "time_range_hours": request.time_range_hours,
        "priority": request.priority,
        "created_at": now,
        "started_at": None,
        "completed_at": None,
        "created_by": "api_user",
        "findings": [],
        "findings_count": 0,
        "events_analyzed": 0,
        "coverage_score": 0.0,
        "tags": request.tags
    }
    
    _hunts[hunt_id] = hunt
    return HuntResponse(**hunt)


@router.get("/hunts", response_model=List[HuntResponse])
async def list_hunts(
    status: Optional[HuntStatus] = None,
    hypothesis_id: Optional[str] = None,
    data_source: Optional[DataSourceType] = None,
    priority: Optional[int] = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0)
):
    """List threat hunts."""
    hunts = list(_hunts.values())
    
    if status:
        hunts = [h for h in hunts if h["status"] == status]
    if hypothesis_id:
        hunts = [h for h in hunts if hypothesis_id in h["hypothesis_ids"]]
    if data_source:
        hunts = [h for h in hunts if data_source in h["data_sources"]]
    if priority:
        hunts = [h for h in hunts if h["priority"] == priority]
    
    hunts.sort(key=lambda x: x["created_at"], reverse=True)
    
    return [HuntResponse(**h) for h in hunts[offset:offset + limit]]


@router.get("/hunts/{hunt_id}", response_model=HuntResponse)
async def get_hunt(hunt_id: str):
    """Get a specific hunt."""
    if hunt_id not in _hunts:
        raise HTTPException(status_code=404, detail=f"Hunt {hunt_id} not found")
    return HuntResponse(**_hunts[hunt_id])


@router.post("/hunts/{hunt_id}/start", response_model=HuntResponse)
async def start_hunt(hunt_id: str, background_tasks: BackgroundTasks):
    """Start executing a hunt."""
    if hunt_id not in _hunts:
        raise HTTPException(status_code=404, detail=f"Hunt {hunt_id} not found")
    
    hunt = _hunts[hunt_id]
    
    if hunt["status"] == HuntStatus.IN_PROGRESS:
        raise HTTPException(status_code=400, detail="Hunt is already in progress")
    
    hunt["status"] = HuntStatus.IN_PROGRESS
    hunt["started_at"] = datetime.utcnow()
    
    # Update associated hypotheses
    for hyp_id in hunt["hypothesis_ids"]:
        if hyp_id in _hypotheses:
            _hypotheses[hyp_id]["status"] = HypothesisStatus.TESTING
    
    background_tasks.add_task(_execute_hunt, hunt_id)
    
    return HuntResponse(**hunt)


@router.post("/hunts/{hunt_id}/pause", response_model=HuntResponse)
async def pause_hunt(hunt_id: str):
    """Pause a running hunt."""
    if hunt_id not in _hunts:
        raise HTTPException(status_code=404, detail=f"Hunt {hunt_id} not found")
    
    hunt = _hunts[hunt_id]
    
    if hunt["status"] != HuntStatus.IN_PROGRESS:
        raise HTTPException(status_code=400, detail="Hunt is not in progress")
    
    hunt["status"] = HuntStatus.PAUSED
    
    return HuntResponse(**hunt)


@router.post("/hunts/{hunt_id}/complete", response_model=HuntResponse)
async def complete_hunt(hunt_id: str):
    """Mark a hunt as completed."""
    if hunt_id not in _hunts:
        raise HTTPException(status_code=404, detail=f"Hunt {hunt_id} not found")
    
    hunt = _hunts[hunt_id]
    hunt["status"] = HuntStatus.COMPLETED
    hunt["completed_at"] = datetime.utcnow()
    
    return HuntResponse(**hunt)


# ============================================================================
# Query Endpoints
# ============================================================================

@router.post("/queries", response_model=QueryResponse, status_code=201)
async def create_query(request: QueryCreate):
    """Create a new hunting query."""
    query_id = f"hq-{uuid.uuid4().hex[:8]}"
    now = datetime.utcnow()
    
    query = {
        "query_id": query_id,
        "name": request.name,
        "description": request.description,
        "query_type": request.query_type,
        "query_text": request.query_text,
        "data_source": request.data_source,
        "mitre_techniques": request.mitre_techniques,
        "created_at": now,
        "updated_at": now,
        "created_by": "api_user",
        "executions_count": 0,
        "findings_count": 0,
        "avg_execution_time_ms": 0.0,
        "tags": request.tags
    }
    
    _queries[query_id] = query
    return QueryResponse(**query)


@router.get("/queries", response_model=List[QueryResponse])
async def list_queries(
    query_type: Optional[str] = None,
    data_source: Optional[DataSourceType] = None,
    technique: Optional[str] = None,
    search: Optional[str] = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0)
):
    """List hunting queries."""
    queries = list(_queries.values())
    
    if query_type:
        queries = [q for q in queries if q["query_type"] == query_type]
    if data_source:
        queries = [q for q in queries if q["data_source"] == data_source]
    if technique:
        queries = [q for q in queries if technique in q["mitre_techniques"]]
    if search:
        search_lower = search.lower()
        queries = [q for q in queries if search_lower in q["name"].lower() or search_lower in q["description"].lower()]
    
    queries.sort(key=lambda x: x["created_at"], reverse=True)
    
    return [QueryResponse(**q) for q in queries[offset:offset + limit]]


@router.get("/queries/{query_id}", response_model=QueryResponse)
async def get_query(query_id: str):
    """Get a specific query."""
    if query_id not in _queries:
        raise HTTPException(status_code=404, detail=f"Query {query_id} not found")
    return QueryResponse(**_queries[query_id])


@router.post("/queries/{query_id}/execute")
async def execute_query(query_id: str, time_range_hours: int = Query(default=24, ge=1, le=720)):
    """Execute a hunting query."""
    if query_id not in _queries:
        raise HTTPException(status_code=404, detail=f"Query {query_id} not found")
    
    query = _queries[query_id]
    query["executions_count"] += 1
    
    # Simulate query execution
    import random
    execution_time = random.uniform(500, 5000)
    results_count = random.randint(0, 100)
    
    # Update average execution time
    if query["avg_execution_time_ms"] == 0:
        query["avg_execution_time_ms"] = execution_time
    else:
        query["avg_execution_time_ms"] = (query["avg_execution_time_ms"] + execution_time) / 2
    
    return {
        "query_id": query_id,
        "execution_time_ms": execution_time,
        "results_count": results_count,
        "time_range_hours": time_range_hours,
        "executed_at": datetime.utcnow().isoformat(),
        "sample_results": [
            {"timestamp": datetime.utcnow().isoformat(), "device": f"host-{i}", "finding": f"Sample finding {i}"}
            for i in range(min(5, results_count))
        ]
    }


# ============================================================================
# Finding Endpoints
# ============================================================================

@router.post("/findings", response_model=FindingResponse, status_code=201)
async def create_finding(request: FindingCreate):
    """Create a new hunt finding."""
    if request.hunt_id not in _hunts:
        raise HTTPException(status_code=404, detail=f"Hunt {request.hunt_id} not found")
    
    finding_id = f"find-{uuid.uuid4().hex[:8]}"
    now = datetime.utcnow()
    
    finding = {
        "finding_id": finding_id,
        "hunt_id": request.hunt_id,
        "title": request.title,
        "description": request.description,
        "severity": request.severity,
        "evidence": request.evidence,
        "affected_assets": request.affected_assets,
        "mitre_techniques": request.mitre_techniques,
        "recommendations": request.recommendations,
        "iocs": request.iocs,
        "status": "new",
        "created_at": now,
        "reviewed_by": None,
        "reviewed_at": None,
        "escalated": False,
        "escalation_id": None
    }
    
    _findings[finding_id] = finding
    
    # Update hunt findings count
    _hunts[request.hunt_id]["findings_count"] += 1
    _hunts[request.hunt_id]["findings"].append({"finding_id": finding_id, "severity": request.severity})
    
    return FindingResponse(**finding)


@router.get("/findings", response_model=List[FindingResponse])
async def list_findings(
    hunt_id: Optional[str] = None,
    severity: Optional[str] = None,
    status: Optional[str] = None,
    escalated: Optional[bool] = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0)
):
    """List hunt findings."""
    findings = list(_findings.values())
    
    if hunt_id:
        findings = [f for f in findings if f["hunt_id"] == hunt_id]
    if severity:
        findings = [f for f in findings if f["severity"] == severity]
    if status:
        findings = [f for f in findings if f["status"] == status]
    if escalated is not None:
        findings = [f for f in findings if f["escalated"] == escalated]
    
    findings.sort(key=lambda x: x["created_at"], reverse=True)
    
    return [FindingResponse(**f) for f in findings[offset:offset + limit]]


@router.get("/findings/{finding_id}", response_model=FindingResponse)
async def get_finding(finding_id: str):
    """Get a specific finding."""
    if finding_id not in _findings:
        raise HTTPException(status_code=404, detail=f"Finding {finding_id} not found")
    return FindingResponse(**_findings[finding_id])


@router.post("/findings/{finding_id}/escalate", response_model=FindingResponse)
async def escalate_finding(finding_id: str):
    """Escalate a finding to incident response."""
    if finding_id not in _findings:
        raise HTTPException(status_code=404, detail=f"Finding {finding_id} not found")
    
    finding = _findings[finding_id]
    
    if finding["escalated"]:
        raise HTTPException(status_code=400, detail="Finding already escalated")
    
    finding["escalated"] = True
    finding["escalation_id"] = f"inc-{uuid.uuid4().hex[:8]}"
    finding["status"] = "escalated"
    
    return FindingResponse(**finding)


# ============================================================================
# MITRE ATT&CK Coverage Endpoints
# ============================================================================

@router.get("/coverage/techniques", response_model=List[TechniqueAnalysis])
async def get_technique_coverage():
    """Get MITRE ATT&CK technique coverage analysis."""
    # Aggregate techniques from queries and hypotheses
    techniques = {}
    
    for query in _queries.values():
        for tech in query["mitre_techniques"]:
            if tech not in techniques:
                techniques[tech] = {
                    "technique_id": tech,
                    "technique_name": _get_technique_name(tech),
                    "category": _get_technique_category(tech),
                    "detection_coverage": 0.0,
                    "hunt_coverage": 0.0,
                    "findings_count": 0,
                    "last_hunted": None,
                    "recommended_queries": []
                }
            techniques[tech]["recommended_queries"].append(query["query_id"])
            techniques[tech]["hunt_coverage"] = min(1.0, techniques[tech]["hunt_coverage"] + 0.2)
    
    for finding in _findings.values():
        for tech in finding["mitre_techniques"]:
            if tech in techniques:
                techniques[tech]["findings_count"] += 1
    
    return [TechniqueAnalysis(**t) for t in techniques.values()]


@router.get("/coverage/gaps")
async def get_coverage_gaps():
    """Identify gaps in MITRE ATT&CK coverage."""
    covered_techniques = set()
    
    for query in _queries.values():
        covered_techniques.update(query["mitre_techniques"])
    
    # Common critical techniques
    critical_techniques = [
        "T1059.001", "T1003.001", "T1055", "T1021.001", "T1021.002",
        "T1047", "T1053.005", "T1071.001", "T1071.004", "T1105",
        "T1027", "T1082", "T1083", "T1057", "T1012"
    ]
    
    gaps = []
    for tech in critical_techniques:
        if tech not in covered_techniques:
            gaps.append({
                "technique_id": tech,
                "technique_name": _get_technique_name(tech),
                "category": _get_technique_category(tech),
                "priority": "high",
                "recommendation": f"Create hunting queries for {tech}"
            })
    
    return {
        "total_techniques_tracked": len(critical_techniques),
        "techniques_covered": len(covered_techniques.intersection(critical_techniques)),
        "coverage_percentage": len(covered_techniques.intersection(critical_techniques)) / len(critical_techniques) * 100,
        "gaps": gaps
    }


# ============================================================================
# Statistics Endpoints
# ============================================================================

@router.get("/stats")
async def get_hunting_stats():
    """Get threat hunting statistics."""
    hunts = list(_hunts.values())
    hypotheses = list(_hypotheses.values())
    findings = list(_findings.values())
    
    return {
        "hypotheses": {
            "total": len(hypotheses),
            "by_status": _count_by_field(hypotheses, "status"),
            "confirmed": sum(1 for h in hypotheses if h["status"] == HypothesisStatus.CONFIRMED)
        },
        "hunts": {
            "total": len(hunts),
            "by_status": _count_by_field(hunts, "status"),
            "in_progress": sum(1 for h in hunts if h["status"] == HuntStatus.IN_PROGRESS),
            "total_events_analyzed": sum(h["events_analyzed"] for h in hunts)
        },
        "queries": {
            "total": len(_queries),
            "total_executions": sum(q["executions_count"] for q in _queries.values()),
            "by_type": _count_by_field(list(_queries.values()), "query_type")
        },
        "findings": {
            "total": len(findings),
            "by_severity": _count_by_field(findings, "severity"),
            "escalated": sum(1 for f in findings if f["escalated"])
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


def _get_technique_name(technique_id: str) -> str:
    """Get human-readable technique name."""
    technique_names = {
        "T1059.001": "PowerShell",
        "T1003.001": "LSASS Memory",
        "T1003.003": "NTDS",
        "T1047": "WMI",
        "T1053.005": "Scheduled Task",
        "T1071.001": "Web Protocols",
        "T1071.004": "DNS",
        "T1048.003": "Exfiltration Over Unencrypted Protocol",
        "T1027": "Obfuscated Files",
        "T1021.006": "Windows Remote Management",
        "T1055": "Process Injection",
        "T1021.001": "RDP",
        "T1021.002": "SMB/Windows Admin Shares",
        "T1105": "Ingress Tool Transfer",
        "T1082": "System Information Discovery",
        "T1083": "File and Directory Discovery",
        "T1057": "Process Discovery",
        "T1012": "Query Registry",
        "T1218": "System Binary Proxy Execution",
        "T1041": "Exfiltration Over C2 Channel"
    }
    return technique_names.get(technique_id, technique_id)


def _get_technique_category(technique_id: str) -> TechniqueCategory:
    """Get technique category."""
    categories = {
        "T1059": TechniqueCategory.EXECUTION,
        "T1003": TechniqueCategory.CREDENTIAL_ACCESS,
        "T1047": TechniqueCategory.EXECUTION,
        "T1053": TechniqueCategory.PERSISTENCE,
        "T1071": TechniqueCategory.COMMAND_AND_CONTROL,
        "T1048": TechniqueCategory.EXFILTRATION,
        "T1027": TechniqueCategory.DEFENSE_EVASION,
        "T1021": TechniqueCategory.LATERAL_MOVEMENT,
        "T1055": TechniqueCategory.DEFENSE_EVASION,
        "T1105": TechniqueCategory.COMMAND_AND_CONTROL,
        "T1082": TechniqueCategory.DISCOVERY,
        "T1083": TechniqueCategory.DISCOVERY,
        "T1057": TechniqueCategory.DISCOVERY,
        "T1012": TechniqueCategory.DISCOVERY,
        "T1218": TechniqueCategory.DEFENSE_EVASION,
        "T1041": TechniqueCategory.EXFILTRATION
    }
    # Get base technique ID
    base_id = technique_id.split(".")[0]
    return categories.get(base_id, TechniqueCategory.EXECUTION)


async def _execute_hunt(hunt_id: str):
    """Execute a hunt (simulated)."""
    import asyncio
    import random
    
    if hunt_id not in _hunts:
        return
    
    hunt = _hunts[hunt_id]
    
    # Simulate hunt execution
    await asyncio.sleep(2)
    
    hunt["events_analyzed"] = random.randint(10000, 100000)
    hunt["coverage_score"] = random.uniform(0.6, 0.95)
    
    # Generate some sample findings
    num_findings = random.randint(0, 5)
    for i in range(num_findings):
        finding_id = f"find-{uuid.uuid4().hex[:8]}"
        finding = {
            "finding_id": finding_id,
            "hunt_id": hunt_id,
            "title": f"Automated finding {i + 1}",
            "description": "Suspicious activity detected during automated hunt",
            "severity": random.choice(["critical", "high", "medium", "low"]),
            "evidence": [],
            "affected_assets": [f"host-{random.randint(1, 100)}"],
            "mitre_techniques": [],
            "recommendations": ["Investigate further"],
            "iocs": [],
            "status": "new",
            "created_at": datetime.utcnow(),
            "reviewed_by": None,
            "reviewed_at": None,
            "escalated": False,
            "escalation_id": None
        }
        _findings[finding_id] = finding
        hunt["findings"].append({"finding_id": finding_id, "severity": finding["severity"]})
    
    hunt["findings_count"] = len(hunt["findings"])
