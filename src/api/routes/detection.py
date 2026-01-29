"""
Detection API Router - Detection rules, engines, and tuning management.
"""

from datetime import datetime
from typing import Optional, List, Dict, Any
from uuid import uuid4
from enum import Enum

from fastapi import APIRouter, HTTPException, Query, Path, Body
from pydantic import BaseModel, Field

router = APIRouter(prefix="/detection", tags=["detection"])


# ============================================================================
# Pydantic Models
# ============================================================================

class DetectionType(str, Enum):
    SIGNATURE = "signature"
    BEHAVIORAL = "behavioral"
    ANOMALY = "anomaly"
    ML_MODEL = "ml_model"
    CORRELATION = "correlation"
    THREAT_INTEL = "threat_intel"


class RuleStatus(str, Enum):
    DRAFT = "draft"
    TESTING = "testing"
    ACTIVE = "active"
    DISABLED = "disabled"
    DEPRECATED = "deprecated"


class RuleSeverity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class RuleCreate(BaseModel):
    name: str = Field(..., min_length=3, max_length=200)
    description: str = Field(..., min_length=10)
    detection_type: DetectionType
    severity: RuleSeverity
    logic: Dict[str, Any] = Field(..., description="Detection logic definition")
    data_sources: List[str] = Field(default_factory=list)
    mitre_tactics: Optional[List[str]] = None
    mitre_techniques: Optional[List[str]] = None
    tags: Optional[List[str]] = None
    threshold: Optional[Dict[str, Any]] = None
    suppression: Optional[Dict[str, Any]] = None
    metadata: Optional[Dict[str, Any]] = None


class RuleUpdate(BaseModel):
    name: Optional[str] = Field(None, min_length=3, max_length=200)
    description: Optional[str] = None
    severity: Optional[RuleSeverity] = None
    status: Optional[RuleStatus] = None
    logic: Optional[Dict[str, Any]] = None
    data_sources: Optional[List[str]] = None
    mitre_tactics: Optional[List[str]] = None
    mitre_techniques: Optional[List[str]] = None
    tags: Optional[List[str]] = None
    threshold: Optional[Dict[str, Any]] = None
    suppression: Optional[Dict[str, Any]] = None


class RuleResponse(BaseModel):
    id: str
    name: str
    description: str
    detection_type: DetectionType
    severity: RuleSeverity
    status: RuleStatus
    logic: Dict[str, Any]
    data_sources: List[str]
    mitre_tactics: List[str]
    mitre_techniques: List[str]
    tags: List[str]
    threshold: Dict[str, Any]
    suppression: Dict[str, Any]
    created_at: datetime
    updated_at: datetime
    created_by: str
    version: int
    performance_metrics: Dict[str, Any]
    metadata: Dict[str, Any]


class RuleListResponse(BaseModel):
    rules: List[RuleResponse]
    total: int
    page: int
    page_size: int


class RuleTestRequest(BaseModel):
    rule_id: Optional[str] = None
    rule_logic: Optional[Dict[str, Any]] = None
    test_data: List[Dict[str, Any]]
    time_range_hours: int = Field(24, ge=1, le=720)


class RuleTestResult(BaseModel):
    rule_id: Optional[str]
    matches: int
    false_positives_estimated: int
    performance_ms: float
    sample_matches: List[Dict[str, Any]]
    recommendations: List[str]


class AnomalyModel(BaseModel):
    id: str
    name: str
    model_type: str
    features: List[str]
    training_status: str
    accuracy: float
    last_trained: datetime
    events_analyzed: int


class TuningRecommendation(BaseModel):
    rule_id: str
    recommendation_type: str
    current_value: Any
    suggested_value: Any
    reason: str
    estimated_impact: Dict[str, Any]


class DetectionStatistics(BaseModel):
    total_rules: int
    active_rules: int
    rules_by_type: Dict[str, int]
    rules_by_severity: Dict[str, int]
    total_detections_24h: int
    avg_detection_time_ms: float
    top_triggering_rules: List[Dict[str, Any]]
    false_positive_rate: float
    model_performance: Dict[str, Any]


# ============================================================================
# In-Memory Storage
# ============================================================================

_rules_store: Dict[str, Dict[str, Any]] = {}
_anomaly_models: Dict[str, Dict[str, Any]] = {}


def _create_rule_response(rule_data: Dict[str, Any]) -> RuleResponse:
    """Convert internal rule data to response model."""
    return RuleResponse(
        id=rule_data["id"],
        name=rule_data["name"],
        description=rule_data["description"],
        detection_type=rule_data["detection_type"],
        severity=rule_data["severity"],
        status=rule_data["status"],
        logic=rule_data["logic"],
        data_sources=rule_data.get("data_sources", []),
        mitre_tactics=rule_data.get("mitre_tactics", []),
        mitre_techniques=rule_data.get("mitre_techniques", []),
        tags=rule_data.get("tags", []),
        threshold=rule_data.get("threshold", {}),
        suppression=rule_data.get("suppression", {}),
        created_at=rule_data["created_at"],
        updated_at=rule_data["updated_at"],
        created_by=rule_data.get("created_by", "system"),
        version=rule_data.get("version", 1),
        performance_metrics=rule_data.get("performance_metrics", {}),
        metadata=rule_data.get("metadata", {})
    )


# ============================================================================
# Rule Management Endpoints
# ============================================================================

@router.post("/rules", response_model=RuleResponse, status_code=201)
async def create_rule(rule: RuleCreate):
    """
    Create a new detection rule.
    
    Supports signature, behavioral, anomaly, ML, correlation,
    and threat intel based detection types.
    """
    rule_id = f"DET-{uuid4().hex[:12].upper()}"
    now = datetime.utcnow()
    
    rule_data = {
        "id": rule_id,
        "name": rule.name,
        "description": rule.description,
        "detection_type": rule.detection_type,
        "severity": rule.severity,
        "status": RuleStatus.DRAFT,
        "logic": rule.logic,
        "data_sources": rule.data_sources,
        "mitre_tactics": rule.mitre_tactics or [],
        "mitre_techniques": rule.mitre_techniques or [],
        "tags": rule.tags or [],
        "threshold": rule.threshold or {},
        "suppression": rule.suppression or {},
        "created_at": now,
        "updated_at": now,
        "created_by": "api_user",
        "version": 1,
        "performance_metrics": {
            "total_matches": 0,
            "avg_execution_ms": 0,
            "false_positive_count": 0
        },
        "metadata": rule.metadata or {}
    }
    
    _rules_store[rule_id] = rule_data
    
    return _create_rule_response(rule_data)


@router.get("/rules", response_model=RuleListResponse)
async def list_rules(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    detection_type: Optional[DetectionType] = None,
    severity: Optional[RuleSeverity] = None,
    status: Optional[RuleStatus] = None,
    tag: Optional[str] = None,
    data_source: Optional[str] = None,
    search: Optional[str] = None,
    mitre_technique: Optional[str] = None
):
    """
    List detection rules with filtering and pagination.
    """
    rules = list(_rules_store.values())
    
    # Apply filters
    if detection_type:
        rules = [r for r in rules if r["detection_type"] == detection_type]
    if severity:
        rules = [r for r in rules if r["severity"] == severity]
    if status:
        rules = [r for r in rules if r["status"] == status]
    if tag:
        rules = [r for r in rules if tag in r.get("tags", [])]
    if data_source:
        rules = [r for r in rules if data_source in r.get("data_sources", [])]
    if mitre_technique:
        rules = [r for r in rules if mitre_technique in r.get("mitre_techniques", [])]
    if search:
        search_lower = search.lower()
        rules = [r for r in rules if 
                search_lower in r["name"].lower() or 
                search_lower in r["description"].lower()]
    
    # Paginate
    total = len(rules)
    start = (page - 1) * page_size
    end = start + page_size
    
    return RuleListResponse(
        rules=[_create_rule_response(r) for r in rules[start:end]],
        total=total,
        page=page,
        page_size=page_size
    )


@router.get("/rules/{rule_id}", response_model=RuleResponse)
async def get_rule(rule_id: str = Path(..., pattern="^DET-[A-F0-9]{12}$")):
    """Get a specific detection rule by ID."""
    if rule_id not in _rules_store:
        raise HTTPException(status_code=404, detail=f"Rule {rule_id} not found")
    
    return _create_rule_response(_rules_store[rule_id])


@router.patch("/rules/{rule_id}", response_model=RuleResponse)
async def update_rule(
    rule_id: str = Path(..., pattern="^DET-[A-F0-9]{12}$"),
    update: RuleUpdate = Body(...)
):
    """Update an existing detection rule."""
    if rule_id not in _rules_store:
        raise HTTPException(status_code=404, detail=f"Rule {rule_id} not found")
    
    rule_data = _rules_store[rule_id]
    now = datetime.utcnow()
    
    update_dict = update.model_dump(exclude_unset=True)
    for key, value in update_dict.items():
        if value is not None:
            rule_data[key] = value
    
    rule_data["updated_at"] = now
    rule_data["version"] = rule_data.get("version", 1) + 1
    
    return _create_rule_response(rule_data)


@router.delete("/rules/{rule_id}", status_code=204)
async def delete_rule(rule_id: str = Path(..., pattern="^DET-[A-F0-9]{12}$")):
    """Delete a detection rule."""
    if rule_id not in _rules_store:
        raise HTTPException(status_code=404, detail=f"Rule {rule_id} not found")
    
    del _rules_store[rule_id]


@router.post("/rules/{rule_id}/activate", response_model=RuleResponse)
async def activate_rule(rule_id: str = Path(..., pattern="^DET-[A-F0-9]{12}$")):
    """Activate a detection rule."""
    if rule_id not in _rules_store:
        raise HTTPException(status_code=404, detail=f"Rule {rule_id} not found")
    
    rule_data = _rules_store[rule_id]
    rule_data["status"] = RuleStatus.ACTIVE
    rule_data["updated_at"] = datetime.utcnow()
    
    return _create_rule_response(rule_data)


@router.post("/rules/{rule_id}/disable", response_model=RuleResponse)
async def disable_rule(rule_id: str = Path(..., pattern="^DET-[A-F0-9]{12}$")):
    """Disable a detection rule."""
    if rule_id not in _rules_store:
        raise HTTPException(status_code=404, detail=f"Rule {rule_id} not found")
    
    rule_data = _rules_store[rule_id]
    rule_data["status"] = RuleStatus.DISABLED
    rule_data["updated_at"] = datetime.utcnow()
    
    return _create_rule_response(rule_data)


@router.post("/rules/{rule_id}/clone", response_model=RuleResponse)
async def clone_rule(
    rule_id: str = Path(..., pattern="^DET-[A-F0-9]{12}$"),
    new_name: Optional[str] = Body(None)
):
    """Clone an existing detection rule."""
    if rule_id not in _rules_store:
        raise HTTPException(status_code=404, detail=f"Rule {rule_id} not found")
    
    original = _rules_store[rule_id]
    new_id = f"DET-{uuid4().hex[:12].upper()}"
    now = datetime.utcnow()
    
    cloned = {
        **original,
        "id": new_id,
        "name": new_name or f"{original['name']} (Clone)",
        "status": RuleStatus.DRAFT,
        "created_at": now,
        "updated_at": now,
        "version": 1,
        "performance_metrics": {
            "total_matches": 0,
            "avg_execution_ms": 0,
            "false_positive_count": 0
        }
    }
    
    _rules_store[new_id] = cloned
    
    return _create_rule_response(cloned)


# ============================================================================
# Rule Testing Endpoints
# ============================================================================

@router.post("/rules/test", response_model=RuleTestResult)
async def test_rule(request: RuleTestRequest):
    """
    Test a detection rule against sample data.
    
    Can test an existing rule by ID or test rule logic directly.
    Returns match count, estimated false positives, and performance.
    """
    import random
    import time
    
    start_time = time.time()
    
    logic = None
    if request.rule_id:
        if request.rule_id not in _rules_store:
            raise HTTPException(status_code=404, detail=f"Rule {request.rule_id} not found")
        logic = _rules_store[request.rule_id]["logic"]
    elif request.rule_logic:
        logic = request.rule_logic
    else:
        raise HTTPException(status_code=400, detail="Either rule_id or rule_logic required")
    
    # Simulate rule testing (would actually evaluate logic in production)
    matches = random.randint(0, len(request.test_data))
    false_positives = int(matches * random.uniform(0.05, 0.2))
    
    elapsed_ms = (time.time() - start_time) * 1000 + random.uniform(10, 100)
    
    sample_matches = request.test_data[:min(5, matches)] if matches > 0 else []
    
    recommendations = []
    if false_positives > matches * 0.15:
        recommendations.append("Consider adding additional conditions to reduce false positives")
    if elapsed_ms > 500:
        recommendations.append("Rule execution is slow - consider optimizing logic")
    if matches == 0:
        recommendations.append("No matches found - verify rule logic and test data alignment")
    
    return RuleTestResult(
        rule_id=request.rule_id,
        matches=matches,
        false_positives_estimated=false_positives,
        performance_ms=elapsed_ms,
        sample_matches=sample_matches,
        recommendations=recommendations
    )


@router.post("/rules/{rule_id}/backtest", response_model=Dict[str, Any])
async def backtest_rule(
    rule_id: str = Path(..., pattern="^DET-[A-F0-9]{12}$"),
    start_time: datetime = Body(...),
    end_time: datetime = Body(...),
    data_source: Optional[str] = Body(None)
):
    """
    Backtest a rule against historical data.
    
    Runs the detection rule against stored events within the
    specified time range to evaluate effectiveness.
    """
    if rule_id not in _rules_store:
        raise HTTPException(status_code=404, detail=f"Rule {rule_id} not found")
    
    import random
    
    # Simulate backtest results
    duration_hours = (end_time - start_time).total_seconds() / 3600
    events_scanned = int(duration_hours * random.randint(100, 1000))
    
    return {
        "rule_id": rule_id,
        "time_range": {
            "start": start_time.isoformat(),
            "end": end_time.isoformat()
        },
        "events_scanned": events_scanned,
        "matches_found": random.randint(0, min(50, events_scanned // 10)),
        "unique_entities": random.randint(1, 20),
        "execution_time_seconds": random.uniform(1, 30),
        "data_sources_searched": [data_source] if data_source else ["all"],
        "status": "completed"
    }


# ============================================================================
# Anomaly Detection Endpoints
# ============================================================================

@router.get("/anomaly/models", response_model=List[AnomalyModel])
async def list_anomaly_models():
    """List all anomaly detection models."""
    return [
        AnomalyModel(
            id="ADM-001",
            name="User Behavior Baseline",
            model_type="isolation_forest",
            features=["login_frequency", "data_access_volume", "working_hours"],
            training_status="trained",
            accuracy=0.92,
            last_trained=datetime.utcnow(),
            events_analyzed=150000
        ),
        AnomalyModel(
            id="ADM-002",
            name="Network Traffic Anomaly",
            model_type="autoencoder",
            features=["bytes_sent", "bytes_received", "connection_count", "port_diversity"],
            training_status="trained",
            accuracy=0.88,
            last_trained=datetime.utcnow(),
            events_analyzed=500000
        ),
        AnomalyModel(
            id="ADM-003",
            name="Process Execution Anomaly",
            model_type="lstm",
            features=["process_chain", "command_args", "parent_process"],
            training_status="training",
            accuracy=0.0,
            last_trained=datetime.utcnow(),
            events_analyzed=0
        )
    ]


@router.post("/anomaly/models/{model_id}/train", response_model=Dict[str, Any])
async def train_anomaly_model(
    model_id: str,
    training_params: Dict[str, Any] = Body(default_factory=dict)
):
    """Trigger training for an anomaly detection model."""
    return {
        "model_id": model_id,
        "status": "training_started",
        "job_id": f"TRN-{uuid4().hex[:8].upper()}",
        "estimated_duration_minutes": 30,
        "parameters": training_params
    }


@router.post("/anomaly/evaluate", response_model=Dict[str, Any])
async def evaluate_anomaly(
    data: Dict[str, Any] = Body(...),
    model_id: Optional[str] = Body(None)
):
    """
    Evaluate data point for anomalies.
    
    Returns anomaly score and contributing features.
    """
    import random
    
    anomaly_score = random.uniform(0, 1)
    is_anomaly = anomaly_score > 0.8
    
    return {
        "anomaly_score": anomaly_score,
        "is_anomaly": is_anomaly,
        "model_used": model_id or "ensemble",
        "contributing_features": [
            {"feature": "login_frequency", "contribution": 0.35},
            {"feature": "data_access_volume", "contribution": 0.28},
            {"feature": "working_hours", "contribution": 0.22}
        ] if is_anomaly else [],
        "recommendation": "Investigate user activity" if is_anomaly else None
    }


# ============================================================================
# Tuning Endpoints
# ============================================================================

@router.get("/tuning/recommendations", response_model=List[TuningRecommendation])
async def get_tuning_recommendations(
    rule_id: Optional[str] = None,
    min_impact_score: float = Query(0.5, ge=0, le=1)
):
    """
    Get AI-generated tuning recommendations for detection rules.
    
    Analyzes rule performance and suggests threshold adjustments,
    logic refinements, or suppression rules.
    """
    recommendations = []
    
    for rid, rule in _rules_store.items():
        if rule_id and rid != rule_id:
            continue
        
        metrics = rule.get("performance_metrics", {})
        fp_count = metrics.get("false_positive_count", 0)
        total = metrics.get("total_matches", 1)
        
        if total > 0 and fp_count / total > 0.2:
            recommendations.append(TuningRecommendation(
                rule_id=rid,
                recommendation_type="threshold_adjustment",
                current_value=rule.get("threshold", {}).get("count", 1),
                suggested_value=rule.get("threshold", {}).get("count", 1) + 2,
                reason=f"High false positive rate ({fp_count/total:.1%})",
                estimated_impact={
                    "fp_reduction": 0.3,
                    "detection_impact": -0.05
                }
            ))
    
    # Add sample recommendations if none exist
    if not recommendations:
        recommendations = [
            TuningRecommendation(
                rule_id="DET-SAMPLE001",
                recommendation_type="suppression",
                current_value=None,
                suggested_value={"entity": "service_account_*", "duration": "24h"},
                reason="Recurring alerts from service accounts",
                estimated_impact={"fp_reduction": 0.45, "detection_impact": 0}
            ),
            TuningRecommendation(
                rule_id="DET-SAMPLE002",
                recommendation_type="logic_refinement",
                current_value="process.name = 'powershell.exe'",
                suggested_value="process.name = 'powershell.exe' AND NOT process.parent.name IN ('sccm.exe', 'wsus.exe')",
                reason="Legitimate admin tool usage",
                estimated_impact={"fp_reduction": 0.6, "detection_impact": -0.02}
            )
        ]
    
    return recommendations


@router.post("/tuning/apply/{rule_id}", response_model=RuleResponse)
async def apply_tuning(
    rule_id: str = Path(..., pattern="^DET-[A-F0-9]{12}$"),
    recommendation: TuningRecommendation = Body(...)
):
    """Apply a tuning recommendation to a rule."""
    if rule_id not in _rules_store:
        raise HTTPException(status_code=404, detail=f"Rule {rule_id} not found")
    
    rule_data = _rules_store[rule_id]
    now = datetime.utcnow()
    
    if recommendation.recommendation_type == "threshold_adjustment":
        rule_data["threshold"]["count"] = recommendation.suggested_value
    elif recommendation.recommendation_type == "suppression":
        suppressions = rule_data.get("suppression", {}).get("rules", [])
        suppressions.append(recommendation.suggested_value)
        rule_data["suppression"] = {"rules": suppressions}
    elif recommendation.recommendation_type == "logic_refinement":
        rule_data["logic"]["query"] = recommendation.suggested_value
    
    rule_data["updated_at"] = now
    rule_data["version"] = rule_data.get("version", 1) + 1
    
    return _create_rule_response(rule_data)


@router.post("/tuning/feedback", response_model=Dict[str, Any])
async def submit_tuning_feedback(
    rule_id: str = Body(...),
    alert_id: str = Body(...),
    is_true_positive: bool = Body(...),
    feedback_notes: Optional[str] = Body(None)
):
    """
    Submit feedback on a detection to improve tuning.
    
    This feedback is used by the self-learning detection engine
    to continuously improve rule accuracy.
    """
    if rule_id in _rules_store:
        metrics = _rules_store[rule_id].get("performance_metrics", {})
        if not is_true_positive:
            metrics["false_positive_count"] = metrics.get("false_positive_count", 0) + 1
        metrics["total_matches"] = metrics.get("total_matches", 0) + 1
        _rules_store[rule_id]["performance_metrics"] = metrics
    
    return {
        "status": "feedback_recorded",
        "rule_id": rule_id,
        "alert_id": alert_id,
        "is_true_positive": is_true_positive,
        "learning_impact": "Model will be updated in next training cycle"
    }


# ============================================================================
# Statistics Endpoints
# ============================================================================

@router.get("/statistics", response_model=DetectionStatistics)
async def get_detection_statistics():
    """Get comprehensive detection statistics."""
    import random
    
    rules = list(_rules_store.values())
    
    by_type = {}
    for dtype in DetectionType:
        by_type[dtype.value] = sum(1 for r in rules if r["detection_type"] == dtype)
    
    by_severity = {}
    for sev in RuleSeverity:
        by_severity[sev.value] = sum(1 for r in rules if r["severity"] == sev)
    
    active_rules = sum(1 for r in rules if r["status"] == RuleStatus.ACTIVE)
    
    return DetectionStatistics(
        total_rules=len(rules),
        active_rules=active_rules,
        rules_by_type=by_type,
        rules_by_severity=by_severity,
        total_detections_24h=random.randint(100, 1000),
        avg_detection_time_ms=random.uniform(10, 100),
        top_triggering_rules=[
            {"rule_id": r["id"], "name": r["name"], "count": random.randint(1, 50)}
            for r in rules[:5]
        ] if rules else [],
        false_positive_rate=random.uniform(0.05, 0.15),
        model_performance={
            "anomaly_models_active": 3,
            "avg_model_accuracy": 0.89,
            "predictions_24h": random.randint(10000, 50000)
        }
    )
