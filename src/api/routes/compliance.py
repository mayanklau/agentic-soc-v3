"""
Compliance API Routes - Compliance Management, Auditing, and Policy Enforcement
"""
from fastapi import APIRouter, HTTPException, Depends, Query, BackgroundTasks
from pydantic import BaseModel, Field
from typing import Optional, List, Dict, Any
from datetime import datetime, timedelta
from enum import Enum
import uuid

router = APIRouter(prefix="/compliance", tags=["Compliance"])


# ============================================================================
# Enums
# ============================================================================

class ComplianceFramework(str, Enum):
    PCI_DSS = "pci_dss"
    HIPAA = "hipaa"
    SOX = "sox"
    GDPR = "gdpr"
    NIST_CSF = "nist_csf"
    NIST_800_53 = "nist_800_53"
    ISO_27001 = "iso_27001"
    SOC2 = "soc2"
    CCPA = "ccpa"
    FEDRAMP = "fedramp"
    CIS = "cis_controls"
    CUSTOM = "custom"


class ControlStatus(str, Enum):
    COMPLIANT = "compliant"
    NON_COMPLIANT = "non_compliant"
    PARTIALLY_COMPLIANT = "partially_compliant"
    NOT_APPLICABLE = "not_applicable"
    NOT_ASSESSED = "not_assessed"


class AssessmentStatus(str, Enum):
    SCHEDULED = "scheduled"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    CANCELLED = "cancelled"


class PolicyStatus(str, Enum):
    DRAFT = "draft"
    ACTIVE = "active"
    UNDER_REVIEW = "under_review"
    DEPRECATED = "deprecated"
    ARCHIVED = "archived"


class ExceptionStatus(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXPIRED = "expired"
    REVOKED = "revoked"


class ViolationSeverity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


# ============================================================================
# Request/Response Models
# ============================================================================

class ControlCreate(BaseModel):
    framework: ComplianceFramework
    control_id: str = Field(..., min_length=1)
    name: str = Field(..., min_length=3, max_length=200)
    description: str
    category: str
    requirements: List[str] = Field(default_factory=list)
    evidence_required: List[str] = Field(default_factory=list)
    automated_checks: List[str] = Field(default_factory=list)
    owner: Optional[str] = None
    tags: List[str] = Field(default_factory=list)


class ControlResponse(BaseModel):
    id: str
    framework: ComplianceFramework
    control_id: str
    name: str
    description: str
    category: str
    requirements: List[str]
    evidence_required: List[str]
    automated_checks: List[str]
    status: ControlStatus
    last_assessed: Optional[datetime]
    next_assessment: Optional[datetime]
    effectiveness_score: float
    owner: Optional[str]
    findings_count: int
    tags: List[str]


class PolicyCreate(BaseModel):
    name: str = Field(..., min_length=3, max_length=100)
    description: str
    framework: ComplianceFramework
    policy_type: str = Field(..., pattern="^(technical|administrative|physical)$")
    requirements: List[Dict[str, Any]] = Field(default_factory=list)
    enforcement_rules: List[Dict[str, Any]] = Field(default_factory=list)
    exceptions_allowed: bool = True
    owner: str
    review_frequency_days: int = Field(default=90, ge=1, le=365)
    tags: List[str] = Field(default_factory=list)


class PolicyResponse(BaseModel):
    policy_id: str
    name: str
    description: str
    framework: ComplianceFramework
    policy_type: str
    status: PolicyStatus
    requirements: List[Dict[str, Any]]
    enforcement_rules: List[Dict[str, Any]]
    exceptions_allowed: bool
    owner: str
    version: int
    created_at: datetime
    updated_at: datetime
    last_reviewed: Optional[datetime]
    next_review: datetime
    violations_count: int
    exceptions_count: int
    compliance_rate: float
    tags: List[str]


class AssessmentCreate(BaseModel):
    name: str = Field(..., min_length=3, max_length=200)
    description: str
    framework: ComplianceFramework
    scope: Dict[str, Any] = Field(default_factory=dict)
    control_ids: List[str] = Field(default_factory=list)
    assessor: str
    scheduled_date: datetime
    assessment_type: str = Field(default="internal", pattern="^(internal|external|self)$")


class AssessmentResponse(BaseModel):
    assessment_id: str
    name: str
    description: str
    framework: ComplianceFramework
    scope: Dict[str, Any]
    control_ids: List[str]
    status: AssessmentStatus
    assessor: str
    scheduled_date: datetime
    started_at: Optional[datetime]
    completed_at: Optional[datetime]
    assessment_type: str
    findings: List[Dict[str, Any]]
    overall_score: float
    controls_assessed: int
    controls_compliant: int
    controls_non_compliant: int


class ViolationCreate(BaseModel):
    policy_id: str
    control_id: Optional[str] = None
    title: str = Field(..., min_length=5)
    description: str
    severity: ViolationSeverity
    affected_systems: List[str] = Field(default_factory=list)
    affected_users: List[str] = Field(default_factory=list)
    evidence: List[Dict[str, Any]] = Field(default_factory=list)
    remediation_steps: List[str] = Field(default_factory=list)
    remediation_deadline: Optional[datetime] = None


class ViolationResponse(BaseModel):
    violation_id: str
    policy_id: str
    control_id: Optional[str]
    title: str
    description: str
    severity: ViolationSeverity
    status: str
    affected_systems: List[str]
    affected_users: List[str]
    evidence: List[Dict[str, Any]]
    remediation_steps: List[str]
    remediation_deadline: Optional[datetime]
    detected_at: datetime
    resolved_at: Optional[datetime]
    resolved_by: Optional[str]
    exception_id: Optional[str]


class ExceptionCreate(BaseModel):
    policy_id: str
    violation_id: Optional[str] = None
    title: str = Field(..., min_length=5)
    justification: str = Field(..., min_length=20)
    risk_assessment: str
    compensating_controls: List[str] = Field(default_factory=list)
    requested_by: str
    approver: str
    expiration_date: datetime
    scope: Dict[str, Any] = Field(default_factory=dict)


class ExceptionResponse(BaseModel):
    exception_id: str
    policy_id: str
    violation_id: Optional[str]
    title: str
    justification: str
    risk_assessment: str
    compensating_controls: List[str]
    status: ExceptionStatus
    requested_by: str
    requested_at: datetime
    approver: str
    approved_at: Optional[datetime]
    expiration_date: datetime
    scope: Dict[str, Any]
    review_notes: Optional[str]


class AuditLogEntry(BaseModel):
    entry_id: str
    timestamp: datetime
    event_type: str
    actor: str
    action: str
    resource_type: str
    resource_id: str
    details: Dict[str, Any]
    source_ip: Optional[str]
    result: str


# ============================================================================
# In-Memory Storage
# ============================================================================

_controls: Dict[str, Dict[str, Any]] = {}
_policies: Dict[str, Dict[str, Any]] = {}
_assessments: Dict[str, Dict[str, Any]] = {}
_violations: Dict[str, Dict[str, Any]] = {}
_exceptions: Dict[str, Dict[str, Any]] = {}
_audit_log: List[Dict[str, Any]] = []

# Initialize default controls
_default_controls = [
    {
        "id": "ctrl-001",
        "framework": ComplianceFramework.PCI_DSS,
        "control_id": "1.1",
        "name": "Install and maintain network security controls",
        "description": "Establish and implement firewall and router configuration standards",
        "category": "Network Security",
        "requirements": ["Document firewall rules", "Review rules quarterly", "Restrict inbound/outbound traffic"],
        "evidence_required": ["Firewall configuration", "Change management records", "Network diagrams"],
        "automated_checks": ["firewall_rule_audit", "network_segmentation_check"],
        "status": ControlStatus.NOT_ASSESSED,
        "last_assessed": None,
        "next_assessment": datetime.utcnow() + timedelta(days=30),
        "effectiveness_score": 0.0,
        "owner": None,
        "findings_count": 0,
        "tags": ["network", "firewall"]
    },
    {
        "id": "ctrl-002",
        "framework": ComplianceFramework.PCI_DSS,
        "control_id": "3.4",
        "name": "Render PAN unreadable",
        "description": "Render PAN unreadable anywhere it is stored using encryption, hashing, or masking",
        "category": "Data Protection",
        "requirements": ["Encrypt stored PAN", "Use strong cryptography", "Manage encryption keys"],
        "evidence_required": ["Encryption certificates", "Key management procedures", "Data discovery scans"],
        "automated_checks": ["encryption_check", "key_rotation_audit"],
        "status": ControlStatus.NOT_ASSESSED,
        "last_assessed": None,
        "next_assessment": datetime.utcnow() + timedelta(days=30),
        "effectiveness_score": 0.0,
        "owner": None,
        "findings_count": 0,
        "tags": ["encryption", "data-protection"]
    },
    {
        "id": "ctrl-003",
        "framework": ComplianceFramework.HIPAA,
        "control_id": "164.312(a)(1)",
        "name": "Access Control",
        "description": "Implement technical policies and procedures for access to ePHI",
        "category": "Access Control",
        "requirements": ["Unique user identification", "Emergency access procedure", "Automatic logoff"],
        "evidence_required": ["Access control policies", "User access reviews", "Audit logs"],
        "automated_checks": ["access_review_audit", "mfa_enforcement_check"],
        "status": ControlStatus.NOT_ASSESSED,
        "last_assessed": None,
        "next_assessment": datetime.utcnow() + timedelta(days=30),
        "effectiveness_score": 0.0,
        "owner": None,
        "findings_count": 0,
        "tags": ["access-control", "hipaa"]
    },
    {
        "id": "ctrl-004",
        "framework": ComplianceFramework.SOC2,
        "control_id": "CC6.1",
        "name": "Logical and Physical Access Controls",
        "description": "Implement logical access security measures to protect against unauthorized access",
        "category": "Access Control",
        "requirements": ["Identity and access management", "Authentication mechanisms", "Access provisioning"],
        "evidence_required": ["IAM policies", "Access request logs", "Termination procedures"],
        "automated_checks": ["iam_policy_check", "orphan_account_detection"],
        "status": ControlStatus.NOT_ASSESSED,
        "last_assessed": None,
        "next_assessment": datetime.utcnow() + timedelta(days=30),
        "effectiveness_score": 0.0,
        "owner": None,
        "findings_count": 0,
        "tags": ["access-control", "soc2"]
    },
    {
        "id": "ctrl-005",
        "framework": ComplianceFramework.GDPR,
        "control_id": "Art.32",
        "name": "Security of Processing",
        "description": "Implement appropriate technical and organizational measures to ensure data security",
        "category": "Data Security",
        "requirements": ["Pseudonymization and encryption", "Confidentiality and integrity", "Regular testing"],
        "evidence_required": ["Security policies", "Penetration test reports", "Encryption configurations"],
        "automated_checks": ["encryption_at_rest_check", "encryption_in_transit_check"],
        "status": ControlStatus.NOT_ASSESSED,
        "last_assessed": None,
        "next_assessment": datetime.utcnow() + timedelta(days=30),
        "effectiveness_score": 0.0,
        "owner": None,
        "findings_count": 0,
        "tags": ["gdpr", "data-security"]
    }
]

for ctrl in _default_controls:
    _controls[ctrl["id"]] = ctrl

# Initialize default policies
_default_policies = [
    {
        "policy_id": "pol-001",
        "name": "Password Policy",
        "description": "Requirements for password complexity, rotation, and storage",
        "framework": ComplianceFramework.NIST_CSF,
        "policy_type": "technical",
        "status": PolicyStatus.ACTIVE,
        "requirements": [
            {"id": "PWD-01", "description": "Minimum 12 characters", "automated": True},
            {"id": "PWD-02", "description": "Complexity requirements (upper, lower, number, special)", "automated": True},
            {"id": "PWD-03", "description": "Password history (last 12 passwords)", "automated": True},
            {"id": "PWD-04", "description": "Maximum age 90 days", "automated": True}
        ],
        "enforcement_rules": [
            {"rule": "password_length >= 12", "action": "block"},
            {"rule": "password_complexity == True", "action": "block"}
        ],
        "exceptions_allowed": True,
        "owner": "security_team",
        "version": 1,
        "created_at": datetime.utcnow(),
        "updated_at": datetime.utcnow(),
        "last_reviewed": datetime.utcnow(),
        "next_review": datetime.utcnow() + timedelta(days=90),
        "violations_count": 0,
        "exceptions_count": 0,
        "compliance_rate": 100.0,
        "tags": ["authentication", "access-control"]
    },
    {
        "policy_id": "pol-002",
        "name": "Data Encryption Policy",
        "description": "Requirements for encryption of data at rest and in transit",
        "framework": ComplianceFramework.PCI_DSS,
        "policy_type": "technical",
        "status": PolicyStatus.ACTIVE,
        "requirements": [
            {"id": "ENC-01", "description": "AES-256 for data at rest", "automated": True},
            {"id": "ENC-02", "description": "TLS 1.2+ for data in transit", "automated": True},
            {"id": "ENC-03", "description": "Key rotation every 12 months", "automated": True}
        ],
        "enforcement_rules": [
            {"rule": "encryption_algorithm in ['AES-256', 'AES-256-GCM']", "action": "alert"},
            {"rule": "tls_version >= 1.2", "action": "block"}
        ],
        "exceptions_allowed": True,
        "owner": "security_team",
        "version": 1,
        "created_at": datetime.utcnow(),
        "updated_at": datetime.utcnow(),
        "last_reviewed": datetime.utcnow(),
        "next_review": datetime.utcnow() + timedelta(days=90),
        "violations_count": 0,
        "exceptions_count": 0,
        "compliance_rate": 100.0,
        "tags": ["encryption", "data-protection"]
    },
    {
        "policy_id": "pol-003",
        "name": "Access Review Policy",
        "description": "Requirements for periodic access reviews and recertification",
        "framework": ComplianceFramework.SOC2,
        "policy_type": "administrative",
        "status": PolicyStatus.ACTIVE,
        "requirements": [
            {"id": "ACC-01", "description": "Quarterly access reviews for privileged accounts", "automated": False},
            {"id": "ACC-02", "description": "Annual access reviews for standard accounts", "automated": False},
            {"id": "ACC-03", "description": "Immediate access removal on termination", "automated": True}
        ],
        "enforcement_rules": [],
        "exceptions_allowed": True,
        "owner": "it_team",
        "version": 1,
        "created_at": datetime.utcnow(),
        "updated_at": datetime.utcnow(),
        "last_reviewed": datetime.utcnow(),
        "next_review": datetime.utcnow() + timedelta(days=90),
        "violations_count": 0,
        "exceptions_count": 0,
        "compliance_rate": 100.0,
        "tags": ["access-control", "governance"]
    }
]

for pol in _default_policies:
    _policies[pol["policy_id"]] = pol


# ============================================================================
# Control Endpoints
# ============================================================================

@router.post("/controls", response_model=ControlResponse, status_code=201)
async def create_control(request: ControlCreate):
    """Create a new compliance control."""
    control_id = f"ctrl-{uuid.uuid4().hex[:8]}"
    now = datetime.utcnow()
    
    control = {
        "id": control_id,
        "framework": request.framework,
        "control_id": request.control_id,
        "name": request.name,
        "description": request.description,
        "category": request.category,
        "requirements": request.requirements,
        "evidence_required": request.evidence_required,
        "automated_checks": request.automated_checks,
        "status": ControlStatus.NOT_ASSESSED,
        "last_assessed": None,
        "next_assessment": now + timedelta(days=30),
        "effectiveness_score": 0.0,
        "owner": request.owner,
        "findings_count": 0,
        "tags": request.tags
    }
    
    _controls[control_id] = control
    _add_audit_log("control_created", "system", "create", "control", control_id, {"name": request.name})
    
    return ControlResponse(**control)


@router.get("/controls", response_model=List[ControlResponse])
async def list_controls(
    framework: Optional[ComplianceFramework] = None,
    status: Optional[ControlStatus] = None,
    category: Optional[str] = None,
    owner: Optional[str] = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0)
):
    """List compliance controls."""
    controls = list(_controls.values())
    
    if framework:
        controls = [c for c in controls if c["framework"] == framework]
    if status:
        controls = [c for c in controls if c["status"] == status]
    if category:
        controls = [c for c in controls if c["category"].lower() == category.lower()]
    if owner:
        controls = [c for c in controls if c["owner"] == owner]
    
    return [ControlResponse(**c) for c in controls[offset:offset + limit]]


@router.get("/controls/{control_id}", response_model=ControlResponse)
async def get_control(control_id: str):
    """Get a specific control."""
    if control_id not in _controls:
        raise HTTPException(status_code=404, detail=f"Control {control_id} not found")
    return ControlResponse(**_controls[control_id])


@router.put("/controls/{control_id}/status", response_model=ControlResponse)
async def update_control_status(
    control_id: str,
    status: ControlStatus,
    effectiveness_score: float = Query(default=0.0, ge=0.0, le=1.0)
):
    """Update control status."""
    if control_id not in _controls:
        raise HTTPException(status_code=404, detail=f"Control {control_id} not found")
    
    control = _controls[control_id]
    control["status"] = status
    control["effectiveness_score"] = effectiveness_score
    control["last_assessed"] = datetime.utcnow()
    control["next_assessment"] = datetime.utcnow() + timedelta(days=90)
    
    _add_audit_log("control_assessed", "system", "update", "control", control_id, {"status": status.value})
    
    return ControlResponse(**control)


# ============================================================================
# Policy Endpoints
# ============================================================================

@router.post("/policies", response_model=PolicyResponse, status_code=201)
async def create_policy(request: PolicyCreate):
    """Create a new compliance policy."""
    policy_id = f"pol-{uuid.uuid4().hex[:8]}"
    now = datetime.utcnow()
    
    policy = {
        "policy_id": policy_id,
        "name": request.name,
        "description": request.description,
        "framework": request.framework,
        "policy_type": request.policy_type,
        "status": PolicyStatus.DRAFT,
        "requirements": request.requirements,
        "enforcement_rules": request.enforcement_rules,
        "exceptions_allowed": request.exceptions_allowed,
        "owner": request.owner,
        "version": 1,
        "created_at": now,
        "updated_at": now,
        "last_reviewed": None,
        "next_review": now + timedelta(days=request.review_frequency_days),
        "violations_count": 0,
        "exceptions_count": 0,
        "compliance_rate": 100.0,
        "tags": request.tags
    }
    
    _policies[policy_id] = policy
    _add_audit_log("policy_created", "system", "create", "policy", policy_id, {"name": request.name})
    
    return PolicyResponse(**policy)


@router.get("/policies", response_model=List[PolicyResponse])
async def list_policies(
    framework: Optional[ComplianceFramework] = None,
    status: Optional[PolicyStatus] = None,
    policy_type: Optional[str] = None,
    owner: Optional[str] = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0)
):
    """List compliance policies."""
    policies = list(_policies.values())
    
    if framework:
        policies = [p for p in policies if p["framework"] == framework]
    if status:
        policies = [p for p in policies if p["status"] == status]
    if policy_type:
        policies = [p for p in policies if p["policy_type"] == policy_type]
    if owner:
        policies = [p for p in policies if p["owner"] == owner]
    
    policies.sort(key=lambda x: x["updated_at"], reverse=True)
    
    return [PolicyResponse(**p) for p in policies[offset:offset + limit]]


@router.get("/policies/{policy_id}", response_model=PolicyResponse)
async def get_policy(policy_id: str):
    """Get a specific policy."""
    if policy_id not in _policies:
        raise HTTPException(status_code=404, detail=f"Policy {policy_id} not found")
    return PolicyResponse(**_policies[policy_id])


@router.post("/policies/{policy_id}/activate", response_model=PolicyResponse)
async def activate_policy(policy_id: str):
    """Activate a policy."""
    if policy_id not in _policies:
        raise HTTPException(status_code=404, detail=f"Policy {policy_id} not found")
    
    policy = _policies[policy_id]
    policy["status"] = PolicyStatus.ACTIVE
    policy["updated_at"] = datetime.utcnow()
    
    _add_audit_log("policy_activated", "system", "activate", "policy", policy_id, {})
    
    return PolicyResponse(**policy)


@router.post("/policies/{policy_id}/check")
async def check_policy_compliance(policy_id: str, target: Dict[str, Any]):
    """Check compliance against a specific policy."""
    if policy_id not in _policies:
        raise HTTPException(status_code=404, detail=f"Policy {policy_id} not found")
    
    policy = _policies[policy_id]
    
    # Simulate compliance check
    violations = []
    for rule in policy["enforcement_rules"]:
        # Simple rule evaluation simulation
        import random
        if random.random() < 0.1:  # 10% chance of violation
            violations.append({
                "rule": rule["rule"],
                "action": rule["action"],
                "details": "Simulated violation"
            })
    
    compliant = len(violations) == 0
    
    return {
        "policy_id": policy_id,
        "target": target,
        "compliant": compliant,
        "violations": violations,
        "checked_at": datetime.utcnow().isoformat()
    }


# ============================================================================
# Assessment Endpoints
# ============================================================================

@router.post("/assessments", response_model=AssessmentResponse, status_code=201)
async def create_assessment(request: AssessmentCreate):
    """Create a new compliance assessment."""
    assessment_id = f"assess-{uuid.uuid4().hex[:8]}"
    now = datetime.utcnow()
    
    assessment = {
        "assessment_id": assessment_id,
        "name": request.name,
        "description": request.description,
        "framework": request.framework,
        "scope": request.scope,
        "control_ids": request.control_ids,
        "status": AssessmentStatus.SCHEDULED,
        "assessor": request.assessor,
        "scheduled_date": request.scheduled_date,
        "started_at": None,
        "completed_at": None,
        "assessment_type": request.assessment_type,
        "findings": [],
        "overall_score": 0.0,
        "controls_assessed": 0,
        "controls_compliant": 0,
        "controls_non_compliant": 0
    }
    
    _assessments[assessment_id] = assessment
    _add_audit_log("assessment_created", "system", "create", "assessment", assessment_id, {"name": request.name})
    
    return AssessmentResponse(**assessment)


@router.get("/assessments", response_model=List[AssessmentResponse])
async def list_assessments(
    framework: Optional[ComplianceFramework] = None,
    status: Optional[AssessmentStatus] = None,
    assessor: Optional[str] = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0)
):
    """List compliance assessments."""
    assessments = list(_assessments.values())
    
    if framework:
        assessments = [a for a in assessments if a["framework"] == framework]
    if status:
        assessments = [a for a in assessments if a["status"] == status]
    if assessor:
        assessments = [a for a in assessments if a["assessor"] == assessor]
    
    assessments.sort(key=lambda x: x["scheduled_date"], reverse=True)
    
    return [AssessmentResponse(**a) for a in assessments[offset:offset + limit]]


@router.get("/assessments/{assessment_id}", response_model=AssessmentResponse)
async def get_assessment(assessment_id: str):
    """Get a specific assessment."""
    if assessment_id not in _assessments:
        raise HTTPException(status_code=404, detail=f"Assessment {assessment_id} not found")
    return AssessmentResponse(**_assessments[assessment_id])


@router.post("/assessments/{assessment_id}/start", response_model=AssessmentResponse)
async def start_assessment(assessment_id: str, background_tasks: BackgroundTasks):
    """Start an assessment."""
    if assessment_id not in _assessments:
        raise HTTPException(status_code=404, detail=f"Assessment {assessment_id} not found")
    
    assessment = _assessments[assessment_id]
    assessment["status"] = AssessmentStatus.IN_PROGRESS
    assessment["started_at"] = datetime.utcnow()
    
    background_tasks.add_task(_run_assessment, assessment_id)
    
    return AssessmentResponse(**assessment)


@router.post("/assessments/{assessment_id}/complete", response_model=AssessmentResponse)
async def complete_assessment(assessment_id: str):
    """Complete an assessment."""
    if assessment_id not in _assessments:
        raise HTTPException(status_code=404, detail=f"Assessment {assessment_id} not found")
    
    assessment = _assessments[assessment_id]
    assessment["status"] = AssessmentStatus.COMPLETED
    assessment["completed_at"] = datetime.utcnow()
    
    _add_audit_log("assessment_completed", "system", "complete", "assessment", assessment_id, {
        "score": assessment["overall_score"]
    })
    
    return AssessmentResponse(**assessment)


# ============================================================================
# Violation Endpoints
# ============================================================================

@router.post("/violations", response_model=ViolationResponse, status_code=201)
async def create_violation(request: ViolationCreate):
    """Report a policy violation."""
    if request.policy_id not in _policies:
        raise HTTPException(status_code=404, detail=f"Policy {request.policy_id} not found")
    
    violation_id = f"viol-{uuid.uuid4().hex[:8]}"
    now = datetime.utcnow()
    
    violation = {
        "violation_id": violation_id,
        "policy_id": request.policy_id,
        "control_id": request.control_id,
        "title": request.title,
        "description": request.description,
        "severity": request.severity,
        "status": "open",
        "affected_systems": request.affected_systems,
        "affected_users": request.affected_users,
        "evidence": request.evidence,
        "remediation_steps": request.remediation_steps,
        "remediation_deadline": request.remediation_deadline,
        "detected_at": now,
        "resolved_at": None,
        "resolved_by": None,
        "exception_id": None
    }
    
    _violations[violation_id] = violation
    _policies[request.policy_id]["violations_count"] += 1
    
    _add_audit_log("violation_reported", "system", "create", "violation", violation_id, {
        "severity": request.severity.value,
        "policy_id": request.policy_id
    })
    
    return ViolationResponse(**violation)


@router.get("/violations", response_model=List[ViolationResponse])
async def list_violations(
    policy_id: Optional[str] = None,
    severity: Optional[ViolationSeverity] = None,
    status: Optional[str] = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0)
):
    """List policy violations."""
    violations = list(_violations.values())
    
    if policy_id:
        violations = [v for v in violations if v["policy_id"] == policy_id]
    if severity:
        violations = [v for v in violations if v["severity"] == severity]
    if status:
        violations = [v for v in violations if v["status"] == status]
    
    violations.sort(key=lambda x: x["detected_at"], reverse=True)
    
    return [ViolationResponse(**v) for v in violations[offset:offset + limit]]


@router.get("/violations/{violation_id}", response_model=ViolationResponse)
async def get_violation(violation_id: str):
    """Get a specific violation."""
    if violation_id not in _violations:
        raise HTTPException(status_code=404, detail=f"Violation {violation_id} not found")
    return ViolationResponse(**_violations[violation_id])


@router.post("/violations/{violation_id}/resolve", response_model=ViolationResponse)
async def resolve_violation(violation_id: str, resolved_by: str, resolution_notes: str = ""):
    """Resolve a violation."""
    if violation_id not in _violations:
        raise HTTPException(status_code=404, detail=f"Violation {violation_id} not found")
    
    violation = _violations[violation_id]
    violation["status"] = "resolved"
    violation["resolved_at"] = datetime.utcnow()
    violation["resolved_by"] = resolved_by
    
    _add_audit_log("violation_resolved", resolved_by, "resolve", "violation", violation_id, {
        "resolution_notes": resolution_notes
    })
    
    return ViolationResponse(**violation)


# ============================================================================
# Exception Endpoints
# ============================================================================

@router.post("/exceptions", response_model=ExceptionResponse, status_code=201)
async def create_exception(request: ExceptionCreate):
    """Request a policy exception."""
    if request.policy_id not in _policies:
        raise HTTPException(status_code=404, detail=f"Policy {request.policy_id} not found")
    
    policy = _policies[request.policy_id]
    if not policy["exceptions_allowed"]:
        raise HTTPException(status_code=400, detail="Exceptions not allowed for this policy")
    
    exception_id = f"exc-{uuid.uuid4().hex[:8]}"
    now = datetime.utcnow()
    
    exception = {
        "exception_id": exception_id,
        "policy_id": request.policy_id,
        "violation_id": request.violation_id,
        "title": request.title,
        "justification": request.justification,
        "risk_assessment": request.risk_assessment,
        "compensating_controls": request.compensating_controls,
        "status": ExceptionStatus.PENDING,
        "requested_by": request.requested_by,
        "requested_at": now,
        "approver": request.approver,
        "approved_at": None,
        "expiration_date": request.expiration_date,
        "scope": request.scope,
        "review_notes": None
    }
    
    _exceptions[exception_id] = exception
    
    _add_audit_log("exception_requested", request.requested_by, "create", "exception", exception_id, {
        "policy_id": request.policy_id
    })
    
    return ExceptionResponse(**exception)


@router.get("/exceptions", response_model=List[ExceptionResponse])
async def list_exceptions(
    policy_id: Optional[str] = None,
    status: Optional[ExceptionStatus] = None,
    approver: Optional[str] = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0)
):
    """List policy exceptions."""
    exceptions = list(_exceptions.values())
    
    if policy_id:
        exceptions = [e for e in exceptions if e["policy_id"] == policy_id]
    if status:
        exceptions = [e for e in exceptions if e["status"] == status]
    if approver:
        exceptions = [e for e in exceptions if e["approver"] == approver]
    
    exceptions.sort(key=lambda x: x["requested_at"], reverse=True)
    
    return [ExceptionResponse(**e) for e in exceptions[offset:offset + limit]]


@router.get("/exceptions/{exception_id}", response_model=ExceptionResponse)
async def get_exception(exception_id: str):
    """Get a specific exception."""
    if exception_id not in _exceptions:
        raise HTTPException(status_code=404, detail=f"Exception {exception_id} not found")
    return ExceptionResponse(**_exceptions[exception_id])


@router.post("/exceptions/{exception_id}/approve", response_model=ExceptionResponse)
async def approve_exception(exception_id: str, approved_by: str, review_notes: str = ""):
    """Approve an exception."""
    if exception_id not in _exceptions:
        raise HTTPException(status_code=404, detail=f"Exception {exception_id} not found")
    
    exception = _exceptions[exception_id]
    
    if exception["status"] != ExceptionStatus.PENDING:
        raise HTTPException(status_code=400, detail="Exception is not pending")
    
    exception["status"] = ExceptionStatus.APPROVED
    exception["approved_at"] = datetime.utcnow()
    exception["review_notes"] = review_notes
    
    # Update policy exception count
    _policies[exception["policy_id"]]["exceptions_count"] += 1
    
    # If linked to a violation, update it
    if exception["violation_id"] and exception["violation_id"] in _violations:
        _violations[exception["violation_id"]]["exception_id"] = exception_id
        _violations[exception["violation_id"]]["status"] = "exception_granted"
    
    _add_audit_log("exception_approved", approved_by, "approve", "exception", exception_id, {})
    
    return ExceptionResponse(**exception)


@router.post("/exceptions/{exception_id}/reject", response_model=ExceptionResponse)
async def reject_exception(exception_id: str, rejected_by: str, review_notes: str):
    """Reject an exception."""
    if exception_id not in _exceptions:
        raise HTTPException(status_code=404, detail=f"Exception {exception_id} not found")
    
    exception = _exceptions[exception_id]
    
    if exception["status"] != ExceptionStatus.PENDING:
        raise HTTPException(status_code=400, detail="Exception is not pending")
    
    exception["status"] = ExceptionStatus.REJECTED
    exception["review_notes"] = review_notes
    
    _add_audit_log("exception_rejected", rejected_by, "reject", "exception", exception_id, {
        "reason": review_notes
    })
    
    return ExceptionResponse(**exception)


# ============================================================================
# Audit Log Endpoints
# ============================================================================

@router.get("/audit-log", response_model=List[AuditLogEntry])
async def get_audit_log(
    event_type: Optional[str] = None,
    actor: Optional[str] = None,
    resource_type: Optional[str] = None,
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0)
):
    """Get compliance audit log."""
    entries = _audit_log.copy()
    
    if event_type:
        entries = [e for e in entries if e["event_type"] == event_type]
    if actor:
        entries = [e for e in entries if e["actor"] == actor]
    if resource_type:
        entries = [e for e in entries if e["resource_type"] == resource_type]
    if start_time:
        entries = [e for e in entries if e["timestamp"] >= start_time]
    if end_time:
        entries = [e for e in entries if e["timestamp"] <= end_time]
    
    entries.sort(key=lambda x: x["timestamp"], reverse=True)
    
    return [AuditLogEntry(**e) for e in entries[offset:offset + limit]]


# ============================================================================
# Reports and Dashboard Endpoints
# ============================================================================

@router.get("/dashboard")
async def get_compliance_dashboard():
    """Get compliance dashboard data."""
    controls = list(_controls.values())
    policies = list(_policies.values())
    violations = list(_violations.values())
    exceptions = list(_exceptions.values())
    
    # Control statistics
    control_stats = {
        "total": len(controls),
        "by_status": _count_by_field(controls, "status"),
        "by_framework": _count_by_field(controls, "framework"),
        "compliant": sum(1 for c in controls if c["status"] == ControlStatus.COMPLIANT),
        "non_compliant": sum(1 for c in controls if c["status"] == ControlStatus.NON_COMPLIANT)
    }
    
    # Calculate compliance score
    assessed_controls = [c for c in controls if c["status"] != ControlStatus.NOT_ASSESSED]
    if assessed_controls:
        compliant_controls = sum(1 for c in assessed_controls if c["status"] == ControlStatus.COMPLIANT)
        compliance_score = (compliant_controls / len(assessed_controls)) * 100
    else:
        compliance_score = 0.0
    
    # Violation statistics
    open_violations = [v for v in violations if v["status"] == "open"]
    violation_stats = {
        "total": len(violations),
        "open": len(open_violations),
        "by_severity": _count_by_field(open_violations, "severity"),
        "overdue": sum(1 for v in open_violations if v["remediation_deadline"] and v["remediation_deadline"] < datetime.utcnow())
    }
    
    # Exception statistics
    exception_stats = {
        "total": len(exceptions),
        "pending": sum(1 for e in exceptions if e["status"] == ExceptionStatus.PENDING),
        "active": sum(1 for e in exceptions if e["status"] == ExceptionStatus.APPROVED and e["expiration_date"] > datetime.utcnow()),
        "expiring_soon": sum(1 for e in exceptions if e["status"] == ExceptionStatus.APPROVED and datetime.utcnow() < e["expiration_date"] < datetime.utcnow() + timedelta(days=30))
    }
    
    return {
        "overall_compliance_score": compliance_score,
        "controls": control_stats,
        "policies": {
            "total": len(policies),
            "active": sum(1 for p in policies if p["status"] == PolicyStatus.ACTIVE),
            "requiring_review": sum(1 for p in policies if p["next_review"] < datetime.utcnow())
        },
        "violations": violation_stats,
        "exceptions": exception_stats,
        "recent_activity": _audit_log[-10:] if _audit_log else []
    }


@router.get("/reports/framework/{framework}")
async def get_framework_report(framework: ComplianceFramework):
    """Generate a compliance report for a specific framework."""
    controls = [c for c in _controls.values() if c["framework"] == framework]
    policies = [p for p in _policies.values() if p["framework"] == framework]
    
    # Calculate framework compliance score
    assessed = [c for c in controls if c["status"] != ControlStatus.NOT_ASSESSED]
    if assessed:
        compliant = sum(1 for c in assessed if c["status"] == ControlStatus.COMPLIANT)
        compliance_score = (compliant / len(assessed)) * 100
    else:
        compliance_score = 0.0
    
    # Group controls by category
    by_category = {}
    for control in controls:
        cat = control["category"]
        if cat not in by_category:
            by_category[cat] = {"controls": [], "compliant": 0, "non_compliant": 0}
        by_category[cat]["controls"].append(control["control_id"])
        if control["status"] == ControlStatus.COMPLIANT:
            by_category[cat]["compliant"] += 1
        elif control["status"] == ControlStatus.NON_COMPLIANT:
            by_category[cat]["non_compliant"] += 1
    
    return {
        "framework": framework.value,
        "generated_at": datetime.utcnow().isoformat(),
        "overall_score": compliance_score,
        "summary": {
            "total_controls": len(controls),
            "assessed": len(assessed),
            "compliant": sum(1 for c in controls if c["status"] == ControlStatus.COMPLIANT),
            "non_compliant": sum(1 for c in controls if c["status"] == ControlStatus.NON_COMPLIANT),
            "partially_compliant": sum(1 for c in controls if c["status"] == ControlStatus.PARTIALLY_COMPLIANT)
        },
        "by_category": by_category,
        "policies_count": len(policies),
        "recommendations": _generate_framework_recommendations(controls)
    }


# ============================================================================
# Statistics Endpoint
# ============================================================================

@router.get("/stats")
async def get_compliance_stats():
    """Get comprehensive compliance statistics."""
    return {
        "controls": {
            "total": len(_controls),
            "by_status": _count_by_field(list(_controls.values()), "status"),
            "by_framework": _count_by_field(list(_controls.values()), "framework")
        },
        "policies": {
            "total": len(_policies),
            "active": sum(1 for p in _policies.values() if p["status"] == PolicyStatus.ACTIVE)
        },
        "assessments": {
            "total": len(_assessments),
            "by_status": _count_by_field(list(_assessments.values()), "status")
        },
        "violations": {
            "total": len(_violations),
            "open": sum(1 for v in _violations.values() if v["status"] == "open"),
            "by_severity": _count_by_field(list(_violations.values()), "severity")
        },
        "exceptions": {
            "total": len(_exceptions),
            "by_status": _count_by_field(list(_exceptions.values()), "status")
        },
        "audit_log_entries": len(_audit_log)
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


def _add_audit_log(event_type: str, actor: str, action: str, resource_type: str, resource_id: str, details: Dict):
    """Add an audit log entry."""
    entry = {
        "entry_id": f"audit-{uuid.uuid4().hex[:8]}",
        "timestamp": datetime.utcnow(),
        "event_type": event_type,
        "actor": actor,
        "action": action,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "details": details,
        "source_ip": None,
        "result": "success"
    }
    _audit_log.append(entry)
    
    # Keep only last 10000 entries
    if len(_audit_log) > 10000:
        _audit_log.pop(0)


def _generate_framework_recommendations(controls: List[Dict]) -> List[str]:
    """Generate recommendations based on control status."""
    recommendations = []
    
    non_compliant = [c for c in controls if c["status"] == ControlStatus.NON_COMPLIANT]
    not_assessed = [c for c in controls if c["status"] == ControlStatus.NOT_ASSESSED]
    
    if not_assessed:
        recommendations.append(f"Assess {len(not_assessed)} controls that have not been evaluated")
    
    if non_compliant:
        recommendations.append(f"Address {len(non_compliant)} non-compliant controls")
        
        # Priority recommendations by category
        categories = set(c["category"] for c in non_compliant)
        for cat in categories:
            cat_count = sum(1 for c in non_compliant if c["category"] == cat)
            recommendations.append(f"Focus on {cat} category with {cat_count} non-compliant controls")
    
    return recommendations


async def _run_assessment(assessment_id: str):
    """Run an assessment (simulated)."""
    import asyncio
    import random
    
    await asyncio.sleep(2)
    
    if assessment_id not in _assessments:
        return
    
    assessment = _assessments[assessment_id]
    
    # Assess controls
    findings = []
    compliant = 0
    non_compliant = 0
    
    control_ids = assessment["control_ids"] or list(_controls.keys())
    
    for ctrl_id in control_ids:
        if ctrl_id not in _controls:
            continue
        
        control = _controls[ctrl_id]
        
        # Simulate assessment result
        is_compliant = random.random() > 0.2
        
        if is_compliant:
            compliant += 1
            control["status"] = ControlStatus.COMPLIANT
            control["effectiveness_score"] = random.uniform(0.7, 1.0)
        else:
            non_compliant += 1
            control["status"] = ControlStatus.NON_COMPLIANT
            control["effectiveness_score"] = random.uniform(0.1, 0.5)
            findings.append({
                "control_id": ctrl_id,
                "finding": f"Control {control['control_id']} found non-compliant",
                "severity": random.choice(["high", "medium", "low"]),
                "recommendation": "Implement required controls"
            })
        
        control["last_assessed"] = datetime.utcnow()
        control["next_assessment"] = datetime.utcnow() + timedelta(days=90)
    
    assessment["findings"] = findings
    assessment["controls_assessed"] = len(control_ids)
    assessment["controls_compliant"] = compliant
    assessment["controls_non_compliant"] = non_compliant
    assessment["overall_score"] = (compliant / len(control_ids) * 100) if control_ids else 0
    assessment["status"] = AssessmentStatus.COMPLETED
    assessment["completed_at"] = datetime.utcnow()
