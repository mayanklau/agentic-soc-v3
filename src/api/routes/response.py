"""
Response API Routes - Incident Response and Automated Response Actions
"""
from fastapi import APIRouter, HTTPException, Depends, Query, BackgroundTasks
from pydantic import BaseModel, Field
from typing import Optional, List, Dict, Any
from datetime import datetime
from enum import Enum
import uuid

router = APIRouter(prefix="/response", tags=["Response"])


# ============================================================================
# Enums
# ============================================================================

class ActionType(str, Enum):
    BLOCK_IP = "block_ip"
    BLOCK_DOMAIN = "block_domain"
    BLOCK_HASH = "block_hash"
    ISOLATE_HOST = "isolate_host"
    DISABLE_USER = "disable_user"
    RESET_PASSWORD = "reset_password"
    REVOKE_SESSIONS = "revoke_sessions"
    QUARANTINE_FILE = "quarantine_file"
    KILL_PROCESS = "kill_process"
    UPDATE_FIREWALL = "update_firewall"
    SEND_NOTIFICATION = "send_notification"
    CREATE_TICKET = "create_ticket"
    RUN_SCRIPT = "run_script"
    COLLECT_EVIDENCE = "collect_evidence"
    SNAPSHOT_SYSTEM = "snapshot_system"
    ROLLBACK_CHANGE = "rollback_change"
    CUSTOM = "custom"


class ActionStatus(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    FAILED = "failed"
    ROLLED_BACK = "rolled_back"
    CANCELLED = "cancelled"


class PlaybookStatus(str, Enum):
    DRAFT = "draft"
    ACTIVE = "active"
    TESTING = "testing"
    DEPRECATED = "deprecated"
    ARCHIVED = "archived"


class ApprovalStatus(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    AUTO_APPROVED = "auto_approved"
    EXPIRED = "expired"


# ============================================================================
# Request/Response Models
# ============================================================================

class ActionRequest(BaseModel):
    action_type: ActionType
    target: str = Field(..., description="Target of the action (IP, hostname, user, etc.)")
    parameters: Dict[str, Any] = Field(default_factory=dict)
    reason: str = Field(..., min_length=10, description="Reason for the action")
    incident_id: Optional[str] = None
    alert_id: Optional[str] = None
    requires_approval: bool = True
    auto_rollback: bool = False
    rollback_after_minutes: Optional[int] = None
    priority: int = Field(default=3, ge=1, le=5)
    tags: List[str] = Field(default_factory=list)


class ActionResponse(BaseModel):
    action_id: str
    action_type: ActionType
    target: str
    status: ActionStatus
    parameters: Dict[str, Any]
    reason: str
    incident_id: Optional[str]
    alert_id: Optional[str]
    requires_approval: bool
    approval_status: ApprovalStatus
    approved_by: Optional[str]
    approved_at: Optional[datetime]
    created_at: datetime
    started_at: Optional[datetime]
    completed_at: Optional[datetime]
    result: Optional[Dict[str, Any]]
    error_message: Optional[str]
    rollback_action_id: Optional[str]
    tags: List[str]


class BulkActionRequest(BaseModel):
    action_type: ActionType
    targets: List[str] = Field(..., min_items=1, max_items=100)
    parameters: Dict[str, Any] = Field(default_factory=dict)
    reason: str
    incident_id: Optional[str] = None
    requires_approval: bool = True


class BulkActionResponse(BaseModel):
    bulk_action_id: str
    action_ids: List[str]
    total_targets: int
    status: str
    created_at: datetime


class PlaybookCreate(BaseModel):
    name: str = Field(..., min_length=3, max_length=100)
    description: str
    trigger_conditions: Dict[str, Any] = Field(default_factory=dict)
    steps: List[Dict[str, Any]] = Field(..., min_items=1)
    auto_execute: bool = False
    requires_approval: bool = True
    timeout_minutes: int = Field(default=60, ge=1, le=1440)
    tags: List[str] = Field(default_factory=list)
    enabled: bool = True


class PlaybookResponse(BaseModel):
    playbook_id: str
    name: str
    description: str
    trigger_conditions: Dict[str, Any]
    steps: List[Dict[str, Any]]
    auto_execute: bool
    requires_approval: bool
    timeout_minutes: int
    status: PlaybookStatus
    version: int
    created_at: datetime
    updated_at: datetime
    created_by: str
    executions_count: int
    success_rate: float
    avg_execution_time: float
    tags: List[str]
    enabled: bool


class PlaybookExecutionRequest(BaseModel):
    playbook_id: str
    incident_id: Optional[str] = None
    alert_id: Optional[str] = None
    context: Dict[str, Any] = Field(default_factory=dict)
    skip_approval: bool = False


class PlaybookExecutionResponse(BaseModel):
    execution_id: str
    playbook_id: str
    playbook_name: str
    status: str
    current_step: int
    total_steps: int
    started_at: datetime
    completed_at: Optional[datetime]
    step_results: List[Dict[str, Any]]
    context: Dict[str, Any]


class ApprovalRequest(BaseModel):
    action: str = Field(..., pattern="^(approve|reject)$")
    comments: Optional[str] = None
    approved_by: str


class RollbackRequest(BaseModel):
    reason: str = Field(..., min_length=10)
    force: bool = False


class ContainmentRequest(BaseModel):
    target_type: str = Field(..., pattern="^(host|user|network_segment)$")
    target_id: str
    containment_level: str = Field(default="partial", pattern="^(full|partial|monitoring)$")
    reason: str
    duration_hours: Optional[int] = Field(default=24, ge=1, le=168)
    allow_list: List[str] = Field(default_factory=list)


class ContainmentResponse(BaseModel):
    containment_id: str
    target_type: str
    target_id: str
    containment_level: str
    status: str
    reason: str
    started_at: datetime
    expires_at: Optional[datetime]
    actions_taken: List[Dict[str, Any]]
    allow_list: List[str]


# ============================================================================
# In-Memory Storage (Replace with database in production)
# ============================================================================

_actions: Dict[str, Dict[str, Any]] = {}
_playbooks: Dict[str, Dict[str, Any]] = {}
_executions: Dict[str, Dict[str, Any]] = {}
_containments: Dict[str, Dict[str, Any]] = {}

# Initialize default playbooks
_default_playbooks = [
    {
        "playbook_id": "pb-001",
        "name": "Malware Containment",
        "description": "Automated containment for malware infections",
        "trigger_conditions": {"alert_type": "malware", "severity": ["high", "critical"]},
        "steps": [
            {"step": 1, "action": "isolate_host", "description": "Isolate infected host"},
            {"step": 2, "action": "kill_process", "description": "Terminate malicious processes"},
            {"step": 3, "action": "quarantine_file", "description": "Quarantine malicious files"},
            {"step": 4, "action": "collect_evidence", "description": "Collect forensic evidence"},
            {"step": 5, "action": "send_notification", "description": "Notify security team"}
        ],
        "auto_execute": False,
        "requires_approval": True,
        "timeout_minutes": 30,
        "status": PlaybookStatus.ACTIVE,
        "version": 1,
        "created_at": datetime.utcnow(),
        "updated_at": datetime.utcnow(),
        "created_by": "system",
        "executions_count": 0,
        "success_rate": 0.0,
        "avg_execution_time": 0.0,
        "tags": ["malware", "containment", "automated"],
        "enabled": True
    },
    {
        "playbook_id": "pb-002",
        "name": "Phishing Response",
        "description": "Response playbook for phishing incidents",
        "trigger_conditions": {"alert_type": "phishing"},
        "steps": [
            {"step": 1, "action": "disable_user", "description": "Disable compromised user account"},
            {"step": 2, "action": "revoke_sessions", "description": "Revoke all active sessions"},
            {"step": 3, "action": "reset_password", "description": "Force password reset"},
            {"step": 4, "action": "block_domain", "description": "Block phishing domain"},
            {"step": 5, "action": "send_notification", "description": "Notify user and manager"},
            {"step": 6, "action": "create_ticket", "description": "Create incident ticket"}
        ],
        "auto_execute": False,
        "requires_approval": True,
        "timeout_minutes": 60,
        "status": PlaybookStatus.ACTIVE,
        "version": 1,
        "created_at": datetime.utcnow(),
        "updated_at": datetime.utcnow(),
        "created_by": "system",
        "executions_count": 0,
        "success_rate": 0.0,
        "avg_execution_time": 0.0,
        "tags": ["phishing", "account-compromise"],
        "enabled": True
    },
    {
        "playbook_id": "pb-003",
        "name": "Brute Force Mitigation",
        "description": "Automated response to brute force attacks",
        "trigger_conditions": {"alert_type": "brute_force", "threshold": 10},
        "steps": [
            {"step": 1, "action": "block_ip", "description": "Block attacking IP"},
            {"step": 2, "action": "update_firewall", "description": "Update firewall rules"},
            {"step": 3, "action": "send_notification", "description": "Alert security team"},
            {"step": 4, "action": "create_ticket", "description": "Document incident"}
        ],
        "auto_execute": True,
        "requires_approval": False,
        "timeout_minutes": 15,
        "status": PlaybookStatus.ACTIVE,
        "version": 1,
        "created_at": datetime.utcnow(),
        "updated_at": datetime.utcnow(),
        "created_by": "system",
        "executions_count": 0,
        "success_rate": 0.0,
        "avg_execution_time": 0.0,
        "tags": ["brute-force", "automated", "firewall"],
        "enabled": True
    },
    {
        "playbook_id": "pb-004",
        "name": "Data Exfiltration Response",
        "description": "Response to potential data exfiltration",
        "trigger_conditions": {"alert_type": "data_exfiltration", "severity": ["critical"]},
        "steps": [
            {"step": 1, "action": "isolate_host", "description": "Immediately isolate source host"},
            {"step": 2, "action": "block_ip", "description": "Block destination IPs"},
            {"step": 3, "action": "disable_user", "description": "Disable associated user accounts"},
            {"step": 4, "action": "snapshot_system", "description": "Create system snapshot for forensics"},
            {"step": 5, "action": "collect_evidence", "description": "Collect network and host evidence"},
            {"step": 6, "action": "send_notification", "description": "Escalate to incident response team"},
            {"step": 7, "action": "create_ticket", "description": "Create P1 incident ticket"}
        ],
        "auto_execute": False,
        "requires_approval": True,
        "timeout_minutes": 45,
        "status": PlaybookStatus.ACTIVE,
        "version": 1,
        "created_at": datetime.utcnow(),
        "updated_at": datetime.utcnow(),
        "created_by": "system",
        "executions_count": 0,
        "success_rate": 0.0,
        "avg_execution_time": 0.0,
        "tags": ["data-exfiltration", "critical", "dlp"],
        "enabled": True
    }
]

for pb in _default_playbooks:
    _playbooks[pb["playbook_id"]] = pb


# ============================================================================
# Action Endpoints
# ============================================================================

@router.post("/actions", response_model=ActionResponse, status_code=201)
async def create_action(request: ActionRequest, background_tasks: BackgroundTasks):
    """Create a new response action."""
    action_id = f"act-{uuid.uuid4().hex[:12]}"
    now = datetime.utcnow()
    
    action = {
        "action_id": action_id,
        "action_type": request.action_type,
        "target": request.target,
        "status": ActionStatus.PENDING,
        "parameters": request.parameters,
        "reason": request.reason,
        "incident_id": request.incident_id,
        "alert_id": request.alert_id,
        "requires_approval": request.requires_approval,
        "approval_status": ApprovalStatus.PENDING if request.requires_approval else ApprovalStatus.AUTO_APPROVED,
        "approved_by": None,
        "approved_at": None,
        "created_at": now,
        "started_at": None,
        "completed_at": None,
        "result": None,
        "error_message": None,
        "auto_rollback": request.auto_rollback,
        "rollback_after_minutes": request.rollback_after_minutes,
        "rollback_action_id": None,
        "priority": request.priority,
        "tags": request.tags
    }
    
    _actions[action_id] = action
    
    # If no approval required, start execution in background
    if not request.requires_approval:
        background_tasks.add_task(_execute_action, action_id)
    
    return ActionResponse(**action)


@router.get("/actions", response_model=List[ActionResponse])
async def list_actions(
    status: Optional[ActionStatus] = None,
    action_type: Optional[ActionType] = None,
    incident_id: Optional[str] = None,
    target: Optional[str] = None,
    approval_status: Optional[ApprovalStatus] = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0)
):
    """List response actions with filtering."""
    actions = list(_actions.values())
    
    if status:
        actions = [a for a in actions if a["status"] == status]
    if action_type:
        actions = [a for a in actions if a["action_type"] == action_type]
    if incident_id:
        actions = [a for a in actions if a["incident_id"] == incident_id]
    if target:
        actions = [a for a in actions if target.lower() in a["target"].lower()]
    if approval_status:
        actions = [a for a in actions if a["approval_status"] == approval_status]
    
    # Sort by created_at descending
    actions.sort(key=lambda x: x["created_at"], reverse=True)
    
    return [ActionResponse(**a) for a in actions[offset:offset + limit]]


@router.get("/actions/{action_id}", response_model=ActionResponse)
async def get_action(action_id: str):
    """Get a specific action by ID."""
    if action_id not in _actions:
        raise HTTPException(status_code=404, detail=f"Action {action_id} not found")
    return ActionResponse(**_actions[action_id])


@router.post("/actions/{action_id}/approve", response_model=ActionResponse)
async def approve_action(action_id: str, request: ApprovalRequest, background_tasks: BackgroundTasks):
    """Approve or reject a pending action."""
    if action_id not in _actions:
        raise HTTPException(status_code=404, detail=f"Action {action_id} not found")
    
    action = _actions[action_id]
    
    if action["approval_status"] != ApprovalStatus.PENDING:
        raise HTTPException(status_code=400, detail=f"Action is not pending approval")
    
    now = datetime.utcnow()
    
    if request.action == "approve":
        action["approval_status"] = ApprovalStatus.APPROVED
        action["approved_by"] = request.approved_by
        action["approved_at"] = now
        background_tasks.add_task(_execute_action, action_id)
    else:
        action["approval_status"] = ApprovalStatus.REJECTED
        action["status"] = ActionStatus.CANCELLED
        action["approved_by"] = request.approved_by
        action["approved_at"] = now
        action["error_message"] = f"Rejected: {request.comments or 'No reason provided'}"
    
    return ActionResponse(**action)


@router.post("/actions/{action_id}/rollback", response_model=ActionResponse)
async def rollback_action(action_id: str, request: RollbackRequest, background_tasks: BackgroundTasks):
    """Rollback a completed action."""
    if action_id not in _actions:
        raise HTTPException(status_code=404, detail=f"Action {action_id} not found")
    
    action = _actions[action_id]
    
    if action["status"] != ActionStatus.COMPLETED:
        raise HTTPException(status_code=400, detail="Only completed actions can be rolled back")
    
    # Create rollback action
    rollback_id = f"act-{uuid.uuid4().hex[:12]}"
    now = datetime.utcnow()
    
    rollback_action = {
        "action_id": rollback_id,
        "action_type": ActionType.ROLLBACK_CHANGE,
        "target": action["target"],
        "status": ActionStatus.PENDING,
        "parameters": {"original_action_id": action_id, "original_action_type": action["action_type"]},
        "reason": f"Rollback of {action_id}: {request.reason}",
        "incident_id": action["incident_id"],
        "alert_id": action["alert_id"],
        "requires_approval": not request.force,
        "approval_status": ApprovalStatus.AUTO_APPROVED if request.force else ApprovalStatus.PENDING,
        "approved_by": None,
        "approved_at": None,
        "created_at": now,
        "started_at": None,
        "completed_at": None,
        "result": None,
        "error_message": None,
        "auto_rollback": False,
        "rollback_after_minutes": None,
        "rollback_action_id": None,
        "priority": 1,
        "tags": ["rollback"]
    }
    
    _actions[rollback_id] = rollback_action
    action["rollback_action_id"] = rollback_id
    action["status"] = ActionStatus.ROLLED_BACK
    
    if request.force:
        background_tasks.add_task(_execute_action, rollback_id)
    
    return ActionResponse(**action)


@router.post("/actions/bulk", response_model=BulkActionResponse, status_code=201)
async def create_bulk_actions(request: BulkActionRequest, background_tasks: BackgroundTasks):
    """Create multiple actions for multiple targets."""
    bulk_id = f"bulk-{uuid.uuid4().hex[:12]}"
    now = datetime.utcnow()
    action_ids = []
    
    for target in request.targets:
        action_id = f"act-{uuid.uuid4().hex[:12]}"
        action = {
            "action_id": action_id,
            "action_type": request.action_type,
            "target": target,
            "status": ActionStatus.PENDING,
            "parameters": request.parameters,
            "reason": request.reason,
            "incident_id": request.incident_id,
            "alert_id": None,
            "requires_approval": request.requires_approval,
            "approval_status": ApprovalStatus.PENDING if request.requires_approval else ApprovalStatus.AUTO_APPROVED,
            "approved_by": None,
            "approved_at": None,
            "created_at": now,
            "started_at": None,
            "completed_at": None,
            "result": None,
            "error_message": None,
            "auto_rollback": False,
            "rollback_after_minutes": None,
            "rollback_action_id": None,
            "priority": 2,
            "tags": ["bulk", bulk_id]
        }
        _actions[action_id] = action
        action_ids.append(action_id)
        
        if not request.requires_approval:
            background_tasks.add_task(_execute_action, action_id)
    
    return BulkActionResponse(
        bulk_action_id=bulk_id,
        action_ids=action_ids,
        total_targets=len(request.targets),
        status="created",
        created_at=now
    )


# ============================================================================
# Playbook Endpoints
# ============================================================================

@router.post("/playbooks", response_model=PlaybookResponse, status_code=201)
async def create_playbook(request: PlaybookCreate):
    """Create a new response playbook."""
    playbook_id = f"pb-{uuid.uuid4().hex[:8]}"
    now = datetime.utcnow()
    
    playbook = {
        "playbook_id": playbook_id,
        "name": request.name,
        "description": request.description,
        "trigger_conditions": request.trigger_conditions,
        "steps": request.steps,
        "auto_execute": request.auto_execute,
        "requires_approval": request.requires_approval,
        "timeout_minutes": request.timeout_minutes,
        "status": PlaybookStatus.DRAFT,
        "version": 1,
        "created_at": now,
        "updated_at": now,
        "created_by": "api_user",
        "executions_count": 0,
        "success_rate": 0.0,
        "avg_execution_time": 0.0,
        "tags": request.tags,
        "enabled": request.enabled
    }
    
    _playbooks[playbook_id] = playbook
    return PlaybookResponse(**playbook)


@router.get("/playbooks", response_model=List[PlaybookResponse])
async def list_playbooks(
    status: Optional[PlaybookStatus] = None,
    enabled: Optional[bool] = None,
    tag: Optional[str] = None,
    search: Optional[str] = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0)
):
    """List playbooks with filtering."""
    playbooks = list(_playbooks.values())
    
    if status:
        playbooks = [p for p in playbooks if p["status"] == status]
    if enabled is not None:
        playbooks = [p for p in playbooks if p["enabled"] == enabled]
    if tag:
        playbooks = [p for p in playbooks if tag in p["tags"]]
    if search:
        search_lower = search.lower()
        playbooks = [p for p in playbooks if search_lower in p["name"].lower() or search_lower in p["description"].lower()]
    
    playbooks.sort(key=lambda x: x["updated_at"], reverse=True)
    
    return [PlaybookResponse(**p) for p in playbooks[offset:offset + limit]]


@router.get("/playbooks/{playbook_id}", response_model=PlaybookResponse)
async def get_playbook(playbook_id: str):
    """Get a specific playbook by ID."""
    if playbook_id not in _playbooks:
        raise HTTPException(status_code=404, detail=f"Playbook {playbook_id} not found")
    return PlaybookResponse(**_playbooks[playbook_id])


@router.put("/playbooks/{playbook_id}", response_model=PlaybookResponse)
async def update_playbook(playbook_id: str, request: PlaybookCreate):
    """Update an existing playbook."""
    if playbook_id not in _playbooks:
        raise HTTPException(status_code=404, detail=f"Playbook {playbook_id} not found")
    
    playbook = _playbooks[playbook_id]
    playbook["name"] = request.name
    playbook["description"] = request.description
    playbook["trigger_conditions"] = request.trigger_conditions
    playbook["steps"] = request.steps
    playbook["auto_execute"] = request.auto_execute
    playbook["requires_approval"] = request.requires_approval
    playbook["timeout_minutes"] = request.timeout_minutes
    playbook["tags"] = request.tags
    playbook["enabled"] = request.enabled
    playbook["version"] += 1
    playbook["updated_at"] = datetime.utcnow()
    
    return PlaybookResponse(**playbook)


@router.post("/playbooks/{playbook_id}/activate", response_model=PlaybookResponse)
async def activate_playbook(playbook_id: str):
    """Activate a playbook for use."""
    if playbook_id not in _playbooks:
        raise HTTPException(status_code=404, detail=f"Playbook {playbook_id} not found")
    
    playbook = _playbooks[playbook_id]
    playbook["status"] = PlaybookStatus.ACTIVE
    playbook["updated_at"] = datetime.utcnow()
    
    return PlaybookResponse(**playbook)


@router.delete("/playbooks/{playbook_id}", status_code=204)
async def delete_playbook(playbook_id: str):
    """Delete a playbook."""
    if playbook_id not in _playbooks:
        raise HTTPException(status_code=404, detail=f"Playbook {playbook_id} not found")
    
    del _playbooks[playbook_id]


@router.post("/playbooks/execute", response_model=PlaybookExecutionResponse, status_code=201)
async def execute_playbook(request: PlaybookExecutionRequest, background_tasks: BackgroundTasks):
    """Execute a playbook."""
    if request.playbook_id not in _playbooks:
        raise HTTPException(status_code=404, detail=f"Playbook {request.playbook_id} not found")
    
    playbook = _playbooks[request.playbook_id]
    
    if not playbook["enabled"]:
        raise HTTPException(status_code=400, detail="Playbook is disabled")
    
    if playbook["status"] != PlaybookStatus.ACTIVE:
        raise HTTPException(status_code=400, detail=f"Playbook is not active (status: {playbook['status']})")
    
    execution_id = f"exec-{uuid.uuid4().hex[:12]}"
    now = datetime.utcnow()
    
    execution = {
        "execution_id": execution_id,
        "playbook_id": request.playbook_id,
        "playbook_name": playbook["name"],
        "status": "pending_approval" if playbook["requires_approval"] and not request.skip_approval else "running",
        "current_step": 0,
        "total_steps": len(playbook["steps"]),
        "started_at": now,
        "completed_at": None,
        "step_results": [],
        "context": {**request.context, "incident_id": request.incident_id, "alert_id": request.alert_id}
    }
    
    _executions[execution_id] = execution
    
    playbook["executions_count"] += 1
    
    if not playbook["requires_approval"] or request.skip_approval:
        background_tasks.add_task(_execute_playbook, execution_id)
    
    return PlaybookExecutionResponse(**execution)


@router.get("/playbooks/executions", response_model=List[PlaybookExecutionResponse])
async def list_playbook_executions(
    playbook_id: Optional[str] = None,
    status: Optional[str] = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0)
):
    """List playbook executions."""
    executions = list(_executions.values())
    
    if playbook_id:
        executions = [e for e in executions if e["playbook_id"] == playbook_id]
    if status:
        executions = [e for e in executions if e["status"] == status]
    
    executions.sort(key=lambda x: x["started_at"], reverse=True)
    
    return [PlaybookExecutionResponse(**e) for e in executions[offset:offset + limit]]


@router.get("/playbooks/executions/{execution_id}", response_model=PlaybookExecutionResponse)
async def get_playbook_execution(execution_id: str):
    """Get a specific playbook execution."""
    if execution_id not in _executions:
        raise HTTPException(status_code=404, detail=f"Execution {execution_id} not found")
    return PlaybookExecutionResponse(**_executions[execution_id])


# ============================================================================
# Containment Endpoints
# ============================================================================

@router.post("/containment", response_model=ContainmentResponse, status_code=201)
async def create_containment(request: ContainmentRequest, background_tasks: BackgroundTasks):
    """Initiate containment for a host, user, or network segment."""
    containment_id = f"cnt-{uuid.uuid4().hex[:12]}"
    now = datetime.utcnow()
    
    # Determine actions based on containment type and level
    actions_taken = []
    
    if request.target_type == "host":
        if request.containment_level == "full":
            actions_taken = [
                {"action": "network_isolation", "status": "completed"},
                {"action": "block_all_connections", "status": "completed"},
                {"action": "disable_services", "status": "completed"}
            ]
        elif request.containment_level == "partial":
            actions_taken = [
                {"action": "restrict_network", "status": "completed"},
                {"action": "block_external", "status": "completed"}
            ]
        else:
            actions_taken = [
                {"action": "enhanced_monitoring", "status": "completed"}
            ]
    elif request.target_type == "user":
        if request.containment_level == "full":
            actions_taken = [
                {"action": "disable_account", "status": "completed"},
                {"action": "revoke_all_sessions", "status": "completed"},
                {"action": "revoke_tokens", "status": "completed"}
            ]
        elif request.containment_level == "partial":
            actions_taken = [
                {"action": "restrict_access", "status": "completed"},
                {"action": "require_mfa", "status": "completed"}
            ]
        else:
            actions_taken = [
                {"action": "enhanced_logging", "status": "completed"}
            ]
    elif request.target_type == "network_segment":
        if request.containment_level == "full":
            actions_taken = [
                {"action": "segment_isolation", "status": "completed"},
                {"action": "block_inter_segment", "status": "completed"}
            ]
        elif request.containment_level == "partial":
            actions_taken = [
                {"action": "restrict_protocols", "status": "completed"}
            ]
        else:
            actions_taken = [
                {"action": "traffic_monitoring", "status": "completed"}
            ]
    
    from datetime import timedelta
    expires_at = now + timedelta(hours=request.duration_hours) if request.duration_hours else None
    
    containment = {
        "containment_id": containment_id,
        "target_type": request.target_type,
        "target_id": request.target_id,
        "containment_level": request.containment_level,
        "status": "active",
        "reason": request.reason,
        "started_at": now,
        "expires_at": expires_at,
        "actions_taken": actions_taken,
        "allow_list": request.allow_list
    }
    
    _containments[containment_id] = containment
    
    return ContainmentResponse(**containment)


@router.get("/containment", response_model=List[ContainmentResponse])
async def list_containments(
    target_type: Optional[str] = None,
    status: Optional[str] = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0)
):
    """List active containments."""
    containments = list(_containments.values())
    
    if target_type:
        containments = [c for c in containments if c["target_type"] == target_type]
    if status:
        containments = [c for c in containments if c["status"] == status]
    
    containments.sort(key=lambda x: x["started_at"], reverse=True)
    
    return [ContainmentResponse(**c) for c in containments[offset:offset + limit]]


@router.post("/containment/{containment_id}/release", response_model=ContainmentResponse)
async def release_containment(containment_id: str):
    """Release a containment."""
    if containment_id not in _containments:
        raise HTTPException(status_code=404, detail=f"Containment {containment_id} not found")
    
    containment = _containments[containment_id]
    containment["status"] = "released"
    
    # Add release actions
    for action in containment["actions_taken"]:
        action["status"] = "reversed"
    
    return ContainmentResponse(**containment)


# ============================================================================
# Statistics Endpoints
# ============================================================================

@router.get("/stats")
async def get_response_stats():
    """Get response statistics."""
    actions = list(_actions.values())
    executions = list(_executions.values())
    
    # Action stats
    action_by_status = {}
    action_by_type = {}
    for action in actions:
        status = action["status"].value if hasattr(action["status"], "value") else action["status"]
        action_type = action["action_type"].value if hasattr(action["action_type"], "value") else action["action_type"]
        action_by_status[status] = action_by_status.get(status, 0) + 1
        action_by_type[action_type] = action_by_type.get(action_type, 0) + 1
    
    # Execution stats
    exec_by_status = {}
    for execution in executions:
        exec_by_status[execution["status"]] = exec_by_status.get(execution["status"], 0) + 1
    
    # Playbook stats
    active_playbooks = sum(1 for p in _playbooks.values() if p["status"] == PlaybookStatus.ACTIVE and p["enabled"])
    
    return {
        "actions": {
            "total": len(actions),
            "by_status": action_by_status,
            "by_type": action_by_type,
            "pending_approval": sum(1 for a in actions if a["approval_status"] == ApprovalStatus.PENDING)
        },
        "playbooks": {
            "total": len(_playbooks),
            "active": active_playbooks,
            "executions_total": len(executions),
            "executions_by_status": exec_by_status
        },
        "containments": {
            "total": len(_containments),
            "active": sum(1 for c in _containments.values() if c["status"] == "active")
        }
    }


# ============================================================================
# Helper Functions
# ============================================================================

async def _execute_action(action_id: str):
    """Execute an action (simulated)."""
    import asyncio
    
    if action_id not in _actions:
        return
    
    action = _actions[action_id]
    action["status"] = ActionStatus.IN_PROGRESS
    action["started_at"] = datetime.utcnow()
    
    # Simulate execution time
    await asyncio.sleep(1)
    
    # Simulate success (90% success rate)
    import random
    if random.random() < 0.9:
        action["status"] = ActionStatus.COMPLETED
        action["result"] = {
            "success": True,
            "message": f"Successfully executed {action['action_type']} on {action['target']}",
            "details": {}
        }
    else:
        action["status"] = ActionStatus.FAILED
        action["error_message"] = "Simulated failure for testing"
    
    action["completed_at"] = datetime.utcnow()


async def _execute_playbook(execution_id: str):
    """Execute a playbook (simulated)."""
    import asyncio
    
    if execution_id not in _executions:
        return
    
    execution = _executions[execution_id]
    playbook = _playbooks.get(execution["playbook_id"])
    
    if not playbook:
        execution["status"] = "failed"
        return
    
    execution["status"] = "running"
    
    for i, step in enumerate(playbook["steps"]):
        execution["current_step"] = i + 1
        
        # Simulate step execution
        await asyncio.sleep(0.5)
        
        execution["step_results"].append({
            "step": i + 1,
            "action": step["action"],
            "status": "completed",
            "executed_at": datetime.utcnow().isoformat()
        })
    
    execution["status"] = "completed"
    execution["completed_at"] = datetime.utcnow()
