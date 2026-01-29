"""
Workflows API Routes - Agentic SOC Platform
Automation, orchestration, and workflow management endpoints
"""

from fastapi import APIRouter, HTTPException, BackgroundTasks, Query
from pydantic import BaseModel, Field
from typing import Optional, List, Dict, Any
from enum import Enum
from datetime import datetime, timedelta
import uuid
import asyncio

router = APIRouter(prefix="/workflows", tags=["workflows"])


# ============== Enums ==============

class WorkflowStatus(str, Enum):
    DRAFT = "draft"
    ACTIVE = "active"
    PAUSED = "paused"
    ARCHIVED = "archived"
    DISABLED = "disabled"


class WorkflowTriggerType(str, Enum):
    ALERT = "alert"
    SCHEDULE = "schedule"
    MANUAL = "manual"
    WEBHOOK = "webhook"
    THRESHOLD = "threshold"
    INCIDENT = "incident"
    EVENT = "event"


class StepType(str, Enum):
    ACTION = "action"
    CONDITION = "condition"
    LOOP = "loop"
    PARALLEL = "parallel"
    WAIT = "wait"
    NOTIFICATION = "notification"
    ENRICHMENT = "enrichment"
    AGENT_CALL = "agent_call"
    SCRIPT = "script"
    APPROVAL = "approval"


class ExecutionStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    WAITING = "waiting"
    TIMEOUT = "timeout"


class ScheduleFrequency(str, Enum):
    ONCE = "once"
    HOURLY = "hourly"
    DAILY = "daily"
    WEEKLY = "weekly"
    MONTHLY = "monthly"
    CRON = "cron"


# ============== Models ==============

class WorkflowStep(BaseModel):
    step_id: str = Field(default_factory=lambda: str(uuid.uuid4())[:8])
    name: str
    step_type: StepType
    description: Optional[str] = None
    config: Dict[str, Any] = Field(default_factory=dict)
    next_steps: List[str] = Field(default_factory=list)
    on_failure: Optional[str] = None
    timeout_seconds: int = 300
    retry_count: int = 0
    retry_delay_seconds: int = 10
    condition: Optional[str] = None


class WorkflowTrigger(BaseModel):
    trigger_type: WorkflowTriggerType
    config: Dict[str, Any] = Field(default_factory=dict)
    filters: Dict[str, Any] = Field(default_factory=dict)
    enabled: bool = True


class WorkflowCreate(BaseModel):
    name: str
    description: Optional[str] = None
    triggers: List[WorkflowTrigger]
    steps: List[WorkflowStep]
    variables: Dict[str, Any] = Field(default_factory=dict)
    tags: List[str] = Field(default_factory=list)
    timeout_seconds: int = 3600
    max_concurrent_executions: int = 5
    auto_activate: bool = False


class Workflow(BaseModel):
    workflow_id: str
    name: str
    description: Optional[str]
    status: WorkflowStatus
    triggers: List[WorkflowTrigger]
    steps: List[WorkflowStep]
    variables: Dict[str, Any]
    tags: List[str]
    timeout_seconds: int
    max_concurrent_executions: int
    created_at: datetime
    updated_at: datetime
    created_by: str
    version: int
    execution_count: int
    last_executed: Optional[datetime]
    avg_execution_time_seconds: float


class StepExecution(BaseModel):
    step_id: str
    step_name: str
    status: ExecutionStatus
    started_at: Optional[datetime]
    completed_at: Optional[datetime]
    duration_seconds: Optional[float]
    input_data: Dict[str, Any]
    output_data: Dict[str, Any]
    error_message: Optional[str]
    retry_attempt: int


class WorkflowExecution(BaseModel):
    execution_id: str
    workflow_id: str
    workflow_name: str
    status: ExecutionStatus
    trigger_type: WorkflowTriggerType
    trigger_data: Dict[str, Any]
    variables: Dict[str, Any]
    step_executions: List[StepExecution]
    current_step: Optional[str]
    started_at: datetime
    completed_at: Optional[datetime]
    duration_seconds: Optional[float]
    error_message: Optional[str]
    executed_by: str


class ScheduleCreate(BaseModel):
    name: str
    workflow_id: str
    frequency: ScheduleFrequency
    cron_expression: Optional[str] = None
    start_time: Optional[datetime] = None
    end_time: Optional[datetime] = None
    timezone: str = "UTC"
    parameters: Dict[str, Any] = Field(default_factory=dict)
    enabled: bool = True


class Schedule(BaseModel):
    schedule_id: str
    name: str
    workflow_id: str
    workflow_name: str
    frequency: ScheduleFrequency
    cron_expression: Optional[str]
    start_time: Optional[datetime]
    end_time: Optional[datetime]
    timezone: str
    parameters: Dict[str, Any]
    enabled: bool
    created_at: datetime
    last_run: Optional[datetime]
    next_run: Optional[datetime]
    run_count: int


class TemplateCreate(BaseModel):
    name: str
    description: str
    category: str
    triggers: List[WorkflowTrigger]
    steps: List[WorkflowStep]
    variables: Dict[str, Any] = Field(default_factory=dict)
    tags: List[str] = Field(default_factory=list)
    parameters: List[Dict[str, Any]] = Field(default_factory=list)


class WorkflowTemplate(BaseModel):
    template_id: str
    name: str
    description: str
    category: str
    triggers: List[WorkflowTrigger]
    steps: List[WorkflowStep]
    variables: Dict[str, Any]
    tags: List[str]
    parameters: List[Dict[str, Any]]
    created_at: datetime
    usage_count: int


# ============== Storage ==============

workflows_db: Dict[str, Workflow] = {}
executions_db: Dict[str, WorkflowExecution] = {}
schedules_db: Dict[str, Schedule] = {}
templates_db: Dict[str, WorkflowTemplate] = {}


# ============== Default Templates ==============

def initialize_default_templates():
    """Initialize default workflow templates"""
    
    templates = [
        {
            "name": "Alert Triage Automation",
            "description": "Automated triage workflow for incoming alerts with enrichment and severity adjustment",
            "category": "triage",
            "triggers": [
                WorkflowTrigger(
                    trigger_type=WorkflowTriggerType.ALERT,
                    config={"severity": ["high", "critical"]},
                    filters={"source": ["siem", "edr"]}
                )
            ],
            "steps": [
                WorkflowStep(
                    step_id="enrich",
                    name="Enrich Alert",
                    step_type=StepType.ENRICHMENT,
                    config={"sources": ["threat_intel", "asset_inventory", "user_directory"]},
                    next_steps=["analyze"]
                ),
                WorkflowStep(
                    step_id="analyze",
                    name="Agent Analysis",
                    step_type=StepType.AGENT_CALL,
                    config={"agent": "triage", "action": "analyze_alert"},
                    next_steps=["decide"]
                ),
                WorkflowStep(
                    step_id="decide",
                    name="Severity Decision",
                    step_type=StepType.CONDITION,
                    config={"condition": "analysis.confidence > 0.8"},
                    next_steps=["escalate", "queue"],
                    on_failure="queue"
                ),
                WorkflowStep(
                    step_id="escalate",
                    name="Escalate to Incident",
                    step_type=StepType.ACTION,
                    config={"action": "create_incident", "priority": "high"},
                    next_steps=["notify"]
                ),
                WorkflowStep(
                    step_id="queue",
                    name="Queue for Review",
                    step_type=StepType.ACTION,
                    config={"action": "add_to_queue", "queue": "analyst_review"}
                ),
                WorkflowStep(
                    step_id="notify",
                    name="Notify Team",
                    step_type=StepType.NOTIFICATION,
                    config={"channels": ["slack", "email"], "template": "incident_created"}
                )
            ],
            "tags": ["triage", "automation", "alerts"],
            "parameters": [
                {"name": "confidence_threshold", "type": "float", "default": 0.8},
                {"name": "notification_channels", "type": "list", "default": ["slack"]}
            ]
        },
        {
            "name": "Threat Hunting Campaign",
            "description": "Scheduled threat hunting workflow with hypothesis testing and reporting",
            "category": "hunting",
            "triggers": [
                WorkflowTrigger(
                    trigger_type=WorkflowTriggerType.SCHEDULE,
                    config={"frequency": "weekly", "day": "monday"}
                )
            ],
            "steps": [
                WorkflowStep(
                    step_id="generate",
                    name="Generate Hypotheses",
                    step_type=StepType.AGENT_CALL,
                    config={"agent": "hunting", "action": "generate_hypotheses"},
                    next_steps=["test_parallel"]
                ),
                WorkflowStep(
                    step_id="test_parallel",
                    name="Test Hypotheses in Parallel",
                    step_type=StepType.PARALLEL,
                    config={"max_parallel": 5},
                    next_steps=["aggregate"]
                ),
                WorkflowStep(
                    step_id="aggregate",
                    name="Aggregate Findings",
                    step_type=StepType.ACTION,
                    config={"action": "aggregate_results"},
                    next_steps=["report"]
                ),
                WorkflowStep(
                    step_id="report",
                    name="Generate Hunt Report",
                    step_type=StepType.AGENT_CALL,
                    config={"agent": "hunting", "action": "generate_report"},
                    next_steps=["distribute"]
                ),
                WorkflowStep(
                    step_id="distribute",
                    name="Distribute Report",
                    step_type=StepType.NOTIFICATION,
                    config={"channels": ["email"], "recipients": ["soc_team"]}
                )
            ],
            "tags": ["hunting", "proactive", "scheduled"]
        },
        {
            "name": "Incident Response Playbook",
            "description": "Comprehensive incident response workflow with containment and remediation",
            "category": "response",
            "triggers": [
                WorkflowTrigger(
                    trigger_type=WorkflowTriggerType.INCIDENT,
                    config={"types": ["malware", "ransomware", "data_breach"]}
                )
            ],
            "steps": [
                WorkflowStep(
                    step_id="assess",
                    name="Initial Assessment",
                    step_type=StepType.AGENT_CALL,
                    config={"agent": "investigation", "action": "assess_incident"},
                    next_steps=["contain"]
                ),
                WorkflowStep(
                    step_id="contain",
                    name="Containment Actions",
                    step_type=StepType.PARALLEL,
                    config={
                        "actions": [
                            {"action": "isolate_affected_hosts"},
                            {"action": "block_malicious_ips"},
                            {"action": "disable_compromised_accounts"}
                        ]
                    },
                    next_steps=["approval"]
                ),
                WorkflowStep(
                    step_id="approval",
                    name="Await Remediation Approval",
                    step_type=StepType.APPROVAL,
                    config={"approvers": ["soc_lead", "security_manager"], "timeout_hours": 4},
                    next_steps=["remediate"],
                    on_failure="escalate"
                ),
                WorkflowStep(
                    step_id="remediate",
                    name="Execute Remediation",
                    step_type=StepType.AGENT_CALL,
                    config={"agent": "response", "action": "execute_remediation"},
                    next_steps=["verify"]
                ),
                WorkflowStep(
                    step_id="verify",
                    name="Verify Remediation",
                    step_type=StepType.AGENT_CALL,
                    config={"agent": "investigation", "action": "verify_clean"},
                    next_steps=["document"]
                ),
                WorkflowStep(
                    step_id="document",
                    name="Document Incident",
                    step_type=StepType.ACTION,
                    config={"action": "generate_incident_report"},
                    next_steps=["lessons"]
                ),
                WorkflowStep(
                    step_id="lessons",
                    name="Lessons Learned",
                    step_type=StepType.NOTIFICATION,
                    config={"channels": ["email"], "template": "lessons_learned"}
                ),
                WorkflowStep(
                    step_id="escalate",
                    name="Escalate to Management",
                    step_type=StepType.NOTIFICATION,
                    config={"channels": ["email", "pagerduty"], "recipients": ["ciso"]}
                )
            ],
            "tags": ["incident", "response", "containment", "remediation"]
        },
        {
            "name": "Compliance Audit Automation",
            "description": "Automated compliance assessment with evidence collection and reporting",
            "category": "compliance",
            "triggers": [
                WorkflowTrigger(
                    trigger_type=WorkflowTriggerType.SCHEDULE,
                    config={"frequency": "monthly", "day": 1}
                )
            ],
            "steps": [
                WorkflowStep(
                    step_id="init",
                    name="Initialize Assessment",
                    step_type=StepType.ACTION,
                    config={"action": "create_assessment", "frameworks": ["PCI-DSS", "SOC2"]},
                    next_steps=["collect"]
                ),
                WorkflowStep(
                    step_id="collect",
                    name="Collect Evidence",
                    step_type=StepType.AGENT_CALL,
                    config={"agent": "compliance", "action": "collect_evidence"},
                    next_steps=["evaluate"]
                ),
                WorkflowStep(
                    step_id="evaluate",
                    name="Evaluate Controls",
                    step_type=StepType.LOOP,
                    config={"iterator": "controls", "parallel": True},
                    next_steps=["score"]
                ),
                WorkflowStep(
                    step_id="score",
                    name="Calculate Compliance Score",
                    step_type=StepType.ACTION,
                    config={"action": "calculate_score"},
                    next_steps=["report"]
                ),
                WorkflowStep(
                    step_id="report",
                    name="Generate Compliance Report",
                    step_type=StepType.AGENT_CALL,
                    config={"agent": "compliance", "action": "generate_report"},
                    next_steps=["distribute"]
                ),
                WorkflowStep(
                    step_id="distribute",
                    name="Distribute to Stakeholders",
                    step_type=StepType.NOTIFICATION,
                    config={"channels": ["email"], "recipients": ["compliance_team", "management"]}
                )
            ],
            "tags": ["compliance", "audit", "scheduled", "reporting"]
        },
        {
            "name": "Phishing Response Automation",
            "description": "Automated phishing email analysis and response workflow",
            "category": "response",
            "triggers": [
                WorkflowTrigger(
                    trigger_type=WorkflowTriggerType.WEBHOOK,
                    config={"source": "email_gateway", "event": "phishing_reported"}
                )
            ],
            "steps": [
                WorkflowStep(
                    step_id="analyze",
                    name="Analyze Email",
                    step_type=StepType.PARALLEL,
                    config={
                        "actions": [
                            {"action": "extract_urls", "sandbox": True},
                            {"action": "extract_attachments", "sandbox": True},
                            {"action": "analyze_headers"}
                        ]
                    },
                    next_steps=["verdict"]
                ),
                WorkflowStep(
                    step_id="verdict",
                    name="Determine Verdict",
                    step_type=StepType.AGENT_CALL,
                    config={"agent": "triage", "action": "phishing_verdict"},
                    next_steps=["decision"]
                ),
                WorkflowStep(
                    step_id="decision",
                    name="Route by Verdict",
                    step_type=StepType.CONDITION,
                    config={"condition": "verdict.is_malicious"},
                    next_steps=["contain", "close"],
                    on_failure="close"
                ),
                WorkflowStep(
                    step_id="contain",
                    name="Containment Actions",
                    step_type=StepType.PARALLEL,
                    config={
                        "actions": [
                            {"action": "block_sender"},
                            {"action": "remove_from_mailboxes"},
                            {"action": "block_urls"},
                            {"action": "block_attachment_hashes"}
                        ]
                    },
                    next_steps=["notify_users"]
                ),
                WorkflowStep(
                    step_id="notify_users",
                    name="Notify Affected Users",
                    step_type=StepType.NOTIFICATION,
                    config={"channels": ["email"], "template": "phishing_notification"}
                ),
                WorkflowStep(
                    step_id="close",
                    name="Close Case",
                    step_type=StepType.ACTION,
                    config={"action": "close_case", "disposition": "false_positive"}
                )
            ],
            "tags": ["phishing", "email", "response", "automation"]
        }
    ]
    
    for t in templates:
        template_id = str(uuid.uuid4())[:12]
        templates_db[template_id] = WorkflowTemplate(
            template_id=template_id,
            name=t["name"],
            description=t["description"],
            category=t["category"],
            triggers=t["triggers"],
            steps=t["steps"],
            variables=t.get("variables", {}),
            tags=t["tags"],
            parameters=t.get("parameters", []),
            created_at=datetime.utcnow(),
            usage_count=0
        )


# Initialize defaults
initialize_default_templates()


# ============== Workflow CRUD ==============

@router.post("/", response_model=Workflow)
async def create_workflow(workflow: WorkflowCreate):
    """Create a new workflow"""
    workflow_id = str(uuid.uuid4())[:12]
    
    now = datetime.utcnow()
    new_workflow = Workflow(
        workflow_id=workflow_id,
        name=workflow.name,
        description=workflow.description,
        status=WorkflowStatus.ACTIVE if workflow.auto_activate else WorkflowStatus.DRAFT,
        triggers=workflow.triggers,
        steps=workflow.steps,
        variables=workflow.variables,
        tags=workflow.tags,
        timeout_seconds=workflow.timeout_seconds,
        max_concurrent_executions=workflow.max_concurrent_executions,
        created_at=now,
        updated_at=now,
        created_by="system",
        version=1,
        execution_count=0,
        last_executed=None,
        avg_execution_time_seconds=0.0
    )
    
    workflows_db[workflow_id] = new_workflow
    return new_workflow


@router.get("/", response_model=List[Workflow])
async def list_workflows(
    status: Optional[WorkflowStatus] = None,
    trigger_type: Optional[WorkflowTriggerType] = None,
    tag: Optional[str] = None,
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=100)
):
    """List all workflows with optional filtering"""
    workflows = list(workflows_db.values())
    
    if status:
        workflows = [w for w in workflows if w.status == status]
    
    if trigger_type:
        workflows = [w for w in workflows if any(t.trigger_type == trigger_type for t in w.triggers)]
    
    if tag:
        workflows = [w for w in workflows if tag in w.tags]
    
    workflows.sort(key=lambda x: x.updated_at, reverse=True)
    return workflows[skip:skip + limit]


@router.get("/{workflow_id}", response_model=Workflow)
async def get_workflow(workflow_id: str):
    """Get workflow by ID"""
    if workflow_id not in workflows_db:
        raise HTTPException(status_code=404, detail="Workflow not found")
    return workflows_db[workflow_id]


@router.put("/{workflow_id}", response_model=Workflow)
async def update_workflow(workflow_id: str, workflow: WorkflowCreate):
    """Update an existing workflow"""
    if workflow_id not in workflows_db:
        raise HTTPException(status_code=404, detail="Workflow not found")
    
    existing = workflows_db[workflow_id]
    
    updated = Workflow(
        workflow_id=workflow_id,
        name=workflow.name,
        description=workflow.description,
        status=existing.status,
        triggers=workflow.triggers,
        steps=workflow.steps,
        variables=workflow.variables,
        tags=workflow.tags,
        timeout_seconds=workflow.timeout_seconds,
        max_concurrent_executions=workflow.max_concurrent_executions,
        created_at=existing.created_at,
        updated_at=datetime.utcnow(),
        created_by=existing.created_by,
        version=existing.version + 1,
        execution_count=existing.execution_count,
        last_executed=existing.last_executed,
        avg_execution_time_seconds=existing.avg_execution_time_seconds
    )
    
    workflows_db[workflow_id] = updated
    return updated


@router.delete("/{workflow_id}")
async def delete_workflow(workflow_id: str):
    """Delete a workflow"""
    if workflow_id not in workflows_db:
        raise HTTPException(status_code=404, detail="Workflow not found")
    
    del workflows_db[workflow_id]
    return {"status": "deleted", "workflow_id": workflow_id}


@router.post("/{workflow_id}/activate", response_model=Workflow)
async def activate_workflow(workflow_id: str):
    """Activate a workflow"""
    if workflow_id not in workflows_db:
        raise HTTPException(status_code=404, detail="Workflow not found")
    
    workflow = workflows_db[workflow_id]
    workflow.status = WorkflowStatus.ACTIVE
    workflow.updated_at = datetime.utcnow()
    return workflow


@router.post("/{workflow_id}/pause", response_model=Workflow)
async def pause_workflow(workflow_id: str):
    """Pause a workflow"""
    if workflow_id not in workflows_db:
        raise HTTPException(status_code=404, detail="Workflow not found")
    
    workflow = workflows_db[workflow_id]
    workflow.status = WorkflowStatus.PAUSED
    workflow.updated_at = datetime.utcnow()
    return workflow


@router.post("/{workflow_id}/clone", response_model=Workflow)
async def clone_workflow(workflow_id: str, new_name: Optional[str] = None):
    """Clone a workflow"""
    if workflow_id not in workflows_db:
        raise HTTPException(status_code=404, detail="Workflow not found")
    
    source = workflows_db[workflow_id]
    new_id = str(uuid.uuid4())[:12]
    now = datetime.utcnow()
    
    cloned = Workflow(
        workflow_id=new_id,
        name=new_name or f"{source.name} (Copy)",
        description=source.description,
        status=WorkflowStatus.DRAFT,
        triggers=source.triggers,
        steps=source.steps,
        variables=source.variables.copy(),
        tags=source.tags.copy(),
        timeout_seconds=source.timeout_seconds,
        max_concurrent_executions=source.max_concurrent_executions,
        created_at=now,
        updated_at=now,
        created_by="system",
        version=1,
        execution_count=0,
        last_executed=None,
        avg_execution_time_seconds=0.0
    )
    
    workflows_db[new_id] = cloned
    return cloned


# ============== Workflow Execution ==============

async def execute_workflow_background(execution_id: str, workflow: Workflow, trigger_data: Dict[str, Any]):
    """Background task to execute workflow"""
    execution = executions_db[execution_id]
    execution.status = ExecutionStatus.RUNNING
    
    try:
        # Build step index
        step_index = {s.step_id: s for s in workflow.steps}
        
        # Start with first step
        current_step_ids = [workflow.steps[0].step_id] if workflow.steps else []
        context = {"trigger": trigger_data, **workflow.variables}
        
        while current_step_ids and execution.status == ExecutionStatus.RUNNING:
            next_step_ids = []
            
            for step_id in current_step_ids:
                step = step_index.get(step_id)
                if not step:
                    continue
                
                execution.current_step = step_id
                
                # Create step execution
                step_exec = StepExecution(
                    step_id=step_id,
                    step_name=step.name,
                    status=ExecutionStatus.RUNNING,
                    started_at=datetime.utcnow(),
                    completed_at=None,
                    duration_seconds=None,
                    input_data=context.copy(),
                    output_data={},
                    error_message=None,
                    retry_attempt=0
                )
                execution.step_executions.append(step_exec)
                
                # Simulate step execution
                await asyncio.sleep(0.5)
                
                # Simulate step result
                step_exec.status = ExecutionStatus.COMPLETED
                step_exec.completed_at = datetime.utcnow()
                step_exec.duration_seconds = (step_exec.completed_at - step_exec.started_at).total_seconds()
                step_exec.output_data = {
                    "result": "success",
                    "step_type": step.step_type.value,
                    "simulated": True
                }
                
                # Add next steps
                next_step_ids.extend(step.next_steps)
            
            current_step_ids = list(set(next_step_ids))
        
        execution.status = ExecutionStatus.COMPLETED
        
    except Exception as e:
        execution.status = ExecutionStatus.FAILED
        execution.error_message = str(e)
    
    finally:
        execution.completed_at = datetime.utcnow()
        execution.duration_seconds = (execution.completed_at - execution.started_at).total_seconds()
        
        # Update workflow stats
        workflow.execution_count += 1
        workflow.last_executed = execution.completed_at
        total_time = workflow.avg_execution_time_seconds * (workflow.execution_count - 1)
        workflow.avg_execution_time_seconds = (total_time + execution.duration_seconds) / workflow.execution_count


@router.post("/{workflow_id}/execute", response_model=WorkflowExecution)
async def execute_workflow(
    workflow_id: str,
    background_tasks: BackgroundTasks,
    trigger_data: Dict[str, Any] = None,
    variables: Dict[str, Any] = None
):
    """Manually execute a workflow"""
    if workflow_id not in workflows_db:
        raise HTTPException(status_code=404, detail="Workflow not found")
    
    workflow = workflows_db[workflow_id]
    
    if workflow.status not in [WorkflowStatus.ACTIVE, WorkflowStatus.DRAFT]:
        raise HTTPException(status_code=400, detail=f"Workflow is {workflow.status.value}")
    
    execution_id = str(uuid.uuid4())[:12]
    
    execution = WorkflowExecution(
        execution_id=execution_id,
        workflow_id=workflow_id,
        workflow_name=workflow.name,
        status=ExecutionStatus.PENDING,
        trigger_type=WorkflowTriggerType.MANUAL,
        trigger_data=trigger_data or {},
        variables={**workflow.variables, **(variables or {})},
        step_executions=[],
        current_step=None,
        started_at=datetime.utcnow(),
        completed_at=None,
        duration_seconds=None,
        error_message=None,
        executed_by="user"
    )
    
    executions_db[execution_id] = execution
    background_tasks.add_task(execute_workflow_background, execution_id, workflow, trigger_data or {})
    
    return execution


@router.get("/{workflow_id}/executions", response_model=List[WorkflowExecution])
async def list_workflow_executions(
    workflow_id: str,
    status: Optional[ExecutionStatus] = None,
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=100)
):
    """List executions for a workflow"""
    if workflow_id not in workflows_db:
        raise HTTPException(status_code=404, detail="Workflow not found")
    
    executions = [e for e in executions_db.values() if e.workflow_id == workflow_id]
    
    if status:
        executions = [e for e in executions if e.status == status]
    
    executions.sort(key=lambda x: x.started_at, reverse=True)
    return executions[skip:skip + limit]


@router.get("/executions/{execution_id}", response_model=WorkflowExecution)
async def get_execution(execution_id: str):
    """Get execution details"""
    if execution_id not in executions_db:
        raise HTTPException(status_code=404, detail="Execution not found")
    return executions_db[execution_id]


@router.post("/executions/{execution_id}/cancel")
async def cancel_execution(execution_id: str):
    """Cancel a running execution"""
    if execution_id not in executions_db:
        raise HTTPException(status_code=404, detail="Execution not found")
    
    execution = executions_db[execution_id]
    
    if execution.status not in [ExecutionStatus.PENDING, ExecutionStatus.RUNNING, ExecutionStatus.WAITING]:
        raise HTTPException(status_code=400, detail=f"Cannot cancel execution in {execution.status.value} status")
    
    execution.status = ExecutionStatus.CANCELLED
    execution.completed_at = datetime.utcnow()
    execution.duration_seconds = (execution.completed_at - execution.started_at).total_seconds()
    
    return {"status": "cancelled", "execution_id": execution_id}


# ============== Schedules ==============

@router.post("/schedules", response_model=Schedule)
async def create_schedule(schedule: ScheduleCreate):
    """Create a workflow schedule"""
    if schedule.workflow_id not in workflows_db:
        raise HTTPException(status_code=404, detail="Workflow not found")
    
    schedule_id = str(uuid.uuid4())[:12]
    workflow = workflows_db[schedule.workflow_id]
    
    # Calculate next run
    now = datetime.utcnow()
    next_run = schedule.start_time or now
    
    if schedule.frequency == ScheduleFrequency.HOURLY:
        next_run = now + timedelta(hours=1)
    elif schedule.frequency == ScheduleFrequency.DAILY:
        next_run = now + timedelta(days=1)
    elif schedule.frequency == ScheduleFrequency.WEEKLY:
        next_run = now + timedelta(weeks=1)
    elif schedule.frequency == ScheduleFrequency.MONTHLY:
        next_run = now + timedelta(days=30)
    
    new_schedule = Schedule(
        schedule_id=schedule_id,
        name=schedule.name,
        workflow_id=schedule.workflow_id,
        workflow_name=workflow.name,
        frequency=schedule.frequency,
        cron_expression=schedule.cron_expression,
        start_time=schedule.start_time,
        end_time=schedule.end_time,
        timezone=schedule.timezone,
        parameters=schedule.parameters,
        enabled=schedule.enabled,
        created_at=now,
        last_run=None,
        next_run=next_run,
        run_count=0
    )
    
    schedules_db[schedule_id] = new_schedule
    return new_schedule


@router.get("/schedules", response_model=List[Schedule])
async def list_schedules(
    workflow_id: Optional[str] = None,
    enabled: Optional[bool] = None,
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=100)
):
    """List all schedules"""
    schedules = list(schedules_db.values())
    
    if workflow_id:
        schedules = [s for s in schedules if s.workflow_id == workflow_id]
    
    if enabled is not None:
        schedules = [s for s in schedules if s.enabled == enabled]
    
    schedules.sort(key=lambda x: x.next_run or datetime.max)
    return schedules[skip:skip + limit]


@router.get("/schedules/{schedule_id}", response_model=Schedule)
async def get_schedule(schedule_id: str):
    """Get schedule by ID"""
    if schedule_id not in schedules_db:
        raise HTTPException(status_code=404, detail="Schedule not found")
    return schedules_db[schedule_id]


@router.delete("/schedules/{schedule_id}")
async def delete_schedule(schedule_id: str):
    """Delete a schedule"""
    if schedule_id not in schedules_db:
        raise HTTPException(status_code=404, detail="Schedule not found")
    
    del schedules_db[schedule_id]
    return {"status": "deleted", "schedule_id": schedule_id}


@router.post("/schedules/{schedule_id}/enable", response_model=Schedule)
async def enable_schedule(schedule_id: str):
    """Enable a schedule"""
    if schedule_id not in schedules_db:
        raise HTTPException(status_code=404, detail="Schedule not found")
    
    schedule = schedules_db[schedule_id]
    schedule.enabled = True
    return schedule


@router.post("/schedules/{schedule_id}/disable", response_model=Schedule)
async def disable_schedule(schedule_id: str):
    """Disable a schedule"""
    if schedule_id not in schedules_db:
        raise HTTPException(status_code=404, detail="Schedule not found")
    
    schedule = schedules_db[schedule_id]
    schedule.enabled = False
    return schedule


# ============== Templates ==============

@router.get("/templates", response_model=List[WorkflowTemplate])
async def list_templates(
    category: Optional[str] = None,
    tag: Optional[str] = None,
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=100)
):
    """List workflow templates"""
    templates = list(templates_db.values())
    
    if category:
        templates = [t for t in templates if t.category == category]
    
    if tag:
        templates = [t for t in templates if tag in t.tags]
    
    templates.sort(key=lambda x: x.usage_count, reverse=True)
    return templates[skip:skip + limit]


@router.get("/templates/{template_id}", response_model=WorkflowTemplate)
async def get_template(template_id: str):
    """Get template by ID"""
    if template_id not in templates_db:
        raise HTTPException(status_code=404, detail="Template not found")
    return templates_db[template_id]


@router.post("/templates", response_model=WorkflowTemplate)
async def create_template(template: TemplateCreate):
    """Create a custom template"""
    template_id = str(uuid.uuid4())[:12]
    
    new_template = WorkflowTemplate(
        template_id=template_id,
        name=template.name,
        description=template.description,
        category=template.category,
        triggers=template.triggers,
        steps=template.steps,
        variables=template.variables,
        tags=template.tags,
        parameters=template.parameters,
        created_at=datetime.utcnow(),
        usage_count=0
    )
    
    templates_db[template_id] = new_template
    return new_template


@router.post("/templates/{template_id}/instantiate", response_model=Workflow)
async def instantiate_template(
    template_id: str,
    name: str,
    parameters: Dict[str, Any] = None,
    auto_activate: bool = False
):
    """Create a workflow from a template"""
    if template_id not in templates_db:
        raise HTTPException(status_code=404, detail="Template not found")
    
    template = templates_db[template_id]
    template.usage_count += 1
    
    workflow_id = str(uuid.uuid4())[:12]
    now = datetime.utcnow()
    
    # Merge parameters with template variables
    variables = {**template.variables, **(parameters or {})}
    
    new_workflow = Workflow(
        workflow_id=workflow_id,
        name=name,
        description=f"Created from template: {template.name}",
        status=WorkflowStatus.ACTIVE if auto_activate else WorkflowStatus.DRAFT,
        triggers=template.triggers,
        steps=template.steps,
        variables=variables,
        tags=template.tags.copy(),
        timeout_seconds=3600,
        max_concurrent_executions=5,
        created_at=now,
        updated_at=now,
        created_by="system",
        version=1,
        execution_count=0,
        last_executed=None,
        avg_execution_time_seconds=0.0
    )
    
    workflows_db[workflow_id] = new_workflow
    return new_workflow


# ============== Statistics ==============

@router.get("/stats/summary")
async def get_workflow_stats():
    """Get workflow statistics"""
    workflows = list(workflows_db.values())
    executions = list(executions_db.values())
    schedules = list(schedules_db.values())
    
    # Workflow stats
    active_workflows = len([w for w in workflows if w.status == WorkflowStatus.ACTIVE])
    
    # Execution stats
    total_executions = len(executions)
    completed_executions = len([e for e in executions if e.status == ExecutionStatus.COMPLETED])
    failed_executions = len([e for e in executions if e.status == ExecutionStatus.FAILED])
    running_executions = len([e for e in executions if e.status == ExecutionStatus.RUNNING])
    
    # Calculate success rate
    success_rate = (completed_executions / total_executions * 100) if total_executions > 0 else 0
    
    # Average execution time
    completed = [e for e in executions if e.duration_seconds]
    avg_duration = sum(e.duration_seconds for e in completed) / len(completed) if completed else 0
    
    # Schedule stats
    enabled_schedules = len([s for s in schedules if s.enabled])
    
    # Executions by trigger type
    by_trigger = {}
    for e in executions:
        trigger = e.trigger_type.value
        by_trigger[trigger] = by_trigger.get(trigger, 0) + 1
    
    # Top workflows by execution
    top_workflows = sorted(workflows, key=lambda w: w.execution_count, reverse=True)[:5]
    
    return {
        "workflows": {
            "total": len(workflows),
            "active": active_workflows,
            "by_status": {
                s.value: len([w for w in workflows if w.status == s])
                for s in WorkflowStatus
            }
        },
        "executions": {
            "total": total_executions,
            "completed": completed_executions,
            "failed": failed_executions,
            "running": running_executions,
            "success_rate_percent": round(success_rate, 2),
            "avg_duration_seconds": round(avg_duration, 2),
            "by_trigger_type": by_trigger
        },
        "schedules": {
            "total": len(schedules),
            "enabled": enabled_schedules
        },
        "templates": {
            "total": len(templates_db),
            "categories": list(set(t.category for t in templates_db.values()))
        },
        "top_workflows": [
            {"name": w.name, "executions": w.execution_count}
            for w in top_workflows
        ]
    }
