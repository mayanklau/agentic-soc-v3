"""
Playbook Library
Defines and manages security response playbooks for automated and guided incident response.
"""

import asyncio
import json
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from typing import Any, Callable, Optional
from uuid import uuid4


# =============================================================================
# Enums
# =============================================================================

class PlaybookCategory(Enum):
    """Categories of playbooks"""
    INCIDENT_RESPONSE = "incident_response"
    THREAT_HUNTING = "threat_hunting"
    REMEDIATION = "remediation"
    INVESTIGATION = "investigation"
    CONTAINMENT = "containment"
    RECOVERY = "recovery"
    COMPLIANCE = "compliance"
    MONITORING = "monitoring"


class PlaybookTrigger(Enum):
    """Trigger types for playbooks"""
    MANUAL = "manual"
    ALERT = "alert"
    THRESHOLD = "threshold"
    SCHEDULE = "schedule"
    EVENT = "event"
    API = "api"


class StepType(Enum):
    """Types of playbook steps"""
    ACTION = "action"
    DECISION = "decision"
    PARALLEL = "parallel"
    LOOP = "loop"
    WAIT = "wait"
    NOTIFY = "notify"
    APPROVAL = "approval"
    SCRIPT = "script"
    INTEGRATION = "integration"
    ENRICHMENT = "enrichment"
    CONTAINMENT = "containment"


class ExecutionStatus(Enum):
    """Status of playbook execution"""
    PENDING = "pending"
    RUNNING = "running"
    PAUSED = "paused"
    WAITING_APPROVAL = "waiting_approval"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    TIMEOUT = "timeout"


class ActionType(Enum):
    """Types of automated actions"""
    # Network actions
    BLOCK_IP = "block_ip"
    BLOCK_DOMAIN = "block_domain"
    ISOLATE_HOST = "isolate_host"
    UPDATE_FIREWALL = "update_firewall"
    
    # User actions
    DISABLE_USER = "disable_user"
    RESET_PASSWORD = "reset_password"
    REVOKE_SESSIONS = "revoke_sessions"
    
    # Endpoint actions
    KILL_PROCESS = "kill_process"
    QUARANTINE_FILE = "quarantine_file"
    COLLECT_EVIDENCE = "collect_evidence"
    RUN_SCAN = "run_scan"
    
    # Communication
    SEND_EMAIL = "send_email"
    SEND_SLACK = "send_slack"
    CREATE_TICKET = "create_ticket"
    PAGE_ONCALL = "page_oncall"
    
    # Analysis
    LOOKUP_THREAT_INTEL = "lookup_threat_intel"
    ENRICH_IOC = "enrich_ioc"
    QUERY_SIEM = "query_siem"
    RUN_HUNT = "run_hunt"
    
    # Generic
    WEBHOOK = "webhook"
    SCRIPT = "script"
    CUSTOM = "custom"


# =============================================================================
# Data Models
# =============================================================================

@dataclass
class ActionParameter:
    """Parameter definition for an action"""
    name: str
    param_type: str  # string, integer, boolean, list, dict
    description: str = ""
    required: bool = True
    default: Any = None
    validation: Optional[str] = None  # regex or validation rule
    options: list = field(default_factory=list)  # for enum types


@dataclass
class ActionDefinition:
    """Definition of an automated action"""
    action_type: ActionType
    name: str
    description: str
    category: str
    parameters: list[ActionParameter] = field(default_factory=list)
    requires_approval: bool = False
    timeout_seconds: int = 300
    retries: int = 0
    rollback_action: Optional[str] = None
    integration: Optional[str] = None  # Required integration
    
    def to_dict(self) -> dict:
        return {
            "action_type": self.action_type.value,
            "name": self.name,
            "description": self.description,
            "category": self.category,
            "parameters": [
                {
                    "name": p.name,
                    "type": p.param_type,
                    "description": p.description,
                    "required": p.required,
                    "default": p.default,
                    "options": p.options
                }
                for p in self.parameters
            ],
            "requires_approval": self.requires_approval,
            "timeout_seconds": self.timeout_seconds,
            "integration": self.integration
        }


@dataclass
class PlaybookStep:
    """Single step in a playbook"""
    id: str = field(default_factory=lambda: str(uuid4()))
    name: str = ""
    description: str = ""
    step_type: StepType = StepType.ACTION
    action_type: Optional[ActionType] = None
    parameters: dict = field(default_factory=dict)
    condition: Optional[str] = None  # Expression for decision steps
    timeout_seconds: int = 300
    on_success: Optional[str] = None  # Next step ID
    on_failure: Optional[str] = None  # Next step ID on failure
    on_timeout: Optional[str] = None  # Next step ID on timeout
    requires_approval: bool = False
    approvers: list[str] = field(default_factory=list)
    parallel_steps: list[str] = field(default_factory=list)  # For parallel execution
    loop_condition: Optional[str] = None  # For loop steps
    max_iterations: int = 10
    
    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "step_type": self.step_type.value,
            "action_type": self.action_type.value if self.action_type else None,
            "parameters": self.parameters,
            "condition": self.condition,
            "timeout_seconds": self.timeout_seconds,
            "on_success": self.on_success,
            "on_failure": self.on_failure,
            "requires_approval": self.requires_approval,
            "approvers": self.approvers
        }


@dataclass
class Playbook:
    """Security response playbook"""
    id: str = field(default_factory=lambda: str(uuid4()))
    name: str = ""
    description: str = ""
    version: str = "1.0.0"
    category: PlaybookCategory = PlaybookCategory.INCIDENT_RESPONSE
    trigger: PlaybookTrigger = PlaybookTrigger.MANUAL
    trigger_conditions: dict = field(default_factory=dict)
    enabled: bool = True
    steps: list[PlaybookStep] = field(default_factory=list)
    entry_step: Optional[str] = None
    input_parameters: list[ActionParameter] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    mitre_techniques: list[str] = field(default_factory=list)
    severity_filter: list[str] = field(default_factory=list)  # high, medium, low
    auto_execute: bool = False
    require_approval_for_execution: bool = False
    max_concurrent_executions: int = 10
    timeout_minutes: int = 60
    created_at: datetime = field(default_factory=datetime.utcnow)
    updated_at: datetime = field(default_factory=datetime.utcnow)
    created_by: str = "system"
    
    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "version": self.version,
            "category": self.category.value,
            "trigger": self.trigger.value,
            "trigger_conditions": self.trigger_conditions,
            "enabled": self.enabled,
            "steps": [s.to_dict() for s in self.steps],
            "entry_step": self.entry_step,
            "input_parameters": [
                {"name": p.name, "type": p.param_type, "required": p.required}
                for p in self.input_parameters
            ],
            "tags": self.tags,
            "mitre_techniques": self.mitre_techniques,
            "auto_execute": self.auto_execute,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat()
        }
    
    def get_step(self, step_id: str) -> Optional[PlaybookStep]:
        """Get a step by ID"""
        for step in self.steps:
            if step.id == step_id:
                return step
        return None


@dataclass
class StepExecution:
    """Execution state of a single step"""
    step_id: str
    step_name: str
    status: ExecutionStatus = ExecutionStatus.PENDING
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    input_data: dict = field(default_factory=dict)
    output_data: dict = field(default_factory=dict)
    error: Optional[str] = None
    retry_count: int = 0
    approval_status: Optional[str] = None
    approved_by: Optional[str] = None
    
    def to_dict(self) -> dict:
        return {
            "step_id": self.step_id,
            "step_name": self.step_name,
            "status": self.status.value,
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
            "input_data": self.input_data,
            "output_data": self.output_data,
            "error": self.error,
            "approval_status": self.approval_status
        }


@dataclass
class PlaybookExecution:
    """Execution instance of a playbook"""
    id: str = field(default_factory=lambda: str(uuid4()))
    playbook_id: str = ""
    playbook_name: str = ""
    status: ExecutionStatus = ExecutionStatus.PENDING
    triggered_by: str = "manual"
    trigger_data: dict = field(default_factory=dict)
    input_parameters: dict = field(default_factory=dict)
    context: dict = field(default_factory=dict)  # Shared context between steps
    current_step: Optional[str] = None
    step_executions: list[StepExecution] = field(default_factory=list)
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    error: Optional[str] = None
    created_at: datetime = field(default_factory=datetime.utcnow)
    
    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "playbook_id": self.playbook_id,
            "playbook_name": self.playbook_name,
            "status": self.status.value,
            "triggered_by": self.triggered_by,
            "input_parameters": self.input_parameters,
            "current_step": self.current_step,
            "step_executions": [s.to_dict() for s in self.step_executions],
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
            "error": self.error,
            "created_at": self.created_at.isoformat()
        }
    
    def get_step_execution(self, step_id: str) -> Optional[StepExecution]:
        """Get step execution by step ID"""
        for se in self.step_executions:
            if se.step_id == step_id:
                return se
        return None


# =============================================================================
# Action Handlers
# =============================================================================

class BaseActionHandler(ABC):
    """Base class for action handlers"""
    
    @property
    @abstractmethod
    def action_type(self) -> ActionType:
        pass
    
    @abstractmethod
    async def execute(self, parameters: dict, context: dict) -> dict:
        """Execute the action and return result"""
        pass
    
    async def rollback(self, parameters: dict, context: dict) -> dict:
        """Rollback the action (optional)"""
        return {"status": "rollback_not_supported"}
    
    def validate_parameters(self, parameters: dict) -> tuple[bool, Optional[str]]:
        """Validate action parameters"""
        return True, None


class MockBlockIPHandler(BaseActionHandler):
    """Mock handler for blocking IPs"""
    
    @property
    def action_type(self) -> ActionType:
        return ActionType.BLOCK_IP
    
    async def execute(self, parameters: dict, context: dict) -> dict:
        ip = parameters.get("ip")
        duration = parameters.get("duration_hours", 24)
        firewall = parameters.get("firewall", "default")
        
        await asyncio.sleep(0.5)  # Simulate API call
        
        return {
            "success": True,
            "message": f"IP {ip} blocked on {firewall} for {duration} hours",
            "block_id": str(uuid4()),
            "expires_at": (datetime.utcnow() + timedelta(hours=duration)).isoformat()
        }
    
    async def rollback(self, parameters: dict, context: dict) -> dict:
        ip = parameters.get("ip")
        block_id = context.get("block_id")
        
        await asyncio.sleep(0.3)
        
        return {
            "success": True,
            "message": f"IP {ip} unblocked (block_id: {block_id})"
        }


class MockIsolateHostHandler(BaseActionHandler):
    """Mock handler for isolating hosts"""
    
    @property
    def action_type(self) -> ActionType:
        return ActionType.ISOLATE_HOST
    
    async def execute(self, parameters: dict, context: dict) -> dict:
        hostname = parameters.get("hostname")
        isolation_level = parameters.get("level", "full")
        
        await asyncio.sleep(0.8)
        
        return {
            "success": True,
            "message": f"Host {hostname} isolated with level: {isolation_level}",
            "isolation_id": str(uuid4()),
            "isolated_at": datetime.utcnow().isoformat()
        }


class MockDisableUserHandler(BaseActionHandler):
    """Mock handler for disabling users"""
    
    @property
    def action_type(self) -> ActionType:
        return ActionType.DISABLE_USER
    
    async def execute(self, parameters: dict, context: dict) -> dict:
        username = parameters.get("username")
        reason = parameters.get("reason", "Security incident")
        
        await asyncio.sleep(0.5)
        
        return {
            "success": True,
            "message": f"User {username} disabled. Reason: {reason}",
            "disabled_at": datetime.utcnow().isoformat()
        }


class MockSendNotificationHandler(BaseActionHandler):
    """Mock handler for sending notifications"""
    
    @property
    def action_type(self) -> ActionType:
        return ActionType.SEND_EMAIL
    
    async def execute(self, parameters: dict, context: dict) -> dict:
        recipients = parameters.get("recipients", [])
        subject = parameters.get("subject", "Security Alert")
        body = parameters.get("body", "")
        
        await asyncio.sleep(0.3)
        
        return {
            "success": True,
            "message": f"Email sent to {len(recipients)} recipients",
            "message_id": str(uuid4())
        }


class MockCreateTicketHandler(BaseActionHandler):
    """Mock handler for creating tickets"""
    
    @property
    def action_type(self) -> ActionType:
        return ActionType.CREATE_TICKET
    
    async def execute(self, parameters: dict, context: dict) -> dict:
        title = parameters.get("title", "Security Incident")
        priority = parameters.get("priority", "high")
        assignee = parameters.get("assignee")
        
        await asyncio.sleep(0.4)
        
        ticket_id = f"INC-{datetime.utcnow().strftime('%Y%m%d')}-{str(uuid4())[:8].upper()}"
        
        return {
            "success": True,
            "ticket_id": ticket_id,
            "message": f"Ticket {ticket_id} created with priority {priority}"
        }


class MockThreatIntelHandler(BaseActionHandler):
    """Mock handler for threat intel lookups"""
    
    @property
    def action_type(self) -> ActionType:
        return ActionType.LOOKUP_THREAT_INTEL
    
    async def execute(self, parameters: dict, context: dict) -> dict:
        indicator = parameters.get("indicator")
        indicator_type = parameters.get("indicator_type", "ip")
        
        await asyncio.sleep(0.2)
        
        # Mock response
        is_malicious = hash(indicator) % 3 == 0  # Random for demo
        
        return {
            "success": True,
            "indicator": indicator,
            "indicator_type": indicator_type,
            "is_malicious": is_malicious,
            "confidence": 0.85 if is_malicious else 0.1,
            "sources": ["VirusTotal", "AbuseIPDB"] if is_malicious else [],
            "tags": ["malware", "c2"] if is_malicious else []
        }


# =============================================================================
# Playbook Executor
# =============================================================================

class PlaybookExecutor:
    """Executes playbooks"""
    
    def __init__(self):
        self.action_handlers: dict[ActionType, BaseActionHandler] = {}
        self.executions: dict[str, PlaybookExecution] = {}
        
        # Register mock handlers
        self._register_default_handlers()
    
    def _register_default_handlers(self):
        """Register default action handlers"""
        handlers = [
            MockBlockIPHandler(),
            MockIsolateHostHandler(),
            MockDisableUserHandler(),
            MockSendNotificationHandler(),
            MockCreateTicketHandler(),
            MockThreatIntelHandler(),
        ]
        
        for handler in handlers:
            self.action_handlers[handler.action_type] = handler
    
    def register_handler(self, handler: BaseActionHandler):
        """Register a custom action handler"""
        self.action_handlers[handler.action_type] = handler
    
    async def execute_playbook(
        self,
        playbook: Playbook,
        input_parameters: dict,
        triggered_by: str = "manual",
        trigger_data: Optional[dict] = None
    ) -> PlaybookExecution:
        """Execute a playbook"""
        execution = PlaybookExecution(
            playbook_id=playbook.id,
            playbook_name=playbook.name,
            triggered_by=triggered_by,
            trigger_data=trigger_data or {},
            input_parameters=input_parameters,
            context={"input": input_parameters}
        )
        
        self.executions[execution.id] = execution
        
        # Start execution
        execution.status = ExecutionStatus.RUNNING
        execution.started_at = datetime.utcnow()
        
        try:
            # Get entry step
            entry_step_id = playbook.entry_step or (playbook.steps[0].id if playbook.steps else None)
            if not entry_step_id:
                raise ValueError("Playbook has no steps")
            
            # Execute from entry step
            await self._execute_step(playbook, execution, entry_step_id)
            
            # Check final status
            if execution.status == ExecutionStatus.RUNNING:
                execution.status = ExecutionStatus.COMPLETED
            
        except Exception as e:
            execution.status = ExecutionStatus.FAILED
            execution.error = str(e)
        
        execution.completed_at = datetime.utcnow()
        return execution
    
    async def _execute_step(
        self,
        playbook: Playbook,
        execution: PlaybookExecution,
        step_id: str
    ):
        """Execute a single step"""
        step = playbook.get_step(step_id)
        if not step:
            raise ValueError(f"Step {step_id} not found")
        
        execution.current_step = step_id
        
        # Create step execution record
        step_exec = StepExecution(
            step_id=step.id,
            step_name=step.name,
            status=ExecutionStatus.RUNNING,
            started_at=datetime.utcnow(),
            input_data=self._resolve_parameters(step.parameters, execution.context)
        )
        execution.step_executions.append(step_exec)
        
        try:
            # Handle different step types
            if step.step_type == StepType.ACTION:
                result = await self._execute_action(step, step_exec.input_data, execution.context)
                step_exec.output_data = result
                
            elif step.step_type == StepType.DECISION:
                result = await self._evaluate_decision(step, execution.context)
                step_exec.output_data = {"decision": result}
                
            elif step.step_type == StepType.PARALLEL:
                results = await self._execute_parallel(playbook, execution, step)
                step_exec.output_data = {"parallel_results": results}
                
            elif step.step_type == StepType.WAIT:
                wait_seconds = step.parameters.get("seconds", 10)
                await asyncio.sleep(min(wait_seconds, 60))  # Cap at 60 for demo
                step_exec.output_data = {"waited_seconds": wait_seconds}
                
            elif step.step_type == StepType.NOTIFY:
                result = await self._send_notification(step, execution.context)
                step_exec.output_data = result
                
            elif step.step_type == StepType.APPROVAL:
                # For demo, auto-approve
                step_exec.approval_status = "approved"
                step_exec.approved_by = "system"
                step_exec.output_data = {"approval": "auto_approved"}
            
            # Update context with step output
            execution.context[f"step_{step.id}"] = step_exec.output_data
            
            step_exec.status = ExecutionStatus.COMPLETED
            step_exec.completed_at = datetime.utcnow()
            
            # Determine next step
            next_step_id = step.on_success
            if step.step_type == StepType.DECISION:
                next_step_id = step_exec.output_data.get("next_step", step.on_success)
            
            if next_step_id:
                await self._execute_step(playbook, execution, next_step_id)
                
        except asyncio.TimeoutError:
            step_exec.status = ExecutionStatus.TIMEOUT
            step_exec.error = "Step timed out"
            step_exec.completed_at = datetime.utcnow()
            
            if step.on_timeout:
                await self._execute_step(playbook, execution, step.on_timeout)
            elif step.on_failure:
                await self._execute_step(playbook, execution, step.on_failure)
            else:
                execution.status = ExecutionStatus.TIMEOUT
                
        except Exception as e:
            step_exec.status = ExecutionStatus.FAILED
            step_exec.error = str(e)
            step_exec.completed_at = datetime.utcnow()
            
            if step.on_failure:
                await self._execute_step(playbook, execution, step.on_failure)
            else:
                raise
    
    async def _execute_action(self, step: PlaybookStep, parameters: dict, context: dict) -> dict:
        """Execute an action step"""
        if not step.action_type:
            return {"error": "No action type specified"}
        
        handler = self.action_handlers.get(step.action_type)
        if not handler:
            return {"error": f"No handler for action type: {step.action_type}"}
        
        # Validate parameters
        is_valid, error = handler.validate_parameters(parameters)
        if not is_valid:
            return {"error": f"Invalid parameters: {error}"}
        
        # Execute with timeout
        try:
            result = await asyncio.wait_for(
                handler.execute(parameters, context),
                timeout=step.timeout_seconds
            )
            return result
        except asyncio.TimeoutError:
            raise
    
    async def _evaluate_decision(self, step: PlaybookStep, context: dict) -> str:
        """Evaluate a decision step"""
        condition = step.condition
        if not condition:
            return step.on_success or ""
        
        # Simple condition evaluation (in production, use proper expression parser)
        try:
            # Replace context variables
            for key, value in context.items():
                if isinstance(value, dict):
                    for k, v in value.items():
                        condition = condition.replace(f"${{{key}.{k}}}", str(v))
                else:
                    condition = condition.replace(f"${{{key}}}", str(value))
            
            # Evaluate
            result = eval(condition, {"__builtins__": {}}, context)
            return step.on_success if result else step.on_failure
        except:
            return step.on_failure or ""
    
    async def _execute_parallel(
        self,
        playbook: Playbook,
        execution: PlaybookExecution,
        step: PlaybookStep
    ) -> list[dict]:
        """Execute parallel steps"""
        tasks = []
        for parallel_step_id in step.parallel_steps:
            tasks.append(self._execute_step(playbook, execution, parallel_step_id))
        
        results = await asyncio.gather(*tasks, return_exceptions=True)
        return [{"step": sid, "result": str(r)} for sid, r in zip(step.parallel_steps, results)]
    
    async def _send_notification(self, step: PlaybookStep, context: dict) -> dict:
        """Send a notification"""
        channel = step.parameters.get("channel", "email")
        message = step.parameters.get("message", "Playbook notification")
        
        # Resolve message template
        for key, value in context.items():
            if isinstance(value, str):
                message = message.replace(f"${{{key}}}", value)
        
        await asyncio.sleep(0.2)
        
        return {
            "success": True,
            "channel": channel,
            "message_preview": message[:100]
        }
    
    def _resolve_parameters(self, parameters: dict, context: dict) -> dict:
        """Resolve parameter values from context"""
        resolved = {}
        
        for key, value in parameters.items():
            if isinstance(value, str) and value.startswith("${"):
                # Extract variable path
                var_path = value[2:-1]
                parts = var_path.split(".")
                
                current = context
                for part in parts:
                    if isinstance(current, dict) and part in current:
                        current = current[part]
                    else:
                        current = value
                        break
                
                resolved[key] = current
            else:
                resolved[key] = value
        
        return resolved
    
    def get_execution(self, execution_id: str) -> Optional[PlaybookExecution]:
        """Get execution by ID"""
        return self.executions.get(execution_id)
    
    async def cancel_execution(self, execution_id: str) -> bool:
        """Cancel a running execution"""
        execution = self.executions.get(execution_id)
        if not execution:
            return False
        
        if execution.status == ExecutionStatus.RUNNING:
            execution.status = ExecutionStatus.CANCELLED
            execution.completed_at = datetime.utcnow()
            return True
        
        return False


# =============================================================================
# Playbook Library
# =============================================================================

class PlaybookLibrary:
    """Library of playbooks"""
    
    def __init__(self):
        self.playbooks: dict[str, Playbook] = {}
        self.executor = PlaybookExecutor()
        
        # Initialize built-in playbooks
        self._init_builtin_playbooks()
    
    def _init_builtin_playbooks(self):
        """Initialize built-in playbooks"""
        # Phishing Response Playbook
        phishing_playbook = Playbook(
            id="playbook-phishing-response",
            name="Phishing Incident Response",
            description="Automated response for confirmed phishing incidents",
            category=PlaybookCategory.INCIDENT_RESPONSE,
            trigger=PlaybookTrigger.ALERT,
            trigger_conditions={"alert_type": "phishing", "confidence": ">= 0.8"},
            tags=["phishing", "email", "automated"],
            mitre_techniques=["T1566", "T1566.001", "T1566.002"],
            steps=[
                PlaybookStep(
                    id="step-1",
                    name="Lookup Threat Intel",
                    step_type=StepType.ACTION,
                    action_type=ActionType.LOOKUP_THREAT_INTEL,
                    parameters={"indicator": "${input.sender_email}", "indicator_type": "email"},
                    on_success="step-2"
                ),
                PlaybookStep(
                    id="step-2",
                    name="Check if malicious",
                    step_type=StepType.DECISION,
                    condition="${step_step-1.is_malicious} == True",
                    on_success="step-3",
                    on_failure="step-6"
                ),
                PlaybookStep(
                    id="step-3",
                    name="Block sender domain",
                    step_type=StepType.ACTION,
                    action_type=ActionType.BLOCK_DOMAIN,
                    parameters={"domain": "${input.sender_domain}"},
                    on_success="step-4"
                ),
                PlaybookStep(
                    id="step-4",
                    name="Disable affected user",
                    step_type=StepType.ACTION,
                    action_type=ActionType.DISABLE_USER,
                    parameters={"username": "${input.affected_user}", "reason": "Phishing incident response"},
                    requires_approval=True,
                    on_success="step-5"
                ),
                PlaybookStep(
                    id="step-5",
                    name="Create incident ticket",
                    step_type=StepType.ACTION,
                    action_type=ActionType.CREATE_TICKET,
                    parameters={
                        "title": "Phishing Incident - ${input.subject}",
                        "priority": "high",
                        "description": "Automated response triggered for phishing attempt"
                    },
                    on_success="step-7"
                ),
                PlaybookStep(
                    id="step-6",
                    name="Low confidence - manual review",
                    step_type=StepType.NOTIFY,
                    parameters={
                        "channel": "slack",
                        "message": "Phishing alert requires manual review: ${input.subject}"
                    },
                    on_success="step-7"
                ),
                PlaybookStep(
                    id="step-7",
                    name="Send notification",
                    step_type=StepType.ACTION,
                    action_type=ActionType.SEND_EMAIL,
                    parameters={
                        "recipients": ["${input.affected_user}", "security-team@company.com"],
                        "subject": "Security Alert: Phishing Attempt Detected",
                        "body": "A phishing attempt has been detected and blocked."
                    }
                )
            ],
            entry_step="step-1"
        )
        
        # Malware Containment Playbook
        malware_playbook = Playbook(
            id="playbook-malware-containment",
            name="Malware Containment",
            description="Automated containment for malware detection",
            category=PlaybookCategory.CONTAINMENT,
            trigger=PlaybookTrigger.ALERT,
            trigger_conditions={"alert_type": "malware", "severity": "high"},
            tags=["malware", "containment", "automated"],
            mitre_techniques=["T1204", "T1059", "T1486"],
            auto_execute=True,
            steps=[
                PlaybookStep(
                    id="step-1",
                    name="Isolate affected host",
                    step_type=StepType.ACTION,
                    action_type=ActionType.ISOLATE_HOST,
                    parameters={"hostname": "${input.hostname}", "level": "full"},
                    on_success="step-2"
                ),
                PlaybookStep(
                    id="step-2",
                    name="Block C2 IP",
                    step_type=StepType.ACTION,
                    action_type=ActionType.BLOCK_IP,
                    parameters={"ip": "${input.c2_ip}", "duration_hours": 168},
                    on_success="step-3",
                    on_failure="step-3"  # Continue even if this fails
                ),
                PlaybookStep(
                    id="step-3",
                    name="Disable user account",
                    step_type=StepType.ACTION,
                    action_type=ActionType.DISABLE_USER,
                    parameters={"username": "${input.username}", "reason": "Malware containment"},
                    on_success="step-4"
                ),
                PlaybookStep(
                    id="step-4",
                    name="Create high-priority ticket",
                    step_type=StepType.ACTION,
                    action_type=ActionType.CREATE_TICKET,
                    parameters={
                        "title": "CRITICAL: Malware Detected - ${input.hostname}",
                        "priority": "critical",
                        "description": "Host isolated due to malware detection. C2: ${input.c2_ip}"
                    },
                    on_success="step-5"
                ),
                PlaybookStep(
                    id="step-5",
                    name="Page on-call",
                    step_type=StepType.NOTIFY,
                    parameters={
                        "channel": "pagerduty",
                        "message": "CRITICAL: Malware containment executed for ${input.hostname}"
                    }
                )
            ],
            entry_step="step-1"
        )
        
        # Brute Force Response Playbook
        bruteforce_playbook = Playbook(
            id="playbook-bruteforce-response",
            name="Brute Force Attack Response",
            description="Response to detected brute force attacks",
            category=PlaybookCategory.INCIDENT_RESPONSE,
            trigger=PlaybookTrigger.THRESHOLD,
            trigger_conditions={"failed_logins": ">= 10", "time_window": "5m"},
            tags=["bruteforce", "authentication", "automated"],
            mitre_techniques=["T1110", "T1110.001", "T1110.003"],
            auto_execute=True,
            steps=[
                PlaybookStep(
                    id="step-1",
                    name="Block source IP",
                    step_type=StepType.ACTION,
                    action_type=ActionType.BLOCK_IP,
                    parameters={"ip": "${input.source_ip}", "duration_hours": 24},
                    on_success="step-2"
                ),
                PlaybookStep(
                    id="step-2",
                    name="Check if internal IP",
                    step_type=StepType.DECISION,
                    condition="'10.' in '${input.source_ip}' or '192.168.' in '${input.source_ip}'",
                    on_success="step-3",
                    on_failure="step-4"
                ),
                PlaybookStep(
                    id="step-3",
                    name="Internal source - disable user",
                    step_type=StepType.ACTION,
                    action_type=ActionType.DISABLE_USER,
                    parameters={"username": "${input.target_user}", "reason": "Brute force from internal source"},
                    requires_approval=True,
                    on_success="step-5"
                ),
                PlaybookStep(
                    id="step-4",
                    name="External source - create ticket",
                    step_type=StepType.ACTION,
                    action_type=ActionType.CREATE_TICKET,
                    parameters={
                        "title": "Brute Force Attack Blocked - ${input.source_ip}",
                        "priority": "medium"
                    },
                    on_success="step-5"
                ),
                PlaybookStep(
                    id="step-5",
                    name="Notify security team",
                    step_type=StepType.NOTIFY,
                    parameters={
                        "channel": "slack",
                        "message": "Brute force attack from ${input.source_ip} targeting ${input.target_user} has been blocked"
                    }
                )
            ],
            entry_step="step-1"
        )
        
        # Threat Hunt Playbook
        hunt_playbook = Playbook(
            id="playbook-threat-hunt",
            name="Threat Hunt - Suspicious PowerShell",
            description="Hunt for suspicious PowerShell activity",
            category=PlaybookCategory.THREAT_HUNTING,
            trigger=PlaybookTrigger.SCHEDULE,
            trigger_conditions={"schedule": "0 */4 * * *"},  # Every 4 hours
            tags=["hunting", "powershell", "scheduled"],
            mitre_techniques=["T1059.001"],
            steps=[
                PlaybookStep(
                    id="step-1",
                    name="Query SIEM for PowerShell",
                    step_type=StepType.ACTION,
                    action_type=ActionType.QUERY_SIEM,
                    parameters={
                        "query": "EventID:4104 AND ScriptBlockText:(*encodedcommand* OR *bypass* OR *hidden*)",
                        "time_range": "4h"
                    },
                    on_success="step-2"
                ),
                PlaybookStep(
                    id="step-2",
                    name="Check results count",
                    step_type=StepType.DECISION,
                    condition="${step_step-1.result_count} > 0",
                    on_success="step-3",
                    on_failure="step-5"
                ),
                PlaybookStep(
                    id="step-3",
                    name="Enrich IOCs",
                    step_type=StepType.ACTION,
                    action_type=ActionType.ENRICH_IOC,
                    parameters={"indicators": "${step_step-1.indicators}"},
                    on_success="step-4"
                ),
                PlaybookStep(
                    id="step-4",
                    name="Create hunt finding",
                    step_type=StepType.ACTION,
                    action_type=ActionType.CREATE_TICKET,
                    parameters={
                        "title": "Hunt Finding: Suspicious PowerShell Activity",
                        "priority": "high",
                        "description": "Automated hunt found ${step_step-1.result_count} suspicious PowerShell events"
                    }
                ),
                PlaybookStep(
                    id="step-5",
                    name="Log hunt completion",
                    step_type=StepType.NOTIFY,
                    parameters={
                        "channel": "log",
                        "message": "Threat hunt completed. Results: ${step_step-1.result_count} findings"
                    }
                )
            ],
            entry_step="step-1"
        )
        
        # Data Exfiltration Response
        exfil_playbook = Playbook(
            id="playbook-exfil-response",
            name="Data Exfiltration Response",
            description="Response to potential data exfiltration",
            category=PlaybookCategory.INCIDENT_RESPONSE,
            trigger=PlaybookTrigger.ALERT,
            trigger_conditions={"alert_type": "exfiltration"},
            tags=["exfiltration", "dlp", "critical"],
            mitre_techniques=["T1048", "T1041", "T1567"],
            steps=[
                PlaybookStep(
                    id="step-1",
                    name="Isolate source host",
                    step_type=StepType.ACTION,
                    action_type=ActionType.ISOLATE_HOST,
                    parameters={"hostname": "${input.source_host}", "level": "partial"},
                    on_success="step-2"
                ),
                PlaybookStep(
                    id="step-2",
                    name="Block destination IP",
                    step_type=StepType.ACTION,
                    action_type=ActionType.BLOCK_IP,
                    parameters={"ip": "${input.dest_ip}", "duration_hours": 720},
                    on_success="step-3"
                ),
                PlaybookStep(
                    id="step-3",
                    name="Revoke user sessions",
                    step_type=StepType.ACTION,
                    action_type=ActionType.REVOKE_SESSIONS,
                    parameters={"username": "${input.username}"},
                    on_success="step-4"
                ),
                PlaybookStep(
                    id="step-4",
                    name="Collect forensic evidence",
                    step_type=StepType.ACTION,
                    action_type=ActionType.COLLECT_EVIDENCE,
                    parameters={
                        "hostname": "${input.source_host}",
                        "evidence_types": ["memory", "network_connections", "running_processes"]
                    },
                    on_success="step-5"
                ),
                PlaybookStep(
                    id="step-5",
                    name="Create critical ticket",
                    step_type=StepType.ACTION,
                    action_type=ActionType.CREATE_TICKET,
                    parameters={
                        "title": "CRITICAL: Data Exfiltration Detected",
                        "priority": "critical",
                        "description": "Potential data exfiltration from ${input.source_host} to ${input.dest_ip}"
                    },
                    on_success="step-6"
                ),
                PlaybookStep(
                    id="step-6",
                    name="Page incident commander",
                    step_type=StepType.NOTIFY,
                    parameters={
                        "channel": "pagerduty",
                        "urgency": "critical",
                        "message": "CRITICAL: Data exfiltration incident. Immediate response required."
                    }
                )
            ],
            entry_step="step-1"
        )
        
        # Add all playbooks
        for playbook in [phishing_playbook, malware_playbook, bruteforce_playbook, hunt_playbook, exfil_playbook]:
            self.playbooks[playbook.id] = playbook
    
    def add_playbook(self, playbook: Playbook) -> str:
        """Add a playbook to the library"""
        self.playbooks[playbook.id] = playbook
        return playbook.id
    
    def get_playbook(self, playbook_id: str) -> Optional[Playbook]:
        """Get a playbook by ID"""
        return self.playbooks.get(playbook_id)
    
    def list_playbooks(
        self,
        category: Optional[PlaybookCategory] = None,
        enabled_only: bool = False,
        tag: Optional[str] = None
    ) -> list[Playbook]:
        """List playbooks with optional filters"""
        playbooks = list(self.playbooks.values())
        
        if category:
            playbooks = [p for p in playbooks if p.category == category]
        
        if enabled_only:
            playbooks = [p for p in playbooks if p.enabled]
        
        if tag:
            playbooks = [p for p in playbooks if tag in p.tags]
        
        return playbooks
    
    def delete_playbook(self, playbook_id: str) -> bool:
        """Delete a playbook"""
        if playbook_id in self.playbooks:
            del self.playbooks[playbook_id]
            return True
        return False
    
    async def execute_playbook(
        self,
        playbook_id: str,
        input_parameters: dict,
        triggered_by: str = "manual"
    ) -> Optional[PlaybookExecution]:
        """Execute a playbook by ID"""
        playbook = self.playbooks.get(playbook_id)
        if not playbook or not playbook.enabled:
            return None
        
        return await self.executor.execute_playbook(
            playbook,
            input_parameters,
            triggered_by
        )
    
    def get_execution(self, execution_id: str) -> Optional[PlaybookExecution]:
        """Get a playbook execution"""
        return self.executor.get_execution(execution_id)
    
    def find_matching_playbooks(self, trigger_data: dict) -> list[Playbook]:
        """Find playbooks matching trigger conditions"""
        matching = []
        
        for playbook in self.playbooks.values():
            if not playbook.enabled:
                continue
            
            # Check trigger conditions
            conditions = playbook.trigger_conditions
            matches = True
            
            for key, expected in conditions.items():
                actual = trigger_data.get(key)
                if actual is None:
                    matches = False
                    break
                
                # Handle comparison operators
                if isinstance(expected, str):
                    if expected.startswith(">="):
                        if not (float(actual) >= float(expected[2:].strip())):
                            matches = False
                    elif expected.startswith("<="):
                        if not (float(actual) <= float(expected[2:].strip())):
                            matches = False
                    elif expected.startswith(">"):
                        if not (float(actual) > float(expected[1:].strip())):
                            matches = False
                    elif expected.startswith("<"):
                        if not (float(actual) < float(expected[1:].strip())):
                            matches = False
                    elif actual != expected:
                        matches = False
                elif actual != expected:
                    matches = False
            
            if matches:
                matching.append(playbook)
        
        return matching
    
    def get_stats(self) -> dict:
        """Get library statistics"""
        by_category = {}
        for playbook in self.playbooks.values():
            cat = playbook.category.value
            by_category[cat] = by_category.get(cat, 0) + 1
        
        return {
            "total_playbooks": len(self.playbooks),
            "enabled_playbooks": sum(1 for p in self.playbooks.values() if p.enabled),
            "auto_execute_playbooks": sum(1 for p in self.playbooks.values() if p.auto_execute),
            "by_category": by_category,
            "total_executions": len(self.executor.executions)
        }


# Global instance
playbook_library = PlaybookLibrary()


# Convenience functions
def get_playbook(playbook_id: str) -> Optional[Playbook]:
    """Get a playbook by ID"""
    return playbook_library.get_playbook(playbook_id)


def list_playbooks(category: Optional[str] = None) -> list[Playbook]:
    """List available playbooks"""
    cat = PlaybookCategory(category) if category else None
    return playbook_library.list_playbooks(category=cat)


async def execute_playbook(playbook_id: str, parameters: dict) -> Optional[PlaybookExecution]:
    """Execute a playbook"""
    return await playbook_library.execute_playbook(playbook_id, parameters)
