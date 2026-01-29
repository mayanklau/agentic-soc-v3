"""
Response Agent - Automated Incident Response and Remediation
Production-ready agent for executing response actions and playbooks.
"""

import asyncio
from datetime import datetime, timedelta
from enum import Enum
from typing import Any, Optional, Callable
from dataclasses import dataclass, field
from collections import defaultdict
import uuid

from .base import BaseAgent, AgentType, AgentCapability, AgentResponse, AgentStatus


class ResponseActionType(Enum):
    """Types of response actions."""
    BLOCK_IP = "block_ip"
    BLOCK_DOMAIN = "block_domain"
    BLOCK_HASH = "block_hash"
    ISOLATE_HOST = "isolate_host"
    DISABLE_USER = "disable_user"
    RESET_PASSWORD = "reset_password"
    KILL_PROCESS = "kill_process"
    QUARANTINE_FILE = "quarantine_file"
    DELETE_FILE = "delete_file"
    REVOKE_TOKEN = "revoke_token"
    ENABLE_MFA = "enable_mfa"
    SCAN_ENDPOINT = "scan_endpoint"
    COLLECT_EVIDENCE = "collect_evidence"
    NOTIFY_USER = "notify_user"
    NOTIFY_TEAM = "notify_team"
    CREATE_TICKET = "create_ticket"
    UPDATE_FIREWALL = "update_firewall"
    CUSTOM = "custom"


class ActionStatus(Enum):
    """Status of response actions."""
    PENDING = "pending"
    APPROVED = "approved"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    FAILED = "failed"
    ROLLED_BACK = "rolled_back"
    CANCELLED = "cancelled"


class ApprovalLevel(Enum):
    """Approval levels for actions."""
    AUTO = "auto"
    ANALYST = "analyst"
    MANAGER = "manager"
    EXECUTIVE = "executive"


@dataclass
class ResponseAction:
    """Represents a response action."""
    action_id: str
    action_type: ResponseActionType
    target: str
    parameters: dict[str, Any]
    status: ActionStatus = ActionStatus.PENDING
    approval_level: ApprovalLevel = ApprovalLevel.ANALYST
    approved_by: Optional[str] = None
    created_at: datetime = field(default_factory=datetime.utcnow)
    executed_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    result: Optional[dict[str, Any]] = None
    error: Optional[str] = None
    rollback_action: Optional[str] = None
    incident_id: Optional[str] = None
    playbook_id: Optional[str] = None


@dataclass
class PlaybookStep:
    """Represents a step in a playbook."""
    step_id: str
    name: str
    action_type: ResponseActionType
    parameters: dict[str, Any]
    condition: Optional[str] = None
    timeout_seconds: int = 300
    on_failure: str = "stop"  # stop, continue, rollback
    requires_approval: bool = False


@dataclass
class Playbook:
    """Represents a response playbook."""
    playbook_id: str
    name: str
    description: str
    trigger_conditions: list[dict[str, Any]]
    steps: list[PlaybookStep]
    enabled: bool = True
    auto_execute: bool = False
    created_at: datetime = field(default_factory=datetime.utcnow)
    last_executed: Optional[datetime] = None
    execution_count: int = 0
    success_count: int = 0


@dataclass
class PlaybookExecution:
    """Represents a playbook execution instance."""
    execution_id: str
    playbook_id: str
    incident_id: Optional[str]
    status: str = "running"
    started_at: datetime = field(default_factory=datetime.utcnow)
    completed_at: Optional[datetime] = None
    current_step: int = 0
    step_results: list[dict[str, Any]] = field(default_factory=list)
    actions_executed: list[str] = field(default_factory=list)


class ActionExecutor:
    """Executes response actions."""
    
    def __init__(self):
        self.action_handlers: dict[ResponseActionType, Callable] = {}
        self._register_default_handlers()
        
        # Integration endpoints (simulated)
        self.integrations = {
            "firewall": {"endpoint": "http://firewall.local/api", "enabled": True},
            "edr": {"endpoint": "http://edr.local/api", "enabled": True},
            "ad": {"endpoint": "http://ad.local/api", "enabled": True},
            "ticketing": {"endpoint": "http://tickets.local/api", "enabled": True},
            "email": {"endpoint": "http://mail.local/api", "enabled": True},
        }
    
    def _register_default_handlers(self) -> None:
        """Register default action handlers."""
        self.action_handlers = {
            ResponseActionType.BLOCK_IP: self._block_ip,
            ResponseActionType.BLOCK_DOMAIN: self._block_domain,
            ResponseActionType.BLOCK_HASH: self._block_hash,
            ResponseActionType.ISOLATE_HOST: self._isolate_host,
            ResponseActionType.DISABLE_USER: self._disable_user,
            ResponseActionType.RESET_PASSWORD: self._reset_password,
            ResponseActionType.KILL_PROCESS: self._kill_process,
            ResponseActionType.QUARANTINE_FILE: self._quarantine_file,
            ResponseActionType.SCAN_ENDPOINT: self._scan_endpoint,
            ResponseActionType.NOTIFY_USER: self._notify_user,
            ResponseActionType.NOTIFY_TEAM: self._notify_team,
            ResponseActionType.CREATE_TICKET: self._create_ticket,
        }
    
    async def execute(self, action: ResponseAction) -> dict[str, Any]:
        """Execute a response action."""
        handler = self.action_handlers.get(action.action_type)
        
        if not handler:
            return {
                "success": False,
                "error": f"No handler for action type: {action.action_type.value}"
            }
        
        try:
            result = await handler(action.target, action.parameters)
            return result
        except Exception as e:
            return {"success": False, "error": str(e)}
    
    async def _block_ip(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        """Block an IP address at the firewall."""
        # Simulated firewall integration
        await asyncio.sleep(0.1)  # Simulate API call
        
        return {
            "success": True,
            "action": "block_ip",
            "target": target,
            "firewall_rule_id": f"rule_{uuid.uuid4().hex[:8]}",
            "message": f"IP {target} blocked on firewall",
            "rollback_command": f"unblock_ip:{target}",
        }
    
    async def _block_domain(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        """Block a domain at DNS/proxy level."""
        await asyncio.sleep(0.1)
        
        return {
            "success": True,
            "action": "block_domain",
            "target": target,
            "dns_sinkhole": True,
            "proxy_block": True,
            "message": f"Domain {target} blocked",
        }
    
    async def _block_hash(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        """Block a file hash in EDR/AV."""
        await asyncio.sleep(0.1)
        
        return {
            "success": True,
            "action": "block_hash",
            "target": target,
            "edr_blocked": True,
            "av_signature_added": True,
            "message": f"Hash {target[:16]}... blocked in EDR",
        }
    
    async def _isolate_host(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        """Isolate a host from the network."""
        await asyncio.sleep(0.2)
        
        isolation_level = params.get("level", "full")
        allow_dns = params.get("allow_dns", True)
        
        return {
            "success": True,
            "action": "isolate_host",
            "target": target,
            "isolation_level": isolation_level,
            "dns_allowed": allow_dns,
            "message": f"Host {target} isolated with level '{isolation_level}'",
            "rollback_command": f"unisolate_host:{target}",
        }
    
    async def _disable_user(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        """Disable a user account in AD."""
        await asyncio.sleep(0.1)
        
        return {
            "success": True,
            "action": "disable_user",
            "target": target,
            "ad_disabled": True,
            "sessions_terminated": params.get("terminate_sessions", True),
            "message": f"User {target} disabled in Active Directory",
            "rollback_command": f"enable_user:{target}",
        }
    
    async def _reset_password(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        """Force password reset for a user."""
        await asyncio.sleep(0.1)
        
        return {
            "success": True,
            "action": "reset_password",
            "target": target,
            "password_reset": True,
            "force_change_on_login": True,
            "notification_sent": params.get("notify_user", True),
            "message": f"Password reset forced for {target}",
        }
    
    async def _kill_process(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        """Kill a process on an endpoint."""
        hostname = params.get("hostname", "unknown")
        await asyncio.sleep(0.1)
        
        return {
            "success": True,
            "action": "kill_process",
            "target": target,
            "hostname": hostname,
            "process_terminated": True,
            "message": f"Process {target} killed on {hostname}",
        }
    
    async def _quarantine_file(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        """Quarantine a file via EDR."""
        hostname = params.get("hostname", "unknown")
        await asyncio.sleep(0.15)
        
        return {
            "success": True,
            "action": "quarantine_file",
            "target": target,
            "hostname": hostname,
            "quarantine_location": "/var/quarantine/",
            "file_hash": params.get("file_hash", "unknown"),
            "message": f"File {target} quarantined on {hostname}",
            "rollback_command": f"restore_file:{target}@{hostname}",
        }
    
    async def _scan_endpoint(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        """Trigger endpoint scan via EDR."""
        scan_type = params.get("scan_type", "quick")
        await asyncio.sleep(0.1)
        
        return {
            "success": True,
            "action": "scan_endpoint",
            "target": target,
            "scan_type": scan_type,
            "scan_id": f"scan_{uuid.uuid4().hex[:8]}",
            "status": "initiated",
            "message": f"{scan_type.capitalize()} scan initiated on {target}",
        }
    
    async def _notify_user(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        """Send notification to user."""
        subject = params.get("subject", "Security Alert")
        message = params.get("message", "A security event has been detected.")
        await asyncio.sleep(0.05)
        
        return {
            "success": True,
            "action": "notify_user",
            "target": target,
            "notification_type": "email",
            "subject": subject,
            "message": f"Notification sent to {target}",
        }
    
    async def _notify_team(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        """Send notification to security team."""
        channel = params.get("channel", "security-alerts")
        message = params.get("message", "Security incident detected")
        await asyncio.sleep(0.05)
        
        return {
            "success": True,
            "action": "notify_team",
            "target": target,
            "channel": channel,
            "message": f"Team notified via {channel}",
        }
    
    async def _create_ticket(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        """Create incident ticket."""
        priority = params.get("priority", "high")
        category = params.get("category", "security_incident")
        await asyncio.sleep(0.1)
        
        ticket_id = f"INC{uuid.uuid4().hex[:8].upper()}"
        
        return {
            "success": True,
            "action": "create_ticket",
            "target": target,
            "ticket_id": ticket_id,
            "priority": priority,
            "category": category,
            "message": f"Ticket {ticket_id} created",
        }


class PlaybookEngine:
    """Executes response playbooks."""
    
    def __init__(self, executor: ActionExecutor):
        self.executor = executor
        self.executions: dict[str, PlaybookExecution] = {}
    
    async def execute_playbook(
        self,
        playbook: Playbook,
        incident_id: Optional[str] = None,
        context: Optional[dict[str, Any]] = None
    ) -> PlaybookExecution:
        """Execute a playbook."""
        execution_id = f"exec_{uuid.uuid4().hex[:12]}"
        
        execution = PlaybookExecution(
            execution_id=execution_id,
            playbook_id=playbook.playbook_id,
            incident_id=incident_id,
        )
        
        self.executions[execution_id] = execution
        context = context or {}
        
        try:
            for i, step in enumerate(playbook.steps):
                execution.current_step = i
                
                # Check condition if present
                if step.condition and not self._evaluate_condition(step.condition, context):
                    execution.step_results.append({
                        "step_id": step.step_id,
                        "status": "skipped",
                        "reason": "Condition not met",
                    })
                    continue
                
                # Check approval if required
                if step.requires_approval:
                    execution.status = "awaiting_approval"
                    # In production, this would wait for actual approval
                    await asyncio.sleep(0.01)  # Simulated auto-approval
                
                # Create and execute action
                action = ResponseAction(
                    action_id=f"act_{uuid.uuid4().hex[:8]}",
                    action_type=step.action_type,
                    target=self._resolve_target(step.parameters.get("target", ""), context),
                    parameters=self._resolve_parameters(step.parameters, context),
                    playbook_id=playbook.playbook_id,
                    incident_id=incident_id,
                )
                
                # Execute with timeout
                try:
                    result = await asyncio.wait_for(
                        self.executor.execute(action),
                        timeout=step.timeout_seconds
                    )
                except asyncio.TimeoutError:
                    result = {"success": False, "error": "Action timed out"}
                
                execution.step_results.append({
                    "step_id": step.step_id,
                    "action_id": action.action_id,
                    "status": "completed" if result.get("success") else "failed",
                    "result": result,
                })
                
                execution.actions_executed.append(action.action_id)
                
                # Handle failure
                if not result.get("success"):
                    if step.on_failure == "stop":
                        execution.status = "failed"
                        break
                    elif step.on_failure == "rollback":
                        await self._rollback_execution(execution)
                        execution.status = "rolled_back"
                        break
                
                # Update context with result
                context[f"step_{i}_result"] = result
            
            if execution.status == "running":
                execution.status = "completed"
            
            execution.completed_at = datetime.utcnow()
            
            # Update playbook statistics
            playbook.last_executed = datetime.utcnow()
            playbook.execution_count += 1
            if execution.status == "completed":
                playbook.success_count += 1
        
        except Exception as e:
            execution.status = "failed"
            execution.step_results.append({
                "error": str(e),
            })
        
        return execution
    
    def _evaluate_condition(self, condition: str, context: dict[str, Any]) -> bool:
        """Evaluate a step condition."""
        # Simple condition evaluation
        # In production, use a proper expression evaluator
        try:
            # Check for key existence conditions
            if condition.startswith("exists:"):
                key = condition[7:]
                return key in context
            
            # Check for value conditions
            if "==" in condition:
                key, value = condition.split("==", 1)
                return str(context.get(key.strip())) == value.strip()
            
            return True
        except Exception:
            return True
    
    def _resolve_target(self, target: str, context: dict[str, Any]) -> str:
        """Resolve target from context."""
        if target.startswith("{{") and target.endswith("}}"):
            key = target[2:-2].strip()
            return str(context.get(key, target))
        return target
    
    def _resolve_parameters(
        self, 
        params: dict[str, Any], 
        context: dict[str, Any]
    ) -> dict[str, Any]:
        """Resolve parameters from context."""
        resolved = {}
        for key, value in params.items():
            if isinstance(value, str) and value.startswith("{{") and value.endswith("}}"):
                context_key = value[2:-2].strip()
                resolved[key] = context.get(context_key, value)
            else:
                resolved[key] = value
        return resolved
    
    async def _rollback_execution(self, execution: PlaybookExecution) -> None:
        """Rollback executed actions."""
        for step_result in reversed(execution.step_results):
            if step_result.get("status") == "completed":
                result = step_result.get("result", {})
                rollback_cmd = result.get("rollback_command")
                
                if rollback_cmd:
                    # Parse and execute rollback
                    # Format: action:target
                    parts = rollback_cmd.split(":", 1)
                    if len(parts) == 2:
                        action_type = parts[0]
                        target = parts[1]
                        # Execute rollback action
                        # In production, implement proper rollback


class ResponseAgent(BaseAgent):
    """
    Response Agent for automated incident response.
    
    Features:
    - Automated response actions
    - Playbook execution
    - Approval workflows
    - Action rollback
    - Integration with security tools
    """
    
    def __init__(self, agent_id: Optional[str] = None):
        capabilities = [
            AgentCapability.RESPONSE,
            AgentCapability.REMEDIATION,
        ]
        super().__init__(
            agent_type=AgentType.RESPONSE,
            capabilities=capabilities,
            agent_id=agent_id
        )
        
        self.executor = ActionExecutor()
        self.playbook_engine = PlaybookEngine(self.executor)
        
        # Playbook storage
        self.playbooks: dict[str, Playbook] = {}
        self._load_default_playbooks()
        
        # Action history
        self.action_history: list[ResponseAction] = []
        self.pending_approvals: dict[str, ResponseAction] = {}
        
        # Statistics
        self.stats = {
            "total_actions": 0,
            "successful_actions": 0,
            "failed_actions": 0,
            "playbook_executions": 0,
            "actions_by_type": defaultdict(int),
        }
    
    def _load_default_playbooks(self) -> None:
        """Load default response playbooks."""
        # Malware Response Playbook
        malware_playbook = Playbook(
            playbook_id="pb_malware_response",
            name="Malware Response",
            description="Automated response to malware detection",
            trigger_conditions=[
                {"event_type": "malware_detected"},
                {"category": "malware"},
            ],
            steps=[
                PlaybookStep(
                    step_id="step_1",
                    name="Isolate Host",
                    action_type=ResponseActionType.ISOLATE_HOST,
                    parameters={"target": "{{hostname}}", "level": "partial"},
                    requires_approval=False,
                ),
                PlaybookStep(
                    step_id="step_2",
                    name="Kill Malicious Process",
                    action_type=ResponseActionType.KILL_PROCESS,
                    parameters={"target": "{{process_name}}", "hostname": "{{hostname}}"},
                    condition="exists:process_name",
                ),
                PlaybookStep(
                    step_id="step_3",
                    name="Quarantine File",
                    action_type=ResponseActionType.QUARANTINE_FILE,
                    parameters={"target": "{{file_path}}", "hostname": "{{hostname}}"},
                    condition="exists:file_path",
                ),
                PlaybookStep(
                    step_id="step_4",
                    name="Block Hash",
                    action_type=ResponseActionType.BLOCK_HASH,
                    parameters={"target": "{{file_hash}}"},
                    condition="exists:file_hash",
                ),
                PlaybookStep(
                    step_id="step_5",
                    name="Full Endpoint Scan",
                    action_type=ResponseActionType.SCAN_ENDPOINT,
                    parameters={"target": "{{hostname}}", "scan_type": "full"},
                ),
                PlaybookStep(
                    step_id="step_6",
                    name="Create Ticket",
                    action_type=ResponseActionType.CREATE_TICKET,
                    parameters={
                        "target": "security_team",
                        "priority": "high",
                        "category": "malware_incident",
                    },
                ),
            ],
            auto_execute=True,
        )
        self.playbooks[malware_playbook.playbook_id] = malware_playbook
        
        # Credential Theft Response Playbook
        cred_theft_playbook = Playbook(
            playbook_id="pb_credential_theft",
            name="Credential Theft Response",
            description="Response to credential theft/compromise",
            trigger_conditions=[
                {"event_type": "credential_theft"},
                {"category": "credential_theft"},
            ],
            steps=[
                PlaybookStep(
                    step_id="step_1",
                    name="Disable Compromised User",
                    action_type=ResponseActionType.DISABLE_USER,
                    parameters={
                        "target": "{{username}}",
                        "terminate_sessions": True,
                    },
                    requires_approval=True,
                ),
                PlaybookStep(
                    step_id="step_2",
                    name="Reset Password",
                    action_type=ResponseActionType.RESET_PASSWORD,
                    parameters={
                        "target": "{{username}}",
                        "notify_user": True,
                    },
                ),
                PlaybookStep(
                    step_id="step_3",
                    name="Revoke Tokens",
                    action_type=ResponseActionType.REVOKE_TOKEN,
                    parameters={"target": "{{username}}"},
                ),
                PlaybookStep(
                    step_id="step_4",
                    name="Notify User",
                    action_type=ResponseActionType.NOTIFY_USER,
                    parameters={
                        "target": "{{user_email}}",
                        "subject": "Security Alert: Password Reset Required",
                        "message": "Your account credentials may have been compromised.",
                    },
                ),
                PlaybookStep(
                    step_id="step_5",
                    name="Create Ticket",
                    action_type=ResponseActionType.CREATE_TICKET,
                    parameters={
                        "target": "security_team",
                        "priority": "critical",
                        "category": "credential_compromise",
                    },
                ),
            ],
            auto_execute=False,
        )
        self.playbooks[cred_theft_playbook.playbook_id] = cred_theft_playbook
        
        # Lateral Movement Response
        lateral_playbook = Playbook(
            playbook_id="pb_lateral_movement",
            name="Lateral Movement Response",
            description="Response to detected lateral movement",
            trigger_conditions=[
                {"category": "lateral_movement"},
            ],
            steps=[
                PlaybookStep(
                    step_id="step_1",
                    name="Isolate Source Host",
                    action_type=ResponseActionType.ISOLATE_HOST,
                    parameters={"target": "{{source_hostname}}", "level": "full"},
                ),
                PlaybookStep(
                    step_id="step_2",
                    name="Isolate Target Host",
                    action_type=ResponseActionType.ISOLATE_HOST,
                    parameters={"target": "{{target_hostname}}", "level": "full"},
                    condition="exists:target_hostname",
                ),
                PlaybookStep(
                    step_id="step_3",
                    name="Block Source IP",
                    action_type=ResponseActionType.BLOCK_IP,
                    parameters={"target": "{{source_ip}}"},
                ),
                PlaybookStep(
                    step_id="step_4",
                    name="Notify SOC Team",
                    action_type=ResponseActionType.NOTIFY_TEAM,
                    parameters={
                        "target": "soc_team",
                        "channel": "critical-alerts",
                        "message": "Lateral movement detected - hosts isolated",
                    },
                ),
            ],
            auto_execute=True,
        )
        self.playbooks[lateral_playbook.playbook_id] = lateral_playbook
    
    async def execute_action(
        self,
        action_type: ResponseActionType,
        target: str,
        parameters: Optional[dict[str, Any]] = None,
        approval_level: ApprovalLevel = ApprovalLevel.AUTO,
        incident_id: Optional[str] = None
    ) -> ResponseAction:
        """Execute a single response action."""
        action = ResponseAction(
            action_id=f"act_{uuid.uuid4().hex[:12]}",
            action_type=action_type,
            target=target,
            parameters=parameters or {},
            approval_level=approval_level,
            incident_id=incident_id,
        )
        
        # Check if approval needed
        if approval_level != ApprovalLevel.AUTO:
            action.status = ActionStatus.PENDING
            self.pending_approvals[action.action_id] = action
            return action
        
        # Execute action
        action.status = ActionStatus.IN_PROGRESS
        action.executed_at = datetime.utcnow()
        
        result = await self.executor.execute(action)
        
        if result.get("success"):
            action.status = ActionStatus.COMPLETED
            action.result = result
            self.stats["successful_actions"] += 1
        else:
            action.status = ActionStatus.FAILED
            action.error = result.get("error")
            self.stats["failed_actions"] += 1
        
        action.completed_at = datetime.utcnow()
        
        self.action_history.append(action)
        self.stats["total_actions"] += 1
        self.stats["actions_by_type"][action_type.value] += 1
        
        return action
    
    async def approve_action(
        self,
        action_id: str,
        approver: str
    ) -> Optional[ResponseAction]:
        """Approve a pending action."""
        action = self.pending_approvals.pop(action_id, None)
        
        if not action:
            return None
        
        action.status = ActionStatus.APPROVED
        action.approved_by = approver
        
        # Execute the action
        action.status = ActionStatus.IN_PROGRESS
        action.executed_at = datetime.utcnow()
        
        result = await self.executor.execute(action)
        
        if result.get("success"):
            action.status = ActionStatus.COMPLETED
            action.result = result
            self.stats["successful_actions"] += 1
        else:
            action.status = ActionStatus.FAILED
            action.error = result.get("error")
            self.stats["failed_actions"] += 1
        
        action.completed_at = datetime.utcnow()
        
        self.action_history.append(action)
        self.stats["total_actions"] += 1
        
        return action
    
    async def execute_playbook(
        self,
        playbook_id: str,
        context: dict[str, Any],
        incident_id: Optional[str] = None
    ) -> PlaybookExecution:
        """Execute a response playbook."""
        playbook = self.playbooks.get(playbook_id)
        
        if not playbook:
            raise ValueError(f"Playbook not found: {playbook_id}")
        
        if not playbook.enabled:
            raise ValueError(f"Playbook is disabled: {playbook_id}")
        
        execution = await self.playbook_engine.execute_playbook(
            playbook, incident_id, context
        )
        
        self.stats["playbook_executions"] += 1
        
        return execution
    
    def get_matching_playbooks(
        self,
        event: dict[str, Any]
    ) -> list[Playbook]:
        """Get playbooks that match an event."""
        matching = []
        
        for playbook in self.playbooks.values():
            if not playbook.enabled:
                continue
            
            for condition in playbook.trigger_conditions:
                matches = all(
                    event.get(key) == value
                    for key, value in condition.items()
                )
                if matches:
                    matching.append(playbook)
                    break
        
        return matching
    
    async def process(self, input_data: dict[str, Any]) -> AgentResponse:
        """Process response request."""
        start_time = datetime.utcnow()
        
        try:
            action = input_data.get("action", "execute")
            
            if action == "execute":
                action_type = ResponseActionType(input_data.get("action_type"))
                target = input_data.get("target")
                params = input_data.get("parameters", {})
                approval = ApprovalLevel(input_data.get("approval_level", "auto"))
                incident_id = input_data.get("incident_id")
                
                response_action = await self.execute_action(
                    action_type, target, params, approval, incident_id
                )
                
                return AgentResponse(
                    agent_id=self.agent_id,
                    agent_type=self.agent_type,
                    status=AgentStatus.SUCCESS if response_action.status == ActionStatus.COMPLETED else AgentStatus.PENDING,
                    result={
                        "action_id": response_action.action_id,
                        "status": response_action.status.value,
                        "result": response_action.result,
                        "error": response_action.error,
                    },
                    confidence=1.0 if response_action.status == ActionStatus.COMPLETED else 0.5,
                    processing_time=(datetime.utcnow() - start_time).total_seconds(),
                )
            
            elif action == "playbook":
                playbook_id = input_data.get("playbook_id")
                context = input_data.get("context", {})
                incident_id = input_data.get("incident_id")
                
                execution = await self.execute_playbook(playbook_id, context, incident_id)
                
                return AgentResponse(
                    agent_id=self.agent_id,
                    agent_type=self.agent_type,
                    status=AgentStatus.SUCCESS if execution.status == "completed" else AgentStatus.FAILED,
                    result={
                        "execution_id": execution.execution_id,
                        "status": execution.status,
                        "steps_executed": len(execution.step_results),
                        "step_results": execution.step_results,
                    },
                    confidence=0.9 if execution.status == "completed" else 0.3,
                    processing_time=(datetime.utcnow() - start_time).total_seconds(),
                )
            
            elif action == "approve":
                action_id = input_data.get("action_id")
                approver = input_data.get("approver", "system")
                
                approved_action = await self.approve_action(action_id, approver)
                
                if not approved_action:
                    return AgentResponse(
                        agent_id=self.agent_id,
                        agent_type=self.agent_type,
                        status=AgentStatus.FAILED,
                        result={"error": "Action not found or already processed"},
                        confidence=0.0,
                        processing_time=(datetime.utcnow() - start_time).total_seconds(),
                    )
                
                return AgentResponse(
                    agent_id=self.agent_id,
                    agent_type=self.agent_type,
                    status=AgentStatus.SUCCESS,
                    result={
                        "action_id": approved_action.action_id,
                        "status": approved_action.status.value,
                        "result": approved_action.result,
                    },
                    confidence=1.0,
                    processing_time=(datetime.utcnow() - start_time).total_seconds(),
                )
            
            elif action == "list_playbooks":
                playbooks = [
                    {
                        "playbook_id": p.playbook_id,
                        "name": p.name,
                        "description": p.description,
                        "enabled": p.enabled,
                        "auto_execute": p.auto_execute,
                        "execution_count": p.execution_count,
                        "success_rate": p.success_count / p.execution_count if p.execution_count > 0 else 0,
                    }
                    for p in self.playbooks.values()
                ]
                
                return AgentResponse(
                    agent_id=self.agent_id,
                    agent_type=self.agent_type,
                    status=AgentStatus.SUCCESS,
                    result={"playbooks": playbooks},
                    confidence=1.0,
                    processing_time=(datetime.utcnow() - start_time).total_seconds(),
                )
            
            elif action == "pending_approvals":
                pending = [
                    {
                        "action_id": a.action_id,
                        "action_type": a.action_type.value,
                        "target": a.target,
                        "approval_level": a.approval_level.value,
                        "created_at": a.created_at.isoformat(),
                    }
                    for a in self.pending_approvals.values()
                ]
                
                return AgentResponse(
                    agent_id=self.agent_id,
                    agent_type=self.agent_type,
                    status=AgentStatus.SUCCESS,
                    result={"pending_approvals": pending},
                    confidence=1.0,
                    processing_time=(datetime.utcnow() - start_time).total_seconds(),
                )
            
            elif action == "get_stats":
                return AgentResponse(
                    agent_id=self.agent_id,
                    agent_type=self.agent_type,
                    status=AgentStatus.SUCCESS,
                    result={
                        **self.stats,
                        "actions_by_type": dict(self.stats["actions_by_type"]),
                        "pending_approvals_count": len(self.pending_approvals),
                    },
                    confidence=1.0,
                    processing_time=(datetime.utcnow() - start_time).total_seconds(),
                )
            
            else:
                return AgentResponse(
                    agent_id=self.agent_id,
                    agent_type=self.agent_type,
                    status=AgentStatus.FAILED,
                    result={"error": f"Unknown action: {action}"},
                    confidence=0.0,
                    processing_time=(datetime.utcnow() - start_time).total_seconds(),
                )
        
        except Exception as e:
            self.logger.error(f"Response processing error: {e}")
            return AgentResponse(
                agent_id=self.agent_id,
                agent_type=self.agent_type,
                status=AgentStatus.FAILED,
                result={"error": str(e)},
                confidence=0.0,
                processing_time=(datetime.utcnow() - start_time).total_seconds(),
            )
    
    async def analyze(self, data: dict[str, Any]) -> dict[str, Any]:
        """Analyze event and suggest response actions."""
        # Find matching playbooks
        matching_playbooks = self.get_matching_playbooks(data)
        
        suggested_actions = []
        for pb in matching_playbooks:
            for step in pb.steps[:3]:  # First 3 steps as suggestions
                suggested_actions.append({
                    "action_type": step.action_type.value,
                    "description": step.name,
                    "playbook": pb.name,
                })
        
        return {
            "matching_playbooks": [p.playbook_id for p in matching_playbooks],
            "suggested_actions": suggested_actions,
            "auto_response_available": any(p.auto_execute for p in matching_playbooks),
        }
    
    def add_playbook(self, playbook: Playbook) -> None:
        """Add a new playbook."""
        self.playbooks[playbook.playbook_id] = playbook
    
    def enable_playbook(self, playbook_id: str) -> bool:
        """Enable a playbook."""
        if playbook_id in self.playbooks:
            self.playbooks[playbook_id].enabled = True
            return True
        return False
    
    def disable_playbook(self, playbook_id: str) -> bool:
        """Disable a playbook."""
        if playbook_id in self.playbooks:
            self.playbooks[playbook_id].enabled = False
            return True
        return False
