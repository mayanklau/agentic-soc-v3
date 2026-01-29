"""
Orchestrator Agent - Multi-Agent Coordination and Workflow Management

This agent handles:
- Coordination between all SOC agents
- Workflow orchestration and task routing
- Resource allocation and load balancing
- Priority-based task scheduling
- Inter-agent communication management
- System health monitoring
"""

import asyncio
import heapq
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Set, Tuple, Union
from uuid import uuid4

from .base import (
    AgentCapability,
    AgentResponse,
    AgentStatus,
    AgentType,
    BaseAgent,
)


class TaskPriority(int, Enum):
    """Task priority levels."""
    CRITICAL = 1
    HIGH = 2
    MEDIUM = 3
    LOW = 4
    BACKGROUND = 5


class TaskStatus(str, Enum):
    """Task execution status."""
    PENDING = "pending"
    QUEUED = "queued"
    ASSIGNED = "assigned"
    IN_PROGRESS = "in_progress"
    WAITING = "waiting"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    TIMEOUT = "timeout"


class WorkflowStatus(str, Enum):
    """Workflow execution status."""
    CREATED = "created"
    RUNNING = "running"
    PAUSED = "paused"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class MessageType(str, Enum):
    """Inter-agent message types."""
    REQUEST = "request"
    RESPONSE = "response"
    NOTIFICATION = "notification"
    BROADCAST = "broadcast"
    HEARTBEAT = "heartbeat"
    ERROR = "error"
    ACK = "ack"


class ResourceType(str, Enum):
    """System resource types."""
    CPU = "cpu"
    MEMORY = "memory"
    NETWORK = "network"
    STORAGE = "storage"
    API_CALLS = "api_calls"
    CONCURRENT_TASKS = "concurrent_tasks"


@dataclass
class Task:
    """Represents an orchestration task."""
    task_id: str
    task_type: str
    priority: TaskPriority
    payload: Dict[str, Any]
    source_agent: str
    target_agent: Optional[str] = None
    status: TaskStatus = TaskStatus.PENDING
    created_at: datetime = field(default_factory=datetime.utcnow)
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    assigned_to: Optional[str] = None
    result: Optional[Dict[str, Any]] = None
    error: Optional[str] = None
    retries: int = 0
    max_retries: int = 3
    timeout_seconds: int = 300
    dependencies: List[str] = field(default_factory=list)
    workflow_id: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    def __lt__(self, other):
        """Compare tasks by priority and creation time."""
        if self.priority != other.priority:
            return self.priority.value < other.priority.value
        return self.created_at < other.created_at


@dataclass
class WorkflowStep:
    """Represents a step in a workflow."""
    step_id: str
    name: str
    agent_type: AgentType
    action: str
    parameters: Dict[str, Any]
    conditions: List[Dict[str, Any]] = field(default_factory=list)
    on_success: Optional[str] = None  # Next step ID
    on_failure: Optional[str] = None  # Error handling step ID
    timeout_seconds: int = 300
    retry_count: int = 0
    max_retries: int = 3
    parallel_group: Optional[str] = None  # For parallel execution
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class Workflow:
    """Represents an orchestration workflow."""
    workflow_id: str
    name: str
    description: str
    steps: Dict[str, WorkflowStep]
    entry_point: str
    status: WorkflowStatus = WorkflowStatus.CREATED
    created_at: datetime = field(default_factory=datetime.utcnow)
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    current_step: Optional[str] = None
    completed_steps: List[str] = field(default_factory=list)
    step_results: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    context: Dict[str, Any] = field(default_factory=dict)
    error: Optional[str] = None
    trigger: str = "manual"
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class AgentMessage:
    """Represents an inter-agent message."""
    message_id: str
    message_type: MessageType
    source_agent: str
    target_agent: str
    payload: Dict[str, Any]
    timestamp: datetime = field(default_factory=datetime.utcnow)
    correlation_id: Optional[str] = None
    reply_to: Optional[str] = None
    ttl_seconds: int = 60
    acknowledged: bool = False
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class AgentRegistration:
    """Represents a registered agent."""
    agent_id: str
    agent_type: AgentType
    capabilities: List[AgentCapability]
    status: str = "active"
    registered_at: datetime = field(default_factory=datetime.utcnow)
    last_heartbeat: datetime = field(default_factory=datetime.utcnow)
    current_tasks: int = 0
    max_concurrent_tasks: int = 10
    health_score: float = 1.0
    resource_usage: Dict[str, float] = field(default_factory=dict)
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class SystemMetrics:
    """System-wide metrics."""
    timestamp: datetime
    total_agents: int
    active_agents: int
    pending_tasks: int
    running_tasks: int
    completed_tasks: int
    failed_tasks: int
    workflows_active: int
    messages_in_queue: int
    avg_task_latency: float
    resource_utilization: Dict[str, float]


class TaskQueue:
    """
    Priority-based task queue with support for dependencies.
    """
    
    def __init__(self):
        self._queue: List[Task] = []
        self._task_index: Dict[str, Task] = {}
        self._dependency_graph: Dict[str, Set[str]] = defaultdict(set)
    
    def push(self, task: Task):
        """Add a task to the queue."""
        heapq.heappush(self._queue, task)
        self._task_index[task.task_id] = task
        
        # Track dependencies
        for dep_id in task.dependencies:
            self._dependency_graph[dep_id].add(task.task_id)
    
    def pop(self) -> Optional[Task]:
        """Get the highest priority ready task."""
        while self._queue:
            task = heapq.heappop(self._queue)
            
            if task.task_id not in self._task_index:
                continue  # Task was removed
            
            # Check if dependencies are satisfied
            if self._dependencies_satisfied(task):
                del self._task_index[task.task_id]
                return task
            else:
                # Re-queue with lower effective priority
                heapq.heappush(self._queue, task)
                return None
        
        return None
    
    def _dependencies_satisfied(self, task: Task) -> bool:
        """Check if all task dependencies are completed."""
        for dep_id in task.dependencies:
            dep_task = self._task_index.get(dep_id)
            if dep_task and dep_task.status not in [TaskStatus.COMPLETED]:
                return False
        return True
    
    def remove(self, task_id: str) -> bool:
        """Remove a task from the queue."""
        if task_id in self._task_index:
            del self._task_index[task_id]
            return True
        return False
    
    def get(self, task_id: str) -> Optional[Task]:
        """Get a task by ID."""
        return self._task_index.get(task_id)
    
    def update_status(self, task_id: str, status: TaskStatus, result: Optional[Dict] = None):
        """Update task status."""
        task = self._task_index.get(task_id)
        if task:
            task.status = status
            if result:
                task.result = result
            if status == TaskStatus.COMPLETED:
                task.completed_at = datetime.utcnow()
    
    def __len__(self) -> int:
        return len(self._task_index)
    
    @property
    def pending_count(self) -> int:
        return sum(1 for t in self._task_index.values() if t.status == TaskStatus.PENDING)


class AgentRegistry:
    """
    Registry for managing agent registrations and health.
    """
    
    def __init__(self):
        self.agents: Dict[str, AgentRegistration] = {}
        self._capability_index: Dict[AgentCapability, Set[str]] = defaultdict(set)
        self._type_index: Dict[AgentType, Set[str]] = defaultdict(set)
    
    def register(self, registration: AgentRegistration):
        """Register an agent."""
        self.agents[registration.agent_id] = registration
        
        # Index by capabilities
        for cap in registration.capabilities:
            self._capability_index[cap].add(registration.agent_id)
        
        # Index by type
        self._type_index[registration.agent_type].add(registration.agent_id)
    
    def unregister(self, agent_id: str):
        """Unregister an agent."""
        registration = self.agents.get(agent_id)
        if registration:
            for cap in registration.capabilities:
                self._capability_index[cap].discard(agent_id)
            self._type_index[registration.agent_type].discard(agent_id)
            del self.agents[agent_id]
    
    def get(self, agent_id: str) -> Optional[AgentRegistration]:
        """Get agent registration."""
        return self.agents.get(agent_id)
    
    def get_by_type(self, agent_type: AgentType) -> List[AgentRegistration]:
        """Get agents by type."""
        return [
            self.agents[aid] for aid in self._type_index.get(agent_type, set())
            if aid in self.agents
        ]
    
    def get_by_capability(self, capability: AgentCapability) -> List[AgentRegistration]:
        """Get agents by capability."""
        return [
            self.agents[aid] for aid in self._capability_index.get(capability, set())
            if aid in self.agents
        ]
    
    def update_heartbeat(self, agent_id: str):
        """Update agent heartbeat."""
        registration = self.agents.get(agent_id)
        if registration:
            registration.last_heartbeat = datetime.utcnow()
            registration.status = "active"
    
    def check_health(self, timeout_seconds: int = 60) -> List[str]:
        """Check agent health and return unhealthy agent IDs."""
        unhealthy = []
        threshold = datetime.utcnow() - timedelta(seconds=timeout_seconds)
        
        for agent_id, reg in self.agents.items():
            if reg.last_heartbeat < threshold:
                reg.status = "unhealthy"
                unhealthy.append(agent_id)
        
        return unhealthy
    
    def get_best_agent(
        self,
        agent_type: AgentType,
        required_capabilities: Optional[List[AgentCapability]] = None
    ) -> Optional[AgentRegistration]:
        """Get the best available agent for a task."""
        candidates = self.get_by_type(agent_type)
        
        # Filter by capabilities
        if required_capabilities:
            candidates = [
                c for c in candidates
                if all(cap in c.capabilities for cap in required_capabilities)
            ]
        
        # Filter by availability
        candidates = [
            c for c in candidates
            if c.status == "active" and c.current_tasks < c.max_concurrent_tasks
        ]
        
        if not candidates:
            return None
        
        # Select by health score and load
        return min(
            candidates,
            key=lambda c: (c.current_tasks / c.max_concurrent_tasks, -c.health_score)
        )


class MessageBus:
    """
    Inter-agent message bus for communication.
    """
    
    def __init__(self, max_queue_size: int = 10000):
        self._queues: Dict[str, List[AgentMessage]] = defaultdict(list)
        self._message_index: Dict[str, AgentMessage] = {}
        self._subscribers: Dict[str, Set[str]] = defaultdict(set)
        self.max_queue_size = max_queue_size
        self._message_history: List[AgentMessage] = []
    
    async def send(self, message: AgentMessage) -> bool:
        """Send a message to an agent."""
        self._message_index[message.message_id] = message
        
        if message.message_type == MessageType.BROADCAST:
            # Send to all subscribers of the topic
            topic = message.payload.get("topic", "all")
            for subscriber in self._subscribers.get(topic, set()):
                self._enqueue(subscriber, message)
        else:
            # Direct message
            self._enqueue(message.target_agent, message)
        
        self._message_history.append(message)
        return True
    
    def _enqueue(self, agent_id: str, message: AgentMessage):
        """Add message to agent's queue."""
        queue = self._queues[agent_id]
        if len(queue) < self.max_queue_size:
            queue.append(message)
    
    async def receive(self, agent_id: str, timeout: float = 1.0) -> Optional[AgentMessage]:
        """Receive a message for an agent."""
        queue = self._queues.get(agent_id, [])
        
        if queue:
            message = queue.pop(0)
            return message
        
        return None
    
    async def receive_all(self, agent_id: str) -> List[AgentMessage]:
        """Receive all pending messages for an agent."""
        queue = self._queues.get(agent_id, [])
        messages = list(queue)
        queue.clear()
        return messages
    
    def subscribe(self, agent_id: str, topic: str):
        """Subscribe an agent to a topic."""
        self._subscribers[topic].add(agent_id)
    
    def unsubscribe(self, agent_id: str, topic: str):
        """Unsubscribe an agent from a topic."""
        self._subscribers[topic].discard(agent_id)
    
    def acknowledge(self, message_id: str):
        """Acknowledge a message."""
        message = self._message_index.get(message_id)
        if message:
            message.acknowledged = True
    
    def get_queue_size(self, agent_id: str) -> int:
        """Get queue size for an agent."""
        return len(self._queues.get(agent_id, []))
    
    def get_total_messages(self) -> int:
        """Get total messages in all queues."""
        return sum(len(q) for q in self._queues.values())


class WorkflowEngine:
    """
    Engine for executing multi-step workflows.
    """
    
    def __init__(
        self,
        task_queue: TaskQueue,
        agent_registry: AgentRegistry,
        message_bus: MessageBus
    ):
        self.task_queue = task_queue
        self.agent_registry = agent_registry
        self.message_bus = message_bus
        self.workflows: Dict[str, Workflow] = {}
        self._workflow_templates: Dict[str, Workflow] = {}
        self._load_default_templates()
    
    def _load_default_templates(self):
        """Load default workflow templates."""
        # Alert Triage Workflow
        triage_workflow = Workflow(
            workflow_id="tpl-alert-triage",
            name="Alert Triage Workflow",
            description="Standard workflow for triaging security alerts",
            steps={
                "enrich": WorkflowStep(
                    step_id="enrich",
                    name="Enrich Alert",
                    agent_type=AgentType.THREAT_INTEL,
                    action="enrich_alert",
                    parameters={"include_iocs": True, "include_reputation": True},
                    on_success="triage",
                    on_failure="notify_failure",
                ),
                "triage": WorkflowStep(
                    step_id="triage",
                    name="Triage Alert",
                    agent_type=AgentType.TRIAGE,
                    action="triage_alert",
                    parameters={"auto_classify": True},
                    on_success="decide",
                    on_failure="notify_failure",
                ),
                "decide": WorkflowStep(
                    step_id="decide",
                    name="Decision Point",
                    agent_type=AgentType.ORCHESTRATOR,
                    action="evaluate_conditions",
                    parameters={},
                    conditions=[
                        {"field": "priority", "operator": "in", "value": ["critical", "high"], "next_step": "investigate"},
                        {"field": "priority", "operator": "in", "value": ["medium", "low"], "next_step": "monitor"},
                    ],
                    on_success="monitor",
                    on_failure="notify_failure",
                ),
                "investigate": WorkflowStep(
                    step_id="investigate",
                    name="Open Investigation",
                    agent_type=AgentType.INVESTIGATION,
                    action="create_investigation",
                    parameters={"priority": "high"},
                    on_success="complete",
                    on_failure="escalate",
                ),
                "monitor": WorkflowStep(
                    step_id="monitor",
                    name="Add to Monitoring",
                    agent_type=AgentType.DETECTION,
                    action="add_to_watchlist",
                    parameters={"duration_hours": 24},
                    on_success="complete",
                    on_failure="notify_failure",
                ),
                "escalate": WorkflowStep(
                    step_id="escalate",
                    name="Escalate",
                    agent_type=AgentType.RESPONSE,
                    action="escalate",
                    parameters={"level": "tier2"},
                    on_success="complete",
                    on_failure="notify_failure",
                ),
                "notify_failure": WorkflowStep(
                    step_id="notify_failure",
                    name="Notify Failure",
                    agent_type=AgentType.RESPONSE,
                    action="notify",
                    parameters={"channel": "soc", "severity": "warning"},
                    on_success="complete",
                ),
                "complete": WorkflowStep(
                    step_id="complete",
                    name="Complete Workflow",
                    agent_type=AgentType.ORCHESTRATOR,
                    action="complete_workflow",
                    parameters={},
                ),
            },
            entry_point="enrich",
            trigger="alert",
        )
        
        # Incident Response Workflow
        incident_workflow = Workflow(
            workflow_id="tpl-incident-response",
            name="Incident Response Workflow",
            description="Automated incident response workflow",
            steps={
                "detect": WorkflowStep(
                    step_id="detect",
                    name="Confirm Detection",
                    agent_type=AgentType.DETECTION,
                    action="confirm_detection",
                    parameters={},
                    on_success="contain",
                    on_failure="false_positive",
                ),
                "contain": WorkflowStep(
                    step_id="contain",
                    name="Initial Containment",
                    agent_type=AgentType.RESPONSE,
                    action="execute_containment",
                    parameters={"auto_approve": False},
                    on_success="investigate",
                    on_failure="manual_intervention",
                ),
                "investigate": WorkflowStep(
                    step_id="investigate",
                    name="Investigate Incident",
                    agent_type=AgentType.INVESTIGATION,
                    action="investigate",
                    parameters={"depth": "thorough"},
                    on_success="forensics",
                    on_failure="escalate",
                ),
                "forensics": WorkflowStep(
                    step_id="forensics",
                    name="Collect Forensics",
                    agent_type=AgentType.FORENSICS,
                    action="collect_evidence",
                    parameters={"preserve_chain": True},
                    on_success="eradicate",
                    on_failure="escalate",
                    parallel_group="evidence",
                ),
                "eradicate": WorkflowStep(
                    step_id="eradicate",
                    name="Eradicate Threat",
                    agent_type=AgentType.RESPONSE,
                    action="execute_eradication",
                    parameters={},
                    on_success="recover",
                    on_failure="manual_intervention",
                ),
                "recover": WorkflowStep(
                    step_id="recover",
                    name="Recovery",
                    agent_type=AgentType.RESPONSE,
                    action="execute_recovery",
                    parameters={},
                    on_success="lessons_learned",
                    on_failure="manual_intervention",
                ),
                "lessons_learned": WorkflowStep(
                    step_id="lessons_learned",
                    name="Document Lessons Learned",
                    agent_type=AgentType.INVESTIGATION,
                    action="document_lessons",
                    parameters={},
                    on_success="complete",
                ),
                "false_positive": WorkflowStep(
                    step_id="false_positive",
                    name="Handle False Positive",
                    agent_type=AgentType.DETECTION,
                    action="feedback_false_positive",
                    parameters={},
                    on_success="complete",
                ),
                "escalate": WorkflowStep(
                    step_id="escalate",
                    name="Escalate to Tier 2",
                    agent_type=AgentType.RESPONSE,
                    action="escalate",
                    parameters={"level": "tier2"},
                    on_success="manual_intervention",
                ),
                "manual_intervention": WorkflowStep(
                    step_id="manual_intervention",
                    name="Manual Intervention Required",
                    agent_type=AgentType.RESPONSE,
                    action="notify",
                    parameters={"channel": "soc", "require_ack": True},
                    on_success="complete",
                ),
                "complete": WorkflowStep(
                    step_id="complete",
                    name="Complete Workflow",
                    agent_type=AgentType.ORCHESTRATOR,
                    action="complete_workflow",
                    parameters={},
                ),
            },
            entry_point="detect",
            trigger="incident",
        )
        
        # Threat Hunting Workflow
        hunting_workflow = Workflow(
            workflow_id="tpl-threat-hunting",
            name="Threat Hunting Workflow",
            description="Proactive threat hunting workflow",
            steps={
                "hypothesis": WorkflowStep(
                    step_id="hypothesis",
                    name="Generate Hypothesis",
                    agent_type=AgentType.HUNTING,
                    action="generate_hypothesis",
                    parameters={"sources": ["threat_intel", "alerts", "anomalies"]},
                    on_success="hunt",
                    on_failure="complete",
                ),
                "hunt": WorkflowStep(
                    step_id="hunt",
                    name="Execute Hunt",
                    agent_type=AgentType.HUNTING,
                    action="execute_hunt",
                    parameters={"timeout_minutes": 30},
                    on_success="analyze",
                    on_failure="report",
                ),
                "analyze": WorkflowStep(
                    step_id="analyze",
                    name="Analyze Findings",
                    agent_type=AgentType.INVESTIGATION,
                    action="analyze",
                    parameters={},
                    on_success="decide",
                ),
                "decide": WorkflowStep(
                    step_id="decide",
                    name="Evaluate Findings",
                    agent_type=AgentType.ORCHESTRATOR,
                    action="evaluate_conditions",
                    parameters={},
                    conditions=[
                        {"field": "threat_found", "operator": "equals", "value": True, "next_step": "escalate"},
                        {"field": "suspicious", "operator": "equals", "value": True, "next_step": "monitor"},
                    ],
                    on_success="report",
                ),
                "escalate": WorkflowStep(
                    step_id="escalate",
                    name="Create Incident",
                    agent_type=AgentType.RESPONSE,
                    action="create_incident",
                    parameters={"severity": "high"},
                    on_success="report",
                ),
                "monitor": WorkflowStep(
                    step_id="monitor",
                    name="Enhance Monitoring",
                    agent_type=AgentType.DETECTION,
                    action="add_detection_rule",
                    parameters={"temporary": True},
                    on_success="report",
                ),
                "report": WorkflowStep(
                    step_id="report",
                    name="Generate Report",
                    agent_type=AgentType.HUNTING,
                    action="generate_report",
                    parameters={},
                    on_success="complete",
                ),
                "complete": WorkflowStep(
                    step_id="complete",
                    name="Complete Workflow",
                    agent_type=AgentType.ORCHESTRATOR,
                    action="complete_workflow",
                    parameters={},
                ),
            },
            entry_point="hypothesis",
            trigger="scheduled",
        )
        
        # Compliance Check Workflow
        compliance_workflow = Workflow(
            workflow_id="tpl-compliance-check",
            name="Compliance Check Workflow",
            description="Automated compliance verification workflow",
            steps={
                "assess": WorkflowStep(
                    step_id="assess",
                    name="Assess Controls",
                    agent_type=AgentType.COMPLIANCE,
                    action="assess_controls",
                    parameters={"framework": "all"},
                    on_success="gap_analysis",
                ),
                "gap_analysis": WorkflowStep(
                    step_id="gap_analysis",
                    name="Perform Gap Analysis",
                    agent_type=AgentType.COMPLIANCE,
                    action="gap_analysis",
                    parameters={},
                    on_success="report",
                ),
                "report": WorkflowStep(
                    step_id="report",
                    name="Generate Report",
                    agent_type=AgentType.COMPLIANCE,
                    action="generate_report",
                    parameters={},
                    on_success="notify",
                ),
                "notify": WorkflowStep(
                    step_id="notify",
                    name="Notify Stakeholders",
                    agent_type=AgentType.RESPONSE,
                    action="notify",
                    parameters={"channel": "compliance_team"},
                    on_success="complete",
                ),
                "complete": WorkflowStep(
                    step_id="complete",
                    name="Complete Workflow",
                    agent_type=AgentType.ORCHESTRATOR,
                    action="complete_workflow",
                    parameters={},
                ),
            },
            entry_point="assess",
            trigger="scheduled",
        )
        
        self._workflow_templates = {
            "alert_triage": triage_workflow,
            "incident_response": incident_workflow,
            "threat_hunting": hunting_workflow,
            "compliance_check": compliance_workflow,
        }
    
    async def create_workflow(
        self,
        template_name: str,
        context: Dict[str, Any]
    ) -> Workflow:
        """Create a workflow instance from a template."""
        template = self._workflow_templates.get(template_name)
        if not template:
            raise ValueError(f"Unknown workflow template: {template_name}")
        
        # Create new instance
        workflow = Workflow(
            workflow_id=str(uuid4()),
            name=template.name,
            description=template.description,
            steps=dict(template.steps),
            entry_point=template.entry_point,
            context=context,
            trigger=template.trigger,
        )
        
        self.workflows[workflow.workflow_id] = workflow
        return workflow
    
    async def start_workflow(self, workflow_id: str) -> bool:
        """Start a workflow execution."""
        workflow = self.workflows.get(workflow_id)
        if not workflow:
            return False
        
        workflow.status = WorkflowStatus.RUNNING
        workflow.started_at = datetime.utcnow()
        workflow.current_step = workflow.entry_point
        
        # Execute first step
        await self._execute_step(workflow, workflow.entry_point)
        return True
    
    async def _execute_step(self, workflow: Workflow, step_id: str):
        """Execute a workflow step."""
        step = workflow.steps.get(step_id)
        if not step:
            workflow.status = WorkflowStatus.FAILED
            workflow.error = f"Step not found: {step_id}"
            return
        
        # Create task for the step
        task = Task(
            task_id=str(uuid4()),
            task_type=f"workflow_step_{step.action}",
            priority=TaskPriority.HIGH,
            payload={
                "action": step.action,
                "parameters": step.parameters,
                "context": workflow.context,
                "step_id": step_id,
            },
            source_agent="orchestrator",
            target_agent=None,  # Will be assigned by scheduler
            workflow_id=workflow.workflow_id,
            timeout_seconds=step.timeout_seconds,
            max_retries=step.max_retries,
        )
        
        self.task_queue.push(task)
    
    async def handle_step_result(
        self,
        workflow_id: str,
        step_id: str,
        result: Dict[str, Any],
        success: bool
    ):
        """Handle step completion result."""
        workflow = self.workflows.get(workflow_id)
        if not workflow:
            return
        
        step = workflow.steps.get(step_id)
        if not step:
            return
        
        # Store result
        workflow.step_results[step_id] = result
        workflow.completed_steps.append(step_id)
        workflow.context.update(result)
        
        # Determine next step
        next_step = None
        
        if success:
            # Check conditions first
            for condition in step.conditions:
                field_value = workflow.context.get(condition["field"])
                operator = condition["operator"]
                expected = condition["value"]
                
                if self._evaluate_condition(field_value, operator, expected):
                    next_step = condition.get("next_step")
                    break
            
            if not next_step:
                next_step = step.on_success
        else:
            next_step = step.on_failure
        
        # Execute next step or complete
        if next_step and next_step != "complete":
            workflow.current_step = next_step
            await self._execute_step(workflow, next_step)
        else:
            workflow.status = WorkflowStatus.COMPLETED
            workflow.completed_at = datetime.utcnow()
    
    def _evaluate_condition(self, value: Any, operator: str, expected: Any) -> bool:
        """Evaluate a condition."""
        if operator == "equals":
            return value == expected
        elif operator == "not_equals":
            return value != expected
        elif operator == "in":
            return value in expected
        elif operator == "not_in":
            return value not in expected
        elif operator == "greater_than":
            return value > expected
        elif operator == "less_than":
            return value < expected
        elif operator == "contains":
            return expected in str(value)
        return False
    
    def get_workflow(self, workflow_id: str) -> Optional[Workflow]:
        """Get a workflow by ID."""
        return self.workflows.get(workflow_id)
    
    def get_template_names(self) -> List[str]:
        """Get available workflow template names."""
        return list(self._workflow_templates.keys())


class TaskScheduler:
    """
    Schedules and dispatches tasks to agents.
    """
    
    def __init__(
        self,
        task_queue: TaskQueue,
        agent_registry: AgentRegistry,
        message_bus: MessageBus
    ):
        self.task_queue = task_queue
        self.agent_registry = agent_registry
        self.message_bus = message_bus
        self.running_tasks: Dict[str, Task] = {}
        self._task_agents: Dict[str, str] = {}  # task_id -> agent_id
    
    async def schedule(self) -> int:
        """Schedule pending tasks to available agents."""
        scheduled_count = 0
        
        while True:
            task = self.task_queue.pop()
            if not task:
                break
            
            # Determine target agent type from task
            agent_type = self._get_agent_type_for_task(task)
            if not agent_type:
                # Re-queue with lower priority
                task.retries += 1
                if task.retries < task.max_retries:
                    self.task_queue.push(task)
                continue
            
            # Find best available agent
            agent = self.agent_registry.get_best_agent(agent_type)
            if not agent:
                # No available agent, re-queue
                self.task_queue.push(task)
                break
            
            # Assign task
            task.status = TaskStatus.ASSIGNED
            task.assigned_to = agent.agent_id
            task.started_at = datetime.utcnow()
            
            self.running_tasks[task.task_id] = task
            self._task_agents[task.task_id] = agent.agent_id
            agent.current_tasks += 1
            
            # Send task to agent via message bus
            message = AgentMessage(
                message_id=str(uuid4()),
                message_type=MessageType.REQUEST,
                source_agent="orchestrator",
                target_agent=agent.agent_id,
                payload={
                    "task_id": task.task_id,
                    "task_type": task.task_type,
                    "payload": task.payload,
                },
                correlation_id=task.task_id,
            )
            await self.message_bus.send(message)
            
            scheduled_count += 1
        
        return scheduled_count
    
    def _get_agent_type_for_task(self, task: Task) -> Optional[AgentType]:
        """Determine which agent type should handle a task."""
        task_type = task.task_type.lower()
        payload = task.payload
        
        # Check explicit target
        if task.target_agent:
            reg = self.agent_registry.get(task.target_agent)
            if reg:
                return reg.agent_type
        
        # Infer from task type
        type_mapping = {
            "detect": AgentType.DETECTION,
            "triage": AgentType.TRIAGE,
            "threat": AgentType.THREAT_INTEL,
            "intel": AgentType.THREAT_INTEL,
            "investigate": AgentType.INVESTIGATION,
            "respond": AgentType.RESPONSE,
            "remediate": AgentType.RESPONSE,
            "hunt": AgentType.HUNTING,
            "forensic": AgentType.FORENSICS,
            "compliance": AgentType.COMPLIANCE,
            "workflow": AgentType.ORCHESTRATOR,
        }
        
        for keyword, agent_type in type_mapping.items():
            if keyword in task_type:
                return agent_type
        
        # Check action in payload
        action = payload.get("action", "")
        for keyword, agent_type in type_mapping.items():
            if keyword in action:
                return agent_type
        
        return None
    
    async def complete_task(
        self,
        task_id: str,
        result: Dict[str, Any],
        success: bool
    ):
        """Mark a task as completed."""
        task = self.running_tasks.pop(task_id, None)
        if not task:
            return
        
        agent_id = self._task_agents.pop(task_id, None)
        if agent_id:
            agent = self.agent_registry.get(agent_id)
            if agent:
                agent.current_tasks = max(0, agent.current_tasks - 1)
        
        task.status = TaskStatus.COMPLETED if success else TaskStatus.FAILED
        task.result = result
        task.completed_at = datetime.utcnow()
        
        # Update queue
        self.task_queue.update_status(task_id, task.status, result)
    
    async def check_timeouts(self) -> List[str]:
        """Check for timed out tasks."""
        timed_out = []
        now = datetime.utcnow()
        
        for task_id, task in list(self.running_tasks.items()):
            if task.started_at:
                elapsed = (now - task.started_at).total_seconds()
                if elapsed > task.timeout_seconds:
                    task.status = TaskStatus.TIMEOUT
                    timed_out.append(task_id)
                    
                    # Retry or fail
                    if task.retries < task.max_retries:
                        task.retries += 1
                        task.status = TaskStatus.PENDING
                        task.started_at = None
                        self.task_queue.push(task)
                    
                    self.running_tasks.pop(task_id)
        
        return timed_out


class ResourceManager:
    """
    Manages system resources and enforces limits.
    """
    
    def __init__(self):
        self.limits: Dict[ResourceType, float] = {
            ResourceType.CPU: 80.0,  # percentage
            ResourceType.MEMORY: 80.0,  # percentage
            ResourceType.NETWORK: 1000.0,  # Mbps
            ResourceType.STORAGE: 90.0,  # percentage
            ResourceType.API_CALLS: 1000,  # per minute
            ResourceType.CONCURRENT_TASKS: 100,
        }
        self.current_usage: Dict[ResourceType, float] = defaultdict(float)
        self._usage_history: List[Dict[str, Any]] = []
    
    def update_usage(self, resource: ResourceType, value: float):
        """Update resource usage."""
        self.current_usage[resource] = value
        self._usage_history.append({
            "timestamp": datetime.utcnow().isoformat(),
            "resource": resource.value,
            "value": value,
        })
        
        # Keep last 1000 entries
        if len(self._usage_history) > 1000:
            self._usage_history = self._usage_history[-1000:]
    
    def check_limit(self, resource: ResourceType) -> bool:
        """Check if resource is within limits."""
        return self.current_usage.get(resource, 0) < self.limits.get(resource, float('inf'))
    
    def get_utilization(self) -> Dict[str, float]:
        """Get current resource utilization percentages."""
        utilization = {}
        for resource in ResourceType:
            limit = self.limits.get(resource, 0)
            current = self.current_usage.get(resource, 0)
            utilization[resource.value] = (current / limit * 100) if limit > 0 else 0
        return utilization
    
    def should_throttle(self) -> bool:
        """Determine if system should throttle new tasks."""
        cpu_util = self.current_usage.get(ResourceType.CPU, 0)
        mem_util = self.current_usage.get(ResourceType.MEMORY, 0)
        
        return cpu_util > 90 or mem_util > 90


class OrchestratorAgent(BaseAgent):
    """
    Orchestrator Agent for multi-agent coordination and workflow management.
    
    Responsibilities:
    - Register and manage all SOC agents
    - Coordinate task execution across agents
    - Execute multi-step workflows
    - Manage inter-agent communication
    - Monitor system health and resources
    """
    
    def __init__(
        self,
        agent_id: Optional[str] = None,
        memory_manager: Optional[Any] = None,
        slm_engine: Optional[Any] = None
    ):
        super().__init__(
            agent_id=agent_id or f"orchestrator-{uuid4().hex[:8]}",
            agent_type=AgentType.ORCHESTRATOR,
            capabilities=[
                AgentCapability.ORCHESTRATION,
                AgentCapability.LEARNING,
            ],
            memory_manager=memory_manager,
            slm_engine=slm_engine,
        )
        
        # Initialize components
        self.task_queue = TaskQueue()
        self.agent_registry = AgentRegistry()
        self.message_bus = MessageBus()
        self.workflow_engine = WorkflowEngine(
            self.task_queue, self.agent_registry, self.message_bus
        )
        self.scheduler = TaskScheduler(
            self.task_queue, self.agent_registry, self.message_bus
        )
        self.resource_manager = ResourceManager()
        
        # Agent instances (for direct invocation)
        self._agent_instances: Dict[str, BaseAgent] = {}
        
        # Statistics
        self.stats = {
            "tasks_created": 0,
            "tasks_completed": 0,
            "tasks_failed": 0,
            "workflows_started": 0,
            "workflows_completed": 0,
            "messages_routed": 0,
            "agents_registered": 0,
        }
        
        # Background task handles
        self._scheduler_task: Optional[asyncio.Task] = None
        self._health_check_task: Optional[asyncio.Task] = None
    
    async def start(self):
        """Start the orchestrator."""
        self._scheduler_task = asyncio.create_task(self._scheduler_loop())
        self._health_check_task = asyncio.create_task(self._health_check_loop())
    
    async def stop(self):
        """Stop the orchestrator."""
        if self._scheduler_task:
            self._scheduler_task.cancel()
        if self._health_check_task:
            self._health_check_task.cancel()
    
    async def _scheduler_loop(self):
        """Background task scheduling loop."""
        while True:
            try:
                if not self.resource_manager.should_throttle():
                    await self.scheduler.schedule()
                await asyncio.sleep(0.1)  # 100ms scheduling interval
            except asyncio.CancelledError:
                break
            except Exception:
                await asyncio.sleep(1)
    
    async def _health_check_loop(self):
        """Background health check loop."""
        while True:
            try:
                # Check agent health
                unhealthy = self.agent_registry.check_health()
                
                # Check task timeouts
                await self.scheduler.check_timeouts()
                
                await asyncio.sleep(10)  # 10s health check interval
            except asyncio.CancelledError:
                break
            except Exception:
                await asyncio.sleep(10)
    
    def register_agent(self, agent: BaseAgent):
        """Register an agent with the orchestrator."""
        registration = AgentRegistration(
            agent_id=agent.agent_id,
            agent_type=agent.agent_type,
            capabilities=agent.capabilities,
        )
        self.agent_registry.register(registration)
        self._agent_instances[agent.agent_id] = agent
        self.stats["agents_registered"] += 1
    
    def unregister_agent(self, agent_id: str):
        """Unregister an agent."""
        self.agent_registry.unregister(agent_id)
        self._agent_instances.pop(agent_id, None)
    
    async def process(self, input_data: Dict[str, Any]) -> AgentResponse:
        """Process orchestration requests."""
        action = input_data.get("action", "status")
        
        try:
            if action == "submit_task":
                result = await self._submit_task(input_data)
            elif action == "start_workflow":
                result = await self._start_workflow(input_data)
            elif action == "workflow_status":
                result = await self._get_workflow_status(input_data)
            elif action == "task_status":
                result = await self._get_task_status(input_data)
            elif action == "send_message":
                result = await self._send_message(input_data)
            elif action == "broadcast":
                result = await self._broadcast(input_data)
            elif action == "agent_status":
                result = await self._get_agent_status(input_data)
            elif action == "system_metrics":
                result = await self._get_system_metrics()
            elif action == "status":
                result = await self._get_status()
            else:
                result = {"error": f"Unknown action: {action}"}
            
            return AgentResponse(
                agent_id=self.agent_id,
                agent_type=self.agent_type,
                status=AgentStatus.SUCCESS if "error" not in result else AgentStatus.FAILED,
                result=result,
                confidence=0.95,
                processing_time=0.0,
                metadata={"action": action},
            )
            
        except Exception as e:
            return AgentResponse(
                agent_id=self.agent_id,
                agent_type=self.agent_type,
                status=AgentStatus.FAILED,
                result={"error": str(e)},
                confidence=0.0,
                processing_time=0.0,
            )
    
    async def _submit_task(self, input_data: Dict[str, Any]) -> Dict[str, Any]:
        """Submit a new task."""
        task = Task(
            task_id=str(uuid4()),
            task_type=input_data.get("task_type", "generic"),
            priority=TaskPriority(input_data.get("priority", 3)),
            payload=input_data.get("payload", {}),
            source_agent=input_data.get("source", "api"),
            target_agent=input_data.get("target_agent"),
            dependencies=input_data.get("dependencies", []),
            timeout_seconds=input_data.get("timeout", 300),
        )
        
        self.task_queue.push(task)
        self.stats["tasks_created"] += 1
        
        return {
            "task_id": task.task_id,
            "status": task.status.value,
            "priority": task.priority.value,
            "queue_position": len(self.task_queue),
        }
    
    async def _start_workflow(self, input_data: Dict[str, Any]) -> Dict[str, Any]:
        """Start a new workflow."""
        template = input_data.get("template", "alert_triage")
        context = input_data.get("context", {})
        
        # Check available templates
        available = self.workflow_engine.get_template_names()
        if template not in available:
            return {"error": f"Unknown template: {template}", "available": available}
        
        workflow = await self.workflow_engine.create_workflow(template, context)
        await self.workflow_engine.start_workflow(workflow.workflow_id)
        
        self.stats["workflows_started"] += 1
        
        return {
            "workflow_id": workflow.workflow_id,
            "name": workflow.name,
            "status": workflow.status.value,
            "current_step": workflow.current_step,
        }
    
    async def _get_workflow_status(self, input_data: Dict[str, Any]) -> Dict[str, Any]:
        """Get workflow status."""
        workflow_id = input_data.get("workflow_id")
        workflow = self.workflow_engine.get_workflow(workflow_id)
        
        if not workflow:
            return {"error": f"Workflow not found: {workflow_id}"}
        
        return {
            "workflow_id": workflow.workflow_id,
            "name": workflow.name,
            "status": workflow.status.value,
            "current_step": workflow.current_step,
            "completed_steps": workflow.completed_steps,
            "started_at": workflow.started_at.isoformat() if workflow.started_at else None,
            "completed_at": workflow.completed_at.isoformat() if workflow.completed_at else None,
            "context_keys": list(workflow.context.keys()),
            "error": workflow.error,
        }
    
    async def _get_task_status(self, input_data: Dict[str, Any]) -> Dict[str, Any]:
        """Get task status."""
        task_id = input_data.get("task_id")
        
        # Check queue
        task = self.task_queue.get(task_id)
        if not task:
            # Check running tasks
            task = self.scheduler.running_tasks.get(task_id)
        
        if not task:
            return {"error": f"Task not found: {task_id}"}
        
        return {
            "task_id": task.task_id,
            "task_type": task.task_type,
            "status": task.status.value,
            "priority": task.priority.value,
            "assigned_to": task.assigned_to,
            "created_at": task.created_at.isoformat(),
            "started_at": task.started_at.isoformat() if task.started_at else None,
            "completed_at": task.completed_at.isoformat() if task.completed_at else None,
            "retries": task.retries,
            "result": task.result,
            "error": task.error,
        }
    
    async def _send_message(self, input_data: Dict[str, Any]) -> Dict[str, Any]:
        """Send a message to an agent."""
        message = AgentMessage(
            message_id=str(uuid4()),
            message_type=MessageType(input_data.get("type", "request")),
            source_agent=input_data.get("source", "orchestrator"),
            target_agent=input_data.get("target"),
            payload=input_data.get("payload", {}),
            correlation_id=input_data.get("correlation_id"),
        )
        
        success = await self.message_bus.send(message)
        self.stats["messages_routed"] += 1
        
        return {
            "message_id": message.message_id,
            "sent": success,
            "target": message.target_agent,
        }
    
    async def _broadcast(self, input_data: Dict[str, Any]) -> Dict[str, Any]:
        """Broadcast a message to all agents."""
        message = AgentMessage(
            message_id=str(uuid4()),
            message_type=MessageType.BROADCAST,
            source_agent="orchestrator",
            target_agent="all",
            payload={
                "topic": input_data.get("topic", "all"),
                "data": input_data.get("data", {}),
            },
        )
        
        await self.message_bus.send(message)
        self.stats["messages_routed"] += 1
        
        return {
            "message_id": message.message_id,
            "broadcast": True,
            "topic": input_data.get("topic", "all"),
        }
    
    async def _get_agent_status(self, input_data: Dict[str, Any]) -> Dict[str, Any]:
        """Get status of registered agents."""
        agent_id = input_data.get("agent_id")
        
        if agent_id:
            reg = self.agent_registry.get(agent_id)
            if not reg:
                return {"error": f"Agent not found: {agent_id}"}
            
            return {
                "agent_id": reg.agent_id,
                "agent_type": reg.agent_type.value,
                "status": reg.status,
                "current_tasks": reg.current_tasks,
                "max_concurrent_tasks": reg.max_concurrent_tasks,
                "health_score": reg.health_score,
                "last_heartbeat": reg.last_heartbeat.isoformat(),
            }
        
        # Return all agents
        return {
            "agents": [
                {
                    "agent_id": r.agent_id,
                    "agent_type": r.agent_type.value,
                    "status": r.status,
                    "current_tasks": r.current_tasks,
                    "health_score": r.health_score,
                }
                for r in self.agent_registry.agents.values()
            ],
            "total": len(self.agent_registry.agents),
        }
    
    async def _get_system_metrics(self) -> Dict[str, Any]:
        """Get system-wide metrics."""
        return {
            "timestamp": datetime.utcnow().isoformat(),
            "agents": {
                "total": len(self.agent_registry.agents),
                "active": sum(
                    1 for a in self.agent_registry.agents.values()
                    if a.status == "active"
                ),
                "by_type": {
                    t.value: len(self.agent_registry.get_by_type(t))
                    for t in AgentType
                },
            },
            "tasks": {
                "pending": self.task_queue.pending_count,
                "running": len(self.scheduler.running_tasks),
                "total_created": self.stats["tasks_created"],
                "total_completed": self.stats["tasks_completed"],
                "total_failed": self.stats["tasks_failed"],
            },
            "workflows": {
                "active": sum(
                    1 for w in self.workflow_engine.workflows.values()
                    if w.status == WorkflowStatus.RUNNING
                ),
                "total_started": self.stats["workflows_started"],
                "total_completed": self.stats["workflows_completed"],
            },
            "messages": {
                "in_queues": self.message_bus.get_total_messages(),
                "total_routed": self.stats["messages_routed"],
            },
            "resources": self.resource_manager.get_utilization(),
        }
    
    async def _get_status(self) -> Dict[str, Any]:
        """Get orchestrator status."""
        return {
            "agent_id": self.agent_id,
            "status": "running",
            "stats": dict(self.stats),
            "queue_size": len(self.task_queue),
            "running_tasks": len(self.scheduler.running_tasks),
            "registered_agents": len(self.agent_registry.agents),
            "active_workflows": sum(
                1 for w in self.workflow_engine.workflows.values()
                if w.status == WorkflowStatus.RUNNING
            ),
            "available_templates": self.workflow_engine.get_template_names(),
        }
    
    async def analyze(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """Analyze system state."""
        metrics = await self._get_system_metrics()
        
        # Analyze patterns
        analysis = {
            "health_status": "healthy",
            "bottlenecks": [],
            "recommendations": [],
        }
        
        # Check for bottlenecks
        if metrics["tasks"]["pending"] > 100:
            analysis["bottlenecks"].append("High task queue depth")
            analysis["recommendations"].append("Consider scaling agent capacity")
        
        inactive_agents = metrics["agents"]["total"] - metrics["agents"]["active"]
        if inactive_agents > 0:
            analysis["bottlenecks"].append(f"{inactive_agents} inactive agents")
            analysis["recommendations"].append("Investigate inactive agents")
        
        cpu_util = metrics["resources"].get("cpu", 0)
        if cpu_util > 80:
            analysis["bottlenecks"].append("High CPU utilization")
            analysis["recommendations"].append("Consider resource optimization")
        
        if analysis["bottlenecks"]:
            analysis["health_status"] = "degraded"
        
        return {
            "metrics": metrics,
            "analysis": analysis,
        }
    
    async def learn(self, feedback: Dict[str, Any]) -> bool:
        """Learn from orchestration feedback."""
        feedback_type = feedback.get("type")
        
        if feedback_type == "task_performance":
            # Adjust scheduling based on agent performance
            agent_id = feedback.get("agent_id")
            success_rate = feedback.get("success_rate", 1.0)
            
            reg = self.agent_registry.get(agent_id)
            if reg:
                reg.health_score = success_rate
        
        elif feedback_type == "workflow_optimization":
            # Adjust workflow parameters
            pass
        
        return True
    
    async def dispatch_to_agent(
        self,
        agent_type: AgentType,
        action: str,
        payload: Dict[str, Any]
    ) -> Optional[Dict[str, Any]]:
        """Dispatch a request directly to an agent."""
        # Find best agent
        reg = self.agent_registry.get_best_agent(agent_type)
        if not reg:
            return None
        
        # Get agent instance
        agent = self._agent_instances.get(reg.agent_id)
        if not agent:
            return None
        
        # Process request
        response = await agent.process({"action": action, **payload})
        return response.result
    
    def get_stats(self) -> Dict[str, Any]:
        """Get orchestrator statistics."""
        return {
            "agent_id": self.agent_id,
            "stats": dict(self.stats),
            "queue_depth": len(self.task_queue),
            "running_tasks": len(self.scheduler.running_tasks),
            "registered_agents": len(self.agent_registry.agents),
            "active_workflows": len(self.workflow_engine.workflows),
            "message_queues": self.message_bus.get_total_messages(),
        }
