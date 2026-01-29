"""
Agentic SOC Platform - Agent Module

This module contains all specialized security agents:
- DetectionAgent: Real-time threat detection with self-learning
- TriageAgent: Alert prioritization and classification
- ThreatIntelAgent: Threat intelligence enrichment and correlation
- InvestigationAgent: Incident investigation and analysis
- ResponseAgent: Automated response and remediation
- HuntingAgent: Proactive threat hunting
- ForensicsAgent: Digital forensics and evidence collection
- ComplianceAgent: Policy enforcement and regulatory compliance
- OrchestratorAgent: Multi-agent coordination and workflows
"""

from .base import (
    AgentCapability,
    AgentResponse,
    AgentStatus,
    AgentType,
    BaseAgent,
)
from .compliance import (
    AuditEvent,
    AuditEventType,
    AuditTrailManager,
    ComplianceAgent,
    ComplianceControl,
    ComplianceException,
    ComplianceFramework,
    ComplianceGap,
    ComplianceReport,
    ComplianceReporter,
    ControlAssessor,
    ControlStatus,
    ExceptionManager,
    PolicyChecker,
    PolicyType,
    PolicyViolation,
    SecurityPolicy,
    ViolationSeverity,
)
from .detection import DetectionAgent
from .forensics import ForensicsAgent
from .hunting import HuntingAgent
from .investigation import InvestigationAgent
from .orchestrator import (
    AgentMessage,
    AgentRegistration,
    AgentRegistry,
    MessageBus,
    MessageType,
    OrchestratorAgent,
    ResourceManager,
    ResourceType,
    Task,
    TaskPriority,
    TaskQueue,
    TaskScheduler,
    TaskStatus,
    Workflow,
    WorkflowEngine,
    WorkflowStatus,
    WorkflowStep,
)
from .response import ResponseAgent
from .threat_intel import ThreatIntelAgent
from .triage import TriageAgent

__all__ = [
    # Base
    "AgentCapability",
    "AgentResponse",
    "AgentStatus",
    "AgentType",
    "BaseAgent",
    # Detection
    "DetectionAgent",
    # Triage
    "TriageAgent",
    # Threat Intel
    "ThreatIntelAgent",
    # Investigation
    "InvestigationAgent",
    # Response
    "ResponseAgent",
    # Hunting
    "HuntingAgent",
    # Forensics
    "ForensicsAgent",
    # Compliance
    "AuditEvent",
    "AuditEventType",
    "AuditTrailManager",
    "ComplianceAgent",
    "ComplianceControl",
    "ComplianceException",
    "ComplianceFramework",
    "ComplianceGap",
    "ComplianceReport",
    "ComplianceReporter",
    "ControlAssessor",
    "ControlStatus",
    "ExceptionManager",
    "PolicyChecker",
    "PolicyType",
    "PolicyViolation",
    "SecurityPolicy",
    "ViolationSeverity",
    # Orchestrator
    "AgentMessage",
    "AgentRegistration",
    "AgentRegistry",
    "MessageBus",
    "MessageType",
    "OrchestratorAgent",
    "ResourceManager",
    "ResourceType",
    "Task",
    "TaskPriority",
    "TaskQueue",
    "TaskScheduler",
    "TaskStatus",
    "Workflow",
    "WorkflowEngine",
    "WorkflowStatus",
    "WorkflowStep",
]
