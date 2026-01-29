"""
Compliance Agent - Policy Enforcement, Regulatory Checks, and Audit Trails

This agent handles:
- Policy compliance monitoring and enforcement
- Regulatory framework adherence (PCI-DSS, HIPAA, SOX, GDPR, etc.)
- Audit trail generation and management
- Compliance reporting and gap analysis
- Control effectiveness measurement
- Exception management and tracking
"""

import asyncio
import hashlib
import json
import re
from abc import ABC, abstractmethod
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


class ComplianceFramework(str, Enum):
    """Supported compliance frameworks."""
    PCI_DSS = "pci_dss"
    HIPAA = "hipaa"
    SOX = "sox"
    GDPR = "gdpr"
    NIST_CSF = "nist_csf"
    NIST_800_53 = "nist_800_53"
    ISO_27001 = "iso_27001"
    SOC2 = "soc2"
    CCPA = "ccpa"
    FERPA = "ferpa"
    FISMA = "fisma"
    CIS_CONTROLS = "cis_controls"
    MITRE_ATTACK = "mitre_attack"
    CUSTOM = "custom"


class ControlStatus(str, Enum):
    """Control implementation status."""
    IMPLEMENTED = "implemented"
    PARTIALLY_IMPLEMENTED = "partially_implemented"
    NOT_IMPLEMENTED = "not_implemented"
    NOT_APPLICABLE = "not_applicable"
    COMPENSATING = "compensating"
    PLANNED = "planned"
    FAILED = "failed"


class PolicyType(str, Enum):
    """Types of security policies."""
    ACCESS_CONTROL = "access_control"
    DATA_PROTECTION = "data_protection"
    NETWORK_SECURITY = "network_security"
    ENCRYPTION = "encryption"
    LOGGING_MONITORING = "logging_monitoring"
    INCIDENT_RESPONSE = "incident_response"
    VULNERABILITY_MANAGEMENT = "vulnerability_management"
    CHANGE_MANAGEMENT = "change_management"
    ASSET_MANAGEMENT = "asset_management"
    PHYSICAL_SECURITY = "physical_security"
    VENDOR_MANAGEMENT = "vendor_management"
    BUSINESS_CONTINUITY = "business_continuity"
    AWARENESS_TRAINING = "awareness_training"
    CONFIGURATION_MANAGEMENT = "configuration_management"
    IDENTITY_MANAGEMENT = "identity_management"


class ViolationSeverity(str, Enum):
    """Severity levels for policy violations."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


class AuditEventType(str, Enum):
    """Types of audit events."""
    POLICY_CHECK = "policy_check"
    CONTROL_ASSESSMENT = "control_assessment"
    VIOLATION_DETECTED = "violation_detected"
    EXCEPTION_GRANTED = "exception_granted"
    REMEDIATION_COMPLETED = "remediation_completed"
    REPORT_GENERATED = "report_generated"
    CONFIGURATION_CHANGE = "configuration_change"
    ACCESS_REVIEW = "access_review"
    EVIDENCE_COLLECTED = "evidence_collected"
    FINDING_CREATED = "finding_created"


@dataclass
class ComplianceControl:
    """Represents a compliance control."""
    control_id: str
    framework: ComplianceFramework
    title: str
    description: str
    category: str
    requirements: List[str]
    testing_procedures: List[str]
    evidence_requirements: List[str]
    status: ControlStatus = ControlStatus.NOT_IMPLEMENTED
    implementation_notes: str = ""
    responsible_party: str = ""
    last_assessed: Optional[datetime] = None
    next_assessment: Optional[datetime] = None
    effectiveness_score: float = 0.0
    related_controls: List[str] = field(default_factory=list)
    mapped_policies: List[str] = field(default_factory=list)
    automated_checks: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class SecurityPolicy:
    """Represents a security policy."""
    policy_id: str
    name: str
    policy_type: PolicyType
    version: str
    effective_date: datetime
    review_date: datetime
    owner: str
    description: str
    scope: str
    requirements: List[Dict[str, Any]]
    enforcement_actions: List[str]
    exceptions: List[str] = field(default_factory=list)
    related_frameworks: List[ComplianceFramework] = field(default_factory=list)
    automated_enforcement: bool = False
    check_patterns: List[Dict[str, Any]] = field(default_factory=list)
    violation_threshold: int = 1
    enabled: bool = True
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class PolicyViolation:
    """Represents a policy violation."""
    violation_id: str
    policy_id: str
    policy_name: str
    timestamp: datetime
    severity: ViolationSeverity
    description: str
    affected_resource: str
    resource_type: str
    evidence: Dict[str, Any]
    remediation_steps: List[str]
    related_controls: List[str] = field(default_factory=list)
    exception_id: Optional[str] = None
    remediated: bool = False
    remediation_date: Optional[datetime] = None
    assignee: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ComplianceException:
    """Represents a compliance exception."""
    exception_id: str
    policy_id: str
    control_ids: List[str]
    requestor: str
    approver: str
    reason: str
    compensating_controls: List[str]
    start_date: datetime
    end_date: datetime
    risk_acceptance: str
    conditions: List[str]
    status: str = "active"
    review_frequency: int = 30  # days
    last_reviewed: Optional[datetime] = None
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class AuditEvent:
    """Represents an audit trail event."""
    event_id: str
    event_type: AuditEventType
    timestamp: datetime
    actor: str
    action: str
    resource: str
    resource_type: str
    outcome: str
    details: Dict[str, Any]
    source_ip: str = ""
    session_id: str = ""
    correlation_id: str = ""
    integrity_hash: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ComplianceReport:
    """Represents a compliance report."""
    report_id: str
    title: str
    framework: ComplianceFramework
    generated_at: datetime
    period_start: datetime
    period_end: datetime
    overall_score: float
    control_summary: Dict[str, int]
    findings: List[Dict[str, Any]]
    recommendations: List[str]
    evidence_references: List[str]
    executive_summary: str = ""
    detailed_results: List[Dict[str, Any]] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ComplianceGap:
    """Represents a compliance gap."""
    gap_id: str
    framework: ComplianceFramework
    control_id: str
    title: str
    description: str
    current_state: str
    required_state: str
    gap_severity: ViolationSeverity
    remediation_effort: str  # low, medium, high
    estimated_cost: str
    remediation_steps: List[str]
    target_date: Optional[datetime] = None
    assigned_to: str = ""
    status: str = "open"
    metadata: Dict[str, Any] = field(default_factory=dict)


class PolicyChecker:
    """
    Checks events and configurations against security policies.
    """
    
    def __init__(self):
        self.policies: Dict[str, SecurityPolicy] = {}
        self.check_functions: Dict[str, Callable] = {}
        self._register_default_checks()
    
    def _register_default_checks(self):
        """Register default policy check functions."""
        self.check_functions = {
            "password_complexity": self._check_password_complexity,
            "encryption_required": self._check_encryption,
            "mfa_required": self._check_mfa,
            "access_logging": self._check_access_logging,
            "data_classification": self._check_data_classification,
            "network_segmentation": self._check_network_segmentation,
            "privileged_access": self._check_privileged_access,
            "session_timeout": self._check_session_timeout,
            "audit_logging": self._check_audit_logging,
            "vulnerability_scan": self._check_vulnerability_scan,
        }
    
    def add_policy(self, policy: SecurityPolicy):
        """Add a security policy."""
        self.policies[policy.policy_id] = policy
    
    def remove_policy(self, policy_id: str) -> bool:
        """Remove a security policy."""
        if policy_id in self.policies:
            del self.policies[policy_id]
            return True
        return False
    
    async def check_event(
        self,
        event: Dict[str, Any],
        policy_ids: Optional[List[str]] = None
    ) -> List[PolicyViolation]:
        """Check an event against policies."""
        violations = []
        policies_to_check = (
            [self.policies[pid] for pid in policy_ids if pid in self.policies]
            if policy_ids
            else list(self.policies.values())
        )
        
        for policy in policies_to_check:
            if not policy.enabled:
                continue
            
            for check_pattern in policy.check_patterns:
                check_type = check_pattern.get("type")
                check_func = self.check_functions.get(check_type)
                
                if check_func:
                    result = await check_func(event, check_pattern, policy)
                    if result:
                        violations.append(result)
                else:
                    # Pattern-based check
                    result = await self._pattern_check(event, check_pattern, policy)
                    if result:
                        violations.append(result)
        
        return violations
    
    async def _pattern_check(
        self,
        event: Dict[str, Any],
        pattern: Dict[str, Any],
        policy: SecurityPolicy
    ) -> Optional[PolicyViolation]:
        """Perform pattern-based policy check."""
        field_name = pattern.get("field")
        operator = pattern.get("operator", "equals")
        expected_value = pattern.get("value")
        negate = pattern.get("negate", False)
        
        actual_value = self._get_nested_value(event, field_name)
        if actual_value is None:
            return None
        
        match = False
        if operator == "equals":
            match = actual_value == expected_value
        elif operator == "contains":
            match = expected_value in str(actual_value)
        elif operator == "regex":
            match = bool(re.search(expected_value, str(actual_value)))
        elif operator == "greater_than":
            match = actual_value > expected_value
        elif operator == "less_than":
            match = actual_value < expected_value
        elif operator == "in":
            match = actual_value in expected_value
        elif operator == "not_in":
            match = actual_value not in expected_value
        
        if negate:
            match = not match
        
        if match:
            return PolicyViolation(
                violation_id=str(uuid4()),
                policy_id=policy.policy_id,
                policy_name=policy.name,
                timestamp=datetime.utcnow(),
                severity=ViolationSeverity(pattern.get("severity", "medium")),
                description=pattern.get("description", f"Policy violation detected: {policy.name}"),
                affected_resource=str(event.get("resource_id", event.get("host", "unknown"))),
                resource_type=event.get("resource_type", "unknown"),
                evidence={"event": event, "pattern": pattern},
                remediation_steps=pattern.get("remediation", []),
            )
        
        return None
    
    def _get_nested_value(self, data: Dict, path: str) -> Any:
        """Get nested value from dict using dot notation."""
        keys = path.split(".")
        value = data
        for key in keys:
            if isinstance(value, dict):
                value = value.get(key)
            else:
                return None
        return value
    
    async def _check_password_complexity(
        self,
        event: Dict[str, Any],
        pattern: Dict[str, Any],
        policy: SecurityPolicy
    ) -> Optional[PolicyViolation]:
        """Check password complexity requirements."""
        password = event.get("password") or event.get("new_password")
        if not password:
            return None
        
        min_length = pattern.get("min_length", 12)
        require_uppercase = pattern.get("require_uppercase", True)
        require_lowercase = pattern.get("require_lowercase", True)
        require_numbers = pattern.get("require_numbers", True)
        require_special = pattern.get("require_special", True)
        
        violations = []
        if len(password) < min_length:
            violations.append(f"Password length ({len(password)}) below minimum ({min_length})")
        if require_uppercase and not re.search(r"[A-Z]", password):
            violations.append("Missing uppercase character")
        if require_lowercase and not re.search(r"[a-z]", password):
            violations.append("Missing lowercase character")
        if require_numbers and not re.search(r"\d", password):
            violations.append("Missing numeric character")
        if require_special and not re.search(r"[!@#$%^&*(),.?\":{}|<>]", password):
            violations.append("Missing special character")
        
        if violations:
            return PolicyViolation(
                violation_id=str(uuid4()),
                policy_id=policy.policy_id,
                policy_name=policy.name,
                timestamp=datetime.utcnow(),
                severity=ViolationSeverity.HIGH,
                description=f"Password complexity violation: {'; '.join(violations)}",
                affected_resource=event.get("username", "unknown"),
                resource_type="user_account",
                evidence={"violations": violations, "event_type": event.get("event_type")},
                remediation_steps=["Enforce password complexity requirements", "Reset password"],
            )
        
        return None
    
    async def _check_encryption(
        self,
        event: Dict[str, Any],
        pattern: Dict[str, Any],
        policy: SecurityPolicy
    ) -> Optional[PolicyViolation]:
        """Check encryption requirements."""
        resource_type = event.get("resource_type", "")
        encryption_enabled = event.get("encryption_enabled", event.get("encrypted", False))
        
        required_resources = pattern.get("required_resources", [
            "database", "storage", "backup", "file", "volume", "disk"
        ])
        
        if any(rt in resource_type.lower() for rt in required_resources):
            if not encryption_enabled:
                return PolicyViolation(
                    violation_id=str(uuid4()),
                    policy_id=policy.policy_id,
                    policy_name=policy.name,
                    timestamp=datetime.utcnow(),
                    severity=ViolationSeverity.CRITICAL,
                    description=f"Encryption not enabled for {resource_type}",
                    affected_resource=event.get("resource_id", "unknown"),
                    resource_type=resource_type,
                    evidence={"event": event},
                    remediation_steps=[
                        "Enable encryption at rest",
                        "Rotate encryption keys if needed",
                        "Verify encryption algorithm meets standards",
                    ],
                )
        
        return None
    
    async def _check_mfa(
        self,
        event: Dict[str, Any],
        pattern: Dict[str, Any],
        policy: SecurityPolicy
    ) -> Optional[PolicyViolation]:
        """Check MFA requirements."""
        event_type = event.get("event_type", "")
        mfa_used = event.get("mfa_used", event.get("second_factor", False))
        user_type = event.get("user_type", "")
        
        require_mfa_events = pattern.get("required_events", [
            "login", "authentication", "access", "admin_action"
        ])
        require_mfa_users = pattern.get("required_users", [
            "admin", "privileged", "service_account"
        ])
        
        mfa_required = (
            any(et in event_type.lower() for et in require_mfa_events) or
            any(ut in user_type.lower() for ut in require_mfa_users)
        )
        
        if mfa_required and not mfa_used:
            return PolicyViolation(
                violation_id=str(uuid4()),
                policy_id=policy.policy_id,
                policy_name=policy.name,
                timestamp=datetime.utcnow(),
                severity=ViolationSeverity.HIGH,
                description="MFA not used for sensitive operation",
                affected_resource=event.get("username", "unknown"),
                resource_type="authentication",
                evidence={"event": event, "user_type": user_type},
                remediation_steps=[
                    "Enable MFA for user account",
                    "Enforce MFA policy",
                    "Review authentication logs",
                ],
            )
        
        return None
    
    async def _check_access_logging(
        self,
        event: Dict[str, Any],
        pattern: Dict[str, Any],
        policy: SecurityPolicy
    ) -> Optional[PolicyViolation]:
        """Check access logging requirements."""
        logging_enabled = event.get("access_logging_enabled", True)
        resource_type = event.get("resource_type", "")
        
        required_resources = pattern.get("required_resources", [
            "database", "storage", "api", "application", "network"
        ])
        
        if any(rt in resource_type.lower() for rt in required_resources):
            if not logging_enabled:
                return PolicyViolation(
                    violation_id=str(uuid4()),
                    policy_id=policy.policy_id,
                    policy_name=policy.name,
                    timestamp=datetime.utcnow(),
                    severity=ViolationSeverity.MEDIUM,
                    description=f"Access logging not enabled for {resource_type}",
                    affected_resource=event.get("resource_id", "unknown"),
                    resource_type=resource_type,
                    evidence={"event": event},
                    remediation_steps=[
                        "Enable access logging",
                        "Configure log retention",
                        "Set up log forwarding to SIEM",
                    ],
                )
        
        return None
    
    async def _check_data_classification(
        self,
        event: Dict[str, Any],
        pattern: Dict[str, Any],
        policy: SecurityPolicy
    ) -> Optional[PolicyViolation]:
        """Check data classification requirements."""
        data_classification = event.get("data_classification", "")
        required_classifications = pattern.get("required_classifications", [
            "public", "internal", "confidential", "restricted"
        ])
        
        has_data = event.get("contains_data", True)
        
        if has_data and not data_classification:
            return PolicyViolation(
                violation_id=str(uuid4()),
                policy_id=policy.policy_id,
                policy_name=policy.name,
                timestamp=datetime.utcnow(),
                severity=ViolationSeverity.MEDIUM,
                description="Data not classified according to policy",
                affected_resource=event.get("resource_id", "unknown"),
                resource_type=event.get("resource_type", "data"),
                evidence={"event": event},
                remediation_steps=[
                    "Classify data according to sensitivity",
                    "Apply appropriate labels",
                    "Implement classification controls",
                ],
            )
        
        return None
    
    async def _check_network_segmentation(
        self,
        event: Dict[str, Any],
        pattern: Dict[str, Any],
        policy: SecurityPolicy
    ) -> Optional[PolicyViolation]:
        """Check network segmentation requirements."""
        source_zone = event.get("source_zone", "")
        dest_zone = event.get("dest_zone", "")
        
        prohibited_flows = pattern.get("prohibited_flows", [
            {"from": "external", "to": "database"},
            {"from": "dmz", "to": "internal"},
            {"from": "guest", "to": "production"},
        ])
        
        for flow in prohibited_flows:
            if flow["from"].lower() in source_zone.lower() and flow["to"].lower() in dest_zone.lower():
                return PolicyViolation(
                    violation_id=str(uuid4()),
                    policy_id=policy.policy_id,
                    policy_name=policy.name,
                    timestamp=datetime.utcnow(),
                    severity=ViolationSeverity.HIGH,
                    description=f"Prohibited network flow: {source_zone} -> {dest_zone}",
                    affected_resource=event.get("source_ip", "unknown"),
                    resource_type="network_flow",
                    evidence={"event": event, "flow": flow},
                    remediation_steps=[
                        "Block prohibited network flow",
                        "Review firewall rules",
                        "Implement network segmentation",
                    ],
                )
        
        return None
    
    async def _check_privileged_access(
        self,
        event: Dict[str, Any],
        pattern: Dict[str, Any],
        policy: SecurityPolicy
    ) -> Optional[PolicyViolation]:
        """Check privileged access requirements."""
        is_privileged = event.get("privileged_access", False)
        has_approval = event.get("approval_id") is not None
        time_limited = event.get("access_expiry") is not None
        
        require_approval = pattern.get("require_approval", True)
        require_time_limit = pattern.get("require_time_limit", True)
        
        if is_privileged:
            violations = []
            if require_approval and not has_approval:
                violations.append("Missing approval for privileged access")
            if require_time_limit and not time_limited:
                violations.append("Privileged access without time limit")
            
            if violations:
                return PolicyViolation(
                    violation_id=str(uuid4()),
                    policy_id=policy.policy_id,
                    policy_name=policy.name,
                    timestamp=datetime.utcnow(),
                    severity=ViolationSeverity.HIGH,
                    description=f"Privileged access violation: {'; '.join(violations)}",
                    affected_resource=event.get("username", "unknown"),
                    resource_type="privileged_access",
                    evidence={"event": event, "violations": violations},
                    remediation_steps=[
                        "Implement privileged access management",
                        "Require approval workflow",
                        "Set time-based access expiry",
                    ],
                )
        
        return None
    
    async def _check_session_timeout(
        self,
        event: Dict[str, Any],
        pattern: Dict[str, Any],
        policy: SecurityPolicy
    ) -> Optional[PolicyViolation]:
        """Check session timeout requirements."""
        session_timeout = event.get("session_timeout_minutes", 0)
        max_timeout = pattern.get("max_timeout_minutes", 30)
        idle_timeout = event.get("idle_timeout_minutes", 0)
        max_idle = pattern.get("max_idle_minutes", 15)
        
        violations = []
        if session_timeout > max_timeout:
            violations.append(f"Session timeout ({session_timeout}m) exceeds maximum ({max_timeout}m)")
        if idle_timeout > max_idle:
            violations.append(f"Idle timeout ({idle_timeout}m) exceeds maximum ({max_idle}m)")
        
        if violations:
            return PolicyViolation(
                violation_id=str(uuid4()),
                policy_id=policy.policy_id,
                policy_name=policy.name,
                timestamp=datetime.utcnow(),
                severity=ViolationSeverity.MEDIUM,
                description=f"Session timeout violation: {'; '.join(violations)}",
                affected_resource=event.get("application", "unknown"),
                resource_type="session",
                evidence={"event": event, "violations": violations},
                remediation_steps=[
                    "Configure appropriate session timeout",
                    "Implement idle timeout",
                    "Force re-authentication for sensitive actions",
                ],
            )
        
        return None
    
    async def _check_audit_logging(
        self,
        event: Dict[str, Any],
        pattern: Dict[str, Any],
        policy: SecurityPolicy
    ) -> Optional[PolicyViolation]:
        """Check audit logging requirements."""
        audit_enabled = event.get("audit_logging_enabled", True)
        required_events = pattern.get("required_events", [
            "login", "logout", "access", "modification", "deletion", "admin"
        ])
        
        event_type = event.get("event_type", "").lower()
        
        if any(re in event_type for re in required_events):
            if not audit_enabled:
                return PolicyViolation(
                    violation_id=str(uuid4()),
                    policy_id=policy.policy_id,
                    policy_name=policy.name,
                    timestamp=datetime.utcnow(),
                    severity=ViolationSeverity.HIGH,
                    description="Audit logging not enabled for auditable event",
                    affected_resource=event.get("resource_id", "unknown"),
                    resource_type=event.get("resource_type", "unknown"),
                    evidence={"event": event},
                    remediation_steps=[
                        "Enable comprehensive audit logging",
                        "Configure audit log retention",
                        "Implement log integrity protection",
                    ],
                )
        
        return None
    
    async def _check_vulnerability_scan(
        self,
        event: Dict[str, Any],
        pattern: Dict[str, Any],
        policy: SecurityPolicy
    ) -> Optional[PolicyViolation]:
        """Check vulnerability scanning requirements."""
        last_scan = event.get("last_vulnerability_scan")
        scan_frequency = pattern.get("scan_frequency_days", 30)
        
        if last_scan:
            if isinstance(last_scan, str):
                last_scan = datetime.fromisoformat(last_scan)
            
            days_since_scan = (datetime.utcnow() - last_scan).days
            
            if days_since_scan > scan_frequency:
                return PolicyViolation(
                    violation_id=str(uuid4()),
                    policy_id=policy.policy_id,
                    policy_name=policy.name,
                    timestamp=datetime.utcnow(),
                    severity=ViolationSeverity.MEDIUM,
                    description=f"Vulnerability scan overdue by {days_since_scan - scan_frequency} days",
                    affected_resource=event.get("resource_id", "unknown"),
                    resource_type=event.get("resource_type", "system"),
                    evidence={"event": event, "days_since_scan": days_since_scan},
                    remediation_steps=[
                        "Schedule immediate vulnerability scan",
                        "Review scan scheduling",
                        "Implement automated scanning",
                    ],
                )
        
        return None


class ControlAssessor:
    """
    Assesses compliance controls and tracks their effectiveness.
    """
    
    def __init__(self):
        self.controls: Dict[str, ComplianceControl] = {}
        self.assessment_history: List[Dict[str, Any]] = []
        self._load_default_controls()
    
    def _load_default_controls(self):
        """Load default compliance controls."""
        # PCI-DSS Controls
        pci_controls = [
            ComplianceControl(
                control_id="PCI-1.1",
                framework=ComplianceFramework.PCI_DSS,
                title="Install and maintain a firewall configuration",
                description="Install and maintain a firewall configuration to protect cardholder data",
                category="Network Security",
                requirements=[
                    "Establish firewall and router configuration standards",
                    "Review firewall rules semi-annually",
                    "Document all connections to cardholder data",
                ],
                testing_procedures=[
                    "Review firewall configuration",
                    "Verify rule documentation",
                    "Test network segmentation",
                ],
                evidence_requirements=[
                    "Firewall rule documentation",
                    "Network diagrams",
                    "Change management records",
                ],
                automated_checks=["network_segmentation", "firewall_review"],
            ),
            ComplianceControl(
                control_id="PCI-3.4",
                framework=ComplianceFramework.PCI_DSS,
                title="Render PAN unreadable anywhere it is stored",
                description="Render PAN unreadable anywhere it is stored using cryptography",
                category="Data Protection",
                requirements=[
                    "Use strong cryptography to render PAN unreadable",
                    "Document cryptographic architecture",
                    "Manage cryptographic keys securely",
                ],
                testing_procedures=[
                    "Verify encryption at rest",
                    "Review key management procedures",
                    "Test data retrieval processes",
                ],
                evidence_requirements=[
                    "Encryption configuration",
                    "Key management documentation",
                    "Cryptographic inventory",
                ],
                automated_checks=["encryption_required", "key_management"],
            ),
            ComplianceControl(
                control_id="PCI-8.3",
                framework=ComplianceFramework.PCI_DSS,
                title="Multi-factor authentication",
                description="Implement multi-factor authentication for access to CDE",
                category="Access Control",
                requirements=[
                    "Implement MFA for all non-console administrative access",
                    "Implement MFA for all remote network access",
                ],
                testing_procedures=[
                    "Verify MFA configuration",
                    "Test authentication flow",
                    "Review access logs",
                ],
                evidence_requirements=[
                    "MFA configuration",
                    "Authentication logs",
                    "User access list",
                ],
                automated_checks=["mfa_required"],
            ),
        ]
        
        # HIPAA Controls
        hipaa_controls = [
            ComplianceControl(
                control_id="HIPAA-164.312(a)(1)",
                framework=ComplianceFramework.HIPAA,
                title="Access Control",
                description="Implement technical policies to limit access to ePHI",
                category="Access Control",
                requirements=[
                    "Assign unique user identification",
                    "Establish procedures for emergency access",
                    "Implement automatic logoff",
                    "Implement encryption and decryption",
                ],
                testing_procedures=[
                    "Review access control policies",
                    "Test emergency access procedures",
                    "Verify automatic logoff settings",
                ],
                evidence_requirements=[
                    "Access control policy",
                    "User ID assignment records",
                    "Emergency access procedures",
                ],
                automated_checks=["access_control", "session_timeout"],
            ),
            ComplianceControl(
                control_id="HIPAA-164.312(b)",
                framework=ComplianceFramework.HIPAA,
                title="Audit Controls",
                description="Implement hardware, software, and/or procedural mechanisms to record and examine access to ePHI",
                category="Audit",
                requirements=[
                    "Implement audit logging",
                    "Review audit logs regularly",
                    "Protect audit log integrity",
                ],
                testing_procedures=[
                    "Verify audit logging configuration",
                    "Review audit log retention",
                    "Test log integrity controls",
                ],
                evidence_requirements=[
                    "Audit log samples",
                    "Log review procedures",
                    "Log retention policy",
                ],
                automated_checks=["audit_logging", "access_logging"],
            ),
        ]
        
        # SOX Controls
        sox_controls = [
            ComplianceControl(
                control_id="SOX-302",
                framework=ComplianceFramework.SOX,
                title="Corporate Responsibility for Financial Reports",
                description="CEO and CFO certification of financial reports accuracy",
                category="Financial Controls",
                requirements=[
                    "Establish disclosure controls",
                    "Evaluate control effectiveness",
                    "Report control deficiencies",
                ],
                testing_procedures=[
                    "Review disclosure controls",
                    "Test control effectiveness",
                    "Verify deficiency reporting",
                ],
                evidence_requirements=[
                    "Control documentation",
                    "Effectiveness testing results",
                    "Deficiency reports",
                ],
                automated_checks=["change_management", "access_control"],
            ),
            ComplianceControl(
                control_id="SOX-404",
                framework=ComplianceFramework.SOX,
                title="Management Assessment of Internal Controls",
                description="Annual assessment of internal control over financial reporting",
                category="Internal Controls",
                requirements=[
                    "Document internal controls",
                    "Test control effectiveness",
                    "Report material weaknesses",
                ],
                testing_procedures=[
                    "Review control documentation",
                    "Perform control testing",
                    "Evaluate testing results",
                ],
                evidence_requirements=[
                    "Control matrix",
                    "Testing documentation",
                    "Assessment report",
                ],
                automated_checks=["audit_logging", "change_management"],
            ),
        ]
        
        # NIST CSF Controls
        nist_controls = [
            ComplianceControl(
                control_id="NIST-ID.AM-1",
                framework=ComplianceFramework.NIST_CSF,
                title="Physical devices and systems inventory",
                description="Physical devices and systems within the organization are inventoried",
                category="Asset Management",
                requirements=[
                    "Maintain hardware asset inventory",
                    "Track asset lifecycle",
                    "Update inventory regularly",
                ],
                testing_procedures=[
                    "Review asset inventory",
                    "Verify inventory accuracy",
                    "Test inventory update process",
                ],
                evidence_requirements=[
                    "Asset inventory",
                    "Inventory procedures",
                    "Update records",
                ],
                automated_checks=["asset_inventory"],
            ),
            ComplianceControl(
                control_id="NIST-PR.AC-1",
                framework=ComplianceFramework.NIST_CSF,
                title="Identities and credentials management",
                description="Identities and credentials are issued, managed, verified, revoked, and audited",
                category="Access Control",
                requirements=[
                    "Implement identity management",
                    "Manage credentials securely",
                    "Audit identity lifecycle",
                ],
                testing_procedures=[
                    "Review identity management process",
                    "Test credential management",
                    "Verify audit trails",
                ],
                evidence_requirements=[
                    "Identity management policy",
                    "Credential procedures",
                    "Audit logs",
                ],
                automated_checks=["access_control", "privileged_access"],
            ),
        ]
        
        # Add all controls
        for control in pci_controls + hipaa_controls + sox_controls + nist_controls:
            self.controls[control.control_id] = control
    
    def add_control(self, control: ComplianceControl):
        """Add a compliance control."""
        self.controls[control.control_id] = control
    
    def get_control(self, control_id: str) -> Optional[ComplianceControl]:
        """Get a control by ID."""
        return self.controls.get(control_id)
    
    def get_controls_by_framework(self, framework: ComplianceFramework) -> List[ComplianceControl]:
        """Get all controls for a framework."""
        return [c for c in self.controls.values() if c.framework == framework]
    
    async def assess_control(
        self,
        control_id: str,
        evidence: Dict[str, Any],
        assessor: str
    ) -> Dict[str, Any]:
        """Assess a compliance control."""
        control = self.controls.get(control_id)
        if not control:
            return {"error": f"Control {control_id} not found"}
        
        # Calculate effectiveness score based on evidence
        effectiveness_score = self._calculate_effectiveness(control, evidence)
        
        # Determine status
        if effectiveness_score >= 0.9:
            status = ControlStatus.IMPLEMENTED
        elif effectiveness_score >= 0.7:
            status = ControlStatus.PARTIALLY_IMPLEMENTED
        elif effectiveness_score > 0:
            status = ControlStatus.COMPENSATING
        else:
            status = ControlStatus.NOT_IMPLEMENTED
        
        # Update control
        control.status = status
        control.effectiveness_score = effectiveness_score
        control.last_assessed = datetime.utcnow()
        control.next_assessment = datetime.utcnow() + timedelta(days=90)
        
        # Record assessment
        assessment = {
            "assessment_id": str(uuid4()),
            "control_id": control_id,
            "timestamp": datetime.utcnow().isoformat(),
            "assessor": assessor,
            "effectiveness_score": effectiveness_score,
            "status": status.value,
            "evidence_summary": list(evidence.keys()),
            "findings": self._generate_findings(control, evidence, effectiveness_score),
        }
        self.assessment_history.append(assessment)
        
        return assessment
    
    def _calculate_effectiveness(
        self,
        control: ComplianceControl,
        evidence: Dict[str, Any]
    ) -> float:
        """Calculate control effectiveness score."""
        total_requirements = len(control.requirements)
        if total_requirements == 0:
            return 0.0
        
        met_requirements = 0
        for req in control.requirements:
            # Simple check - in production, this would be more sophisticated
            req_key = req.lower().replace(" ", "_")[:20]
            if evidence.get(req_key) or evidence.get("all_requirements_met"):
                met_requirements += 1
            elif any(req_key in str(v).lower() for v in evidence.values()):
                met_requirements += 0.5
        
        # Factor in evidence quality
        evidence_quality = min(1.0, len(evidence) / max(len(control.evidence_requirements), 1))
        
        base_score = met_requirements / total_requirements
        return (base_score * 0.7) + (evidence_quality * 0.3)
    
    def _generate_findings(
        self,
        control: ComplianceControl,
        evidence: Dict[str, Any],
        score: float
    ) -> List[Dict[str, Any]]:
        """Generate findings from assessment."""
        findings = []
        
        if score < 1.0:
            for req in control.requirements:
                req_key = req.lower().replace(" ", "_")[:20]
                if not evidence.get(req_key) and not evidence.get("all_requirements_met"):
                    findings.append({
                        "type": "gap",
                        "requirement": req,
                        "recommendation": f"Address gap in: {req}",
                    })
        
        if not evidence:
            findings.append({
                "type": "evidence_gap",
                "requirement": "Evidence collection",
                "recommendation": "Collect and document required evidence",
            })
        
        return findings
    
    async def get_compliance_posture(
        self,
        framework: Optional[ComplianceFramework] = None
    ) -> Dict[str, Any]:
        """Get overall compliance posture."""
        controls = (
            self.get_controls_by_framework(framework)
            if framework
            else list(self.controls.values())
        )
        
        if not controls:
            return {"error": "No controls found"}
        
        status_counts = defaultdict(int)
        total_score = 0.0
        assessed_count = 0
        
        for control in controls:
            status_counts[control.status.value] += 1
            if control.last_assessed:
                total_score += control.effectiveness_score
                assessed_count += 1
        
        avg_score = total_score / assessed_count if assessed_count > 0 else 0.0
        
        return {
            "framework": framework.value if framework else "all",
            "total_controls": len(controls),
            "assessed_controls": assessed_count,
            "average_effectiveness": avg_score,
            "status_distribution": dict(status_counts),
            "compliance_percentage": (
                (status_counts["implemented"] + status_counts["partially_implemented"] * 0.5) /
                len(controls) * 100
            ) if controls else 0,
        }


class AuditTrailManager:
    """
    Manages audit trails for compliance tracking.
    """
    
    def __init__(self, max_events: int = 100000):
        self.events: List[AuditEvent] = []
        self.max_events = max_events
        self.integrity_chain: List[str] = []
    
    def _compute_hash(self, data: str, previous_hash: str = "") -> str:
        """Compute integrity hash."""
        content = f"{previous_hash}{data}"
        return hashlib.sha256(content.encode()).hexdigest()
    
    async def log_event(
        self,
        event_type: AuditEventType,
        actor: str,
        action: str,
        resource: str,
        resource_type: str,
        outcome: str,
        details: Dict[str, Any],
        source_ip: str = "",
        session_id: str = "",
        correlation_id: str = ""
    ) -> AuditEvent:
        """Log an audit event."""
        # Get previous hash for chain
        previous_hash = self.integrity_chain[-1] if self.integrity_chain else ""
        
        # Create event
        event = AuditEvent(
            event_id=str(uuid4()),
            event_type=event_type,
            timestamp=datetime.utcnow(),
            actor=actor,
            action=action,
            resource=resource,
            resource_type=resource_type,
            outcome=outcome,
            details=details,
            source_ip=source_ip,
            session_id=session_id,
            correlation_id=correlation_id,
        )
        
        # Compute integrity hash
        event_data = json.dumps({
            "event_id": event.event_id,
            "timestamp": event.timestamp.isoformat(),
            "actor": event.actor,
            "action": event.action,
            "resource": event.resource,
            "outcome": event.outcome,
        }, sort_keys=True)
        
        event.integrity_hash = self._compute_hash(event_data, previous_hash)
        self.integrity_chain.append(event.integrity_hash)
        
        # Store event
        self.events.append(event)
        
        # Maintain max size
        if len(self.events) > self.max_events:
            self.events = self.events[-self.max_events:]
        
        return event
    
    async def query_events(
        self,
        event_type: Optional[AuditEventType] = None,
        actor: Optional[str] = None,
        resource: Optional[str] = None,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
        limit: int = 100
    ) -> List[AuditEvent]:
        """Query audit events."""
        results = []
        
        for event in reversed(self.events):
            if len(results) >= limit:
                break
            
            if event_type and event.event_type != event_type:
                continue
            if actor and event.actor != actor:
                continue
            if resource and event.resource != resource:
                continue
            if start_time and event.timestamp < start_time:
                continue
            if end_time and event.timestamp > end_time:
                continue
            
            results.append(event)
        
        return results
    
    async def verify_integrity(self, start_index: int = 0) -> Dict[str, Any]:
        """Verify audit trail integrity."""
        if not self.events:
            return {"valid": True, "message": "No events to verify"}
        
        previous_hash = self.integrity_chain[start_index - 1] if start_index > 0 else ""
        
        for i, event in enumerate(self.events[start_index:], start=start_index):
            event_data = json.dumps({
                "event_id": event.event_id,
                "timestamp": event.timestamp.isoformat(),
                "actor": event.actor,
                "action": event.action,
                "resource": event.resource,
                "outcome": event.outcome,
            }, sort_keys=True)
            
            expected_hash = self._compute_hash(event_data, previous_hash)
            
            if expected_hash != event.integrity_hash:
                return {
                    "valid": False,
                    "message": f"Integrity violation at event {i}",
                    "event_id": event.event_id,
                    "expected_hash": expected_hash,
                    "actual_hash": event.integrity_hash,
                }
            
            previous_hash = event.integrity_hash
        
        return {
            "valid": True,
            "message": "Audit trail integrity verified",
            "events_verified": len(self.events) - start_index,
        }
    
    async def export_audit_trail(
        self,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None
    ) -> List[Dict[str, Any]]:
        """Export audit trail for reporting."""
        events = await self.query_events(
            start_time=start_time,
            end_time=end_time,
            limit=len(self.events)
        )
        
        return [
            {
                "event_id": e.event_id,
                "event_type": e.event_type.value,
                "timestamp": e.timestamp.isoformat(),
                "actor": e.actor,
                "action": e.action,
                "resource": e.resource,
                "resource_type": e.resource_type,
                "outcome": e.outcome,
                "details": e.details,
                "source_ip": e.source_ip,
                "integrity_hash": e.integrity_hash,
            }
            for e in events
        ]


class ComplianceReporter:
    """
    Generates compliance reports and gap analyses.
    """
    
    def __init__(
        self,
        control_assessor: ControlAssessor,
        audit_manager: AuditTrailManager
    ):
        self.control_assessor = control_assessor
        self.audit_manager = audit_manager
    
    async def generate_compliance_report(
        self,
        framework: ComplianceFramework,
        period_start: datetime,
        period_end: datetime
    ) -> ComplianceReport:
        """Generate a compliance report."""
        controls = self.control_assessor.get_controls_by_framework(framework)
        
        # Calculate control summary
        control_summary = defaultdict(int)
        detailed_results = []
        findings = []
        
        for control in controls:
            control_summary[control.status.value] += 1
            
            result = {
                "control_id": control.control_id,
                "title": control.title,
                "status": control.status.value,
                "effectiveness_score": control.effectiveness_score,
                "last_assessed": control.last_assessed.isoformat() if control.last_assessed else None,
            }
            detailed_results.append(result)
            
            if control.status not in [ControlStatus.IMPLEMENTED, ControlStatus.NOT_APPLICABLE]:
                findings.append({
                    "control_id": control.control_id,
                    "title": control.title,
                    "status": control.status.value,
                    "severity": "high" if control.status == ControlStatus.NOT_IMPLEMENTED else "medium",
                    "recommendation": f"Address control gaps for {control.title}",
                })
        
        # Calculate overall score
        total_controls = len(controls)
        implemented = control_summary.get("implemented", 0)
        partial = control_summary.get("partially_implemented", 0)
        overall_score = ((implemented + partial * 0.5) / total_controls * 100) if total_controls > 0 else 0
        
        # Generate recommendations
        recommendations = []
        if control_summary.get("not_implemented", 0) > 0:
            recommendations.append("Prioritize implementation of missing controls")
        if control_summary.get("partially_implemented", 0) > 0:
            recommendations.append("Complete partial control implementations")
        if overall_score < 80:
            recommendations.append("Develop remediation plan to achieve compliance target")
        
        # Generate executive summary
        exec_summary = (
            f"Compliance assessment for {framework.value} covering the period "
            f"{period_start.strftime('%Y-%m-%d')} to {period_end.strftime('%Y-%m-%d')}. "
            f"Overall compliance score: {overall_score:.1f}%. "
            f"Total controls assessed: {total_controls}. "
            f"Implemented: {implemented}, Partially implemented: {partial}, "
            f"Not implemented: {control_summary.get('not_implemented', 0)}."
        )
        
        return ComplianceReport(
            report_id=str(uuid4()),
            title=f"{framework.value.upper()} Compliance Report",
            framework=framework,
            generated_at=datetime.utcnow(),
            period_start=period_start,
            period_end=period_end,
            overall_score=overall_score,
            control_summary=dict(control_summary),
            findings=findings,
            recommendations=recommendations,
            evidence_references=[],
            executive_summary=exec_summary,
            detailed_results=detailed_results,
        )
    
    async def generate_gap_analysis(
        self,
        framework: ComplianceFramework
    ) -> List[ComplianceGap]:
        """Generate compliance gap analysis."""
        controls = self.control_assessor.get_controls_by_framework(framework)
        gaps = []
        
        for control in controls:
            if control.status in [ControlStatus.NOT_IMPLEMENTED, ControlStatus.PARTIALLY_IMPLEMENTED]:
                # Determine severity
                if control.status == ControlStatus.NOT_IMPLEMENTED:
                    severity = ViolationSeverity.HIGH
                    effort = "high"
                else:
                    severity = ViolationSeverity.MEDIUM
                    effort = "medium"
                
                gap = ComplianceGap(
                    gap_id=str(uuid4()),
                    framework=framework,
                    control_id=control.control_id,
                    title=f"Gap in {control.title}",
                    description=f"Control {control.control_id} is {control.status.value}",
                    current_state=control.status.value,
                    required_state="implemented",
                    gap_severity=severity,
                    remediation_effort=effort,
                    estimated_cost="To be determined",
                    remediation_steps=control.requirements,
                    target_date=datetime.utcnow() + timedelta(days=90),
                )
                gaps.append(gap)
        
        return gaps
    
    async def generate_executive_dashboard(self) -> Dict[str, Any]:
        """Generate executive compliance dashboard."""
        frameworks = [
            ComplianceFramework.PCI_DSS,
            ComplianceFramework.HIPAA,
            ComplianceFramework.SOX,
            ComplianceFramework.NIST_CSF,
        ]
        
        framework_scores = {}
        for framework in frameworks:
            posture = await self.control_assessor.get_compliance_posture(framework)
            if "error" not in posture:
                framework_scores[framework.value] = {
                    "score": posture["compliance_percentage"],
                    "total_controls": posture["total_controls"],
                    "assessed": posture["assessed_controls"],
                }
        
        # Overall posture
        overall = await self.control_assessor.get_compliance_posture()
        
        return {
            "generated_at": datetime.utcnow().isoformat(),
            "overall_compliance": overall.get("compliance_percentage", 0),
            "total_controls": overall.get("total_controls", 0),
            "framework_scores": framework_scores,
            "trend": "stable",  # Would calculate from historical data
            "top_risks": [],  # Would identify from violations
            "upcoming_assessments": [],  # Would pull from control schedules
        }


class ExceptionManager:
    """
    Manages compliance exceptions and risk acceptances.
    """
    
    def __init__(self):
        self.exceptions: Dict[str, ComplianceException] = {}
    
    async def create_exception(
        self,
        policy_id: str,
        control_ids: List[str],
        requestor: str,
        approver: str,
        reason: str,
        compensating_controls: List[str],
        duration_days: int,
        risk_acceptance: str,
        conditions: List[str]
    ) -> ComplianceException:
        """Create a compliance exception."""
        exception = ComplianceException(
            exception_id=str(uuid4()),
            policy_id=policy_id,
            control_ids=control_ids,
            requestor=requestor,
            approver=approver,
            reason=reason,
            compensating_controls=compensating_controls,
            start_date=datetime.utcnow(),
            end_date=datetime.utcnow() + timedelta(days=duration_days),
            risk_acceptance=risk_acceptance,
            conditions=conditions,
            status="active",
        )
        
        self.exceptions[exception.exception_id] = exception
        return exception
    
    async def get_exception(self, exception_id: str) -> Optional[ComplianceException]:
        """Get an exception by ID."""
        return self.exceptions.get(exception_id)
    
    async def check_exception(
        self,
        policy_id: str,
        control_id: Optional[str] = None
    ) -> Optional[ComplianceException]:
        """Check if an active exception exists."""
        now = datetime.utcnow()
        
        for exception in self.exceptions.values():
            if exception.status != "active":
                continue
            if exception.end_date < now:
                exception.status = "expired"
                continue
            if exception.policy_id != policy_id:
                continue
            if control_id and control_id not in exception.control_ids:
                continue
            
            return exception
        
        return None
    
    async def review_exception(
        self,
        exception_id: str,
        reviewer: str,
        decision: str,
        notes: str
    ) -> Dict[str, Any]:
        """Review an exception."""
        exception = self.exceptions.get(exception_id)
        if not exception:
            return {"error": "Exception not found"}
        
        exception.last_reviewed = datetime.utcnow()
        
        if decision == "revoke":
            exception.status = "revoked"
        elif decision == "extend":
            exception.end_date = exception.end_date + timedelta(days=30)
        
        return {
            "exception_id": exception_id,
            "reviewer": reviewer,
            "decision": decision,
            "notes": notes,
            "new_status": exception.status,
            "new_end_date": exception.end_date.isoformat(),
        }
    
    async def get_expiring_exceptions(self, days: int = 30) -> List[ComplianceException]:
        """Get exceptions expiring within specified days."""
        threshold = datetime.utcnow() + timedelta(days=days)
        
        return [
            e for e in self.exceptions.values()
            if e.status == "active" and e.end_date <= threshold
        ]


class ComplianceAgent(BaseAgent):
    """
    Compliance Agent for policy enforcement, regulatory checks, and audit trails.
    
    Responsibilities:
    - Monitor and enforce security policies
    - Track compliance with regulatory frameworks
    - Generate and maintain audit trails
    - Produce compliance reports and gap analyses
    - Manage compliance exceptions
    """
    
    def __init__(
        self,
        agent_id: Optional[str] = None,
        memory_manager: Optional[Any] = None,
        slm_engine: Optional[Any] = None
    ):
        super().__init__(
            agent_id=agent_id or f"compliance-{uuid4().hex[:8]}",
            agent_type=AgentType.COMPLIANCE,
            capabilities=[
                AgentCapability.COMPLIANCE,
                AgentCapability.ANALYSIS,
                AgentCapability.LEARNING,
            ],
            memory_manager=memory_manager,
            slm_engine=slm_engine,
        )
        
        # Initialize components
        self.policy_checker = PolicyChecker()
        self.control_assessor = ControlAssessor()
        self.audit_manager = AuditTrailManager()
        self.reporter = ComplianceReporter(self.control_assessor, self.audit_manager)
        self.exception_manager = ExceptionManager()
        
        # Statistics
        self.stats = {
            "events_checked": 0,
            "violations_detected": 0,
            "violations_by_severity": defaultdict(int),
            "violations_by_policy": defaultdict(int),
            "assessments_performed": 0,
            "reports_generated": 0,
            "exceptions_granted": 0,
            "audit_events_logged": 0,
        }
        
        # Load default policies
        self._load_default_policies()
    
    def _load_default_policies(self):
        """Load default security policies."""
        policies = [
            SecurityPolicy(
                policy_id="POL-001",
                name="Password Policy",
                policy_type=PolicyType.ACCESS_CONTROL,
                version="1.0",
                effective_date=datetime.utcnow() - timedelta(days=365),
                review_date=datetime.utcnow() + timedelta(days=180),
                owner="Security Team",
                description="Password complexity and management requirements",
                scope="All user accounts",
                requirements=[
                    {"type": "min_length", "value": 12},
                    {"type": "complexity", "value": "uppercase,lowercase,numbers,special"},
                    {"type": "max_age_days", "value": 90},
                    {"type": "history", "value": 12},
                ],
                enforcement_actions=["block", "notify", "log"],
                related_frameworks=[ComplianceFramework.PCI_DSS, ComplianceFramework.HIPAA],
                automated_enforcement=True,
                check_patterns=[
                    {
                        "type": "password_complexity",
                        "min_length": 12,
                        "require_uppercase": True,
                        "require_lowercase": True,
                        "require_numbers": True,
                        "require_special": True,
                    }
                ],
            ),
            SecurityPolicy(
                policy_id="POL-002",
                name="Data Encryption Policy",
                policy_type=PolicyType.ENCRYPTION,
                version="1.0",
                effective_date=datetime.utcnow() - timedelta(days=365),
                review_date=datetime.utcnow() + timedelta(days=180),
                owner="Security Team",
                description="Encryption requirements for data at rest and in transit",
                scope="All systems storing or transmitting sensitive data",
                requirements=[
                    {"type": "encryption_at_rest", "value": True},
                    {"type": "encryption_in_transit", "value": True},
                    {"type": "min_key_length", "value": 256},
                ],
                enforcement_actions=["block", "alert", "log"],
                related_frameworks=[ComplianceFramework.PCI_DSS, ComplianceFramework.HIPAA, ComplianceFramework.GDPR],
                automated_enforcement=True,
                check_patterns=[
                    {
                        "type": "encryption_required",
                        "required_resources": ["database", "storage", "backup"],
                    }
                ],
            ),
            SecurityPolicy(
                policy_id="POL-003",
                name="Multi-Factor Authentication Policy",
                policy_type=PolicyType.ACCESS_CONTROL,
                version="1.0",
                effective_date=datetime.utcnow() - timedelta(days=180),
                review_date=datetime.utcnow() + timedelta(days=180),
                owner="Security Team",
                description="MFA requirements for system access",
                scope="All administrative and remote access",
                requirements=[
                    {"type": "mfa_admin", "value": True},
                    {"type": "mfa_remote", "value": True},
                    {"type": "mfa_sensitive", "value": True},
                ],
                enforcement_actions=["block", "notify", "log"],
                related_frameworks=[ComplianceFramework.PCI_DSS, ComplianceFramework.NIST_CSF],
                automated_enforcement=True,
                check_patterns=[
                    {
                        "type": "mfa_required",
                        "required_events": ["login", "admin_action"],
                        "required_users": ["admin", "privileged"],
                    }
                ],
            ),
            SecurityPolicy(
                policy_id="POL-004",
                name="Audit Logging Policy",
                policy_type=PolicyType.LOGGING_MONITORING,
                version="1.0",
                effective_date=datetime.utcnow() - timedelta(days=365),
                review_date=datetime.utcnow() + timedelta(days=180),
                owner="Security Team",
                description="Audit logging requirements",
                scope="All systems and applications",
                requirements=[
                    {"type": "log_authentication", "value": True},
                    {"type": "log_authorization", "value": True},
                    {"type": "log_data_access", "value": True},
                    {"type": "log_admin_actions", "value": True},
                    {"type": "retention_days", "value": 365},
                ],
                enforcement_actions=["alert", "log"],
                related_frameworks=[ComplianceFramework.PCI_DSS, ComplianceFramework.HIPAA, ComplianceFramework.SOX],
                automated_enforcement=True,
                check_patterns=[
                    {
                        "type": "audit_logging",
                        "required_events": ["login", "logout", "access", "modification", "deletion"],
                    }
                ],
            ),
            SecurityPolicy(
                policy_id="POL-005",
                name="Privileged Access Management Policy",
                policy_type=PolicyType.ACCESS_CONTROL,
                version="1.0",
                effective_date=datetime.utcnow() - timedelta(days=180),
                review_date=datetime.utcnow() + timedelta(days=180),
                owner="Security Team",
                description="Requirements for privileged access management",
                scope="All privileged accounts and access",
                requirements=[
                    {"type": "approval_required", "value": True},
                    {"type": "time_limited", "value": True},
                    {"type": "session_recording", "value": True},
                ],
                enforcement_actions=["block", "alert", "log"],
                related_frameworks=[ComplianceFramework.PCI_DSS, ComplianceFramework.SOX],
                automated_enforcement=True,
                check_patterns=[
                    {
                        "type": "privileged_access",
                        "require_approval": True,
                        "require_time_limit": True,
                    }
                ],
            ),
        ]
        
        for policy in policies:
            self.policy_checker.add_policy(policy)
    
    async def process(self, input_data: Dict[str, Any]) -> AgentResponse:
        """Process compliance-related requests."""
        action = input_data.get("action", "check_compliance")
        
        try:
            if action == "check_event":
                result = await self._check_event(input_data)
            elif action == "assess_control":
                result = await self._assess_control(input_data)
            elif action == "generate_report":
                result = await self._generate_report(input_data)
            elif action == "gap_analysis":
                result = await self._gap_analysis(input_data)
            elif action == "create_exception":
                result = await self._create_exception(input_data)
            elif action == "query_audit":
                result = await self._query_audit(input_data)
            elif action == "get_posture":
                result = await self._get_posture(input_data)
            elif action == "dashboard":
                result = await self._get_dashboard()
            else:
                result = {"error": f"Unknown action: {action}"}
            
            return AgentResponse(
                agent_id=self.agent_id,
                agent_type=self.agent_type,
                status=AgentStatus.SUCCESS if "error" not in result else AgentStatus.FAILED,
                result=result,
                confidence=0.9,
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
    
    async def _check_event(self, input_data: Dict[str, Any]) -> Dict[str, Any]:
        """Check an event against policies."""
        event = input_data.get("event", {})
        policy_ids = input_data.get("policy_ids")
        
        self.stats["events_checked"] += 1
        
        # Check for violations
        violations = await self.policy_checker.check_event(event, policy_ids)
        
        # Check for exceptions
        for violation in violations:
            exception = await self.exception_manager.check_exception(
                violation.policy_id
            )
            if exception:
                violation.exception_id = exception.exception_id
        
        # Update stats
        for violation in violations:
            if not violation.exception_id:
                self.stats["violations_detected"] += 1
                self.stats["violations_by_severity"][violation.severity.value] += 1
                self.stats["violations_by_policy"][violation.policy_id] += 1
        
        # Log audit event
        await self.audit_manager.log_event(
            event_type=AuditEventType.POLICY_CHECK,
            actor="compliance_agent",
            action="policy_check",
            resource=event.get("resource_id", "unknown"),
            resource_type=event.get("resource_type", "unknown"),
            outcome="violations_found" if violations else "compliant",
            details={
                "violations_count": len(violations),
                "excepted_count": sum(1 for v in violations if v.exception_id),
            },
        )
        self.stats["audit_events_logged"] += 1
        
        return {
            "compliant": len([v for v in violations if not v.exception_id]) == 0,
            "violations": [
                {
                    "violation_id": v.violation_id,
                    "policy_id": v.policy_id,
                    "policy_name": v.policy_name,
                    "severity": v.severity.value,
                    "description": v.description,
                    "affected_resource": v.affected_resource,
                    "remediation_steps": v.remediation_steps,
                    "excepted": v.exception_id is not None,
                }
                for v in violations
            ],
            "event_timestamp": datetime.utcnow().isoformat(),
        }
    
    async def _assess_control(self, input_data: Dict[str, Any]) -> Dict[str, Any]:
        """Assess a compliance control."""
        control_id = input_data.get("control_id")
        evidence = input_data.get("evidence", {})
        assessor = input_data.get("assessor", "compliance_agent")
        
        result = await self.control_assessor.assess_control(control_id, evidence, assessor)
        
        if "error" not in result:
            self.stats["assessments_performed"] += 1
            
            # Log audit event
            await self.audit_manager.log_event(
                event_type=AuditEventType.CONTROL_ASSESSMENT,
                actor=assessor,
                action="control_assessment",
                resource=control_id,
                resource_type="compliance_control",
                outcome=result.get("status", "unknown"),
                details=result,
            )
            self.stats["audit_events_logged"] += 1
        
        return result
    
    async def _generate_report(self, input_data: Dict[str, Any]) -> Dict[str, Any]:
        """Generate a compliance report."""
        framework = ComplianceFramework(input_data.get("framework", "pci_dss"))
        period_start = datetime.fromisoformat(
            input_data.get("period_start", (datetime.utcnow() - timedelta(days=90)).isoformat())
        )
        period_end = datetime.fromisoformat(
            input_data.get("period_end", datetime.utcnow().isoformat())
        )
        
        report = await self.reporter.generate_compliance_report(
            framework, period_start, period_end
        )
        
        self.stats["reports_generated"] += 1
        
        # Log audit event
        await self.audit_manager.log_event(
            event_type=AuditEventType.REPORT_GENERATED,
            actor="compliance_agent",
            action="generate_report",
            resource=report.report_id,
            resource_type="compliance_report",
            outcome="success",
            details={"framework": framework.value, "score": report.overall_score},
        )
        self.stats["audit_events_logged"] += 1
        
        return {
            "report_id": report.report_id,
            "title": report.title,
            "framework": report.framework.value,
            "generated_at": report.generated_at.isoformat(),
            "period": {
                "start": report.period_start.isoformat(),
                "end": report.period_end.isoformat(),
            },
            "overall_score": report.overall_score,
            "control_summary": report.control_summary,
            "findings_count": len(report.findings),
            "findings": report.findings[:10],  # Top 10 findings
            "recommendations": report.recommendations,
            "executive_summary": report.executive_summary,
        }
    
    async def _gap_analysis(self, input_data: Dict[str, Any]) -> Dict[str, Any]:
        """Generate gap analysis."""
        framework = ComplianceFramework(input_data.get("framework", "pci_dss"))
        
        gaps = await self.reporter.generate_gap_analysis(framework)
        
        return {
            "framework": framework.value,
            "total_gaps": len(gaps),
            "gaps_by_severity": {
                severity.value: sum(1 for g in gaps if g.gap_severity == severity)
                for severity in ViolationSeverity
            },
            "gaps": [
                {
                    "gap_id": g.gap_id,
                    "control_id": g.control_id,
                    "title": g.title,
                    "severity": g.gap_severity.value,
                    "current_state": g.current_state,
                    "remediation_effort": g.remediation_effort,
                    "target_date": g.target_date.isoformat() if g.target_date else None,
                }
                for g in gaps
            ],
        }
    
    async def _create_exception(self, input_data: Dict[str, Any]) -> Dict[str, Any]:
        """Create a compliance exception."""
        exception = await self.exception_manager.create_exception(
            policy_id=input_data.get("policy_id"),
            control_ids=input_data.get("control_ids", []),
            requestor=input_data.get("requestor"),
            approver=input_data.get("approver"),
            reason=input_data.get("reason"),
            compensating_controls=input_data.get("compensating_controls", []),
            duration_days=input_data.get("duration_days", 90),
            risk_acceptance=input_data.get("risk_acceptance", ""),
            conditions=input_data.get("conditions", []),
        )
        
        self.stats["exceptions_granted"] += 1
        
        # Log audit event
        await self.audit_manager.log_event(
            event_type=AuditEventType.EXCEPTION_GRANTED,
            actor=input_data.get("approver", "unknown"),
            action="grant_exception",
            resource=exception.exception_id,
            resource_type="compliance_exception",
            outcome="granted",
            details={
                "policy_id": exception.policy_id,
                "duration_days": input_data.get("duration_days", 90),
            },
        )
        self.stats["audit_events_logged"] += 1
        
        return {
            "exception_id": exception.exception_id,
            "policy_id": exception.policy_id,
            "status": exception.status,
            "start_date": exception.start_date.isoformat(),
            "end_date": exception.end_date.isoformat(),
            "compensating_controls": exception.compensating_controls,
        }
    
    async def _query_audit(self, input_data: Dict[str, Any]) -> Dict[str, Any]:
        """Query audit trail."""
        event_type = input_data.get("event_type")
        if event_type:
            event_type = AuditEventType(event_type)
        
        start_time = input_data.get("start_time")
        if start_time:
            start_time = datetime.fromisoformat(start_time)
        
        end_time = input_data.get("end_time")
        if end_time:
            end_time = datetime.fromisoformat(end_time)
        
        events = await self.audit_manager.query_events(
            event_type=event_type,
            actor=input_data.get("actor"),
            resource=input_data.get("resource"),
            start_time=start_time,
            end_time=end_time,
            limit=input_data.get("limit", 100),
        )
        
        return {
            "total_events": len(events),
            "events": [
                {
                    "event_id": e.event_id,
                    "event_type": e.event_type.value,
                    "timestamp": e.timestamp.isoformat(),
                    "actor": e.actor,
                    "action": e.action,
                    "resource": e.resource,
                    "outcome": e.outcome,
                }
                for e in events
            ],
        }
    
    async def _get_posture(self, input_data: Dict[str, Any]) -> Dict[str, Any]:
        """Get compliance posture."""
        framework = input_data.get("framework")
        if framework:
            framework = ComplianceFramework(framework)
        
        return await self.control_assessor.get_compliance_posture(framework)
    
    async def _get_dashboard(self) -> Dict[str, Any]:
        """Get executive dashboard."""
        dashboard = await self.reporter.generate_executive_dashboard()
        dashboard["agent_stats"] = dict(self.stats)
        return dashboard
    
    async def analyze(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """Analyze compliance data."""
        # Get current posture
        posture = await self.control_assessor.get_compliance_posture()
        
        # Get recent violations
        recent_violations = {
            "total": self.stats["violations_detected"],
            "by_severity": dict(self.stats["violations_by_severity"]),
            "by_policy": dict(self.stats["violations_by_policy"]),
        }
        
        # Get expiring exceptions
        expiring = await self.exception_manager.get_expiring_exceptions(30)
        
        return {
            "compliance_posture": posture,
            "recent_violations": recent_violations,
            "expiring_exceptions": len(expiring),
            "audit_integrity": await self.audit_manager.verify_integrity(),
            "recommendations": self._generate_recommendations(posture, recent_violations),
        }
    
    def _generate_recommendations(
        self,
        posture: Dict[str, Any],
        violations: Dict[str, Any]
    ) -> List[str]:
        """Generate compliance recommendations."""
        recommendations = []
        
        compliance_pct = posture.get("compliance_percentage", 0)
        if compliance_pct < 80:
            recommendations.append(
                f"Compliance at {compliance_pct:.1f}% - prioritize control implementation"
            )
        
        if violations["by_severity"].get("critical", 0) > 0:
            recommendations.append(
                "Critical violations detected - immediate remediation required"
            )
        
        if violations["by_severity"].get("high", 0) > 5:
            recommendations.append(
                "High volume of high-severity violations - review security controls"
            )
        
        not_impl = posture.get("status_distribution", {}).get("not_implemented", 0)
        if not_impl > 0:
            recommendations.append(
                f"{not_impl} controls not implemented - develop implementation plan"
            )
        
        return recommendations
    
    async def learn(self, feedback: Dict[str, Any]) -> bool:
        """Learn from compliance feedback."""
        feedback_type = feedback.get("type")
        
        if feedback_type == "false_positive":
            # Adjust policy check patterns
            policy_id = feedback.get("policy_id")
            pattern_adjustment = feedback.get("adjustment")
            
            policy = self.policy_checker.policies.get(policy_id)
            if policy and pattern_adjustment:
                # Update patterns based on feedback
                pass
        
        elif feedback_type == "control_update":
            # Update control status based on external assessment
            control_id = feedback.get("control_id")
            new_status = feedback.get("status")
            
            control = self.control_assessor.controls.get(control_id)
            if control and new_status:
                control.status = ControlStatus(new_status)
        
        return True
    
    def get_stats(self) -> Dict[str, Any]:
        """Get agent statistics."""
        return {
            "agent_id": self.agent_id,
            "stats": dict(self.stats),
            "violations_by_severity": dict(self.stats["violations_by_severity"]),
            "violations_by_policy": dict(self.stats["violations_by_policy"]),
            "policies_loaded": len(self.policy_checker.policies),
            "controls_loaded": len(self.control_assessor.controls),
            "exceptions_active": sum(
                1 for e in self.exception_manager.exceptions.values()
                if e.status == "active"
            ),
            "audit_events": len(self.audit_manager.events),
        }
