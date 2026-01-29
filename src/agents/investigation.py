"""
Investigation Agent - Deep-Dive Incident Analysis and Evidence Correlation
Production-ready agent for comprehensive security investigations.
"""

import asyncio
from datetime import datetime, timedelta
from enum import Enum
from typing import Any, Optional
from dataclasses import dataclass, field
from collections import defaultdict
import uuid

from .base import BaseAgent, AgentType, AgentCapability, AgentResponse, AgentStatus


class InvestigationStatus(Enum):
    """Investigation status states."""
    PENDING = "pending"
    IN_PROGRESS = "in_progress"
    AWAITING_INPUT = "awaiting_input"
    ESCALATED = "escalated"
    COMPLETED = "completed"
    CLOSED = "closed"


class InvestigationPriority(Enum):
    """Investigation priority levels."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class EvidenceType(Enum):
    """Types of evidence."""
    LOG_ENTRY = "log_entry"
    NETWORK_CAPTURE = "network_capture"
    FILE_ARTIFACT = "file_artifact"
    MEMORY_DUMP = "memory_dump"
    REGISTRY_KEY = "registry_key"
    PROCESS_INFO = "process_info"
    USER_ACTIVITY = "user_activity"
    EMAIL = "email"
    SCREENSHOT = "screenshot"
    CONFIGURATION = "configuration"
    IOC = "ioc"
    TIMELINE_EVENT = "timeline_event"


class FindingType(Enum):
    """Types of investigation findings."""
    CONFIRMED_THREAT = "confirmed_threat"
    SUSPICIOUS_ACTIVITY = "suspicious_activity"
    POLICY_VIOLATION = "policy_violation"
    MISCONFIGURATION = "misconfiguration"
    FALSE_POSITIVE = "false_positive"
    INCONCLUSIVE = "inconclusive"
    BENIGN = "benign"


@dataclass
class Evidence:
    """Represents a piece of evidence."""
    evidence_id: str
    evidence_type: EvidenceType
    source: str
    timestamp: datetime
    data: dict[str, Any]
    relevance_score: float = 0.5
    tags: list[str] = field(default_factory=list)
    linked_evidence: list[str] = field(default_factory=list)
    notes: str = ""
    hash_value: Optional[str] = None


@dataclass
class Finding:
    """Represents an investigation finding."""
    finding_id: str
    finding_type: FindingType
    title: str
    description: str
    severity: str
    confidence: float
    evidence_ids: list[str] = field(default_factory=list)
    mitre_techniques: list[str] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)
    timestamp: datetime = field(default_factory=datetime.utcnow)


@dataclass
class TimelineEvent:
    """Represents an event in the investigation timeline."""
    event_id: str
    timestamp: datetime
    event_type: str
    description: str
    source: str
    entity: str
    evidence_id: Optional[str] = None
    severity: str = "info"
    mitre_technique: Optional[str] = None


@dataclass
class Investigation:
    """Represents a security investigation."""
    investigation_id: str
    title: str
    description: str
    status: InvestigationStatus
    priority: InvestigationPriority
    created_at: datetime
    updated_at: datetime
    assigned_to: Optional[str] = None
    
    # Related alerts and incidents
    alert_ids: list[str] = field(default_factory=list)
    incident_id: Optional[str] = None
    
    # Investigation data
    evidence: dict[str, Evidence] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    timeline: list[TimelineEvent] = field(default_factory=list)
    
    # Affected entities
    affected_hosts: list[str] = field(default_factory=list)
    affected_users: list[str] = field(default_factory=list)
    affected_ips: list[str] = field(default_factory=list)
    
    # IOCs and MITRE
    iocs: list[dict[str, Any]] = field(default_factory=list)
    mitre_techniques: list[str] = field(default_factory=list)
    
    # Investigation notes and actions
    notes: list[dict[str, Any]] = field(default_factory=list)
    actions_taken: list[dict[str, Any]] = field(default_factory=list)
    next_steps: list[str] = field(default_factory=list)
    
    # Closure
    root_cause: Optional[str] = None
    impact_assessment: Optional[str] = None
    lessons_learned: list[str] = field(default_factory=list)
    closed_at: Optional[datetime] = None


class EvidenceAnalyzer:
    """Analyzes and correlates evidence."""
    
    def __init__(self):
        self.correlation_rules: list[dict[str, Any]] = []
        self._load_default_rules()
    
    def _load_default_rules(self) -> None:
        """Load default correlation rules."""
        self.correlation_rules = [
            {
                "name": "same_host_proximity",
                "description": "Evidence from same host within time window",
                "weight": 0.3,
            },
            {
                "name": "same_user_activity",
                "description": "Activity from same user account",
                "weight": 0.25,
            },
            {
                "name": "network_connection",
                "description": "Network connection between entities",
                "weight": 0.2,
            },
            {
                "name": "process_lineage",
                "description": "Parent-child process relationship",
                "weight": 0.35,
            },
            {
                "name": "file_relationship",
                "description": "Files accessed/modified together",
                "weight": 0.2,
            },
        ]
    
    def calculate_relevance(
        self, 
        evidence: Evidence, 
        investigation: Investigation
    ) -> float:
        """Calculate relevance score for evidence."""
        score = 0.5  # Base score
        
        # Check host relevance
        host = evidence.data.get("hostname", "")
        if host in investigation.affected_hosts:
            score += 0.15
        
        # Check user relevance
        user = evidence.data.get("user", "")
        if user in investigation.affected_users:
            score += 0.15
        
        # Check IP relevance
        src_ip = evidence.data.get("source_ip", "")
        dst_ip = evidence.data.get("destination_ip", "")
        if src_ip in investigation.affected_ips or dst_ip in investigation.affected_ips:
            score += 0.1
        
        # Check IOC match
        for ioc in investigation.iocs:
            if ioc.get("value") in str(evidence.data):
                score += 0.2
                break
        
        # Check MITRE technique relevance
        technique = evidence.data.get("mitre_technique", "")
        if technique in investigation.mitre_techniques:
            score += 0.1
        
        return min(1.0, score)
    
    def find_correlations(
        self, 
        evidence_list: list[Evidence],
        time_window: timedelta = timedelta(hours=1)
    ) -> list[tuple[str, str, float, str]]:
        """Find correlations between evidence items."""
        correlations = []
        
        for i, ev1 in enumerate(evidence_list):
            for ev2 in evidence_list[i+1:]:
                # Time proximity check
                time_diff = abs((ev1.timestamp - ev2.timestamp).total_seconds())
                if time_diff > time_window.total_seconds():
                    continue
                
                correlation_score = 0.0
                correlation_reason = []
                
                # Same host
                if ev1.data.get("hostname") == ev2.data.get("hostname"):
                    correlation_score += 0.3
                    correlation_reason.append("same_host")
                
                # Same user
                if ev1.data.get("user") == ev2.data.get("user"):
                    correlation_score += 0.25
                    correlation_reason.append("same_user")
                
                # Network relationship
                if (ev1.data.get("destination_ip") == ev2.data.get("source_ip") or
                    ev1.data.get("source_ip") == ev2.data.get("destination_ip")):
                    correlation_score += 0.2
                    correlation_reason.append("network_connection")
                
                # Process relationship
                if ev1.data.get("parent_process_id") == ev2.data.get("process_id"):
                    correlation_score += 0.35
                    correlation_reason.append("process_lineage")
                
                if correlation_score > 0.2:
                    correlations.append((
                        ev1.evidence_id,
                        ev2.evidence_id,
                        correlation_score,
                        ", ".join(correlation_reason)
                    ))
        
        return correlations


class TimelineBuilder:
    """Builds investigation timelines."""
    
    def build_timeline(
        self, 
        evidence_list: list[Evidence],
        findings: list[Finding]
    ) -> list[TimelineEvent]:
        """Build a timeline from evidence and findings."""
        events = []
        
        # Add evidence as timeline events
        for ev in evidence_list:
            event = TimelineEvent(
                event_id=f"tl_{ev.evidence_id}",
                timestamp=ev.timestamp,
                event_type=ev.evidence_type.value,
                description=self._summarize_evidence(ev),
                source=ev.source,
                entity=ev.data.get("hostname", ev.data.get("user", "unknown")),
                evidence_id=ev.evidence_id,
                severity=self._get_evidence_severity(ev),
                mitre_technique=ev.data.get("mitre_technique"),
            )
            events.append(event)
        
        # Add findings as timeline events
        for finding in findings:
            event = TimelineEvent(
                event_id=f"tl_finding_{finding.finding_id}",
                timestamp=finding.timestamp,
                event_type="finding",
                description=finding.title,
                source="investigation",
                entity="analyst",
                severity=finding.severity,
            )
            events.append(event)
        
        # Sort by timestamp
        events.sort(key=lambda e: e.timestamp)
        
        return events
    
    def _summarize_evidence(self, evidence: Evidence) -> str:
        """Generate a summary of evidence."""
        data = evidence.data
        
        if evidence.evidence_type == EvidenceType.LOG_ENTRY:
            return data.get("message", "Log entry")[:200]
        elif evidence.evidence_type == EvidenceType.PROCESS_INFO:
            return f"Process: {data.get('process_name', 'unknown')} (PID: {data.get('process_id', '?')})"
        elif evidence.evidence_type == EvidenceType.NETWORK_CAPTURE:
            return f"Connection: {data.get('source_ip', '?')} -> {data.get('destination_ip', '?')}:{data.get('port', '?')}"
        elif evidence.evidence_type == EvidenceType.FILE_ARTIFACT:
            return f"File: {data.get('file_path', 'unknown')}"
        elif evidence.evidence_type == EvidenceType.USER_ACTIVITY:
            return f"User {data.get('user', 'unknown')}: {data.get('action', 'activity')}"
        
        return str(data)[:200]
    
    def _get_evidence_severity(self, evidence: Evidence) -> str:
        """Determine evidence severity."""
        if evidence.relevance_score >= 0.8:
            return "high"
        elif evidence.relevance_score >= 0.5:
            return "medium"
        return "low"


class HypothesisEngine:
    """Generates and tests investigation hypotheses."""
    
    def __init__(self):
        self.hypothesis_templates = [
            {
                "id": "malware_infection",
                "name": "Malware Infection",
                "indicators": ["suspicious_process", "c2_communication", "file_modification"],
                "mitre_tactics": ["TA0002", "TA0003", "TA0011"],
            },
            {
                "id": "data_exfiltration",
                "name": "Data Exfiltration",
                "indicators": ["large_outbound_transfer", "unusual_destination", "sensitive_file_access"],
                "mitre_tactics": ["TA0009", "TA0010"],
            },
            {
                "id": "credential_theft",
                "name": "Credential Theft",
                "indicators": ["credential_dumping", "lsass_access", "mimikatz_execution"],
                "mitre_tactics": ["TA0006"],
            },
            {
                "id": "lateral_movement",
                "name": "Lateral Movement",
                "indicators": ["remote_execution", "admin_share_access", "new_service_creation"],
                "mitre_tactics": ["TA0008"],
            },
            {
                "id": "insider_threat",
                "name": "Insider Threat",
                "indicators": ["off_hours_access", "bulk_data_access", "policy_bypass"],
                "mitre_tactics": ["TA0001", "TA0010"],
            },
        ]
    
    def generate_hypotheses(
        self, 
        evidence_list: list[Evidence],
        initial_alert: dict[str, Any]
    ) -> list[dict[str, Any]]:
        """Generate hypotheses based on evidence."""
        hypotheses = []
        
        # Collect indicators from evidence
        indicators = set()
        mitre_techniques = set()
        
        for ev in evidence_list:
            for tag in ev.tags:
                indicators.add(tag)
            if ev.data.get("mitre_technique"):
                mitre_techniques.add(ev.data["mitre_technique"])
        
        # Add indicators from initial alert
        if initial_alert.get("mitre_tactics"):
            for tactic in initial_alert["mitre_tactics"]:
                mitre_techniques.add(tactic)
        
        # Match against hypothesis templates
        for template in self.hypothesis_templates:
            score = 0.0
            matched_indicators = []
            
            # Check indicator matches
            for indicator in template["indicators"]:
                if indicator in indicators:
                    score += 0.2
                    matched_indicators.append(indicator)
            
            # Check MITRE tactic matches
            for tactic in template["mitre_tactics"]:
                if any(tactic in t for t in mitre_techniques):
                    score += 0.15
            
            if score > 0.2:
                hypotheses.append({
                    "hypothesis_id": template["id"],
                    "name": template["name"],
                    "confidence": min(1.0, score),
                    "matched_indicators": matched_indicators,
                    "status": "active",
                    "evidence_support": [],
                    "evidence_against": [],
                })
        
        # Sort by confidence
        hypotheses.sort(key=lambda h: h["confidence"], reverse=True)
        
        return hypotheses
    
    def test_hypothesis(
        self, 
        hypothesis: dict[str, Any],
        evidence_list: list[Evidence]
    ) -> dict[str, Any]:
        """Test a hypothesis against available evidence."""
        support = []
        against = []
        
        for ev in evidence_list:
            # Check if evidence supports hypothesis
            ev_indicators = set(ev.tags)
            template = next(
                (t for t in self.hypothesis_templates if t["id"] == hypothesis["hypothesis_id"]),
                None
            )
            
            if template:
                matching = ev_indicators.intersection(template["indicators"])
                if matching:
                    support.append({
                        "evidence_id": ev.evidence_id,
                        "reason": f"Matches indicators: {matching}",
                    })
                elif "benign" in ev.tags or "false_positive" in ev.tags:
                    against.append({
                        "evidence_id": ev.evidence_id,
                        "reason": "Evidence indicates benign activity",
                    })
        
        # Update hypothesis
        hypothesis["evidence_support"] = support
        hypothesis["evidence_against"] = against
        
        # Recalculate confidence
        support_weight = len(support) * 0.1
        against_weight = len(against) * 0.15
        hypothesis["confidence"] = max(0.0, min(1.0, 
            hypothesis["confidence"] + support_weight - against_weight
        ))
        
        # Update status
        if hypothesis["confidence"] >= 0.8:
            hypothesis["status"] = "confirmed"
        elif hypothesis["confidence"] <= 0.2:
            hypothesis["status"] = "disproven"
        
        return hypothesis


class InvestigationAgent(BaseAgent):
    """
    Investigation Agent for deep-dive security analysis.
    
    Features:
    - Evidence collection and correlation
    - Timeline reconstruction
    - Hypothesis generation and testing
    - Root cause analysis
    - Impact assessment
    """
    
    def __init__(self, agent_id: Optional[str] = None):
        capabilities = [
            AgentCapability.ANALYSIS,
            AgentCapability.CORRELATION,
            AgentCapability.INVESTIGATION,
        ]
        super().__init__(
            agent_type=AgentType.INVESTIGATION,
            capabilities=capabilities,
            agent_id=agent_id
        )
        
        self.evidence_analyzer = EvidenceAnalyzer()
        self.timeline_builder = TimelineBuilder()
        self.hypothesis_engine = HypothesisEngine()
        
        # Active investigations
        self.investigations: dict[str, Investigation] = {}
        
        # Statistics
        self.stats = {
            "total_investigations": 0,
            "active_investigations": 0,
            "completed_investigations": 0,
            "avg_investigation_time_hours": 0.0,
            "findings_by_type": defaultdict(int),
        }
    
    async def create_investigation(
        self,
        title: str,
        description: str,
        priority: InvestigationPriority,
        alert_ids: Optional[list[str]] = None,
        initial_data: Optional[dict[str, Any]] = None
    ) -> Investigation:
        """Create a new investigation."""
        investigation_id = f"inv_{uuid.uuid4().hex[:12]}"
        now = datetime.utcnow()
        
        investigation = Investigation(
            investigation_id=investigation_id,
            title=title,
            description=description,
            status=InvestigationStatus.PENDING,
            priority=priority,
            created_at=now,
            updated_at=now,
            alert_ids=alert_ids or [],
        )
        
        # Process initial data if provided
        if initial_data:
            # Extract affected entities
            if initial_data.get("hostname"):
                investigation.affected_hosts.append(initial_data["hostname"])
            if initial_data.get("user"):
                investigation.affected_users.append(initial_data["user"])
            if initial_data.get("source_ip"):
                investigation.affected_ips.append(initial_data["source_ip"])
            if initial_data.get("destination_ip"):
                investigation.affected_ips.append(initial_data["destination_ip"])
            
            # Extract MITRE techniques
            if initial_data.get("mitre_techniques"):
                investigation.mitre_techniques.extend(initial_data["mitre_techniques"])
            
            # Add initial evidence
            if initial_data.get("evidence"):
                for ev_data in initial_data["evidence"]:
                    await self.add_evidence(investigation_id, ev_data)
        
        self.investigations[investigation_id] = investigation
        self.stats["total_investigations"] += 1
        self.stats["active_investigations"] += 1
        
        return investigation
    
    async def add_evidence(
        self,
        investigation_id: str,
        evidence_data: dict[str, Any]
    ) -> Optional[Evidence]:
        """Add evidence to an investigation."""
        investigation = self.investigations.get(investigation_id)
        if not investigation:
            return None
        
        evidence_id = f"ev_{uuid.uuid4().hex[:12]}"
        
        evidence = Evidence(
            evidence_id=evidence_id,
            evidence_type=EvidenceType(evidence_data.get("type", "log_entry")),
            source=evidence_data.get("source", "unknown"),
            timestamp=evidence_data.get("timestamp", datetime.utcnow()),
            data=evidence_data.get("data", evidence_data),
            tags=evidence_data.get("tags", []),
        )
        
        # Calculate relevance
        evidence.relevance_score = self.evidence_analyzer.calculate_relevance(
            evidence, investigation
        )
        
        # Add to investigation
        investigation.evidence[evidence_id] = evidence
        investigation.updated_at = datetime.utcnow()
        
        # Update affected entities from evidence
        if evidence.data.get("hostname"):
            host = evidence.data["hostname"]
            if host not in investigation.affected_hosts:
                investigation.affected_hosts.append(host)
        
        if evidence.data.get("user"):
            user = evidence.data["user"]
            if user not in investigation.affected_users:
                investigation.affected_users.append(user)
        
        return evidence
    
    async def analyze_evidence(
        self,
        investigation_id: str
    ) -> dict[str, Any]:
        """Analyze all evidence in an investigation."""
        investigation = self.investigations.get(investigation_id)
        if not investigation:
            return {"error": "Investigation not found"}
        
        evidence_list = list(investigation.evidence.values())
        
        # Find correlations
        correlations = self.evidence_analyzer.find_correlations(evidence_list)
        
        # Update evidence links
        for ev1_id, ev2_id, score, reason in correlations:
            if ev1_id in investigation.evidence:
                investigation.evidence[ev1_id].linked_evidence.append(ev2_id)
            if ev2_id in investigation.evidence:
                investigation.evidence[ev2_id].linked_evidence.append(ev1_id)
        
        # Build timeline
        investigation.timeline = self.timeline_builder.build_timeline(
            evidence_list, investigation.findings
        )
        
        # Generate hypotheses
        initial_alert = {}
        if investigation.alert_ids:
            initial_alert = {"alert_ids": investigation.alert_ids}
        
        hypotheses = self.hypothesis_engine.generate_hypotheses(
            evidence_list, initial_alert
        )
        
        investigation.updated_at = datetime.utcnow()
        
        return {
            "correlations": [
                {"evidence_1": c[0], "evidence_2": c[1], "score": c[2], "reason": c[3]}
                for c in correlations
            ],
            "timeline_events": len(investigation.timeline),
            "hypotheses": hypotheses,
            "high_relevance_evidence": [
                ev.evidence_id for ev in evidence_list
                if ev.relevance_score >= 0.7
            ],
        }
    
    async def add_finding(
        self,
        investigation_id: str,
        finding_type: FindingType,
        title: str,
        description: str,
        severity: str,
        confidence: float,
        evidence_ids: Optional[list[str]] = None,
        mitre_techniques: Optional[list[str]] = None,
        recommendations: Optional[list[str]] = None
    ) -> Optional[Finding]:
        """Add a finding to an investigation."""
        investigation = self.investigations.get(investigation_id)
        if not investigation:
            return None
        
        finding_id = f"find_{uuid.uuid4().hex[:8]}"
        
        finding = Finding(
            finding_id=finding_id,
            finding_type=finding_type,
            title=title,
            description=description,
            severity=severity,
            confidence=confidence,
            evidence_ids=evidence_ids or [],
            mitre_techniques=mitre_techniques or [],
            recommendations=recommendations or [],
        )
        
        investigation.findings.append(finding)
        investigation.updated_at = datetime.utcnow()
        
        # Update MITRE techniques
        for technique in finding.mitre_techniques:
            if technique not in investigation.mitre_techniques:
                investigation.mitre_techniques.append(technique)
        
        self.stats["findings_by_type"][finding_type.value] += 1
        
        return finding
    
    async def generate_report(
        self,
        investigation_id: str
    ) -> dict[str, Any]:
        """Generate an investigation report."""
        investigation = self.investigations.get(investigation_id)
        if not investigation:
            return {"error": "Investigation not found"}
        
        # Calculate metrics
        evidence_count = len(investigation.evidence)
        high_relevance_count = sum(
            1 for ev in investigation.evidence.values()
            if ev.relevance_score >= 0.7
        )
        
        # Group findings by type
        findings_summary = defaultdict(list)
        for finding in investigation.findings:
            findings_summary[finding.finding_type.value].append({
                "title": finding.title,
                "severity": finding.severity,
                "confidence": finding.confidence,
            })
        
        # Build timeline summary
        timeline_summary = []
        if investigation.timeline:
            # Get first and last events
            timeline_summary = [
                {
                    "timestamp": investigation.timeline[0].timestamp.isoformat(),
                    "event": investigation.timeline[0].description,
                    "position": "first",
                },
                {
                    "timestamp": investigation.timeline[-1].timestamp.isoformat(),
                    "event": investigation.timeline[-1].description,
                    "position": "last",
                },
            ]
        
        return {
            "investigation_id": investigation_id,
            "title": investigation.title,
            "status": investigation.status.value,
            "priority": investigation.priority.value,
            "created_at": investigation.created_at.isoformat(),
            "duration_hours": (datetime.utcnow() - investigation.created_at).total_seconds() / 3600,
            "summary": {
                "total_evidence": evidence_count,
                "high_relevance_evidence": high_relevance_count,
                "total_findings": len(investigation.findings),
                "affected_hosts": len(investigation.affected_hosts),
                "affected_users": len(investigation.affected_users),
                "iocs_identified": len(investigation.iocs),
                "mitre_techniques": investigation.mitre_techniques,
            },
            "affected_entities": {
                "hosts": investigation.affected_hosts,
                "users": investigation.affected_users,
                "ips": investigation.affected_ips,
            },
            "findings_by_type": dict(findings_summary),
            "timeline_summary": timeline_summary,
            "root_cause": investigation.root_cause,
            "impact_assessment": investigation.impact_assessment,
            "recommendations": list(set(
                rec for finding in investigation.findings
                for rec in finding.recommendations
            )),
            "next_steps": investigation.next_steps,
        }
    
    async def close_investigation(
        self,
        investigation_id: str,
        root_cause: str,
        impact_assessment: str,
        lessons_learned: list[str]
    ) -> bool:
        """Close an investigation."""
        investigation = self.investigations.get(investigation_id)
        if not investigation:
            return False
        
        investigation.status = InvestigationStatus.CLOSED
        investigation.root_cause = root_cause
        investigation.impact_assessment = impact_assessment
        investigation.lessons_learned = lessons_learned
        investigation.closed_at = datetime.utcnow()
        investigation.updated_at = datetime.utcnow()
        
        # Update statistics
        self.stats["active_investigations"] -= 1
        self.stats["completed_investigations"] += 1
        
        duration_hours = (investigation.closed_at - investigation.created_at).total_seconds() / 3600
        completed = self.stats["completed_investigations"]
        current_avg = self.stats["avg_investigation_time_hours"]
        self.stats["avg_investigation_time_hours"] = (
            (current_avg * (completed - 1) + duration_hours) / completed
        )
        
        return True
    
    async def process(self, input_data: dict[str, Any]) -> AgentResponse:
        """Process investigation request."""
        start_time = datetime.utcnow()
        
        try:
            action = input_data.get("action", "analyze")
            
            if action == "create":
                investigation = await self.create_investigation(
                    title=input_data.get("title", "New Investigation"),
                    description=input_data.get("description", ""),
                    priority=InvestigationPriority(input_data.get("priority", "medium")),
                    alert_ids=input_data.get("alert_ids"),
                    initial_data=input_data.get("initial_data"),
                )
                
                return AgentResponse(
                    agent_id=self.agent_id,
                    agent_type=self.agent_type,
                    status=AgentStatus.SUCCESS,
                    result={
                        "investigation_id": investigation.investigation_id,
                        "status": investigation.status.value,
                        "created_at": investigation.created_at.isoformat(),
                    },
                    confidence=1.0,
                    processing_time=(datetime.utcnow() - start_time).total_seconds(),
                )
            
            elif action == "add_evidence":
                investigation_id = input_data.get("investigation_id")
                evidence_data = input_data.get("evidence", {})
                
                evidence = await self.add_evidence(investigation_id, evidence_data)
                
                if not evidence:
                    return AgentResponse(
                        agent_id=self.agent_id,
                        agent_type=self.agent_type,
                        status=AgentStatus.FAILED,
                        result={"error": "Investigation not found"},
                        confidence=0.0,
                        processing_time=(datetime.utcnow() - start_time).total_seconds(),
                    )
                
                return AgentResponse(
                    agent_id=self.agent_id,
                    agent_type=self.agent_type,
                    status=AgentStatus.SUCCESS,
                    result={
                        "evidence_id": evidence.evidence_id,
                        "relevance_score": evidence.relevance_score,
                    },
                    confidence=evidence.relevance_score,
                    processing_time=(datetime.utcnow() - start_time).total_seconds(),
                )
            
            elif action == "analyze":
                investigation_id = input_data.get("investigation_id")
                analysis = await self.analyze_evidence(investigation_id)
                
                return AgentResponse(
                    agent_id=self.agent_id,
                    agent_type=self.agent_type,
                    status=AgentStatus.SUCCESS,
                    result=analysis,
                    confidence=0.8,
                    processing_time=(datetime.utcnow() - start_time).total_seconds(),
                )
            
            elif action == "add_finding":
                investigation_id = input_data.get("investigation_id")
                finding = await self.add_finding(
                    investigation_id=investigation_id,
                    finding_type=FindingType(input_data.get("finding_type", "suspicious_activity")),
                    title=input_data.get("title", "Finding"),
                    description=input_data.get("description", ""),
                    severity=input_data.get("severity", "medium"),
                    confidence=input_data.get("confidence", 0.7),
                    evidence_ids=input_data.get("evidence_ids"),
                    mitre_techniques=input_data.get("mitre_techniques"),
                    recommendations=input_data.get("recommendations"),
                )
                
                if not finding:
                    return AgentResponse(
                        agent_id=self.agent_id,
                        agent_type=self.agent_type,
                        status=AgentStatus.FAILED,
                        result={"error": "Investigation not found"},
                        confidence=0.0,
                        processing_time=(datetime.utcnow() - start_time).total_seconds(),
                    )
                
                return AgentResponse(
                    agent_id=self.agent_id,
                    agent_type=self.agent_type,
                    status=AgentStatus.SUCCESS,
                    result={"finding_id": finding.finding_id},
                    confidence=finding.confidence,
                    processing_time=(datetime.utcnow() - start_time).total_seconds(),
                )
            
            elif action == "report":
                investigation_id = input_data.get("investigation_id")
                report = await self.generate_report(investigation_id)
                
                return AgentResponse(
                    agent_id=self.agent_id,
                    agent_type=self.agent_type,
                    status=AgentStatus.SUCCESS,
                    result=report,
                    confidence=0.9,
                    processing_time=(datetime.utcnow() - start_time).total_seconds(),
                )
            
            elif action == "close":
                investigation_id = input_data.get("investigation_id")
                success = await self.close_investigation(
                    investigation_id=investigation_id,
                    root_cause=input_data.get("root_cause", "Unknown"),
                    impact_assessment=input_data.get("impact_assessment", "Unknown"),
                    lessons_learned=input_data.get("lessons_learned", []),
                )
                
                return AgentResponse(
                    agent_id=self.agent_id,
                    agent_type=self.agent_type,
                    status=AgentStatus.SUCCESS if success else AgentStatus.FAILED,
                    result={"closed": success},
                    confidence=1.0 if success else 0.0,
                    processing_time=(datetime.utcnow() - start_time).total_seconds(),
                )
            
            elif action == "get_stats":
                return AgentResponse(
                    agent_id=self.agent_id,
                    agent_type=self.agent_type,
                    status=AgentStatus.SUCCESS,
                    result=dict(self.stats),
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
            self.logger.error(f"Investigation processing error: {e}")
            return AgentResponse(
                agent_id=self.agent_id,
                agent_type=self.agent_type,
                status=AgentStatus.FAILED,
                result={"error": str(e)},
                confidence=0.0,
                processing_time=(datetime.utcnow() - start_time).total_seconds(),
            )
    
    async def analyze(self, data: dict[str, Any]) -> dict[str, Any]:
        """Analyze data for investigation."""
        response = await self.process(data)
        return response.result
    
    def get_investigation(self, investigation_id: str) -> Optional[Investigation]:
        """Get an investigation by ID."""
        return self.investigations.get(investigation_id)
    
    def list_investigations(
        self, 
        status: Optional[InvestigationStatus] = None
    ) -> list[dict[str, Any]]:
        """List investigations with optional status filter."""
        investigations = []
        
        for inv in self.investigations.values():
            if status and inv.status != status:
                continue
            
            investigations.append({
                "investigation_id": inv.investigation_id,
                "title": inv.title,
                "status": inv.status.value,
                "priority": inv.priority.value,
                "created_at": inv.created_at.isoformat(),
                "evidence_count": len(inv.evidence),
                "findings_count": len(inv.findings),
            })
        
        return sorted(investigations, key=lambda x: x["created_at"], reverse=True)
