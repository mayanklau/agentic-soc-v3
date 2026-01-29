"""
Triage Agent - Intelligent Alert Prioritization and Classification
Production-ready agent for SOC alert triage with self-learning capabilities.
"""

import asyncio
from datetime import datetime, timedelta
from enum import Enum
from typing import Any, Optional
from dataclasses import dataclass, field
from collections import defaultdict
import hashlib
import math

from .base import BaseAgent, AgentType, AgentCapability, AgentResponse, AgentStatus


class AlertPriority(Enum):
    """Alert priority levels."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


class AlertCategory(Enum):
    """Alert categories for classification."""
    MALWARE = "malware"
    INTRUSION = "intrusion"
    DATA_EXFILTRATION = "data_exfiltration"
    CREDENTIAL_THEFT = "credential_theft"
    LATERAL_MOVEMENT = "lateral_movement"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    RECONNAISSANCE = "reconnaissance"
    DENIAL_OF_SERVICE = "denial_of_service"
    POLICY_VIOLATION = "policy_violation"
    SUSPICIOUS_ACTIVITY = "suspicious_activity"
    CONFIGURATION_CHANGE = "configuration_change"
    AUTHENTICATION_ANOMALY = "authentication_anomaly"
    NETWORK_ANOMALY = "network_anomaly"
    ENDPOINT_ANOMALY = "endpoint_anomaly"
    UNKNOWN = "unknown"


class TriageDecision(Enum):
    """Triage decision outcomes."""
    ESCALATE = "escalate"
    INVESTIGATE = "investigate"
    MONITOR = "monitor"
    SUPPRESS = "suppress"
    AUTO_REMEDIATE = "auto_remediate"
    MERGE = "merge"


@dataclass
class TriagedAlert:
    """Represents a triaged alert with all metadata."""
    alert_id: str
    original_alert: dict[str, Any]
    priority: AlertPriority
    category: AlertCategory
    decision: TriageDecision
    confidence: float
    reasoning: list[str]
    related_alerts: list[str]
    suggested_playbook: Optional[str]
    assigned_agent: Optional[str]
    triage_timestamp: datetime
    sla_deadline: Optional[datetime]
    enrichments: dict[str, Any] = field(default_factory=dict)
    mitre_mappings: list[str] = field(default_factory=list)
    affected_assets: list[str] = field(default_factory=list)
    risk_score: float = 0.0


@dataclass
class TriageRule:
    """Rule for automated triage decisions."""
    rule_id: str
    name: str
    conditions: dict[str, Any]
    priority_override: Optional[AlertPriority]
    decision_override: Optional[TriageDecision]
    weight: float
    enabled: bool = True
    hit_count: int = 0
    accuracy: float = 1.0


class AlertDeduplicator:
    """Handles alert deduplication and correlation."""
    
    def __init__(self, similarity_threshold: float = 0.8, window_seconds: int = 300):
        self.similarity_threshold = similarity_threshold
        self.window_seconds = window_seconds
        self.alert_hashes: dict[str, list[tuple[datetime, str]]] = defaultdict(list)
        self.merged_groups: dict[str, list[str]] = {}
    
    def _compute_alert_hash(self, alert: dict[str, Any]) -> str:
        """Compute a hash for alert deduplication."""
        key_fields = [
            alert.get("source_ip", ""),
            alert.get("destination_ip", ""),
            alert.get("rule_name", ""),
            alert.get("event_type", ""),
            alert.get("hostname", ""),
        ]
        hash_input = "|".join(str(f) for f in key_fields)
        return hashlib.md5(hash_input.encode()).hexdigest()[:16]
    
    def _compute_similarity(self, alert1: dict[str, Any], alert2: dict[str, Any]) -> float:
        """Compute similarity between two alerts."""
        score = 0.0
        weights = {
            "source_ip": 0.2,
            "destination_ip": 0.2,
            "rule_name": 0.25,
            "event_type": 0.15,
            "hostname": 0.1,
            "user": 0.1,
        }
        
        for field, weight in weights.items():
            val1 = alert1.get(field)
            val2 = alert2.get(field)
            if val1 and val2 and val1 == val2:
                score += weight
        
        return score
    
    def check_duplicate(self, alert: dict[str, Any], alert_id: str) -> tuple[bool, Optional[str]]:
        """Check if alert is a duplicate."""
        alert_hash = self._compute_alert_hash(alert)
        now = datetime.utcnow()
        cutoff = now - timedelta(seconds=self.window_seconds)
        
        # Clean old entries
        self.alert_hashes[alert_hash] = [
            (ts, aid) for ts, aid in self.alert_hashes[alert_hash]
            if ts > cutoff
        ]
        
        # Check for duplicates
        for ts, existing_id in self.alert_hashes[alert_hash]:
            if existing_id != alert_id:
                return True, existing_id
        
        # Add current alert
        self.alert_hashes[alert_hash].append((now, alert_id))
        return False, None
    
    def find_related_alerts(
        self, 
        alert: dict[str, Any], 
        recent_alerts: list[dict[str, Any]]
    ) -> list[str]:
        """Find alerts related to the current alert."""
        related = []
        for recent in recent_alerts:
            if recent.get("alert_id") == alert.get("alert_id"):
                continue
            similarity = self._compute_similarity(alert, recent)
            if similarity >= self.similarity_threshold:
                related.append(recent.get("alert_id", "unknown"))
        return related


class PriorityCalculator:
    """Calculates alert priority based on multiple factors."""
    
    def __init__(self):
        self.asset_criticality: dict[str, float] = {}
        self.user_criticality: dict[str, float] = {}
        self.severity_weights = {
            "critical": 1.0,
            "high": 0.8,
            "medium": 0.5,
            "low": 0.3,
            "informational": 0.1,
        }
    
    def set_asset_criticality(self, asset: str, criticality: float) -> None:
        """Set criticality score for an asset."""
        self.asset_criticality[asset] = max(0.0, min(1.0, criticality))
    
    def set_user_criticality(self, user: str, criticality: float) -> None:
        """Set criticality score for a user."""
        self.user_criticality[user] = max(0.0, min(1.0, criticality))
    
    def calculate_priority(
        self, 
        alert: dict[str, Any],
        detection_confidence: float,
        threat_intel_score: float = 0.0
    ) -> tuple[AlertPriority, float, list[str]]:
        """Calculate priority with reasoning."""
        reasoning = []
        score = 0.0
        
        # Base severity contribution (40%)
        base_severity = alert.get("severity", "medium").lower()
        severity_score = self.severity_weights.get(base_severity, 0.5)
        score += severity_score * 0.4
        reasoning.append(f"Base severity '{base_severity}' contributes {severity_score * 0.4:.2f}")
        
        # Asset criticality contribution (20%)
        hostname = alert.get("hostname", "")
        asset_crit = self.asset_criticality.get(hostname, 0.5)
        score += asset_crit * 0.2
        if asset_crit > 0.7:
            reasoning.append(f"Critical asset '{hostname}' boosts priority")
        
        # User criticality contribution (15%)
        user = alert.get("user", "")
        user_crit = self.user_criticality.get(user, 0.5)
        score += user_crit * 0.15
        if user_crit > 0.7:
            reasoning.append(f"High-privilege user '{user}' boosts priority")
        
        # Detection confidence contribution (15%)
        score += detection_confidence * 0.15
        reasoning.append(f"Detection confidence {detection_confidence:.2f}")
        
        # Threat intelligence contribution (10%)
        score += threat_intel_score * 0.1
        if threat_intel_score > 0.5:
            reasoning.append(f"Threat intel correlation score: {threat_intel_score:.2f}")
        
        # Map score to priority
        if score >= 0.85:
            priority = AlertPriority.CRITICAL
        elif score >= 0.7:
            priority = AlertPriority.HIGH
        elif score >= 0.5:
            priority = AlertPriority.MEDIUM
        elif score >= 0.3:
            priority = AlertPriority.LOW
        else:
            priority = AlertPriority.INFORMATIONAL
        
        return priority, score, reasoning


class AlertClassifier:
    """Classifies alerts into categories."""
    
    def __init__(self):
        self.category_patterns: dict[AlertCategory, list[str]] = {
            AlertCategory.MALWARE: [
                "malware", "virus", "trojan", "ransomware", "backdoor",
                "worm", "rootkit", "spyware", "adware", "cryptominer"
            ],
            AlertCategory.INTRUSION: [
                "intrusion", "breach", "unauthorized access", "exploitation",
                "remote code execution", "rce", "injection"
            ],
            AlertCategory.DATA_EXFILTRATION: [
                "exfiltration", "data theft", "data leak", "sensitive data",
                "large upload", "unusual transfer", "dns tunneling"
            ],
            AlertCategory.CREDENTIAL_THEFT: [
                "credential", "password", "mimikatz", "lsass", "ntlm",
                "kerberos", "pass-the-hash", "golden ticket"
            ],
            AlertCategory.LATERAL_MOVEMENT: [
                "lateral movement", "psexec", "wmi", "winrm", "remote execution",
                "network spread", "internal pivot"
            ],
            AlertCategory.PRIVILEGE_ESCALATION: [
                "privilege escalation", "admin", "root", "sudo", "uac bypass",
                "token manipulation", "elevation"
            ],
            AlertCategory.RECONNAISSANCE: [
                "reconnaissance", "scan", "enumeration", "discovery",
                "port scan", "vulnerability scan", "directory enumeration"
            ],
            AlertCategory.DENIAL_OF_SERVICE: [
                "dos", "ddos", "denial of service", "resource exhaustion",
                "flood", "amplification"
            ],
            AlertCategory.POLICY_VIOLATION: [
                "policy violation", "compliance", "unauthorized software",
                "prohibited site", "dlp"
            ],
            AlertCategory.AUTHENTICATION_ANOMALY: [
                "failed login", "brute force", "impossible travel",
                "anomalous login", "mfa bypass"
            ],
            AlertCategory.NETWORK_ANOMALY: [
                "network anomaly", "unusual traffic", "beaconing",
                "c2", "command and control"
            ],
            AlertCategory.ENDPOINT_ANOMALY: [
                "endpoint anomaly", "process anomaly", "unusual process",
                "lolbin", "living off the land"
            ],
        }
        
        self.mitre_category_mapping = {
            "TA0001": AlertCategory.INTRUSION,  # Initial Access
            "TA0002": AlertCategory.MALWARE,  # Execution
            "TA0003": AlertCategory.MALWARE,  # Persistence
            "TA0004": AlertCategory.PRIVILEGE_ESCALATION,
            "TA0005": AlertCategory.POLICY_VIOLATION,  # Defense Evasion
            "TA0006": AlertCategory.CREDENTIAL_THEFT,
            "TA0007": AlertCategory.RECONNAISSANCE,  # Discovery
            "TA0008": AlertCategory.LATERAL_MOVEMENT,
            "TA0009": AlertCategory.DATA_EXFILTRATION,  # Collection
            "TA0010": AlertCategory.DATA_EXFILTRATION,  # Exfiltration
            "TA0011": AlertCategory.NETWORK_ANOMALY,  # Command and Control
            "TA0040": AlertCategory.DENIAL_OF_SERVICE,  # Impact
        }
    
    def classify(self, alert: dict[str, Any]) -> tuple[AlertCategory, float, list[str]]:
        """Classify an alert into a category."""
        scores: dict[AlertCategory, float] = defaultdict(float)
        evidence: list[str] = []
        
        # Text-based classification
        text_fields = [
            alert.get("message", ""),
            alert.get("rule_name", ""),
            alert.get("event_type", ""),
            alert.get("description", ""),
        ]
        combined_text = " ".join(str(f) for f in text_fields).lower()
        
        for category, patterns in self.category_patterns.items():
            for pattern in patterns:
                if pattern in combined_text:
                    scores[category] += 0.2
                    evidence.append(f"Pattern '{pattern}' matches {category.value}")
        
        # MITRE-based classification
        mitre_tactics = alert.get("mitre_tactics", [])
        for tactic in mitre_tactics:
            if tactic in self.mitre_category_mapping:
                category = self.mitre_category_mapping[tactic]
                scores[category] += 0.3
                evidence.append(f"MITRE tactic {tactic} maps to {category.value}")
        
        # Find best category
        if scores:
            best_category = max(scores, key=lambda k: scores[k])
            confidence = min(1.0, scores[best_category])
            return best_category, confidence, evidence
        
        return AlertCategory.UNKNOWN, 0.5, ["No specific category indicators found"]


class SLAManager:
    """Manages SLA deadlines for alerts."""
    
    def __init__(self):
        self.sla_rules: dict[AlertPriority, timedelta] = {
            AlertPriority.CRITICAL: timedelta(minutes=15),
            AlertPriority.HIGH: timedelta(hours=1),
            AlertPriority.MEDIUM: timedelta(hours=4),
            AlertPriority.LOW: timedelta(hours=24),
            AlertPriority.INFORMATIONAL: timedelta(hours=72),
        }
    
    def set_sla(self, priority: AlertPriority, deadline: timedelta) -> None:
        """Set SLA deadline for a priority level."""
        self.sla_rules[priority] = deadline
    
    def calculate_deadline(self, priority: AlertPriority, created_at: datetime) -> datetime:
        """Calculate SLA deadline for an alert."""
        return created_at + self.sla_rules.get(priority, timedelta(hours=24))
    
    def is_breaching(self, deadline: datetime) -> bool:
        """Check if SLA is breaching."""
        return datetime.utcnow() > deadline
    
    def time_remaining(self, deadline: datetime) -> timedelta:
        """Get time remaining before SLA breach."""
        return deadline - datetime.utcnow()


class TriageAgent(BaseAgent):
    """
    Intelligent Triage Agent for SOC alert prioritization.
    
    Features:
    - Multi-factor priority calculation
    - Alert deduplication and correlation
    - Category classification
    - SLA management
    - Self-learning from analyst feedback
    """
    
    def __init__(self, agent_id: Optional[str] = None):
        capabilities = [
            AgentCapability.ANALYSIS,
            AgentCapability.CLASSIFICATION,
            AgentCapability.CORRELATION,
        ]
        super().__init__(
            agent_type=AgentType.TRIAGE,
            capabilities=capabilities,
            agent_id=agent_id
        )
        
        self.deduplicator = AlertDeduplicator()
        self.priority_calculator = PriorityCalculator()
        self.classifier = AlertClassifier()
        self.sla_manager = SLAManager()
        
        # Triage rules
        self.triage_rules: list[TriageRule] = []
        self._load_default_rules()
        
        # Learning data
        self.feedback_history: list[dict[str, Any]] = []
        self.category_accuracy: dict[AlertCategory, dict[str, int]] = defaultdict(
            lambda: {"correct": 0, "incorrect": 0}
        )
        
        # Recent alerts for correlation
        self.recent_alerts: list[dict[str, Any]] = []
        self.max_recent_alerts = 1000
        
        # Playbook mapping
        self.playbook_mapping: dict[AlertCategory, str] = {
            AlertCategory.MALWARE: "playbook_malware_response",
            AlertCategory.INTRUSION: "playbook_intrusion_response",
            AlertCategory.DATA_EXFILTRATION: "playbook_data_exfil_response",
            AlertCategory.CREDENTIAL_THEFT: "playbook_credential_theft_response",
            AlertCategory.LATERAL_MOVEMENT: "playbook_lateral_movement_response",
            AlertCategory.PRIVILEGE_ESCALATION: "playbook_privilege_escalation_response",
            AlertCategory.RECONNAISSANCE: "playbook_recon_response",
            AlertCategory.DENIAL_OF_SERVICE: "playbook_dos_response",
            AlertCategory.AUTHENTICATION_ANOMALY: "playbook_auth_anomaly_response",
        }
    
    def _load_default_rules(self) -> None:
        """Load default triage rules."""
        default_rules = [
            TriageRule(
                rule_id="rule_critical_asset",
                name="Critical Asset Alert",
                conditions={"asset_tag": "critical"},
                priority_override=AlertPriority.HIGH,
                decision_override=TriageDecision.ESCALATE,
                weight=0.9
            ),
            TriageRule(
                rule_id="rule_known_bad_ip",
                name="Known Malicious IP",
                conditions={"ioc_type": "malicious_ip"},
                priority_override=AlertPriority.HIGH,
                decision_override=TriageDecision.INVESTIGATE,
                weight=0.85
            ),
            TriageRule(
                rule_id="rule_ransomware",
                name="Ransomware Indicator",
                conditions={"category": "ransomware"},
                priority_override=AlertPriority.CRITICAL,
                decision_override=TriageDecision.ESCALATE,
                weight=0.95
            ),
            TriageRule(
                rule_id="rule_repeated_failed_login",
                name="Repeated Failed Logins",
                conditions={"event_type": "failed_login", "count_threshold": 5},
                priority_override=AlertPriority.MEDIUM,
                decision_override=TriageDecision.INVESTIGATE,
                weight=0.7
            ),
            TriageRule(
                rule_id="rule_after_hours",
                name="After Hours Activity",
                conditions={"time_anomaly": "after_hours"},
                priority_override=None,
                decision_override=TriageDecision.INVESTIGATE,
                weight=0.6
            ),
        ]
        self.triage_rules.extend(default_rules)
    
    def _evaluate_rules(self, alert: dict[str, Any]) -> list[tuple[TriageRule, float]]:
        """Evaluate triage rules against an alert."""
        matched_rules = []
        
        for rule in self.triage_rules:
            if not rule.enabled:
                continue
            
            match_score = 0.0
            conditions_met = 0
            total_conditions = len(rule.conditions)
            
            for field, expected in rule.conditions.items():
                actual = alert.get(field)
                if actual == expected:
                    conditions_met += 1
                elif isinstance(expected, str) and isinstance(actual, str):
                    if expected.lower() in actual.lower():
                        conditions_met += 0.5
            
            if total_conditions > 0:
                match_score = conditions_met / total_conditions
            
            if match_score > 0.5:
                weighted_score = match_score * rule.weight * rule.accuracy
                matched_rules.append((rule, weighted_score))
                rule.hit_count += 1
        
        return sorted(matched_rules, key=lambda x: x[1], reverse=True)
    
    def _determine_decision(
        self, 
        priority: AlertPriority,
        category: AlertCategory,
        confidence: float,
        is_duplicate: bool,
        related_count: int,
        matched_rules: list[tuple[TriageRule, float]]
    ) -> TriageDecision:
        """Determine triage decision."""
        # Check for rule-based decision
        if matched_rules:
            top_rule, _ = matched_rules[0]
            if top_rule.decision_override:
                return top_rule.decision_override
        
        # Duplicate handling
        if is_duplicate:
            return TriageDecision.MERGE
        
        # Priority-based decision
        if priority == AlertPriority.CRITICAL:
            return TriageDecision.ESCALATE
        elif priority == AlertPriority.HIGH:
            if confidence >= 0.8:
                return TriageDecision.ESCALATE
            return TriageDecision.INVESTIGATE
        elif priority == AlertPriority.MEDIUM:
            if related_count >= 3:
                return TriageDecision.INVESTIGATE
            return TriageDecision.MONITOR
        elif priority == AlertPriority.LOW:
            if confidence < 0.5:
                return TriageDecision.SUPPRESS
            return TriageDecision.MONITOR
        else:
            return TriageDecision.SUPPRESS
    
    def _select_agent(self, category: AlertCategory, decision: TriageDecision) -> Optional[str]:
        """Select the appropriate agent for handling."""
        agent_mapping = {
            AlertCategory.MALWARE: "threat_intel_agent",
            AlertCategory.INTRUSION: "investigation_agent",
            AlertCategory.DATA_EXFILTRATION: "investigation_agent",
            AlertCategory.CREDENTIAL_THEFT: "investigation_agent",
            AlertCategory.LATERAL_MOVEMENT: "hunting_agent",
            AlertCategory.RECONNAISSANCE: "hunting_agent",
            AlertCategory.FORENSICS: "forensics_agent",
        }
        
        if decision == TriageDecision.AUTO_REMEDIATE:
            return "response_agent"
        elif decision == TriageDecision.ESCALATE:
            return "investigation_agent"
        
        return agent_mapping.get(category)
    
    def _calculate_risk_score(
        self, 
        priority: AlertPriority,
        category: AlertCategory,
        confidence: float,
        affected_assets: list[str]
    ) -> float:
        """Calculate overall risk score."""
        priority_scores = {
            AlertPriority.CRITICAL: 1.0,
            AlertPriority.HIGH: 0.8,
            AlertPriority.MEDIUM: 0.5,
            AlertPriority.LOW: 0.3,
            AlertPriority.INFORMATIONAL: 0.1,
        }
        
        category_multipliers = {
            AlertCategory.MALWARE: 1.2,
            AlertCategory.DATA_EXFILTRATION: 1.3,
            AlertCategory.CREDENTIAL_THEFT: 1.2,
            AlertCategory.INTRUSION: 1.1,
            AlertCategory.PRIVILEGE_ESCALATION: 1.15,
        }
        
        base_score = priority_scores.get(priority, 0.5)
        category_mult = category_multipliers.get(category, 1.0)
        asset_factor = min(1.0 + (len(affected_assets) * 0.1), 1.5)
        
        risk_score = base_score * category_mult * confidence * asset_factor
        return min(1.0, risk_score)
    
    async def triage_alert(self, alert: dict[str, Any]) -> TriagedAlert:
        """Perform full triage on an alert."""
        alert_id = alert.get("alert_id", f"alert_{datetime.utcnow().timestamp()}")
        
        # Check for duplicates
        is_duplicate, duplicate_of = self.deduplicator.check_duplicate(alert, alert_id)
        
        # Find related alerts
        related_alerts = self.deduplicator.find_related_alerts(alert, self.recent_alerts)
        if duplicate_of:
            related_alerts.insert(0, duplicate_of)
        
        # Classify the alert
        category, category_confidence, classification_evidence = self.classifier.classify(alert)
        
        # Calculate priority
        detection_confidence = alert.get("confidence", 0.7)
        threat_intel_score = alert.get("threat_intel_score", 0.0)
        priority, priority_score, priority_reasoning = self.priority_calculator.calculate_priority(
            alert, detection_confidence, threat_intel_score
        )
        
        # Evaluate rules
        matched_rules = self._evaluate_rules(alert)
        
        # Apply rule overrides
        if matched_rules:
            top_rule, _ = matched_rules[0]
            if top_rule.priority_override:
                priority = top_rule.priority_override
                priority_reasoning.append(f"Rule '{top_rule.name}' overrides priority")
        
        # Determine decision
        decision = self._determine_decision(
            priority, category, category_confidence,
            is_duplicate, len(related_alerts), matched_rules
        )
        
        # Select handling agent
        assigned_agent = self._select_agent(category, decision)
        
        # Get suggested playbook
        suggested_playbook = self.playbook_mapping.get(category)
        
        # Calculate SLA deadline
        created_at = alert.get("timestamp", datetime.utcnow())
        if isinstance(created_at, str):
            try:
                created_at = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
            except ValueError:
                created_at = datetime.utcnow()
        sla_deadline = self.sla_manager.calculate_deadline(priority, created_at)
        
        # Extract affected assets
        affected_assets = []
        if alert.get("hostname"):
            affected_assets.append(alert["hostname"])
        if alert.get("source_ip"):
            affected_assets.append(alert["source_ip"])
        if alert.get("destination_ip"):
            affected_assets.append(alert["destination_ip"])
        
        # Calculate risk score
        risk_score = self._calculate_risk_score(
            priority, category, category_confidence, affected_assets
        )
        
        # Combine reasoning
        all_reasoning = priority_reasoning + classification_evidence
        for rule, score in matched_rules[:3]:
            all_reasoning.append(f"Rule '{rule.name}' matched with score {score:.2f}")
        
        # Build enrichments
        enrichments = {
            "priority_score": priority_score,
            "category_confidence": category_confidence,
            "is_duplicate": is_duplicate,
            "matched_rules": [r.name for r, _ in matched_rules],
        }
        
        # Create triaged alert
        triaged = TriagedAlert(
            alert_id=alert_id,
            original_alert=alert,
            priority=priority,
            category=category,
            decision=decision,
            confidence=category_confidence,
            reasoning=all_reasoning,
            related_alerts=related_alerts,
            suggested_playbook=suggested_playbook,
            assigned_agent=assigned_agent,
            triage_timestamp=datetime.utcnow(),
            sla_deadline=sla_deadline,
            enrichments=enrichments,
            mitre_mappings=alert.get("mitre_tactics", []) + alert.get("mitre_techniques", []),
            affected_assets=affected_assets,
            risk_score=risk_score
        )
        
        # Update recent alerts
        self.recent_alerts.append(alert)
        if len(self.recent_alerts) > self.max_recent_alerts:
            self.recent_alerts = self.recent_alerts[-self.max_recent_alerts:]
        
        # Update metrics
        self.metrics["alerts_triaged"] = self.metrics.get("alerts_triaged", 0) + 1
        self.metrics[f"priority_{priority.value}"] = self.metrics.get(f"priority_{priority.value}", 0) + 1
        self.metrics[f"decision_{decision.value}"] = self.metrics.get(f"decision_{decision.value}", 0) + 1
        
        return triaged
    
    async def process(self, input_data: dict[str, Any]) -> AgentResponse:
        """Process triage request."""
        start_time = datetime.utcnow()
        
        try:
            action = input_data.get("action", "triage")
            
            if action == "triage":
                alert = input_data.get("alert", input_data)
                triaged = await self.triage_alert(alert)
                
                result = {
                    "alert_id": triaged.alert_id,
                    "priority": triaged.priority.value,
                    "category": triaged.category.value,
                    "decision": triaged.decision.value,
                    "confidence": triaged.confidence,
                    "risk_score": triaged.risk_score,
                    "reasoning": triaged.reasoning,
                    "related_alerts": triaged.related_alerts,
                    "suggested_playbook": triaged.suggested_playbook,
                    "assigned_agent": triaged.assigned_agent,
                    "sla_deadline": triaged.sla_deadline.isoformat() if triaged.sla_deadline else None,
                    "affected_assets": triaged.affected_assets,
                    "mitre_mappings": triaged.mitre_mappings,
                }
                
                return AgentResponse(
                    agent_id=self.agent_id,
                    agent_type=self.agent_type,
                    status=AgentStatus.SUCCESS,
                    result=result,
                    confidence=triaged.confidence,
                    processing_time=(datetime.utcnow() - start_time).total_seconds(),
                    recommendations=[
                        f"Assigned to {triaged.assigned_agent}" if triaged.assigned_agent else "Manual review recommended",
                        f"Execute playbook: {triaged.suggested_playbook}" if triaged.suggested_playbook else None,
                    ]
                )
            
            elif action == "batch_triage":
                alerts = input_data.get("alerts", [])
                results = []
                for alert in alerts:
                    triaged = await self.triage_alert(alert)
                    results.append({
                        "alert_id": triaged.alert_id,
                        "priority": triaged.priority.value,
                        "decision": triaged.decision.value,
                        "risk_score": triaged.risk_score,
                    })
                
                return AgentResponse(
                    agent_id=self.agent_id,
                    agent_type=self.agent_type,
                    status=AgentStatus.SUCCESS,
                    result={"triaged_alerts": results, "count": len(results)},
                    confidence=0.85,
                    processing_time=(datetime.utcnow() - start_time).total_seconds(),
                )
            
            elif action == "feedback":
                return await self._handle_feedback(input_data)
            
            elif action == "get_stats":
                return AgentResponse(
                    agent_id=self.agent_id,
                    agent_type=self.agent_type,
                    status=AgentStatus.SUCCESS,
                    result=self.get_statistics(),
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
            self.logger.error(f"Triage processing error: {e}")
            return AgentResponse(
                agent_id=self.agent_id,
                agent_type=self.agent_type,
                status=AgentStatus.FAILED,
                result={"error": str(e)},
                confidence=0.0,
                processing_time=(datetime.utcnow() - start_time).total_seconds(),
            )
    
    async def _handle_feedback(self, input_data: dict[str, Any]) -> AgentResponse:
        """Handle analyst feedback for learning."""
        alert_id = input_data.get("alert_id")
        feedback_type = input_data.get("feedback_type")  # correct, incorrect, escalate, dismiss
        correct_priority = input_data.get("correct_priority")
        correct_category = input_data.get("correct_category")
        
        feedback_entry = {
            "alert_id": alert_id,
            "feedback_type": feedback_type,
            "correct_priority": correct_priority,
            "correct_category": correct_category,
            "timestamp": datetime.utcnow().isoformat(),
        }
        self.feedback_history.append(feedback_entry)
        
        # Update category accuracy
        if correct_category:
            try:
                cat = AlertCategory(correct_category)
                if feedback_type == "correct":
                    self.category_accuracy[cat]["correct"] += 1
                else:
                    self.category_accuracy[cat]["incorrect"] += 1
            except ValueError:
                pass
        
        # Update rule accuracy
        if feedback_type == "incorrect":
            for rule in self.triage_rules:
                if rule.hit_count > 0:
                    # Simple decay for inaccurate rules
                    rule.accuracy = max(0.5, rule.accuracy * 0.99)
        
        return AgentResponse(
            agent_id=self.agent_id,
            agent_type=self.agent_type,
            status=AgentStatus.SUCCESS,
            result={"feedback_recorded": True, "alert_id": alert_id},
            confidence=1.0,
            processing_time=0.0,
        )
    
    def get_statistics(self) -> dict[str, Any]:
        """Get triage statistics."""
        total_triaged = self.metrics.get("alerts_triaged", 0)
        
        priority_dist = {
            p.value: self.metrics.get(f"priority_{p.value}", 0)
            for p in AlertPriority
        }
        
        decision_dist = {
            d.value: self.metrics.get(f"decision_{d.value}", 0)
            for d in TriageDecision
        }
        
        rule_stats = [
            {
                "rule_id": r.rule_id,
                "name": r.name,
                "hit_count": r.hit_count,
                "accuracy": r.accuracy,
            }
            for r in self.triage_rules
        ]
        
        return {
            "total_triaged": total_triaged,
            "priority_distribution": priority_dist,
            "decision_distribution": decision_dist,
            "rule_statistics": rule_stats,
            "feedback_count": len(self.feedback_history),
            "recent_alerts_buffer": len(self.recent_alerts),
        }
    
    async def analyze(self, data: dict[str, Any]) -> dict[str, Any]:
        """Analyze alert for triage."""
        response = await self.process({"action": "triage", "alert": data})
        return response.result
    
    def add_triage_rule(self, rule: TriageRule) -> None:
        """Add a new triage rule."""
        self.triage_rules.append(rule)
    
    def set_asset_criticality(self, asset: str, criticality: float) -> None:
        """Set asset criticality for priority calculation."""
        self.priority_calculator.set_asset_criticality(asset, criticality)
    
    def set_user_criticality(self, user: str, criticality: float) -> None:
        """Set user criticality for priority calculation."""
        self.priority_calculator.set_user_criticality(user, criticality)
