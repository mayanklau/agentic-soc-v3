"""
Detection Agent for Agentic SOC Platform
=========================================

Self-learning detection agent with:
- Real-time threat detection using custom SLM
- Signature, anomaly, and behavioral detection
- Automatic rule generation and tuning
- Attack chain correlation via Bead Memory
- MITRE ATT&CK mapping
"""

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Set, Tuple
import asyncio
import hashlib
import json
import re
import uuid

from .base import (
    BaseAgent, AgentFactory, AgentType, AgentState,
    SecurityEvent, Alert, AgentTask, AgentFeedback,
    Severity, Priority, FeedbackType, MessageType,
    AgentMessage, with_memory_context, with_slm_inference, track_metrics
)


@AgentFactory.register(AgentType.DETECTION)
class DetectionAgent(BaseAgent):
    """
    Primary detection agent responsible for:
    - Processing security events in real-time
    - Detecting threats using multiple methods
    - Generating alerts with confidence scores
    - Correlating events into attack chains
    - Self-learning from feedback
    """
    
    def __init__(
        self,
        memory_manager: Optional[Any] = None,
        slm_registry: Optional[Any] = None,
        message_broker: Optional[Any] = None,
        config: Optional[Dict[str, Any]] = None
    ):
        super().__init__(
            agent_type=AgentType.DETECTION,
            memory_manager=memory_manager,
            slm_registry=slm_registry,
            message_broker=message_broker,
            config=config
        )
        
        # Detection state
        self._signature_rules: Dict[str, SignatureRule] = {}
        self._threshold_rules: Dict[str, ThresholdRule] = {}
        self._correlation_rules: Dict[str, CorrelationRule] = {}
        
        # Anomaly detection
        self._baseline_stats: Dict[str, Dict[str, Any]] = {}
        self._anomaly_threshold = self.config.get("anomaly_threshold", 3.0)
        
        # Behavioral analysis
        self._entity_profiles: Dict[str, EntityProfile] = {}
        
        # Attack chain tracking
        self._active_chains: Dict[str, AttackChain] = {}
        self._chain_timeout = timedelta(hours=self.config.get("chain_timeout_hours", 24))
        
        # Detection statistics
        self._detection_counts: Dict[str, int] = {}
        self._rule_performance: Dict[str, RulePerformance] = {}
        
        # MITRE mapping
        self._mitre_mapping = self._load_mitre_mapping()
        
        # Load default rules
        self._load_default_rules()
    
    def _register_capabilities(self) -> None:
        """Register detection-specific capabilities."""
        self.register_tool(
            name="detect_threat",
            func=self.detect_threat,
            description="Run threat detection on a security event"
        )
        self.register_tool(
            name="add_signature",
            func=self.add_signature_rule,
            description="Add a new signature detection rule"
        )
        self.register_tool(
            name="get_attack_chain",
            func=self.get_attack_chain,
            description="Get attack chain by ID"
        )
        self.register_tool(
            name="analyze_baseline",
            func=self.analyze_baseline_deviation,
            description="Analyze deviation from baseline"
        )
        self.register_tool(
            name="get_entity_profile",
            func=self.get_entity_profile,
            description="Get behavioral profile for an entity"
        )
    
    # ========================================================================
    # Core Detection Methods
    # ========================================================================
    
    @track_metrics
    async def process_event(self, event: SecurityEvent) -> Optional[Alert]:
        """
        Process a security event through all detection methods.
        Returns an alert if a threat is detected.
        """
        detections: List[Detection] = []
        
        # 1. Signature-based detection
        sig_detections = await self._signature_detection(event)
        detections.extend(sig_detections)
        
        # 2. Anomaly-based detection
        anomaly_detections = await self._anomaly_detection(event)
        detections.extend(anomaly_detections)
        
        # 3. Behavioral detection
        behavioral_detections = await self._behavioral_detection(event)
        detections.extend(behavioral_detections)
        
        # 4. SLM-based detection
        slm_detections = await self._slm_detection(event)
        detections.extend(slm_detections)
        
        # 5. Correlation detection
        correlation_detections = await self._correlation_detection(event)
        detections.extend(correlation_detections)
        
        # If no detections, update baselines and return
        if not detections:
            await self._update_baselines(event)
            return None
        
        # Combine detections into alert
        alert = await self._create_alert_from_detections(event, detections)
        
        # Correlate with attack chains
        await self._correlate_attack_chain(event, alert)
        
        # Map to MITRE ATT&CK
        self._map_mitre_attack(alert)
        
        # Store detection in memory
        if self.memory_manager:
            await self.memory_manager.store_detection(alert.dict())
        
        return alert
    
    async def process_alert(self, alert: Alert) -> Dict[str, Any]:
        """Process an incoming alert (from other agents)."""
        # Enrich with additional detection context
        if self.memory_manager:
            similar = await self.memory_manager.find_similar_incidents(
                alert.description,
                top_k=5
            )
            alert.additional_fields = alert.additional_fields or {}
            alert.additional_fields["similar_incidents"] = similar
        
        return {"enriched": True, "alert_id": alert.alert_id}
    
    async def execute_task(self, task: AgentTask) -> Dict[str, Any]:
        """Execute a detection task."""
        task_type = task.task_type
        payload = task.payload
        
        if task_type == "detect":
            event = SecurityEvent(**payload.get("event", {}))
            alert = await self.process_event(event)
            return {"alert": alert.dict() if alert else None}
        
        elif task_type == "add_rule":
            rule_type = payload.get("rule_type")
            rule_config = payload.get("rule")
            if rule_type == "signature":
                self.add_signature_rule(rule_config)
            elif rule_type == "threshold":
                self.add_threshold_rule(rule_config)
            elif rule_type == "correlation":
                self.add_correlation_rule(rule_config)
            return {"status": "rule_added"}
        
        elif task_type == "analyze_chain":
            chain_id = payload.get("chain_id")
            chain = self._active_chains.get(chain_id)
            return {"chain": chain.to_dict() if chain else None}
        
        elif task_type == "get_stats":
            return self._get_detection_stats()
        
        else:
            raise ValueError(f"Unknown task type: {task_type}")
    
    # ========================================================================
    # Signature Detection
    # ========================================================================
    
    async def _signature_detection(self, event: SecurityEvent) -> List['Detection']:
        """Run signature-based detection."""
        detections = []
        
        # Build searchable content
        searchable = self._build_searchable_content(event)
        
        for rule_id, rule in self._signature_rules.items():
            if not rule.enabled:
                continue
            
            match = rule.match(searchable)
            if match:
                detection = Detection(
                    method="signature",
                    rule_id=rule_id,
                    rule_name=rule.name,
                    confidence=rule.confidence,
                    severity=rule.severity,
                    description=f"Signature match: {rule.name}",
                    evidence={"pattern": rule.pattern, "matched": match}
                )
                detections.append(detection)
                
                # Update rule statistics
                self._update_rule_stats(rule_id, detected=True)
        
        return detections
    
    def _build_searchable_content(self, event: SecurityEvent) -> str:
        """Build searchable string from event."""
        parts = []
        if event.message:
            parts.append(event.message)
        if event.raw_log:
            parts.append(event.raw_log)
        if event.command_line:
            parts.append(event.command_line)
        if event.file_path:
            parts.append(event.file_path)
        if event.process_name:
            parts.append(event.process_name)
        return " ".join(parts).lower()
    
    # ========================================================================
    # Anomaly Detection
    # ========================================================================
    
    async def _anomaly_detection(self, event: SecurityEvent) -> List['Detection']:
        """Run anomaly-based detection using statistical methods."""
        detections = []
        
        # Define features to analyze
        features = self._extract_numeric_features(event)
        
        for feature_name, value in features.items():
            if feature_name not in self._baseline_stats:
                self._baseline_stats[feature_name] = RunningStats()
            
            stats = self._baseline_stats[feature_name]
            
            # Need enough data for baseline
            if stats.count < 100:
                stats.update(value)
                continue
            
            # Calculate z-score
            z_score = stats.z_score(value)
            
            if abs(z_score) > self._anomaly_threshold:
                detection = Detection(
                    method="anomaly",
                    rule_id=f"anomaly_{feature_name}",
                    rule_name=f"Anomaly: {feature_name}",
                    confidence=min(0.95, abs(z_score) / 10),
                    severity=self._severity_from_zscore(z_score),
                    description=f"Anomalous {feature_name}: z-score {z_score:.2f}",
                    evidence={
                        "feature": feature_name,
                        "value": value,
                        "mean": stats.mean,
                        "std": stats.std,
                        "z_score": z_score
                    }
                )
                detections.append(detection)
            
            # Always update stats
            stats.update(value)
        
        return detections
    
    def _extract_numeric_features(self, event: SecurityEvent) -> Dict[str, float]:
        """Extract numeric features from event for anomaly detection."""
        features = {}
        
        # Message length
        if event.message:
            features["message_length"] = len(event.message)
        
        # Port numbers (unusual ports)
        if event.source_port:
            features["source_port"] = float(event.source_port)
        if event.destination_port:
            features["destination_port"] = float(event.destination_port)
        
        # Command line length (long commands can be suspicious)
        if event.command_line:
            features["command_length"] = len(event.command_line)
            # Count special characters
            features["special_chars"] = len(re.findall(r'[^\w\s]', event.command_line))
        
        # Time-based features
        hour = event.timestamp.hour
        features["hour_of_day"] = float(hour)
        features["is_weekend"] = float(event.timestamp.weekday() >= 5)
        features["is_night"] = float(hour < 6 or hour > 22)
        
        return features
    
    def _severity_from_zscore(self, z_score: float) -> Severity:
        """Convert z-score to severity."""
        abs_z = abs(z_score)
        if abs_z > 6:
            return Severity.CRITICAL
        elif abs_z > 5:
            return Severity.HIGH
        elif abs_z > 4:
            return Severity.MEDIUM
        elif abs_z > 3:
            return Severity.LOW
        else:
            return Severity.INFORMATIONAL
    
    # ========================================================================
    # Behavioral Detection
    # ========================================================================
    
    async def _behavioral_detection(self, event: SecurityEvent) -> List['Detection']:
        """Run behavioral detection based on entity profiles."""
        detections = []
        
        # Identify entities
        entities = self._identify_entities(event)
        
        for entity_type, entity_id in entities:
            profile_key = f"{entity_type}:{entity_id}"
            
            if profile_key not in self._entity_profiles:
                self._entity_profiles[profile_key] = EntityProfile(
                    entity_type=entity_type,
                    entity_id=entity_id
                )
            
            profile = self._entity_profiles[profile_key]
            
            # Check for behavioral anomalies
            anomalies = profile.check_anomalies(event)
            
            for anomaly in anomalies:
                detection = Detection(
                    method="behavioral",
                    rule_id=f"behavioral_{anomaly['type']}",
                    rule_name=f"Behavioral Anomaly: {anomaly['type']}",
                    confidence=anomaly.get("confidence", 0.7),
                    severity=Severity(anomaly.get("severity", "medium")),
                    description=anomaly["description"],
                    evidence={
                        "entity_type": entity_type,
                        "entity_id": entity_id,
                        "anomaly_type": anomaly["type"],
                        "details": anomaly.get("details", {})
                    }
                )
                detections.append(detection)
            
            # Update profile
            profile.update(event)
        
        return detections
    
    def _identify_entities(self, event: SecurityEvent) -> List[Tuple[str, str]]:
        """Identify entities in the event."""
        entities = []
        
        if event.user:
            entities.append(("user", event.user))
        if event.hostname:
            entities.append(("host", event.hostname))
        if event.source_ip:
            entities.append(("ip", event.source_ip))
        
        return entities
    
    # ========================================================================
    # SLM Detection
    # ========================================================================
    
    async def _slm_detection(self, event: SecurityEvent) -> List['Detection']:
        """Run detection using the custom SLM."""
        if not self.slm_registry:
            return []
        
        detections = []
        
        try:
            # Prepare input
            input_text = self._prepare_slm_input(event)
            
            # Get SLM inference
            result = await self._get_slm_inference(event, "classification")
            
            if result and result.get("prediction"):
                confidence = result.get("confidence", 0.5)
                
                # Only create detection if confidence is high enough
                if confidence >= self.config.get("slm_confidence_threshold", 0.7):
                    predicted_severity = result.get("prediction", "medium")
                    
                    # Map prediction to severity
                    severity_map = {
                        "benign": None,
                        "low": Severity.LOW,
                        "medium": Severity.MEDIUM,
                        "high": Severity.HIGH,
                        "critical": Severity.CRITICAL
                    }
                    
                    severity = severity_map.get(predicted_severity)
                    
                    if severity:
                        detection = Detection(
                            method="slm",
                            rule_id="slm_classification",
                            rule_name="SLM Threat Classification",
                            confidence=confidence,
                            severity=severity,
                            description=f"SLM detected {severity.value} severity threat",
                            evidence={
                                "slm_prediction": predicted_severity,
                                "slm_confidence": confidence,
                                "model_version": result.get("model_version")
                            }
                        )
                        detections.append(detection)
        
        except Exception as e:
            self.logger.error(f"SLM detection error: {e}")
        
        return detections
    
    # ========================================================================
    # Correlation Detection
    # ========================================================================
    
    async def _correlation_detection(self, event: SecurityEvent) -> List['Detection']:
        """Run correlation-based detection."""
        detections = []
        
        for rule_id, rule in self._correlation_rules.items():
            if not rule.enabled:
                continue
            
            # Check if event matches any condition
            matched_condition = rule.check_event(event)
            
            if matched_condition is not None:
                # Try to correlate with existing partial matches
                correlation_result = rule.correlate(event, matched_condition)
                
                if correlation_result:
                    detection = Detection(
                        method="correlation",
                        rule_id=rule_id,
                        rule_name=rule.name,
                        confidence=rule.confidence,
                        severity=rule.severity,
                        description=f"Correlation detected: {rule.name}",
                        evidence={
                            "matched_events": correlation_result["event_ids"],
                            "time_window": rule.time_window_seconds,
                            "conditions_matched": correlation_result["conditions_matched"]
                        }
                    )
                    detections.append(detection)
                    
                    self._update_rule_stats(rule_id, detected=True)
        
        return detections
    
    # ========================================================================
    # Attack Chain Correlation
    # ========================================================================
    
    async def _correlate_attack_chain(self, event: SecurityEvent, alert: Alert) -> None:
        """Correlate alert with attack chains (Bead Memory concept)."""
        # Find potential chains to link to
        candidate_chains = []
        
        for chain_id, chain in self._active_chains.items():
            # Check timeout
            if datetime.utcnow() - chain.last_updated > self._chain_timeout:
                continue
            
            # Check correlation keys
            similarity = chain.calculate_similarity(event)
            if similarity > 0.3:
                candidate_chains.append((chain_id, chain, similarity))
        
        # Sort by similarity
        candidate_chains.sort(key=lambda x: x[2], reverse=True)
        
        if candidate_chains:
            # Add to best matching chain
            chain_id, chain, _ = candidate_chains[0]
            chain.add_bead(event, alert)
            alert.attack_chain_id = chain_id
        else:
            # Create new chain
            chain = AttackChain()
            chain.add_bead(event, alert)
            self._active_chains[chain.chain_id] = chain
            alert.attack_chain_id = chain.chain_id
        
        # Check if chain indicates multi-stage attack
        if alert.attack_chain_id:
            chain = self._active_chains[alert.attack_chain_id]
            if chain.is_multi_stage:
                # Escalate to investigation agent
                await self.escalate_to_agent(
                    AgentType.INVESTIGATION,
                    subject="Multi-stage attack detected",
                    payload={
                        "chain_id": chain.chain_id,
                        "chain_data": chain.to_dict(),
                        "alert_id": alert.alert_id
                    },
                    priority=Priority.HIGH
                )
        
        # Store in Bead Memory if available
        if self.memory_manager:
            await self.memory_manager.add_bead(
                event.dict(),
                chain_id=alert.attack_chain_id
            )
    
    # ========================================================================
    # MITRE ATT&CK Mapping
    # ========================================================================
    
    def _load_mitre_mapping(self) -> Dict[str, Dict[str, Any]]:
        """Load MITRE ATT&CK mapping."""
        # Simplified mapping - in production would load from file/API
        return {
            "powershell": {
                "tactics": ["execution", "defense-evasion"],
                "techniques": ["T1059.001", "T1140"]
            },
            "mimikatz": {
                "tactics": ["credential-access"],
                "techniques": ["T1003.001"]
            },
            "psexec": {
                "tactics": ["lateral-movement", "execution"],
                "techniques": ["T1570", "T1021.002"]
            },
            "reg": {
                "tactics": ["persistence", "defense-evasion"],
                "techniques": ["T1547.001", "T1112"]
            },
            "wmic": {
                "tactics": ["execution"],
                "techniques": ["T1047"]
            },
            "certutil": {
                "tactics": ["defense-evasion", "command-and-control"],
                "techniques": ["T1140", "T1105"]
            },
            "bitsadmin": {
                "tactics": ["persistence", "command-and-control"],
                "techniques": ["T1197", "T1105"]
            },
            "rundll32": {
                "tactics": ["defense-evasion"],
                "techniques": ["T1218.011"]
            },
            "mshta": {
                "tactics": ["defense-evasion"],
                "techniques": ["T1218.005"]
            },
            "cscript": {
                "tactics": ["execution"],
                "techniques": ["T1059.005"]
            },
            "ssh": {
                "tactics": ["lateral-movement", "command-and-control"],
                "techniques": ["T1021.004"]
            },
            "ftp": {
                "tactics": ["exfiltration", "command-and-control"],
                "techniques": ["T1048", "T1071.002"]
            }
        }
    
    def _map_mitre_attack(self, alert: Alert) -> None:
        """Map alert to MITRE ATT&CK framework."""
        # Check rule evidence for keywords
        searchable = alert.description.lower()
        
        for event in alert.events:
            if event.command_line:
                searchable += " " + event.command_line.lower()
            if event.process_name:
                searchable += " " + event.process_name.lower()
        
        tactics = set(alert.mitre_tactics)
        techniques = set(alert.mitre_techniques)
        
        for keyword, mapping in self._mitre_mapping.items():
            if keyword in searchable:
                tactics.update(mapping["tactics"])
                techniques.update(mapping["techniques"])
        
        alert.mitre_tactics = list(tactics)
        alert.mitre_techniques = list(techniques)
        
        # Map to kill chain phase
        if "initial-access" in tactics:
            alert.kill_chain_phase = "reconnaissance"
        elif "execution" in tactics or "persistence" in tactics:
            alert.kill_chain_phase = "weaponization"
        elif "credential-access" in tactics:
            alert.kill_chain_phase = "exploitation"
        elif "lateral-movement" in tactics:
            alert.kill_chain_phase = "installation"
        elif "exfiltration" in tactics:
            alert.kill_chain_phase = "actions"
    
    # ========================================================================
    # Alert Generation
    # ========================================================================
    
    async def _create_alert_from_detections(
        self,
        event: SecurityEvent,
        detections: List['Detection']
    ) -> Alert:
        """Create an alert from multiple detections."""
        # Aggregate confidence and severity
        max_severity = max(d.severity for d in detections)
        avg_confidence = sum(d.confidence for d in detections) / len(detections)
        
        # Build description
        detection_methods = list(set(d.method for d in detections))
        detection_rules = [d.rule_name for d in detections]
        
        description = f"Detected via {', '.join(detection_methods)}. "
        description += f"Rules triggered: {', '.join(detection_rules[:3])}"
        if len(detection_rules) > 3:
            description += f" (+{len(detection_rules) - 3} more)"
        
        # Build IOCs
        iocs: Dict[str, List[str]] = {}
        if event.source_ip:
            iocs.setdefault("ip", []).append(event.source_ip)
        if event.destination_ip:
            iocs.setdefault("ip", []).append(event.destination_ip)
        if event.user:
            iocs.setdefault("user", []).append(event.user)
        if event.hostname:
            iocs.setdefault("hostname", []).append(event.hostname)
        
        # Extract IOCs from event
        if event.iocs:
            for ioc_type, values in event.iocs.items():
                iocs.setdefault(ioc_type, []).extend(values)
        
        # Create alert
        alert = Alert(
            title=f"Security Alert: {detections[0].rule_name}",
            description=description,
            severity=max_severity,
            priority=self.calculate_priority(max_severity),
            confidence=avg_confidence,
            source_agent=self.agent_type,
            detection_rule=detections[0].rule_id,
            events=[event],
            event_ids=[event.event_id],
            iocs=iocs,
            mitre_tactics=event.mitre_tactics,
            mitre_techniques=event.mitre_techniques
        )
        
        # Add detection details
        alert.additional_fields = {
            "detections": [d.to_dict() for d in detections],
            "detection_methods": detection_methods
        }
        
        return alert
    
    # ========================================================================
    # Baseline Management
    # ========================================================================
    
    async def _update_baselines(self, event: SecurityEvent) -> None:
        """Update baseline statistics from non-malicious event."""
        features = self._extract_numeric_features(event)
        
        for feature_name, value in features.items():
            if feature_name not in self._baseline_stats:
                self._baseline_stats[feature_name] = RunningStats()
            self._baseline_stats[feature_name].update(value)
    
    # ========================================================================
    # Rule Management
    # ========================================================================
    
    def add_signature_rule(self, rule_config: Dict[str, Any]) -> str:
        """Add a new signature detection rule."""
        rule = SignatureRule(**rule_config)
        self._signature_rules[rule.rule_id] = rule
        self._rule_performance[rule.rule_id] = RulePerformance(rule_id=rule.rule_id)
        return rule.rule_id
    
    def add_threshold_rule(self, rule_config: Dict[str, Any]) -> str:
        """Add a threshold detection rule."""
        rule = ThresholdRule(**rule_config)
        self._threshold_rules[rule.rule_id] = rule
        self._rule_performance[rule.rule_id] = RulePerformance(rule_id=rule.rule_id)
        return rule.rule_id
    
    def add_correlation_rule(self, rule_config: Dict[str, Any]) -> str:
        """Add a correlation detection rule."""
        rule = CorrelationRule(**rule_config)
        self._correlation_rules[rule.rule_id] = rule
        self._rule_performance[rule.rule_id] = RulePerformance(rule_id=rule.rule_id)
        return rule.rule_id
    
    def _update_rule_stats(self, rule_id: str, detected: bool = False) -> None:
        """Update rule performance statistics."""
        if rule_id in self._rule_performance:
            perf = self._rule_performance[rule_id]
            perf.total_matches += 1 if detected else 0
            perf.last_match = datetime.utcnow() if detected else perf.last_match
    
    def _load_default_rules(self) -> None:
        """Load default detection rules."""
        # Signature rules
        default_signatures = [
            {
                "name": "PowerShell Encoded Command",
                "pattern": r"-enc\w*\s+[A-Za-z0-9+/=]{50,}",
                "severity": "high",
                "confidence": 0.85
            },
            {
                "name": "Mimikatz Execution",
                "pattern": r"mimikatz|sekurlsa|logonpasswords|kerberos::list",
                "severity": "critical",
                "confidence": 0.95
            },
            {
                "name": "Suspicious Download",
                "pattern": r"curl.*\|.*sh|wget.*\|.*bash|certutil.*urlcache.*-f",
                "severity": "high",
                "confidence": 0.8
            },
            {
                "name": "Ransomware Extension",
                "pattern": r"\.(encrypted|locked|crypto|crypt|locky|cerber|wannacry|petya)$",
                "severity": "critical",
                "confidence": 0.9
            },
            {
                "name": "Lateral Movement - PsExec",
                "pattern": r"psexec.*\\\\|\\\\.*\$.*cmd",
                "severity": "high",
                "confidence": 0.85
            },
            {
                "name": "Credential Dumping",
                "pattern": r"procdump.*lsass|comsvcs\.dll.*minidump|ntdsutil",
                "severity": "critical",
                "confidence": 0.9
            },
            {
                "name": "Reverse Shell",
                "pattern": r"bash\s+-i\s+>&|nc\s+-e|python.*socket.*connect|powershell.*-nop.*-c.*iex",
                "severity": "critical",
                "confidence": 0.9
            }
        ]
        
        for sig in default_signatures:
            self.add_signature_rule(sig)
        
        # Correlation rules
        default_correlations = [
            {
                "name": "Brute Force Attack",
                "conditions": [
                    {"field": "event_type", "value": "authentication_failure"}
                ],
                "correlation_key": "source_ip",
                "time_window_seconds": 300,
                "min_matches": 5,
                "severity": "high",
                "confidence": 0.85
            },
            {
                "name": "Reconnaissance Activity",
                "conditions": [
                    {"field": "event_type", "value": "command_execution"},
                    {"field": "command_line", "pattern": "whoami|ipconfig|netstat|net user|systeminfo"}
                ],
                "correlation_key": "user",
                "time_window_seconds": 600,
                "min_matches": 3,
                "severity": "medium",
                "confidence": 0.7
            }
        ]
        
        for corr in default_correlations:
            self.add_correlation_rule(corr)
    
    # ========================================================================
    # Learning
    # ========================================================================
    
    async def _apply_learning(self, feedback_batch: List[AgentFeedback]) -> None:
        """Apply learning from feedback to improve detection."""
        for feedback in feedback_batch:
            if feedback.feedback_type == FeedbackType.FALSE_POSITIVE:
                # Reduce confidence for the rule
                if feedback.alert_id:
                    rule_id = self._get_rule_for_alert(feedback.alert_id)
                    if rule_id:
                        self._adjust_rule_confidence(rule_id, -0.05)
            
            elif feedback.feedback_type == FeedbackType.FALSE_NEGATIVE:
                # Try to generate new rule from the missed event
                if feedback.event_id:
                    await self._generate_rule_from_feedback(feedback)
            
            elif feedback.feedback_type == FeedbackType.TRUE_POSITIVE:
                # Increase confidence
                if feedback.alert_id:
                    rule_id = self._get_rule_for_alert(feedback.alert_id)
                    if rule_id:
                        self._adjust_rule_confidence(rule_id, 0.01)
        
        # Check for rules to disable
        self._check_rule_health()
    
    def _get_rule_for_alert(self, alert_id: str) -> Optional[str]:
        """Get rule ID that generated an alert."""
        # Would need to lookup in storage
        return None
    
    def _adjust_rule_confidence(self, rule_id: str, delta: float) -> None:
        """Adjust rule confidence score."""
        if rule_id in self._signature_rules:
            rule = self._signature_rules[rule_id]
            rule.confidence = max(0.1, min(1.0, rule.confidence + delta))
        elif rule_id in self._correlation_rules:
            rule = self._correlation_rules[rule_id]
            rule.confidence = max(0.1, min(1.0, rule.confidence + delta))
    
    async def _generate_rule_from_feedback(self, feedback: AgentFeedback) -> None:
        """Attempt to generate a new rule from a false negative."""
        if not feedback.correct_output:
            return
        
        # Get the original event
        event_data = feedback.correct_output.get("event", {})
        if not event_data:
            return
        
        # Try to extract patterns
        if "command_line" in event_data:
            cmd = event_data["command_line"]
            # Extract key terms for signature
            terms = re.findall(r'\b[a-zA-Z]{4,}\b', cmd)
            if terms:
                pattern = "|".join(terms[:3])
                self.add_signature_rule({
                    "name": f"Auto-generated: {feedback.feedback_id[:8]}",
                    "pattern": pattern,
                    "severity": "medium",
                    "confidence": 0.6  # Start with lower confidence
                })
                self.logger.info(f"Generated new rule from feedback: {pattern}")
    
    def _check_rule_health(self) -> None:
        """Check and disable poorly performing rules."""
        for rule_id, perf in self._rule_performance.items():
            if perf.total_matches >= 10:
                precision = perf.true_positives / (perf.true_positives + perf.false_positives + 0.001)
                if precision < 0.3:
                    # Disable rule
                    if rule_id in self._signature_rules:
                        self._signature_rules[rule_id].enabled = False
                        self.logger.warning(f"Disabled poorly performing rule: {rule_id}")
    
    # ========================================================================
    # Utility Methods
    # ========================================================================
    
    def _get_detection_stats(self) -> Dict[str, Any]:
        """Get detection statistics."""
        return {
            "signature_rules": len(self._signature_rules),
            "correlation_rules": len(self._correlation_rules),
            "active_chains": len(self._active_chains),
            "entity_profiles": len(self._entity_profiles),
            "detection_counts": dict(self._detection_counts),
            "rule_performance": {
                k: v.to_dict() for k, v in self._rule_performance.items()
            }
        }
    
    async def detect_threat(self, event_data: Dict[str, Any]) -> Dict[str, Any]:
        """Tool: Run threat detection on an event."""
        event = SecurityEvent(**event_data)
        alert = await self.process_event(event)
        return {"alert": alert.dict() if alert else None}
    
    async def analyze_baseline_deviation(
        self,
        feature: str,
        value: float
    ) -> Dict[str, Any]:
        """Tool: Analyze deviation from baseline."""
        if feature not in self._baseline_stats:
            return {"error": "Feature not in baseline"}
        
        stats = self._baseline_stats[feature]
        z_score = stats.z_score(value)
        
        return {
            "feature": feature,
            "value": value,
            "mean": stats.mean,
            "std": stats.std,
            "z_score": z_score,
            "is_anomaly": abs(z_score) > self._anomaly_threshold
        }
    
    async def get_attack_chain(self, chain_id: str) -> Optional[Dict[str, Any]]:
        """Tool: Get attack chain details."""
        chain = self._active_chains.get(chain_id)
        return chain.to_dict() if chain else None
    
    async def get_entity_profile(
        self,
        entity_type: str,
        entity_id: str
    ) -> Optional[Dict[str, Any]]:
        """Tool: Get behavioral profile for an entity."""
        profile_key = f"{entity_type}:{entity_id}"
        profile = self._entity_profiles.get(profile_key)
        return profile.to_dict() if profile else None


# ============================================================================
# Supporting Classes
# ============================================================================

@dataclass
class Detection:
    """A single detection result."""
    method: str
    rule_id: str
    rule_name: str
    confidence: float
    severity: Severity
    description: str
    evidence: Dict[str, Any] = field(default_factory=dict)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "method": self.method,
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "confidence": self.confidence,
            "severity": self.severity.value,
            "description": self.description,
            "evidence": self.evidence
        }


@dataclass
class SignatureRule:
    """Signature detection rule."""
    name: str
    pattern: str
    severity: str = "medium"
    confidence: float = 0.7
    enabled: bool = True
    rule_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    
    def __post_init__(self):
        self._compiled = re.compile(self.pattern, re.IGNORECASE)
        self.severity = Severity(self.severity) if isinstance(self.severity, str) else self.severity
    
    def match(self, content: str) -> Optional[str]:
        """Check if content matches the signature."""
        match = self._compiled.search(content)
        return match.group(0) if match else None


@dataclass
class ThresholdRule:
    """Threshold-based detection rule."""
    name: str
    field: str
    operator: str
    threshold: float
    severity: str = "medium"
    confidence: float = 0.7
    enabled: bool = True
    rule_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    
    def __post_init__(self):
        self.severity = Severity(self.severity) if isinstance(self.severity, str) else self.severity
    
    def check(self, value: float) -> bool:
        """Check if value exceeds threshold."""
        ops = {
            "gt": lambda v, t: v > t,
            "gte": lambda v, t: v >= t,
            "lt": lambda v, t: v < t,
            "lte": lambda v, t: v <= t,
            "eq": lambda v, t: v == t
        }
        return ops.get(self.operator, lambda v, t: False)(value, self.threshold)


@dataclass
class CorrelationRule:
    """Multi-event correlation rule."""
    name: str
    conditions: List[Dict[str, Any]]
    correlation_key: str
    time_window_seconds: int = 300
    min_matches: int = 2
    severity: str = "medium"
    confidence: float = 0.7
    enabled: bool = True
    rule_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    
    # Partial matches tracking
    _partial_matches: Dict[str, List[Dict]] = field(default_factory=dict)
    
    def __post_init__(self):
        self.severity = Severity(self.severity) if isinstance(self.severity, str) else self.severity
        self._partial_matches = {}
    
    def check_event(self, event: SecurityEvent) -> Optional[int]:
        """Check if event matches any condition."""
        for i, condition in enumerate(self.conditions):
            if self._match_condition(event, condition):
                return i
        return None
    
    def _match_condition(self, event: SecurityEvent, condition: Dict) -> bool:
        """Check if event matches a single condition."""
        field_name = condition.get("field")
        expected_value = condition.get("value")
        pattern = condition.get("pattern")
        
        actual_value = getattr(event, field_name, None)
        if actual_value is None:
            actual_value = event.additional_fields.get(field_name)
        
        if actual_value is None:
            return False
        
        if expected_value:
            return str(actual_value).lower() == str(expected_value).lower()
        elif pattern:
            return bool(re.search(pattern, str(actual_value), re.IGNORECASE))
        
        return False
    
    def correlate(self, event: SecurityEvent, condition_index: int) -> Optional[Dict]:
        """Try to correlate with existing partial matches."""
        # Get correlation key value
        key_value = getattr(event, self.correlation_key, None)
        if key_value is None:
            key_value = event.additional_fields.get(self.correlation_key)
        
        if key_value is None:
            return None
        
        key = f"{self.rule_id}:{key_value}"
        
        if key not in self._partial_matches:
            self._partial_matches[key] = []
        
        # Clean old matches
        cutoff = datetime.utcnow() - timedelta(seconds=self.time_window_seconds)
        self._partial_matches[key] = [
            m for m in self._partial_matches[key]
            if datetime.fromisoformat(m["timestamp"]) > cutoff
        ]
        
        # Add current match
        self._partial_matches[key].append({
            "event_id": event.event_id,
            "condition_index": condition_index,
            "timestamp": event.timestamp.isoformat()
        })
        
        # Check if correlation threshold met
        if len(self._partial_matches[key]) >= self.min_matches:
            result = {
                "event_ids": [m["event_id"] for m in self._partial_matches[key]],
                "conditions_matched": [m["condition_index"] for m in self._partial_matches[key]]
            }
            self._partial_matches[key] = []  # Reset
            return result
        
        return None


class RunningStats:
    """Online calculation of mean and variance using Welford's algorithm."""
    
    def __init__(self):
        self.count = 0
        self.mean = 0.0
        self._m2 = 0.0
    
    def update(self, value: float) -> None:
        """Add a new value."""
        self.count += 1
        delta = value - self.mean
        self.mean += delta / self.count
        delta2 = value - self.mean
        self._m2 += delta * delta2
    
    @property
    def variance(self) -> float:
        """Get sample variance."""
        if self.count < 2:
            return 0.0
        return self._m2 / (self.count - 1)
    
    @property
    def std(self) -> float:
        """Get standard deviation."""
        return self.variance ** 0.5
    
    def z_score(self, value: float) -> float:
        """Calculate z-score for a value."""
        if self.std == 0:
            return 0.0
        return (value - self.mean) / self.std


@dataclass
class EntityProfile:
    """Behavioral profile for an entity (user, host, IP)."""
    entity_type: str
    entity_id: str
    created_at: datetime = field(default_factory=datetime.utcnow)
    last_seen: datetime = field(default_factory=datetime.utcnow)
    observation_count: int = 0
    
    # Behavioral patterns
    active_hours: Dict[int, int] = field(default_factory=dict)
    active_days: Dict[int, int] = field(default_factory=dict)
    destinations: Dict[str, int] = field(default_factory=dict)
    protocols: Dict[str, int] = field(default_factory=dict)
    processes: Dict[str, int] = field(default_factory=dict)
    
    def update(self, event: SecurityEvent) -> None:
        """Update profile with new event."""
        self.observation_count += 1
        self.last_seen = datetime.utcnow()
        
        # Update time patterns
        hour = event.timestamp.hour
        day = event.timestamp.weekday()
        self.active_hours[hour] = self.active_hours.get(hour, 0) + 1
        self.active_days[day] = self.active_days.get(day, 0) + 1
        
        # Update destinations
        if event.destination_ip:
            self.destinations[event.destination_ip] = self.destinations.get(event.destination_ip, 0) + 1
        
        # Update protocols
        if event.protocol:
            self.protocols[event.protocol] = self.protocols.get(event.protocol, 0) + 1
        
        # Update processes
        if event.process_name:
            self.processes[event.process_name] = self.processes.get(event.process_name, 0) + 1
    
    def check_anomalies(self, event: SecurityEvent) -> List[Dict[str, Any]]:
        """Check for behavioral anomalies."""
        anomalies = []
        
        if self.observation_count < 50:
            return anomalies
        
        # Check unusual time
        hour = event.timestamp.hour
        hour_freq = self.active_hours.get(hour, 0) / max(self.observation_count, 1)
        if hour_freq < 0.01:  # Less than 1% of activity at this hour
            anomalies.append({
                "type": "unusual_time",
                "description": f"Activity at unusual hour ({hour}:00) for {self.entity_type} {self.entity_id}",
                "confidence": 0.7,
                "severity": "low",
                "details": {"hour": hour, "normal_frequency": hour_freq}
            })
        
        # Check new destination
        if event.destination_ip and event.destination_ip not in self.destinations:
            anomalies.append({
                "type": "new_destination",
                "description": f"First connection to {event.destination_ip} from {self.entity_type} {self.entity_id}",
                "confidence": 0.6,
                "severity": "low",
                "details": {"destination": event.destination_ip}
            })
        
        # Check new process
        if event.process_name and event.process_name not in self.processes:
            anomalies.append({
                "type": "new_process",
                "description": f"First execution of {event.process_name} by {self.entity_type} {self.entity_id}",
                "confidence": 0.65,
                "severity": "medium",
                "details": {"process": event.process_name}
            })
        
        return anomalies
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "entity_type": self.entity_type,
            "entity_id": self.entity_id,
            "created_at": self.created_at.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "observation_count": self.observation_count,
            "active_hours": dict(self.active_hours),
            "active_days": dict(self.active_days),
            "top_destinations": sorted(self.destinations.items(), key=lambda x: -x[1])[:10],
            "top_processes": sorted(self.processes.items(), key=lambda x: -x[1])[:10]
        }


@dataclass
class AttackChain:
    """Attack chain (Bead Memory implementation)."""
    chain_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    created_at: datetime = field(default_factory=datetime.utcnow)
    last_updated: datetime = field(default_factory=datetime.utcnow)
    
    # Beads (events/alerts in the chain)
    beads: List[Dict[str, Any]] = field(default_factory=list)
    
    # Correlation keys
    source_ips: Set[str] = field(default_factory=set)
    destination_ips: Set[str] = field(default_factory=set)
    users: Set[str] = field(default_factory=set)
    hosts: Set[str] = field(default_factory=set)
    
    # MITRE tracking
    tactics: Set[str] = field(default_factory=set)
    techniques: Set[str] = field(default_factory=set)
    
    # Severity tracking
    max_severity: Severity = Severity.INFORMATIONAL
    
    def add_bead(self, event: SecurityEvent, alert: Alert) -> None:
        """Add a new bead to the chain."""
        bead = {
            "event_id": event.event_id,
            "alert_id": alert.alert_id,
            "timestamp": event.timestamp.isoformat(),
            "severity": alert.severity.value
        }
        self.beads.append(bead)
        self.last_updated = datetime.utcnow()
        
        # Update correlation keys
        if event.source_ip:
            self.source_ips.add(event.source_ip)
        if event.destination_ip:
            self.destination_ips.add(event.destination_ip)
        if event.user:
            self.users.add(event.user)
        if event.hostname:
            self.hosts.add(event.hostname)
        
        # Update MITRE
        self.tactics.update(alert.mitre_tactics)
        self.techniques.update(alert.mitre_techniques)
        
        # Update severity
        severity_order = [Severity.INFORMATIONAL, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
        if severity_order.index(alert.severity) > severity_order.index(self.max_severity):
            self.max_severity = alert.severity
    
    def calculate_similarity(self, event: SecurityEvent) -> float:
        """Calculate similarity score with an event."""
        score = 0.0
        
        # IP overlap
        if event.source_ip and event.source_ip in self.source_ips:
            score += 0.3
        if event.destination_ip and event.destination_ip in self.destination_ips:
            score += 0.2
        
        # User overlap
        if event.user and event.user in self.users:
            score += 0.3
        
        # Host overlap
        if event.hostname and event.hostname in self.hosts:
            score += 0.2
        
        return min(1.0, score)
    
    @property
    def is_multi_stage(self) -> bool:
        """Check if chain represents a multi-stage attack."""
        return len(self.beads) >= 3 and len(self.tactics) >= 2
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "chain_id": self.chain_id,
            "created_at": self.created_at.isoformat(),
            "last_updated": self.last_updated.isoformat(),
            "bead_count": len(self.beads),
            "beads": self.beads,
            "source_ips": list(self.source_ips),
            "destination_ips": list(self.destination_ips),
            "users": list(self.users),
            "hosts": list(self.hosts),
            "tactics": list(self.tactics),
            "techniques": list(self.techniques),
            "max_severity": self.max_severity.value,
            "is_multi_stage": self.is_multi_stage
        }


@dataclass
class RulePerformance:
    """Performance tracking for a detection rule."""
    rule_id: str
    total_matches: int = 0
    true_positives: int = 0
    false_positives: int = 0
    last_match: Optional[datetime] = None
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "total_matches": self.total_matches,
            "true_positives": self.true_positives,
            "false_positives": self.false_positives,
            "precision": self.true_positives / (self.true_positives + self.false_positives + 0.001),
            "last_match": self.last_match.isoformat() if self.last_match else None
        }
