"""
Self-Learning Detection Engine
==============================
Core detection engine with:
- Rule-based detection
- ML-based anomaly detection
- Behavioral analysis
- Online learning with feedback loops
- Automatic rule generation
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Set, Tuple, Union
import asyncio
import hashlib
import json
import logging
import math
import re
from collections import defaultdict
from pathlib import Path

import numpy as np

logger = logging.getLogger(__name__)


# =============================================================================
# DETECTION TYPES AND CONFIGURATIONS
# =============================================================================

class DetectionType(str, Enum):
    SIGNATURE = "signature"
    ANOMALY = "anomaly"
    BEHAVIORAL = "behavioral"
    STATISTICAL = "statistical"
    ML_BASED = "ml_based"
    CORRELATION = "correlation"
    THREAT_INTEL = "threat_intel"


class AlertSeverity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class FeedbackType(str, Enum):
    TRUE_POSITIVE = "true_positive"
    FALSE_POSITIVE = "false_positive"
    TRUE_NEGATIVE = "true_negative"
    FALSE_NEGATIVE = "false_negative"
    ESCALATED = "escalated"
    DISMISSED = "dismissed"


@dataclass
class DetectionResult:
    """Result from a detection rule/model"""
    rule_id: str
    rule_name: str
    detection_type: DetectionType
    matched: bool
    confidence: float
    severity: AlertSeverity
    description: str
    mitre_tactic: Optional[str] = None
    mitre_technique: Optional[str] = None
    evidence: Dict[str, Any] = field(default_factory=dict)
    timestamp: datetime = field(default_factory=datetime.utcnow)
    event_ids: List[str] = field(default_factory=list)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "detection_type": self.detection_type.value,
            "matched": self.matched,
            "confidence": self.confidence,
            "severity": self.severity.value,
            "description": self.description,
            "mitre_tactic": self.mitre_tactic,
            "mitre_technique": self.mitre_technique,
            "evidence": self.evidence,
            "timestamp": self.timestamp.isoformat(),
            "event_ids": self.event_ids,
        }


@dataclass
class LearningFeedback:
    """Feedback for detection learning"""
    detection_id: str
    rule_id: str
    feedback_type: FeedbackType
    analyst_notes: Optional[str] = None
    corrected_severity: Optional[AlertSeverity] = None
    timestamp: datetime = field(default_factory=datetime.utcnow)
    event_context: Dict[str, Any] = field(default_factory=dict)


# =============================================================================
# DETECTION RULES
# =============================================================================

@dataclass
class DetectionRule:
    """Base detection rule"""
    id: str
    name: str
    description: str
    detection_type: DetectionType
    severity: AlertSeverity
    enabled: bool = True
    mitre_tactic: Optional[str] = None
    mitre_technique: Optional[str] = None
    tags: Set[str] = field(default_factory=set)
    
    # Learning metrics
    true_positives: int = 0
    false_positives: int = 0
    total_matches: int = 0
    confidence_adjustment: float = 0.0
    last_matched: Optional[datetime] = None
    created_at: datetime = field(default_factory=datetime.utcnow)
    updated_at: datetime = field(default_factory=datetime.utcnow)
    
    @property
    def precision(self) -> float:
        """Calculate precision from feedback"""
        total = self.true_positives + self.false_positives
        if total == 0:
            return 1.0
        return self.true_positives / total
    
    @property
    def effective_confidence(self) -> float:
        """Get confidence adjusted by learning"""
        base_confidence = self.precision
        return max(0.1, min(1.0, base_confidence + self.confidence_adjustment))
    
    def record_match(self):
        """Record a rule match"""
        self.total_matches += 1
        self.last_matched = datetime.utcnow()
        self.updated_at = datetime.utcnow()
    
    def apply_feedback(self, feedback: LearningFeedback):
        """Apply analyst feedback to adjust rule"""
        if feedback.feedback_type == FeedbackType.TRUE_POSITIVE:
            self.true_positives += 1
            self.confidence_adjustment += 0.01
        elif feedback.feedback_type == FeedbackType.FALSE_POSITIVE:
            self.false_positives += 1
            self.confidence_adjustment -= 0.05
        elif feedback.feedback_type == FeedbackType.ESCALATED:
            self.true_positives += 1
            self.confidence_adjustment += 0.02
        elif feedback.feedback_type == FeedbackType.DISMISSED:
            self.false_positives += 1
            self.confidence_adjustment -= 0.03
        
        self.confidence_adjustment = max(-0.5, min(0.5, self.confidence_adjustment))
        self.updated_at = datetime.utcnow()


class SignatureRule(DetectionRule):
    """Signature/pattern-based detection rule"""
    
    def __init__(
        self,
        id: str,
        name: str,
        description: str,
        pattern: str,
        pattern_type: str = "regex",
        fields: List[str] = None,
        severity: AlertSeverity = AlertSeverity.MEDIUM,
        **kwargs
    ):
        super().__init__(
            id=id,
            name=name,
            description=description,
            detection_type=DetectionType.SIGNATURE,
            severity=severity,
            **kwargs
        )
        self.pattern = pattern
        self.pattern_type = pattern_type
        self.fields = fields or ["message", "raw"]
        self._compiled_pattern = None
        
        if pattern_type == "regex":
            self._compiled_pattern = re.compile(pattern, re.IGNORECASE)
    
    def match(self, event: Dict[str, Any]) -> Optional[DetectionResult]:
        """Check if event matches the signature"""
        for field in self.fields:
            value = event.get(field, "")
            if not value:
                continue
            
            matched = False
            if self.pattern_type == "regex" and self._compiled_pattern:
                matched = bool(self._compiled_pattern.search(str(value)))
            elif self.pattern_type == "contains":
                matched = self.pattern.lower() in str(value).lower()
            elif self.pattern_type == "exact":
                matched = self.pattern == str(value)
            
            if matched:
                self.record_match()
                return DetectionResult(
                    rule_id=self.id,
                    rule_name=self.name,
                    detection_type=self.detection_type,
                    matched=True,
                    confidence=self.effective_confidence,
                    severity=self.severity,
                    description=self.description,
                    mitre_tactic=self.mitre_tactic,
                    mitre_technique=self.mitre_technique,
                    evidence={
                        "matched_field": field,
                        "matched_value": value[:500],
                        "pattern": self.pattern,
                    },
                    event_ids=[event.get("id", "unknown")],
                )
        
        return None


class ThresholdRule(DetectionRule):
    """Threshold-based detection rule"""
    
    def __init__(
        self,
        id: str,
        name: str,
        description: str,
        field: str,
        operator: str,  # gt, lt, gte, lte, eq
        threshold: float,
        severity: AlertSeverity = AlertSeverity.MEDIUM,
        **kwargs
    ):
        super().__init__(
            id=id,
            name=name,
            description=description,
            detection_type=DetectionType.STATISTICAL,
            severity=severity,
            **kwargs
        )
        self.field = field
        self.operator = operator
        self.threshold = threshold
        
        # Adaptive threshold
        self.values_history: List[float] = []
        self.max_history = 1000
        self.adaptive_enabled = True
    
    def match(self, event: Dict[str, Any]) -> Optional[DetectionResult]:
        """Check if event exceeds threshold"""
        value = event.get(self.field)
        if value is None:
            return None
        
        try:
            value = float(value)
        except (ValueError, TypeError):
            return None
        
        # Track values for adaptive threshold
        self.values_history.append(value)
        if len(self.values_history) > self.max_history:
            self.values_history.pop(0)
        
        # Get effective threshold (possibly adapted)
        effective_threshold = self._get_effective_threshold()
        
        # Check threshold
        matched = False
        if self.operator == "gt":
            matched = value > effective_threshold
        elif self.operator == "lt":
            matched = value < effective_threshold
        elif self.operator == "gte":
            matched = value >= effective_threshold
        elif self.operator == "lte":
            matched = value <= effective_threshold
        elif self.operator == "eq":
            matched = value == effective_threshold
        
        if matched:
            self.record_match()
            return DetectionResult(
                rule_id=self.id,
                rule_name=self.name,
                detection_type=self.detection_type,
                matched=True,
                confidence=self.effective_confidence,
                severity=self.severity,
                description=self.description,
                mitre_tactic=self.mitre_tactic,
                mitre_technique=self.mitre_technique,
                evidence={
                    "field": self.field,
                    "value": value,
                    "threshold": effective_threshold,
                    "operator": self.operator,
                },
                event_ids=[event.get("id", "unknown")],
            )
        
        return None
    
    def _get_effective_threshold(self) -> float:
        """Get threshold, potentially adapted based on history"""
        if not self.adaptive_enabled or len(self.values_history) < 100:
            return self.threshold
        
        # Use percentile-based adaptive threshold
        values = np.array(self.values_history)
        mean = np.mean(values)
        std = np.std(values)
        
        if self.operator in ["gt", "gte"]:
            # For "greater than", use mean + 2*std as dynamic threshold
            adaptive = mean + 2 * std
            return max(self.threshold, adaptive)
        elif self.operator in ["lt", "lte"]:
            # For "less than", use mean - 2*std
            adaptive = mean - 2 * std
            return min(self.threshold, adaptive)
        
        return self.threshold


class CorrelationRule(DetectionRule):
    """Correlation-based detection rule (multiple conditions)"""
    
    def __init__(
        self,
        id: str,
        name: str,
        description: str,
        conditions: List[Dict[str, Any]],
        correlation_window_seconds: int = 300,
        min_matches: int = 2,
        severity: AlertSeverity = AlertSeverity.HIGH,
        **kwargs
    ):
        super().__init__(
            id=id,
            name=name,
            description=description,
            detection_type=DetectionType.CORRELATION,
            severity=severity,
            **kwargs
        )
        self.conditions = conditions
        self.correlation_window = timedelta(seconds=correlation_window_seconds)
        self.min_matches = min_matches
        
        # Track partial matches
        self.partial_matches: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    
    def match(self, event: Dict[str, Any]) -> Optional[DetectionResult]:
        """Check if event contributes to correlation"""
        # Find correlation key (e.g., by source IP or user)
        correlation_key = self._get_correlation_key(event)
        if not correlation_key:
            return None
        
        # Check which conditions this event matches
        matched_conditions = []
        for i, condition in enumerate(self.conditions):
            if self._check_condition(event, condition):
                matched_conditions.append(i)
        
        if not matched_conditions:
            return None
        
        # Add to partial matches
        now = datetime.utcnow()
        for cond_idx in matched_conditions:
            self.partial_matches[correlation_key].append({
                "condition_idx": cond_idx,
                "event": event,
                "timestamp": now,
            })
        
        # Clean old matches
        self._cleanup_old_matches(correlation_key, now)
        
        # Check if we have enough matches
        matches = self.partial_matches[correlation_key]
        matched_condition_indices = set(m["condition_idx"] for m in matches)
        
        if len(matched_condition_indices) >= self.min_matches:
            self.record_match()
            
            # Clear partial matches for this key
            event_ids = [m["event"].get("id", "unknown") for m in matches]
            self.partial_matches[correlation_key] = []
            
            return DetectionResult(
                rule_id=self.id,
                rule_name=self.name,
                detection_type=self.detection_type,
                matched=True,
                confidence=self.effective_confidence,
                severity=self.severity,
                description=self.description,
                mitre_tactic=self.mitre_tactic,
                mitre_technique=self.mitre_technique,
                evidence={
                    "correlation_key": correlation_key,
                    "matched_conditions": list(matched_condition_indices),
                    "total_conditions": len(self.conditions),
                    "window_seconds": self.correlation_window.total_seconds(),
                },
                event_ids=event_ids,
            )
        
        return None
    
    def _get_correlation_key(self, event: Dict[str, Any]) -> Optional[str]:
        """Extract correlation key from event"""
        # Try common fields
        for field in ["source_ip", "src_ip", "user", "hostname", "host"]:
            if event.get(field):
                return f"{field}:{event[field]}"
        return None
    
    def _check_condition(self, event: Dict[str, Any], condition: Dict[str, Any]) -> bool:
        """Check if event matches a condition"""
        field = condition.get("field")
        operator = condition.get("operator", "equals")
        value = condition.get("value")
        
        event_value = event.get(field)
        if event_value is None:
            return False
        
        if operator == "equals":
            return str(event_value) == str(value)
        elif operator == "contains":
            return str(value).lower() in str(event_value).lower()
        elif operator == "regex":
            return bool(re.search(value, str(event_value), re.IGNORECASE))
        elif operator == "in":
            return event_value in value
        elif operator == "gt":
            return float(event_value) > float(value)
        elif operator == "lt":
            return float(event_value) < float(value)
        
        return False
    
    def _cleanup_old_matches(self, key: str, now: datetime):
        """Remove matches outside the correlation window"""
        cutoff = now - self.correlation_window
        self.partial_matches[key] = [
            m for m in self.partial_matches[key]
            if m["timestamp"] > cutoff
        ]


# =============================================================================
# ANOMALY DETECTION
# =============================================================================

class AnomalyDetector:
    """
    Statistical anomaly detection using multiple algorithms.
    Supports online learning and adaptation.
    """
    
    def __init__(
        self,
        window_size: int = 1000,
        z_score_threshold: float = 3.0,
        mad_threshold: float = 3.5,
        learning_rate: float = 0.01,
    ):
        self.window_size = window_size
        self.z_score_threshold = z_score_threshold
        self.mad_threshold = mad_threshold
        self.learning_rate = learning_rate
        
        # Per-feature statistics
        self.feature_stats: Dict[str, Dict[str, Any]] = {}
        
        # Isolation Forest parameters (simplified)
        self.isolation_samples: Dict[str, List[float]] = {}
    
    def update(self, feature_name: str, value: float):
        """Update statistics for a feature with new value"""
        if feature_name not in self.feature_stats:
            self.feature_stats[feature_name] = {
                "mean": value,
                "variance": 0.0,
                "count": 1,
                "min": value,
                "max": value,
                "values": [value],
            }
            self.isolation_samples[feature_name] = [value]
            return
        
        stats = self.feature_stats[feature_name]
        n = stats["count"] + 1
        
        # Welford's online algorithm for mean and variance
        old_mean = stats["mean"]
        stats["mean"] = old_mean + (value - old_mean) / n
        stats["variance"] = stats["variance"] + (value - old_mean) * (value - stats["mean"])
        stats["count"] = n
        stats["min"] = min(stats["min"], value)
        stats["max"] = max(stats["max"], value)
        
        # Maintain sliding window of values
        stats["values"].append(value)
        if len(stats["values"]) > self.window_size:
            stats["values"].pop(0)
        
        # Update isolation samples
        self.isolation_samples[feature_name].append(value)
        if len(self.isolation_samples[feature_name]) > self.window_size:
            self.isolation_samples[feature_name].pop(0)
    
    def detect_anomaly(
        self,
        feature_name: str,
        value: float,
    ) -> Tuple[bool, float, str]:
        """
        Detect if a value is anomalous.
        Returns (is_anomaly, anomaly_score, method)
        """
        if feature_name not in self.feature_stats:
            # First observation is not anomalous
            self.update(feature_name, value)
            return False, 0.0, "none"
        
        stats = self.feature_stats[feature_name]
        
        # Z-score method
        z_score = 0.0
        if stats["count"] > 1 and stats["variance"] > 0:
            std = math.sqrt(stats["variance"] / (stats["count"] - 1))
            if std > 0:
                z_score = abs(value - stats["mean"]) / std
        
        # MAD (Median Absolute Deviation) method - more robust
        mad_score = 0.0
        if len(stats["values"]) >= 10:
            values = np.array(stats["values"])
            median = np.median(values)
            mad = np.median(np.abs(values - median))
            if mad > 0:
                mad_score = abs(value - median) / (1.4826 * mad)
        
        # Isolation score (simplified)
        iso_score = self._isolation_score(feature_name, value)
        
        # Combine scores
        is_z_anomaly = z_score > self.z_score_threshold
        is_mad_anomaly = mad_score > self.mad_threshold
        is_iso_anomaly = iso_score > 0.6
        
        # Voting ensemble
        anomaly_votes = sum([is_z_anomaly, is_mad_anomaly, is_iso_anomaly])
        is_anomaly = anomaly_votes >= 2
        
        # Combined anomaly score
        anomaly_score = (
            min(z_score / self.z_score_threshold, 1.0) * 0.4 +
            min(mad_score / self.mad_threshold, 1.0) * 0.3 +
            iso_score * 0.3
        )
        
        # Update statistics
        self.update(feature_name, value)
        
        method = "ensemble"
        if anomaly_votes == 1:
            if is_z_anomaly:
                method = "z_score"
            elif is_mad_anomaly:
                method = "mad"
            else:
                method = "isolation"
        
        return is_anomaly, min(anomaly_score, 1.0), method
    
    def _isolation_score(self, feature_name: str, value: float) -> float:
        """Calculate isolation forest-like anomaly score"""
        samples = self.isolation_samples.get(feature_name, [])
        if len(samples) < 10:
            return 0.0
        
        # Count how many samples are between value and median
        median = np.median(samples)
        
        # Isolation score based on percentile position
        less_than = sum(1 for s in samples if s < value)
        percentile = less_than / len(samples)
        
        # Extreme percentiles are more anomalous
        if percentile < 0.5:
            return 1.0 - 2 * percentile
        else:
            return 2 * percentile - 1.0
    
    def adapt_thresholds(self, feedback: LearningFeedback):
        """Adapt thresholds based on feedback"""
        if feedback.feedback_type == FeedbackType.FALSE_POSITIVE:
            # Increase thresholds (be less sensitive)
            self.z_score_threshold += 0.1
            self.mad_threshold += 0.1
        elif feedback.feedback_type == FeedbackType.FALSE_NEGATIVE:
            # Decrease thresholds (be more sensitive)
            self.z_score_threshold = max(2.0, self.z_score_threshold - 0.1)
            self.mad_threshold = max(2.5, self.mad_threshold - 0.1)
    
    def get_baseline(self, feature_name: str) -> Dict[str, Any]:
        """Get baseline statistics for a feature"""
        if feature_name not in self.feature_stats:
            return {}
        
        stats = self.feature_stats[feature_name]
        std = math.sqrt(stats["variance"] / max(1, stats["count"] - 1))
        
        return {
            "mean": stats["mean"],
            "std": std,
            "min": stats["min"],
            "max": stats["max"],
            "count": stats["count"],
        }


# =============================================================================
# BEHAVIORAL ANALYSIS
# =============================================================================

@dataclass
class EntityProfile:
    """Behavioral profile for an entity (user, host, etc.)"""
    entity_id: str
    entity_type: str  # user, host, ip
    first_seen: datetime = field(default_factory=datetime.utcnow)
    last_seen: datetime = field(default_factory=datetime.utcnow)
    
    # Activity patterns
    active_hours: Dict[int, int] = field(default_factory=lambda: defaultdict(int))
    active_days: Dict[int, int] = field(default_factory=lambda: defaultdict(int))
    
    # Network patterns
    destinations: Dict[str, int] = field(default_factory=lambda: defaultdict(int))
    protocols: Dict[str, int] = field(default_factory=lambda: defaultdict(int))
    ports: Dict[int, int] = field(default_factory=lambda: defaultdict(int))
    
    # Resource patterns
    data_volumes: List[float] = field(default_factory=list)
    request_counts: List[int] = field(default_factory=list)
    
    # Process patterns (for hosts)
    processes: Dict[str, int] = field(default_factory=lambda: defaultdict(int))
    
    # Authentication patterns (for users)
    auth_sources: Dict[str, int] = field(default_factory=lambda: defaultdict(int))
    failed_auths: int = 0
    successful_auths: int = 0


class BehavioralAnalyzer:
    """
    Behavioral analysis engine that builds entity profiles
    and detects deviations from normal behavior.
    """
    
    def __init__(
        self,
        profile_ttl_days: int = 30,
        min_observations: int = 50,
    ):
        self.profiles: Dict[str, EntityProfile] = {}
        self.profile_ttl = timedelta(days=profile_ttl_days)
        self.min_observations = min_observations
        self.anomaly_detector = AnomalyDetector()
    
    def update_profile(self, event: Dict[str, Any]):
        """Update entity profiles based on event"""
        # Update user profile
        user = event.get("user") or event.get("username")
        if user:
            self._update_entity_profile(f"user:{user}", "user", event)
        
        # Update host profile
        host = event.get("hostname") or event.get("host")
        if host:
            self._update_entity_profile(f"host:{host}", "host", event)
        
        # Update IP profile
        src_ip = event.get("source_ip") or event.get("src_ip")
        if src_ip:
            self._update_entity_profile(f"ip:{src_ip}", "ip", event)
    
    def _update_entity_profile(
        self,
        entity_id: str,
        entity_type: str,
        event: Dict[str, Any],
    ):
        """Update or create entity profile"""
        if entity_id not in self.profiles:
            self.profiles[entity_id] = EntityProfile(
                entity_id=entity_id,
                entity_type=entity_type,
            )
        
        profile = self.profiles[entity_id]
        profile.last_seen = datetime.utcnow()
        
        # Parse timestamp
        timestamp = event.get("timestamp")
        if isinstance(timestamp, str):
            timestamp = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        elif timestamp is None:
            timestamp = datetime.utcnow()
        
        # Update time patterns
        profile.active_hours[timestamp.hour] += 1
        profile.active_days[timestamp.weekday()] += 1
        
        # Update network patterns
        dst_ip = event.get("dest_ip") or event.get("dst_ip")
        if dst_ip:
            profile.destinations[dst_ip] += 1
        
        protocol = event.get("protocol")
        if protocol:
            profile.protocols[protocol] += 1
        
        dst_port = event.get("dest_port") or event.get("dst_port")
        if dst_port:
            profile.ports[int(dst_port)] += 1
        
        # Update process patterns
        process = event.get("process_name") or event.get("process")
        if process:
            profile.processes[process] += 1
        
        # Update authentication patterns
        event_type = event.get("event_type", "").lower()
        if "auth" in event_type or "login" in event_type:
            src = event.get("source_ip") or event.get("hostname") or "unknown"
            profile.auth_sources[src] += 1
            
            if "fail" in event_type or event.get("status") == "failure":
                profile.failed_auths += 1
            else:
                profile.successful_auths += 1
        
        # Update data volume patterns
        bytes_transferred = event.get("bytes") or event.get("bytes_out")
        if bytes_transferred:
            profile.data_volumes.append(float(bytes_transferred))
            if len(profile.data_volumes) > 1000:
                profile.data_volumes.pop(0)
    
    def analyze_behavior(
        self,
        event: Dict[str, Any],
    ) -> List[DetectionResult]:
        """Analyze event for behavioral anomalies"""
        results = []
        
        # Get relevant entity
        user = event.get("user") or event.get("username")
        host = event.get("hostname") or event.get("host")
        src_ip = event.get("source_ip") or event.get("src_ip")
        
        entity_id = None
        if user:
            entity_id = f"user:{user}"
        elif host:
            entity_id = f"host:{host}"
        elif src_ip:
            entity_id = f"ip:{src_ip}"
        
        if not entity_id or entity_id not in self.profiles:
            self.update_profile(event)
            return results
        
        profile = self.profiles[entity_id]
        
        # Check if we have enough data
        total_observations = sum(profile.active_hours.values())
        if total_observations < self.min_observations:
            self.update_profile(event)
            return results
        
        # Analyze time-based behavior
        timestamp = event.get("timestamp")
        if isinstance(timestamp, str):
            timestamp = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        elif timestamp is None:
            timestamp = datetime.utcnow()
        
        hour_count = profile.active_hours.get(timestamp.hour, 0)
        hour_ratio = hour_count / total_observations
        
        if hour_ratio < 0.01:  # Activity in unusual hour
            results.append(DetectionResult(
                rule_id=f"behavioral_time_{entity_id}",
                rule_name="Unusual Activity Time",
                detection_type=DetectionType.BEHAVIORAL,
                matched=True,
                confidence=0.6,
                severity=AlertSeverity.LOW,
                description=f"Entity {entity_id} active at unusual hour {timestamp.hour}",
                mitre_tactic="initial_access",
                evidence={
                    "entity_id": entity_id,
                    "hour": timestamp.hour,
                    "historical_ratio": hour_ratio,
                },
                event_ids=[event.get("id", "unknown")],
            ))
        
        # Analyze destination behavior
        dst_ip = event.get("dest_ip") or event.get("dst_ip")
        if dst_ip:
            total_dsts = sum(profile.destinations.values())
            dst_count = profile.destinations.get(dst_ip, 0)
            
            if dst_count == 0 and total_dsts > 50:  # New destination
                results.append(DetectionResult(
                    rule_id=f"behavioral_dst_{entity_id}",
                    rule_name="New Destination",
                    detection_type=DetectionType.BEHAVIORAL,
                    matched=True,
                    confidence=0.5,
                    severity=AlertSeverity.LOW,
                    description=f"Entity {entity_id} communicating with new destination {dst_ip}",
                    mitre_tactic="command_and_control",
                    evidence={
                        "entity_id": entity_id,
                        "destination": dst_ip,
                        "known_destinations": len(profile.destinations),
                    },
                    event_ids=[event.get("id", "unknown")],
                ))
        
        # Analyze process behavior (for hosts)
        process = event.get("process_name") or event.get("process")
        if process and profile.entity_type == "host":
            total_procs = sum(profile.processes.values())
            proc_count = profile.processes.get(process, 0)
            
            if proc_count == 0 and total_procs > 100:  # New process
                results.append(DetectionResult(
                    rule_id=f"behavioral_proc_{entity_id}",
                    rule_name="New Process Execution",
                    detection_type=DetectionType.BEHAVIORAL,
                    matched=True,
                    confidence=0.6,
                    severity=AlertSeverity.MEDIUM,
                    description=f"Host {entity_id} executed new process {process}",
                    mitre_tactic="execution",
                    evidence={
                        "entity_id": entity_id,
                        "process": process,
                        "known_processes": len(profile.processes),
                    },
                    event_ids=[event.get("id", "unknown")],
                ))
        
        # Analyze data volume
        bytes_transferred = event.get("bytes") or event.get("bytes_out")
        if bytes_transferred and len(profile.data_volumes) >= 50:
            is_anomaly, score, method = self.anomaly_detector.detect_anomaly(
                f"volume_{entity_id}",
                float(bytes_transferred)
            )
            
            if is_anomaly:
                results.append(DetectionResult(
                    rule_id=f"behavioral_volume_{entity_id}",
                    rule_name="Anomalous Data Transfer",
                    detection_type=DetectionType.BEHAVIORAL,
                    matched=True,
                    confidence=min(0.9, score),
                    severity=AlertSeverity.MEDIUM if score > 0.7 else AlertSeverity.LOW,
                    description=f"Entity {entity_id} transferred anomalous data volume",
                    mitre_tactic="exfiltration",
                    evidence={
                        "entity_id": entity_id,
                        "bytes": bytes_transferred,
                        "anomaly_score": score,
                        "detection_method": method,
                    },
                    event_ids=[event.get("id", "unknown")],
                ))
        
        # Update profile
        self.update_profile(event)
        
        return results
    
    def get_profile(self, entity_id: str) -> Optional[EntityProfile]:
        """Get entity profile"""
        return self.profiles.get(entity_id)
    
    def get_profile_summary(self, entity_id: str) -> Dict[str, Any]:
        """Get profile summary for entity"""
        profile = self.profiles.get(entity_id)
        if not profile:
            return {}
        
        total_obs = sum(profile.active_hours.values())
        peak_hour = max(profile.active_hours.items(), key=lambda x: x[1])[0] if profile.active_hours else 0
        
        return {
            "entity_id": entity_id,
            "entity_type": profile.entity_type,
            "first_seen": profile.first_seen.isoformat(),
            "last_seen": profile.last_seen.isoformat(),
            "total_observations": total_obs,
            "peak_activity_hour": peak_hour,
            "unique_destinations": len(profile.destinations),
            "unique_processes": len(profile.processes),
            "auth_success_rate": (
                profile.successful_auths / max(1, profile.successful_auths + profile.failed_auths)
            ),
        }


# =============================================================================
# SELF-LEARNING DETECTION ENGINE
# =============================================================================

class SelfLearningDetectionEngine:
    """
    Main detection engine that combines rule-based, anomaly, and behavioral detection.
    Implements self-learning through feedback loops.
    """
    
    def __init__(
        self,
        config: Optional[Dict[str, Any]] = None,
    ):
        config = config or {}
        
        # Detection components
        self.signature_rules: Dict[str, SignatureRule] = {}
        self.threshold_rules: Dict[str, ThresholdRule] = {}
        self.correlation_rules: Dict[str, CorrelationRule] = {}
        
        self.anomaly_detector = AnomalyDetector(
            z_score_threshold=config.get("z_score_threshold", 3.0),
            mad_threshold=config.get("mad_threshold", 3.5),
        )
        
        self.behavioral_analyzer = BehavioralAnalyzer(
            profile_ttl_days=config.get("profile_ttl_days", 30),
            min_observations=config.get("min_behavioral_observations", 50),
        )
        
        # Learning components
        self.feedback_history: List[LearningFeedback] = []
        self.auto_disable_fp_threshold = config.get("auto_disable_fp_threshold", 0.5)
        self.min_matches_for_learning = config.get("min_matches_for_learning", 10)
        
        # Rule generation
        self.generated_rules: Dict[str, DetectionRule] = {}
        
        # Statistics
        self.total_events_processed = 0
        self.total_detections = 0
        self.detection_history: List[Dict[str, Any]] = []
        
        # Load default rules
        self._load_default_rules()
        
        logger.info("Self-Learning Detection Engine initialized")
    
    def _load_default_rules(self):
        """Load default detection rules"""
        # Signature rules
        default_signatures = [
            {
                "id": "sig_powershell_encoded",
                "name": "Encoded PowerShell Command",
                "description": "Detects encoded PowerShell commands often used for obfuscation",
                "pattern": r"powershell.*-enc|-encodedcommand",
                "fields": ["command_line", "process_command", "message"],
                "severity": AlertSeverity.HIGH,
                "mitre_tactic": "execution",
                "mitre_technique": "T1059.001",
            },
            {
                "id": "sig_mimikatz",
                "name": "Mimikatz Activity",
                "description": "Detects potential Mimikatz credential dumping tool",
                "pattern": r"mimikatz|sekurlsa|kerberos::list|lsadump",
                "severity": AlertSeverity.CRITICAL,
                "mitre_tactic": "credential_access",
                "mitre_technique": "T1003",
            },
            {
                "id": "sig_suspicious_powershell",
                "name": "Suspicious PowerShell Download",
                "description": "Detects PowerShell downloading content",
                "pattern": r"(invoke-webrequest|wget|curl|downloadstring|downloadfile)",
                "fields": ["command_line", "process_command", "message"],
                "severity": AlertSeverity.MEDIUM,
                "mitre_tactic": "execution",
                "mitre_technique": "T1059.001",
            },
            {
                "id": "sig_lateral_movement",
                "name": "Lateral Movement Indicators",
                "description": "Detects potential lateral movement using common tools",
                "pattern": r"(psexec|wmic.*process.*call.*create|winrm|invoke-command)",
                "severity": AlertSeverity.HIGH,
                "mitre_tactic": "lateral_movement",
                "mitre_technique": "T1021",
            },
            {
                "id": "sig_ransomware_extension",
                "name": "Ransomware File Extension",
                "description": "Detects common ransomware file extensions",
                "pattern": r"\.(encrypted|locked|crypto|crypt|locky|wannacry|cerber)$",
                "fields": ["file_path", "file_name", "target_filename"],
                "severity": AlertSeverity.CRITICAL,
                "mitre_tactic": "impact",
                "mitre_technique": "T1486",
            },
        ]
        
        for rule_config in default_signatures:
            rule = SignatureRule(**rule_config)
            self.signature_rules[rule.id] = rule
        
        # Threshold rules
        default_thresholds = [
            {
                "id": "thresh_failed_logins",
                "name": "Excessive Failed Logins",
                "description": "Multiple failed login attempts in short period",
                "field": "failed_login_count",
                "operator": "gt",
                "threshold": 5,
                "severity": AlertSeverity.MEDIUM,
                "mitre_tactic": "credential_access",
                "mitre_technique": "T1110",
            },
            {
                "id": "thresh_large_transfer",
                "name": "Large Data Transfer",
                "description": "Unusually large data transfer detected",
                "field": "bytes_out",
                "operator": "gt",
                "threshold": 100000000,  # 100MB
                "severity": AlertSeverity.MEDIUM,
                "mitre_tactic": "exfiltration",
                "mitre_technique": "T1048",
            },
        ]
        
        for rule_config in default_thresholds:
            rule = ThresholdRule(**rule_config)
            self.threshold_rules[rule.id] = rule
        
        # Correlation rules
        default_correlations = [
            {
                "id": "corr_brute_force",
                "name": "Brute Force Attack",
                "description": "Multiple failed authentications followed by success",
                "conditions": [
                    {"field": "event_type", "operator": "contains", "value": "auth_fail"},
                    {"field": "event_type", "operator": "contains", "value": "auth_fail"},
                    {"field": "event_type", "operator": "contains", "value": "auth_fail"},
                    {"field": "event_type", "operator": "contains", "value": "auth_success"},
                ],
                "correlation_window_seconds": 300,
                "min_matches": 4,
                "severity": AlertSeverity.HIGH,
                "mitre_tactic": "credential_access",
                "mitre_technique": "T1110",
            },
            {
                "id": "corr_recon_activity",
                "name": "Reconnaissance Activity",
                "description": "Multiple reconnaissance commands from same source",
                "conditions": [
                    {"field": "process_name", "operator": "in", "value": ["whoami", "net.exe", "ipconfig", "systeminfo"]},
                    {"field": "process_name", "operator": "in", "value": ["whoami", "net.exe", "ipconfig", "systeminfo"]},
                    {"field": "process_name", "operator": "in", "value": ["whoami", "net.exe", "ipconfig", "systeminfo"]},
                ],
                "correlation_window_seconds": 600,
                "min_matches": 3,
                "severity": AlertSeverity.MEDIUM,
                "mitre_tactic": "discovery",
                "mitre_technique": "T1082",
            },
        ]
        
        for rule_config in default_correlations:
            rule = CorrelationRule(**rule_config)
            self.correlation_rules[rule.id] = rule
    
    async def process_event(
        self,
        event: Dict[str, Any],
    ) -> List[DetectionResult]:
        """
        Process a security event through all detection mechanisms.
        Returns list of detection results.
        """
        self.total_events_processed += 1
        results = []
        
        # Run signature rules
        for rule in self.signature_rules.values():
            if not rule.enabled:
                continue
            result = rule.match(event)
            if result:
                results.append(result)
        
        # Run threshold rules
        for rule in self.threshold_rules.values():
            if not rule.enabled:
                continue
            result = rule.match(event)
            if result:
                results.append(result)
        
        # Run correlation rules
        for rule in self.correlation_rules.values():
            if not rule.enabled:
                continue
            result = rule.match(event)
            if result:
                results.append(result)
        
        # Run behavioral analysis
        behavioral_results = self.behavioral_analyzer.analyze_behavior(event)
        results.extend(behavioral_results)
        
        # Run anomaly detection on numeric fields
        numeric_fields = ["bytes", "bytes_out", "duration", "count", "packets"]
        for field in numeric_fields:
            value = event.get(field)
            if value is not None:
                try:
                    value = float(value)
                    is_anomaly, score, method = self.anomaly_detector.detect_anomaly(
                        field, value
                    )
                    
                    if is_anomaly:
                        results.append(DetectionResult(
                            rule_id=f"anomaly_{field}",
                            rule_name=f"Anomaly in {field}",
                            detection_type=DetectionType.ANOMALY,
                            matched=True,
                            confidence=min(0.9, score),
                            severity=AlertSeverity.MEDIUM if score > 0.7 else AlertSeverity.LOW,
                            description=f"Anomalous value detected in {field}",
                            evidence={
                                "field": field,
                                "value": value,
                                "anomaly_score": score,
                                "method": method,
                            },
                            event_ids=[event.get("id", "unknown")],
                        ))
                except (ValueError, TypeError):
                    pass
        
        # Update statistics
        self.total_detections += len(results)
        
        # Record detection history (limited)
        for result in results:
            self.detection_history.append({
                "timestamp": datetime.utcnow().isoformat(),
                "rule_id": result.rule_id,
                "severity": result.severity.value,
                "confidence": result.confidence,
            })
        
        # Trim history
        if len(self.detection_history) > 10000:
            self.detection_history = self.detection_history[-5000:]
        
        return results
    
    async def apply_feedback(self, feedback: LearningFeedback):
        """Apply analyst feedback to improve detection"""
        self.feedback_history.append(feedback)
        
        # Find the rule that generated the detection
        rule = None
        
        if feedback.rule_id in self.signature_rules:
            rule = self.signature_rules[feedback.rule_id]
        elif feedback.rule_id in self.threshold_rules:
            rule = self.threshold_rules[feedback.rule_id]
        elif feedback.rule_id in self.correlation_rules:
            rule = self.correlation_rules[feedback.rule_id]
        elif feedback.rule_id in self.generated_rules:
            rule = self.generated_rules[feedback.rule_id]
        
        if rule:
            rule.apply_feedback(feedback)
            
            # Auto-disable rules with high false positive rate
            if (rule.total_matches >= self.min_matches_for_learning and 
                rule.precision < self.auto_disable_fp_threshold):
                rule.enabled = False
                logger.warning(
                    f"Auto-disabled rule {rule.id} due to low precision: {rule.precision:.2f}"
                )
        
        # Apply feedback to anomaly detector
        if feedback.rule_id.startswith("anomaly_"):
            self.anomaly_detector.adapt_thresholds(feedback)
        
        # Trigger rule generation if we have false negatives
        if feedback.feedback_type == FeedbackType.FALSE_NEGATIVE:
            await self._generate_rule_from_feedback(feedback)
    
    async def _generate_rule_from_feedback(self, feedback: LearningFeedback):
        """Generate new detection rules from false negative feedback"""
        context = feedback.event_context
        if not context:
            return
        
        # Try to generate a signature rule
        for field in ["command_line", "process_command", "message", "file_path"]:
            value = context.get(field)
            if value and len(value) >= 10:
                # Create a signature from the value
                # Extract key terms
                terms = [t for t in value.split() if len(t) >= 4]
                if terms:
                    pattern = "|".join(re.escape(t) for t in terms[:3])
                    
                    rule_id = f"generated_sig_{hashlib.md5(pattern.encode()).hexdigest()[:8]}"
                    
                    if rule_id not in self.generated_rules:
                        rule = SignatureRule(
                            id=rule_id,
                            name=f"Auto-generated: {field}",
                            description=f"Rule generated from false negative feedback",
                            pattern=pattern,
                            fields=[field],
                            severity=feedback.corrected_severity or AlertSeverity.MEDIUM,
                        )
                        
                        self.generated_rules[rule_id] = rule
                        self.signature_rules[rule_id] = rule
                        
                        logger.info(f"Generated new rule: {rule_id}")
                        return
    
    def add_rule(
        self,
        rule: Union[SignatureRule, ThresholdRule, CorrelationRule],
    ) -> str:
        """Add a new detection rule"""
        if isinstance(rule, SignatureRule):
            self.signature_rules[rule.id] = rule
        elif isinstance(rule, ThresholdRule):
            self.threshold_rules[rule.id] = rule
        elif isinstance(rule, CorrelationRule):
            self.correlation_rules[rule.id] = rule
        
        return rule.id
    
    def remove_rule(self, rule_id: str) -> bool:
        """Remove a detection rule"""
        if rule_id in self.signature_rules:
            del self.signature_rules[rule_id]
            return True
        elif rule_id in self.threshold_rules:
            del self.threshold_rules[rule_id]
            return True
        elif rule_id in self.correlation_rules:
            del self.correlation_rules[rule_id]
            return True
        elif rule_id in self.generated_rules:
            del self.generated_rules[rule_id]
            return True
        return False
    
    def get_rule(self, rule_id: str) -> Optional[DetectionRule]:
        """Get a rule by ID"""
        return (
            self.signature_rules.get(rule_id) or
            self.threshold_rules.get(rule_id) or
            self.correlation_rules.get(rule_id) or
            self.generated_rules.get(rule_id)
        )
    
    def list_rules(self) -> Dict[str, List[Dict[str, Any]]]:
        """List all detection rules"""
        return {
            "signature_rules": [
                {
                    "id": r.id,
                    "name": r.name,
                    "enabled": r.enabled,
                    "precision": r.precision,
                    "total_matches": r.total_matches,
                }
                for r in self.signature_rules.values()
            ],
            "threshold_rules": [
                {
                    "id": r.id,
                    "name": r.name,
                    "enabled": r.enabled,
                    "precision": r.precision,
                    "total_matches": r.total_matches,
                }
                for r in self.threshold_rules.values()
            ],
            "correlation_rules": [
                {
                    "id": r.id,
                    "name": r.name,
                    "enabled": r.enabled,
                    "precision": r.precision,
                    "total_matches": r.total_matches,
                }
                for r in self.correlation_rules.values()
            ],
            "generated_rules": [
                {
                    "id": r.id,
                    "name": r.name,
                    "enabled": r.enabled,
                    "precision": r.precision,
                    "total_matches": r.total_matches,
                }
                for r in self.generated_rules.values()
            ],
        }
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get engine statistics"""
        rules = self.list_rules()
        total_rules = sum(len(v) for v in rules.values())
        enabled_rules = sum(
            1 for rules_list in rules.values()
            for r in rules_list if r["enabled"]
        )
        
        # Calculate detection rate by severity
        severity_counts = defaultdict(int)
        for det in self.detection_history:
            severity_counts[det["severity"]] += 1
        
        # Calculate average confidence
        confidences = [d["confidence"] for d in self.detection_history]
        avg_confidence = sum(confidences) / len(confidences) if confidences else 0
        
        return {
            "total_events_processed": self.total_events_processed,
            "total_detections": self.total_detections,
            "detection_rate": (
                self.total_detections / max(1, self.total_events_processed)
            ),
            "total_rules": total_rules,
            "enabled_rules": enabled_rules,
            "generated_rules": len(self.generated_rules),
            "feedback_count": len(self.feedback_history),
            "severity_distribution": dict(severity_counts),
            "average_confidence": avg_confidence,
            "behavioral_profiles": len(self.behavioral_analyzer.profiles),
        }
    
    def export_rules(self, path: str):
        """Export all rules to JSON"""
        rules_data = {
            "signature_rules": [],
            "threshold_rules": [],
            "correlation_rules": [],
        }
        
        for rule in self.signature_rules.values():
            rules_data["signature_rules"].append({
                "id": rule.id,
                "name": rule.name,
                "description": rule.description,
                "pattern": rule.pattern,
                "pattern_type": rule.pattern_type,
                "fields": rule.fields,
                "severity": rule.severity.value,
                "enabled": rule.enabled,
                "mitre_tactic": rule.mitre_tactic,
                "mitre_technique": rule.mitre_technique,
                "true_positives": rule.true_positives,
                "false_positives": rule.false_positives,
                "total_matches": rule.total_matches,
            })
        
        for rule in self.threshold_rules.values():
            rules_data["threshold_rules"].append({
                "id": rule.id,
                "name": rule.name,
                "description": rule.description,
                "field": rule.field,
                "operator": rule.operator,
                "threshold": rule.threshold,
                "severity": rule.severity.value,
                "enabled": rule.enabled,
                "mitre_tactic": rule.mitre_tactic,
                "mitre_technique": rule.mitre_technique,
            })
        
        for rule in self.correlation_rules.values():
            rules_data["correlation_rules"].append({
                "id": rule.id,
                "name": rule.name,
                "description": rule.description,
                "conditions": rule.conditions,
                "correlation_window_seconds": rule.correlation_window.total_seconds(),
                "min_matches": rule.min_matches,
                "severity": rule.severity.value,
                "enabled": rule.enabled,
                "mitre_tactic": rule.mitre_tactic,
                "mitre_technique": rule.mitre_technique,
            })
        
        with open(path, "w") as f:
            json.dump(rules_data, f, indent=2)
    
    def import_rules(self, path: str):
        """Import rules from JSON"""
        with open(path, "r") as f:
            rules_data = json.load(f)
        
        for rule_data in rules_data.get("signature_rules", []):
            rule = SignatureRule(
                id=rule_data["id"],
                name=rule_data["name"],
                description=rule_data["description"],
                pattern=rule_data["pattern"],
                pattern_type=rule_data.get("pattern_type", "regex"),
                fields=rule_data.get("fields", ["message"]),
                severity=AlertSeverity(rule_data["severity"]),
                enabled=rule_data.get("enabled", True),
                mitre_tactic=rule_data.get("mitre_tactic"),
                mitre_technique=rule_data.get("mitre_technique"),
            )
            self.signature_rules[rule.id] = rule
        
        for rule_data in rules_data.get("threshold_rules", []):
            rule = ThresholdRule(
                id=rule_data["id"],
                name=rule_data["name"],
                description=rule_data["description"],
                field=rule_data["field"],
                operator=rule_data["operator"],
                threshold=rule_data["threshold"],
                severity=AlertSeverity(rule_data["severity"]),
                enabled=rule_data.get("enabled", True),
                mitre_tactic=rule_data.get("mitre_tactic"),
                mitre_technique=rule_data.get("mitre_technique"),
            )
            self.threshold_rules[rule.id] = rule
        
        for rule_data in rules_data.get("correlation_rules", []):
            rule = CorrelationRule(
                id=rule_data["id"],
                name=rule_data["name"],
                description=rule_data["description"],
                conditions=rule_data["conditions"],
                correlation_window_seconds=int(rule_data["correlation_window_seconds"]),
                min_matches=rule_data["min_matches"],
                severity=AlertSeverity(rule_data["severity"]),
                enabled=rule_data.get("enabled", True),
                mitre_tactic=rule_data.get("mitre_tactic"),
                mitre_technique=rule_data.get("mitre_technique"),
            )
            self.correlation_rules[rule.id] = rule
