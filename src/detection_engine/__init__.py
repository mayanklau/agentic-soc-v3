"""
Detection Engine Module
=======================

Multi-format rule-based and ML-powered detection engine.

Supported Rule Formats:
    - Sigma: Generic signature format
    - YARA: Pattern matching rules
    - KQL: Kusto Query Language
    - Custom: JSON-based custom rules
    - ML Models: Anomaly detection and classification

Features:
    - Real-time event matching
    - Batch rule evaluation
    - Rule version management
    - False positive tracking
    - Detection tuning recommendations
"""

from .engine import DetectionEngine
from .rules import RuleManager, SigmaRule, YaraRule, KQLRule
from .ml_detection import MLDetector, AnomalyDetector

__all__ = [
    "DetectionEngine",
    "RuleManager",
    "SigmaRule",
    "YaraRule",
    "KQLRule",
    "MLDetector",
    "AnomalyDetector",
]
