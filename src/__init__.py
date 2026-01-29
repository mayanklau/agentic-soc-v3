"""
Agentic SOC Platform
====================

An AI-powered Security Operations Center platform with specialized agents
for detection, triage, investigation, response, hunting, forensics, and compliance.

Features:
    - 9 specialized security agents with custom SLM integration
    - Multi-tier memory architecture with Bead Memory for attack chain correlation
    - OCSF-normalized data pipelines
    - Comprehensive detection engine (Sigma, YARA, KQL, ML)
    - Automated playbook execution
    - Threat intelligence integration

Modules:
    - agents: Specialized security AI agents
    - api: FastAPI REST and WebSocket endpoints
    - data_pipelines: Ingestion, normalization, enrichment
    - detection_engine: Rule-based and ML detection
    - knowledge_base: Threat intel feeds and playbook library
    - memory: Multi-tier memory with Bead Memory architecture
    - slm: Small Language Model integration
    - utils: Shared utilities and helpers
"""

__version__ = "1.0.0"
__author__ = "Agentic SOC Team"
__license__ = "MIT"

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .agents import (
        DetectionAgent,
        TriageAgent,
        ThreatIntelAgent,
        InvestigationAgent,
        ResponseAgent,
        HuntingAgent,
        ForensicsAgent,
        ComplianceAgent,
        OrchestratorAgent,
    )

__all__ = [
    "__version__",
    "__author__",
    "__license__",
    "DetectionAgent",
    "TriageAgent",
    "ThreatIntelAgent",
    "InvestigationAgent",
    "ResponseAgent",
    "HuntingAgent",
    "ForensicsAgent",
    "ComplianceAgent",
    "OrchestratorAgent",
]
