"""
API Routes
==========

FastAPI route handlers for all SOC platform endpoints.

Modules:
    - alerts: Alert management endpoints
    - detection: Detection rule management
    - investigations: Investigation workflows
    - threat_intel: Threat intelligence queries
    - response: Automated response actions
    - hunting: Threat hunting campaigns
    - forensics: Digital forensics operations
    - compliance: Compliance and audit endpoints
    - workflows: Workflow orchestration
"""

from .alerts import router as alerts_router
from .detection import router as detection_router
from .investigations import router as investigations_router
from .threat_intel import router as threat_intel_router
from .response import router as response_router
from .hunting import router as hunting_router
from .forensics import router as forensics_router
from .compliance import router as compliance_router
from .workflows import router as workflows_router

__all__ = [
    "alerts_router",
    "detection_router",
    "investigations_router",
    "threat_intel_router",
    "response_router",
    "hunting_router",
    "forensics_router",
    "compliance_router",
    "workflows_router",
]
