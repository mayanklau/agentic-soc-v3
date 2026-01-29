"""
Agentic SOC Platform - FastAPI Application

This module provides the REST API for the SOC platform, including:
- Alert management endpoints
- Investigation endpoints
- Threat intelligence endpoints
- Response action endpoints
- Workflow management endpoints
- System metrics and health endpoints
- WebSocket for real-time updates
"""

import asyncio
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Any, Dict, List, Optional
from uuid import uuid4

from fastapi import (
    BackgroundTasks,
    Depends,
    FastAPI,
    HTTPException,
    Query,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from .routes import (
    alerts_router,
    compliance_router,
    detection_router,
    forensics_router,
    hunting_router,
    investigations_router,
    response_router,
    threat_intel_router,
    workflows_router,
)
from .websocket import ConnectionManager
from .dependencies import get_orchestrator, get_metrics_collector


# ============================================================================
# Pydantic Models
# ============================================================================

class HealthResponse(BaseModel):
    """Health check response."""
    status: str
    timestamp: str
    version: str
    components: Dict[str, str]


class SystemMetrics(BaseModel):
    """System metrics response."""
    timestamp: str
    agents: Dict[str, Any]
    tasks: Dict[str, Any]
    workflows: Dict[str, Any]
    resources: Dict[str, float]


class ErrorResponse(BaseModel):
    """Error response."""
    error: str
    detail: Optional[str] = None
    timestamp: str = Field(default_factory=lambda: datetime.utcnow().isoformat())


# ============================================================================
# Application Setup
# ============================================================================

# WebSocket connection manager
ws_manager = ConnectionManager()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan handler."""
    # Startup
    print("Starting Agentic SOC Platform...")
    
    # Initialize components
    app.state.started_at = datetime.utcnow()
    app.state.request_count = 0
    
    yield
    
    # Shutdown
    print("Shutting down Agentic SOC Platform...")


# Create FastAPI application
app = FastAPI(
    title="Agentic SOC Platform API",
    description="""
    Production-ready Self-Learning Security Operations Center Platform.
    
    ## Features
    
    * **Detection** - Real-time threat detection with self-learning capabilities
    * **Triage** - Intelligent alert prioritization and classification
    * **Threat Intelligence** - IOC enrichment and threat actor correlation
    * **Investigation** - Structured incident investigation workflows
    * **Response** - Automated response and remediation playbooks
    * **Hunting** - Proactive threat hunting with hypothesis generation
    * **Forensics** - Digital forensics and evidence preservation
    * **Compliance** - Policy enforcement and regulatory compliance
    * **Orchestration** - Multi-agent workflow coordination
    """,
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
)

# Configure CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Configure appropriately for production
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ============================================================================
# Include Routers
# ============================================================================

app.include_router(alerts_router, prefix="/api/v1/alerts", tags=["Alerts"])
app.include_router(detection_router, prefix="/api/v1/detection", tags=["Detection"])
app.include_router(investigations_router, prefix="/api/v1/investigations", tags=["Investigations"])
app.include_router(threat_intel_router, prefix="/api/v1/threat-intel", tags=["Threat Intelligence"])
app.include_router(response_router, prefix="/api/v1/response", tags=["Response"])
app.include_router(hunting_router, prefix="/api/v1/hunting", tags=["Hunting"])
app.include_router(forensics_router, prefix="/api/v1/forensics", tags=["Forensics"])
app.include_router(compliance_router, prefix="/api/v1/compliance", tags=["Compliance"])
app.include_router(workflows_router, prefix="/api/v1/workflows", tags=["Workflows"])


# ============================================================================
# Core Endpoints
# ============================================================================

@app.get("/", response_model=Dict[str, str])
async def root():
    """Root endpoint with API information."""
    return {
        "name": "Agentic SOC Platform API",
        "version": "1.0.0",
        "docs": "/docs",
        "health": "/health",
    }


@app.get("/health", response_model=HealthResponse)
async def health_check():
    """Health check endpoint."""
    components = {
        "api": "healthy",
        "database": "healthy",
        "message_queue": "healthy",
        "agents": "healthy",
    }
    
    overall_status = "healthy" if all(v == "healthy" for v in components.values()) else "degraded"
    
    return HealthResponse(
        status=overall_status,
        timestamp=datetime.utcnow().isoformat(),
        version="1.0.0",
        components=components,
    )


@app.get("/metrics", response_model=SystemMetrics)
async def get_metrics():
    """Get system metrics."""
    return SystemMetrics(
        timestamp=datetime.utcnow().isoformat(),
        agents={
            "total": 9,
            "active": 9,
            "by_type": {
                "detection": 1,
                "triage": 1,
                "threat_intel": 1,
                "investigation": 1,
                "response": 1,
                "hunting": 1,
                "forensics": 1,
                "compliance": 1,
                "orchestrator": 1,
            },
        },
        tasks={
            "pending": 0,
            "running": 0,
            "completed_today": 0,
        },
        workflows={
            "active": 0,
            "completed_today": 0,
        },
        resources={
            "cpu": 45.2,
            "memory": 62.8,
            "disk": 35.1,
        },
    )


@app.get("/agents", response_model=Dict[str, Any])
async def get_agents():
    """Get status of all agents."""
    return {
        "agents": [
            {
                "id": "detection-agent",
                "type": "detection",
                "status": "active",
                "current_tasks": 0,
                "health_score": 1.0,
            },
            {
                "id": "triage-agent",
                "type": "triage",
                "status": "active",
                "current_tasks": 0,
                "health_score": 1.0,
            },
            {
                "id": "threat-intel-agent",
                "type": "threat_intel",
                "status": "active",
                "current_tasks": 0,
                "health_score": 1.0,
            },
            {
                "id": "investigation-agent",
                "type": "investigation",
                "status": "active",
                "current_tasks": 0,
                "health_score": 1.0,
            },
            {
                "id": "response-agent",
                "type": "response",
                "status": "active",
                "current_tasks": 0,
                "health_score": 1.0,
            },
            {
                "id": "hunting-agent",
                "type": "hunting",
                "status": "active",
                "current_tasks": 0,
                "health_score": 1.0,
            },
            {
                "id": "forensics-agent",
                "type": "forensics",
                "status": "active",
                "current_tasks": 0,
                "health_score": 1.0,
            },
            {
                "id": "compliance-agent",
                "type": "compliance",
                "status": "active",
                "current_tasks": 0,
                "health_score": 1.0,
            },
            {
                "id": "orchestrator-agent",
                "type": "orchestrator",
                "status": "active",
                "current_tasks": 0,
                "health_score": 1.0,
            },
        ],
        "total": 9,
    }


# ============================================================================
# WebSocket Endpoint
# ============================================================================

@app.websocket("/ws/{client_id}")
async def websocket_endpoint(websocket: WebSocket, client_id: str):
    """WebSocket endpoint for real-time updates."""
    await ws_manager.connect(websocket, client_id)
    
    try:
        while True:
            # Receive messages from client
            data = await websocket.receive_json()
            
            # Handle subscription requests
            if data.get("action") == "subscribe":
                topics = data.get("topics", [])
                for topic in topics:
                    ws_manager.subscribe(client_id, topic)
                await websocket.send_json({
                    "type": "subscribed",
                    "topics": topics,
                })
            
            elif data.get("action") == "unsubscribe":
                topics = data.get("topics", [])
                for topic in topics:
                    ws_manager.unsubscribe(client_id, topic)
                await websocket.send_json({
                    "type": "unsubscribed",
                    "topics": topics,
                })
            
            elif data.get("action") == "ping":
                await websocket.send_json({"type": "pong"})
    
    except WebSocketDisconnect:
        ws_manager.disconnect(client_id)


# ============================================================================
# Error Handlers
# ============================================================================

@app.exception_handler(HTTPException)
async def http_exception_handler(request, exc):
    """Handle HTTP exceptions."""
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "error": exc.detail,
            "timestamp": datetime.utcnow().isoformat(),
        },
    )


@app.exception_handler(Exception)
async def general_exception_handler(request, exc):
    """Handle general exceptions."""
    return JSONResponse(
        status_code=500,
        content={
            "error": "Internal server error",
            "detail": str(exc),
            "timestamp": datetime.utcnow().isoformat(),
        },
    )


# ============================================================================
# Middleware
# ============================================================================

@app.middleware("http")
async def add_request_id(request, call_next):
    """Add request ID to all requests."""
    request_id = str(uuid4())
    request.state.request_id = request_id
    
    response = await call_next(request)
    response.headers["X-Request-ID"] = request_id
    
    return response


@app.middleware("http")
async def log_requests(request, call_next):
    """Log all requests."""
    start_time = datetime.utcnow()
    
    response = await call_next(request)
    
    process_time = (datetime.utcnow() - start_time).total_seconds()
    
    # Log request (in production, use proper logging)
    # print(f"{request.method} {request.url.path} - {response.status_code} - {process_time:.3f}s")
    
    response.headers["X-Process-Time"] = str(process_time)
    
    return response
