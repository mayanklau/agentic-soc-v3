"""
API Dependencies - Agentic SOC Platform
Dependency injection for FastAPI routes
"""

from fastapi import Depends, HTTPException, Security, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials, APIKeyHeader
from typing import Optional, Dict, Any, List
from functools import lru_cache
from datetime import datetime
import os
import logging

logger = logging.getLogger(__name__)


# ============== Security ==============

security_bearer = HTTPBearer(auto_error=False)
api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)


class AuthUser:
    """Authenticated user context"""
    
    def __init__(
        self,
        user_id: str,
        username: str,
        email: Optional[str] = None,
        roles: List[str] = None,
        permissions: List[str] = None,
        metadata: Dict[str, Any] = None
    ):
        self.user_id = user_id
        self.username = username
        self.email = email
        self.roles = roles or ["analyst"]
        self.permissions = permissions or []
        self.metadata = metadata or {}
        self.authenticated_at = datetime.utcnow()
    
    def has_role(self, role: str) -> bool:
        """Check if user has a specific role"""
        return role in self.roles or "admin" in self.roles
    
    def has_permission(self, permission: str) -> bool:
        """Check if user has a specific permission"""
        if "admin" in self.roles:
            return True
        return permission in self.permissions
    
    def has_any_role(self, roles: List[str]) -> bool:
        """Check if user has any of the specified roles"""
        return any(self.has_role(r) for r in roles)


async def get_current_user(
    credentials: HTTPAuthorizationCredentials = Security(security_bearer),
    api_key: str = Security(api_key_header)
) -> AuthUser:
    """
    Get the current authenticated user
    
    In production, this would validate JWT tokens or API keys
    For development, returns a default analyst user
    """
    # Development mode - return default user
    if os.getenv("SOC_ENV", "development") == "development":
        return AuthUser(
            user_id="dev-user-001",
            username="dev_analyst",
            email="analyst@soc.local",
            roles=["analyst", "responder"],
            permissions=[
                "alerts:read", "alerts:write",
                "incidents:read", "incidents:write",
                "investigations:read", "investigations:write",
                "threat_intel:read",
                "response:read", "response:execute",
                "hunting:read", "hunting:execute",
                "forensics:read",
                "compliance:read",
                "workflows:read", "workflows:execute"
            ]
        )
    
    # Production validation
    if credentials:
        token = credentials.credentials
        # TODO: Validate JWT token
        # user_data = validate_jwt(token)
        raise HTTPException(status_code=401, detail="Token validation not implemented")
    
    if api_key:
        # TODO: Validate API key
        # user_data = validate_api_key(api_key)
        raise HTTPException(status_code=401, detail="API key validation not implemented")
    
    raise HTTPException(status_code=401, detail="Authentication required")


async def get_optional_user(
    credentials: HTTPAuthorizationCredentials = Security(security_bearer),
    api_key: str = Security(api_key_header)
) -> Optional[AuthUser]:
    """Get current user if authenticated, None otherwise"""
    try:
        return await get_current_user(credentials, api_key)
    except HTTPException:
        return None


def require_roles(*roles: str):
    """Dependency that requires specific roles"""
    async def check_roles(user: AuthUser = Depends(get_current_user)):
        if not user.has_any_role(list(roles)):
            raise HTTPException(
                status_code=403,
                detail=f"Required roles: {', '.join(roles)}"
            )
        return user
    return check_roles


def require_permissions(*permissions: str):
    """Dependency that requires specific permissions"""
    async def check_permissions(user: AuthUser = Depends(get_current_user)):
        missing = [p for p in permissions if not user.has_permission(p)]
        if missing:
            raise HTTPException(
                status_code=403,
                detail=f"Missing permissions: {', '.join(missing)}"
            )
        return user
    return check_permissions


# ============== Configuration ==============

class Settings:
    """Application settings"""
    
    def __init__(self):
        # Environment
        self.env = os.getenv("SOC_ENV", "development")
        self.debug = os.getenv("SOC_DEBUG", "true").lower() == "true"
        
        # API settings
        self.api_prefix = os.getenv("SOC_API_PREFIX", "/api/v1")
        self.api_title = "Agentic SOC Platform API"
        self.api_version = "1.0.0"
        
        # Database
        self.database_url = os.getenv("SOC_DATABASE_URL", "sqlite:///./soc.db")
        self.redis_url = os.getenv("SOC_REDIS_URL", "redis://localhost:6379")
        
        # Security
        self.secret_key = os.getenv("SOC_SECRET_KEY", "dev-secret-key-change-in-production")
        self.token_expiry_hours = int(os.getenv("SOC_TOKEN_EXPIRY_HOURS", "24"))
        
        # CORS
        self.cors_origins = os.getenv("SOC_CORS_ORIGINS", "*").split(",")
        
        # Logging
        self.log_level = os.getenv("SOC_LOG_LEVEL", "INFO")
        
        # Agent settings
        self.agent_timeout_seconds = int(os.getenv("SOC_AGENT_TIMEOUT", "300"))
        self.max_concurrent_tasks = int(os.getenv("SOC_MAX_CONCURRENT_TASKS", "10"))
        
        # SLM settings
        self.slm_model_path = os.getenv("SOC_SLM_MODEL_PATH", "./models/pretrained")
        self.slm_inference_device = os.getenv("SOC_SLM_DEVICE", "cpu")
        
        # External integrations
        self.siem_url = os.getenv("SOC_SIEM_URL", "")
        self.edr_url = os.getenv("SOC_EDR_URL", "")
        self.soar_url = os.getenv("SOC_SOAR_URL", "")
        self.threat_intel_api_key = os.getenv("SOC_THREAT_INTEL_API_KEY", "")


@lru_cache()
def get_settings() -> Settings:
    """Get cached application settings"""
    return Settings()


# ============== Service Dependencies ==============

class OrchestratorService:
    """Orchestrator service for agent coordination"""
    
    def __init__(self, settings: Settings):
        self.settings = settings
        self.agents = {}
        self.task_queue = []
    
    async def submit_task(self, agent_name: str, task: Dict[str, Any]) -> str:
        """Submit a task to an agent"""
        task_id = f"task-{datetime.utcnow().strftime('%Y%m%d%H%M%S')}"
        self.task_queue.append({
            "task_id": task_id,
            "agent": agent_name,
            "task": task,
            "submitted_at": datetime.utcnow()
        })
        logger.info(f"Task {task_id} submitted to {agent_name}")
        return task_id
    
    async def get_agent_status(self, agent_name: str) -> Dict[str, Any]:
        """Get status of an agent"""
        return {
            "agent": agent_name,
            "status": "active",
            "tasks_pending": len([t for t in self.task_queue if t["agent"] == agent_name]),
            "last_heartbeat": datetime.utcnow().isoformat()
        }
    
    async def get_all_agent_status(self) -> Dict[str, Any]:
        """Get status of all agents"""
        agents = [
            "detection", "triage", "threat_intel", "investigation",
            "response", "hunting", "forensics", "compliance", "orchestrator"
        ]
        return {
            agent: await self.get_agent_status(agent)
            for agent in agents
        }


class MetricsCollector:
    """Metrics collection service"""
    
    def __init__(self, settings: Settings):
        self.settings = settings
        self.metrics = {}
        self.counters = {}
        self.gauges = {}
        self.histograms = {}
    
    def increment(self, name: str, value: int = 1, labels: Dict[str, str] = None):
        """Increment a counter metric"""
        key = self._make_key(name, labels)
        self.counters[key] = self.counters.get(key, 0) + value
    
    def set_gauge(self, name: str, value: float, labels: Dict[str, str] = None):
        """Set a gauge metric"""
        key = self._make_key(name, labels)
        self.gauges[key] = value
    
    def observe(self, name: str, value: float, labels: Dict[str, str] = None):
        """Record a histogram observation"""
        key = self._make_key(name, labels)
        if key not in self.histograms:
            self.histograms[key] = []
        self.histograms[key].append(value)
    
    def _make_key(self, name: str, labels: Dict[str, str] = None) -> str:
        """Create a unique key for a metric"""
        if not labels:
            return name
        label_str = ",".join(f"{k}={v}" for k, v in sorted(labels.items()))
        return f"{name}{{{label_str}}}"
    
    def get_metrics(self) -> Dict[str, Any]:
        """Get all collected metrics"""
        return {
            "counters": self.counters.copy(),
            "gauges": self.gauges.copy(),
            "histograms": {
                k: {
                    "count": len(v),
                    "sum": sum(v),
                    "avg": sum(v) / len(v) if v else 0,
                    "min": min(v) if v else 0,
                    "max": max(v) if v else 0
                }
                for k, v in self.histograms.items()
            },
            "timestamp": datetime.utcnow().isoformat()
        }


# Service singletons
_orchestrator: Optional[OrchestratorService] = None
_metrics_collector: Optional[MetricsCollector] = None


async def get_orchestrator(settings: Settings = Depends(get_settings)) -> OrchestratorService:
    """Get orchestrator service instance"""
    global _orchestrator
    if _orchestrator is None:
        _orchestrator = OrchestratorService(settings)
    return _orchestrator


async def get_metrics_collector(settings: Settings = Depends(get_settings)) -> MetricsCollector:
    """Get metrics collector instance"""
    global _metrics_collector
    if _metrics_collector is None:
        _metrics_collector = MetricsCollector(settings)
    return _metrics_collector


# ============== Request Context ==============

class RequestContext:
    """Request context with tracing and metadata"""
    
    def __init__(
        self,
        request_id: str,
        user: Optional[AuthUser],
        start_time: datetime,
        metadata: Dict[str, Any] = None
    ):
        self.request_id = request_id
        self.user = user
        self.start_time = start_time
        self.metadata = metadata or {}
    
    def get_duration_ms(self) -> float:
        """Get request duration in milliseconds"""
        return (datetime.utcnow() - self.start_time).total_seconds() * 1000


async def get_request_context(
    request: Request,
    user: Optional[AuthUser] = Depends(get_optional_user)
) -> RequestContext:
    """Get request context for tracing"""
    request_id = request.headers.get("X-Request-ID", f"req-{datetime.utcnow().strftime('%Y%m%d%H%M%S%f')}")
    
    return RequestContext(
        request_id=request_id,
        user=user,
        start_time=datetime.utcnow(),
        metadata={
            "path": request.url.path,
            "method": request.method,
            "client_host": request.client.host if request.client else None
        }
    )


# ============== Rate Limiting ==============

class RateLimiter:
    """Simple in-memory rate limiter"""
    
    def __init__(self, requests_per_minute: int = 60):
        self.requests_per_minute = requests_per_minute
        self.requests: Dict[str, List[datetime]] = {}
    
    def check_rate_limit(self, key: str) -> bool:
        """Check if request is within rate limit"""
        now = datetime.utcnow()
        
        # Clean old requests
        if key in self.requests:
            self.requests[key] = [
                ts for ts in self.requests[key]
                if (now - ts).total_seconds() < 60
            ]
        else:
            self.requests[key] = []
        
        # Check limit
        if len(self.requests[key]) >= self.requests_per_minute:
            return False
        
        # Record request
        self.requests[key].append(now)
        return True
    
    def get_remaining(self, key: str) -> int:
        """Get remaining requests for key"""
        if key not in self.requests:
            return self.requests_per_minute
        return max(0, self.requests_per_minute - len(self.requests[key]))


_rate_limiter = RateLimiter()


async def check_rate_limit(
    request: Request,
    user: Optional[AuthUser] = Depends(get_optional_user)
):
    """Dependency to check rate limits"""
    # Use user ID or client IP as rate limit key
    if user:
        key = f"user:{user.user_id}"
    else:
        key = f"ip:{request.client.host if request.client else 'unknown'}"
    
    if not _rate_limiter.check_rate_limit(key):
        raise HTTPException(
            status_code=429,
            detail="Rate limit exceeded",
            headers={
                "X-RateLimit-Remaining": "0",
                "X-RateLimit-Reset": "60"
            }
        )
    
    return _rate_limiter.get_remaining(key)


# ============== Pagination ==============

class PaginationParams:
    """Common pagination parameters"""
    
    def __init__(
        self,
        skip: int = 0,
        limit: int = 50,
        sort_by: Optional[str] = None,
        sort_order: str = "desc"
    ):
        self.skip = max(0, skip)
        self.limit = min(max(1, limit), 100)
        self.sort_by = sort_by
        self.sort_order = sort_order if sort_order in ["asc", "desc"] else "desc"
    
    def paginate(self, items: list) -> list:
        """Apply pagination to a list"""
        return items[self.skip:self.skip + self.limit]


def get_pagination(
    skip: int = 0,
    limit: int = 50,
    sort_by: Optional[str] = None,
    sort_order: str = "desc"
) -> PaginationParams:
    """Dependency to get pagination parameters"""
    return PaginationParams(skip, limit, sort_by, sort_order)
