"""
API Dependencies
================

Shared dependency injection for FastAPI routes.

Provides:
    - Authentication and authorization
    - Database session management
    - Agent instance access
    - Rate limiting
    - Request validation
"""

from .auth import get_current_user, require_role, api_key_auth
from .database import get_db, get_async_db
from .agents import get_agent_manager

__all__ = [
    "get_current_user",
    "require_role", 
    "api_key_auth",
    "get_db",
    "get_async_db",
    "get_agent_manager",
]
