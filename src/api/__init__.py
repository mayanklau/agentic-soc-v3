"""
API Module
==========

FastAPI-based REST and WebSocket API for the Agentic SOC Platform.

Submodules:
    - routes: API endpoint handlers
    - websocket: Real-time WebSocket communication
    - dependencies: Shared dependency injection
"""

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .app import app, create_app

__all__ = ["app", "create_app"]
