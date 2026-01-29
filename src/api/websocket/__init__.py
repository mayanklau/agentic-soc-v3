"""
WebSocket Module
================

Real-time WebSocket communication for the SOC platform.

Provides:
    - Live alert notifications
    - Investigation updates
    - Agent status streaming
    - Playbook execution progress
"""

from .manager import WebSocketManager, ConnectionManager

__all__ = ["WebSocketManager", "ConnectionManager"]
