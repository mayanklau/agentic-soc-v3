"""
WebSocket Connection Manager - Agentic SOC Platform
Real-time communication for alerts, updates, and agent coordination
"""

from fastapi import WebSocket, WebSocketDisconnect
from typing import Dict, List, Set, Optional, Any
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
import json
import asyncio
import uuid
import logging

logger = logging.getLogger(__name__)


class MessageType(str, Enum):
    """WebSocket message types"""
    # System messages
    CONNECT = "connect"
    DISCONNECT = "disconnect"
    HEARTBEAT = "heartbeat"
    ERROR = "error"
    
    # Alert messages
    ALERT_NEW = "alert.new"
    ALERT_UPDATE = "alert.update"
    ALERT_ESCALATE = "alert.escalate"
    ALERT_CLOSE = "alert.close"
    
    # Incident messages
    INCIDENT_NEW = "incident.new"
    INCIDENT_UPDATE = "incident.update"
    INCIDENT_ESCALATE = "incident.escalate"
    INCIDENT_RESOLVE = "incident.resolve"
    
    # Investigation messages
    INVESTIGATION_START = "investigation.start"
    INVESTIGATION_UPDATE = "investigation.update"
    INVESTIGATION_COMPLETE = "investigation.complete"
    
    # Agent messages
    AGENT_STATUS = "agent.status"
    AGENT_TASK_START = "agent.task.start"
    AGENT_TASK_COMPLETE = "agent.task.complete"
    AGENT_TASK_ERROR = "agent.task.error"
    AGENT_COLLABORATION = "agent.collaboration"
    
    # Workflow messages
    WORKFLOW_START = "workflow.start"
    WORKFLOW_STEP = "workflow.step"
    WORKFLOW_COMPLETE = "workflow.complete"
    WORKFLOW_ERROR = "workflow.error"
    
    # Response messages
    RESPONSE_ACTION = "response.action"
    RESPONSE_CONTAINMENT = "response.containment"
    RESPONSE_PLAYBOOK = "response.playbook"
    
    # Threat Intel messages
    THREAT_INTEL_NEW = "threat_intel.new"
    THREAT_INTEL_IOC = "threat_intel.ioc"
    THREAT_INTEL_MATCH = "threat_intel.match"
    
    # Hunting messages
    HUNT_START = "hunt.start"
    HUNT_FINDING = "hunt.finding"
    HUNT_COMPLETE = "hunt.complete"
    
    # Compliance messages
    COMPLIANCE_VIOLATION = "compliance.violation"
    COMPLIANCE_ASSESSMENT = "compliance.assessment"
    
    # Metrics messages
    METRICS_UPDATE = "metrics.update"
    METRICS_THRESHOLD = "metrics.threshold"
    
    # Chat/notification messages
    NOTIFICATION = "notification"
    CHAT_MESSAGE = "chat.message"


@dataclass
class WebSocketClient:
    """Represents a connected WebSocket client"""
    client_id: str
    websocket: WebSocket
    connected_at: datetime
    subscriptions: Set[str] = field(default_factory=set)
    user_id: Optional[str] = None
    role: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)
    last_heartbeat: datetime = field(default_factory=datetime.utcnow)


@dataclass
class Message:
    """WebSocket message structure"""
    message_type: MessageType
    payload: Dict[str, Any]
    timestamp: datetime = field(default_factory=datetime.utcnow)
    message_id: str = field(default_factory=lambda: str(uuid.uuid4())[:12])
    source: Optional[str] = None
    target: Optional[str] = None


class ConnectionManager:
    """
    Manages WebSocket connections for real-time communication
    
    Features:
    - Connection management with client tracking
    - Channel-based subscriptions (topic-based pub/sub)
    - Targeted messaging (to specific clients or groups)
    - Heartbeat monitoring for connection health
    - Message queuing for offline clients
    - Broadcast capabilities
    """
    
    def __init__(self):
        # Active connections: client_id -> WebSocketClient
        self.connections: Dict[str, WebSocketClient] = {}
        
        # Channel subscriptions: channel -> set of client_ids
        self.channels: Dict[str, Set[str]] = {}
        
        # User to client mapping: user_id -> set of client_ids
        self.user_connections: Dict[str, Set[str]] = {}
        
        # Message queue for offline delivery
        self.message_queue: Dict[str, List[Message]] = {}
        
        # Heartbeat tracking
        self.heartbeat_interval = 30  # seconds
        self.heartbeat_timeout = 90  # seconds
        
        # Statistics
        self.stats = {
            "total_connections": 0,
            "total_messages_sent": 0,
            "total_messages_received": 0,
            "peak_connections": 0
        }
    
    async def connect(
        self,
        websocket: WebSocket,
        client_id: Optional[str] = None,
        user_id: Optional[str] = None,
        role: Optional[str] = None,
        subscriptions: Optional[List[str]] = None
    ) -> str:
        """
        Accept a new WebSocket connection
        
        Args:
            websocket: The WebSocket connection
            client_id: Optional client identifier
            user_id: Optional user identifier
            role: Optional user role
            subscriptions: Optional list of channels to subscribe to
        
        Returns:
            client_id: The assigned client ID
        """
        await websocket.accept()
        
        client_id = client_id or str(uuid.uuid4())[:12]
        
        client = WebSocketClient(
            client_id=client_id,
            websocket=websocket,
            connected_at=datetime.utcnow(),
            subscriptions=set(subscriptions or []),
            user_id=user_id,
            role=role
        )
        
        self.connections[client_id] = client
        
        # Track user connections
        if user_id:
            if user_id not in self.user_connections:
                self.user_connections[user_id] = set()
            self.user_connections[user_id].add(client_id)
        
        # Subscribe to channels
        for channel in client.subscriptions:
            if channel not in self.channels:
                self.channels[channel] = set()
            self.channels[channel].add(client_id)
        
        # Update stats
        self.stats["total_connections"] += 1
        if len(self.connections) > self.stats["peak_connections"]:
            self.stats["peak_connections"] = len(self.connections)
        
        # Send connection confirmation
        await self.send_to_client(client_id, Message(
            message_type=MessageType.CONNECT,
            payload={
                "client_id": client_id,
                "subscriptions": list(client.subscriptions),
                "server_time": datetime.utcnow().isoformat()
            }
        ))
        
        # Deliver queued messages
        await self._deliver_queued_messages(client_id)
        
        logger.info(f"Client connected: {client_id} (user: {user_id})")
        
        return client_id
    
    async def disconnect(self, client_id: str):
        """
        Handle client disconnection
        
        Args:
            client_id: The client to disconnect
        """
        if client_id not in self.connections:
            return
        
        client = self.connections[client_id]
        
        # Remove from channels
        for channel in client.subscriptions:
            if channel in self.channels:
                self.channels[channel].discard(client_id)
                if not self.channels[channel]:
                    del self.channels[channel]
        
        # Remove from user connections
        if client.user_id and client.user_id in self.user_connections:
            self.user_connections[client.user_id].discard(client_id)
            if not self.user_connections[client.user_id]:
                del self.user_connections[client.user_id]
        
        # Remove connection
        del self.connections[client_id]
        
        logger.info(f"Client disconnected: {client_id}")
    
    async def subscribe(self, client_id: str, channels: List[str]):
        """
        Subscribe a client to channels
        
        Args:
            client_id: The client ID
            channels: List of channels to subscribe to
        """
        if client_id not in self.connections:
            return
        
        client = self.connections[client_id]
        
        for channel in channels:
            client.subscriptions.add(channel)
            if channel not in self.channels:
                self.channels[channel] = set()
            self.channels[channel].add(client_id)
        
        logger.debug(f"Client {client_id} subscribed to: {channels}")
    
    async def unsubscribe(self, client_id: str, channels: List[str]):
        """
        Unsubscribe a client from channels
        
        Args:
            client_id: The client ID
            channels: List of channels to unsubscribe from
        """
        if client_id not in self.connections:
            return
        
        client = self.connections[client_id]
        
        for channel in channels:
            client.subscriptions.discard(channel)
            if channel in self.channels:
                self.channels[channel].discard(client_id)
                if not self.channels[channel]:
                    del self.channels[channel]
        
        logger.debug(f"Client {client_id} unsubscribed from: {channels}")
    
    async def send_to_client(self, client_id: str, message: Message) -> bool:
        """
        Send a message to a specific client
        
        Args:
            client_id: Target client ID
            message: Message to send
        
        Returns:
            bool: True if sent successfully
        """
        if client_id not in self.connections:
            # Queue message for later delivery
            self._queue_message(client_id, message)
            return False
        
        try:
            client = self.connections[client_id]
            await client.websocket.send_json({
                "type": message.message_type.value,
                "payload": message.payload,
                "timestamp": message.timestamp.isoformat(),
                "message_id": message.message_id,
                "source": message.source
            })
            self.stats["total_messages_sent"] += 1
            return True
        except Exception as e:
            logger.error(f"Failed to send message to {client_id}: {e}")
            await self.disconnect(client_id)
            return False
    
    async def send_to_user(self, user_id: str, message: Message) -> int:
        """
        Send a message to all connections for a user
        
        Args:
            user_id: Target user ID
            message: Message to send
        
        Returns:
            int: Number of clients message was sent to
        """
        if user_id not in self.user_connections:
            return 0
        
        sent_count = 0
        for client_id in list(self.user_connections[user_id]):
            if await self.send_to_client(client_id, message):
                sent_count += 1
        
        return sent_count
    
    async def send_to_channel(self, channel: str, message: Message) -> int:
        """
        Send a message to all subscribers of a channel
        
        Args:
            channel: Target channel
            message: Message to send
        
        Returns:
            int: Number of clients message was sent to
        """
        if channel not in self.channels:
            return 0
        
        sent_count = 0
        for client_id in list(self.channels[channel]):
            if await self.send_to_client(client_id, message):
                sent_count += 1
        
        return sent_count
    
    async def broadcast(self, message: Message, exclude: Optional[Set[str]] = None) -> int:
        """
        Broadcast a message to all connected clients
        
        Args:
            message: Message to broadcast
            exclude: Set of client IDs to exclude
        
        Returns:
            int: Number of clients message was sent to
        """
        exclude = exclude or set()
        sent_count = 0
        
        for client_id in list(self.connections.keys()):
            if client_id not in exclude:
                if await self.send_to_client(client_id, message):
                    sent_count += 1
        
        return sent_count
    
    async def receive_message(self, client_id: str, data: Dict[str, Any]):
        """
        Process a received message from a client
        
        Args:
            client_id: Source client ID
            data: Received message data
        """
        self.stats["total_messages_received"] += 1
        
        if client_id in self.connections:
            self.connections[client_id].last_heartbeat = datetime.utcnow()
        
        message_type = data.get("type", "")
        
        # Handle heartbeat
        if message_type == MessageType.HEARTBEAT.value:
            await self.send_to_client(client_id, Message(
                message_type=MessageType.HEARTBEAT,
                payload={"server_time": datetime.utcnow().isoformat()}
            ))
            return
        
        # Handle subscription requests
        if message_type == "subscribe":
            channels = data.get("payload", {}).get("channels", [])
            await self.subscribe(client_id, channels)
            return
        
        if message_type == "unsubscribe":
            channels = data.get("payload", {}).get("channels", [])
            await self.unsubscribe(client_id, channels)
            return
        
        # Log other messages for processing by handlers
        logger.debug(f"Received message from {client_id}: {message_type}")
    
    def _queue_message(self, client_id: str, message: Message):
        """Queue a message for later delivery"""
        if client_id not in self.message_queue:
            self.message_queue[client_id] = []
        
        # Limit queue size
        if len(self.message_queue[client_id]) < 100:
            self.message_queue[client_id].append(message)
    
    async def _deliver_queued_messages(self, client_id: str):
        """Deliver queued messages to a reconnected client"""
        if client_id not in self.message_queue:
            return
        
        messages = self.message_queue.pop(client_id)
        for message in messages:
            await self.send_to_client(client_id, message)
    
    async def heartbeat_check(self):
        """Check for stale connections and disconnect them"""
        now = datetime.utcnow()
        stale_clients = []
        
        for client_id, client in self.connections.items():
            age = (now - client.last_heartbeat).total_seconds()
            if age > self.heartbeat_timeout:
                stale_clients.append(client_id)
        
        for client_id in stale_clients:
            logger.warning(f"Disconnecting stale client: {client_id}")
            await self.disconnect(client_id)
    
    def get_stats(self) -> Dict[str, Any]:
        """Get connection statistics"""
        return {
            **self.stats,
            "active_connections": len(self.connections),
            "active_channels": len(self.channels),
            "active_users": len(self.user_connections),
            "queued_messages": sum(len(q) for q in self.message_queue.values())
        }
    
    def get_client_info(self, client_id: str) -> Optional[Dict[str, Any]]:
        """Get information about a specific client"""
        if client_id not in self.connections:
            return None
        
        client = self.connections[client_id]
        return {
            "client_id": client.client_id,
            "user_id": client.user_id,
            "role": client.role,
            "connected_at": client.connected_at.isoformat(),
            "subscriptions": list(client.subscriptions),
            "last_heartbeat": client.last_heartbeat.isoformat()
        }
    
    def get_channel_subscribers(self, channel: str) -> List[str]:
        """Get list of subscribers for a channel"""
        return list(self.channels.get(channel, set()))


# Global connection manager instance
manager = ConnectionManager()


# ============== Convenience Functions ==============

async def notify_alert(alert_data: Dict[str, Any], message_type: MessageType = MessageType.ALERT_NEW):
    """Send alert notification to subscribed clients"""
    message = Message(
        message_type=message_type,
        payload=alert_data,
        source="detection_engine"
    )
    await manager.send_to_channel("alerts", message)
    await manager.send_to_channel(f"alerts.{alert_data.get('severity', 'medium')}", message)


async def notify_incident(incident_data: Dict[str, Any], message_type: MessageType = MessageType.INCIDENT_NEW):
    """Send incident notification"""
    message = Message(
        message_type=message_type,
        payload=incident_data,
        source="incident_manager"
    )
    await manager.send_to_channel("incidents", message)


async def notify_agent_status(agent_name: str, status: str, details: Dict[str, Any] = None):
    """Send agent status update"""
    message = Message(
        message_type=MessageType.AGENT_STATUS,
        payload={
            "agent": agent_name,
            "status": status,
            "details": details or {},
            "timestamp": datetime.utcnow().isoformat()
        },
        source=agent_name
    )
    await manager.send_to_channel("agents", message)
    await manager.send_to_channel(f"agents.{agent_name}", message)


async def notify_workflow_event(
    workflow_id: str,
    workflow_name: str,
    event_type: MessageType,
    details: Dict[str, Any] = None
):
    """Send workflow event notification"""
    message = Message(
        message_type=event_type,
        payload={
            "workflow_id": workflow_id,
            "workflow_name": workflow_name,
            "details": details or {},
            "timestamp": datetime.utcnow().isoformat()
        },
        source="workflow_engine"
    )
    await manager.send_to_channel("workflows", message)
    await manager.send_to_channel(f"workflows.{workflow_id}", message)


async def notify_threat_intel(intel_data: Dict[str, Any], message_type: MessageType = MessageType.THREAT_INTEL_NEW):
    """Send threat intelligence notification"""
    message = Message(
        message_type=message_type,
        payload=intel_data,
        source="threat_intel"
    )
    await manager.send_to_channel("threat_intel", message)


async def notify_compliance_event(event_data: Dict[str, Any], message_type: MessageType):
    """Send compliance event notification"""
    message = Message(
        message_type=message_type,
        payload=event_data,
        source="compliance_engine"
    )
    await manager.send_to_channel("compliance", message)


async def send_notification(
    title: str,
    body: str,
    severity: str = "info",
    target_users: Optional[List[str]] = None,
    target_roles: Optional[List[str]] = None
):
    """Send a general notification"""
    message = Message(
        message_type=MessageType.NOTIFICATION,
        payload={
            "title": title,
            "body": body,
            "severity": severity,
            "timestamp": datetime.utcnow().isoformat()
        },
        source="system"
    )
    
    if target_users:
        for user_id in target_users:
            await manager.send_to_user(user_id, message)
    elif target_roles:
        # Send to users with matching roles
        for client_id, client in manager.connections.items():
            if client.role in target_roles:
                await manager.send_to_client(client_id, message)
    else:
        await manager.broadcast(message)


# ============== WebSocket Endpoint Handler ==============

async def websocket_endpoint(websocket: WebSocket, client_id: Optional[str] = None):
    """
    Main WebSocket endpoint handler
    
    Usage in FastAPI:
        @app.websocket("/ws/{client_id}")
        async def websocket_route(websocket: WebSocket, client_id: str = None):
            await websocket_endpoint(websocket, client_id)
    """
    assigned_id = await manager.connect(websocket, client_id)
    
    try:
        while True:
            data = await websocket.receive_json()
            await manager.receive_message(assigned_id, data)
    except WebSocketDisconnect:
        await manager.disconnect(assigned_id)
    except Exception as e:
        logger.error(f"WebSocket error for {assigned_id}: {e}")
        await manager.disconnect(assigned_id)


# ============== Background Tasks ==============

async def heartbeat_monitor():
    """Background task to monitor connection health"""
    while True:
        await asyncio.sleep(30)
        await manager.heartbeat_check()


async def metrics_broadcaster():
    """Background task to broadcast metrics updates"""
    while True:
        await asyncio.sleep(60)
        
        message = Message(
            message_type=MessageType.METRICS_UPDATE,
            payload={
                "connections": manager.get_stats(),
                "timestamp": datetime.utcnow().isoformat()
            },
            source="metrics"
        )
        await manager.send_to_channel("metrics", message)
