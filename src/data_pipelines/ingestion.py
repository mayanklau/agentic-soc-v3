"""
Data Ingestion Pipeline - Agentic SOC Platform
Collect and ingest security data from various sources
"""

import asyncio
import json
import logging
from datetime import datetime
from typing import Any, Dict, List, Optional, Callable, AsyncIterator
from dataclasses import dataclass, field
from enum import Enum
from abc import ABC, abstractmethod
import uuid

logger = logging.getLogger(__name__)


# ============== Enums ==============

class SourceType(str, Enum):
    SIEM = "siem"
    EDR = "edr"
    FIREWALL = "firewall"
    IDS_IPS = "ids_ips"
    WAF = "waf"
    CLOUD = "cloud"
    IDENTITY = "identity"
    EMAIL = "email"
    ENDPOINT = "endpoint"
    NETWORK = "network"
    APPLICATION = "application"
    CUSTOM = "custom"


class IngestionStatus(str, Enum):
    ACTIVE = "active"
    PAUSED = "paused"
    ERROR = "error"
    STOPPED = "stopped"


# ============== Data Models ==============

@dataclass
class RawEvent:
    """Raw event from a data source"""
    event_id: str
    source_type: SourceType
    source_name: str
    raw_data: Dict[str, Any]
    timestamp: datetime
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class IngestionMetrics:
    """Metrics for ingestion pipeline"""
    events_received: int = 0
    events_processed: int = 0
    events_failed: int = 0
    bytes_received: int = 0
    last_event_time: Optional[datetime] = None
    errors: List[str] = field(default_factory=list)


@dataclass
class SourceConfig:
    """Configuration for a data source"""
    source_id: str
    source_type: SourceType
    name: str
    enabled: bool = True
    connection: Dict[str, Any] = field(default_factory=dict)
    filters: Dict[str, Any] = field(default_factory=dict)
    batch_size: int = 100
    poll_interval_seconds: int = 10
    retry_attempts: int = 3
    retry_delay_seconds: int = 5


# ============== Abstract Base Connector ==============

class DataConnector(ABC):
    """Abstract base class for data source connectors"""
    
    def __init__(self, config: SourceConfig):
        self.config = config
        self.status = IngestionStatus.STOPPED
        self.metrics = IngestionMetrics()
        self._running = False
    
    @abstractmethod
    async def connect(self) -> bool:
        """Establish connection to data source"""
        pass
    
    @abstractmethod
    async def disconnect(self) -> bool:
        """Close connection to data source"""
        pass
    
    @abstractmethod
    async def fetch_events(self) -> AsyncIterator[RawEvent]:
        """Fetch events from data source"""
        pass
    
    @abstractmethod
    async def health_check(self) -> bool:
        """Check if connection is healthy"""
        pass
    
    def _create_event(self, data: Dict[str, Any]) -> RawEvent:
        """Create a RawEvent from data"""
        return RawEvent(
            event_id=str(uuid.uuid4()),
            source_type=self.config.source_type,
            source_name=self.config.name,
            raw_data=data,
            timestamp=datetime.utcnow(),
            metadata={
                "source_id": self.config.source_id,
                "ingestion_time": datetime.utcnow().isoformat()
            }
        )


# ============== Concrete Connectors ==============

class SIEMConnector(DataConnector):
    """Connector for SIEM systems (Splunk, QRadar, etc.)"""
    
    async def connect(self) -> bool:
        logger.info(f"Connecting to SIEM: {self.config.name}")
        # Simulate connection
        await asyncio.sleep(0.1)
        self.status = IngestionStatus.ACTIVE
        return True
    
    async def disconnect(self) -> bool:
        logger.info(f"Disconnecting from SIEM: {self.config.name}")
        self.status = IngestionStatus.STOPPED
        return True
    
    async def fetch_events(self) -> AsyncIterator[RawEvent]:
        """Fetch events from SIEM via API or saved search"""
        # Simulate fetching events
        sample_events = [
            {
                "time": datetime.utcnow().isoformat(),
                "source": "siem",
                "event_type": "authentication",
                "user": "user@example.com",
                "action": "login_success",
                "src_ip": "192.168.1.100"
            },
            {
                "time": datetime.utcnow().isoformat(),
                "source": "siem",
                "event_type": "network",
                "src_ip": "10.0.0.50",
                "dst_ip": "203.0.113.10",
                "dst_port": 443,
                "bytes": 15000
            }
        ]
        
        for data in sample_events:
            self.metrics.events_received += 1
            yield self._create_event(data)
    
    async def health_check(self) -> bool:
        return self.status == IngestionStatus.ACTIVE


class EDRConnector(DataConnector):
    """Connector for EDR systems (CrowdStrike, Carbon Black, etc.)"""
    
    async def connect(self) -> bool:
        logger.info(f"Connecting to EDR: {self.config.name}")
        await asyncio.sleep(0.1)
        self.status = IngestionStatus.ACTIVE
        return True
    
    async def disconnect(self) -> bool:
        self.status = IngestionStatus.STOPPED
        return True
    
    async def fetch_events(self) -> AsyncIterator[RawEvent]:
        """Fetch endpoint detection events"""
        sample_events = [
            {
                "time": datetime.utcnow().isoformat(),
                "source": "edr",
                "event_type": "process_creation",
                "hostname": "WORKSTATION-001",
                "process_name": "powershell.exe",
                "command_line": "powershell -enc SGVsbG8gV29ybGQ=",
                "parent_process": "cmd.exe",
                "user": "DOMAIN\\user"
            },
            {
                "time": datetime.utcnow().isoformat(),
                "source": "edr",
                "event_type": "file_modification",
                "hostname": "SERVER-DB-01",
                "file_path": "C:\\Windows\\System32\\config\\SAM",
                "action": "read",
                "process_name": "unknown.exe"
            }
        ]
        
        for data in sample_events:
            self.metrics.events_received += 1
            yield self._create_event(data)
    
    async def health_check(self) -> bool:
        return self.status == IngestionStatus.ACTIVE


class CloudConnector(DataConnector):
    """Connector for cloud platforms (AWS, Azure, GCP)"""
    
    async def connect(self) -> bool:
        logger.info(f"Connecting to Cloud: {self.config.name}")
        await asyncio.sleep(0.1)
        self.status = IngestionStatus.ACTIVE
        return True
    
    async def disconnect(self) -> bool:
        self.status = IngestionStatus.STOPPED
        return True
    
    async def fetch_events(self) -> AsyncIterator[RawEvent]:
        """Fetch cloud audit and security events"""
        sample_events = [
            {
                "time": datetime.utcnow().isoformat(),
                "source": "aws_cloudtrail",
                "event_type": "AwsApiCall",
                "event_name": "ConsoleLogin",
                "user_identity": {"type": "IAMUser", "userName": "admin"},
                "source_ip": "198.51.100.50",
                "region": "us-east-1"
            }
        ]
        
        for data in sample_events:
            self.metrics.events_received += 1
            yield self._create_event(data)
    
    async def health_check(self) -> bool:
        return self.status == IngestionStatus.ACTIVE


class SyslogConnector(DataConnector):
    """Connector for Syslog sources"""
    
    async def connect(self) -> bool:
        logger.info(f"Starting Syslog listener: {self.config.name}")
        await asyncio.sleep(0.1)
        self.status = IngestionStatus.ACTIVE
        return True
    
    async def disconnect(self) -> bool:
        self.status = IngestionStatus.STOPPED
        return True
    
    async def fetch_events(self) -> AsyncIterator[RawEvent]:
        """Receive syslog messages"""
        sample_events = [
            {
                "time": datetime.utcnow().isoformat(),
                "source": "syslog",
                "facility": "auth",
                "severity": "info",
                "hostname": "firewall-01",
                "message": "User admin logged in from 192.168.1.50"
            }
        ]
        
        for data in sample_events:
            self.metrics.events_received += 1
            yield self._create_event(data)
    
    async def health_check(self) -> bool:
        return self.status == IngestionStatus.ACTIVE


# ============== Connector Factory ==============

class ConnectorFactory:
    """Factory for creating data connectors"""
    
    _connectors = {
        SourceType.SIEM: SIEMConnector,
        SourceType.EDR: EDRConnector,
        SourceType.CLOUD: CloudConnector,
        SourceType.FIREWALL: SyslogConnector,
        SourceType.IDS_IPS: SyslogConnector,
        SourceType.NETWORK: SyslogConnector
    }
    
    @classmethod
    def create(cls, config: SourceConfig) -> DataConnector:
        """Create a connector based on source type"""
        connector_class = cls._connectors.get(config.source_type)
        if not connector_class:
            raise ValueError(f"Unknown source type: {config.source_type}")
        return connector_class(config)
    
    @classmethod
    def register(cls, source_type: SourceType, connector_class: type):
        """Register a custom connector class"""
        cls._connectors[source_type] = connector_class


# ============== Ingestion Pipeline ==============

class IngestionPipeline:
    """
    Main ingestion pipeline that manages multiple data sources
    
    Features:
    - Multiple concurrent data sources
    - Event buffering and batching
    - Automatic retry on failures
    - Metrics collection
    """
    
    def __init__(
        self,
        event_handler: Callable[[List[RawEvent]], Any] = None,
        buffer_size: int = 1000,
        flush_interval_seconds: int = 5
    ):
        self.sources: Dict[str, DataConnector] = {}
        self.event_handler = event_handler or self._default_handler
        self.buffer_size = buffer_size
        self.flush_interval = flush_interval_seconds
        self.event_buffer: List[RawEvent] = []
        self._running = False
        self._tasks: List[asyncio.Task] = []
        self.metrics = IngestionMetrics()
    
    def add_source(self, config: SourceConfig):
        """Add a data source to the pipeline"""
        connector = ConnectorFactory.create(config)
        self.sources[config.source_id] = connector
        logger.info(f"Added source: {config.name} ({config.source_type})")
    
    def remove_source(self, source_id: str):
        """Remove a data source from the pipeline"""
        if source_id in self.sources:
            del self.sources[source_id]
            logger.info(f"Removed source: {source_id}")
    
    async def start(self):
        """Start the ingestion pipeline"""
        logger.info("Starting ingestion pipeline")
        self._running = True
        
        # Connect to all sources
        for source_id, connector in self.sources.items():
            if connector.config.enabled:
                try:
                    await connector.connect()
                    task = asyncio.create_task(self._ingest_from_source(connector))
                    self._tasks.append(task)
                except Exception as e:
                    logger.error(f"Failed to connect to {source_id}: {e}")
        
        # Start buffer flush task
        self._tasks.append(asyncio.create_task(self._flush_buffer_periodically()))
    
    async def stop(self):
        """Stop the ingestion pipeline"""
        logger.info("Stopping ingestion pipeline")
        self._running = False
        
        # Cancel all tasks
        for task in self._tasks:
            task.cancel()
        
        # Disconnect from all sources
        for connector in self.sources.values():
            await connector.disconnect()
        
        # Flush remaining events
        await self._flush_buffer()
    
    async def _ingest_from_source(self, connector: DataConnector):
        """Ingest events from a single source"""
        while self._running and connector.status == IngestionStatus.ACTIVE:
            try:
                async for event in connector.fetch_events():
                    self.event_buffer.append(event)
                    self.metrics.events_received += 1
                    
                    if len(self.event_buffer) >= self.buffer_size:
                        await self._flush_buffer()
                
                await asyncio.sleep(connector.config.poll_interval_seconds)
                
            except Exception as e:
                logger.error(f"Error ingesting from {connector.config.name}: {e}")
                connector.status = IngestionStatus.ERROR
                self.metrics.errors.append(str(e))
                await asyncio.sleep(connector.config.retry_delay_seconds)
    
    async def _flush_buffer_periodically(self):
        """Periodically flush the event buffer"""
        while self._running:
            await asyncio.sleep(self.flush_interval)
            if self.event_buffer:
                await self._flush_buffer()
    
    async def _flush_buffer(self):
        """Flush buffered events to handler"""
        if not self.event_buffer:
            return
        
        events = self.event_buffer.copy()
        self.event_buffer.clear()
        
        try:
            await self.event_handler(events)
            self.metrics.events_processed += len(events)
            self.metrics.last_event_time = datetime.utcnow()
        except Exception as e:
            logger.error(f"Error processing events: {e}")
            self.metrics.events_failed += len(events)
            # Re-add failed events to buffer for retry
            self.event_buffer.extend(events)
    
    async def _default_handler(self, events: List[RawEvent]):
        """Default event handler - just logs events"""
        for event in events:
            logger.debug(f"Received event: {event.event_id} from {event.source_name}")
    
    def get_metrics(self) -> Dict[str, Any]:
        """Get pipeline metrics"""
        source_metrics = {}
        for source_id, connector in self.sources.items():
            source_metrics[source_id] = {
                "status": connector.status.value,
                "events_received": connector.metrics.events_received,
                "events_processed": connector.metrics.events_processed,
                "events_failed": connector.metrics.events_failed
            }
        
        return {
            "pipeline": {
                "status": "running" if self._running else "stopped",
                "buffer_size": len(self.event_buffer),
                "total_events_received": self.metrics.events_received,
                "total_events_processed": self.metrics.events_processed,
                "total_events_failed": self.metrics.events_failed,
                "last_event_time": self.metrics.last_event_time.isoformat() if self.metrics.last_event_time else None
            },
            "sources": source_metrics
        }
    
    async def health_check(self) -> Dict[str, bool]:
        """Check health of all sources"""
        health = {}
        for source_id, connector in self.sources.items():
            health[source_id] = await connector.health_check()
        return health
