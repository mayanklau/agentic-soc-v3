"""
Data Normalization Pipeline - OCSF (Open Cybersecurity Schema Framework)
Normalizes security events from various sources to OCSF standard format.
"""

import hashlib
import ipaddress
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Callable, Optional
from uuid import uuid4


# =============================================================================
# OCSF Schema Definitions
# =============================================================================

class OCSFCategory(Enum):
    """OCSF Event Categories"""
    SYSTEM_ACTIVITY = 1
    FINDINGS = 2
    IAM = 3
    NETWORK_ACTIVITY = 4
    DISCOVERY = 5
    APPLICATION_ACTIVITY = 6


class OCSFClass(Enum):
    """OCSF Event Classes"""
    # System Activity
    FILE_ACTIVITY = 1001
    KERNEL_ACTIVITY = 1002
    KERNEL_EXTENSION = 1003
    MEMORY_ACTIVITY = 1004
    MODULE_ACTIVITY = 1005
    SCHEDULED_JOB_ACTIVITY = 1006
    PROCESS_ACTIVITY = 1007
    
    # Findings
    SECURITY_FINDING = 2001
    VULNERABILITY_FINDING = 2002
    COMPLIANCE_FINDING = 2003
    DETECTION_FINDING = 2004
    INCIDENT_FINDING = 2005
    
    # IAM
    ACCOUNT_CHANGE = 3001
    AUTHENTICATION = 3002
    AUTHORIZE_SESSION = 3003
    ENTITY_MANAGEMENT = 3004
    USER_ACCESS_MANAGEMENT = 3005
    GROUP_MANAGEMENT = 3006
    
    # Network Activity
    NETWORK_ACTIVITY = 4001
    HTTP_ACTIVITY = 4002
    DNS_ACTIVITY = 4003
    DHCP_ACTIVITY = 4004
    RDP_ACTIVITY = 4005
    SMB_ACTIVITY = 4006
    SSH_ACTIVITY = 4007
    FTP_ACTIVITY = 4008
    EMAIL_ACTIVITY = 4009
    
    # Discovery
    DEVICE_INVENTORY_INFO = 5001
    DEVICE_CONFIG_STATE = 5002
    USER_INVENTORY_INFO = 5003
    
    # Application Activity
    WEB_RESOURCE_ACCESS = 6001
    APPLICATION_LIFECYCLE = 6002
    API_ACTIVITY = 6003
    WEB_RESOURCE_ACTIVITY = 6004


class SeverityLevel(Enum):
    """OCSF Severity Levels"""
    UNKNOWN = 0
    INFORMATIONAL = 1
    LOW = 2
    MEDIUM = 3
    HIGH = 4
    CRITICAL = 5
    FATAL = 6


class StatusCode(Enum):
    """OCSF Status Codes"""
    UNKNOWN = 0
    SUCCESS = 1
    FAILURE = 2
    OTHER = 99


class ActivityType(Enum):
    """Common Activity Types"""
    UNKNOWN = 0
    CREATE = 1
    READ = 2
    UPDATE = 3
    DELETE = 4
    RENAME = 5
    SET_SECURITY = 6
    OPEN = 7
    CLOSE = 8
    SEND = 9
    RECEIVE = 10
    TRAFFIC = 11
    QUERY = 12
    OTHER = 99


# =============================================================================
# OCSF Data Models
# =============================================================================

@dataclass
class OCSFMetadata:
    """OCSF Event Metadata"""
    version: str = "1.1.0"
    product: dict = field(default_factory=lambda: {
        "name": "Agentic SOC Platform",
        "vendor_name": "SOC Operations",
        "version": "1.0.0"
    })
    uid: str = field(default_factory=lambda: str(uuid4()))
    correlation_uid: Optional[str] = None
    logged_time: Optional[datetime] = None
    modified_time: Optional[datetime] = None
    original_time: Optional[datetime] = None
    processed_time: datetime = field(default_factory=datetime.utcnow)
    sequence: Optional[int] = None
    labels: list = field(default_factory=list)
    
    def to_dict(self) -> dict:
        return {
            "version": self.version,
            "product": self.product,
            "uid": self.uid,
            "correlation_uid": self.correlation_uid,
            "logged_time": self.logged_time.isoformat() if self.logged_time else None,
            "modified_time": self.modified_time.isoformat() if self.modified_time else None,
            "original_time": self.original_time.isoformat() if self.original_time else None,
            "processed_time": self.processed_time.isoformat(),
            "sequence": self.sequence,
            "labels": self.labels
        }


@dataclass
class OCSFObservable:
    """OCSF Observable Object"""
    name: str
    type: str
    type_id: int
    value: str
    reputation: Optional[dict] = None
    
    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "type": self.type,
            "type_id": self.type_id,
            "value": self.value,
            "reputation": self.reputation
        }


@dataclass
class OCSFDevice:
    """OCSF Device Object"""
    hostname: Optional[str] = None
    ip: Optional[str] = None
    mac: Optional[str] = None
    name: Optional[str] = None
    os: Optional[dict] = None
    type: Optional[str] = None
    type_id: int = 0
    uid: Optional[str] = None
    domain: Optional[str] = None
    
    def to_dict(self) -> dict:
        return {
            "hostname": self.hostname,
            "ip": self.ip,
            "mac": self.mac,
            "name": self.name,
            "os": self.os,
            "type": self.type,
            "type_id": self.type_id,
            "uid": self.uid,
            "domain": self.domain
        }


@dataclass
class OCSFUser:
    """OCSF User Object"""
    name: Optional[str] = None
    uid: Optional[str] = None
    email: Optional[str] = None
    type: Optional[str] = None
    type_id: int = 0
    domain: Optional[str] = None
    groups: list = field(default_factory=list)
    org_uid: Optional[str] = None
    
    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "uid": self.uid,
            "email": self.email,
            "type": self.type,
            "type_id": self.type_id,
            "domain": self.domain,
            "groups": self.groups,
            "org_uid": self.org_uid
        }


@dataclass
class OCSFProcess:
    """OCSF Process Object"""
    name: Optional[str] = None
    pid: Optional[int] = None
    uid: Optional[str] = None
    cmd_line: Optional[str] = None
    file: Optional[dict] = None
    parent_process: Optional[dict] = None
    user: Optional[dict] = None
    created_time: Optional[datetime] = None
    integrity: Optional[str] = None
    
    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "pid": self.pid,
            "uid": self.uid,
            "cmd_line": self.cmd_line,
            "file": self.file,
            "parent_process": self.parent_process,
            "user": self.user,
            "created_time": self.created_time.isoformat() if self.created_time else None,
            "integrity": self.integrity
        }


@dataclass
class OCSFFile:
    """OCSF File Object"""
    name: Optional[str] = None
    path: Optional[str] = None
    uid: Optional[str] = None
    type: Optional[str] = None
    type_id: int = 0
    size: Optional[int] = None
    hashes: list = field(default_factory=list)
    created_time: Optional[datetime] = None
    modified_time: Optional[datetime] = None
    owner: Optional[dict] = None
    signature: Optional[dict] = None
    
    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "path": self.path,
            "uid": self.uid,
            "type": self.type,
            "type_id": self.type_id,
            "size": self.size,
            "hashes": self.hashes,
            "created_time": self.created_time.isoformat() if self.created_time else None,
            "modified_time": self.modified_time.isoformat() if self.modified_time else None,
            "owner": self.owner,
            "signature": self.signature
        }


@dataclass
class OCSFNetworkEndpoint:
    """OCSF Network Endpoint Object"""
    ip: Optional[str] = None
    port: Optional[int] = None
    hostname: Optional[str] = None
    mac: Optional[str] = None
    domain: Optional[str] = None
    subnet_uid: Optional[str] = None
    interface_uid: Optional[str] = None
    location: Optional[dict] = None
    
    def to_dict(self) -> dict:
        return {
            "ip": self.ip,
            "port": self.port,
            "hostname": self.hostname,
            "mac": self.mac,
            "domain": self.domain,
            "subnet_uid": self.subnet_uid,
            "interface_uid": self.interface_uid,
            "location": self.location
        }


@dataclass
class OCSFEvent:
    """Base OCSF Event"""
    category_uid: int
    class_uid: int
    activity_id: int
    time: datetime
    metadata: OCSFMetadata
    severity_id: int = SeverityLevel.INFORMATIONAL.value
    status_id: int = StatusCode.UNKNOWN.value
    message: Optional[str] = None
    raw_data: Optional[str] = None
    observables: list = field(default_factory=list)
    unmapped: dict = field(default_factory=dict)
    
    # Common objects
    device: Optional[OCSFDevice] = None
    user: Optional[OCSFUser] = None
    actor: Optional[dict] = None
    
    # Network specific
    src_endpoint: Optional[OCSFNetworkEndpoint] = None
    dst_endpoint: Optional[OCSFNetworkEndpoint] = None
    connection_info: Optional[dict] = None
    traffic: Optional[dict] = None
    
    # Process specific
    process: Optional[OCSFProcess] = None
    parent_process: Optional[OCSFProcess] = None
    
    # File specific
    file: Optional[OCSFFile] = None
    
    # Finding specific
    finding: Optional[dict] = None
    
    # Authentication specific
    auth_protocol: Optional[str] = None
    logon_type: Optional[str] = None
    
    def to_dict(self) -> dict:
        result = {
            "category_uid": self.category_uid,
            "class_uid": self.class_uid,
            "activity_id": self.activity_id,
            "time": self.time.isoformat(),
            "metadata": self.metadata.to_dict(),
            "severity_id": self.severity_id,
            "status_id": self.status_id,
            "message": self.message,
            "observables": [o.to_dict() if hasattr(o, 'to_dict') else o for o in self.observables],
            "unmapped": self.unmapped
        }
        
        if self.raw_data:
            result["raw_data"] = self.raw_data
        if self.device:
            result["device"] = self.device.to_dict()
        if self.user:
            result["user"] = self.user.to_dict()
        if self.actor:
            result["actor"] = self.actor
        if self.src_endpoint:
            result["src_endpoint"] = self.src_endpoint.to_dict()
        if self.dst_endpoint:
            result["dst_endpoint"] = self.dst_endpoint.to_dict()
        if self.connection_info:
            result["connection_info"] = self.connection_info
        if self.traffic:
            result["traffic"] = self.traffic
        if self.process:
            result["process"] = self.process.to_dict()
        if self.parent_process:
            result["parent_process"] = self.parent_process.to_dict()
        if self.file:
            result["file"] = self.file.to_dict()
        if self.finding:
            result["finding"] = self.finding
        if self.auth_protocol:
            result["auth_protocol"] = self.auth_protocol
        if self.logon_type:
            result["logon_type"] = self.logon_type
            
        return result


# =============================================================================
# Source-Specific Parsers
# =============================================================================

class BaseNormalizer(ABC):
    """Base class for source-specific normalizers"""
    
    @property
    @abstractmethod
    def source_type(self) -> str:
        """Return the source type this normalizer handles"""
        pass
    
    @abstractmethod
    def normalize(self, event: dict) -> OCSFEvent:
        """Normalize a source event to OCSF format"""
        pass
    
    @abstractmethod
    def can_handle(self, event: dict) -> bool:
        """Check if this normalizer can handle the event"""
        pass
    
    def parse_timestamp(self, ts: Any) -> datetime:
        """Parse various timestamp formats"""
        if isinstance(ts, datetime):
            return ts
        if isinstance(ts, (int, float)):
            # Unix timestamp
            if ts > 1e12:  # Milliseconds
                return datetime.fromtimestamp(ts / 1000)
            return datetime.fromtimestamp(ts)
        if isinstance(ts, str):
            # Try common formats
            formats = [
                "%Y-%m-%dT%H:%M:%S.%fZ",
                "%Y-%m-%dT%H:%M:%SZ",
                "%Y-%m-%dT%H:%M:%S.%f",
                "%Y-%m-%dT%H:%M:%S",
                "%Y-%m-%d %H:%M:%S.%f",
                "%Y-%m-%d %H:%M:%S",
                "%b %d %H:%M:%S",
                "%d/%b/%Y:%H:%M:%S %z"
            ]
            for fmt in formats:
                try:
                    return datetime.strptime(ts, fmt)
                except ValueError:
                    continue
        return datetime.utcnow()
    
    def extract_ip(self, value: str) -> Optional[str]:
        """Extract and validate IP address"""
        try:
            ip = ipaddress.ip_address(value)
            return str(ip)
        except ValueError:
            # Try to extract from string
            ip_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
            match = re.search(ip_pattern, value)
            if match:
                try:
                    ip = ipaddress.ip_address(match.group())
                    return str(ip)
                except ValueError:
                    pass
        return None
    
    def compute_hash(self, data: str) -> str:
        """Compute SHA256 hash of data"""
        return hashlib.sha256(data.encode()).hexdigest()


class WindowsEventLogNormalizer(BaseNormalizer):
    """Normalizer for Windows Event Logs"""
    
    @property
    def source_type(self) -> str:
        return "windows_event_log"
    
    def can_handle(self, event: dict) -> bool:
        return "EventID" in event or "event_id" in event or "System" in event
    
    def normalize(self, event: dict) -> OCSFEvent:
        # Extract event ID
        event_id = event.get("EventID") or event.get("event_id")
        if isinstance(event_id, dict):
            event_id = event_id.get("Value", event_id.get("#text", 0))
        event_id = int(event_id) if event_id else 0
        
        # Map Windows Event IDs to OCSF classes
        class_mapping = {
            # Authentication events
            4624: (OCSFClass.AUTHENTICATION, ActivityType.CREATE, "Successful logon"),
            4625: (OCSFClass.AUTHENTICATION, ActivityType.CREATE, "Failed logon"),
            4634: (OCSFClass.AUTHENTICATION, ActivityType.DELETE, "Logoff"),
            4648: (OCSFClass.AUTHENTICATION, ActivityType.CREATE, "Explicit credential logon"),
            4672: (OCSFClass.AUTHENTICATION, ActivityType.UPDATE, "Special privileges assigned"),
            
            # Account management
            4720: (OCSFClass.ACCOUNT_CHANGE, ActivityType.CREATE, "User account created"),
            4722: (OCSFClass.ACCOUNT_CHANGE, ActivityType.UPDATE, "User account enabled"),
            4725: (OCSFClass.ACCOUNT_CHANGE, ActivityType.UPDATE, "User account disabled"),
            4726: (OCSFClass.ACCOUNT_CHANGE, ActivityType.DELETE, "User account deleted"),
            4738: (OCSFClass.ACCOUNT_CHANGE, ActivityType.UPDATE, "User account changed"),
            4740: (OCSFClass.ACCOUNT_CHANGE, ActivityType.UPDATE, "User account locked"),
            
            # Process events
            4688: (OCSFClass.PROCESS_ACTIVITY, ActivityType.CREATE, "Process created"),
            4689: (OCSFClass.PROCESS_ACTIVITY, ActivityType.DELETE, "Process terminated"),
            
            # Object access
            4663: (OCSFClass.FILE_ACTIVITY, ActivityType.READ, "Object access"),
            
            # Security
            1102: (OCSFClass.SECURITY_FINDING, ActivityType.DELETE, "Audit log cleared"),
        }
        
        class_info = class_mapping.get(event_id, (OCSFClass.SECURITY_FINDING, ActivityType.OTHER, f"Event ID {event_id}"))
        ocsf_class, activity, message = class_info
        
        # Determine category
        if ocsf_class.value >= 3000 and ocsf_class.value < 4000:
            category = OCSFCategory.IAM
        elif ocsf_class.value >= 1000 and ocsf_class.value < 2000:
            category = OCSFCategory.SYSTEM_ACTIVITY
        else:
            category = OCSFCategory.FINDINGS
        
        # Extract timestamp
        timestamp = self.parse_timestamp(
            event.get("TimeCreated", {}).get("@SystemTime") or
            event.get("timestamp") or
            event.get("@timestamp")
        )
        
        # Extract user info
        user = None
        target_user = event.get("TargetUserName") or event.get("EventData", {}).get("TargetUserName")
        target_domain = event.get("TargetDomainName") or event.get("EventData", {}).get("TargetDomainName")
        if target_user:
            user = OCSFUser(
                name=target_user,
                domain=target_domain,
                uid=event.get("TargetUserSid") or event.get("EventData", {}).get("TargetUserSid")
            )
        
        # Extract device info
        device = OCSFDevice(
            hostname=event.get("Computer") or event.get("host", {}).get("name"),
            ip=self.extract_ip(event.get("IpAddress", "") or event.get("EventData", {}).get("IpAddress", ""))
        )
        
        # Extract process info for process events
        process = None
        if event_id in [4688, 4689]:
            process = OCSFProcess(
                name=event.get("NewProcessName") or event.get("EventData", {}).get("NewProcessName"),
                pid=event.get("NewProcessId") or event.get("EventData", {}).get("NewProcessId"),
                cmd_line=event.get("CommandLine") or event.get("EventData", {}).get("CommandLine"),
                parent_process={
                    "name": event.get("ParentProcessName") or event.get("EventData", {}).get("ParentProcessName"),
                    "pid": event.get("ProcessId") or event.get("EventData", {}).get("ProcessId")
                }
            )
        
        # Determine severity
        level = event.get("Level", 4)
        severity_mapping = {1: SeverityLevel.CRITICAL, 2: SeverityLevel.HIGH, 3: SeverityLevel.MEDIUM, 4: SeverityLevel.INFORMATIONAL}
        severity = severity_mapping.get(level, SeverityLevel.INFORMATIONAL)
        
        # Build OCSF event
        return OCSFEvent(
            category_uid=category.value,
            class_uid=ocsf_class.value,
            activity_id=activity.value,
            time=timestamp,
            metadata=OCSFMetadata(
                original_time=timestamp,
                labels=["windows", "event_log"]
            ),
            severity_id=severity.value,
            status_id=StatusCode.SUCCESS.value if event_id not in [4625, 4740] else StatusCode.FAILURE.value,
            message=event.get("Message") or message,
            raw_data=str(event),
            device=device,
            user=user,
            process=process,
            auth_protocol=event.get("AuthenticationPackageName") or event.get("EventData", {}).get("AuthenticationPackageName"),
            logon_type=event.get("LogonType") or event.get("EventData", {}).get("LogonType"),
            unmapped={"original_event_id": event_id}
        )


class SyslogNormalizer(BaseNormalizer):
    """Normalizer for Syslog events"""
    
    @property
    def source_type(self) -> str:
        return "syslog"
    
    def can_handle(self, event: dict) -> bool:
        return "facility" in event or "priority" in event or "syslog" in str(event.get("source", "")).lower()
    
    def normalize(self, event: dict) -> OCSFEvent:
        timestamp = self.parse_timestamp(event.get("timestamp") or event.get("@timestamp"))
        
        # Parse message for patterns
        message = event.get("message", "")
        
        # Determine class based on content
        ocsf_class = OCSFClass.SECURITY_FINDING
        activity = ActivityType.OTHER
        
        if any(kw in message.lower() for kw in ["ssh", "sshd", "authentication"]):
            ocsf_class = OCSFClass.AUTHENTICATION
            if "accepted" in message.lower():
                activity = ActivityType.CREATE
            elif "failed" in message.lower():
                activity = ActivityType.DELETE
        elif any(kw in message.lower() for kw in ["firewall", "iptables", "denied", "blocked"]):
            ocsf_class = OCSFClass.NETWORK_ACTIVITY
            activity = ActivityType.DELETE
        elif any(kw in message.lower() for kw in ["cron", "scheduled"]):
            ocsf_class = OCSFClass.SCHEDULED_JOB_ACTIVITY
        
        # Determine category
        if ocsf_class == OCSFClass.AUTHENTICATION:
            category = OCSFCategory.IAM
        elif ocsf_class == OCSFClass.NETWORK_ACTIVITY:
            category = OCSFCategory.NETWORK_ACTIVITY
        else:
            category = OCSFCategory.SYSTEM_ACTIVITY
        
        # Extract severity from facility/priority
        priority = event.get("priority", 6)
        severity_mapping = {0: SeverityLevel.FATAL, 1: SeverityLevel.FATAL, 2: SeverityLevel.CRITICAL,
                          3: SeverityLevel.HIGH, 4: SeverityLevel.MEDIUM, 5: SeverityLevel.LOW,
                          6: SeverityLevel.INFORMATIONAL, 7: SeverityLevel.INFORMATIONAL}
        severity = severity_mapping.get(priority % 8, SeverityLevel.INFORMATIONAL)
        
        device = OCSFDevice(
            hostname=event.get("host") or event.get("hostname"),
            ip=self.extract_ip(event.get("host", ""))
        )
        
        return OCSFEvent(
            category_uid=category.value,
            class_uid=ocsf_class.value,
            activity_id=activity.value,
            time=timestamp,
            metadata=OCSFMetadata(
                original_time=timestamp,
                labels=["syslog", event.get("program", "unknown")]
            ),
            severity_id=severity.value,
            message=message,
            raw_data=str(event),
            device=device,
            unmapped={"facility": event.get("facility"), "priority": priority}
        )


class CEFNormalizer(BaseNormalizer):
    """Normalizer for Common Event Format (CEF) events"""
    
    @property
    def source_type(self) -> str:
        return "cef"
    
    def can_handle(self, event: dict) -> bool:
        if isinstance(event, str):
            return event.startswith("CEF:")
        return "cef_version" in event or "CEF" in str(event.get("format", ""))
    
    def parse_cef(self, cef_string: str) -> dict:
        """Parse CEF formatted string"""
        if not cef_string.startswith("CEF:"):
            return {}
        
        parts = cef_string[4:].split("|")
        if len(parts) < 7:
            return {}
        
        result = {
            "version": parts[0],
            "vendor": parts[1],
            "product": parts[2],
            "version": parts[3],
            "signature_id": parts[4],
            "name": parts[5],
            "severity": parts[6],
            "extensions": {}
        }
        
        # Parse extensions
        if len(parts) > 7:
            ext_str = "|".join(parts[7:])
            # Parse key=value pairs
            pattern = r'(\w+)=([^\s]+(?:\s+(?!\w+=)[^\s]+)*)'
            for match in re.finditer(pattern, ext_str):
                result["extensions"][match.group(1)] = match.group(2)
        
        return result
    
    def normalize(self, event: dict) -> OCSFEvent:
        if isinstance(event, str):
            event = self.parse_cef(event)
        
        timestamp = self.parse_timestamp(
            event.get("extensions", {}).get("rt") or
            event.get("extensions", {}).get("end") or
            event.get("timestamp")
        )
        
        # Map CEF severity to OCSF
        cef_severity = int(event.get("severity", 5))
        severity_mapping = {
            0: SeverityLevel.INFORMATIONAL, 1: SeverityLevel.INFORMATIONAL, 2: SeverityLevel.INFORMATIONAL,
            3: SeverityLevel.LOW, 4: SeverityLevel.LOW, 5: SeverityLevel.MEDIUM,
            6: SeverityLevel.MEDIUM, 7: SeverityLevel.HIGH, 8: SeverityLevel.HIGH,
            9: SeverityLevel.CRITICAL, 10: SeverityLevel.CRITICAL
        }
        severity = severity_mapping.get(cef_severity, SeverityLevel.MEDIUM)
        
        ext = event.get("extensions", {})
        
        # Build network endpoints
        src_endpoint = OCSFNetworkEndpoint(
            ip=ext.get("src"),
            port=int(ext.get("spt", 0)) if ext.get("spt") else None,
            hostname=ext.get("shost"),
            mac=ext.get("smac")
        ) if ext.get("src") else None
        
        dst_endpoint = OCSFNetworkEndpoint(
            ip=ext.get("dst"),
            port=int(ext.get("dpt", 0)) if ext.get("dpt") else None,
            hostname=ext.get("dhost"),
            mac=ext.get("dmac")
        ) if ext.get("dst") else None
        
        # Build user
        user = OCSFUser(
            name=ext.get("suser") or ext.get("duser"),
            uid=ext.get("suid") or ext.get("duid")
        ) if ext.get("suser") or ext.get("duser") else None
        
        # Build device
        device = OCSFDevice(
            hostname=ext.get("dvchost"),
            ip=ext.get("dvc")
        )
        
        return OCSFEvent(
            category_uid=OCSFCategory.FINDINGS.value,
            class_uid=OCSFClass.SECURITY_FINDING.value,
            activity_id=ActivityType.OTHER.value,
            time=timestamp,
            metadata=OCSFMetadata(
                original_time=timestamp,
                labels=["cef", event.get("vendor", ""), event.get("product", "")],
                product={
                    "name": event.get("product", "Unknown"),
                    "vendor_name": event.get("vendor", "Unknown"),
                    "version": event.get("version", "Unknown")
                }
            ),
            severity_id=severity.value,
            message=event.get("name", "CEF Event"),
            raw_data=str(event),
            device=device,
            user=user,
            src_endpoint=src_endpoint,
            dst_endpoint=dst_endpoint,
            unmapped={"signature_id": event.get("signature_id"), "extensions": ext}
        )


class NetworkFlowNormalizer(BaseNormalizer):
    """Normalizer for network flow data (NetFlow, IPFIX, etc.)"""
    
    @property
    def source_type(self) -> str:
        return "network_flow"
    
    def can_handle(self, event: dict) -> bool:
        return any(k in event for k in ["src_ip", "dst_ip", "source.ip", "destination.ip", "netflow"])
    
    def normalize(self, event: dict) -> OCSFEvent:
        timestamp = self.parse_timestamp(
            event.get("timestamp") or event.get("@timestamp") or
            event.get("first") or event.get("start")
        )
        
        # Extract source
        src_ip = event.get("src_ip") or event.get("source", {}).get("ip") or event.get("netflow", {}).get("src_addr")
        src_port = event.get("src_port") or event.get("source", {}).get("port") or event.get("netflow", {}).get("l4_src_port")
        
        # Extract destination
        dst_ip = event.get("dst_ip") or event.get("destination", {}).get("ip") or event.get("netflow", {}).get("dst_addr")
        dst_port = event.get("dst_port") or event.get("destination", {}).get("port") or event.get("netflow", {}).get("l4_dst_port")
        
        src_endpoint = OCSFNetworkEndpoint(ip=src_ip, port=src_port)
        dst_endpoint = OCSFNetworkEndpoint(ip=dst_ip, port=dst_port)
        
        # Traffic info
        bytes_in = event.get("bytes_in") or event.get("in_bytes") or event.get("netflow", {}).get("in_bytes", 0)
        bytes_out = event.get("bytes_out") or event.get("out_bytes") or event.get("netflow", {}).get("out_bytes", 0)
        packets = event.get("packets") or event.get("netflow", {}).get("in_pkts", 0)
        
        traffic = {
            "bytes_in": bytes_in,
            "bytes_out": bytes_out,
            "bytes": bytes_in + bytes_out,
            "packets": packets
        }
        
        # Connection info
        protocol = event.get("protocol") or event.get("netflow", {}).get("protocol")
        connection_info = {
            "protocol_name": protocol,
            "direction": event.get("direction", "unknown")
        }
        
        return OCSFEvent(
            category_uid=OCSFCategory.NETWORK_ACTIVITY.value,
            class_uid=OCSFClass.NETWORK_ACTIVITY.value,
            activity_id=ActivityType.TRAFFIC.value,
            time=timestamp,
            metadata=OCSFMetadata(
                original_time=timestamp,
                labels=["netflow", "network"]
            ),
            severity_id=SeverityLevel.INFORMATIONAL.value,
            message=f"Network flow {src_ip}:{src_port} -> {dst_ip}:{dst_port}",
            raw_data=str(event),
            src_endpoint=src_endpoint,
            dst_endpoint=dst_endpoint,
            traffic=traffic,
            connection_info=connection_info
        )


class DNSLogNormalizer(BaseNormalizer):
    """Normalizer for DNS logs"""
    
    @property
    def source_type(self) -> str:
        return "dns"
    
    def can_handle(self, event: dict) -> bool:
        return any(k in event for k in ["dns", "query_name", "query_type", "rcode", "answers"])
    
    def normalize(self, event: dict) -> OCSFEvent:
        timestamp = self.parse_timestamp(event.get("timestamp") or event.get("@timestamp"))
        
        dns = event.get("dns", event)
        query_name = dns.get("query_name") or dns.get("question", {}).get("name") or dns.get("query")
        query_type = dns.get("query_type") or dns.get("question", {}).get("type") or dns.get("type")
        rcode = dns.get("rcode") or dns.get("response_code")
        answers = dns.get("answers", [])
        
        # Build query/response info
        query_info = {
            "hostname": query_name,
            "type": query_type,
            "class": dns.get("query_class", "IN")
        }
        
        response_info = {
            "rcode": rcode,
            "answers": answers
        }
        
        # Determine if suspicious
        severity = SeverityLevel.INFORMATIONAL
        suspicious_tlds = [".tk", ".top", ".xyz", ".click", ".loan", ".work"]
        if query_name:
            if len(query_name) > 50 or any(query_name.endswith(tld) for tld in suspicious_tlds):
                severity = SeverityLevel.MEDIUM
        
        src_endpoint = OCSFNetworkEndpoint(
            ip=event.get("src_ip") or event.get("client", {}).get("ip"),
            port=event.get("src_port") or event.get("client", {}).get("port")
        )
        
        dst_endpoint = OCSFNetworkEndpoint(
            ip=event.get("dst_ip") or event.get("server", {}).get("ip"),
            port=53
        )
        
        return OCSFEvent(
            category_uid=OCSFCategory.NETWORK_ACTIVITY.value,
            class_uid=OCSFClass.DNS_ACTIVITY.value,
            activity_id=ActivityType.QUERY.value,
            time=timestamp,
            metadata=OCSFMetadata(
                original_time=timestamp,
                labels=["dns"]
            ),
            severity_id=severity.value,
            status_id=StatusCode.SUCCESS.value if rcode == "NOERROR" else StatusCode.FAILURE.value,
            message=f"DNS query: {query_name} ({query_type})",
            raw_data=str(event),
            src_endpoint=src_endpoint,
            dst_endpoint=dst_endpoint,
            unmapped={"query": query_info, "response": response_info}
        )


class HTTPLogNormalizer(BaseNormalizer):
    """Normalizer for HTTP/Web logs"""
    
    @property
    def source_type(self) -> str:
        return "http"
    
    def can_handle(self, event: dict) -> bool:
        return any(k in event for k in ["http", "url", "request", "response", "user_agent", "method"])
    
    def normalize(self, event: dict) -> OCSFEvent:
        timestamp = self.parse_timestamp(event.get("timestamp") or event.get("@timestamp"))
        
        http = event.get("http", event)
        url = http.get("url") or event.get("url", {})
        if isinstance(url, str):
            url = {"full": url}
        
        request = http.get("request", {})
        response = http.get("response", {})
        
        method = request.get("method") or http.get("method") or event.get("method", "GET")
        status_code = response.get("status_code") or http.get("status_code") or event.get("status")
        user_agent = request.get("user_agent") or http.get("user_agent") or event.get("user_agent")
        
        # Map HTTP methods to activity types
        method_mapping = {
            "GET": ActivityType.READ,
            "POST": ActivityType.CREATE,
            "PUT": ActivityType.UPDATE,
            "DELETE": ActivityType.DELETE,
            "PATCH": ActivityType.UPDATE
        }
        activity = method_mapping.get(method.upper(), ActivityType.OTHER)
        
        # Determine severity based on status code and patterns
        severity = SeverityLevel.INFORMATIONAL
        if status_code:
            if status_code >= 500:
                severity = SeverityLevel.MEDIUM
            elif status_code >= 400:
                severity = SeverityLevel.LOW
        
        # Check for suspicious patterns
        suspicious_patterns = [
            r"\.\.\/", r"<script", r"union.*select", r"exec\s*\(",
            r"cmd\.exe", r"powershell", r"eval\s*\("
        ]
        url_str = url.get("full", "")
        if any(re.search(p, url_str, re.IGNORECASE) for p in suspicious_patterns):
            severity = SeverityLevel.HIGH
        
        src_endpoint = OCSFNetworkEndpoint(
            ip=event.get("src_ip") or event.get("client", {}).get("ip") or event.get("clientip"),
            port=event.get("src_port") or event.get("client", {}).get("port")
        )
        
        dst_endpoint = OCSFNetworkEndpoint(
            ip=event.get("dst_ip") or event.get("server", {}).get("ip"),
            port=event.get("dst_port") or event.get("server", {}).get("port") or 443,
            hostname=url.get("domain") or event.get("host")
        )
        
        http_info = {
            "request": {
                "method": method,
                "url": url,
                "user_agent": user_agent,
                "referrer": request.get("referrer") or http.get("referrer"),
                "body": {"bytes": request.get("bytes", 0)}
            },
            "response": {
                "status_code": status_code,
                "body": {"bytes": response.get("bytes", 0)}
            }
        }
        
        return OCSFEvent(
            category_uid=OCSFCategory.NETWORK_ACTIVITY.value,
            class_uid=OCSFClass.HTTP_ACTIVITY.value,
            activity_id=activity.value,
            time=timestamp,
            metadata=OCSFMetadata(
                original_time=timestamp,
                labels=["http", "web"]
            ),
            severity_id=severity.value,
            status_id=StatusCode.SUCCESS.value if status_code and status_code < 400 else StatusCode.FAILURE.value,
            message=f"{method} {url.get('full', url.get('path', 'unknown'))} - {status_code}",
            raw_data=str(event),
            src_endpoint=src_endpoint,
            dst_endpoint=dst_endpoint,
            unmapped={"http": http_info}
        )


class CloudTrailNormalizer(BaseNormalizer):
    """Normalizer for AWS CloudTrail events"""
    
    @property
    def source_type(self) -> str:
        return "cloudtrail"
    
    def can_handle(self, event: dict) -> bool:
        return "eventSource" in event and "eventName" in event and "awsRegion" in event
    
    def normalize(self, event: dict) -> OCSFEvent:
        timestamp = self.parse_timestamp(event.get("eventTime"))
        
        event_name = event.get("eventName", "")
        event_source = event.get("eventSource", "")
        
        # Map CloudTrail events to OCSF classes
        if "Console" in event_name or "Login" in event_name:
            ocsf_class = OCSFClass.AUTHENTICATION
            category = OCSFCategory.IAM
        elif any(kw in event_name for kw in ["Create", "Put", "Run", "Start"]):
            ocsf_class = OCSFClass.API_ACTIVITY
            category = OCSFCategory.APPLICATION_ACTIVITY
            activity = ActivityType.CREATE
        elif any(kw in event_name for kw in ["Delete", "Terminate", "Stop"]):
            ocsf_class = OCSFClass.API_ACTIVITY
            category = OCSFCategory.APPLICATION_ACTIVITY
            activity = ActivityType.DELETE
        elif any(kw in event_name for kw in ["Describe", "Get", "List"]):
            ocsf_class = OCSFClass.API_ACTIVITY
            category = OCSFCategory.APPLICATION_ACTIVITY
            activity = ActivityType.READ
        elif any(kw in event_name for kw in ["Update", "Modify", "Change"]):
            ocsf_class = OCSFClass.API_ACTIVITY
            category = OCSFCategory.APPLICATION_ACTIVITY
            activity = ActivityType.UPDATE
        else:
            ocsf_class = OCSFClass.API_ACTIVITY
            category = OCSFCategory.APPLICATION_ACTIVITY
            activity = ActivityType.OTHER
        
        # Extract user identity
        user_identity = event.get("userIdentity", {})
        user = OCSFUser(
            name=user_identity.get("userName") or user_identity.get("principalId"),
            uid=user_identity.get("arn"),
            type=user_identity.get("type")
        )
        
        # Determine status
        error_code = event.get("errorCode")
        status = StatusCode.FAILURE if error_code else StatusCode.SUCCESS
        
        # Determine severity
        severity = SeverityLevel.INFORMATIONAL
        if error_code:
            severity = SeverityLevel.LOW
        if any(kw in event_name for kw in ["Delete", "Terminate"]):
            severity = SeverityLevel.MEDIUM
        if "Root" in str(user_identity.get("type", "")):
            severity = SeverityLevel.HIGH
        
        # Extract source IP
        src_ip = event.get("sourceIPAddress")
        src_endpoint = OCSFNetworkEndpoint(ip=src_ip) if src_ip else None
        
        # Cloud info
        cloud = {
            "provider": "AWS",
            "region": event.get("awsRegion"),
            "account_uid": event.get("recipientAccountId")
        }
        
        return OCSFEvent(
            category_uid=category.value,
            class_uid=ocsf_class.value,
            activity_id=activity.value,
            time=timestamp,
            metadata=OCSFMetadata(
                original_time=timestamp,
                labels=["cloudtrail", "aws", event_source.replace(".amazonaws.com", "")]
            ),
            severity_id=severity.value,
            status_id=status.value,
            message=f"{event_name} via {event_source}",
            raw_data=str(event),
            user=user,
            src_endpoint=src_endpoint,
            unmapped={
                "cloud": cloud,
                "api": {
                    "operation": event_name,
                    "service": {"name": event_source},
                    "request": event.get("requestParameters"),
                    "response": event.get("responseElements")
                },
                "error_code": error_code,
                "error_message": event.get("errorMessage")
            }
        )


# =============================================================================
# Normalization Engine
# =============================================================================

class NormalizationEngine:
    """Main engine for normalizing security events to OCSF format"""
    
    def __init__(self):
        self.normalizers: list[BaseNormalizer] = [
            WindowsEventLogNormalizer(),
            SyslogNormalizer(),
            CEFNormalizer(),
            NetworkFlowNormalizer(),
            DNSLogNormalizer(),
            HTTPLogNormalizer(),
            CloudTrailNormalizer()
        ]
        self.custom_normalizers: dict[str, BaseNormalizer] = {}
        self.fallback_handlers: list[Callable[[dict], Optional[OCSFEvent]]] = []
        
        # Statistics
        self.stats = {
            "total_processed": 0,
            "successful": 0,
            "failed": 0,
            "by_source": {}
        }
    
    def register_normalizer(self, normalizer: BaseNormalizer) -> None:
        """Register a custom normalizer"""
        self.custom_normalizers[normalizer.source_type] = normalizer
    
    def register_fallback(self, handler: Callable[[dict], Optional[OCSFEvent]]) -> None:
        """Register a fallback handler for unknown event types"""
        self.fallback_handlers.append(handler)
    
    def normalize(self, event: dict, source_hint: Optional[str] = None) -> Optional[OCSFEvent]:
        """Normalize an event to OCSF format"""
        self.stats["total_processed"] += 1
        
        try:
            # Try source hint first
            if source_hint:
                if source_hint in self.custom_normalizers:
                    result = self.custom_normalizers[source_hint].normalize(event)
                    self._record_success(source_hint)
                    return result
                for normalizer in self.normalizers:
                    if normalizer.source_type == source_hint:
                        result = normalizer.normalize(event)
                        self._record_success(source_hint)
                        return result
            
            # Try custom normalizers
            for name, normalizer in self.custom_normalizers.items():
                if normalizer.can_handle(event):
                    result = normalizer.normalize(event)
                    self._record_success(name)
                    return result
            
            # Try built-in normalizers
            for normalizer in self.normalizers:
                if normalizer.can_handle(event):
                    result = normalizer.normalize(event)
                    self._record_success(normalizer.source_type)
                    return result
            
            # Try fallback handlers
            for handler in self.fallback_handlers:
                result = handler(event)
                if result:
                    self._record_success("fallback")
                    return result
            
            # Create generic OCSF event
            return self._create_generic_event(event)
            
        except Exception as e:
            self.stats["failed"] += 1
            # Return a minimal error event
            return OCSFEvent(
                category_uid=OCSFCategory.FINDINGS.value,
                class_uid=OCSFClass.SECURITY_FINDING.value,
                activity_id=ActivityType.OTHER.value,
                time=datetime.utcnow(),
                metadata=OCSFMetadata(labels=["normalization_error"]),
                severity_id=SeverityLevel.LOW.value,
                message=f"Failed to normalize event: {str(e)}",
                raw_data=str(event)[:1000],
                unmapped={"error": str(e)}
            )
    
    def normalize_batch(self, events: list[dict], source_hint: Optional[str] = None) -> list[OCSFEvent]:
        """Normalize a batch of events"""
        return [self.normalize(e, source_hint) for e in events if e]
    
    def _record_success(self, source: str) -> None:
        """Record successful normalization"""
        self.stats["successful"] += 1
        self.stats["by_source"][source] = self.stats["by_source"].get(source, 0) + 1
    
    def _create_generic_event(self, event: dict) -> OCSFEvent:
        """Create a generic OCSF event for unknown formats"""
        self._record_success("generic")
        
        timestamp = datetime.utcnow()
        for key in ["timestamp", "@timestamp", "time", "datetime", "date"]:
            if key in event:
                timestamp = WindowsEventLogNormalizer().parse_timestamp(event[key])
                break
        
        message = event.get("message") or event.get("msg") or event.get("description") or str(event)[:200]
        
        return OCSFEvent(
            category_uid=OCSFCategory.FINDINGS.value,
            class_uid=OCSFClass.SECURITY_FINDING.value,
            activity_id=ActivityType.OTHER.value,
            time=timestamp,
            metadata=OCSFMetadata(
                original_time=timestamp,
                labels=["generic", "unknown_format"]
            ),
            severity_id=SeverityLevel.INFORMATIONAL.value,
            message=message,
            raw_data=str(event)[:5000],
            unmapped=event
        )
    
    def get_stats(self) -> dict:
        """Get normalization statistics"""
        return self.stats.copy()
    
    def reset_stats(self) -> None:
        """Reset statistics"""
        self.stats = {
            "total_processed": 0,
            "successful": 0,
            "failed": 0,
            "by_source": {}
        }


# =============================================================================
# Validation
# =============================================================================

class OCSFValidator:
    """Validates OCSF events against schema"""
    
    REQUIRED_FIELDS = ["category_uid", "class_uid", "activity_id", "time", "metadata"]
    
    def validate(self, event: OCSFEvent) -> tuple[bool, list[str]]:
        """Validate an OCSF event"""
        errors = []
        
        # Check required fields
        event_dict = event.to_dict()
        for field in self.REQUIRED_FIELDS:
            if field not in event_dict or event_dict[field] is None:
                errors.append(f"Missing required field: {field}")
        
        # Validate category_uid
        valid_categories = [c.value for c in OCSFCategory]
        if event.category_uid not in valid_categories:
            errors.append(f"Invalid category_uid: {event.category_uid}")
        
        # Validate severity_id
        valid_severities = [s.value for s in SeverityLevel]
        if event.severity_id not in valid_severities:
            errors.append(f"Invalid severity_id: {event.severity_id}")
        
        # Validate timestamp
        if not isinstance(event.time, datetime):
            errors.append("Invalid timestamp format")
        
        # Validate metadata
        if event.metadata:
            if not event.metadata.uid:
                errors.append("Metadata missing uid")
        
        return len(errors) == 0, errors


# Global engine instance
normalization_engine = NormalizationEngine()
ocsf_validator = OCSFValidator()


def normalize_event(event: dict, source_hint: Optional[str] = None) -> Optional[OCSFEvent]:
    """Convenience function to normalize an event"""
    return normalization_engine.normalize(event, source_hint)


def normalize_events(events: list[dict], source_hint: Optional[str] = None) -> list[OCSFEvent]:
    """Convenience function to normalize multiple events"""
    return normalization_engine.normalize_batch(events, source_hint)
