"""
Hunting Agent - Proactive Threat Hunting with Hypothesis-Driven Searches

This agent performs proactive threat hunting operations to identify threats that evade
traditional detection mechanisms. It uses hypothesis-driven approaches, threat intelligence,
and behavioral analysis to uncover hidden threats.
"""

import asyncio
import hashlib
import re
from abc import ABC, abstractmethod
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum, auto
from typing import Any, Callable, Dict, List, Optional, Set, Tuple, Union
from uuid import uuid4
import logging

logger = logging.getLogger(__name__)


class HuntStatus(Enum):
    """Status of a threat hunt."""
    DRAFT = "draft"
    SCHEDULED = "scheduled"
    IN_PROGRESS = "in_progress"
    PAUSED = "paused"
    COMPLETED = "completed"
    CANCELLED = "cancelled"


class HuntType(Enum):
    """Types of threat hunts."""
    HYPOTHESIS_DRIVEN = "hypothesis_driven"
    IOC_BASED = "ioc_based"
    TTP_BASED = "ttp_based"
    ANOMALY_BASED = "anomaly_based"
    INTELLIGENCE_DRIVEN = "intelligence_driven"
    BASELINE_DEVIATION = "baseline_deviation"
    LATERAL_MOVEMENT = "lateral_movement"
    DATA_EXFILTRATION = "data_exfiltration"
    PERSISTENCE_MECHANISM = "persistence_mechanism"
    COMMAND_AND_CONTROL = "command_and_control"


class DataSourceType(Enum):
    """Data sources for hunting."""
    ENDPOINT_LOGS = "endpoint_logs"
    NETWORK_LOGS = "network_logs"
    AUTHENTICATION_LOGS = "authentication_logs"
    DNS_LOGS = "dns_logs"
    PROXY_LOGS = "proxy_logs"
    FIREWALL_LOGS = "firewall_logs"
    EMAIL_LOGS = "email_logs"
    CLOUD_LOGS = "cloud_logs"
    APPLICATION_LOGS = "application_logs"
    SIEM_ALERTS = "siem_alerts"
    EDR_TELEMETRY = "edr_telemetry"
    NETFLOW = "netflow"
    PCAP = "pcap"
    MEMORY_FORENSICS = "memory_forensics"
    THREAT_INTEL = "threat_intel"


class FindingSeverity(Enum):
    """Severity of hunting findings."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


class HuntingTechnique(Enum):
    """Hunting techniques/methods."""
    STACK_COUNTING = "stack_counting"
    FREQUENCY_ANALYSIS = "frequency_analysis"
    LONG_TAIL_ANALYSIS = "long_tail_analysis"
    CLUSTERING = "clustering"
    TEMPORAL_ANALYSIS = "temporal_analysis"
    GRAPH_ANALYSIS = "graph_analysis"
    BEHAVIORAL_PROFILING = "behavioral_profiling"
    STATISTICAL_OUTLIER = "statistical_outlier"
    PATTERN_MATCHING = "pattern_matching"
    SIGMA_RULES = "sigma_rules"
    YARA_RULES = "yara_rules"
    OSQUERY = "osquery"
    CUSTOM_QUERY = "custom_query"


@dataclass
class HuntHypothesis:
    """A hypothesis to be tested during a hunt."""
    hypothesis_id: str = field(default_factory=lambda: str(uuid4()))
    description: str = ""
    rationale: str = ""
    mitre_techniques: List[str] = field(default_factory=list)
    data_sources_required: List[DataSourceType] = field(default_factory=list)
    queries: List[Dict[str, Any]] = field(default_factory=list)
    expected_indicators: List[str] = field(default_factory=list)
    confidence_threshold: float = 0.7
    status: str = "untested"
    test_results: List[Dict[str, Any]] = field(default_factory=list)
    created_at: datetime = field(default_factory=datetime.utcnow)
    tested_at: Optional[datetime] = None
    
    def mark_tested(self, results: Dict[str, Any]):
        """Mark hypothesis as tested with results."""
        self.tested_at = datetime.utcnow()
        self.test_results.append({
            "timestamp": self.tested_at.isoformat(),
            "results": results
        })
        if results.get("findings"):
            self.status = "confirmed" if results.get("confidence", 0) >= self.confidence_threshold else "inconclusive"
        else:
            self.status = "refuted"


@dataclass
class HuntQuery:
    """A query used for hunting."""
    query_id: str = field(default_factory=lambda: str(uuid4()))
    name: str = ""
    description: str = ""
    query_type: str = "custom"  # sigma, yara, osquery, splunk, elastic, custom
    query_text: str = ""
    data_source: DataSourceType = DataSourceType.ENDPOINT_LOGS
    parameters: Dict[str, Any] = field(default_factory=dict)
    timeout_seconds: int = 300
    expected_fields: List[str] = field(default_factory=list)
    
    def render(self, **kwargs) -> str:
        """Render query with parameters."""
        query = self.query_text
        params = {**self.parameters, **kwargs}
        for key, value in params.items():
            query = query.replace(f"${{{key}}}", str(value))
            query = query.replace(f"${key}", str(value))
        return query


@dataclass
class HuntFinding:
    """A finding from a threat hunt."""
    finding_id: str = field(default_factory=lambda: str(uuid4()))
    hunt_id: str = ""
    hypothesis_id: Optional[str] = None
    title: str = ""
    description: str = ""
    severity: FindingSeverity = FindingSeverity.MEDIUM
    confidence: float = 0.5
    evidence: List[Dict[str, Any]] = field(default_factory=list)
    affected_entities: List[Dict[str, Any]] = field(default_factory=list)
    mitre_techniques: List[str] = field(default_factory=list)
    indicators: List[Dict[str, Any]] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)
    raw_data: List[Dict[str, Any]] = field(default_factory=list)
    created_at: datetime = field(default_factory=datetime.utcnow)
    escalated: bool = False
    escalated_to: Optional[str] = None
    
    def add_evidence(self, evidence_type: str, data: Any, source: str):
        """Add evidence to the finding."""
        self.evidence.append({
            "type": evidence_type,
            "data": data,
            "source": source,
            "timestamp": datetime.utcnow().isoformat()
        })
    
    def add_indicator(self, ioc_type: str, value: str, context: str = ""):
        """Add an indicator to the finding."""
        self.indicators.append({
            "type": ioc_type,
            "value": value,
            "context": context,
            "extracted_at": datetime.utcnow().isoformat()
        })


@dataclass
class ThreatHunt:
    """A complete threat hunt operation."""
    hunt_id: str = field(default_factory=lambda: str(uuid4()))
    name: str = ""
    description: str = ""
    hunt_type: HuntType = HuntType.HYPOTHESIS_DRIVEN
    status: HuntStatus = HuntStatus.DRAFT
    owner: str = ""
    priority: int = 3  # 1-5, 1 is highest
    hypotheses: List[HuntHypothesis] = field(default_factory=list)
    queries: List[HuntQuery] = field(default_factory=list)
    data_sources: List[DataSourceType] = field(default_factory=list)
    techniques_used: List[HuntingTechnique] = field(default_factory=list)
    mitre_techniques: List[str] = field(default_factory=list)
    findings: List[HuntFinding] = field(default_factory=list)
    time_range_start: Optional[datetime] = None
    time_range_end: Optional[datetime] = None
    scope: Dict[str, Any] = field(default_factory=dict)  # hosts, users, network segments
    tags: List[str] = field(default_factory=list)
    created_at: datetime = field(default_factory=datetime.utcnow)
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    metrics: Dict[str, Any] = field(default_factory=dict)
    notes: List[Dict[str, Any]] = field(default_factory=list)
    
    def start(self):
        """Start the hunt."""
        self.status = HuntStatus.IN_PROGRESS
        self.started_at = datetime.utcnow()
        self.metrics["start_time"] = self.started_at.isoformat()
    
    def complete(self):
        """Complete the hunt."""
        self.status = HuntStatus.COMPLETED
        self.completed_at = datetime.utcnow()
        self.metrics["end_time"] = self.completed_at.isoformat()
        self.metrics["duration_minutes"] = (self.completed_at - self.started_at).total_seconds() / 60
        self.metrics["total_findings"] = len(self.findings)
        self.metrics["hypotheses_tested"] = len([h for h in self.hypotheses if h.status != "untested"])
        self.metrics["hypotheses_confirmed"] = len([h for h in self.hypotheses if h.status == "confirmed"])
    
    def add_note(self, note: str, author: str = "system"):
        """Add a note to the hunt."""
        self.notes.append({
            "timestamp": datetime.utcnow().isoformat(),
            "author": author,
            "note": note
        })
    
    def add_finding(self, finding: HuntFinding):
        """Add a finding to the hunt."""
        finding.hunt_id = self.hunt_id
        self.findings.append(finding)


class QueryExecutor:
    """Executes hunting queries against data sources."""
    
    def __init__(self):
        self.query_cache: Dict[str, Dict[str, Any]] = {}
        self.execution_stats: Dict[str, Dict[str, Any]] = defaultdict(lambda: {
            "total_executions": 0,
            "total_results": 0,
            "avg_execution_time": 0,
            "errors": 0
        })
    
    async def execute(
        self,
        query: HuntQuery,
        time_range: Tuple[datetime, datetime],
        scope: Optional[Dict[str, Any]] = None,
        **kwargs
    ) -> Dict[str, Any]:
        """Execute a hunting query."""
        start_time = datetime.utcnow()
        
        try:
            # Render query with parameters
            rendered_query = query.render(**kwargs)
            
            # Simulate query execution based on data source
            results = await self._simulate_query_execution(
                query.data_source,
                rendered_query,
                time_range,
                scope
            )
            
            execution_time = (datetime.utcnow() - start_time).total_seconds()
            
            # Update stats
            stats = self.execution_stats[query.query_id]
            stats["total_executions"] += 1
            stats["total_results"] += len(results.get("records", []))
            stats["avg_execution_time"] = (
                (stats["avg_execution_time"] * (stats["total_executions"] - 1) + execution_time)
                / stats["total_executions"]
            )
            
            return {
                "success": True,
                "query_id": query.query_id,
                "data_source": query.data_source.value,
                "records": results.get("records", []),
                "total_count": results.get("total_count", 0),
                "execution_time": execution_time,
                "time_range": {
                    "start": time_range[0].isoformat(),
                    "end": time_range[1].isoformat()
                }
            }
            
        except Exception as e:
            self.execution_stats[query.query_id]["errors"] += 1
            logger.error(f"Query execution error: {e}")
            return {
                "success": False,
                "query_id": query.query_id,
                "error": str(e),
                "records": [],
                "total_count": 0
            }
    
    async def _simulate_query_execution(
        self,
        data_source: DataSourceType,
        query: str,
        time_range: Tuple[datetime, datetime],
        scope: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """Simulate query execution for different data sources."""
        # Simulate query latency
        await asyncio.sleep(0.1)
        
        # Generate simulated results based on data source
        if data_source == DataSourceType.ENDPOINT_LOGS:
            return self._generate_endpoint_results(query, time_range, scope)
        elif data_source == DataSourceType.NETWORK_LOGS:
            return self._generate_network_results(query, time_range, scope)
        elif data_source == DataSourceType.AUTHENTICATION_LOGS:
            return self._generate_auth_results(query, time_range, scope)
        elif data_source == DataSourceType.DNS_LOGS:
            return self._generate_dns_results(query, time_range, scope)
        elif data_source == DataSourceType.EDR_TELEMETRY:
            return self._generate_edr_results(query, time_range, scope)
        else:
            return {"records": [], "total_count": 0}
    
    def _generate_endpoint_results(
        self,
        query: str,
        time_range: Tuple[datetime, datetime],
        scope: Optional[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """Generate simulated endpoint log results."""
        records = []
        
        # Check for suspicious patterns in query to return relevant results
        if "powershell" in query.lower() or "encoded" in query.lower():
            records.append({
                "timestamp": datetime.utcnow().isoformat(),
                "hostname": "WORKSTATION-001",
                "process_name": "powershell.exe",
                "command_line": "powershell.exe -EncodedCommand SQBuAHYAbwBrAGUALQBXAGUAYgBSAGUAcQB1AGUAcwB0AA==",
                "user": "john.doe",
                "parent_process": "cmd.exe",
                "pid": 4521,
                "ppid": 3892
            })
        
        if "mimikatz" in query.lower() or "lsass" in query.lower():
            records.append({
                "timestamp": datetime.utcnow().isoformat(),
                "hostname": "DC-001",
                "process_name": "lsass.exe",
                "access_type": "PROCESS_ALL_ACCESS",
                "accessing_process": "rundll32.exe",
                "user": "SYSTEM",
                "alert": "Potential credential dumping detected"
            })
        
        return {"records": records, "total_count": len(records)}
    
    def _generate_network_results(
        self,
        query: str,
        time_range: Tuple[datetime, datetime],
        scope: Optional[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """Generate simulated network log results."""
        records = []
        
        if "beacon" in query.lower() or "periodic" in query.lower():
            records.append({
                "timestamp": datetime.utcnow().isoformat(),
                "src_ip": "192.168.1.100",
                "dst_ip": "185.234.72.15",
                "dst_port": 443,
                "protocol": "HTTPS",
                "bytes_out": 256,
                "bytes_in": 128,
                "interval_seconds": 60,
                "occurrences": 1440,
                "anomaly": "Regular beacon pattern detected"
            })
        
        if "exfil" in query.lower() or "large" in query.lower():
            records.append({
                "timestamp": datetime.utcnow().isoformat(),
                "src_ip": "192.168.1.50",
                "dst_ip": "104.21.58.92",
                "dst_port": 443,
                "protocol": "HTTPS",
                "bytes_out": 524288000,  # 500MB
                "duration_seconds": 1800,
                "user": "jane.smith",
                "anomaly": "Large data transfer to external IP"
            })
        
        return {"records": records, "total_count": len(records)}
    
    def _generate_auth_results(
        self,
        query: str,
        time_range: Tuple[datetime, datetime],
        scope: Optional[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """Generate simulated authentication log results."""
        records = []
        
        if "failed" in query.lower() or "brute" in query.lower():
            records.append({
                "timestamp": datetime.utcnow().isoformat(),
                "username": "admin",
                "source_ip": "192.168.1.200",
                "event_type": "failed_login",
                "failure_count": 150,
                "time_window_minutes": 30,
                "target_host": "DC-001",
                "anomaly": "Brute force pattern detected"
            })
        
        if "lateral" in query.lower() or "pass-the" in query.lower():
            records.append({
                "timestamp": datetime.utcnow().isoformat(),
                "username": "svc_backup",
                "source_ip": "192.168.1.100",
                "destination_ip": "192.168.1.50",
                "auth_type": "NTLM",
                "logon_type": 3,
                "anomaly": "Service account lateral movement"
            })
        
        return {"records": records, "total_count": len(records)}
    
    def _generate_dns_results(
        self,
        query: str,
        time_range: Tuple[datetime, datetime],
        scope: Optional[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """Generate simulated DNS log results."""
        records = []
        
        if "dga" in query.lower() or "random" in query.lower():
            records.append({
                "timestamp": datetime.utcnow().isoformat(),
                "src_ip": "192.168.1.75",
                "query": "xk7m9p2q4r.evil.com",
                "query_type": "A",
                "response": "NXDOMAIN",
                "entropy": 4.2,
                "anomaly": "High entropy domain - potential DGA"
            })
        
        if "tunnel" in query.lower() or "txt" in query.lower():
            records.append({
                "timestamp": datetime.utcnow().isoformat(),
                "src_ip": "192.168.1.90",
                "query": "data.exfil.malware.com",
                "query_type": "TXT",
                "response_length": 4096,
                "anomaly": "Large TXT record - potential DNS tunneling"
            })
        
        return {"records": records, "total_count": len(records)}
    
    def _generate_edr_results(
        self,
        query: str,
        time_range: Tuple[datetime, datetime],
        scope: Optional[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """Generate simulated EDR telemetry results."""
        records = []
        
        if "injection" in query.lower() or "hollow" in query.lower():
            records.append({
                "timestamp": datetime.utcnow().isoformat(),
                "hostname": "WORKSTATION-005",
                "technique": "Process Hollowing",
                "source_process": "notepad.exe",
                "target_process": "svchost.exe",
                "suspicious_memory_region": "0x7FF0000-0x7FF5000",
                "alert_severity": "high"
            })
        
        if "persistence" in query.lower() or "registry" in query.lower():
            records.append({
                "timestamp": datetime.utcnow().isoformat(),
                "hostname": "WORKSTATION-003",
                "technique": "Registry Run Key",
                "registry_path": "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                "value_name": "WindowsUpdate",
                "value_data": "C:\\Users\\Public\\update.exe",
                "process": "reg.exe",
                "user": "john.doe"
            })
        
        return {"records": records, "total_count": len(records)}


class HypothesisGenerator:
    """Generates hunting hypotheses based on threat intelligence and patterns."""
    
    def __init__(self):
        self.hypothesis_templates = self._load_templates()
        self.generated_hypotheses: List[HuntHypothesis] = []
    
    def _load_templates(self) -> Dict[str, Dict[str, Any]]:
        """Load hypothesis templates."""
        return {
            "apt_initial_access": {
                "description": "Adversary may be using spear-phishing with malicious attachments for initial access",
                "rationale": "APT groups commonly use targeted phishing campaigns",
                "mitre_techniques": ["T1566.001", "T1566.002"],
                "data_sources": [DataSourceType.EMAIL_LOGS, DataSourceType.ENDPOINT_LOGS],
                "indicators": ["macro execution", "suspicious attachment", "external sender"]
            },
            "lateral_movement_psexec": {
                "description": "Adversary may be using PsExec for lateral movement",
                "rationale": "PsExec is commonly abused for remote execution",
                "mitre_techniques": ["T1570", "T1021.002"],
                "data_sources": [DataSourceType.ENDPOINT_LOGS, DataSourceType.AUTHENTICATION_LOGS],
                "indicators": ["PSEXESVC", "admin share access", "remote service creation"]
            },
            "credential_dumping": {
                "description": "Adversary may be attempting to dump credentials from memory",
                "rationale": "Credential theft enables further compromise",
                "mitre_techniques": ["T1003.001", "T1003.002", "T1003.003"],
                "data_sources": [DataSourceType.ENDPOINT_LOGS, DataSourceType.EDR_TELEMETRY],
                "indicators": ["lsass access", "SAM registry", "ntds.dit"]
            },
            "command_control_beacon": {
                "description": "Adversary may have established C2 beaconing",
                "rationale": "Regular beaconing indicates active implant",
                "mitre_techniques": ["T1071.001", "T1571"],
                "data_sources": [DataSourceType.NETWORK_LOGS, DataSourceType.PROXY_LOGS, DataSourceType.FIREWALL_LOGS],
                "indicators": ["periodic connections", "fixed intervals", "low data volume"]
            },
            "data_exfiltration": {
                "description": "Adversary may be exfiltrating data through encrypted channels",
                "rationale": "Data theft is a common objective",
                "mitre_techniques": ["T1048.002", "T1567"],
                "data_sources": [DataSourceType.NETWORK_LOGS, DataSourceType.PROXY_LOGS],
                "indicators": ["large uploads", "cloud storage", "external IPs"]
            },
            "persistence_scheduled_task": {
                "description": "Adversary may have established persistence via scheduled tasks",
                "rationale": "Scheduled tasks provide reliable persistence",
                "mitre_techniques": ["T1053.005"],
                "data_sources": [DataSourceType.ENDPOINT_LOGS, DataSourceType.EDR_TELEMETRY],
                "indicators": ["schtasks.exe", "task scheduler", "suspicious task"]
            },
            "defense_evasion_lolbas": {
                "description": "Adversary may be using living-off-the-land binaries for evasion",
                "rationale": "LOLBas abuse is hard to detect",
                "mitre_techniques": ["T1218", "T1216"],
                "data_sources": [DataSourceType.ENDPOINT_LOGS, DataSourceType.EDR_TELEMETRY],
                "indicators": ["mshta.exe", "certutil.exe", "regsvr32.exe", "rundll32.exe"]
            },
            "dns_tunneling": {
                "description": "Adversary may be using DNS for command and control or exfiltration",
                "rationale": "DNS tunneling bypasses many security controls",
                "mitre_techniques": ["T1071.004", "T1048.003"],
                "data_sources": [DataSourceType.DNS_LOGS, DataSourceType.NETWORK_LOGS],
                "indicators": ["long subdomains", "TXT queries", "high query volume"]
            }
        }
    
    def generate_from_threat_intel(
        self,
        threat_actor: str,
        known_ttps: List[str],
        indicators: List[Dict[str, Any]]
    ) -> List[HuntHypothesis]:
        """Generate hypotheses based on threat intelligence."""
        hypotheses = []
        
        for ttp in known_ttps:
            # Match TTPs to templates
            for template_name, template in self.hypothesis_templates.items():
                if any(ttp in technique for technique in template["mitre_techniques"]):
                    hypothesis = HuntHypothesis(
                        description=f"{threat_actor}: {template['description']}",
                        rationale=f"Based on known TTPs of {threat_actor}. {template['rationale']}",
                        mitre_techniques=template["mitre_techniques"],
                        data_sources_required=template["data_sources"],
                        expected_indicators=template["indicators"]
                    )
                    hypotheses.append(hypothesis)
        
        self.generated_hypotheses.extend(hypotheses)
        return hypotheses
    
    def generate_from_anomaly(
        self,
        anomaly_type: str,
        anomaly_details: Dict[str, Any]
    ) -> HuntHypothesis:
        """Generate hypothesis from detected anomaly."""
        hypothesis = HuntHypothesis(
            description=f"Investigate {anomaly_type} anomaly",
            rationale=f"Anomaly detected: {anomaly_details.get('description', 'Unknown')}",
            data_sources_required=[DataSourceType.ENDPOINT_LOGS, DataSourceType.NETWORK_LOGS],
            expected_indicators=anomaly_details.get("indicators", [])
        )
        
        self.generated_hypotheses.append(hypothesis)
        return hypothesis
    
    def generate_from_template(self, template_name: str) -> Optional[HuntHypothesis]:
        """Generate hypothesis from a predefined template."""
        template = self.hypothesis_templates.get(template_name)
        if not template:
            return None
        
        hypothesis = HuntHypothesis(
            description=template["description"],
            rationale=template["rationale"],
            mitre_techniques=template["mitre_techniques"],
            data_sources_required=template["data_sources"],
            expected_indicators=template["indicators"]
        )
        
        self.generated_hypotheses.append(hypothesis)
        return hypothesis


class HuntingQueryLibrary:
    """Library of pre-built hunting queries."""
    
    def __init__(self):
        self.queries: Dict[str, HuntQuery] = {}
        self._load_default_queries()
    
    def _load_default_queries(self):
        """Load default hunting queries."""
        default_queries = [
            # PowerShell-based attacks
            HuntQuery(
                name="encoded_powershell",
                description="Detect encoded PowerShell commands",
                query_type="splunk",
                query_text='index=endpoint sourcetype=windows:process process_name="powershell.exe" (command_line="*-enc*" OR command_line="*-EncodedCommand*" OR command_line="*FromBase64*")',
                data_source=DataSourceType.ENDPOINT_LOGS,
                expected_fields=["hostname", "user", "command_line", "parent_process"]
            ),
            # Credential dumping
            HuntQuery(
                name="lsass_access",
                description="Detect suspicious LSASS memory access",
                query_type="splunk",
                query_text='index=endpoint sourcetype=windows:sysmon EventCode=10 TargetImage="*lsass.exe" GrantedAccess IN ("0x1010", "0x1038", "0x1438", "0x143a")',
                data_source=DataSourceType.EDR_TELEMETRY,
                expected_fields=["hostname", "SourceImage", "TargetImage", "GrantedAccess"]
            ),
            # Lateral movement
            HuntQuery(
                name="psexec_execution",
                description="Detect PsExec-style remote execution",
                query_type="splunk",
                query_text='index=endpoint (sourcetype=windows:sysmon OR sourcetype=windows:security) (process_name="psexec.exe" OR service_name="PSEXESVC" OR EventCode=7045)',
                data_source=DataSourceType.ENDPOINT_LOGS,
                expected_fields=["hostname", "user", "service_name", "binary_path"]
            ),
            # C2 beaconing
            HuntQuery(
                name="periodic_beaconing",
                description="Detect periodic network beaconing",
                query_type="custom",
                query_text='Find connections with regular intervals and consistent packet sizes to external IPs',
                data_source=DataSourceType.NETWORK_LOGS,
                expected_fields=["src_ip", "dst_ip", "interval", "bytes", "occurrences"]
            ),
            # DNS-based threats
            HuntQuery(
                name="dga_detection",
                description="Detect potential DGA domains",
                query_type="custom",
                query_text='Find DNS queries with high entropy domain names and NXDOMAIN responses',
                data_source=DataSourceType.DNS_LOGS,
                expected_fields=["src_ip", "query", "entropy", "response"]
            ),
            HuntQuery(
                name="dns_tunneling",
                description="Detect potential DNS tunneling",
                query_type="custom",
                query_text='Find DNS queries with TXT records or unusually long subdomains tunnel',
                data_source=DataSourceType.DNS_LOGS,
                expected_fields=["src_ip", "query", "query_type", "response_length"]
            ),
            # Data exfiltration
            HuntQuery(
                name="large_data_transfer",
                description="Detect large outbound data transfers",
                query_type="custom",
                query_text='Find connections with large bytes_out to external IPs exfil',
                data_source=DataSourceType.NETWORK_LOGS,
                expected_fields=["src_ip", "dst_ip", "bytes_out", "duration", "user"]
            ),
            # Persistence mechanisms
            HuntQuery(
                name="registry_persistence",
                description="Detect registry-based persistence",
                query_type="splunk",
                query_text='index=endpoint sourcetype=windows:sysmon EventCode=13 TargetObject="*\\CurrentVersion\\Run*" persistence registry',
                data_source=DataSourceType.EDR_TELEMETRY,
                expected_fields=["hostname", "registry_path", "value_name", "value_data", "process"]
            ),
            # Living off the land
            HuntQuery(
                name="lolbas_abuse",
                description="Detect suspicious use of LOLBas",
                query_type="splunk",
                query_text='index=endpoint process_name IN ("mshta.exe", "certutil.exe", "regsvr32.exe", "rundll32.exe", "msiexec.exe") (command_line="*http*" OR command_line="*\\\\*")',
                data_source=DataSourceType.ENDPOINT_LOGS,
                expected_fields=["hostname", "process_name", "command_line", "parent_process", "user"]
            ),
            # Brute force attacks
            HuntQuery(
                name="brute_force",
                description="Detect brute force authentication attempts",
                query_type="splunk",
                query_text='index=auth sourcetype=windows:security EventCode=4625 failed brute | stats count by src_ip, user | where count > 10',
                data_source=DataSourceType.AUTHENTICATION_LOGS,
                expected_fields=["src_ip", "user", "failure_count", "target_host"]
            ),
            # Process injection
            HuntQuery(
                name="process_injection",
                description="Detect process injection techniques",
                query_type="splunk",
                query_text='index=endpoint sourcetype=windows:sysmon EventCode=8 (TargetImage="*svchost.exe" OR TargetImage="*explorer.exe") injection hollow',
                data_source=DataSourceType.EDR_TELEMETRY,
                expected_fields=["hostname", "SourceImage", "TargetImage", "technique"]
            )
        ]
        
        for query in default_queries:
            self.queries[query.name] = query
    
    def get_query(self, name: str) -> Optional[HuntQuery]:
        """Get a query by name."""
        return self.queries.get(name)
    
    def get_queries_for_technique(self, mitre_technique: str) -> List[HuntQuery]:
        """Get queries relevant to a MITRE technique."""
        technique_query_mapping = {
            "T1059.001": ["encoded_powershell"],  # PowerShell
            "T1003.001": ["lsass_access"],  # LSASS Memory
            "T1570": ["psexec_execution"],  # Lateral Tool Transfer
            "T1021.002": ["psexec_execution"],  # SMB/Windows Admin Shares
            "T1071.001": ["periodic_beaconing"],  # Web Protocols
            "T1568.002": ["dga_detection"],  # Domain Generation Algorithms
            "T1071.004": ["dns_tunneling"],  # DNS
            "T1048": ["large_data_transfer", "dns_tunneling"],  # Exfiltration
            "T1547.001": ["registry_persistence"],  # Registry Run Keys
            "T1218": ["lolbas_abuse"],  # System Binary Proxy Execution
            "T1110": ["brute_force"],  # Brute Force
            "T1055": ["process_injection"]  # Process Injection
        }
        
        query_names = technique_query_mapping.get(mitre_technique, [])
        return [self.queries[name] for name in query_names if name in self.queries]
    
    def add_query(self, query: HuntQuery):
        """Add a custom query to the library."""
        self.queries[query.name] = query
    
    def list_queries(self, data_source: Optional[DataSourceType] = None) -> List[HuntQuery]:
        """List all queries, optionally filtered by data source."""
        if data_source:
            return [q for q in self.queries.values() if q.data_source == data_source]
        return list(self.queries.values())


class TechniqueAnalyzer:
    """Analyzes data using various hunting techniques."""
    
    def __init__(self):
        self.analysis_results: Dict[str, Dict[str, Any]] = {}
    
    def stack_counting(
        self,
        data: List[Dict[str, Any]],
        field: str,
        threshold: int = 1
    ) -> List[Dict[str, Any]]:
        """
        Stack counting - find rare values of a field.
        Returns items that appear <= threshold times.
        """
        counts: Dict[Any, int] = defaultdict(int)
        records_by_value: Dict[Any, List[Dict[str, Any]]] = defaultdict(list)
        
        for record in data:
            value = record.get(field)
            if value:
                counts[value] += 1
                records_by_value[value].append(record)
        
        rare_items = []
        for value, count in counts.items():
            if count <= threshold:
                rare_items.append({
                    "value": value,
                    "count": count,
                    "records": records_by_value[value]
                })
        
        return sorted(rare_items, key=lambda x: x["count"])
    
    def frequency_analysis(
        self,
        data: List[Dict[str, Any]],
        field: str
    ) -> Dict[str, Any]:
        """
        Frequency analysis - understand distribution of values.
        """
        counts: Dict[Any, int] = defaultdict(int)
        
        for record in data:
            value = record.get(field)
            if value:
                counts[value] += 1
        
        total = sum(counts.values())
        frequencies = {
            value: {
                "count": count,
                "percentage": (count / total * 100) if total > 0 else 0
            }
            for value, count in counts.items()
        }
        
        return {
            "field": field,
            "total_records": total,
            "unique_values": len(counts),
            "frequencies": frequencies,
            "most_common": sorted(frequencies.items(), key=lambda x: x[1]["count"], reverse=True)[:10],
            "least_common": sorted(frequencies.items(), key=lambda x: x[1]["count"])[:10]
        }
    
    def temporal_analysis(
        self,
        data: List[Dict[str, Any]],
        timestamp_field: str,
        group_by: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Temporal analysis - find time-based patterns.
        """
        time_buckets: Dict[str, Dict[str, int]] = defaultdict(lambda: defaultdict(int))
        
        for record in data:
            timestamp_str = record.get(timestamp_field)
            if timestamp_str:
                try:
                    timestamp = datetime.fromisoformat(timestamp_str.replace("Z", "+00:00"))
                    hour_bucket = timestamp.strftime("%Y-%m-%d %H:00")
                    
                    group_value = record.get(group_by, "all") if group_by else "all"
                    time_buckets[hour_bucket][group_value] += 1
                except (ValueError, AttributeError):
                    continue
        
        # Find anomalous time periods
        all_counts = [sum(bucket.values()) for bucket in time_buckets.values()]
        if all_counts:
            mean_count = sum(all_counts) / len(all_counts)
            std_dev = (sum((c - mean_count) ** 2 for c in all_counts) / len(all_counts)) ** 0.5
            
            anomalous_periods = [
                {"time": time, "count": sum(groups.values()), "groups": dict(groups)}
                for time, groups in time_buckets.items()
                if sum(groups.values()) > mean_count + 2 * std_dev
            ]
        else:
            mean_count = 0
            std_dev = 0
            anomalous_periods = []
        
        return {
            "timestamp_field": timestamp_field,
            "time_buckets": dict(time_buckets),
            "statistics": {
                "mean": mean_count,
                "std_dev": std_dev,
                "total_periods": len(time_buckets)
            },
            "anomalous_periods": anomalous_periods
        }
    
    def detect_beaconing(
        self,
        connections: List[Dict[str, Any]],
        jitter_threshold: float = 0.1
    ) -> List[Dict[str, Any]]:
        """
        Detect potential beaconing behavior.
        """
        # Group connections by source-destination pair
        connection_groups: Dict[Tuple[str, str], List[Dict[str, Any]]] = defaultdict(list)
        
        for conn in connections:
            key = (conn.get("src_ip", ""), conn.get("dst_ip", ""))
            connection_groups[key].append(conn)
        
        beaconing_suspects = []
        
        for (src, dst), conns in connection_groups.items():
            if len(conns) < 10:
                continue
            
            # Sort by timestamp and calculate intervals
            sorted_conns = sorted(
                conns,
                key=lambda x: x.get("timestamp", "")
            )
            
            intervals = []
            for i in range(1, len(sorted_conns)):
                try:
                    t1 = datetime.fromisoformat(sorted_conns[i-1].get("timestamp", "").replace("Z", "+00:00"))
                    t2 = datetime.fromisoformat(sorted_conns[i].get("timestamp", "").replace("Z", "+00:00"))
                    intervals.append((t2 - t1).total_seconds())
                except (ValueError, AttributeError):
                    continue
            
            if not intervals:
                continue
            
            # Calculate jitter (coefficient of variation)
            mean_interval = sum(intervals) / len(intervals)
            if mean_interval > 0:
                std_dev = (sum((i - mean_interval) ** 2 for i in intervals) / len(intervals)) ** 0.5
                jitter = std_dev / mean_interval
                
                if jitter < jitter_threshold:
                    beaconing_suspects.append({
                        "src_ip": src,
                        "dst_ip": dst,
                        "connection_count": len(conns),
                        "mean_interval_seconds": mean_interval,
                        "jitter": jitter,
                        "confidence": 1 - jitter,
                        "sample_connections": sorted_conns[:5]
                    })
        
        return sorted(beaconing_suspects, key=lambda x: x["confidence"], reverse=True)
    
    def long_tail_analysis(
        self,
        data: List[Dict[str, Any]],
        field: str,
        tail_percentile: float = 0.05
    ) -> Dict[str, Any]:
        """
        Long tail analysis - find rare outliers.
        """
        counts: Dict[Any, int] = defaultdict(int)
        records_by_value: Dict[Any, List[Dict[str, Any]]] = defaultdict(list)
        
        for record in data:
            value = record.get(field)
            if value:
                counts[value] += 1
                records_by_value[value].append(record)
        
        if not counts:
            return {"field": field, "tail_items": [], "head_items": []}
        
        sorted_counts = sorted(counts.items(), key=lambda x: x[1])
        total_unique = len(sorted_counts)
        tail_count = max(1, int(total_unique * tail_percentile))
        
        tail_items = [
            {
                "value": value,
                "count": count,
                "records": records_by_value[value]
            }
            for value, count in sorted_counts[:tail_count]
        ]
        
        head_items = [
            {
                "value": value,
                "count": count
            }
            for value, count in sorted_counts[-10:]
        ]
        
        return {
            "field": field,
            "total_unique_values": total_unique,
            "tail_threshold": tail_count,
            "tail_items": tail_items,
            "head_items": head_items
        }


class HuntingAgent:
    """
    Threat Hunting Agent - Proactive threat hunting with hypothesis-driven searches.
    
    This agent coordinates hunting activities including:
    - Hypothesis generation and testing
    - Query execution across data sources
    - Pattern and anomaly analysis
    - Finding documentation and escalation
    """
    
    def __init__(
        self,
        memory_manager=None,
        slm_engine=None,
        threat_intel_agent=None
    ):
        self.memory_manager = memory_manager
        self.slm_engine = slm_engine
        self.threat_intel_agent = threat_intel_agent
        
        # Core components
        self.query_executor = QueryExecutor()
        self.hypothesis_generator = HypothesisGenerator()
        self.query_library = HuntingQueryLibrary()
        self.technique_analyzer = TechniqueAnalyzer()
        
        # Hunt management
        self.active_hunts: Dict[str, ThreatHunt] = {}
        self.completed_hunts: List[ThreatHunt] = []
        self.hunt_queue: List[ThreatHunt] = []
        
        # Metrics
        self.metrics = {
            "total_hunts": 0,
            "active_hunts": 0,
            "completed_hunts": 0,
            "total_findings": 0,
            "critical_findings": 0,
            "high_findings": 0,
            "hypotheses_generated": 0,
            "hypotheses_confirmed": 0,
            "queries_executed": 0,
            "avg_hunt_duration_hours": 0
        }
        
        logger.info("HuntingAgent initialized")
    
    async def create_hunt(
        self,
        name: str,
        description: str,
        hunt_type: HuntType,
        owner: str = "system",
        priority: int = 3,
        time_range: Optional[Tuple[datetime, datetime]] = None,
        scope: Optional[Dict[str, Any]] = None
    ) -> ThreatHunt:
        """Create a new threat hunt."""
        hunt = ThreatHunt(
            name=name,
            description=description,
            hunt_type=hunt_type,
            owner=owner,
            priority=priority,
            time_range_start=time_range[0] if time_range else datetime.utcnow() - timedelta(days=7),
            time_range_end=time_range[1] if time_range else datetime.utcnow(),
            scope=scope or {}
        )
        
        # Auto-generate hypotheses based on hunt type
        if hunt_type == HuntType.HYPOTHESIS_DRIVEN:
            # Add standard hypotheses
            for template_name in ["credential_dumping", "lateral_movement_psexec", "command_control_beacon"]:
                hypothesis = self.hypothesis_generator.generate_from_template(template_name)
                if hypothesis:
                    hunt.hypotheses.append(hypothesis)
        
        elif hunt_type == HuntType.LATERAL_MOVEMENT:
            hypothesis = self.hypothesis_generator.generate_from_template("lateral_movement_psexec")
            if hypothesis:
                hunt.hypotheses.append(hypothesis)
            hunt.data_sources = [DataSourceType.ENDPOINT_LOGS, DataSourceType.AUTHENTICATION_LOGS]
        
        elif hunt_type == HuntType.DATA_EXFILTRATION:
            hypothesis = self.hypothesis_generator.generate_from_template("data_exfiltration")
            if hypothesis:
                hunt.hypotheses.append(hypothesis)
            hunt.data_sources = [DataSourceType.NETWORK_LOGS, DataSourceType.PROXY_LOGS]
        
        elif hunt_type == HuntType.COMMAND_AND_CONTROL:
            hypothesis = self.hypothesis_generator.generate_from_template("command_control_beacon")
            if hypothesis:
                hunt.hypotheses.append(hypothesis)
            hypothesis = self.hypothesis_generator.generate_from_template("dns_tunneling")
            if hypothesis:
                hunt.hypotheses.append(hypothesis)
            hunt.data_sources = [DataSourceType.NETWORK_LOGS, DataSourceType.DNS_LOGS]
        
        self.metrics["total_hunts"] += 1
        self.metrics["hypotheses_generated"] += len(hunt.hypotheses)
        
        logger.info(f"Created hunt: {hunt.hunt_id} - {name}")
        return hunt
    
    async def start_hunt(self, hunt: ThreatHunt) -> Dict[str, Any]:
        """Start executing a threat hunt."""
        hunt.start()
        self.active_hunts[hunt.hunt_id] = hunt
        self.metrics["active_hunts"] = len(self.active_hunts)
        
        hunt.add_note(f"Hunt started by system")
        
        results = {
            "hunt_id": hunt.hunt_id,
            "status": "started",
            "hypotheses_count": len(hunt.hypotheses),
            "findings": []
        }
        
        # Execute hunt based on hypotheses
        for hypothesis in hunt.hypotheses:
            hypothesis_results = await self._test_hypothesis(hunt, hypothesis)
            if hypothesis_results.get("findings"):
                results["findings"].extend(hypothesis_results["findings"])
        
        logger.info(f"Hunt {hunt.hunt_id} started with {len(hunt.hypotheses)} hypotheses")
        return results
    
    async def _test_hypothesis(
        self,
        hunt: ThreatHunt,
        hypothesis: HuntHypothesis
    ) -> Dict[str, Any]:
        """Test a hunting hypothesis."""
        findings = []
        time_range = (hunt.time_range_start, hunt.time_range_end)
        
        # Get relevant queries for the hypothesis
        queries_to_run = []
        for technique in hypothesis.mitre_techniques:
            technique_queries = self.query_library.get_queries_for_technique(technique)
            queries_to_run.extend(technique_queries)
        
        # If no specific queries, try to find queries matching data sources
        if not queries_to_run:
            for data_source in hypothesis.data_sources_required:
                source_queries = self.query_library.list_queries(data_source)
                queries_to_run.extend(source_queries[:2])  # Limit to 2 per source
        
        # Execute queries
        all_results = []
        for query in queries_to_run:
            result = await self.query_executor.execute(query, time_range, hunt.scope)
            self.metrics["queries_executed"] += 1
            
            if result["success"] and result["records"]:
                all_results.extend(result["records"])
        
        # Analyze results
        if all_results:
            # Create findings from results
            for record in all_results:
                if record.get("anomaly"):
                    finding = HuntFinding(
                        hunt_id=hunt.hunt_id,
                        hypothesis_id=hypothesis.hypothesis_id,
                        title=f"Potential {hypothesis.description}",
                        description=record.get("anomaly", "Suspicious activity detected"),
                        severity=self._assess_severity(record),
                        confidence=0.7,
                        raw_data=[record]
                    )
                    
                    # Extract affected entities
                    if record.get("hostname"):
                        finding.affected_entities.append({
                            "type": "host",
                            "value": record["hostname"]
                        })
                    if record.get("user"):
                        finding.affected_entities.append({
                            "type": "user",
                            "value": record["user"]
                        })
                    if record.get("src_ip"):
                        finding.affected_entities.append({
                            "type": "ip",
                            "value": record["src_ip"]
                        })
                    
                    finding.mitre_techniques = hypothesis.mitre_techniques
                    findings.append(finding)
                    hunt.add_finding(finding)
            
            hypothesis.mark_tested({
                "findings": findings,
                "confidence": 0.8 if findings else 0.2,
                "records_analyzed": len(all_results)
            })
            
            if hypothesis.status == "confirmed":
                self.metrics["hypotheses_confirmed"] += 1
        else:
            hypothesis.mark_tested({
                "findings": [],
                "confidence": 0,
                "records_analyzed": 0
            })
        
        self.metrics["total_findings"] += len(findings)
        
        return {
            "hypothesis_id": hypothesis.hypothesis_id,
            "status": hypothesis.status,
            "findings": findings,
            "records_analyzed": len(all_results)
        }
    
    def _assess_severity(self, record: Dict[str, Any]) -> FindingSeverity:
        """Assess severity of a finding based on record data."""
        # Check for critical indicators
        critical_indicators = [
            "credential", "lsass", "mimikatz", "ntds",
            "domain admin", "enterprise admin"
        ]
        
        high_indicators = [
            "lateral", "psexec", "wmi", "remote",
            "beacon", "exfil", "injection"
        ]
        
        record_str = str(record).lower()
        
        for indicator in critical_indicators:
            if indicator in record_str:
                return FindingSeverity.CRITICAL
        
        for indicator in high_indicators:
            if indicator in record_str:
                return FindingSeverity.HIGH
        
        if record.get("alert_severity") == "high":
            return FindingSeverity.HIGH
        
        return FindingSeverity.MEDIUM
    
    async def complete_hunt(self, hunt_id: str) -> Dict[str, Any]:
        """Complete a threat hunt."""
        hunt = self.active_hunts.get(hunt_id)
        if not hunt:
            return {"error": "Hunt not found"}
        
        hunt.complete()
        
        # Move to completed
        del self.active_hunts[hunt_id]
        self.completed_hunts.append(hunt)
        
        # Update metrics
        self.metrics["active_hunts"] = len(self.active_hunts)
        self.metrics["completed_hunts"] += 1
        
        # Update findings counts
        for finding in hunt.findings:
            if finding.severity == FindingSeverity.CRITICAL:
                self.metrics["critical_findings"] += 1
            elif finding.severity == FindingSeverity.HIGH:
                self.metrics["high_findings"] += 1
        
        # Calculate average hunt duration
        if hunt.metrics.get("duration_minutes"):
            total_duration = self.metrics["avg_hunt_duration_hours"] * (self.metrics["completed_hunts"] - 1)
            total_duration += hunt.metrics["duration_minutes"] / 60
            self.metrics["avg_hunt_duration_hours"] = total_duration / self.metrics["completed_hunts"]
        
        logger.info(f"Hunt {hunt_id} completed with {len(hunt.findings)} findings")
        
        return {
            "hunt_id": hunt_id,
            "status": "completed",
            "duration_minutes": hunt.metrics.get("duration_minutes", 0),
            "total_findings": len(hunt.findings),
            "hypotheses_tested": hunt.metrics.get("hypotheses_tested", 0),
            "hypotheses_confirmed": hunt.metrics.get("hypotheses_confirmed", 0)
        }
    
    async def run_quick_hunt(
        self,
        hunt_type: HuntType,
        time_range_hours: int = 24
    ) -> Dict[str, Any]:
        """Run a quick automated hunt."""
        time_range = (
            datetime.utcnow() - timedelta(hours=time_range_hours),
            datetime.utcnow()
        )
        
        hunt = await self.create_hunt(
            name=f"Quick Hunt - {hunt_type.value}",
            description=f"Automated quick hunt for {hunt_type.value}",
            hunt_type=hunt_type,
            time_range=time_range
        )
        
        results = await self.start_hunt(hunt)
        completion = await self.complete_hunt(hunt.hunt_id)
        
        return {
            **results,
            **completion
        }
    
    async def hunt_for_iocs(
        self,
        iocs: List[Dict[str, Any]],
        time_range_hours: int = 168  # 7 days
    ) -> Dict[str, Any]:
        """Hunt for specific IOCs across data sources."""
        hunt = await self.create_hunt(
            name="IOC Hunt",
            description=f"Hunting for {len(iocs)} indicators of compromise",
            hunt_type=HuntType.IOC_BASED,
            time_range=(
                datetime.utcnow() - timedelta(hours=time_range_hours),
                datetime.utcnow()
            )
        )
        
        findings = []
        
        for ioc in iocs:
            ioc_type = ioc.get("type", "unknown")
            ioc_value = ioc.get("value", "")
            
            # Create IOC-specific query
            if ioc_type in ["ip", "ip_address"]:
                query = HuntQuery(
                    name=f"ioc_ip_{ioc_value}",
                    description=f"Hunt for IP: {ioc_value}",
                    query_text=f'src_ip="{ioc_value}" OR dst_ip="{ioc_value}"',
                    data_source=DataSourceType.NETWORK_LOGS
                )
            elif ioc_type == "domain":
                query = HuntQuery(
                    name=f"ioc_domain_{ioc_value}",
                    description=f"Hunt for domain: {ioc_value}",
                    query_text=f'query="*{ioc_value}"',
                    data_source=DataSourceType.DNS_LOGS
                )
            elif ioc_type in ["hash", "md5", "sha256"]:
                query = HuntQuery(
                    name=f"ioc_hash_{ioc_value[:8]}",
                    description=f"Hunt for hash: {ioc_value}",
                    query_text=f'file_hash="{ioc_value}"',
                    data_source=DataSourceType.EDR_TELEMETRY
                )
            else:
                continue
            
            # Execute query
            result = await self.query_executor.execute(
                query,
                (hunt.time_range_start, hunt.time_range_end)
            )
            
            if result["success"] and result["records"]:
                finding = HuntFinding(
                    hunt_id=hunt.hunt_id,
                    title=f"IOC Match: {ioc_type}",
                    description=f"Found matches for IOC: {ioc_value}",
                    severity=FindingSeverity.HIGH,
                    confidence=0.9,
                    raw_data=result["records"]
                )
                finding.add_indicator(ioc_type, ioc_value, "IOC hunt match")
                findings.append(finding)
                hunt.add_finding(finding)
        
        await self.complete_hunt(hunt.hunt_id)
        
        return {
            "hunt_id": hunt.hunt_id,
            "iocs_searched": len(iocs),
            "findings": len(findings),
            "finding_details": [
                {
                    "title": f.title,
                    "severity": f.severity.value,
                    "indicators": f.indicators
                }
                for f in findings
            ]
        }
    
    async def hunt_for_ttp(
        self,
        mitre_technique: str,
        time_range_hours: int = 168
    ) -> Dict[str, Any]:
        """Hunt for a specific MITRE ATT&CK technique."""
        hunt = await self.create_hunt(
            name=f"TTP Hunt - {mitre_technique}",
            description=f"Hunting for MITRE ATT&CK technique {mitre_technique}",
            hunt_type=HuntType.TTP_BASED,
            time_range=(
                datetime.utcnow() - timedelta(hours=time_range_hours),
                datetime.utcnow()
            )
        )
        
        hunt.mitre_techniques = [mitre_technique]
        
        # Get queries for the technique
        queries = self.query_library.get_queries_for_technique(mitre_technique)
        
        findings = []
        for query in queries:
            result = await self.query_executor.execute(
                query,
                (hunt.time_range_start, hunt.time_range_end)
            )
            
            if result["success"] and result["records"]:
                for record in result["records"]:
                    finding = HuntFinding(
                        hunt_id=hunt.hunt_id,
                        title=f"TTP Detection: {mitre_technique}",
                        description=record.get("anomaly", f"Activity matching {mitre_technique}"),
                        severity=self._assess_severity(record),
                        confidence=0.75,
                        mitre_techniques=[mitre_technique],
                        raw_data=[record]
                    )
                    findings.append(finding)
                    hunt.add_finding(finding)
        
        await self.complete_hunt(hunt.hunt_id)
        
        return {
            "hunt_id": hunt.hunt_id,
            "technique": mitre_technique,
            "queries_executed": len(queries),
            "findings": len(findings),
            "finding_details": [
                {
                    "title": f.title,
                    "severity": f.severity.value,
                    "description": f.description
                }
                for f in findings
            ]
        }
    
    async def analyze_beaconing(
        self,
        time_range_hours: int = 24,
        jitter_threshold: float = 0.15
    ) -> Dict[str, Any]:
        """Analyze network traffic for beaconing patterns."""
        # Execute network query
        query = self.query_library.get_query("periodic_beaconing")
        if not query:
            query = HuntQuery(
                name="beaconing_analysis",
                description="Analyze for beaconing patterns",
                query_text="periodic beacon",
                data_source=DataSourceType.NETWORK_LOGS
            )
        
        time_range = (
            datetime.utcnow() - timedelta(hours=time_range_hours),
            datetime.utcnow()
        )
        
        result = await self.query_executor.execute(query, time_range)
        
        if not result["success"]:
            return {"error": "Query execution failed"}
        
        # Analyze for beaconing
        beaconing_suspects = self.technique_analyzer.detect_beaconing(
            result["records"],
            jitter_threshold
        )
        
        return {
            "analysis_type": "beaconing",
            "time_range_hours": time_range_hours,
            "jitter_threshold": jitter_threshold,
            "connections_analyzed": len(result["records"]),
            "beaconing_suspects": beaconing_suspects,
            "high_confidence_count": len([s for s in beaconing_suspects if s["confidence"] > 0.9])
        }
    
    def generate_hunt_report(self, hunt_id: str) -> Dict[str, Any]:
        """Generate a comprehensive hunt report."""
        # Check active and completed hunts
        hunt = self.active_hunts.get(hunt_id)
        if not hunt:
            hunt = next((h for h in self.completed_hunts if h.hunt_id == hunt_id), None)
        
        if not hunt:
            return {"error": "Hunt not found"}
        
        # Generate report
        findings_by_severity = defaultdict(list)
        for finding in hunt.findings:
            findings_by_severity[finding.severity.value].append({
                "title": finding.title,
                "description": finding.description,
                "confidence": finding.confidence,
                "affected_entities": finding.affected_entities,
                "mitre_techniques": finding.mitre_techniques
            })
        
        hypotheses_summary = [
            {
                "description": h.description,
                "status": h.status,
                "mitre_techniques": h.mitre_techniques
            }
            for h in hunt.hypotheses
        ]
        
        return {
            "hunt_id": hunt.hunt_id,
            "name": hunt.name,
            "description": hunt.description,
            "hunt_type": hunt.hunt_type.value,
            "status": hunt.status.value,
            "owner": hunt.owner,
            "time_range": {
                "start": hunt.time_range_start.isoformat() if hunt.time_range_start else None,
                "end": hunt.time_range_end.isoformat() if hunt.time_range_end else None
            },
            "execution": {
                "started_at": hunt.started_at.isoformat() if hunt.started_at else None,
                "completed_at": hunt.completed_at.isoformat() if hunt.completed_at else None,
                "duration_minutes": hunt.metrics.get("duration_minutes", 0)
            },
            "hypotheses": {
                "total": len(hunt.hypotheses),
                "tested": len([h for h in hunt.hypotheses if h.status != "untested"]),
                "confirmed": len([h for h in hunt.hypotheses if h.status == "confirmed"]),
                "details": hypotheses_summary
            },
            "findings": {
                "total": len(hunt.findings),
                "by_severity": dict(findings_by_severity),
                "critical_count": len(findings_by_severity.get("critical", [])),
                "high_count": len(findings_by_severity.get("high", []))
            },
            "data_sources": [ds.value for ds in hunt.data_sources],
            "mitre_techniques": hunt.mitre_techniques,
            "notes": hunt.notes,
            "recommendations": self._generate_recommendations(hunt)
        }
    
    def _generate_recommendations(self, hunt: ThreatHunt) -> List[str]:
        """Generate recommendations based on hunt findings."""
        recommendations = []
        
        critical_findings = [f for f in hunt.findings if f.severity == FindingSeverity.CRITICAL]
        high_findings = [f for f in hunt.findings if f.severity == FindingSeverity.HIGH]
        
        if critical_findings:
            recommendations.append(
                f"URGENT: {len(critical_findings)} critical finding(s) require immediate investigation and response"
            )
            
            # Check for specific threats
            for finding in critical_findings:
                if "credential" in finding.title.lower() or "lsass" in finding.description.lower():
                    recommendations.append(
                        "Credential theft detected - consider password resets for affected accounts"
                    )
                if "lateral" in finding.title.lower():
                    recommendations.append(
                        "Lateral movement detected - isolate affected systems and review network segmentation"
                    )
        
        if high_findings:
            recommendations.append(
                f"Review {len(high_findings)} high severity finding(s) within 24 hours"
            )
        
        confirmed_hypotheses = [h for h in hunt.hypotheses if h.status == "confirmed"]
        if confirmed_hypotheses:
            recommendations.append(
                f"{len(confirmed_hypotheses)} hunting hypothesis(es) confirmed - consider creating detection rules"
            )
        
        if not hunt.findings:
            recommendations.append(
                "No findings in this hunt - consider expanding scope or time range"
            )
        
        return recommendations
    
    def get_metrics(self) -> Dict[str, Any]:
        """Get hunting agent metrics."""
        return {
            **self.metrics,
            "active_hunt_ids": list(self.active_hunts.keys()),
            "query_library_size": len(self.query_library.queries),
            "hypothesis_templates": len(self.hypothesis_generator.hypothesis_templates)
        }


# Export classes
__all__ = [
    "HuntingAgent",
    "ThreatHunt",
    "HuntHypothesis",
    "HuntQuery",
    "HuntFinding",
    "HuntStatus",
    "HuntType",
    "DataSourceType",
    "FindingSeverity",
    "HuntingTechnique",
    "QueryExecutor",
    "HypothesisGenerator",
    "HuntingQueryLibrary",
    "TechniqueAnalyzer"
]
