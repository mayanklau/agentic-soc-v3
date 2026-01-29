"""
Pytest configuration and shared fixtures for Agentic SOC Platform tests.
"""

import asyncio
import json
import os
import sys
from datetime import datetime, timezone
from typing import AsyncGenerator, Generator
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from httpx import AsyncClient

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))


# ============================================================================
# Event Loop Configuration
# ============================================================================

@pytest.fixture(scope="session")
def event_loop():
    """Create an instance of the default event loop for the test session."""
    loop = asyncio.get_event_loop_policy().new_event_loop()
    yield loop
    loop.close()


# ============================================================================
# Sample Data Fixtures
# ============================================================================

@pytest.fixture
def sample_raw_event() -> dict:
    """Sample raw security event for testing."""
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source": "windows_security",
        "event_id": 4625,
        "computer": "WORKSTATION-01",
        "user": "jsmith",
        "domain": "CORP",
        "ip_address": "192.168.1.100",
        "logon_type": 10,
        "failure_reason": "Unknown user name or bad password",
        "raw": "Sample raw event data"
    }


@pytest.fixture
def sample_windows_event() -> dict:
    """Sample Windows Security Event Log entry."""
    return {
        "EventID": 4625,
        "TimeCreated": datetime.now(timezone.utc).isoformat(),
        "Computer": "DC01.corp.local",
        "Provider": {"Name": "Microsoft-Windows-Security-Auditing"},
        "EventData": {
            "TargetUserName": "admin",
            "TargetDomainName": "CORP",
            "IpAddress": "10.0.0.50",
            "IpPort": "49152",
            "LogonType": "3",
            "FailureReason": "%%2313",
            "Status": "0xc000006d",
            "SubStatus": "0xc0000064",
            "WorkstationName": "ATTACKER-PC"
        }
    }


@pytest.fixture
def sample_syslog_event() -> dict:
    """Sample syslog event."""
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "facility": 4,
        "severity": 5,
        "hostname": "firewall-01",
        "app_name": "iptables",
        "message": "DROP IN=eth0 OUT= SRC=192.168.1.100 DST=10.0.0.1 PROTO=TCP SPT=45678 DPT=22"
    }


@pytest.fixture
def sample_cef_event() -> str:
    """Sample CEF formatted event."""
    return (
        "CEF:0|Security|IDS|1.0|100|Suspicious Activity Detected|7|"
        "src=192.168.1.100 dst=10.0.0.1 spt=45678 dpt=443 "
        "act=blocked msg=SQL Injection attempt detected"
    )


@pytest.fixture
def sample_netflow_event() -> dict:
    """Sample NetFlow record."""
    return {
        "version": 9,
        "src_addr": "192.168.1.100",
        "dst_addr": "203.0.113.50",
        "src_port": 49152,
        "dst_port": 443,
        "protocol": 6,
        "bytes": 1500000,
        "packets": 1000,
        "start_time": datetime.now(timezone.utc).isoformat(),
        "end_time": datetime.now(timezone.utc).isoformat(),
        "tcp_flags": 27
    }


@pytest.fixture
def sample_alert() -> dict:
    """Sample security alert."""
    return {
        "id": str(uuid4()),
        "title": "Brute Force Attack Detected",
        "description": "Multiple failed login attempts detected from single source",
        "severity": "HIGH",
        "source": "detection_engine",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "status": "open",
        "assignee": None,
        "indicators": [
            {"type": "ip", "value": "192.168.1.100"},
            {"type": "user", "value": "admin"}
        ],
        "mitre_techniques": ["T1110.001"],
        "event_count": 50,
        "first_seen": datetime.now(timezone.utc).isoformat(),
        "last_seen": datetime.now(timezone.utc).isoformat()
    }


@pytest.fixture
def sample_investigation() -> dict:
    """Sample investigation object."""
    return {
        "id": str(uuid4()),
        "title": "Investigate Brute Force Attack",
        "description": "Investigation into brute force attack from 192.168.1.100",
        "status": "in_progress",
        "priority": "high",
        "assignee": "analyst@soc.local",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "related_alerts": [],
        "indicators": [],
        "timeline": [],
        "findings": [],
        "recommendations": []
    }


@pytest.fixture
def sample_ioc() -> dict:
    """Sample Indicator of Compromise."""
    return {
        "type": "ip",
        "value": "192.168.1.100",
        "threat_type": "malware",
        "confidence": 0.85,
        "source": "threat_intel_feed",
        "first_seen": datetime.now(timezone.utc).isoformat(),
        "last_seen": datetime.now(timezone.utc).isoformat(),
        "tags": ["botnet", "c2"],
        "description": "Known C2 server for Emotet botnet"
    }


@pytest.fixture
def sample_playbook() -> dict:
    """Sample response playbook."""
    return {
        "id": "pb-001",
        "name": "Block Malicious IP",
        "description": "Block malicious IP at firewall",
        "category": "containment",
        "severity_threshold": "medium",
        "auto_execute": False,
        "steps": [
            {
                "id": "step-1",
                "name": "Verify IOC",
                "type": "action",
                "action_type": "lookup_threat_intel",
                "parameters": {"indicator": "${indicator}"},
                "timeout": 30
            },
            {
                "id": "step-2",
                "name": "Block at Firewall",
                "type": "action",
                "action_type": "block_ip",
                "parameters": {"ip": "${indicator}", "duration": 86400},
                "timeout": 60,
                "requires_approval": True
            }
        ]
    }


@pytest.fixture
def sample_detection_rule() -> dict:
    """Sample detection rule."""
    return {
        "id": "rule-001",
        "name": "Brute Force Detection",
        "description": "Detect multiple failed login attempts",
        "severity": "high",
        "enabled": True,
        "logic": {
            "type": "threshold",
            "field": "event_id",
            "value": 4625,
            "threshold": 10,
            "time_window": 300,
            "group_by": ["src_ip", "target_user"]
        },
        "mitre_techniques": ["T1110.001"],
        "data_sources": ["windows_security"],
        "false_positive_rate": "low"
    }


# ============================================================================
# Mock Service Fixtures
# ============================================================================

@pytest.fixture
def mock_llm_client():
    """Mock LLM client for agent testing."""
    mock = AsyncMock()
    mock.generate.return_value = {
        "response": "This is a mock LLM response for testing.",
        "tokens_used": 100,
        "model": "mock-model"
    }
    mock.analyze.return_value = {
        "analysis": "Mock analysis result",
        "confidence": 0.85,
        "recommendations": ["Action 1", "Action 2"]
    }
    return mock


@pytest.fixture
def mock_memory_store():
    """Mock memory store for testing."""
    mock = MagicMock()
    mock.store = AsyncMock()
    mock.search = AsyncMock(return_value=[])
    mock.get = AsyncMock(return_value=None)
    mock.delete = AsyncMock()
    return mock


@pytest.fixture
def mock_threat_intel():
    """Mock threat intelligence service."""
    mock = AsyncMock()
    mock.lookup.return_value = {
        "found": True,
        "threat_type": "malware",
        "confidence": 0.9,
        "sources": ["virustotal", "abuseipdb"]
    }
    mock.bulk_lookup.return_value = []
    return mock


@pytest.fixture
def mock_enrichment_service():
    """Mock enrichment service."""
    mock = AsyncMock()
    mock.enrich.return_value = {
        "geolocation": {"country": "US", "city": "New York"},
        "asn": {"number": 12345, "name": "Example ISP"},
        "threat_intel": {"malicious": False}
    }
    return mock


# ============================================================================
# API Client Fixtures
# ============================================================================

@pytest.fixture
def test_client() -> Generator[TestClient, None, None]:
    """Create a test client for API testing."""
    from api.main import app
    with TestClient(app) as client:
        yield client


@pytest.fixture
async def async_client() -> AsyncGenerator[AsyncClient, None]:
    """Create an async test client for API testing."""
    from api.main import app
    async with AsyncClient(app=app, base_url="http://test") as client:
        yield client


# ============================================================================
# Agent Fixtures
# ============================================================================

@pytest.fixture
def base_agent_config() -> dict:
    """Base configuration for agent testing."""
    return {
        "name": "test_agent",
        "description": "Test agent for unit testing",
        "model": "mock-model",
        "temperature": 0.1,
        "max_tokens": 1000,
        "timeout": 30
    }


@pytest.fixture
async def detection_agent(mock_llm_client, mock_memory_store):
    """Create a detection agent instance for testing."""
    from agents.detection import DetectionAgent
    agent = DetectionAgent(
        llm_client=mock_llm_client,
        memory_store=mock_memory_store
    )
    return agent


@pytest.fixture
async def triage_agent(mock_llm_client, mock_memory_store):
    """Create a triage agent instance for testing."""
    from agents.triage import TriageAgent
    agent = TriageAgent(
        llm_client=mock_llm_client,
        memory_store=mock_memory_store
    )
    return agent


@pytest.fixture
async def response_agent(mock_llm_client, mock_memory_store):
    """Create a response agent instance for testing."""
    from agents.response import ResponseAgent
    agent = ResponseAgent(
        llm_client=mock_llm_client,
        memory_store=mock_memory_store
    )
    return agent


# ============================================================================
# Database/Storage Fixtures
# ============================================================================

@pytest.fixture
def in_memory_db():
    """In-memory database for testing."""
    return {
        "alerts": {},
        "investigations": {},
        "events": {},
        "iocs": {},
        "playbooks": {},
        "rules": {}
    }


@pytest.fixture
def sample_event_batch() -> list:
    """Batch of sample events for performance testing."""
    events = []
    for i in range(100):
        events.append({
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "source": "test",
            "event_id": 4625 if i % 2 == 0 else 4624,
            "user": f"user{i % 10}",
            "ip_address": f"192.168.1.{i % 256}",
            "success": i % 2 == 1
        })
    return events


# ============================================================================
# Environment Fixtures
# ============================================================================

@pytest.fixture(autouse=True)
def setup_test_env(monkeypatch):
    """Set up test environment variables."""
    monkeypatch.setenv("SOC_ENV", "test")
    monkeypatch.setenv("LOG_LEVEL", "DEBUG")
    monkeypatch.setenv("API_KEY", "test-api-key")
    monkeypatch.setenv("DB_HOST", "localhost")
    monkeypatch.setenv("DB_PORT", "5432")
    monkeypatch.setenv("DB_NAME", "soc_test")
    monkeypatch.setenv("REDIS_HOST", "localhost")
    monkeypatch.setenv("REDIS_PORT", "6379")


@pytest.fixture
def temp_dir(tmp_path):
    """Provide a temporary directory for test files."""
    return tmp_path


# ============================================================================
# Utility Functions
# ============================================================================

def create_mock_response(data: dict, status_code: int = 200):
    """Create a mock HTTP response."""
    mock = MagicMock()
    mock.status_code = status_code
    mock.json.return_value = data
    mock.text = json.dumps(data)
    return mock


def assert_valid_uuid(value: str):
    """Assert that a value is a valid UUID."""
    from uuid import UUID
    try:
        UUID(value)
    except ValueError:
        pytest.fail(f"'{value}' is not a valid UUID")


def assert_iso_timestamp(value: str):
    """Assert that a value is a valid ISO timestamp."""
    try:
        datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError:
        pytest.fail(f"'{value}' is not a valid ISO timestamp")


# ============================================================================
# Markers
# ============================================================================

def pytest_configure(config):
    """Configure custom pytest markers."""
    config.addinivalue_line("markers", "slow: marks tests as slow")
    config.addinivalue_line("markers", "integration: marks tests as integration tests")
    config.addinivalue_line("markers", "e2e: marks tests as end-to-end tests")
    config.addinivalue_line("markers", "security: marks tests as security-related")
    config.addinivalue_line("markers", "performance: marks tests as performance tests")
