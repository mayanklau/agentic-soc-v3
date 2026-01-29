"""
End-to-End Tests for Agentic SOC Platform

These tests verify complete workflows from API request to database persistence.
"""

import asyncio
import pytest
from datetime import datetime, timedelta
from typing import AsyncGenerator
from uuid import uuid4

import httpx
from httpx import AsyncClient


# =============================================================================
# Fixtures
# =============================================================================

@pytest.fixture(scope="module")
def event_loop():
    """Create event loop for async tests."""
    loop = asyncio.get_event_loop_policy().new_event_loop()
    yield loop
    loop.close()


@pytest.fixture(scope="module")
async def api_client() -> AsyncGenerator[AsyncClient, None]:
    """Create HTTP client for API tests."""
    async with AsyncClient(
        base_url="http://localhost:8000",
        timeout=30.0,
        headers={"Content-Type": "application/json"}
    ) as client:
        yield client


@pytest.fixture
def sample_alert_data():
    """Generate sample alert data."""
    return {
        "title": f"Test Alert - {uuid4().hex[:8]}",
        "description": "Suspicious activity detected during e2e test",
        "severity": "high",
        "source": "test_source",
        "source_type": "e2e_test",
        "raw_event": {
            "event_id": str(uuid4()),
            "timestamp": datetime.utcnow().isoformat(),
            "host": "test-host-01",
            "user": "test_user",
            "action": "suspicious_login"
        }
    }


@pytest.fixture
def sample_investigation_data():
    """Generate sample investigation data."""
    return {
        "title": f"E2E Test Investigation - {uuid4().hex[:8]}",
        "description": "Investigation created during end-to-end testing",
        "priority": "high",
        "investigation_type": "malware"
    }


# =============================================================================
# Health Check Tests
# =============================================================================

class TestHealthEndpoints:
    """Test health check endpoints."""

    @pytest.mark.asyncio
    async def test_health_endpoint(self, api_client: AsyncClient):
        """Test basic health endpoint."""
        response = await api_client.get("/health")
        assert response.status_code == 200
        
        data = response.json()
        assert "status" in data
        assert data["status"] in ["healthy", "degraded", "unhealthy"]

    @pytest.mark.asyncio
    async def test_readiness_endpoint(self, api_client: AsyncClient):
        """Test readiness probe."""
        response = await api_client.get("/ready")
        assert response.status_code in [200, 503]

    @pytest.mark.asyncio
    async def test_liveness_endpoint(self, api_client: AsyncClient):
        """Test liveness probe."""
        response = await api_client.get("/live")
        assert response.status_code == 200


# =============================================================================
# Alert Workflow Tests
# =============================================================================

class TestAlertWorkflow:
    """Test complete alert lifecycle."""

    @pytest.mark.asyncio
    async def test_create_alert(self, api_client: AsyncClient, sample_alert_data: dict):
        """Test alert creation."""
        response = await api_client.post("/alerts", json=sample_alert_data)
        assert response.status_code == 201
        
        alert = response.json()
        assert "id" in alert
        assert alert["title"] == sample_alert_data["title"]
        assert alert["severity"] == sample_alert_data["severity"]
        assert alert["status"] == "new"
        
        return alert["id"]

    @pytest.mark.asyncio
    async def test_get_alert(self, api_client: AsyncClient, sample_alert_data: dict):
        """Test alert retrieval."""
        # Create alert first
        create_response = await api_client.post("/alerts", json=sample_alert_data)
        alert_id = create_response.json()["id"]
        
        # Get alert
        response = await api_client.get(f"/alerts/{alert_id}")
        assert response.status_code == 200
        
        alert = response.json()
        assert alert["id"] == alert_id
        assert alert["title"] == sample_alert_data["title"]

    @pytest.mark.asyncio
    async def test_acknowledge_alert(self, api_client: AsyncClient, sample_alert_data: dict):
        """Test alert acknowledgment."""
        # Create alert
        create_response = await api_client.post("/alerts", json=sample_alert_data)
        alert_id = create_response.json()["id"]
        
        # Acknowledge
        response = await api_client.post(f"/alerts/{alert_id}/acknowledge")
        assert response.status_code == 200
        
        # Verify status change
        get_response = await api_client.get(f"/alerts/{alert_id}")
        alert = get_response.json()
        assert alert["status"] == "triaged"
        assert alert["acknowledged_at"] is not None

    @pytest.mark.asyncio
    async def test_resolve_alert(self, api_client: AsyncClient, sample_alert_data: dict):
        """Test alert resolution."""
        # Create and acknowledge alert
        create_response = await api_client.post("/alerts", json=sample_alert_data)
        alert_id = create_response.json()["id"]
        await api_client.post(f"/alerts/{alert_id}/acknowledge")
        
        # Resolve
        response = await api_client.post(
            f"/alerts/{alert_id}/resolve",
            json={"resolution": "False positive - authorized activity"}
        )
        assert response.status_code == 200
        
        # Verify status
        get_response = await api_client.get(f"/alerts/{alert_id}")
        alert = get_response.json()
        assert alert["status"] == "resolved"
        assert alert["resolved_at"] is not None

    @pytest.mark.asyncio
    async def test_alert_enrichment(self, api_client: AsyncClient, sample_alert_data: dict):
        """Test that alerts are enriched with threat intel."""
        # Add IOC to the alert
        sample_alert_data["raw_event"]["source_ip"] = "192.168.1.100"
        
        # Create alert
        response = await api_client.post("/alerts", json=sample_alert_data)
        assert response.status_code == 201
        
        alert = response.json()
        
        # Check enrichment was applied
        assert "enrichment_data" in alert or "risk_score" in alert

    @pytest.mark.asyncio
    async def test_list_alerts_with_filters(self, api_client: AsyncClient, sample_alert_data: dict):
        """Test alert listing with various filters."""
        # Create multiple alerts
        for severity in ["critical", "high", "medium"]:
            data = sample_alert_data.copy()
            data["title"] = f"Test {severity} alert"
            data["severity"] = severity
            await api_client.post("/alerts", json=data)
        
        # Test severity filter
        response = await api_client.get("/alerts", params={"severity": "critical"})
        assert response.status_code == 200
        alerts = response.json()["alerts"]
        assert all(a["severity"] == "critical" for a in alerts)
        
        # Test status filter
        response = await api_client.get("/alerts", params={"status": "new"})
        assert response.status_code == 200

    @pytest.mark.asyncio
    async def test_bulk_alert_operations(self, api_client: AsyncClient, sample_alert_data: dict):
        """Test bulk alert operations."""
        # Create multiple alerts
        alert_ids = []
        for i in range(5):
            data = sample_alert_data.copy()
            data["title"] = f"Bulk test alert {i}"
            response = await api_client.post("/alerts", json=data)
            alert_ids.append(response.json()["id"])
        
        # Bulk acknowledge
        response = await api_client.post(
            "/alerts/bulk/acknowledge",
            json={"alert_ids": alert_ids[:3]}
        )
        assert response.status_code == 200
        
        result = response.json()
        assert result["acknowledged"] == 3


# =============================================================================
# Investigation Workflow Tests
# =============================================================================

class TestInvestigationWorkflow:
    """Test complete investigation lifecycle."""

    @pytest.mark.asyncio
    async def test_create_investigation(
        self,
        api_client: AsyncClient,
        sample_investigation_data: dict
    ):
        """Test investigation creation."""
        response = await api_client.post("/investigations", json=sample_investigation_data)
        assert response.status_code == 201
        
        investigation = response.json()
        assert "id" in investigation
        assert investigation["title"] == sample_investigation_data["title"]
        assert investigation["status"] == "open"

    @pytest.mark.asyncio
    async def test_create_investigation_with_alerts(
        self,
        api_client: AsyncClient,
        sample_alert_data: dict,
        sample_investigation_data: dict
    ):
        """Test investigation creation linked to alerts."""
        # Create alerts
        alert_ids = []
        for i in range(3):
            data = sample_alert_data.copy()
            data["title"] = f"Investigation alert {i}"
            response = await api_client.post("/alerts", json=data)
            alert_ids.append(response.json()["id"])
        
        # Create investigation with alerts
        sample_investigation_data["alert_ids"] = alert_ids
        response = await api_client.post("/investigations", json=sample_investigation_data)
        assert response.status_code == 201
        
        investigation = response.json()
        assert len(investigation.get("alert_ids", [])) == 3

    @pytest.mark.asyncio
    async def test_add_finding_to_investigation(
        self,
        api_client: AsyncClient,
        sample_investigation_data: dict
    ):
        """Test adding findings to investigation."""
        # Create investigation
        response = await api_client.post("/investigations", json=sample_investigation_data)
        inv_id = response.json()["id"]
        
        # Add finding
        finding = {
            "type": "malware",
            "title": "Cobalt Strike beacon detected",
            "description": "Found Cobalt Strike configuration in memory",
            "severity": "critical",
            "evidence": {
                "process": "rundll32.exe",
                "hash": "abc123def456"
            }
        }
        
        response = await api_client.post(f"/investigations/{inv_id}/findings", json=finding)
        assert response.status_code == 201

    @pytest.mark.asyncio
    async def test_investigation_timeline(
        self,
        api_client: AsyncClient,
        sample_investigation_data: dict
    ):
        """Test investigation timeline."""
        # Create investigation
        response = await api_client.post("/investigations", json=sample_investigation_data)
        inv_id = response.json()["id"]
        
        # Add timeline events
        events = [
            {"description": "Initial alert received", "event_type": "alert"},
            {"description": "Started investigation", "event_type": "action"},
            {"description": "Isolated affected host", "event_type": "response"}
        ]
        
        for event in events:
            await api_client.post(f"/investigations/{inv_id}/timeline", json=event)
        
        # Get timeline
        response = await api_client.get(f"/investigations/{inv_id}/timeline")
        assert response.status_code == 200
        
        timeline = response.json()["events"]
        assert len(timeline) >= 3

    @pytest.mark.asyncio
    async def test_close_investigation(
        self,
        api_client: AsyncClient,
        sample_investigation_data: dict
    ):
        """Test investigation closure."""
        # Create investigation
        response = await api_client.post("/investigations", json=sample_investigation_data)
        inv_id = response.json()["id"]
        
        # Close investigation
        closure = {
            "verdict": "true_positive",
            "findings": "Confirmed malware infection",
            "recommendations": "Re-image affected systems",
            "lessons_learned": "Improve email filtering"
        }
        
        response = await api_client.post(f"/investigations/{inv_id}/close", json=closure)
        assert response.status_code == 200
        
        # Verify closure
        get_response = await api_client.get(f"/investigations/{inv_id}")
        investigation = get_response.json()
        assert investigation["status"] == "closed"
        assert investigation["verdict"] == "true_positive"


# =============================================================================
# Playbook Workflow Tests
# =============================================================================

class TestPlaybookWorkflow:
    """Test playbook execution workflows."""

    @pytest.mark.asyncio
    async def test_list_playbooks(self, api_client: AsyncClient):
        """Test playbook listing."""
        response = await api_client.get("/playbooks")
        assert response.status_code == 200
        
        data = response.json()
        assert "playbooks" in data

    @pytest.mark.asyncio
    async def test_get_playbook_details(self, api_client: AsyncClient):
        """Test getting playbook details."""
        # List playbooks first
        list_response = await api_client.get("/playbooks")
        playbooks = list_response.json()["playbooks"]
        
        if playbooks:
            playbook_id = playbooks[0]["id"]
            response = await api_client.get(f"/playbooks/{playbook_id}")
            assert response.status_code == 200
            
            playbook = response.json()
            assert "steps" in playbook
            assert "name" in playbook

    @pytest.mark.asyncio
    async def test_execute_playbook(
        self,
        api_client: AsyncClient,
        sample_alert_data: dict
    ):
        """Test playbook execution."""
        # Create alert to trigger playbook
        alert_response = await api_client.post("/alerts", json=sample_alert_data)
        alert_id = alert_response.json()["id"]
        
        # List playbooks
        list_response = await api_client.get("/playbooks")
        playbooks = list_response.json()["playbooks"]
        
        if playbooks:
            playbook_id = playbooks[0]["id"]
            
            # Execute playbook
            response = await api_client.post(
                f"/playbooks/{playbook_id}/execute",
                json={
                    "alert_id": alert_id,
                    "context": {"test": True}
                }
            )
            assert response.status_code in [200, 202]
            
            execution = response.json()
            assert "execution_id" in execution

    @pytest.mark.asyncio
    async def test_playbook_execution_status(
        self,
        api_client: AsyncClient,
        sample_alert_data: dict
    ):
        """Test checking playbook execution status."""
        # Execute playbook first
        alert_response = await api_client.post("/alerts", json=sample_alert_data)
        alert_id = alert_response.json()["id"]
        
        list_response = await api_client.get("/playbooks")
        playbooks = list_response.json()["playbooks"]
        
        if playbooks:
            playbook_id = playbooks[0]["id"]
            
            exec_response = await api_client.post(
                f"/playbooks/{playbook_id}/execute",
                json={"alert_id": alert_id}
            )
            
            if exec_response.status_code in [200, 202]:
                execution_id = exec_response.json()["execution_id"]
                
                # Check status
                status_response = await api_client.get(
                    f"/playbooks/executions/{execution_id}"
                )
                assert status_response.status_code == 200
                
                status = status_response.json()
                assert "status" in status


# =============================================================================
# Threat Intelligence Workflow Tests
# =============================================================================

class TestThreatIntelWorkflow:
    """Test threat intelligence workflows."""

    @pytest.mark.asyncio
    async def test_ioc_lookup(self, api_client: AsyncClient):
        """Test IOC lookup."""
        response = await api_client.get("/threat-intel/lookup/ip/8.8.8.8")
        assert response.status_code == 200
        
        result = response.json()
        assert "found" in result

    @pytest.mark.asyncio
    async def test_bulk_ioc_lookup(self, api_client: AsyncClient):
        """Test bulk IOC lookup."""
        iocs = [
            {"type": "ip", "value": "192.168.1.1"},
            {"type": "domain", "value": "example.com"},
            {"type": "hash_sha256", "value": "a" * 64}
        ]
        
        response = await api_client.post("/threat-intel/lookup/bulk", json={"iocs": iocs})
        assert response.status_code == 200
        
        results = response.json()["results"]
        assert len(results) == 3

    @pytest.mark.asyncio
    async def test_feed_status(self, api_client: AsyncClient):
        """Test threat intel feed status."""
        response = await api_client.get("/threat-intel/feeds/status")
        assert response.status_code == 200
        
        data = response.json()
        assert "feeds" in data

    @pytest.mark.asyncio
    async def test_search_threat_intel(self, api_client: AsyncClient):
        """Test searching threat intelligence."""
        response = await api_client.get(
            "/threat-intel/search",
            params={"query": "malware", "limit": 10}
        )
        assert response.status_code == 200


# =============================================================================
# Detection Rule Workflow Tests
# =============================================================================

class TestDetectionWorkflow:
    """Test detection rule workflows."""

    @pytest.mark.asyncio
    async def test_list_detection_rules(self, api_client: AsyncClient):
        """Test listing detection rules."""
        response = await api_client.get("/detection/rules")
        assert response.status_code == 200
        
        data = response.json()
        assert "rules" in data

    @pytest.mark.asyncio
    async def test_create_detection_rule(self, api_client: AsyncClient):
        """Test creating detection rule."""
        rule = {
            "name": f"E2E Test Rule - {uuid4().hex[:8]}",
            "description": "Test rule created during e2e testing",
            "rule_type": "sigma",
            "severity": "medium",
            "rule_content": """
                title: Test Rule
                status: test
                logsource:
                    category: process_creation
                detection:
                    selection:
                        Image|endswith: '\\\\cmd.exe'
                    condition: selection
            """,
            "enabled": False  # Don't enable test rules
        }
        
        response = await api_client.post("/detection/rules", json=rule)
        assert response.status_code == 201
        
        created_rule = response.json()
        assert created_rule["name"] == rule["name"]

    @pytest.mark.asyncio
    async def test_toggle_rule(self, api_client: AsyncClient):
        """Test enabling/disabling detection rules."""
        # Create disabled rule
        rule = {
            "name": f"Toggle Test Rule - {uuid4().hex[:8]}",
            "description": "Rule for toggle testing",
            "rule_type": "sigma",
            "severity": "low",
            "rule_content": "title: Test",
            "enabled": False
        }
        
        create_response = await api_client.post("/detection/rules", json=rule)
        rule_id = create_response.json()["id"]
        
        # Enable rule
        response = await api_client.post(f"/detection/rules/{rule_id}/enable")
        assert response.status_code == 200
        
        # Verify enabled
        get_response = await api_client.get(f"/detection/rules/{rule_id}")
        assert get_response.json()["enabled"] is True
        
        # Disable rule
        response = await api_client.post(f"/detection/rules/{rule_id}/disable")
        assert response.status_code == 200


# =============================================================================
# Agent Workflow Tests
# =============================================================================

class TestAgentWorkflow:
    """Test agent interaction workflows."""

    @pytest.mark.asyncio
    async def test_agent_status(self, api_client: AsyncClient):
        """Test getting agent status."""
        response = await api_client.get("/agents/status")
        assert response.status_code == 200
        
        data = response.json()
        assert "agents" in data

    @pytest.mark.asyncio
    async def test_agent_task_submission(
        self,
        api_client: AsyncClient,
        sample_alert_data: dict
    ):
        """Test submitting task to agent."""
        # Create alert
        alert_response = await api_client.post("/alerts", json=sample_alert_data)
        alert_id = alert_response.json()["id"]
        
        # Submit task to triage agent
        task = {
            "agent": "triage",
            "task_type": "analyze_alert",
            "payload": {"alert_id": alert_id}
        }
        
        response = await api_client.post("/agents/tasks", json=task)
        assert response.status_code in [200, 202]


# =============================================================================
# Complete Workflow Integration Test
# =============================================================================

class TestEndToEndWorkflow:
    """Test complete end-to-end security workflow."""

    @pytest.mark.asyncio
    async def test_full_incident_workflow(
        self,
        api_client: AsyncClient,
        sample_alert_data: dict
    ):
        """
        Test complete incident workflow:
        1. Alert creation
        2. Triage
        3. Investigation
        4. Response
        5. Resolution
        """
        # Step 1: Create alert (simulating detection)
        sample_alert_data["severity"] = "critical"
        sample_alert_data["title"] = "E2E: Ransomware Activity Detected"
        
        alert_response = await api_client.post("/alerts", json=sample_alert_data)
        assert alert_response.status_code == 201
        alert_id = alert_response.json()["id"]
        
        # Step 2: Acknowledge (triage)
        ack_response = await api_client.post(f"/alerts/{alert_id}/acknowledge")
        assert ack_response.status_code == 200
        
        # Step 3: Create investigation
        investigation_data = {
            "title": "E2E: Ransomware Investigation",
            "description": "Investigating potential ransomware activity",
            "priority": "critical",
            "alert_ids": [alert_id]
        }
        
        inv_response = await api_client.post("/investigations", json=investigation_data)
        assert inv_response.status_code == 201
        inv_id = inv_response.json()["id"]
        
        # Step 4: Add findings
        finding = {
            "type": "malware",
            "title": "Ransomware confirmed",
            "description": "Identified ransomware variant",
            "severity": "critical"
        }
        
        finding_response = await api_client.post(
            f"/investigations/{inv_id}/findings",
            json=finding
        )
        assert finding_response.status_code == 201
        
        # Step 5: Execute response playbook (if available)
        playbooks_response = await api_client.get("/playbooks")
        playbooks = playbooks_response.json()["playbooks"]
        
        if playbooks:
            await api_client.post(
                f"/playbooks/{playbooks[0]['id']}/execute",
                json={"alert_id": alert_id, "investigation_id": inv_id}
            )
        
        # Step 6: Close investigation
        closure = {
            "verdict": "true_positive",
            "findings": "Confirmed ransomware infection - contained and remediated",
            "recommendations": "Improve backup procedures, patch vulnerable systems",
            "lessons_learned": "Need faster detection of encryption behavior"
        }
        
        close_response = await api_client.post(
            f"/investigations/{inv_id}/close",
            json=closure
        )
        assert close_response.status_code == 200
        
        # Step 7: Resolve alert
        resolve_response = await api_client.post(
            f"/alerts/{alert_id}/resolve",
            json={"resolution": "Incident contained and remediated"}
        )
        assert resolve_response.status_code == 200
        
        # Verify final states
        final_alert = (await api_client.get(f"/alerts/{alert_id}")).json()
        final_inv = (await api_client.get(f"/investigations/{inv_id}")).json()
        
        assert final_alert["status"] == "resolved"
        assert final_inv["status"] == "closed"
        assert final_inv["verdict"] == "true_positive"


# =============================================================================
# Performance Tests
# =============================================================================

class TestPerformance:
    """Performance and load tests."""

    @pytest.mark.asyncio
    async def test_concurrent_alert_creation(
        self,
        api_client: AsyncClient,
        sample_alert_data: dict
    ):
        """Test concurrent alert creation."""
        async def create_alert(index: int) -> httpx.Response:
            data = sample_alert_data.copy()
            data["title"] = f"Concurrent alert {index}"
            return await api_client.post("/alerts", json=data)
        
        # Create 20 alerts concurrently
        tasks = [create_alert(i) for i in range(20)]
        responses = await asyncio.gather(*tasks)
        
        success_count = sum(1 for r in responses if r.status_code == 201)
        assert success_count == 20

    @pytest.mark.asyncio
    async def test_api_response_time(self, api_client: AsyncClient):
        """Test API response times are within acceptable limits."""
        import time
        
        endpoints = [
            ("/health", "GET"),
            ("/alerts", "GET"),
            ("/investigations", "GET"),
            ("/playbooks", "GET"),
            ("/detection/rules", "GET")
        ]
        
        for endpoint, method in endpoints:
            start = time.time()
            
            if method == "GET":
                response = await api_client.get(endpoint)
            
            elapsed = time.time() - start
            
            # Response should be under 2 seconds
            assert elapsed < 2.0, f"{endpoint} took {elapsed:.2f}s"
            assert response.status_code == 200
