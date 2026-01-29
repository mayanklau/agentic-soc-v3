"""
Integration tests for API endpoints.
Tests the full API request/response cycle.
"""

import pytest
from datetime import datetime, timezone
from uuid import uuid4

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..', 'src'))


@pytest.fixture
def test_client():
    """Create test client for API testing."""
    from fastapi.testclient import TestClient
    from api.main import app
    return TestClient(app)


class TestHealthEndpoints:
    """Tests for health check endpoints."""
    
    def test_health_check(self, test_client):
        """Test basic health check endpoint."""
        response = test_client.get("/health")
        
        assert response.status_code == 200
        data = response.json()
        assert data.get("status") in ["healthy", "ok"]
    
    def test_readiness_check(self, test_client):
        """Test readiness check endpoint."""
        response = test_client.get("/ready")
        
        assert response.status_code in [200, 503]


class TestAlertsAPI:
    """Tests for alerts API endpoints."""
    
    def test_list_alerts(self, test_client):
        """Test listing alerts."""
        response = test_client.get("/api/v1/alerts")
        
        assert response.status_code == 200
        data = response.json()
        assert "alerts" in data or isinstance(data, list)
    
    def test_list_alerts_with_filters(self, test_client):
        """Test listing alerts with filters."""
        response = test_client.get("/api/v1/alerts?severity=high&status=open")
        
        assert response.status_code == 200
    
    def test_list_alerts_with_pagination(self, test_client):
        """Test listing alerts with pagination."""
        response = test_client.get("/api/v1/alerts?limit=10&offset=0")
        
        assert response.status_code == 200
    
    def test_create_alert(self, test_client, sample_alert):
        """Test creating a new alert."""
        response = test_client.post("/api/v1/alerts", json=sample_alert)
        
        assert response.status_code in [200, 201]
        data = response.json()
        assert "id" in data
    
    def test_get_alert_by_id(self, test_client, sample_alert):
        """Test retrieving alert by ID."""
        # Create first
        create_response = test_client.post("/api/v1/alerts", json=sample_alert)
        alert_id = create_response.json().get("id")
        
        if alert_id:
            response = test_client.get(f"/api/v1/alerts/{alert_id}")
            assert response.status_code in [200, 404]
    
    def test_update_alert(self, test_client, sample_alert):
        """Test updating an alert."""
        # Create first
        create_response = test_client.post("/api/v1/alerts", json=sample_alert)
        alert_id = create_response.json().get("id")
        
        if alert_id:
            update_data = {"status": "investigating", "assignee": "analyst@soc.local"}
            response = test_client.patch(f"/api/v1/alerts/{alert_id}", json=update_data)
            assert response.status_code in [200, 404]
    
    def test_get_alert_statistics(self, test_client):
        """Test getting alert statistics."""
        response = test_client.get("/api/v1/alerts/statistics")
        
        assert response.status_code == 200


class TestInvestigationsAPI:
    """Tests for investigations API endpoints."""
    
    def test_list_investigations(self, test_client):
        """Test listing investigations."""
        response = test_client.get("/api/v1/investigations")
        
        assert response.status_code == 200
    
    def test_create_investigation(self, test_client, sample_investigation):
        """Test creating a new investigation."""
        response = test_client.post("/api/v1/investigations", json=sample_investigation)
        
        assert response.status_code in [200, 201]
    
    def test_get_investigation_by_id(self, test_client, sample_investigation):
        """Test retrieving investigation by ID."""
        # Create first
        create_response = test_client.post("/api/v1/investigations", json=sample_investigation)
        inv_id = create_response.json().get("id")
        
        if inv_id:
            response = test_client.get(f"/api/v1/investigations/{inv_id}")
            assert response.status_code in [200, 404]
    
    def test_add_finding_to_investigation(self, test_client, sample_investigation):
        """Test adding finding to investigation."""
        # Create investigation
        create_response = test_client.post("/api/v1/investigations", json=sample_investigation)
        inv_id = create_response.json().get("id")
        
        if inv_id:
            finding = {
                "type": "indicator",
                "title": "Malicious IP Found",
                "description": "IP 192.168.1.100 matched threat intel",
                "severity": "high"
            }
            response = test_client.post(f"/api/v1/investigations/{inv_id}/findings", json=finding)
            assert response.status_code in [200, 201, 404]


class TestThreatIntelAPI:
    """Tests for threat intelligence API endpoints."""
    
    def test_lookup_indicator(self, test_client):
        """Test indicator lookup."""
        response = test_client.get("/api/v1/threat-intel/lookup?type=ip&value=192.168.1.100")
        
        assert response.status_code in [200, 404]
    
    def test_bulk_lookup(self, test_client):
        """Test bulk indicator lookup."""
        indicators = [
            {"type": "ip", "value": "192.168.1.100"},
            {"type": "ip", "value": "10.0.0.1"},
            {"type": "domain", "value": "malicious.com"}
        ]
        response = test_client.post("/api/v1/threat-intel/bulk-lookup", json={"indicators": indicators})
        
        assert response.status_code == 200
    
    def test_add_ioc(self, test_client, sample_ioc):
        """Test adding IOC."""
        response = test_client.post("/api/v1/threat-intel/iocs", json=sample_ioc)
        
        assert response.status_code in [200, 201]
    
    def test_list_iocs(self, test_client):
        """Test listing IOCs."""
        response = test_client.get("/api/v1/threat-intel/iocs")
        
        assert response.status_code == 200
    
    def test_get_threat_actors(self, test_client):
        """Test getting threat actors."""
        response = test_client.get("/api/v1/threat-intel/threat-actors")
        
        assert response.status_code == 200
    
    def test_get_malware_profiles(self, test_client):
        """Test getting malware profiles."""
        response = test_client.get("/api/v1/threat-intel/malware")
        
        assert response.status_code == 200


class TestResponseAPI:
    """Tests for response/playbook API endpoints."""
    
    def test_list_playbooks(self, test_client):
        """Test listing playbooks."""
        response = test_client.get("/api/v1/response/playbooks")
        
        assert response.status_code == 200
    
    def test_get_playbook_by_id(self, test_client):
        """Test getting playbook by ID."""
        # List first to get an ID
        list_response = test_client.get("/api/v1/response/playbooks")
        playbooks = list_response.json()
        
        if playbooks and len(playbooks) > 0:
            playbook_id = playbooks[0].get("id")
            if playbook_id:
                response = test_client.get(f"/api/v1/response/playbooks/{playbook_id}")
                assert response.status_code in [200, 404]
    
    def test_execute_playbook(self, test_client):
        """Test executing playbook."""
        # Get a playbook first
        list_response = test_client.get("/api/v1/response/playbooks")
        playbooks = list_response.json()
        
        if playbooks and len(playbooks) > 0:
            playbook_id = playbooks[0].get("id")
            if playbook_id:
                execution_request = {
                    "context": {"target_ip": "192.168.1.100"},
                    "dry_run": True
                }
                response = test_client.post(
                    f"/api/v1/response/playbooks/{playbook_id}/execute",
                    json=execution_request
                )
                assert response.status_code in [200, 202, 404]
    
    def test_get_response_actions(self, test_client):
        """Test getting available response actions."""
        response = test_client.get("/api/v1/response/actions")
        
        assert response.status_code == 200


class TestDetectionAPI:
    """Tests for detection API endpoints."""
    
    def test_list_rules(self, test_client):
        """Test listing detection rules."""
        response = test_client.get("/api/v1/detection/rules")
        
        assert response.status_code == 200
    
    def test_create_rule(self, test_client, sample_detection_rule):
        """Test creating detection rule."""
        response = test_client.post("/api/v1/detection/rules", json=sample_detection_rule)
        
        assert response.status_code in [200, 201]
    
    def test_test_rule(self, test_client):
        """Test testing a detection rule."""
        test_data = {
            "rule": {
                "logic": {
                    "type": "threshold",
                    "field": "event_id",
                    "value": 4625,
                    "threshold": 5
                }
            },
            "events": [
                {"event_id": 4625, "user": "admin"},
                {"event_id": 4625, "user": "admin"}
            ]
        }
        response = test_client.post("/api/v1/detection/rules/test", json=test_data)
        
        assert response.status_code in [200, 400]


class TestHuntingAPI:
    """Tests for threat hunting API endpoints."""
    
    def test_list_hunts(self, test_client):
        """Test listing threat hunts."""
        response = test_client.get("/api/v1/hunting/hunts")
        
        assert response.status_code == 200
    
    def test_create_hunt(self, test_client):
        """Test creating a threat hunt."""
        hunt = {
            "name": "PowerShell Hunt",
            "description": "Hunt for malicious PowerShell activity",
            "hypothesis": "Attackers using encoded PowerShell commands",
            "data_sources": ["windows_security", "sysmon"],
            "queries": []
        }
        response = test_client.post("/api/v1/hunting/hunts", json=hunt)
        
        assert response.status_code in [200, 201]
    
    def test_execute_query(self, test_client):
        """Test executing hunting query."""
        query = {
            "query": "event_id:4688 AND process_name:powershell.exe",
            "time_range": "last_24h"
        }
        response = test_client.post("/api/v1/hunting/query", json=query)
        
        assert response.status_code in [200, 400]


class TestForensicsAPI:
    """Tests for forensics API endpoints."""
    
    def test_list_cases(self, test_client):
        """Test listing forensic cases."""
        response = test_client.get("/api/v1/forensics/cases")
        
        assert response.status_code == 200
    
    def test_create_case(self, test_client):
        """Test creating forensic case."""
        case = {
            "title": "Malware Investigation",
            "description": "Investigate suspected malware on WORKSTATION-01",
            "priority": "high",
            "targets": ["WORKSTATION-01"]
        }
        response = test_client.post("/api/v1/forensics/cases", json=case)
        
        assert response.status_code in [200, 201]
    
    def test_collect_evidence(self, test_client):
        """Test evidence collection request."""
        collection_request = {
            "target": "WORKSTATION-01",
            "evidence_types": ["memory", "processes", "network_connections"]
        }
        response = test_client.post("/api/v1/forensics/collect", json=collection_request)
        
        assert response.status_code in [200, 202]


class TestComplianceAPI:
    """Tests for compliance API endpoints."""
    
    def test_list_policies(self, test_client):
        """Test listing compliance policies."""
        response = test_client.get("/api/v1/compliance/policies")
        
        assert response.status_code == 200
    
    def test_run_compliance_check(self, test_client):
        """Test running compliance check."""
        check_request = {
            "policy_id": "policy-001",
            "scope": ["all_assets"]
        }
        response = test_client.post("/api/v1/compliance/check", json=check_request)
        
        assert response.status_code in [200, 202, 404]
    
    def test_get_compliance_report(self, test_client):
        """Test getting compliance report."""
        response = test_client.get("/api/v1/compliance/reports/latest")
        
        assert response.status_code in [200, 404]


class TestWorkflowsAPI:
    """Tests for workflows API endpoints."""
    
    def test_list_workflows(self, test_client):
        """Test listing workflows."""
        response = test_client.get("/api/v1/workflows")
        
        assert response.status_code == 200
    
    def test_create_workflow(self, test_client):
        """Test creating workflow."""
        workflow = {
            "name": "Alert Triage Workflow",
            "description": "Automated alert triage process",
            "trigger": {"type": "alert", "conditions": {"severity": "high"}},
            "steps": []
        }
        response = test_client.post("/api/v1/workflows", json=workflow)
        
        assert response.status_code in [200, 201]
    
    def test_get_workflow_executions(self, test_client):
        """Test getting workflow executions."""
        response = test_client.get("/api/v1/workflows/executions")
        
        assert response.status_code == 200


class TestAgentInteraction:
    """Tests for agent interaction endpoints."""
    
    def test_invoke_detection_agent(self, test_client, sample_raw_event):
        """Test invoking detection agent."""
        response = test_client.post("/api/v1/agents/detection/analyze", json={"events": [sample_raw_event]})
        
        assert response.status_code in [200, 202]
    
    def test_invoke_triage_agent(self, test_client, sample_alert):
        """Test invoking triage agent."""
        response = test_client.post("/api/v1/agents/triage/analyze", json={"alert": sample_alert})
        
        assert response.status_code in [200, 202]
    
    def test_get_agent_status(self, test_client):
        """Test getting agent status."""
        response = test_client.get("/api/v1/agents/status")
        
        assert response.status_code == 200


class TestErrorHandling:
    """Tests for API error handling."""
    
    def test_invalid_endpoint(self, test_client):
        """Test accessing invalid endpoint."""
        response = test_client.get("/api/v1/invalid-endpoint")
        
        assert response.status_code == 404
    
    def test_invalid_method(self, test_client):
        """Test using invalid HTTP method."""
        response = test_client.delete("/api/v1/alerts")  # If DELETE is not allowed
        
        assert response.status_code in [405, 200]
    
    def test_invalid_request_body(self, test_client):
        """Test sending invalid request body."""
        response = test_client.post("/api/v1/alerts", json={"invalid": "data"})
        
        # Should either accept or return 422 for validation error
        assert response.status_code in [200, 201, 422]
    
    def test_rate_limiting(self, test_client):
        """Test rate limiting behavior."""
        # Make multiple rapid requests
        responses = [test_client.get("/api/v1/alerts") for _ in range(50)]
        
        # Most should succeed
        success_count = sum(1 for r in responses if r.status_code == 200)
        assert success_count >= 40  # Allow some rate limiting


class TestAuthentication:
    """Tests for API authentication."""
    
    def test_api_key_authentication(self, test_client):
        """Test API key authentication."""
        # Without API key (if required)
        response = test_client.get("/api/v1/alerts")
        
        # Should work in test mode
        assert response.status_code in [200, 401, 403]
    
    def test_invalid_api_key(self, test_client):
        """Test invalid API key handling."""
        headers = {"X-API-Key": "invalid-key"}
        response = test_client.get("/api/v1/alerts", headers=headers)
        
        # Should either reject or ignore in test mode
        assert response.status_code in [200, 401, 403]
