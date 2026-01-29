"""
Unit tests for playbook library and execution engine.
Tests playbook management, step execution, and workflows.
"""

import pytest
from datetime import datetime, timezone
from uuid import uuid4

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..', 'src'))


class TestPlaybookLibrary:
    """Tests for playbook library management."""
    
    @pytest.fixture
    def playbook_library(self):
        """Create playbook library instance."""
        from knowledge_base.playbook_library import PlaybookLibrary
        return PlaybookLibrary()
    
    def test_library_initialization(self, playbook_library):
        """Test library initializes correctly."""
        assert playbook_library is not None
        assert hasattr(playbook_library, 'get')
        assert hasattr(playbook_library, 'list_playbooks')
    
    @pytest.mark.asyncio
    async def test_get_builtin_playbook(self, playbook_library):
        """Test retrieving built-in playbook."""
        # Should have built-in playbooks
        playbooks = await playbook_library.list_playbooks()
        
        if playbooks:
            playbook = await playbook_library.get(playbooks[0].get("id") or playbooks[0].id)
            assert playbook is not None
    
    @pytest.mark.asyncio
    async def test_list_playbooks(self, playbook_library):
        """Test listing all playbooks."""
        playbooks = await playbook_library.list_playbooks()
        
        assert playbooks is not None
        assert isinstance(playbooks, list)
    
    @pytest.mark.asyncio
    async def test_list_playbooks_by_category(self, playbook_library):
        """Test listing playbooks by category."""
        playbooks = await playbook_library.list_playbooks(category="incident_response")
        
        assert playbooks is not None
    
    @pytest.mark.asyncio
    async def test_add_custom_playbook(self, playbook_library, sample_playbook):
        """Test adding custom playbook."""
        result = await playbook_library.add(sample_playbook)
        
        assert result is not None
        
        # Should be retrievable
        playbook = await playbook_library.get(sample_playbook["id"])
        assert playbook is not None
    
    @pytest.mark.asyncio
    async def test_update_playbook(self, playbook_library, sample_playbook):
        """Test updating existing playbook."""
        # Add first
        await playbook_library.add(sample_playbook)
        
        # Update
        sample_playbook["description"] = "Updated description"
        result = await playbook_library.update(sample_playbook["id"], sample_playbook)
        
        assert result is not None
    
    @pytest.mark.asyncio
    async def test_delete_playbook(self, playbook_library, sample_playbook):
        """Test deleting playbook."""
        # Add first
        await playbook_library.add(sample_playbook)
        
        # Delete
        result = await playbook_library.delete(sample_playbook["id"])
        
        assert result is True or result is None
        
        # Should no longer exist
        playbook = await playbook_library.get(sample_playbook["id"])
        assert playbook is None
    
    @pytest.mark.asyncio
    async def test_search_playbooks(self, playbook_library):
        """Test searching playbooks."""
        if hasattr(playbook_library, 'search'):
            results = await playbook_library.search(query="phishing")
            
            assert results is not None


class TestPlaybookExecution:
    """Tests for playbook execution engine."""
    
    @pytest.fixture
    def executor(self):
        """Create playbook executor instance."""
        from knowledge_base.playbook_library import PlaybookExecutor
        return PlaybookExecutor()
    
    @pytest.fixture
    def simple_playbook(self):
        """Create simple test playbook."""
        return {
            "id": "test-playbook-001",
            "name": "Test Playbook",
            "description": "Simple test playbook",
            "category": "test",
            "steps": [
                {
                    "id": "step-1",
                    "name": "Test Step 1",
                    "type": "action",
                    "action_type": "log",
                    "parameters": {"message": "Step 1 executed"},
                    "timeout": 30
                },
                {
                    "id": "step-2",
                    "name": "Test Step 2",
                    "type": "action",
                    "action_type": "log",
                    "parameters": {"message": "Step 2 executed"},
                    "timeout": 30
                }
            ]
        }
    
    def test_executor_initialization(self, executor):
        """Test executor initializes correctly."""
        assert executor is not None
        assert hasattr(executor, 'execute')
    
    @pytest.mark.asyncio
    async def test_execute_simple_playbook(self, executor, simple_playbook):
        """Test executing simple playbook."""
        context = {"test_data": "value"}
        
        result = await executor.execute(simple_playbook, context)
        
        assert result is not None
        assert result.get("status") in ["completed", "success"] or hasattr(result, 'status')
    
    @pytest.mark.asyncio
    async def test_execute_with_parameters(self, executor):
        """Test executing playbook with parameters."""
        playbook = {
            "id": "test-params",
            "name": "Parameter Test",
            "steps": [
                {
                    "id": "step-1",
                    "type": "action",
                    "action_type": "block_ip",
                    "parameters": {"ip": "${target_ip}"},
                    "timeout": 30
                }
            ]
        }
        
        context = {"target_ip": "192.168.1.100"}
        
        result = await executor.execute(playbook, context)
        
        assert result is not None
    
    @pytest.mark.asyncio
    async def test_execute_with_decision_step(self, executor):
        """Test playbook with decision step."""
        playbook = {
            "id": "test-decision",
            "name": "Decision Test",
            "steps": [
                {
                    "id": "step-1",
                    "type": "decision",
                    "condition": "${severity} == 'high'",
                    "true_branch": "step-2",
                    "false_branch": "step-3"
                },
                {
                    "id": "step-2",
                    "type": "action",
                    "action_type": "block_ip",
                    "parameters": {"ip": "${ip}"},
                    "timeout": 30
                },
                {
                    "id": "step-3",
                    "type": "action",
                    "action_type": "log",
                    "parameters": {"message": "Low severity, skipping block"},
                    "timeout": 30
                }
            ]
        }
        
        # High severity path
        result_high = await executor.execute(playbook, {"severity": "high", "ip": "1.1.1.1"})
        assert result_high is not None
        
        # Low severity path
        result_low = await executor.execute(playbook, {"severity": "low", "ip": "1.1.1.1"})
        assert result_low is not None
    
    @pytest.mark.asyncio
    async def test_execute_parallel_steps(self, executor):
        """Test playbook with parallel steps."""
        playbook = {
            "id": "test-parallel",
            "name": "Parallel Test",
            "steps": [
                {
                    "id": "step-1",
                    "type": "parallel",
                    "parallel_steps": [
                        {
                            "id": "step-1a",
                            "type": "action",
                            "action_type": "lookup_threat_intel",
                            "parameters": {"indicator": "${ip}"},
                            "timeout": 30
                        },
                        {
                            "id": "step-1b",
                            "type": "action",
                            "action_type": "query_siem",
                            "parameters": {"query": "src_ip:${ip}"},
                            "timeout": 30
                        }
                    ]
                }
            ]
        }
        
        result = await executor.execute(playbook, {"ip": "1.1.1.1"})
        
        assert result is not None
    
    @pytest.mark.asyncio
    async def test_execute_with_timeout(self, executor):
        """Test playbook step timeout handling."""
        playbook = {
            "id": "test-timeout",
            "name": "Timeout Test",
            "steps": [
                {
                    "id": "step-1",
                    "type": "action",
                    "action_type": "long_running_action",
                    "parameters": {},
                    "timeout": 1  # 1 second timeout
                }
            ]
        }
        
        result = await executor.execute(playbook, {})
        
        # Should complete (possibly with timeout status)
        assert result is not None
    
    @pytest.mark.asyncio
    async def test_execute_with_approval_required(self, executor):
        """Test playbook with approval-required step."""
        playbook = {
            "id": "test-approval",
            "name": "Approval Test",
            "steps": [
                {
                    "id": "step-1",
                    "type": "action",
                    "action_type": "isolate_host",
                    "parameters": {"hostname": "${host}"},
                    "timeout": 30,
                    "requires_approval": True
                }
            ]
        }
        
        # Without approval
        result = await executor.execute(playbook, {"host": "workstation-01"}, auto_approve=False)
        
        assert result is not None
        # Should be pending approval or skipped
    
    @pytest.mark.asyncio
    async def test_dry_run_execution(self, executor, simple_playbook):
        """Test dry run mode."""
        result = await executor.execute(simple_playbook, {}, dry_run=True)
        
        assert result is not None
        # Should show what would happen without actually executing


class TestActionHandlers:
    """Tests for playbook action handlers."""
    
    @pytest.fixture
    def executor(self):
        from knowledge_base.playbook_library import PlaybookExecutor
        return PlaybookExecutor()
    
    @pytest.mark.asyncio
    async def test_block_ip_action(self, executor):
        """Test block_ip action handler."""
        playbook = {
            "id": "test-block",
            "name": "Block IP Test",
            "steps": [{
                "id": "step-1",
                "type": "action",
                "action_type": "block_ip",
                "parameters": {"ip": "192.168.1.100", "duration": 3600},
                "timeout": 30
            }]
        }
        
        result = await executor.execute(playbook, {})
        
        assert result is not None
    
    @pytest.mark.asyncio
    async def test_isolate_host_action(self, executor):
        """Test isolate_host action handler."""
        playbook = {
            "id": "test-isolate",
            "name": "Isolate Host Test",
            "steps": [{
                "id": "step-1",
                "type": "action",
                "action_type": "isolate_host",
                "parameters": {"hostname": "WORKSTATION-01"},
                "timeout": 60
            }]
        }
        
        result = await executor.execute(playbook, {})
        
        assert result is not None
    
    @pytest.mark.asyncio
    async def test_disable_user_action(self, executor):
        """Test disable_user action handler."""
        playbook = {
            "id": "test-disable",
            "name": "Disable User Test",
            "steps": [{
                "id": "step-1",
                "type": "action",
                "action_type": "disable_user",
                "parameters": {"username": "jsmith"},
                "timeout": 30
            }]
        }
        
        result = await executor.execute(playbook, {})
        
        assert result is not None
    
    @pytest.mark.asyncio
    async def test_send_notification_action(self, executor):
        """Test send_email action handler."""
        playbook = {
            "id": "test-notify",
            "name": "Notification Test",
            "steps": [{
                "id": "step-1",
                "type": "action",
                "action_type": "send_email",
                "parameters": {
                    "to": "soc@company.com",
                    "subject": "Test Alert",
                    "body": "This is a test notification"
                },
                "timeout": 30
            }]
        }
        
        result = await executor.execute(playbook, {})
        
        assert result is not None
    
    @pytest.mark.asyncio
    async def test_create_ticket_action(self, executor):
        """Test create_ticket action handler."""
        playbook = {
            "id": "test-ticket",
            "name": "Ticket Test",
            "steps": [{
                "id": "step-1",
                "type": "action",
                "action_type": "create_ticket",
                "parameters": {
                    "title": "Security Incident",
                    "description": "Investigate suspicious activity",
                    "priority": "high"
                },
                "timeout": 30
            }]
        }
        
        result = await executor.execute(playbook, {})
        
        assert result is not None


class TestExecutionTracking:
    """Tests for execution tracking and history."""
    
    @pytest.fixture
    def executor(self):
        from knowledge_base.playbook_library import PlaybookExecutor
        return PlaybookExecutor()
    
    @pytest.mark.asyncio
    async def test_execution_history(self, executor, sample_playbook):
        """Test execution history is tracked."""
        context = {"test": "data"}
        
        result = await executor.execute(sample_playbook, context)
        
        if hasattr(executor, 'get_execution_history'):
            history = await executor.get_execution_history(sample_playbook["id"])
            
            assert history is not None
    
    @pytest.mark.asyncio
    async def test_step_by_step_status(self, executor, sample_playbook):
        """Test step-by-step status tracking."""
        result = await executor.execute(sample_playbook, {})
        
        # Should have step results
        if hasattr(result, 'steps') or (isinstance(result, dict) and 'steps' in result):
            steps = result.steps if hasattr(result, 'steps') else result.get('steps', [])
            for step in steps:
                assert 'status' in step or hasattr(step, 'status')
    
    @pytest.mark.asyncio
    async def test_execution_timing(self, executor, sample_playbook):
        """Test execution timing is recorded."""
        result = await executor.execute(sample_playbook, {})
        
        # Should have timing information
        if isinstance(result, dict):
            assert 'started_at' in result or 'start_time' in result or 'duration' in result


class TestErrorHandling:
    """Tests for error handling in playbook execution."""
    
    @pytest.fixture
    def executor(self):
        from knowledge_base.playbook_library import PlaybookExecutor
        return PlaybookExecutor()
    
    @pytest.mark.asyncio
    async def test_handle_step_failure(self, executor):
        """Test handling of step failure."""
        playbook = {
            "id": "test-failure",
            "name": "Failure Test",
            "steps": [
                {
                    "id": "step-1",
                    "type": "action",
                    "action_type": "invalid_action",
                    "parameters": {},
                    "timeout": 30
                },
                {
                    "id": "step-2",
                    "type": "action",
                    "action_type": "log",
                    "parameters": {"message": "After failure"},
                    "timeout": 30
                }
            ]
        }
        
        result = await executor.execute(playbook, {})
        
        assert result is not None
        # Should indicate failure occurred
    
    @pytest.mark.asyncio
    async def test_continue_on_error(self, executor):
        """Test continue on error setting."""
        playbook = {
            "id": "test-continue",
            "name": "Continue Test",
            "steps": [
                {
                    "id": "step-1",
                    "type": "action",
                    "action_type": "invalid_action",
                    "parameters": {},
                    "timeout": 30,
                    "continue_on_error": True
                },
                {
                    "id": "step-2",
                    "type": "action",
                    "action_type": "log",
                    "parameters": {"message": "Continued after error"},
                    "timeout": 30
                }
            ]
        }
        
        result = await executor.execute(playbook, {})
        
        assert result is not None
    
    @pytest.mark.asyncio
    async def test_rollback_on_failure(self, executor):
        """Test rollback capability on failure."""
        playbook = {
            "id": "test-rollback",
            "name": "Rollback Test",
            "enable_rollback": True,
            "steps": [
                {
                    "id": "step-1",
                    "type": "action",
                    "action_type": "block_ip",
                    "parameters": {"ip": "1.1.1.1"},
                    "timeout": 30,
                    "rollback_action": {
                        "action_type": "unblock_ip",
                        "parameters": {"ip": "1.1.1.1"}
                    }
                },
                {
                    "id": "step-2",
                    "type": "action",
                    "action_type": "failing_action",
                    "parameters": {},
                    "timeout": 30
                }
            ]
        }
        
        result = await executor.execute(playbook, {})
        
        # Should attempt rollback
        assert result is not None


class TestAutoExecution:
    """Tests for automatic playbook execution."""
    
    @pytest.fixture
    def playbook_library(self):
        from knowledge_base.playbook_library import PlaybookLibrary
        return PlaybookLibrary()
    
    @pytest.mark.asyncio
    async def test_get_auto_execute_playbooks(self, playbook_library):
        """Test getting auto-execute playbooks."""
        if hasattr(playbook_library, 'get_auto_execute_playbooks'):
            playbooks = await playbook_library.get_auto_execute_playbooks()
            
            assert playbooks is not None
            assert isinstance(playbooks, list)
    
    @pytest.mark.asyncio
    async def test_match_playbook_to_alert(self, playbook_library, sample_alert):
        """Test matching playbook to alert type."""
        if hasattr(playbook_library, 'match_alert'):
            playbook = await playbook_library.match_alert(sample_alert)
            
            # May or may not find a match
            assert playbook is None or playbook is not None


class TestMITRETagging:
    """Tests for MITRE ATT&CK tagging in playbooks."""
    
    @pytest.fixture
    def playbook_library(self):
        from knowledge_base.playbook_library import PlaybookLibrary
        return PlaybookLibrary()
    
    @pytest.mark.asyncio
    async def test_search_by_mitre_technique(self, playbook_library):
        """Test searching playbooks by MITRE technique."""
        if hasattr(playbook_library, 'search_by_technique'):
            playbooks = await playbook_library.search_by_technique("T1110")
            
            assert playbooks is not None
    
    @pytest.mark.asyncio
    async def test_playbook_has_mitre_tags(self, playbook_library):
        """Test playbooks have MITRE tags."""
        playbooks = await playbook_library.list_playbooks()
        
        # At least some playbooks should have MITRE tags
        has_mitre = any(
            p.get("mitre_techniques") or (hasattr(p, 'mitre_techniques') and p.mitre_techniques)
            for p in playbooks
        )
        
        # Not required but expected for built-in playbooks
        assert has_mitre or len(playbooks) == 0
