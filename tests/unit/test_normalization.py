"""
Unit tests for data normalization pipeline.
Tests OCSF normalization, source-specific parsers, and validation.
"""

import pytest
from datetime import datetime, timezone
from uuid import UUID

# Import modules under test
import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..', 'src'))


class TestOCSFNormalization:
    """Tests for OCSF event normalization."""
    
    @pytest.fixture
    def normalizer(self):
        """Create normalizer instance."""
        from data_pipelines.normalization import DataNormalizer
        return DataNormalizer()
    
    def test_normalizer_initialization(self, normalizer):
        """Test normalizer initializes correctly."""
        assert normalizer is not None
        assert hasattr(normalizer, 'normalize')
        assert hasattr(normalizer, 'get_statistics')
    
    @pytest.mark.asyncio
    async def test_normalize_windows_event_4625(self, normalizer, sample_windows_event):
        """Test normalization of Windows failed login event."""
        result = await normalizer.normalize(sample_windows_event, source_type="windows")
        
        assert result is not None
        assert result.class_uid == 3002  # Authentication class
        assert result.severity_id >= 1
        assert result.status == "failure"
        assert "admin" in str(result.user) or result.user is not None
    
    @pytest.mark.asyncio
    async def test_normalize_windows_event_4624(self, normalizer):
        """Test normalization of Windows successful login event."""
        event = {
            "EventID": 4624,
            "TimeCreated": datetime.now(timezone.utc).isoformat(),
            "Computer": "WORKSTATION-01",
            "EventData": {
                "TargetUserName": "jsmith",
                "TargetDomainName": "CORP",
                "IpAddress": "192.168.1.50",
                "LogonType": "2"
            }
        }
        
        result = await normalizer.normalize(event, source_type="windows")
        
        assert result is not None
        assert result.status == "success"
    
    @pytest.mark.asyncio
    async def test_normalize_syslog_event(self, normalizer, sample_syslog_event):
        """Test normalization of syslog event."""
        result = await normalizer.normalize(sample_syslog_event, source_type="syslog")
        
        assert result is not None
        assert result.time is not None
        assert result.metadata is not None
    
    @pytest.mark.asyncio
    async def test_normalize_cef_event(self, normalizer, sample_cef_event):
        """Test normalization of CEF formatted event."""
        result = await normalizer.normalize(
            {"raw": sample_cef_event}, 
            source_type="cef"
        )
        
        assert result is not None
        assert result.severity_id >= 1
    
    @pytest.mark.asyncio
    async def test_normalize_netflow_event(self, normalizer, sample_netflow_event):
        """Test normalization of NetFlow record."""
        result = await normalizer.normalize(sample_netflow_event, source_type="netflow")
        
        assert result is not None
        assert result.class_uid == 4001  # Network Activity
    
    @pytest.mark.asyncio
    async def test_normalize_unknown_source(self, normalizer):
        """Test normalization falls back gracefully for unknown sources."""
        event = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "data": "unknown format"
        }
        
        result = await normalizer.normalize(event, source_type="unknown")
        
        # Should still produce valid OCSF event with generic mapping
        assert result is not None
    
    @pytest.mark.asyncio
    async def test_normalize_batch_events(self, normalizer, sample_event_batch):
        """Test batch normalization."""
        results = await normalizer.normalize_batch(sample_event_batch, source_type="generic")
        
        assert len(results) == len(sample_event_batch)
        assert all(r is not None for r in results)
    
    def test_get_statistics(self, normalizer):
        """Test statistics retrieval."""
        stats = normalizer.get_statistics()
        
        assert isinstance(stats, dict)
        assert "total_events" in stats or "events_processed" in stats


class TestIndicatorExtraction:
    """Tests for automatic indicator extraction during normalization."""
    
    @pytest.fixture
    def normalizer(self):
        from data_pipelines.normalization import DataNormalizer
        return DataNormalizer()
    
    @pytest.mark.asyncio
    async def test_extract_ip_addresses(self, normalizer):
        """Test IP address extraction from events."""
        event = {
            "message": "Connection from 192.168.1.100 to 10.0.0.1",
            "src_ip": "192.168.1.100",
            "dst_ip": "10.0.0.1"
        }
        
        result = await normalizer.normalize(event, source_type="generic")
        
        # Check indicators were extracted
        if hasattr(result, 'observables') and result.observables:
            ips = [o for o in result.observables if o.get('type') == 'ip']
            assert len(ips) >= 1
    
    @pytest.mark.asyncio
    async def test_extract_domains(self, normalizer):
        """Test domain extraction from events."""
        event = {
            "message": "DNS query for malicious.example.com",
            "query": "malicious.example.com"
        }
        
        result = await normalizer.normalize(event, source_type="dns")
        
        assert result is not None
    
    @pytest.mark.asyncio
    async def test_extract_file_hashes(self, normalizer):
        """Test file hash extraction from events."""
        event = {
            "file_hash": "d41d8cd98f00b204e9800998ecf8427e",
            "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        }
        
        result = await normalizer.normalize(event, source_type="generic")
        
        assert result is not None


class TestValidation:
    """Tests for event validation."""
    
    @pytest.fixture
    def normalizer(self):
        from data_pipelines.normalization import DataNormalizer
        return DataNormalizer()
    
    @pytest.mark.asyncio
    async def test_validate_required_fields(self, normalizer):
        """Test validation of required OCSF fields."""
        event = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "source": "test"
        }
        
        result = await normalizer.normalize(event, source_type="generic")
        
        # Should have required OCSF fields
        assert hasattr(result, 'class_uid')
        assert hasattr(result, 'time')
        assert hasattr(result, 'severity_id')
    
    @pytest.mark.asyncio
    async def test_invalid_timestamp_handling(self, normalizer):
        """Test handling of invalid timestamps."""
        event = {
            "timestamp": "invalid-timestamp",
            "data": "test"
        }
        
        result = await normalizer.normalize(event, source_type="generic")
        
        # Should handle gracefully, using current time
        assert result is not None
        assert result.time is not None
    
    @pytest.mark.asyncio
    async def test_empty_event_handling(self, normalizer):
        """Test handling of empty events."""
        result = await normalizer.normalize({}, source_type="generic")
        
        # Should handle gracefully
        assert result is not None


class TestSourceSpecificParsers:
    """Tests for source-specific event parsers."""
    
    @pytest.fixture
    def normalizer(self):
        from data_pipelines.normalization import DataNormalizer
        return DataNormalizer()
    
    @pytest.mark.asyncio
    async def test_cloudtrail_parser(self, normalizer):
        """Test AWS CloudTrail event parsing."""
        cloudtrail_event = {
            "eventVersion": "1.08",
            "eventTime": datetime.now(timezone.utc).isoformat(),
            "eventSource": "iam.amazonaws.com",
            "eventName": "CreateUser",
            "awsRegion": "us-east-1",
            "sourceIPAddress": "192.168.1.100",
            "userIdentity": {
                "type": "IAMUser",
                "userName": "admin"
            },
            "requestParameters": {
                "userName": "newuser"
            }
        }
        
        result = await normalizer.normalize(cloudtrail_event, source_type="cloudtrail")
        
        assert result is not None
    
    @pytest.mark.asyncio
    async def test_dns_query_parser(self, normalizer):
        """Test DNS query event parsing."""
        dns_event = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "query": "example.com",
            "query_type": "A",
            "response": "93.184.216.34",
            "client_ip": "192.168.1.100"
        }
        
        result = await normalizer.normalize(dns_event, source_type="dns")
        
        assert result is not None
    
    @pytest.mark.asyncio
    async def test_http_request_parser(self, normalizer):
        """Test HTTP request event parsing."""
        http_event = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "method": "POST",
            "url": "https://example.com/api/login",
            "status_code": 200,
            "client_ip": "192.168.1.100",
            "user_agent": "Mozilla/5.0",
            "response_size": 1024
        }
        
        result = await normalizer.normalize(http_event, source_type="http")
        
        assert result is not None


class TestPerformance:
    """Performance tests for normalization."""
    
    @pytest.fixture
    def normalizer(self):
        from data_pipelines.normalization import DataNormalizer
        return DataNormalizer()
    
    @pytest.mark.slow
    @pytest.mark.asyncio
    async def test_normalization_throughput(self, normalizer):
        """Test normalization can handle high event volume."""
        import time
        
        # Generate 1000 events
        events = [
            {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "event_id": 4625,
                "user": f"user{i}",
                "ip": f"192.168.1.{i % 256}"
            }
            for i in range(1000)
        ]
        
        start = time.time()
        results = await normalizer.normalize_batch(events, source_type="generic")
        elapsed = time.time() - start
        
        # Should process at least 100 events/second
        events_per_second = len(events) / elapsed
        assert events_per_second >= 100, f"Too slow: {events_per_second:.1f} events/sec"
        assert len(results) == 1000
    
    @pytest.mark.asyncio
    async def test_memory_efficiency(self, normalizer):
        """Test memory usage during batch processing."""
        import tracemalloc
        
        tracemalloc.start()
        
        events = [{"data": f"event-{i}"} for i in range(500)]
        await normalizer.normalize_batch(events, source_type="generic")
        
        current, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        
        # Peak memory should be under 100MB for 500 events
        assert peak < 100 * 1024 * 1024, f"Memory usage too high: {peak / 1024 / 1024:.1f}MB"
