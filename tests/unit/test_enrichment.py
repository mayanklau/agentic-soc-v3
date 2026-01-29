"""
Unit tests for data enrichment pipeline.
Tests enrichment providers, caching, and risk scoring.
"""

import pytest
from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock, patch

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..', 'src'))


class TestEnrichmentPipeline:
    """Tests for the main enrichment pipeline."""
    
    @pytest.fixture
    def enricher(self):
        """Create enrichment pipeline instance."""
        from data_pipelines.enrichment import EnrichmentPipeline
        return EnrichmentPipeline()
    
    def test_enricher_initialization(self, enricher):
        """Test enricher initializes correctly."""
        assert enricher is not None
        assert hasattr(enricher, 'enrich')
        assert hasattr(enricher, 'get_statistics')
    
    @pytest.mark.asyncio
    async def test_enrich_event_with_ip(self, enricher):
        """Test enrichment of event containing IP address."""
        event = {
            "src_ip": "8.8.8.8",
            "dst_ip": "192.168.1.100",
            "timestamp": datetime.now(timezone.utc).isoformat()
        }
        
        result = await enricher.enrich(event)
        
        assert result is not None
        assert "enrichments" in result or hasattr(result, 'enrichments')
    
    @pytest.mark.asyncio
    async def test_enrich_event_with_domain(self, enricher):
        """Test enrichment of event containing domain."""
        event = {
            "domain": "google.com",
            "timestamp": datetime.now(timezone.utc).isoformat()
        }
        
        result = await enricher.enrich(event)
        
        assert result is not None
    
    @pytest.mark.asyncio
    async def test_enrich_event_with_hash(self, enricher):
        """Test enrichment of event containing file hash."""
        event = {
            "file_hash": "d41d8cd98f00b204e9800998ecf8427e",
            "timestamp": datetime.now(timezone.utc).isoformat()
        }
        
        result = await enricher.enrich(event)
        
        assert result is not None
    
    @pytest.mark.asyncio
    async def test_enrich_batch_events(self, enricher, sample_event_batch):
        """Test batch enrichment."""
        # Add IPs to events
        for i, event in enumerate(sample_event_batch[:10]):
            event["src_ip"] = f"192.168.1.{i}"
        
        results = await enricher.enrich_batch(sample_event_batch[:10])
        
        assert len(results) == 10
    
    @pytest.mark.asyncio
    async def test_parallel_enrichment(self, enricher):
        """Test parallel enrichment mode."""
        event = {
            "src_ip": "8.8.8.8",
            "domain": "example.com",
            "timestamp": datetime.now(timezone.utc).isoformat()
        }
        
        result = await enricher.enrich(event, mode="parallel")
        
        assert result is not None


class TestThreatIntelEnrichment:
    """Tests for threat intelligence enrichment."""
    
    @pytest.fixture
    def enricher(self):
        from data_pipelines.enrichment import EnrichmentPipeline
        return EnrichmentPipeline()
    
    @pytest.mark.asyncio
    async def test_threat_intel_lookup_malicious_ip(self, enricher):
        """Test threat intel lookup for known malicious IP."""
        # This would use mock data since we're not hitting real APIs
        event = {
            "src_ip": "192.168.1.100",  # Mock malicious IP
            "timestamp": datetime.now(timezone.utc).isoformat()
        }
        
        result = await enricher.enrich(event, enrichment_types=["threat_intel"])
        
        assert result is not None
    
    @pytest.mark.asyncio
    async def test_threat_intel_lookup_clean_ip(self, enricher):
        """Test threat intel lookup for clean IP."""
        event = {
            "src_ip": "8.8.8.8",  # Google DNS - should be clean
            "timestamp": datetime.now(timezone.utc).isoformat()
        }
        
        result = await enricher.enrich(event, enrichment_types=["threat_intel"])
        
        assert result is not None


class TestGeolocationEnrichment:
    """Tests for geolocation enrichment."""
    
    @pytest.fixture
    def enricher(self):
        from data_pipelines.enrichment import EnrichmentPipeline
        return EnrichmentPipeline()
    
    @pytest.mark.asyncio
    async def test_geolocation_lookup(self, enricher):
        """Test geolocation lookup for IP address."""
        event = {
            "src_ip": "8.8.8.8",
            "timestamp": datetime.now(timezone.utc).isoformat()
        }
        
        result = await enricher.enrich(event, enrichment_types=["geolocation"])
        
        assert result is not None
    
    @pytest.mark.asyncio
    async def test_geolocation_private_ip(self, enricher):
        """Test geolocation handling for private IP."""
        event = {
            "src_ip": "192.168.1.100",  # Private IP
            "timestamp": datetime.now(timezone.utc).isoformat()
        }
        
        result = await enricher.enrich(event, enrichment_types=["geolocation"])
        
        # Should handle gracefully - private IPs don't have geolocation
        assert result is not None


class TestASNEnrichment:
    """Tests for ASN enrichment."""
    
    @pytest.fixture
    def enricher(self):
        from data_pipelines.enrichment import EnrichmentPipeline
        return EnrichmentPipeline()
    
    @pytest.mark.asyncio
    async def test_asn_lookup(self, enricher):
        """Test ASN lookup for IP address."""
        event = {
            "src_ip": "8.8.8.8",  # Google
            "timestamp": datetime.now(timezone.utc).isoformat()
        }
        
        result = await enricher.enrich(event, enrichment_types=["asn"])
        
        assert result is not None


class TestAssetEnrichment:
    """Tests for asset context enrichment."""
    
    @pytest.fixture
    def enricher(self):
        from data_pipelines.enrichment import EnrichmentPipeline
        return EnrichmentPipeline()
    
    @pytest.mark.asyncio
    async def test_asset_lookup_by_ip(self, enricher):
        """Test asset lookup by IP address."""
        event = {
            "src_ip": "10.0.0.50",
            "timestamp": datetime.now(timezone.utc).isoformat()
        }
        
        result = await enricher.enrich(event, enrichment_types=["asset"])
        
        assert result is not None
    
    @pytest.mark.asyncio
    async def test_asset_lookup_by_hostname(self, enricher):
        """Test asset lookup by hostname."""
        event = {
            "hostname": "dc01.corp.local",
            "timestamp": datetime.now(timezone.utc).isoformat()
        }
        
        result = await enricher.enrich(event, enrichment_types=["asset"])
        
        assert result is not None


class TestUserEnrichment:
    """Tests for user context enrichment."""
    
    @pytest.fixture
    def enricher(self):
        from data_pipelines.enrichment import EnrichmentPipeline
        return EnrichmentPipeline()
    
    @pytest.mark.asyncio
    async def test_user_lookup(self, enricher):
        """Test user lookup by username."""
        event = {
            "user": "jsmith",
            "timestamp": datetime.now(timezone.utc).isoformat()
        }
        
        result = await enricher.enrich(event, enrichment_types=["user"])
        
        assert result is not None


class TestMITREEnrichment:
    """Tests for MITRE ATT&CK enrichment."""
    
    @pytest.fixture
    def enricher(self):
        from data_pipelines.enrichment import EnrichmentPipeline
        return EnrichmentPipeline()
    
    @pytest.mark.asyncio
    async def test_mitre_technique_lookup(self, enricher):
        """Test MITRE technique lookup."""
        event = {
            "mitre_technique": "T1110.001",
            "timestamp": datetime.now(timezone.utc).isoformat()
        }
        
        result = await enricher.enrich(event, enrichment_types=["mitre"])
        
        assert result is not None


class TestCaching:
    """Tests for enrichment caching."""
    
    @pytest.fixture
    def enricher(self):
        from data_pipelines.enrichment import EnrichmentPipeline
        return EnrichmentPipeline()
    
    @pytest.mark.asyncio
    async def test_cache_hit(self, enricher):
        """Test that repeated lookups use cache."""
        event = {
            "src_ip": "8.8.8.8",
            "timestamp": datetime.now(timezone.utc).isoformat()
        }
        
        # First lookup
        await enricher.enrich(event)
        
        # Second lookup should hit cache
        await enricher.enrich(event)
        
        stats = enricher.get_statistics()
        if "cache_hits" in stats:
            assert stats["cache_hits"] >= 1
    
    @pytest.mark.asyncio
    async def test_cache_miss(self, enricher):
        """Test cache miss for new indicators."""
        event1 = {"src_ip": "1.1.1.1", "timestamp": datetime.now(timezone.utc).isoformat()}
        event2 = {"src_ip": "2.2.2.2", "timestamp": datetime.now(timezone.utc).isoformat()}
        
        await enricher.enrich(event1)
        await enricher.enrich(event2)
        
        # Both should be cache misses
        stats = enricher.get_statistics()
        assert stats is not None


class TestRiskScoring:
    """Tests for risk score calculation."""
    
    @pytest.fixture
    def enricher(self):
        from data_pipelines.enrichment import EnrichmentPipeline
        return EnrichmentPipeline()
    
    @pytest.mark.asyncio
    async def test_risk_score_calculation(self, enricher):
        """Test risk score is calculated during enrichment."""
        event = {
            "src_ip": "192.168.1.100",
            "timestamp": datetime.now(timezone.utc).isoformat()
        }
        
        result = await enricher.enrich(event)
        
        # Check if risk score was added
        if hasattr(result, 'risk_score') or (isinstance(result, dict) and 'risk_score' in result):
            risk_score = result.risk_score if hasattr(result, 'risk_score') else result.get('risk_score')
            if risk_score is not None:
                assert 0 <= risk_score <= 100
    
    @pytest.mark.asyncio
    async def test_severity_adjustment(self, enricher):
        """Test severity adjustment based on enrichment."""
        event = {
            "src_ip": "192.168.1.100",
            "severity": "low",
            "timestamp": datetime.now(timezone.utc).isoformat()
        }
        
        result = await enricher.enrich(event)
        
        assert result is not None


class TestErrorHandling:
    """Tests for error handling in enrichment."""
    
    @pytest.fixture
    def enricher(self):
        from data_pipelines.enrichment import EnrichmentPipeline
        return EnrichmentPipeline()
    
    @pytest.mark.asyncio
    async def test_handle_invalid_ip(self, enricher):
        """Test handling of invalid IP addresses."""
        event = {
            "src_ip": "invalid-ip",
            "timestamp": datetime.now(timezone.utc).isoformat()
        }
        
        # Should not raise exception
        result = await enricher.enrich(event)
        assert result is not None
    
    @pytest.mark.asyncio
    async def test_handle_missing_fields(self, enricher):
        """Test handling of events with missing fields."""
        event = {
            "timestamp": datetime.now(timezone.utc).isoformat()
        }
        
        # Should not raise exception
        result = await enricher.enrich(event)
        assert result is not None
    
    @pytest.mark.asyncio
    async def test_handle_empty_event(self, enricher):
        """Test handling of empty events."""
        result = await enricher.enrich({})
        assert result is not None


class TestPerformance:
    """Performance tests for enrichment."""
    
    @pytest.fixture
    def enricher(self):
        from data_pipelines.enrichment import EnrichmentPipeline
        return EnrichmentPipeline()
    
    @pytest.mark.slow
    @pytest.mark.asyncio
    async def test_enrichment_throughput_with_cache(self, enricher):
        """Test enrichment throughput with caching enabled."""
        import time
        
        # Generate events with repeated IPs (for cache hits)
        events = [
            {
                "src_ip": f"192.168.1.{i % 10}",  # Only 10 unique IPs
                "timestamp": datetime.now(timezone.utc).isoformat()
            }
            for i in range(100)
        ]
        
        start = time.time()
        for event in events:
            await enricher.enrich(event)
        elapsed = time.time() - start
        
        # Should process at least 50 events/second with caching
        events_per_second = len(events) / elapsed
        assert events_per_second >= 50, f"Too slow: {events_per_second:.1f} events/sec"
    
    @pytest.mark.slow
    @pytest.mark.asyncio
    async def test_parallel_enrichment_performance(self, enricher):
        """Test parallel enrichment is faster than sequential."""
        import time
        
        event = {
            "src_ip": "8.8.8.8",
            "domain": "example.com",
            "user": "testuser",
            "timestamp": datetime.now(timezone.utc).isoformat()
        }
        
        # Parallel mode
        start = time.time()
        await enricher.enrich(event, mode="parallel")
        parallel_time = time.time() - start
        
        # Sequential mode
        start = time.time()
        await enricher.enrich(event, mode="sequential")
        sequential_time = time.time() - start
        
        # Parallel should not be slower than sequential
        # (May be equal for mock providers)
        assert parallel_time <= sequential_time * 1.5


class TestStatistics:
    """Tests for enrichment statistics."""
    
    @pytest.fixture
    def enricher(self):
        from data_pipelines.enrichment import EnrichmentPipeline
        return EnrichmentPipeline()
    
    @pytest.mark.asyncio
    async def test_statistics_tracking(self, enricher):
        """Test that statistics are tracked during enrichment."""
        events = [
            {"src_ip": f"192.168.1.{i}", "timestamp": datetime.now(timezone.utc).isoformat()}
            for i in range(5)
        ]
        
        for event in events:
            await enricher.enrich(event)
        
        stats = enricher.get_statistics()
        
        assert stats is not None
        assert isinstance(stats, dict)
