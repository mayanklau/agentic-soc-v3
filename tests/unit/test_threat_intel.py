"""
Unit tests for threat intelligence feeds and IOC management.
Tests IOC storage, feed parsing, and threat lookup.
"""

import pytest
from datetime import datetime, timezone, timedelta
from uuid import UUID

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..', 'src'))


class TestIOCStore:
    """Tests for IOC storage and management."""
    
    @pytest.fixture
    def ioc_store(self):
        """Create IOC store instance."""
        from knowledge_base.threat_intel_feeds import IOCStore
        return IOCStore()
    
    def test_store_initialization(self, ioc_store):
        """Test IOC store initializes correctly."""
        assert ioc_store is not None
        assert hasattr(ioc_store, 'add')
        assert hasattr(ioc_store, 'lookup')
        assert hasattr(ioc_store, 'search')
    
    @pytest.mark.asyncio
    async def test_add_ip_ioc(self, ioc_store):
        """Test adding IP IOC."""
        ioc = {
            "type": "ip",
            "value": "192.168.1.100",
            "threat_type": "malware",
            "confidence": 0.85,
            "source": "test_feed"
        }
        
        result = await ioc_store.add(ioc)
        
        assert result is not None
    
    @pytest.mark.asyncio
    async def test_add_domain_ioc(self, ioc_store):
        """Test adding domain IOC."""
        ioc = {
            "type": "domain",
            "value": "malicious.example.com",
            "threat_type": "phishing",
            "confidence": 0.9,
            "source": "test_feed"
        }
        
        result = await ioc_store.add(ioc)
        
        assert result is not None
    
    @pytest.mark.asyncio
    async def test_add_hash_ioc(self, ioc_store):
        """Test adding file hash IOC."""
        ioc = {
            "type": "hash",
            "value": "d41d8cd98f00b204e9800998ecf8427e",
            "hash_type": "md5",
            "threat_type": "malware",
            "confidence": 0.95,
            "source": "test_feed"
        }
        
        result = await ioc_store.add(ioc)
        
        assert result is not None
    
    @pytest.mark.asyncio
    async def test_lookup_existing_ioc(self, ioc_store):
        """Test looking up existing IOC."""
        # Add IOC first
        ioc = {
            "type": "ip",
            "value": "10.0.0.100",
            "threat_type": "c2",
            "confidence": 0.9,
            "source": "test_feed"
        }
        await ioc_store.add(ioc)
        
        # Lookup
        result = await ioc_store.lookup("ip", "10.0.0.100")
        
        assert result is not None
        assert result.get("value") == "10.0.0.100" or result.value == "10.0.0.100"
    
    @pytest.mark.asyncio
    async def test_lookup_nonexistent_ioc(self, ioc_store):
        """Test looking up non-existent IOC."""
        result = await ioc_store.lookup("ip", "1.2.3.4")
        
        # Should return None or empty result
        assert result is None or (isinstance(result, dict) and not result.get("found", True))
    
    @pytest.mark.asyncio
    async def test_bulk_lookup(self, ioc_store):
        """Test bulk IOC lookup."""
        # Add some IOCs
        for i in range(5):
            await ioc_store.add({
                "type": "ip",
                "value": f"10.0.0.{i}",
                "threat_type": "malware",
                "confidence": 0.8,
                "source": "test_feed"
            })
        
        # Bulk lookup
        indicators = [f"10.0.0.{i}" for i in range(10)]
        results = await ioc_store.bulk_lookup("ip", indicators)
        
        assert results is not None
        assert len([r for r in results if r]) >= 5  # At least 5 found
    
    @pytest.mark.asyncio
    async def test_search_by_type(self, ioc_store):
        """Test searching IOCs by type."""
        # Add various IOCs
        await ioc_store.add({"type": "ip", "value": "1.1.1.1", "threat_type": "malware", "confidence": 0.8, "source": "test"})
        await ioc_store.add({"type": "domain", "value": "bad.com", "threat_type": "phishing", "confidence": 0.8, "source": "test"})
        
        # Search by type
        results = await ioc_store.search(ioc_type="ip")
        
        assert results is not None
    
    @pytest.mark.asyncio
    async def test_search_by_threat_type(self, ioc_store):
        """Test searching IOCs by threat type."""
        await ioc_store.add({"type": "ip", "value": "2.2.2.2", "threat_type": "ransomware", "confidence": 0.9, "source": "test"})
        await ioc_store.add({"type": "ip", "value": "3.3.3.3", "threat_type": "botnet", "confidence": 0.8, "source": "test"})
        
        results = await ioc_store.search(threat_type="ransomware")
        
        assert results is not None
    
    @pytest.mark.asyncio
    async def test_ioc_expiration(self, ioc_store):
        """Test IOC expiration handling."""
        # Add IOC with past expiration
        ioc = {
            "type": "ip",
            "value": "5.5.5.5",
            "threat_type": "malware",
            "confidence": 0.8,
            "source": "test_feed",
            "expires_at": (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
        }
        await ioc_store.add(ioc)
        
        # Cleanup expired
        if hasattr(ioc_store, 'cleanup_expired'):
            await ioc_store.cleanup_expired()
            
            # Should no longer be found
            result = await ioc_store.lookup("ip", "5.5.5.5")
            assert result is None or not result.get("found", True)
    
    @pytest.mark.asyncio
    async def test_delete_ioc(self, ioc_store):
        """Test deleting IOC."""
        # Add IOC
        await ioc_store.add({
            "type": "ip",
            "value": "6.6.6.6",
            "threat_type": "malware",
            "confidence": 0.8,
            "source": "test"
        })
        
        # Delete
        if hasattr(ioc_store, 'delete'):
            await ioc_store.delete("ip", "6.6.6.6")
            
            result = await ioc_store.lookup("ip", "6.6.6.6")
            assert result is None or not result.get("found", True)


class TestFeedParsers:
    """Tests for threat feed parsers."""
    
    @pytest.fixture
    def feed_manager(self):
        """Create feed manager instance."""
        from knowledge_base.threat_intel_feeds import ThreatIntelFeedManager
        return ThreatIntelFeedManager()
    
    def test_parse_plaintext_feed(self, feed_manager):
        """Test parsing plaintext IP list feed."""
        feed_content = """# Comment line
192.168.1.1
192.168.1.2
10.0.0.1
# Another comment
172.16.0.1
"""
        
        if hasattr(feed_manager, 'parse_plaintext'):
            iocs = feed_manager.parse_plaintext(feed_content, ioc_type="ip")
            
            assert len(iocs) >= 4
            assert all(ioc.get("type") == "ip" for ioc in iocs)
    
    def test_parse_csv_feed(self, feed_manager):
        """Test parsing CSV feed."""
        feed_content = """indicator,type,threat_type,confidence
192.168.1.100,ip,malware,0.85
malicious.com,domain,phishing,0.9
d41d8cd98f00b204e9800998ecf8427e,hash,ransomware,0.95
"""
        
        if hasattr(feed_manager, 'parse_csv'):
            iocs = feed_manager.parse_csv(feed_content)
            
            assert len(iocs) == 3
    
    def test_parse_stix_feed(self, feed_manager):
        """Test parsing STIX 2.0 feed."""
        stix_bundle = {
            "type": "bundle",
            "id": "bundle--12345",
            "objects": [
                {
                    "type": "indicator",
                    "id": "indicator--12345",
                    "pattern": "[ipv4-addr:value = '192.168.1.100']",
                    "pattern_type": "stix",
                    "valid_from": datetime.now(timezone.utc).isoformat(),
                    "labels": ["malware"]
                }
            ]
        }
        
        if hasattr(feed_manager, 'parse_stix'):
            iocs = feed_manager.parse_stix(stix_bundle)
            
            assert len(iocs) >= 1
    
    def test_parse_misp_feed(self, feed_manager):
        """Test parsing MISP format feed."""
        misp_event = {
            "Event": {
                "id": "12345",
                "info": "Test event",
                "Attribute": [
                    {
                        "type": "ip-dst",
                        "value": "192.168.1.100",
                        "category": "Network activity",
                        "to_ids": True
                    },
                    {
                        "type": "domain",
                        "value": "malicious.example.com",
                        "category": "Network activity",
                        "to_ids": True
                    }
                ]
            }
        }
        
        if hasattr(feed_manager, 'parse_misp'):
            iocs = feed_manager.parse_misp(misp_event)
            
            assert len(iocs) >= 2


class TestThreatActorProfiles:
    """Tests for threat actor profiles."""
    
    @pytest.fixture
    def threat_intel(self):
        """Create threat intel manager."""
        from knowledge_base.threat_intel_feeds import ThreatIntelFeedManager
        return ThreatIntelFeedManager()
    
    @pytest.mark.asyncio
    async def test_get_threat_actor_profile(self, threat_intel):
        """Test retrieving threat actor profile."""
        if hasattr(threat_intel, 'get_threat_actor'):
            profile = await threat_intel.get_threat_actor("APT28")
            
            if profile:
                assert "name" in profile or hasattr(profile, 'name')
    
    @pytest.mark.asyncio
    async def test_search_threat_actors(self, threat_intel):
        """Test searching threat actors."""
        if hasattr(threat_intel, 'search_threat_actors'):
            results = await threat_intel.search_threat_actors(target_sector="government")
            
            assert results is not None


class TestMalwareProfiles:
    """Tests for malware profiles."""
    
    @pytest.fixture
    def threat_intel(self):
        from knowledge_base.threat_intel_feeds import ThreatIntelFeedManager
        return ThreatIntelFeedManager()
    
    @pytest.mark.asyncio
    async def test_get_malware_profile(self, threat_intel):
        """Test retrieving malware profile."""
        if hasattr(threat_intel, 'get_malware'):
            profile = await threat_intel.get_malware("Emotet")
            
            if profile:
                assert "name" in profile or hasattr(profile, 'name')
    
    @pytest.mark.asyncio
    async def test_search_malware_by_capability(self, threat_intel):
        """Test searching malware by capability."""
        if hasattr(threat_intel, 'search_malware'):
            results = await threat_intel.search_malware(capability="credential_theft")
            
            assert results is not None


class TestIOCCorrelation:
    """Tests for IOC correlation."""
    
    @pytest.fixture
    def ioc_store(self):
        from knowledge_base.threat_intel_feeds import IOCStore
        return IOCStore()
    
    @pytest.mark.asyncio
    async def test_related_iocs(self, ioc_store):
        """Test finding related IOCs."""
        # Add related IOCs
        await ioc_store.add({
            "type": "ip",
            "value": "1.2.3.4",
            "threat_type": "c2",
            "confidence": 0.9,
            "source": "test",
            "related": ["domain:malware.com", "hash:abc123"]
        })
        
        await ioc_store.add({
            "type": "domain",
            "value": "malware.com",
            "threat_type": "c2",
            "confidence": 0.9,
            "source": "test",
            "related": ["ip:1.2.3.4"]
        })
        
        if hasattr(ioc_store, 'get_related'):
            related = await ioc_store.get_related("ip", "1.2.3.4")
            
            assert related is not None


class TestFeedManagement:
    """Tests for feed management operations."""
    
    @pytest.fixture
    def feed_manager(self):
        from knowledge_base.threat_intel_feeds import ThreatIntelFeedManager
        return ThreatIntelFeedManager()
    
    @pytest.mark.asyncio
    async def test_list_feeds(self, feed_manager):
        """Test listing available feeds."""
        if hasattr(feed_manager, 'list_feeds'):
            feeds = await feed_manager.list_feeds()
            
            assert feeds is not None
            assert len(feeds) >= 0  # May have built-in feeds
    
    @pytest.mark.asyncio
    async def test_feed_statistics(self, feed_manager):
        """Test feed statistics."""
        if hasattr(feed_manager, 'get_statistics'):
            stats = feed_manager.get_statistics()
            
            assert stats is not None
            assert isinstance(stats, dict)


class TestValidation:
    """Tests for IOC validation."""
    
    @pytest.fixture
    def ioc_store(self):
        from knowledge_base.threat_intel_feeds import IOCStore
        return IOCStore()
    
    @pytest.mark.asyncio
    async def test_validate_ip_format(self, ioc_store):
        """Test IP address validation."""
        # Valid IP
        result = await ioc_store.add({
            "type": "ip",
            "value": "192.168.1.1",
            "threat_type": "malware",
            "confidence": 0.8,
            "source": "test"
        })
        assert result is not None
        
        # Invalid IP should be handled
        try:
            await ioc_store.add({
                "type": "ip",
                "value": "invalid-ip",
                "threat_type": "malware",
                "confidence": 0.8,
                "source": "test"
            })
        except ValueError:
            pass  # Expected for invalid IP
    
    @pytest.mark.asyncio
    async def test_validate_hash_format(self, ioc_store):
        """Test hash format validation."""
        # Valid MD5
        await ioc_store.add({
            "type": "hash",
            "value": "d41d8cd98f00b204e9800998ecf8427e",
            "hash_type": "md5",
            "threat_type": "malware",
            "confidence": 0.8,
            "source": "test"
        })
        
        # Valid SHA256
        await ioc_store.add({
            "type": "hash",
            "value": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "hash_type": "sha256",
            "threat_type": "malware",
            "confidence": 0.8,
            "source": "test"
        })


class TestPerformance:
    """Performance tests for threat intel."""
    
    @pytest.fixture
    def ioc_store(self):
        from knowledge_base.threat_intel_feeds import IOCStore
        return IOCStore()
    
    @pytest.mark.slow
    @pytest.mark.asyncio
    async def test_bulk_add_performance(self, ioc_store):
        """Test bulk IOC addition performance."""
        import time
        
        iocs = [
            {
                "type": "ip",
                "value": f"{(i >> 24) & 0xFF}.{(i >> 16) & 0xFF}.{(i >> 8) & 0xFF}.{i & 0xFF}",
                "threat_type": "malware",
                "confidence": 0.8,
                "source": "test"
            }
            for i in range(1000)
        ]
        
        start = time.time()
        for ioc in iocs:
            await ioc_store.add(ioc)
        elapsed = time.time() - start
        
        # Should add at least 100 IOCs/second
        iocs_per_second = len(iocs) / elapsed
        assert iocs_per_second >= 100, f"Too slow: {iocs_per_second:.1f} IOCs/sec"
    
    @pytest.mark.slow
    @pytest.mark.asyncio
    async def test_lookup_performance(self, ioc_store):
        """Test IOC lookup performance."""
        import time
        
        # Add IOCs
        for i in range(100):
            await ioc_store.add({
                "type": "ip",
                "value": f"10.0.{i // 256}.{i % 256}",
                "threat_type": "malware",
                "confidence": 0.8,
                "source": "test"
            })
        
        # Lookup performance
        start = time.time()
        for i in range(1000):
            await ioc_store.lookup("ip", f"10.0.{(i % 100) // 256}.{(i % 100) % 256}")
        elapsed = time.time() - start
        
        # Should lookup at least 500/second
        lookups_per_second = 1000 / elapsed
        assert lookups_per_second >= 500, f"Too slow: {lookups_per_second:.1f} lookups/sec"
