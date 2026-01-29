"""
Knowledge Base Module
=====================

Threat intelligence feeds and playbook library for the SOC platform.

Components:
    - threat_intel_feeds: IOC management, STIX/MISP parsers, feed aggregation
    - playbook_library: Automated response playbooks with 15+ action types

Built-in Feeds:
    - AlienVault OTX
    - Abuse.ch URLhaus
    - VirusTotal
    - MISP instances

Built-in Playbooks:
    - Malware containment
    - Phishing response
    - Ransomware isolation
    - Data exfiltration investigation
    - Insider threat response
"""

from .threat_intel_feeds import ThreatIntelFeedManager, IOCManager
from .playbook_library import PlaybookLibrary, PlaybookExecutor

__all__ = [
    "ThreatIntelFeedManager",
    "IOCManager",
    "PlaybookLibrary",
    "PlaybookExecutor",
]
