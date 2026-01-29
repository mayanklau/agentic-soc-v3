"""
Data Pipelines Module
=====================

Data ingestion, normalization, and enrichment pipelines for the SOC platform.

Components:
    - ingestion: Multi-source data collection (syslog, API, file, streaming)
    - normalization: OCSF (Open Cybersecurity Schema Framework) normalization
    - enrichment: Multi-provider data enrichment

Supported Sources:
    - Syslog (TCP/UDP)
    - REST APIs
    - File uploads (JSON, CSV, CEF)
    - Kafka streaming
    - AWS S3
    - Cloud provider logs

Enrichment Providers:
    - VirusTotal
    - AbuseIPDB
    - Shodan
    - GreyNoise
    - MaxMind GeoIP
    - WHOIS
"""

from .ingestion import DataIngestionPipeline, SourceConnector
from .normalization import OCSFNormalizer, EventMapper
from .enrichment import EnrichmentPipeline, EnrichmentProvider

__all__ = [
    "DataIngestionPipeline",
    "SourceConnector",
    "OCSFNormalizer",
    "EventMapper",
    "EnrichmentPipeline",
    "EnrichmentProvider",
]
