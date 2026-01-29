# Agentic SOC Platform - Architecture Guide

## Overview

The Agentic SOC Platform is a next-generation Security Operations Center built on AI-powered specialized agents. This document provides a detailed view of the system architecture, components, and data flows.

## System Architecture

```
                                    ┌─────────────────────────────────────────────────────────────┐
                                    │                     EXTERNAL SYSTEMS                        │
                                    │  ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────────┐   │
                                    │  │   SIEM   │ │   EDR    │ │ Threat   │ │   Ticketing  │   │
                                    │  │ (Splunk) │ │(CrowdStr)│ │  Intel   │ │   (JIRA)     │   │
                                    │  └────┬─────┘ └────┬─────┘ └────┬─────┘ └──────┬───────┘   │
                                    └───────┼────────────┼────────────┼──────────────┼───────────┘
                                            │            │            │              │
┌───────────────────────────────────────────┼────────────┼────────────┼──────────────┼───────────────┐
│                                    AGENTIC SOC PLATFORM                                           │
│                                                                                                    │
│  ┌────────────────────────────────────────────────────────────────────────────────────────────┐   │
│  │                                     API GATEWAY (Nginx)                                     │   │
│  │                    Rate Limiting │ SSL Termination │ Load Balancing                        │   │
│  └────────────────────────────────────────────┬───────────────────────────────────────────────┘   │
│                                               │                                                    │
│  ┌────────────────────────────────────────────┴───────────────────────────────────────────────┐   │
│  │                                    FastAPI Application                                      │   │
│  │  ┌──────────────────────────────────────────────────────────────────────────────────────┐  │   │
│  │  │                                REST API Routes                                        │  │   │
│  │  │  /alerts │ /investigations │ /detection │ /threat-intel │ /playbooks │ /compliance   │  │   │
│  │  └──────────────────────────────────────────────────────────────────────────────────────┘  │   │
│  │  ┌──────────────────────────────────────────────────────────────────────────────────────┐  │   │
│  │  │                              WebSocket Manager                                        │  │   │
│  │  │              Real-time alerts │ Investigation updates │ Agent status                  │  │   │
│  │  └──────────────────────────────────────────────────────────────────────────────────────┘  │   │
│  └────────────────────────────────────────────┬───────────────────────────────────────────────┘   │
│                                               │                                                    │
│  ┌────────────────────────────────────────────┴───────────────────────────────────────────────┐   │
│  │                                  ORCHESTRATOR AGENT                                         │   │
│  │                     Coordinates all agents │ Task routing │ Workflow management             │   │
│  └──────┬─────────┬─────────┬─────────┬─────────┬─────────┬─────────┬─────────┬──────────────┘   │
│         │         │         │         │         │         │         │         │                    │
│  ┌──────┴──┐ ┌────┴───┐ ┌───┴────┐ ┌──┴─────┐ ┌─┴──────┐ ┌┴───────┐ ┌┴──────┐ ┌┴──────────┐       │
│  │Detection│ │ Triage │ │ Threat │ │Investig│ │Response│ │Hunting │ │Forens │ │Compliance │       │
│  │  Agent  │ │ Agent  │ │ Intel  │ │ Agent  │ │ Agent  │ │ Agent  │ │ Agent │ │  Agent    │       │
│  │         │ │        │ │ Agent  │ │        │ │        │ │        │ │       │ │           │       │
│  └────┬────┘ └───┬────┘ └───┬────┘ └───┬────┘ └───┬────┘ └───┬────┘ └───┬───┘ └────┬──────┘       │
│       │          │          │          │          │          │          │          │              │
│  ┌────┴──────────┴──────────┴──────────┴──────────┴──────────┴──────────┴──────────┴──────────┐   │
│  │                                    SLM INFERENCE ENGINE                                    │   │
│  │              Custom Security Tokenizer │ Multi-provider LLM │ Prompt Management            │   │
│  └────────────────────────────────────────────────────────────────────────────────────────────┘   │
│                                                                                                    │
│  ┌────────────────────────────────────────────────────────────────────────────────────────────┐   │
│  │                                    MEMORY SYSTEM                                            │   │
│  │  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐  ┌────────────────────────────────┐  │   │
│  │  │   Working    │  │   Episodic   │  │   Semantic   │  │         BEAD MEMORY            │  │   │
│  │  │   Memory     │  │   Memory     │  │   Memory     │  │   Attack Chain Correlation     │  │   │
│  │  │   (Redis)    │  │ (PostgreSQL) │  │   (Qdrant)   │  │   Temporal Pattern Linking     │  │   │
│  │  └──────────────┘  └──────────────┘  └──────────────┘  └────────────────────────────────┘  │   │
│  └────────────────────────────────────────────────────────────────────────────────────────────┘   │
│                                                                                                    │
│  ┌────────────────────────────────────────────────────────────────────────────────────────────┐   │
│  │                                   DATA PIPELINES                                            │   │
│  │  ┌──────────────┐        ┌──────────────┐        ┌──────────────┐                          │   │
│  │  │  Ingestion   │  ───►  │ Normalization│  ───►  │  Enrichment  │                          │   │
│  │  │  (Multi-src) │        │    (OCSF)    │        │ (6 providers)│                          │   │
│  │  └──────────────┘        └──────────────┘        └──────────────┘                          │   │
│  └────────────────────────────────────────────────────────────────────────────────────────────┘   │
│                                                                                                    │
│  ┌────────────────────────────────────────────────────────────────────────────────────────────┐   │
│  │                                 DETECTION ENGINE                                            │   │
│  │       Sigma Rules │ YARA Rules │ KQL Queries │ ML Models │ Behavioral Analytics            │   │
│  └────────────────────────────────────────────────────────────────────────────────────────────┘   │
│                                                                                                    │
│  ┌────────────────────────────────────────────────────────────────────────────────────────────┐   │
│  │                                  KNOWLEDGE BASE                                             │   │
│  │  ┌─────────────────────────────┐        ┌─────────────────────────────┐                    │   │
│  │  │    Threat Intel Feeds       │        │     Playbook Library        │                    │   │
│  │  │  MISP │ OTX │ VirusTotal    │        │  5 Built-in │ 15+ Actions   │                    │   │
│  │  └─────────────────────────────┘        └─────────────────────────────┘                    │   │
│  └────────────────────────────────────────────────────────────────────────────────────────────┘   │
│                                                                                                    │
│  ┌────────────────────────────────────────────────────────────────────────────────────────────┐   │
│  │                                   DATA STORES                                               │   │
│  │  ┌────────────┐ ┌────────────┐ ┌────────────┐ ┌────────────┐ ┌────────────┐               │   │
│  │  │ PostgreSQL │ │   Redis    │ │Elasticsearch│ │   Qdrant   │ │  RabbitMQ  │               │   │
│  │  │  (Config)  │ │  (Cache)   │ │  (Events)  │ │ (Vectors)  │ │  (Queue)   │               │   │
│  │  └────────────┘ └────────────┘ └────────────┘ └────────────┘ └────────────┘               │   │
│  └────────────────────────────────────────────────────────────────────────────────────────────┘   │
│                                                                                                    │
│  ┌────────────────────────────────────────────────────────────────────────────────────────────┐   │
│  │                               MONITORING & OBSERVABILITY                                    │   │
│  │  ┌────────────┐        ┌────────────┐        ┌────────────┐                                │   │
│  │  │ Prometheus │  ───►  │  Grafana   │  ───►  │Alertmanager│                                │   │
│  │  │  (Metrics) │        │ (Dashboards)│        │  (Alerts)  │                                │   │
│  │  └────────────┘        └────────────┘        └────────────┘                                │   │
│  └────────────────────────────────────────────────────────────────────────────────────────────┘   │
│                                                                                                    │
└────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

## Agent Responsibilities

### 1. Detection Agent
- Real-time event correlation
- Rule matching (Sigma, YARA, KQL)
- ML-based anomaly detection
- Alert generation and deduplication

### 2. Triage Agent
- Alert prioritization
- Initial enrichment
- False positive filtering
- Severity assessment

### 3. Threat Intelligence Agent
- IOC lookup and correlation
- Feed aggregation
- Threat actor attribution
- Campaign tracking

### 4. Investigation Agent
- Evidence collection
- Timeline construction
- Root cause analysis
- Impact assessment

### 5. Response Agent
- Automated containment
- Playbook execution
- Integration with EDR/SOAR
- Remediation tracking

### 6. Hunting Agent
- Hypothesis-driven hunting
- Pattern discovery
- Retrospective searches
- New detection creation

### 7. Forensics Agent
- Artifact collection
- Memory analysis
- Disk forensics
- Network forensics

### 8. Compliance Agent
- Policy enforcement
- Audit trail generation
- Regulatory reporting
- Evidence preservation

### 9. Orchestrator Agent
- Inter-agent coordination
- Task prioritization
- Workflow management
- Resource allocation

## Memory Architecture

### Bead Memory System

The proprietary Bead Memory system enables attack chain correlation across time:

```
    Bead 1          Bead 2          Bead 3          Bead 4
   ┌──────┐        ┌──────┐        ┌──────┐        ┌──────┐
   │Recon │───────►│Access│───────►│Lateral│──────►│Exfil │
   │Event │        │Event │        │ Move  │       │Event │
   └──────┘        └──────┘        └──────┘        └──────┘
      │               │               │               │
      ▼               ▼               ▼               ▼
   Context         Context         Context         Context
   ────────        ────────        ────────        ────────
   - Scan IPs      - Exploit       - PSExec        - DNS tunnel
   - Port enum     - Creds used    - Admin share   - Large transfer
   - Tools used    - Entry point   - Pivot hosts   - Destination
```

Each "bead" represents a significant event in an attack chain, linked temporally and contextually to form a complete attack narrative.

## Data Flow

### Alert Processing Pipeline

```
Log Source ─► Ingestion ─► Normalization ─► Enrichment ─► Detection ─► Triage ─► Investigation
                │              │                │            │           │            │
                ▼              ▼                ▼            ▼           ▼            ▼
           Elasticsearch    OCSF Schema    TI Providers   Rules DB   Priority    Evidence
                                                                      Queue      Collection
```

## Security Considerations

### Authentication & Authorization
- API key authentication
- JWT tokens with refresh
- OAuth 2.0 integration
- RBAC with 5 predefined roles

### Data Protection
- TLS 1.3 for all communications
- AES-256 encryption at rest
- Field-level encryption for PII
- Audit logging of all access

### Network Security
- Rate limiting per client
- IP allowlisting
- Network segmentation
- DDoS protection

## Scalability

### Horizontal Scaling
- Stateless API servers
- Worker pool auto-scaling
- Database read replicas
- Message queue partitioning

### Resource Requirements

| Component | CPU | Memory | Storage |
|-----------|-----|--------|---------|
| API Server | 2 cores | 4 GB | 20 GB |
| Worker | 1 core | 2 GB | 10 GB |
| PostgreSQL | 2 cores | 4 GB | 100 GB |
| Elasticsearch | 4 cores | 8 GB | 500 GB |
| Redis | 1 core | 2 GB | 10 GB |
| Qdrant | 2 cores | 4 GB | 50 GB |

## Integration Points

### Inbound
- Syslog (TCP/UDP 514)
- REST API webhooks
- Kafka consumers
- File uploads (S3, SFTP)

### Outbound
- SIEM (Splunk, Elastic)
- EDR (CrowdStrike, SentinelOne)
- SOAR (Phantom, XSOAR)
- Ticketing (JIRA, ServiceNow)
- Notifications (Slack, Teams, PagerDuty)

## Deployment Options

### Docker Compose (Development/Small)
- Single-node deployment
- All services containerized
- Suitable for evaluation

### Kubernetes (Production)
- Multi-node cluster
- Auto-scaling
- High availability
- Suitable for enterprise

### Cloud-Native
- AWS ECS/EKS
- Google Cloud Run/GKE
- Azure Container Apps/AKS
