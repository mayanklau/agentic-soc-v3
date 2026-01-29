# Agentic SOC Platform

An AI-powered Security Operations Center (SOC) platform featuring autonomous agents, advanced threat detection, and automated response capabilities.

![Platform Architecture](docs/architecture.png)

## Overview

The Agentic SOC Platform is a next-generation security operations solution that leverages AI agents to automate threat detection, investigation, and response. Built with a modular architecture, it integrates seamlessly with existing security infrastructure while providing advanced capabilities powered by specialized Small Language Models (SLMs).

### Key Features

- **🤖 Autonomous AI Agents** - 9 specialized agents for detection, triage, investigation, response, forensics, threat intel, hunting, compliance, and orchestration
- **🔍 Advanced Detection Engine** - Multi-format rule support (Sigma, YARA, KQL, ML models) with real-time correlation
- **🧠 Intelligent Memory System** - Bead Memory architecture for attack chain correlation and context retention
- **📊 OCSF Normalization** - Industry-standard Open Cybersecurity Schema Framework for unified data modeling
- **🎯 Threat Intelligence** - Built-in IOC management with support for STIX, MISP, and custom feeds
- **📋 Automated Playbooks** - Pre-built response playbooks with approval workflows and rollback support
- **📈 Comprehensive Monitoring** - Prometheus metrics, Grafana dashboards, and real-time alerts

## Architecture

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                           Agentic SOC Platform                               │
├─────────────────────────────────────────────────────────────────────────────┤
│  ┌─────────────────────────────────────────────────────────────────────┐   │
│  │                        API Gateway (FastAPI)                         │   │
│  │  • REST API  • WebSocket  • Rate Limiting  • Authentication         │   │
│  └─────────────────────────────────────────────────────────────────────┘   │
│                                    │                                        │
│  ┌─────────────────────────────────┴────────────────────────────────┐      │
│  │                      Agent Orchestrator                           │      │
│  │  ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────┐            │      │
│  │  │Detection │ │ Triage   │ │  Threat  │ │ Investi- │            │      │
│  │  │  Agent   │ │  Agent   │ │  Intel   │ │  gation  │            │      │
│  │  └──────────┘ └──────────┘ └──────────┘ └──────────┘            │      │
│  │  ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────┐            │      │
│  │  │Response  │ │ Hunting  │ │Forensics │ │Compliance│            │      │
│  │  │  Agent   │ │  Agent   │ │  Agent   │ │  Agent   │            │      │
│  │  └──────────┘ └──────────┘ └──────────┘ └──────────┘            │      │
│  └──────────────────────────────────────────────────────────────────┘      │
│                                    │                                        │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐   │
│  │   Detection  │  │    Memory    │  │  Knowledge   │  │     SLM      │   │
│  │    Engine    │  │    System    │  │     Base     │  │   Inference  │   │
│  └──────────────┘  └──────────────┘  └──────────────┘  └──────────────┘   │
│                                    │                                        │
│  ┌─────────────────────────────────┴────────────────────────────────┐      │
│  │                        Data Pipelines                             │      │
│  │  ┌──────────┐    ┌──────────┐    ┌──────────┐                   │      │
│  │  │Ingestion │ -> │Normalize │ -> │ Enrich   │                   │      │
│  │  │          │    │  (OCSF)  │    │          │                   │      │
│  │  └──────────┘    └──────────┘    └──────────┘                   │      │
│  └──────────────────────────────────────────────────────────────────┘      │
└─────────────────────────────────────────────────────────────────────────────┘
                                    │
        ┌───────────────────────────┼───────────────────────────┐
        ▼                           ▼                           ▼
┌──────────────┐           ┌──────────────┐           ┌──────────────┐
│  PostgreSQL  │           │Elasticsearch │           │    Qdrant    │
│   (Config)   │           │   (Events)   │           │  (Vectors)   │
└──────────────┘           └──────────────┘           └──────────────┘
```

## Quick Start

### Prerequisites

- Docker 24.0+
- Docker Compose 2.20+
- 16GB RAM minimum (32GB recommended)
- 50GB disk space

### Installation

1. **Clone the repository**
   ```bash
   git clone https://github.com/your-org/agentic-soc-platform.git
   cd agentic-soc-platform
   ```

2. **Initialize the environment**
   ```bash
   ./scripts/deploy.sh init
   ```

3. **Configure settings** (optional)
   ```bash
   # Edit the generated environment file
   nano docker/.env
   ```

4. **Start the platform**
   ```bash
   ./scripts/deploy.sh start -d
   ```

5. **Verify deployment**
   ```bash
   ./scripts/deploy.sh health
   ```

### Access Points

| Service | URL | Credentials |
|---------|-----|-------------|
| SOC API | http://localhost:8000 | API key in .env |
| API Docs | http://localhost:8000/docs | - |
| Grafana | http://localhost:3001 | admin / (see .env) |
| Kibana | http://localhost:5601 | - |
| Prometheus | http://localhost:9090 | - |

## CLI Usage

The platform includes a comprehensive CLI tool:

```bash
# Install dependencies
pip install httpx rich

# Set API URL (optional)
export SOC_API_URL=http://localhost:8000

# List alerts
python scripts/soc-cli.py alerts list --severity critical

# Get alert details
python scripts/soc-cli.py alerts get <alert-id>

# Execute playbook
python scripts/soc-cli.py playbooks execute <playbook-id> --alert-id <alert-id>

# Look up threat intel
python scripts/soc-cli.py ti lookup ip 192.168.1.1

# Check system health
python scripts/soc-cli.py health
```

## API Reference

### Alerts

```bash
# List alerts
GET /alerts?severity=critical&status=new&limit=50

# Get alert details
GET /alerts/{alert_id}

# Acknowledge alert
POST /alerts/{alert_id}/acknowledge

# Resolve alert
POST /alerts/{alert_id}/resolve
{
  "resolution": "False positive - authorized scanning"
}
```

### Investigations

```bash
# Create investigation
POST /investigations
{
  "title": "Suspicious PowerShell Activity",
  "description": "Multiple encoded PowerShell commands detected",
  "priority": "high",
  "alert_ids": ["alert-1", "alert-2"]
}

# Add finding
POST /investigations/{investigation_id}/findings
{
  "type": "malware",
  "title": "Cobalt Strike beacon detected",
  "details": {...}
}
```

### Playbooks

```bash
# Execute playbook
POST /playbooks/{playbook_id}/execute
{
  "alert_id": "alert-123",
  "context": {
    "source_ip": "192.168.1.100",
    "target_host": "workstation-01"
  }
}
```

### Threat Intelligence

```bash
# Lookup IOC
GET /threat-intel/lookup/ip/192.168.1.1

# Bulk lookup
POST /threat-intel/lookup/bulk
{
  "iocs": [
    {"type": "ip", "value": "192.168.1.1"},
    {"type": "domain", "value": "malicious.com"}
  ]
}
```

## Configuration

### Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `ENV` | Environment (development/production) | development |
| `LOG_LEVEL` | Logging level | INFO |
| `DATABASE_URL` | PostgreSQL connection string | - |
| `REDIS_URL` | Redis connection string | - |
| `ELASTICSEARCH_URL` | Elasticsearch URL | - |
| `VECTOR_DB_URL` | Qdrant URL | - |
| `SECRET_KEY` | Application secret key | - |
| `VIRUSTOTAL_API_KEY` | VirusTotal API key | - |
| `ABUSEIPDB_API_KEY` | AbuseIPDB API key | - |
| `SLACK_WEBHOOK_URL` | Slack notifications | - |

### Detection Rules

Rules are stored in `configs/rules/` and support multiple formats:

```yaml
# Sigma rule example
title: Suspicious PowerShell Execution
status: production
level: high
detection:
  selection:
    EventID: 4104
    ScriptBlockText|contains:
      - 'Invoke-Expression'
      - 'IEX'
      - 'FromBase64String'
  condition: selection
```

### Playbooks

Custom playbooks are defined in `configs/playbooks/`:

```yaml
name: Ransomware Response
description: Automated response to ransomware detection
category: incident_response
trigger:
  type: alert
  conditions:
    severity: critical
    tags: [ransomware]
auto_execute: false
requires_approval: true
steps:
  - name: Isolate Host
    type: action
    action: isolate_host
    parameters:
      target: "${alert.host}"
  - name: Notify SOC
    type: notify
    channels: [slack, pagerduty]
```

## Agents

### Detection Agent
Processes normalized events through the detection engine, applying rules and ML models to identify threats.

### Triage Agent
Automatically prioritizes and enriches alerts, calculating risk scores and adding context.

### Threat Intelligence Agent
Correlates IOCs with threat intelligence feeds, providing attribution and context.

### Investigation Agent
Guides investigations by suggesting queries, correlating events, and building timelines.

### Response Agent
Executes automated response actions and manages playbook workflows.

### Hunting Agent
Runs scheduled threat hunts using hypothesis-driven queries.

### Forensics Agent
Collects and analyzes digital evidence, maintaining chain of custody.

### Compliance Agent
Monitors compliance with security policies and regulatory requirements.

### Orchestrator Agent
Coordinates multi-agent workflows and manages agent communication.

## Development

### Local Development Setup

```bash
# Create virtual environment
python -m venv venv
source venv/bin/activate

# Install dependencies
pip install -e ".[dev]"

# Run tests
pytest tests/ -v

# Run linting
ruff check src/
mypy src/
```

### Project Structure

```
agentic-soc-platform/
├── src/
│   ├── agents/          # AI agents
│   ├── api/             # FastAPI routes and middleware
│   ├── data_pipelines/  # Ingestion, normalization, enrichment
│   ├── detection_engine/# Rule processing and correlation
│   ├── knowledge_base/  # Threat intel and playbooks
│   ├── memory/          # Vector memory system
│   ├── slm/             # SLM inference
│   └── utils/           # Helpers and config
├── tests/
│   ├── unit/
│   ├── integration/
│   └── e2e/
├── docker/
│   ├── Dockerfile
│   ├── docker-compose.yml
│   └── monitoring/
├── scripts/
│   ├── deploy.sh
│   └── soc-cli.py
├── configs/
│   ├── rules/
│   └── playbooks/
└── docs/
```

### Running Tests

```bash
# Unit tests
pytest tests/unit/ -v

# Integration tests
pytest tests/integration/ -v --docker

# Coverage report
pytest --cov=src --cov-report=html
```

## Monitoring

### Metrics

The platform exposes Prometheus metrics at `/metrics`:

- `soc_alerts_total` - Total alerts by severity and status
- `soc_api_request_duration_seconds` - API latency histogram
- `soc_playbook_executions_total` - Playbook execution count
- `soc_detection_queue_size` - Detection engine queue depth
- `soc_agent_health_status` - Agent health status

### Dashboards

Pre-built Grafana dashboards are available:

- **SOC Overview** - High-level metrics and KPIs
- **Alert Analytics** - Alert trends and distributions
- **Agent Performance** - Agent health and throughput
- **Infrastructure** - System resource utilization

### Alerting

Alertmanager is configured for:

- Critical alerts (PagerDuty + Slack)
- Infrastructure issues (Slack)
- Security events (Security team channel)

## Security

### Authentication

The API supports multiple authentication methods:

- API Key (X-API-Key header)
- JWT tokens (Bearer authentication)
- OAuth 2.0 (configurable)

### Authorization

Role-based access control (RBAC) with roles:

- `admin` - Full access
- `manager` - Team management
- `senior_analyst` - Advanced features
- `analyst` - Standard operations
- `viewer` - Read-only access

### Audit Logging

All actions are logged to the audit trail:

```json
{
  "timestamp": "2024-01-15T10:30:00Z",
  "action": "alert.acknowledge",
  "user": "analyst@example.com",
  "resource_type": "alert",
  "resource_id": "alert-123",
  "ip_address": "192.168.1.50",
  "success": true
}
```

## Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit changes (`git commit -m 'Add amazing feature'`)
4. Push to branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

### Code Style

- Python: Follow PEP 8, use type hints
- Use `ruff` for linting
- Use `mypy` for type checking
- Minimum test coverage: 80%

## License

This project is licensed under the Apache 2.0 License - see the [LICENSE](LICENSE) file for details.

## Support

- Documentation: [docs.agentic-soc.io](https://docs.agentic-soc.io)
- Issues: [GitHub Issues](https://github.com/your-org/agentic-soc-platform/issues)
- Community: [Discord](https://discord.gg/agentic-soc)

## Acknowledgments

- [OCSF](https://schema.ocsf.io/) - Open Cybersecurity Schema Framework
- [Sigma](https://github.com/SigmaHQ/sigma) - Generic signature format
- [MITRE ATT&CK](https://attack.mitre.org/) - Adversary tactics and techniques
- [FastAPI](https://fastapi.tiangolo.com/) - Modern web framework
