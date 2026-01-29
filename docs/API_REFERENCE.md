# Agentic SOC Platform - API Reference

## Base URL

```
Production: https://api.soc.example.com/v1
Development: http://localhost:8000/api/v1
```

## Authentication

All API requests require authentication via one of:

### API Key
```bash
curl -H "X-API-Key: your-api-key" https://api.soc.example.com/v1/alerts
```

### Bearer Token (JWT)
```bash
curl -H "Authorization: Bearer your-jwt-token" https://api.soc.example.com/v1/alerts
```

## Common Response Codes

| Code | Description |
|------|-------------|
| 200 | Success |
| 201 | Created |
| 400 | Bad Request |
| 401 | Unauthorized |
| 403 | Forbidden |
| 404 | Not Found |
| 422 | Validation Error |
| 429 | Rate Limited |
| 500 | Internal Server Error |

## Pagination

List endpoints support pagination:

```
?page=1&page_size=50
```

Response includes:
```json
{
  "items": [...],
  "total": 1000,
  "page": 1,
  "page_size": 50,
  "pages": 20
}
```

---

## Alerts

### List Alerts

```http
GET /api/v1/alerts
```

**Query Parameters:**
| Parameter | Type | Description |
|-----------|------|-------------|
| status | string | Filter by status (new, triaged, investigating, resolved, closed) |
| severity | string | Filter by severity (critical, high, medium, low, info) |
| source | string | Filter by source system |
| start_time | datetime | Filter alerts after this time |
| end_time | datetime | Filter alerts before this time |
| page | int | Page number (default: 1) |
| page_size | int | Items per page (default: 50, max: 100) |

**Response:**
```json
{
  "items": [
    {
      "id": "alert-uuid-123",
      "title": "Suspicious PowerShell Execution",
      "description": "Encoded PowerShell command detected on WORKSTATION-001",
      "severity": "high",
      "status": "new",
      "source": "crowdstrike",
      "host": "WORKSTATION-001",
      "user": "jsmith",
      "mitre_techniques": ["T1059.001"],
      "iocs": [
        {"type": "file_hash", "value": "abc123..."}
      ],
      "created_at": "2024-01-15T10:30:00Z",
      "updated_at": "2024-01-15T10:30:00Z"
    }
  ],
  "total": 150,
  "page": 1,
  "page_size": 50
}
```

### Get Alert

```http
GET /api/v1/alerts/{alert_id}
```

### Update Alert

```http
PATCH /api/v1/alerts/{alert_id}
```

**Request Body:**
```json
{
  "status": "investigating",
  "assignee": "analyst@example.com",
  "notes": "Investigating potential malware"
}
```

### Acknowledge Alert

```http
POST /api/v1/alerts/{alert_id}/acknowledge
```

### Resolve Alert

```http
POST /api/v1/alerts/{alert_id}/resolve
```

**Request Body:**
```json
{
  "resolution": "true_positive",
  "notes": "Confirmed malware, endpoint isolated",
  "investigation_id": "inv-uuid-456"
}
```

---

## Investigations

### List Investigations

```http
GET /api/v1/investigations
```

**Query Parameters:**
| Parameter | Type | Description |
|-----------|------|-------------|
| status | string | open, in_progress, closed |
| priority | string | critical, high, medium, low |
| assignee | string | Filter by assignee email |

### Create Investigation

```http
POST /api/v1/investigations
```

**Request Body:**
```json
{
  "title": "Malware Incident - WORKSTATION-001",
  "description": "Investigation of suspected malware activity",
  "priority": "high",
  "alert_ids": ["alert-uuid-123", "alert-uuid-456"],
  "assignee": "analyst@example.com"
}
```

### Get Investigation

```http
GET /api/v1/investigations/{investigation_id}
```

### Update Investigation

```http
PATCH /api/v1/investigations/{investigation_id}
```

### Add Evidence

```http
POST /api/v1/investigations/{investigation_id}/evidence
```

**Request Body:**
```json
{
  "type": "file",
  "name": "memory_dump.raw",
  "description": "Memory dump from infected host",
  "file_path": "/evidence/case-123/memory_dump.raw",
  "hash": "sha256:abc123..."
}
```

### Add Timeline Entry

```http
POST /api/v1/investigations/{investigation_id}/timeline
```

**Request Body:**
```json
{
  "timestamp": "2024-01-15T10:25:00Z",
  "event": "Initial access via phishing email",
  "source": "email_gateway",
  "details": {
    "sender": "attacker@malicious.com",
    "subject": "Invoice #12345"
  }
}
```

---

## Detection Rules

### List Rules

```http
GET /api/v1/detection/rules
```

**Query Parameters:**
| Parameter | Type | Description |
|-----------|------|-------------|
| type | string | sigma, yara, kql, custom |
| status | string | enabled, disabled |
| severity | string | critical, high, medium, low |

### Create Rule

```http
POST /api/v1/detection/rules
```

**Request Body (Sigma):**
```json
{
  "name": "Suspicious PowerShell Encoded Command",
  "type": "sigma",
  "severity": "high",
  "content": "title: Suspicious PowerShell...",
  "enabled": true,
  "tags": ["execution", "powershell"]
}
```

### Test Rule

```http
POST /api/v1/detection/rules/{rule_id}/test
```

**Request Body:**
```json
{
  "events": [
    {
      "process_name": "powershell.exe",
      "command_line": "powershell -enc SGVsbG8gV29ybGQ="
    }
  ]
}
```

---

## Threat Intelligence

### Lookup IOC

```http
GET /api/v1/threat-intel/lookup
```

**Query Parameters:**
| Parameter | Type | Description |
|-----------|------|-------------|
| type | string | ip, domain, hash, url |
| value | string | The IOC value to lookup |
| providers | string | Comma-separated list of providers |

**Response:**
```json
{
  "ioc": {
    "type": "ip",
    "value": "192.0.2.1"
  },
  "results": {
    "virustotal": {
      "malicious": 45,
      "suspicious": 3,
      "categories": ["malware", "c2"]
    },
    "abuseipdb": {
      "abuse_confidence": 95,
      "reports": 150
    }
  },
  "verdict": "malicious",
  "first_seen": "2023-06-15",
  "last_seen": "2024-01-14"
}
```

### List Feeds

```http
GET /api/v1/threat-intel/feeds
```

### Sync Feed

```http
POST /api/v1/threat-intel/feeds/{feed_id}/sync
```

### Search IOCs

```http
POST /api/v1/threat-intel/search
```

**Request Body:**
```json
{
  "query": {
    "types": ["ip", "domain"],
    "tags": ["c2", "malware"],
    "confidence": {"min": 80}
  },
  "limit": 100
}
```

---

## Playbooks

### List Playbooks

```http
GET /api/v1/playbooks
```

### Get Playbook

```http
GET /api/v1/playbooks/{playbook_id}
```

### Execute Playbook

```http
POST /api/v1/playbooks/{playbook_id}/execute
```

**Request Body:**
```json
{
  "alert_id": "alert-uuid-123",
  "parameters": {
    "isolation_type": "full",
    "notify_user": true
  }
}
```

### Get Execution Status

```http
GET /api/v1/playbooks/executions/{execution_id}
```

**Response:**
```json
{
  "id": "exec-uuid-789",
  "playbook_id": "pb-malware-containment-001",
  "status": "running",
  "started_at": "2024-01-15T10:35:00Z",
  "steps": [
    {
      "id": "step-1",
      "name": "Isolate Endpoint",
      "status": "completed",
      "result": {"success": true}
    },
    {
      "id": "step-2",
      "name": "Collect Forensics",
      "status": "running"
    }
  ]
}
```

---

## Response Actions

### List Actions

```http
GET /api/v1/response/actions
```

### Execute Action

```http
POST /api/v1/response/actions/execute
```

**Request Body:**
```json
{
  "action": "isolate_host",
  "target": {
    "type": "hostname",
    "value": "WORKSTATION-001"
  },
  "provider": "crowdstrike",
  "parameters": {
    "isolation_type": "full",
    "note": "Automated isolation due to malware"
  }
}
```

### Block IOC

```http
POST /api/v1/response/block
```

**Request Body:**
```json
{
  "ioc_type": "ip",
  "ioc_value": "192.0.2.1",
  "blocklist": "enterprise_blocklist",
  "duration": "30d",
  "reason": "C2 server identified in investigation"
}
```

---

## Hunting

### Create Hunt

```http
POST /api/v1/hunting/hunts
```

**Request Body:**
```json
{
  "name": "APT29 TTPs Hunt",
  "hypothesis": "APT29 may have compromised systems via supply chain",
  "query": {
    "type": "kql",
    "content": "process.name:powershell.exe and process.args:*-enc*"
  },
  "timeframe": {
    "start": "2024-01-01T00:00:00Z",
    "end": "2024-01-15T00:00:00Z"
  }
}
```

### Execute Hunt

```http
POST /api/v1/hunting/hunts/{hunt_id}/execute
```

### Get Hunt Results

```http
GET /api/v1/hunting/hunts/{hunt_id}/results
```

---

## Forensics

### Create Collection

```http
POST /api/v1/forensics/collections
```

**Request Body:**
```json
{
  "target": {
    "type": "hostname",
    "value": "WORKSTATION-001"
  },
  "artifacts": [
    "memory",
    "processes",
    "network_connections",
    "registry_keys",
    "event_logs"
  ],
  "investigation_id": "inv-uuid-456"
}
```

### Get Collection Status

```http
GET /api/v1/forensics/collections/{collection_id}
```

### Analyze Artifact

```http
POST /api/v1/forensics/analyze
```

**Request Body:**
```json
{
  "artifact_type": "file",
  "artifact_path": "/evidence/case-123/suspicious.exe",
  "analysis_types": ["static", "sandbox", "yara"]
}
```

---

## Compliance

### Run Audit

```http
POST /api/v1/compliance/audits
```

**Request Body:**
```json
{
  "framework": "NIST_CSF",
  "scope": ["detection", "response"],
  "timeframe": {
    "start": "2024-01-01",
    "end": "2024-01-31"
  }
}
```

### Get Audit Report

```http
GET /api/v1/compliance/audits/{audit_id}/report
```

### List Controls

```http
GET /api/v1/compliance/controls
```

**Query Parameters:**
| Parameter | Type | Description |
|-----------|------|-------------|
| framework | string | NIST_CSF, SOC2, ISO27001, PCI_DSS |
| status | string | compliant, non_compliant, partial |

---

## Agents

### List Agents

```http
GET /api/v1/agents
```

### Get Agent Status

```http
GET /api/v1/agents/{agent_id}/status
```

**Response:**
```json
{
  "id": "detection-agent",
  "name": "Detection Agent",
  "status": "healthy",
  "last_heartbeat": "2024-01-15T10:40:00Z",
  "metrics": {
    "events_processed": 150000,
    "alerts_generated": 45,
    "processing_rate": "2500/min"
  }
}
```

### Agent Health

```http
GET /api/v1/agents/health
```

---

## WebSocket API

Connect to receive real-time updates:

```
wss://api.soc.example.com/ws
```

### Authentication

Send authentication message after connecting:

```json
{
  "type": "auth",
  "token": "your-jwt-token"
}
```

### Subscribe to Channels

```json
{
  "type": "subscribe",
  "channels": ["alerts", "investigations", "agent_status"]
}
```

### Message Types

**New Alert:**
```json
{
  "type": "alert.new",
  "data": {
    "id": "alert-uuid-123",
    "title": "...",
    "severity": "high"
  }
}
```

**Investigation Update:**
```json
{
  "type": "investigation.updated",
  "data": {
    "id": "inv-uuid-456",
    "status": "in_progress"
  }
}
```

**Playbook Progress:**
```json
{
  "type": "playbook.step_completed",
  "data": {
    "execution_id": "exec-uuid-789",
    "step": "step-1",
    "status": "completed"
  }
}
```

---

## Rate Limits

| Endpoint Category | Limit |
|------------------|-------|
| Read operations | 1000/minute |
| Write operations | 100/minute |
| Search/Query | 50/minute |
| Bulk operations | 10/minute |

Rate limit headers:
```
X-RateLimit-Limit: 1000
X-RateLimit-Remaining: 950
X-RateLimit-Reset: 1705312800
```

---

## Error Response Format

```json
{
  "error": {
    "code": "VALIDATION_ERROR",
    "message": "Invalid request parameters",
    "details": [
      {
        "field": "severity",
        "message": "Must be one of: critical, high, medium, low, info"
      }
    ]
  },
  "request_id": "req-uuid-abc123"
}
```
