-- =============================================================================
-- Agentic SOC Platform - PostgreSQL Initialization Script
-- =============================================================================

-- Create extensions
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pgcrypto";
CREATE EXTENSION IF NOT EXISTS "pg_trgm";

-- =============================================================================
-- Core Tables
-- =============================================================================

-- Alerts table
CREATE TABLE IF NOT EXISTS alerts (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    external_id VARCHAR(255) UNIQUE,
    title VARCHAR(500) NOT NULL,
    description TEXT,
    severity VARCHAR(20) NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'informational')),
    status VARCHAR(20) NOT NULL DEFAULT 'new' CHECK (status IN ('new', 'triaged', 'investigating', 'resolved', 'closed', 'false_positive')),
    source VARCHAR(100),
    source_type VARCHAR(50),
    detection_rule_id UUID,
    
    -- Enrichment data
    risk_score DECIMAL(5,2),
    confidence DECIMAL(5,2),
    mitre_tactics TEXT[],
    mitre_techniques TEXT[],
    iocs JSONB DEFAULT '[]'::jsonb,
    
    -- Assignment
    assigned_to UUID,
    assigned_at TIMESTAMP WITH TIME ZONE,
    
    -- Timestamps
    detected_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    acknowledged_at TIMESTAMP WITH TIME ZONE,
    resolved_at TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    
    -- Raw data
    raw_event JSONB,
    enrichment_data JSONB DEFAULT '{}'::jsonb,
    
    -- Investigation link
    investigation_id UUID
);

CREATE INDEX idx_alerts_severity ON alerts(severity);
CREATE INDEX idx_alerts_status ON alerts(status);
CREATE INDEX idx_alerts_detected_at ON alerts(detected_at DESC);
CREATE INDEX idx_alerts_source ON alerts(source);
CREATE INDEX idx_alerts_assigned_to ON alerts(assigned_to);
CREATE INDEX idx_alerts_investigation ON alerts(investigation_id);
CREATE INDEX idx_alerts_iocs ON alerts USING GIN(iocs);

-- Investigations table
CREATE TABLE IF NOT EXISTS investigations (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    title VARCHAR(500) NOT NULL,
    description TEXT,
    status VARCHAR(30) NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'in_progress', 'pending_review', 'closed', 'escalated')),
    priority VARCHAR(20) NOT NULL DEFAULT 'medium' CHECK (priority IN ('critical', 'high', 'medium', 'low')),
    
    -- Classification
    investigation_type VARCHAR(50),
    verdict VARCHAR(30) CHECK (verdict IN ('true_positive', 'false_positive', 'benign', 'inconclusive')),
    
    -- Assignment
    lead_analyst UUID,
    team_members UUID[],
    
    -- Timeline
    started_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    closed_at TIMESTAMP WITH TIME ZONE,
    sla_due_at TIMESTAMP WITH TIME ZONE,
    
    -- Summary
    findings TEXT,
    recommendations TEXT,
    lessons_learned TEXT,
    
    -- Metadata
    tags TEXT[],
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_investigations_status ON investigations(status);
CREATE INDEX idx_investigations_priority ON investigations(priority);
CREATE INDEX idx_investigations_lead ON investigations(lead_analyst);
CREATE INDEX idx_investigations_started ON investigations(started_at DESC);

-- Detection rules table
CREATE TABLE IF NOT EXISTS detection_rules (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    name VARCHAR(255) NOT NULL,
    description TEXT,
    enabled BOOLEAN NOT NULL DEFAULT true,
    
    -- Rule definition
    rule_type VARCHAR(30) NOT NULL CHECK (rule_type IN ('sigma', 'yara', 'kql', 'correlation', 'ml_model', 'custom')),
    rule_content TEXT NOT NULL,
    
    -- Severity and scoring
    severity VARCHAR(20) NOT NULL DEFAULT 'medium',
    base_risk_score DECIMAL(5,2) DEFAULT 50.0,
    
    -- MITRE mapping
    mitre_tactics TEXT[],
    mitre_techniques TEXT[],
    
    -- Performance
    performance_impact VARCHAR(20) DEFAULT 'low' CHECK (performance_impact IN ('low', 'medium', 'high')),
    
    -- Statistics
    last_triggered_at TIMESTAMP WITH TIME ZONE,
    trigger_count INTEGER DEFAULT 0,
    false_positive_count INTEGER DEFAULT 0,
    
    -- Metadata
    author VARCHAR(100),
    version VARCHAR(20) DEFAULT '1.0.0',
    tags TEXT[],
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_rules_enabled ON detection_rules(enabled);
CREATE INDEX idx_rules_type ON detection_rules(rule_type);
CREATE INDEX idx_rules_severity ON detection_rules(severity);

-- Playbooks table
CREATE TABLE IF NOT EXISTS playbooks (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    name VARCHAR(255) NOT NULL,
    description TEXT,
    version VARCHAR(20) DEFAULT '1.0.0',
    enabled BOOLEAN NOT NULL DEFAULT true,
    
    -- Configuration
    category VARCHAR(50),
    trigger_type VARCHAR(30) CHECK (trigger_type IN ('manual', 'alert', 'threshold', 'schedule', 'event', 'api')),
    trigger_conditions JSONB,
    auto_execute BOOLEAN DEFAULT false,
    
    -- Steps
    steps JSONB NOT NULL,
    
    -- Execution settings
    timeout_seconds INTEGER DEFAULT 3600,
    requires_approval BOOLEAN DEFAULT false,
    approval_roles TEXT[],
    
    -- Statistics
    execution_count INTEGER DEFAULT 0,
    success_count INTEGER DEFAULT 0,
    failure_count INTEGER DEFAULT 0,
    avg_execution_time_ms INTEGER,
    
    -- MITRE mapping
    mitre_techniques TEXT[],
    
    -- Metadata
    author VARCHAR(100),
    tags TEXT[],
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_playbooks_enabled ON playbooks(enabled);
CREATE INDEX idx_playbooks_category ON playbooks(category);
CREATE INDEX idx_playbooks_trigger ON playbooks(trigger_type);

-- Playbook executions table
CREATE TABLE IF NOT EXISTS playbook_executions (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    playbook_id UUID NOT NULL REFERENCES playbooks(id),
    
    -- Trigger context
    triggered_by VARCHAR(100),
    trigger_source VARCHAR(50),
    alert_id UUID REFERENCES alerts(id),
    investigation_id UUID REFERENCES investigations(id),
    
    -- Execution state
    status VARCHAR(30) NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'running', 'completed', 'failed', 'cancelled', 'awaiting_approval')),
    current_step INTEGER DEFAULT 0,
    
    -- Input/Output
    input_context JSONB DEFAULT '{}'::jsonb,
    output_data JSONB DEFAULT '{}'::jsonb,
    step_results JSONB DEFAULT '[]'::jsonb,
    
    -- Error tracking
    error_message TEXT,
    error_step INTEGER,
    
    -- Timing
    started_at TIMESTAMP WITH TIME ZONE,
    completed_at TIMESTAMP WITH TIME ZONE,
    execution_time_ms INTEGER,
    
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_executions_playbook ON playbook_executions(playbook_id);
CREATE INDEX idx_executions_status ON playbook_executions(status);
CREATE INDEX idx_executions_alert ON playbook_executions(alert_id);
CREATE INDEX idx_executions_started ON playbook_executions(started_at DESC);

-- Threat intelligence IOCs table
CREATE TABLE IF NOT EXISTS threat_intel_iocs (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    ioc_type VARCHAR(30) NOT NULL CHECK (ioc_type IN ('ip', 'domain', 'url', 'hash_md5', 'hash_sha1', 'hash_sha256', 'email', 'file', 'registry', 'cve')),
    value TEXT NOT NULL,
    
    -- Classification
    threat_type VARCHAR(50),
    confidence VARCHAR(20) DEFAULT 'medium' CHECK (confidence IN ('low', 'medium', 'high', 'confirmed')),
    severity VARCHAR(20) DEFAULT 'medium',
    
    -- Attribution
    threat_actor VARCHAR(100),
    malware_family VARCHAR(100),
    campaign VARCHAR(100),
    
    -- Context
    description TEXT,
    tags TEXT[],
    related_iocs UUID[],
    
    -- Source
    source VARCHAR(100) NOT NULL,
    source_url TEXT,
    source_reference TEXT,
    
    -- Validity
    first_seen TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    last_seen TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMP WITH TIME ZONE,
    is_active BOOLEAN DEFAULT true,
    
    -- Metadata
    raw_data JSONB,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    
    UNIQUE(ioc_type, value, source)
);

CREATE INDEX idx_iocs_type ON threat_intel_iocs(ioc_type);
CREATE INDEX idx_iocs_value ON threat_intel_iocs(value);
CREATE INDEX idx_iocs_value_trgm ON threat_intel_iocs USING GIN(value gin_trgm_ops);
CREATE INDEX idx_iocs_active ON threat_intel_iocs(is_active);
CREATE INDEX idx_iocs_threat_actor ON threat_intel_iocs(threat_actor);
CREATE INDEX idx_iocs_malware ON threat_intel_iocs(malware_family);
CREATE INDEX idx_iocs_source ON threat_intel_iocs(source);
CREATE INDEX idx_iocs_expires ON threat_intel_iocs(expires_at);

-- Assets table
CREATE TABLE IF NOT EXISTS assets (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    hostname VARCHAR(255),
    ip_addresses TEXT[],
    mac_addresses TEXT[],
    
    -- Classification
    asset_type VARCHAR(50) CHECK (asset_type IN ('server', 'workstation', 'laptop', 'network_device', 'iot', 'cloud_instance', 'container', 'virtual_machine', 'mobile', 'other')),
    criticality VARCHAR(20) DEFAULT 'medium' CHECK (criticality IN ('critical', 'high', 'medium', 'low')),
    environment VARCHAR(30) CHECK (environment IN ('production', 'staging', 'development', 'testing', 'dr')),
    
    -- Ownership
    department VARCHAR(100),
    owner VARCHAR(255),
    business_unit VARCHAR(100),
    
    -- Technical details
    os_type VARCHAR(50),
    os_version VARCHAR(100),
    installed_software JSONB DEFAULT '[]'::jsonb,
    
    -- Network
    network_zone VARCHAR(50),
    vlan INTEGER,
    
    -- Security posture
    vulnerability_score DECIMAL(5,2),
    last_vulnerability_scan TIMESTAMP WITH TIME ZONE,
    compliance_status VARCHAR(30),
    
    -- Status
    is_active BOOLEAN DEFAULT true,
    first_seen TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    last_seen TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    
    -- Metadata
    tags TEXT[],
    custom_attributes JSONB DEFAULT '{}'::jsonb,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_assets_hostname ON assets(hostname);
CREATE INDEX idx_assets_ips ON assets USING GIN(ip_addresses);
CREATE INDEX idx_assets_type ON assets(asset_type);
CREATE INDEX idx_assets_criticality ON assets(criticality);
CREATE INDEX idx_assets_active ON assets(is_active);

-- Users table (SOC analysts and system users)
CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    username VARCHAR(100) UNIQUE NOT NULL,
    email VARCHAR(255) UNIQUE NOT NULL,
    full_name VARCHAR(255),
    
    -- Authentication
    password_hash VARCHAR(255),
    api_key_hash VARCHAR(255),
    mfa_enabled BOOLEAN DEFAULT false,
    mfa_secret VARCHAR(100),
    
    -- Role and permissions
    role VARCHAR(30) NOT NULL DEFAULT 'analyst' CHECK (role IN ('admin', 'manager', 'senior_analyst', 'analyst', 'viewer', 'api_user')),
    permissions TEXT[],
    
    -- Status
    is_active BOOLEAN DEFAULT true,
    last_login TIMESTAMP WITH TIME ZONE,
    failed_login_count INTEGER DEFAULT 0,
    locked_until TIMESTAMP WITH TIME ZONE,
    
    -- Preferences
    preferences JSONB DEFAULT '{}'::jsonb,
    notification_settings JSONB DEFAULT '{}'::jsonb,
    
    -- Metadata
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_users_username ON users(username);
CREATE INDEX idx_users_email ON users(email);
CREATE INDEX idx_users_role ON users(role);
CREATE INDEX idx_users_active ON users(is_active);

-- Audit log table
CREATE TABLE IF NOT EXISTS audit_logs (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    
    -- Action details
    action VARCHAR(50) NOT NULL,
    resource_type VARCHAR(50) NOT NULL,
    resource_id UUID,
    
    -- Actor
    user_id UUID REFERENCES users(id),
    username VARCHAR(100),
    ip_address INET,
    user_agent TEXT,
    
    -- Details
    old_value JSONB,
    new_value JSONB,
    details JSONB,
    
    -- Status
    success BOOLEAN DEFAULT true,
    error_message TEXT,
    
    -- Timing
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_audit_action ON audit_logs(action);
CREATE INDEX idx_audit_resource ON audit_logs(resource_type, resource_id);
CREATE INDEX idx_audit_user ON audit_logs(user_id);
CREATE INDEX idx_audit_created ON audit_logs(created_at DESC);

-- =============================================================================
-- Functions and Triggers
-- =============================================================================

-- Update timestamp function
CREATE OR REPLACE FUNCTION update_updated_at_column()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ language 'plpgsql';

-- Apply update triggers
CREATE TRIGGER update_alerts_updated_at BEFORE UPDATE ON alerts
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER update_investigations_updated_at BEFORE UPDATE ON investigations
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER update_detection_rules_updated_at BEFORE UPDATE ON detection_rules
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER update_playbooks_updated_at BEFORE UPDATE ON playbooks
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER update_threat_intel_updated_at BEFORE UPDATE ON threat_intel_iocs
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER update_assets_updated_at BEFORE UPDATE ON assets
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER update_users_updated_at BEFORE UPDATE ON users
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

-- =============================================================================
-- Initial Data
-- =============================================================================

-- Create default admin user (password: change_me_immediately)
INSERT INTO users (username, email, full_name, password_hash, role, is_active)
VALUES (
    'admin',
    'admin@agentic-soc.local',
    'System Administrator',
    crypt('change_me_immediately', gen_salt('bf')),
    'admin',
    true
) ON CONFLICT (username) DO NOTHING;

-- Grant permissions
GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO soc_user;
GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public TO soc_user;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO soc_user;
