-- SentinelAI Database Initialization Script
-- PostgreSQL 15+

-- Create extensions
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- ============================================================================
-- Attack Logs Table (Core)
-- ============================================================================
CREATE TABLE IF NOT EXISTS logs (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    ip_address VARCHAR(45) NOT NULL,
    country VARCHAR(2),
    city VARCHAR(100),
    lat DECIMAL(9,6),
    lng DECIMAL(9,6),
    asn VARCHAR(50),
    isp VARCHAR(200),
    attack_type VARCHAR(50) NOT NULL,
    owasp_category VARCHAR(10),
    severity VARCHAR(20) NOT NULL DEFAULT 'MEDIUM',
    raw_payload TEXT,
    user_agent TEXT,
    endpoint VARCHAR(500),
    http_method VARCHAR(10),
    blocked BOOLEAN DEFAULT TRUE,
    ml_score DECIMAL(5,4),
    rule_matched VARCHAR(50),
    session_id VARCHAR(100),
    response_code INTEGER,
    log_hash VARCHAR(64),
    previous_hash VARCHAR(64),
    is_tor BOOLEAN DEFAULT FALSE,
    is_proxy BOOLEAN DEFAULT FALSE,
    request_id UUID,
    
    -- Indexes
    CONSTRAINT severity_check CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL'))
);

CREATE INDEX IF NOT EXISTS idx_logs_timestamp ON logs(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_logs_ip ON logs(ip_address);
CREATE INDEX IF NOT EXISTS idx_logs_attack_type ON logs(attack_type);
CREATE INDEX IF NOT EXISTS idx_logs_severity ON logs(severity);
CREATE INDEX IF NOT EXISTS idx_logs_owasp ON logs(owasp_category);
CREATE INDEX IF NOT EXISTS idx_logs_endpoint ON logs(endpoint);

-- ============================================================================
-- Blocked IPs Table
-- ============================================================================
CREATE TABLE IF NOT EXISTS blocked_ips (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    ip_address VARCHAR(45) NOT NULL UNIQUE,
    reason VARCHAR(200),
    blocked_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ,
    block_type VARCHAR(20) DEFAULT 'TEMPORARY',
    strike_count INTEGER DEFAULT 0,
    source VARCHAR(50) DEFAULT 'WAF',
    
    CONSTRAINT block_type_check CHECK (block_type IN ('TEMPORARY', 'PERMANENT', 'THREAT_INTEL'))
);

CREATE INDEX IF NOT EXISTS idx_blocked_ips_ip ON blocked_ips(ip_address);
CREATE INDEX IF NOT EXISTS idx_blocked_ips_expires ON blocked_ips(expires_at);

-- ============================================================================
-- Whitelist IPs Table
-- ============================================================================
CREATE TABLE IF NOT EXISTS whitelist_ips (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    ip_address VARCHAR(45) NOT NULL UNIQUE,
    description VARCHAR(200),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_by VARCHAR(100)
);

-- ============================================================================
-- Country Blocks Table
-- ============================================================================
CREATE TABLE IF NOT EXISTS country_blocks (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    country_code VARCHAR(2) NOT NULL UNIQUE,
    country_name VARCHAR(100),
    blocked_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    reason VARCHAR(200)
);

-- ============================================================================
-- ASN Blocks Table
-- ============================================================================
CREATE TABLE IF NOT EXISTS asn_blocks (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    asn VARCHAR(20) NOT NULL UNIQUE,
    organization VARCHAR(200),
    blocked_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    reason VARCHAR(200)
);

-- ============================================================================
-- WAF Rules Table
-- ============================================================================
CREATE TABLE IF NOT EXISTS waf_rules (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    rule_id VARCHAR(50) NOT NULL UNIQUE,
    name VARCHAR(200) NOT NULL,
    description TEXT,
    pattern TEXT NOT NULL,
    attack_type VARCHAR(50) NOT NULL,
    owasp_category VARCHAR(10),
    severity VARCHAR(20) NOT NULL DEFAULT 'MEDIUM',
    targets TEXT[] DEFAULT ARRAY['path', 'query', 'body'],
    enabled BOOLEAN DEFAULT TRUE,
    monitor_only BOOLEAN DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ,
    hit_count INTEGER DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_waf_rules_enabled ON waf_rules(enabled);
CREATE INDEX IF NOT EXISTS idx_waf_rules_attack_type ON waf_rules(attack_type);

-- ============================================================================
-- Virtual Patches Table
-- ============================================================================
CREATE TABLE IF NOT EXISTS virtual_patches (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    patch_id VARCHAR(50) NOT NULL UNIQUE,
    name VARCHAR(200) NOT NULL,
    cve_id VARCHAR(20),
    description TEXT,
    endpoint_pattern VARCHAR(500),
    param_pattern VARCHAR(500),
    payload_pattern TEXT,
    http_methods TEXT[],
    action VARCHAR(20) DEFAULT 'BLOCK',
    severity VARCHAR(20) DEFAULT 'HIGH',
    enabled BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ,
    hit_count INTEGER DEFAULT 0
);

-- ============================================================================
-- Behavioral Events Table
-- ============================================================================
CREATE TABLE IF NOT EXISTS behavioral_events (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    ip_address VARCHAR(45) NOT NULL,
    event_type VARCHAR(50) NOT NULL,
    severity VARCHAR(20) DEFAULT 'MEDIUM',
    details JSONB,
    endpoint VARCHAR(500),
    action_taken VARCHAR(50)
);

CREATE INDEX IF NOT EXISTS idx_behavioral_events_ip ON behavioral_events(ip_address);
CREATE INDEX IF NOT EXISTS idx_behavioral_events_type ON behavioral_events(event_type);
CREATE INDEX IF NOT EXISTS idx_behavioral_events_timestamp ON behavioral_events(timestamp DESC);

-- ============================================================================
-- API Rate Limits Table
-- ============================================================================
CREATE TABLE IF NOT EXISTS api_rate_limits (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    endpoint_pattern VARCHAR(500) NOT NULL,
    requests_per_minute INTEGER DEFAULT 60,
    requests_per_hour INTEGER DEFAULT 1000,
    enabled BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ============================================================================
-- JWT Violations Table
-- ============================================================================
CREATE TABLE IF NOT EXISTS jwt_violations (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    ip_address VARCHAR(45) NOT NULL,
    violation_type VARCHAR(50) NOT NULL,
    token_header TEXT,
    endpoint VARCHAR(500),
    blocked BOOLEAN DEFAULT TRUE
);

-- ============================================================================
-- File Scan Results Table
-- ============================================================================
CREATE TABLE IF NOT EXISTS file_scan_results (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    file_hash VARCHAR(64) NOT NULL,
    file_name VARCHAR(500),
    file_size INTEGER,
    declared_mime VARCHAR(100),
    detected_mime VARCHAR(100),
    is_malicious BOOLEAN DEFAULT FALSE,
    malware_type VARCHAR(100),
    scan_details JSONB,
    ip_address VARCHAR(45),
    endpoint VARCHAR(500)
);

CREATE INDEX IF NOT EXISTS idx_file_scan_hash ON file_scan_results(file_hash);

-- ============================================================================
-- Alerts Table
-- ============================================================================
CREATE TABLE IF NOT EXISTS alerts (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    alert_type VARCHAR(50) NOT NULL,
    severity VARCHAR(20) NOT NULL,
    title VARCHAR(200) NOT NULL,
    message TEXT,
    ip_address VARCHAR(45),
    log_id UUID REFERENCES logs(id),
    channel VARCHAR(50),
    delivery_status VARCHAR(20) DEFAULT 'PENDING',
    delivered_at TIMESTAMPTZ,
    error_message TEXT
);

CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(delivery_status);

-- ============================================================================
-- Honeypot Hits Table
-- ============================================================================
CREATE TABLE IF NOT EXISTS honeypot_hits (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    ip_address VARCHAR(45) NOT NULL,
    endpoint VARCHAR(500) NOT NULL,
    http_method VARCHAR(10),
    headers JSONB,
    body TEXT,
    user_agent TEXT,
    country VARCHAR(2),
    blocked BOOLEAN DEFAULT TRUE,
    alert_sent BOOLEAN DEFAULT FALSE
);

CREATE INDEX IF NOT EXISTS idx_honeypot_hits_ip ON honeypot_hits(ip_address);
CREATE INDEX IF NOT EXISTS idx_honeypot_hits_endpoint ON honeypot_hits(endpoint);

-- ============================================================================
-- Honeypot Canary Tokens Table
-- ============================================================================
CREATE TABLE IF NOT EXISTS honeypot_canary_tokens (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    token_type VARCHAR(50) NOT NULL,
    token_value VARCHAR(500) NOT NULL,
    description VARCHAR(200),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_triggered_at TIMESTAMPTZ,
    trigger_count INTEGER DEFAULT 0
);

-- ============================================================================
-- Users Table (Dashboard RBAC)
-- ============================================================================
CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    email VARCHAR(255) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    full_name VARCHAR(200),
    role VARCHAR(50) NOT NULL DEFAULT 'VIEWER',
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_login TIMESTAMPTZ,
    
    CONSTRAINT role_check CHECK (role IN ('ADMIN', 'SECURITY_ANALYST', 'VIEWER'))
);

-- ============================================================================
-- Report History Table
-- ============================================================================
CREATE TABLE IF NOT EXISTS report_history (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_by UUID REFERENCES users(id),
    report_type VARCHAR(50) DEFAULT 'SECURITY',
    date_range_start DATE,
    date_range_end DATE,
    file_path VARCHAR(500),
    file_size INTEGER,
    status VARCHAR(20) DEFAULT 'GENERATING'
);

-- ============================================================================
-- Threat Intel Cache Table
-- ============================================================================
CREATE TABLE IF NOT EXISTS threat_intel_cache (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    ip_address VARCHAR(45) NOT NULL,
    source VARCHAR(50) NOT NULL,
    abuse_score INTEGER,
    is_tor BOOLEAN DEFAULT FALSE,
    is_vpn BOOLEAN DEFAULT FALSE,
    is_proxy BOOLEAN DEFAULT FALSE,
    is_datacenter BOOLEAN DEFAULT FALSE,
    country VARCHAR(2),
    isp VARCHAR(200),
    fetched_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ,
    raw_data JSONB,
    
    UNIQUE(ip_address, source)
);

CREATE INDEX IF NOT EXISTS idx_threat_intel_ip ON threat_intel_cache(ip_address);
CREATE INDEX IF NOT EXISTS idx_threat_intel_expires ON threat_intel_cache(expires_at);

-- ============================================================================
-- ML Model Versions Table
-- ============================================================================
CREATE TABLE IF NOT EXISTS ml_model_versions (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    version VARCHAR(50) NOT NULL,
    trained_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    training_samples INTEGER,
    precision DECIMAL(5,4),
    recall DECIMAL(5,4),
    f1_score DECIMAL(5,4),
    model_path VARCHAR(500),
    is_active BOOLEAN DEFAULT FALSE
);

-- ============================================================================
-- OWASP Compliance Log Table
-- ============================================================================
CREATE TABLE IF NOT EXISTS owasp_compliance_log (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    category VARCHAR(10) NOT NULL,
    category_name VARCHAR(100),
    status VARCHAR(20) DEFAULT 'COVERED',
    last_detection TIMESTAMPTZ,
    detection_count INTEGER DEFAULT 0,
    
    CONSTRAINT owasp_status_check CHECK (status IN ('COVERED', 'PARTIAL', 'NOT_COVERED'))
);

-- Insert OWASP categories
INSERT INTO owasp_compliance_log (category, category_name, status) VALUES
    ('A01', 'Broken Access Control', 'COVERED'),
    ('A02', 'Cryptographic Failures', 'COVERED'),
    ('A03', 'Injection', 'COVERED'),
    ('A04', 'Insecure Design', 'COVERED'),
    ('A05', 'Security Misconfiguration', 'COVERED'),
    ('A06', 'Vulnerable Components', 'COVERED'),
    ('A07', 'Auth Failures', 'COVERED'),
    ('A08', 'Software Integrity Failures', 'COVERED'),
    ('A09', 'Logging Failures', 'COVERED'),
    ('A10', 'SSRF', 'COVERED')
ON CONFLICT DO NOTHING;

-- ============================================================================
-- Settings Table
-- ============================================================================
CREATE TABLE IF NOT EXISTS settings (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    key VARCHAR(100) NOT NULL UNIQUE,
    value TEXT,
    description VARCHAR(500),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

-- Insert default settings
INSERT INTO settings (key, value, description) VALUES
    ('waf_mode', 'BLOCK', 'WAF operation mode: BLOCK, MONITOR, CHALLENGE'),
    ('latency_budget_ms', '5', 'Maximum WAF processing time in milliseconds'),
    ('rate_limit_requests', '100', 'Default rate limit per IP per minute'),
    ('strike_threshold_temp', '3', 'Strikes before temporary block'),
    ('strike_threshold_permanent', '10', 'Strikes before permanent block'),
    ('temp_block_duration', '3600', 'Temporary block duration in seconds'),
    ('ml_enabled', 'true', 'Enable ML anomaly detection'),
    ('honeypot_enabled', 'true', 'Enable honeypot traps'),
    ('threat_intel_enabled', 'true', 'Enable threat intelligence checks'),
    ('alert_telegram_enabled', 'false', 'Enable Telegram alerts'),
    ('alert_email_enabled', 'false', 'Enable email alerts'),
    ('log_retention_days', '90', 'Log retention period in days')
ON CONFLICT DO NOTHING;

-- ============================================================================
-- Create default admin user (password: admin123 - CHANGE IN PRODUCTION!)
-- ============================================================================
INSERT INTO users (email, password_hash, full_name, role) VALUES
    ('admin@sentinelai.local', '$2b$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/X4.rQHOvDaYcJNVwi', 'Admin User', 'ADMIN')
ON CONFLICT DO NOTHING;

-- ============================================================================
-- Grants (adjust for your DB user)
-- ============================================================================
-- GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO sentinel;
-- GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public TO sentinel;
