-- ============================================================================
-- COMPREHENSIVE POSTGRESQL SCHEMA FOR NDR ANOMALY DETECTION SYSTEM
-- ============================================================================
-- Purpose: Complete migration schema combining:
--   1. Client's existing SQLite database (11 tables)
--   2. ML models storage (Isolation Forest + SLIPS SVM)
--   3. Detection results & anomalies (40+ use cases)
--   4. Configuration management (config.json, comprehensive_thresholds.json)
--   5. Rules management (merged rules.json + rules.yaml)
--   6. RBAC, audit logs, notifications, auto-retraining
-- ============================================================================
-- PostgreSQL Version: 14+
-- Compatible with: Python 3.13, psycopg2-binary 2.9.9, SQLAlchemy 2.0.23
-- ============================================================================

-- Enable required extensions
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pg_trgm";  -- For text search optimization

-- ============================================================================
-- SECTION 1: CLIENT'S EXISTING TABLES (FROM SQLITE)
-- ============================================================================
-- These tables preserve the client's existing schema with enhancements
-- ============================================================================

-- ============================================================================
-- 1.1 ALERTS (Client's existing table - ENHANCED)
-- ============================================================================
CREATE TABLE alerts (
    id SERIAL PRIMARY KEY,
    ts TIMESTAMP WITH TIME ZONE NOT NULL,
    protocol VARCHAR(20),
    rule_id VARCHAR(100),
    severity VARCHAR(20) CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    orig_h INET NOT NULL,
    resp_h INET NOT NULL,
    resp_p INTEGER CHECK (resp_p >= 0 AND resp_p <= 65535),
    extra_json JSONB,
    is_whitelisted INTEGER DEFAULT 0 CHECK (is_whitelisted IN (0, 1)),
    source VARCHAR(100),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_alerts_pair ON alerts(orig_h, resp_h, resp_p);
CREATE INDEX idx_alerts_rule ON alerts(rule_id, ts);
CREATE INDEX idx_alerts_ts ON alerts(ts DESC);
CREATE INDEX idx_alerts_severity ON alerts(severity);
CREATE INDEX idx_alerts_whitelisted ON alerts(is_whitelisted) WHERE is_whitelisted = 0;
CREATE INDEX idx_alerts_extra_json ON alerts USING GIN (extra_json);

COMMENT ON TABLE alerts IS 'Security alerts from rule-based detection';
COMMENT ON COLUMN alerts.extra_json IS 'Additional metadata in JSON format';

-- ============================================================================
-- 1.2 ALERTS_ML (Client's existing table - ENHANCED)
-- ============================================================================
CREATE TABLE alerts_ml (
    id SERIAL PRIMARY KEY,
    ts TIMESTAMP WITH TIME ZONE NOT NULL,
    protocol VARCHAR(20),
    orig_h INET NOT NULL,
    resp_h INET NOT NULL,
    resp_p INTEGER CHECK (resp_p >= 0 AND resp_p <= 65535),
    score_if DOUBLE PRECISION,  -- Isolation Forest score
    score_svm DOUBLE PRECISION, -- SLIPS One-Class SVM score
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_alerts_ml_ts ON alerts_ml(ts DESC);
CREATE INDEX idx_alerts_ml_scores ON alerts_ml(score_if, score_svm);
CREATE INDEX idx_alerts_ml_pair ON alerts_ml(orig_h, resp_h, resp_p);

COMMENT ON TABLE alerts_ml IS 'Machine learning anomaly alerts (IF + SLIPS)';

-- ============================================================================
-- 1.3 CONN_PAIRS (Client's existing table - ENHANCED)
-- ============================================================================
CREATE TABLE conn_pairs (
    id SERIAL PRIMARY KEY,
    orig_h INET NOT NULL,
    resp_h INET NOT NULL,
    resp_p INTEGER CHECK (resp_p >= 0 AND resp_p <= 65535),
    ts TIMESTAMP WITH TIME ZONE NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_conn_pairs ON conn_pairs(orig_h, resp_h);
CREATE INDEX idx_conn_pairs_ts ON conn_pairs(ts DESC);
CREATE INDEX idx_conn_pairs_port ON conn_pairs(resp_p);

COMMENT ON TABLE conn_pairs IS 'Tracks unique connection pairs between hosts';

-- ============================================================================
-- 1.4 CONN_USED (Client's existing table - ENHANCED)
-- ============================================================================
CREATE TABLE conn_used (
    id SERIAL PRIMARY KEY,
    orig_h INET NOT NULL,
    resp_ip INET NOT NULL,
    resp_p INTEGER CHECK (resp_p >= 0 AND resp_p <= 65535),
    ts TIMESTAMP WITH TIME ZONE NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_conn_used ON conn_used(orig_h, resp_ip);
CREATE INDEX idx_conn_used_ts ON conn_used(ts DESC);

COMMENT ON TABLE conn_used IS 'Tracks actively used connections';

-- ============================================================================
-- 1.5 DNS_ANSWERS (Client's table - FIXED WITH dns_request COLUMN)
-- ============================================================================
CREATE TABLE dns_answers (
    id SERIAL PRIMARY KEY,
    orig_h INET NOT NULL,
    dns_request VARCHAR(255),  -- 🆕 ADDED per client requirement (e.g., "google.com")
    answer_ip INET NOT NULL,
    ts TIMESTAMP WITH TIME ZONE NOT NULL,
    qtype VARCHAR(20),  -- Query type (A, AAAA, MX, PTR, etc.)
    ttl INTEGER,        -- Time-to-live
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_dns_answers ON dns_answers(orig_h, answer_ip);
CREATE INDEX idx_dns_answers_ts ON dns_answers(ts DESC);
CREATE INDEX idx_dns_answers_request ON dns_answers(dns_request);  -- 🆕 NEW INDEX
CREATE INDEX idx_dns_answers_request_trgm ON dns_answers USING GIN (dns_request gin_trgm_ops);

COMMENT ON TABLE dns_answers IS 'DNS query responses with domain names';
COMMENT ON COLUMN dns_answers.dns_request IS 'Domain name queried (e.g., google.com)';

-- ============================================================================
-- 1.6 RULE_STATS (Client's existing table - ENHANCED)
-- ============================================================================
CREATE TABLE rule_stats (
    rule_id VARCHAR(100) NOT NULL,
    scope VARCHAR(100) NOT NULL,
    wkey VARCHAR(50) NOT NULL,
    day VARCHAR(20) NOT NULL,
    hits INTEGER DEFAULT 0,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (rule_id, scope, wkey, day)
);

CREATE INDEX idx_rule_stats_hits ON rule_stats(hits DESC);
CREATE INDEX idx_rule_stats_day ON rule_stats(day);

COMMENT ON TABLE rule_stats IS 'Statistical tracking of rule hits over time';

-- ============================================================================
-- 1.7 RULE_WHITELIST (Client's existing table - ENHANCED)
-- ============================================================================
CREATE TABLE rule_whitelist (
    rule_id VARCHAR(100) NOT NULL,
    scope VARCHAR(100) NOT NULL,
    wkey VARCHAR(50) NOT NULL,
    created_ts TIMESTAMP WITH TIME ZONE NOT NULL,
    expires_ts TIMESTAMP WITH TIME ZONE NOT NULL,
    hits INTEGER DEFAULT 0,
    reason TEXT,
    created_by UUID,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (rule_id, scope, wkey, created_ts, expires_ts, hits)
);

CREATE INDEX idx_rule_whitelist_expires ON rule_whitelist(expires_ts);
CREATE INDEX idx_rule_whitelist_active ON rule_whitelist(expires_ts) WHERE expires_ts > CURRENT_TIMESTAMP;

COMMENT ON TABLE rule_whitelist IS 'Whitelisted rules with expiration';

-- ============================================================================
-- 1.8 SEEN_PAIRS (Client's existing table - ENHANCED)
-- ============================================================================
CREATE TABLE seen_pairs (
    orig_h INET NOT NULL,
    resp_h INET NOT NULL,
    resp_p INTEGER CHECK (resp_p >= 0 AND resp_p <= 65535),
    proto VARCHAR(10) NOT NULL,
    first_seen TIMESTAMP WITH TIME ZONE NOT NULL,
    last_seen TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    connection_count INTEGER DEFAULT 1,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (orig_h, resp_h, resp_p, proto)
);

CREATE INDEX idx_seen_pairs_first_seen ON seen_pairs(first_seen);
CREATE INDEX idx_seen_pairs_last_seen ON seen_pairs(last_seen DESC);

COMMENT ON TABLE seen_pairs IS 'First-seen tracking for connection pairs by protocol';

-- ============================================================================
-- 1.9 SMTP_FAILS (Client's existing table - ENHANCED)
-- ============================================================================
CREATE TABLE smtp_fails (
    id SERIAL PRIMARY KEY,
    orig_h INET NOT NULL,
    resp_h INET NOT NULL,
    ts TIMESTAMP WITH TIME ZONE NOT NULL,
    failure_reason TEXT,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_smtp_fails ON smtp_fails(orig_h, resp_h);
CREATE INDEX idx_smtp_fails_ts ON smtp_fails(ts DESC);

COMMENT ON TABLE smtp_fails IS 'SMTP connection failure tracking';

-- ============================================================================
-- 1.10 SSH_VERSIONS (Client's existing table - ENHANCED)
-- ============================================================================
CREATE TABLE ssh_versions (
    id SERIAL PRIMARY KEY,
    host VARCHAR(255) NOT NULL,
    peer VARCHAR(255) NOT NULL,
    version VARCHAR(100),
    first_seen TIMESTAMP WITH TIME ZONE NOT NULL,
    last_seen TIMESTAMP WITH TIME ZONE NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(host, peer, version)
);

CREATE INDEX idx_ssh_versions ON ssh_versions(host, peer);
CREATE INDEX idx_ssh_versions_version ON ssh_versions(version);
CREATE INDEX idx_ssh_versions_last_seen ON ssh_versions(last_seen DESC);

COMMENT ON TABLE ssh_versions IS 'SSH version tracking for host pairs';

-- ============================================================================
-- 1.11 TLS_SEEN (Client's existing table - ENHANCED)
-- ============================================================================
CREATE TABLE tls_seen (
    id SERIAL PRIMARY KEY,
    orig_h INET NOT NULL,
    resp_h INET NOT NULL,
    resp_p INTEGER CHECK (resp_p >= 0 AND resp_p <= 65535),
    ts TIMESTAMP WITH TIME ZONE NOT NULL,
    server_name VARCHAR(255),  -- SNI
    ja3_hash VARCHAR(64),      -- JA3 fingerprint
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_tls_seen_pair ON tls_seen(orig_h, resp_h);
CREATE INDEX idx_tls_seen_port ON tls_seen(resp_p);
CREATE INDEX idx_tls_seen_ts ON tls_seen(ts DESC);
CREATE INDEX idx_tls_seen_ja3 ON tls_seen(ja3_hash) WHERE ja3_hash IS NOT NULL;

COMMENT ON TABLE tls_seen IS 'TLS/SSL connection tracking with JA3 fingerprints';

-- ============================================================================
-- SECTION 2: TRAINED MODELS STORAGE
-- ============================================================================

-- ============================================================================
-- 2.1 TRAINED_MODELS
-- ============================================================================
CREATE TABLE trained_models (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    protocol VARCHAR(100) NOT NULL,
    model_type VARCHAR(50) NOT NULL CHECK (model_type IN ('isolation_forest', 'slips_ocsvm')),
    model_binary BYTEA NOT NULL,  -- Pickled model
    version INTEGER DEFAULT 1,
    training_timestamp TIMESTAMP WITH TIME ZONE NOT NULL,
    training_samples INTEGER,
    test_samples INTEGER,
    features_count INTEGER,
    feature_names JSONB,  -- Array of feature names
    contamination DECIMAL(5,4),
    anomaly_rate DECIMAL(5,2),
    score_mean DECIMAL(10,6),
    score_std DECIMAL(10,6),
    score_min DECIMAL(10,6),
    score_max DECIMAL(10,6),
    score_percentiles JSONB,  -- {p25, p50, p75, p95, p99}
    status VARCHAR(50) DEFAULT 'active' CHECK (status IN ('active', 'archived', 'training', 'failed')),
    metadata JSONB,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(protocol, model_type, version)
);

CREATE INDEX idx_trained_models_protocol ON trained_models(protocol);
CREATE INDEX idx_trained_models_status ON trained_models(status);
CREATE INDEX idx_trained_models_version ON trained_models(protocol, version DESC);

COMMENT ON TABLE trained_models IS 'ML model binaries and metadata (IF + SLIPS)';

-- ============================================================================
-- 2.2 MODEL_SCALERS
-- ============================================================================
CREATE TABLE model_scalers (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    protocol VARCHAR(100) NOT NULL UNIQUE,
    scaler_binary BYTEA NOT NULL,  -- Pickled StandardScaler
    version INTEGER DEFAULT 1,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

COMMENT ON TABLE model_scalers IS 'Feature scalers for ML models';

-- ============================================================================
-- SECTION 3: DETECTION RESULTS & ANOMALIES
-- ============================================================================

-- ============================================================================
-- 3.1 ANOMALIES (Main anomaly detection results table)
-- ============================================================================
CREATE TABLE anomalies (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    timestamp TIMESTAMP WITH TIME ZONE NOT NULL,
    protocol VARCHAR(100) NOT NULL,

    -- Connection details
    source_ip INET,
    dest_ip INET,
    source_port INTEGER,
    dest_port INTEGER,

    -- Detection information
    detection_method VARCHAR(50) NOT NULL CHECK (detection_method IN ('ml', 'rule_based', 'ml_both', 'hybrid')),
    anomaly_type VARCHAR(100) NOT NULL,  -- e.g., 'long_connection', 'dga', 'data_exfiltration'
    severity VARCHAR(20) NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),

    -- ML scores (if ML detection)
    if_score DECIMAL(10,6),
    slips_score DECIMAL(10,6),

    -- Rule-based reasons
    rule_reasons JSONB,

    -- Explanations
    explanation TEXT,
    shap_explanation JSONB,
    lime_explanation JSONB,

    -- Raw data
    raw_log_data JSONB,

    -- False positive handling
    is_whitelisted BOOLEAN DEFAULT FALSE,
    whitelist_reason TEXT,
    is_false_positive BOOLEAN DEFAULT FALSE,
    false_positive_reason TEXT,
    marked_by UUID,
    marked_at TIMESTAMP WITH TIME ZONE,

    -- Frequency tracking
    frequency_24h INTEGER DEFAULT 1,
    frequency_48h INTEGER DEFAULT 1,
    frequency_7d INTEGER DEFAULT 1,

    -- File information
    source_file VARCHAR(500),
    line_number INTEGER,

    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_anomalies_timestamp ON anomalies(timestamp DESC);
CREATE INDEX idx_anomalies_protocol ON anomalies(protocol);
CREATE INDEX idx_anomalies_source_ip ON anomalies(source_ip);
CREATE INDEX idx_anomalies_dest_ip ON anomalies(dest_ip);
CREATE INDEX idx_anomalies_type ON anomalies(anomaly_type);
CREATE INDEX idx_anomalies_severity ON anomalies(severity);
CREATE INDEX idx_anomalies_detection_method ON anomalies(detection_method);
CREATE INDEX idx_anomalies_false_positive ON anomalies(is_false_positive);
CREATE INDEX idx_anomalies_active ON anomalies(timestamp, is_false_positive) WHERE is_false_positive = FALSE;

COMMENT ON TABLE anomalies IS 'All detected anomalies from rule-based and ML detection';

-- ============================================================================
-- 3.2 HEURISTIC_DETECTIONS (For 40+ specific use cases)
-- ============================================================================
CREATE TABLE heuristic_detections (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    detection_type VARCHAR(100) NOT NULL,  -- Maps to job post requirements
    timestamp TIMESTAMP WITH TIME ZONE NOT NULL,
    source_ip INET,
    dest_ip INET,
    protocol VARCHAR(50),
    details JSONB NOT NULL,  -- Specific details for each detection type
    severity VARCHAR(20) NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    is_suppressed BOOLEAN DEFAULT FALSE,
    suppression_reason TEXT,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_heuristic_type ON heuristic_detections(detection_type);
CREATE INDEX idx_heuristic_timestamp ON heuristic_detections(timestamp DESC);
CREATE INDEX idx_heuristic_source_ip ON heuristic_detections(source_ip);
CREATE INDEX idx_heuristic_suppressed ON heuristic_detections(is_suppressed);

COMMENT ON TABLE heuristic_detections IS 'Specific heuristic detection results (40+ use cases from job post)';
COMMENT ON COLUMN heuristic_detections.detection_type IS 'One of: long_connections, ssh_success, no_dns_resolution, dns_never_used, unknown_ports, data_exfiltration, malicious_ja3, port_zero, multiple_reconnections, self_signed_certs, invalid_certs, port_scans, address_scans, password_guessing, dga, connection_to_multiple_ports, malicious_ssl_certs, young_domains, bad_smtp_logins, smtp_bruteforce, dns_arpa_scans, multiple_ssh_versions, incompatible_cn, weird_http_methods, non_ssl_443, private_ips, private_ips_outside_local, high_entropy_dns_txt, devices_changing_ips, gre_tunnels, gre_tunnel_scan, ssh_version_changing, invalid_dns_resolutions, zero_day';

-- ============================================================================
-- SECTION 4: CONFIGURATION MANAGEMENT
-- ============================================================================

-- ============================================================================
-- 4.1 CONFIGURATIONS (Store config.json and comprehensive_thresholds.json)
-- ============================================================================
CREATE TABLE configurations (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    config_key VARCHAR(255) UNIQUE NOT NULL,  -- e.g., 'ml_thresholds', 'whitelists', 'protocols'
    config_value JSONB NOT NULL,
    description TEXT,
    config_type VARCHAR(50) DEFAULT 'general',  -- 'general', 'ml', 'detection', 'network'
    is_editable BOOLEAN DEFAULT TRUE,
    version INTEGER DEFAULT 1,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_by UUID
);

CREATE INDEX idx_config_key ON configurations(config_key);
CREATE INDEX idx_config_type ON configurations(config_type);

COMMENT ON TABLE configurations IS 'System configurations (config.json, comprehensive_thresholds.json)';

-- ============================================================================
-- 4.2 CONFIGURATION_HISTORY (Audit trail)
-- ============================================================================
CREATE TABLE configuration_history (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    config_id UUID REFERENCES configurations(id) ON DELETE CASCADE,
    config_key VARCHAR(255) NOT NULL,
    old_value JSONB,
    new_value JSONB,
    changed_by UUID,
    changed_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    change_reason TEXT
);

CREATE INDEX idx_config_history_config_id ON configuration_history(config_id);
CREATE INDEX idx_config_history_timestamp ON configuration_history(changed_at DESC);

-- ============================================================================
-- SECTION 5: RULES MANAGEMENT (Merged rules.json + rules.yaml)
-- ============================================================================

-- ============================================================================
-- 5.1 DETECTION_RULES (Unified storage for all rules)
-- ============================================================================
CREATE TABLE detection_rules (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    rule_name VARCHAR(255) NOT NULL,  -- Can be duplicate across protocols
    rule_id VARCHAR(100) UNIQUE NOT NULL,  -- e.g., 'long_connections', 'dga_like_queries'
    protocol VARCHAR(100),
    rule_type VARCHAR(50) NOT NULL,  -- 'heuristic', 'threshold', 'behavior', 'ml', 'row', 'builtin'
    description TEXT,

    -- Rule definition (from rules.json + rules.yaml)
    conditions JSONB NOT NULL,  -- Array of conditions
    action VARCHAR(50) DEFAULT 'alert' CHECK (action IN ('alert', 'suppress', 'log')),
    severity VARCHAR(20) DEFAULT 'medium' CHECK (severity IN ('low', 'medium', 'high', 'critical')),

    -- Additional fields from rules.yaml
    whitelist_scope VARCHAR(50),  -- e.g., 'pair_proto'
    params JSONB,  -- Parameters like thresholds, windows

    -- Metadata
    enabled BOOLEAN DEFAULT TRUE,
    priority INTEGER DEFAULT 5,
    tags JSONB,
    reference_urls JSONB,

    -- Usage tracking
    hit_count INTEGER DEFAULT 0,
    last_hit TIMESTAMP WITH TIME ZONE,

    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    created_by UUID,
    updated_by UUID
);

CREATE INDEX idx_detection_rules_protocol ON detection_rules(protocol);
CREATE INDEX idx_detection_rules_enabled ON detection_rules(enabled);
CREATE INDEX idx_detection_rules_type ON detection_rules(rule_type);
CREATE INDEX idx_detection_rules_rule_id ON detection_rules(rule_id);

COMMENT ON TABLE detection_rules IS 'Unified rule storage (merged rules.json + rules.yaml)';

-- ============================================================================
-- 5.2 RULE_PARAMETERS (From rules.yaml params section)
-- ============================================================================
CREATE TABLE rule_parameters (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    param_key VARCHAR(100) UNIQUE NOT NULL,
    param_value TEXT NOT NULL,
    param_type VARCHAR(50),  -- 'integer', 'float', 'boolean', 'string', 'array'
    description TEXT,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

COMMENT ON TABLE rule_parameters IS 'Global rule parameters from rules.yaml';

-- ============================================================================
-- SECTION 6: WHITELISTS & EXCLUSIONS
-- ============================================================================

-- ============================================================================
-- 6.1 WHITELISTS
-- ============================================================================
CREATE TABLE whitelists (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    whitelist_type VARCHAR(50) NOT NULL CHECK (whitelist_type IN ('ip', 'domain', 'user_agent', 'service', 'query_pattern', 'ja3_hash', 'ssl_cert')),
    value TEXT NOT NULL,
    pattern_type VARCHAR(20) DEFAULT 'exact' CHECK (pattern_type IN ('exact', 'wildcard', 'regex', 'cidr')),
    protocol VARCHAR(100),
    reason TEXT,
    enabled BOOLEAN DEFAULT TRUE,
    expires_at TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    created_by UUID,
    UNIQUE(whitelist_type, value, protocol)
);

CREATE INDEX idx_whitelist_type ON whitelists(whitelist_type);
CREATE INDEX idx_whitelist_enabled ON whitelists(enabled);
CREATE INDEX idx_whitelist_protocol ON whitelists(protocol);
CREATE INDEX idx_whitelist_expires ON whitelists(expires_at) WHERE expires_at IS NOT NULL;

COMMENT ON TABLE whitelists IS 'Whitelisted IPs, domains, services, patterns';

-- ============================================================================
-- SECTION 7: NETWORK STATISTICS (For Dashboard)
-- ============================================================================

-- ============================================================================
-- 7.1 ACTIVE_HOSTS
-- ============================================================================
CREATE TABLE active_hosts (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    ip_address INET NOT NULL UNIQUE,
    hostname VARCHAR(255),
    mac_address VARCHAR(17),
    first_seen TIMESTAMP WITH TIME ZONE NOT NULL,
    last_seen TIMESTAMP WITH TIME ZONE NOT NULL,
    connection_count INTEGER DEFAULT 1,
    protocols_used JSONB,
    ports_used JSONB,
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_active_hosts_ip ON active_hosts(ip_address);
CREATE INDEX idx_active_hosts_last_seen ON active_hosts(last_seen DESC);
CREATE INDEX idx_active_hosts_active ON active_hosts(is_active) WHERE is_active = TRUE;

COMMENT ON TABLE active_hosts IS 'Active hosts in network (24h tracking)';

-- ============================================================================
-- 7.2 NETWORK_STATISTICS
-- ============================================================================
CREATE TABLE network_statistics (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    timestamp TIMESTAMP WITH TIME ZONE NOT NULL,
    metric_type VARCHAR(100) NOT NULL,  -- 'ports', 'protocols', 'connections', 'anomaly_rate'
    metric_data JSONB NOT NULL,
    time_window VARCHAR(20) NOT NULL,  -- '24h', '48h', '7d'
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_network_stats_timestamp ON network_statistics(timestamp DESC);
CREATE INDEX idx_network_stats_metric_type ON network_statistics(metric_type);
CREATE INDEX idx_network_stats_window ON network_statistics(time_window);

COMMENT ON TABLE network_statistics IS 'Dashboard statistics (ports, protocols, connections)';

-- ============================================================================
-- SECTION 8: USER MANAGEMENT & RBAC
-- ============================================================================

-- ============================================================================
-- 8.1 USERS
-- ============================================================================
CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    username VARCHAR(255) UNIQUE NOT NULL,
    email VARCHAR(255) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    role VARCHAR(50) NOT NULL CHECK (role IN ('admin', 'analyst')),
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    last_login TIMESTAMP WITH TIME ZONE
);

CREATE INDEX idx_users_username ON users(username);
CREATE INDEX idx_users_email ON users(email);
CREATE INDEX idx_users_role ON users(role);

COMMENT ON TABLE users IS 'User accounts with RBAC';

-- ============================================================================
-- 8.2 AUDIT_LOGS
-- ============================================================================
CREATE TABLE audit_logs (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID REFERENCES users(id),
    action VARCHAR(100) NOT NULL,  -- 'login', 'logout', 'create', 'update', 'delete', 'retrain'
    resource_type VARCHAR(100),  -- 'model', 'rule', 'config', 'whitelist'
    resource_id UUID,
    ip_address INET,
    user_agent TEXT,
    details JSONB,
    timestamp TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_audit_user ON audit_logs(user_id);
CREATE INDEX idx_audit_action ON audit_logs(action);
CREATE INDEX idx_audit_timestamp ON audit_logs(timestamp DESC);
CREATE INDEX idx_audit_resource ON audit_logs(resource_type, resource_id);

COMMENT ON TABLE audit_logs IS 'Audit trail for all system actions';

-- ============================================================================
-- SECTION 9: NOTIFICATIONS (Syslog & Webhooks)
-- ============================================================================

-- ============================================================================
-- 9.1 NOTIFICATION_CONFIGS
-- ============================================================================
CREATE TABLE notification_configs (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    config_type VARCHAR(50) NOT NULL CHECK (config_type IN ('syslog', 'webhook')),
    name VARCHAR(255) NOT NULL,
    enabled BOOLEAN DEFAULT TRUE,

    -- Syslog specific
    syslog_host VARCHAR(255),
    syslog_port INTEGER,
    syslog_protocol VARCHAR(10) CHECK (syslog_protocol IN ('UDP', 'TCP', 'TLS')),
    syslog_facility INTEGER,

    -- Webhook specific
    webhook_url TEXT,
    webhook_method VARCHAR(10) DEFAULT 'POST',
    webhook_headers JSONB,
    webhook_auth JSONB,

    -- Filtering
    min_severity VARCHAR(20),
    protocols_filter JSONB,

    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_notification_type ON notification_configs(config_type);
CREATE INDEX idx_notification_enabled ON notification_configs(enabled);

COMMENT ON TABLE notification_configs IS 'Syslog and webhook notification configurations';

-- ============================================================================
-- SECTION 10: AUTO-RETRAINING TRACKING
-- ============================================================================

-- ============================================================================
-- 10.1 RETRAIN_JOBS
-- ============================================================================
CREATE TABLE retrain_jobs (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    protocol VARCHAR(100),
    job_type VARCHAR(50) DEFAULT 'scheduled' CHECK (job_type IN ('scheduled', 'manual', 'drift_detected')),
    status VARCHAR(50) DEFAULT 'pending' CHECK (status IN ('pending', 'running', 'completed', 'failed')),
    started_at TIMESTAMP WITH TIME ZONE,
    completed_at TIMESTAMP WITH TIME ZONE,
    error_message TEXT,
    metrics JSONB,
    triggered_by UUID REFERENCES users(id),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_retrain_protocol ON retrain_jobs(protocol);
CREATE INDEX idx_retrain_status ON retrain_jobs(status);
CREATE INDEX idx_retrain_timestamp ON retrain_jobs(created_at DESC);

COMMENT ON TABLE retrain_jobs IS 'Auto-retraining job tracking';

-- ============================================================================
-- SECTION 11: FILE POSITIONS TRACKING (For Live Detection)
-- ============================================================================

-- ============================================================================
-- 11.1 FILE_POSITIONS
-- ============================================================================
CREATE TABLE file_positions (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    file_path TEXT UNIQUE NOT NULL,
    last_position BIGINT DEFAULT 0,
    file_size BIGINT,
    last_modified TIMESTAMP WITH TIME ZONE,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_file_positions_path ON file_positions(file_path);

COMMENT ON TABLE file_positions IS 'Tracks file read positions for live detection';

-- ============================================================================
-- SECTION 12: TRAINING & DETECTION LOGS
-- ============================================================================

-- ============================================================================
-- 12.1 TRAINING_LOGS
-- ============================================================================
CREATE TABLE training_logs (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    session_id UUID DEFAULT uuid_generate_v4(),
    protocol VARCHAR(100),
    log_level VARCHAR(20) CHECK (log_level IN ('DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL')),
    message TEXT NOT NULL,
    metadata JSONB,
    timestamp TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_training_logs_session ON training_logs(session_id);
CREATE INDEX idx_training_logs_protocol ON training_logs(protocol);
CREATE INDEX idx_training_logs_timestamp ON training_logs(timestamp DESC);
CREATE INDEX idx_training_logs_level ON training_logs(log_level);

COMMENT ON TABLE training_logs IS 'Training session logs';

-- ============================================================================
-- 12.2 DETECTION_LOGS
-- ============================================================================
CREATE TABLE detection_logs (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    session_id UUID DEFAULT uuid_generate_v4(),
    protocol VARCHAR(100),
    log_level VARCHAR(20) CHECK (log_level IN ('DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL')),
    message TEXT NOT NULL,
    metadata JSONB,
    timestamp TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_detection_logs_session ON detection_logs(session_id);
CREATE INDEX idx_detection_logs_protocol ON detection_logs(protocol);
CREATE INDEX idx_detection_logs_timestamp ON detection_logs(timestamp DESC);
CREATE INDEX idx_detection_logs_level ON detection_logs(log_level);

COMMENT ON TABLE detection_logs IS 'Live detection session logs';

-- ============================================================================
-- 12.3 ZEEK_LOG_FILES (Store actual Zeek log files in database)
-- ============================================================================
CREATE TABLE zeek_log_files (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    file_name VARCHAR(500) NOT NULL,
    protocol VARCHAR(100),  -- conn, dns, http, etc.
    file_path TEXT,  -- Original path (for reference)
    file_size BIGINT,  -- Size in bytes
    file_hash VARCHAR(64),  -- SHA256 hash for deduplication

    -- File content (choose one storage method)
    file_content_text TEXT,  -- For .log files (uncompressed)
    file_content_binary BYTEA,  -- For .gz files (compressed)

    -- Metadata
    is_compressed BOOLEAN DEFAULT FALSE,
    compression_type VARCHAR(20),  -- 'gzip', 'none'
    original_size BIGINT,  -- Uncompressed size
    line_count INTEGER,

    -- Processing status
    processing_status VARCHAR(50) DEFAULT 'pending' CHECK (
        processing_status IN ('pending', 'processing', 'completed', 'failed', 'archived')
    ),
    processed_at TIMESTAMP WITH TIME ZONE,
    error_message TEXT,

    -- Timestamps
    log_date DATE,  -- Date from filename (e.g., 2024-10-20)
    upload_timestamp TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,

    -- Unique constraint on hash to prevent duplicates
    UNIQUE(file_hash)
);

CREATE INDEX idx_zeek_logs_protocol ON zeek_log_files(protocol);
CREATE INDEX idx_zeek_logs_status ON zeek_log_files(processing_status);
CREATE INDEX idx_zeek_logs_date ON zeek_log_files(log_date DESC);
CREATE INDEX idx_zeek_logs_filename ON zeek_log_files(file_name);
CREATE INDEX idx_zeek_logs_hash ON zeek_log_files(file_hash);

COMMENT ON TABLE zeek_log_files IS 'Stores actual Zeek log files (compressed and uncompressed) in database';

-- ============================================================================
-- SECTION 13: VIEWS FOR COMMON QUERIES
-- ============================================================================

-- Active anomalies in last 24 hours
CREATE VIEW anomalies_24h AS
SELECT * FROM anomalies
WHERE timestamp >= NOW() - INTERVAL '24 hours'
AND is_false_positive = FALSE;

-- Active anomalies in last 48 hours
CREATE VIEW anomalies_48h AS
SELECT * FROM anomalies
WHERE timestamp >= NOW() - INTERVAL '48 hours'
AND is_false_positive = FALSE;

-- Active anomalies in last 7 days
CREATE VIEW anomalies_7d AS
SELECT * FROM anomalies
WHERE timestamp >= NOW() - INTERVAL '7 days'
AND is_false_positive = FALSE;

-- Current active models
CREATE VIEW current_active_models AS
SELECT DISTINCT ON (protocol, model_type) *
FROM trained_models
WHERE status = 'active'
ORDER BY protocol, model_type, version DESC;

-- Active hosts in last 24 hours
CREATE VIEW active_hosts_24h AS
SELECT * FROM active_hosts
WHERE last_seen >= NOW() - INTERVAL '24 hours'
AND is_active = TRUE;

-- High-risk anomalies
CREATE VIEW high_risk_anomalies AS
SELECT * FROM anomalies
WHERE severity IN ('high', 'critical')
AND is_false_positive = FALSE
AND timestamp >= NOW() - INTERVAL '7 days';

-- ============================================================================
-- SECTION 14: TRIGGERS FOR AUTOMATIC UPDATES
-- ============================================================================

-- Update timestamp trigger function
CREATE OR REPLACE FUNCTION update_updated_at_column()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = CURRENT_TIMESTAMP;
    RETURN NEW;
END;
$$ language 'plpgsql';

-- Apply to tables with updated_at
CREATE TRIGGER update_users_updated_at BEFORE UPDATE ON users
FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER update_configurations_updated_at BEFORE UPDATE ON configurations
FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER update_active_hosts_updated_at BEFORE UPDATE ON active_hosts
FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER update_detection_rules_updated_at BEFORE UPDATE ON detection_rules
FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER update_alerts_updated_at BEFORE UPDATE ON alerts
FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER update_rule_stats_updated_at BEFORE UPDATE ON rule_stats
FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

-- ============================================================================
-- SECTION 15: INITIAL DATA SEEDING
-- ============================================================================

-- Create default admin user (password: admin123 - CHANGE IN PRODUCTION!)
-- Password hash generated with: python3 -c "from passlib.hash import bcrypt; print(bcrypt.hash('admin123'))"
INSERT INTO users (username, email, password_hash, role) VALUES
('admin', 'admin@localhost', '$2b$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/LewY5M5p8yN8pXm6u', 'admin'),
('analyst', 'analyst@localhost', '$2b$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/LewY5M5p8yN8pXm6u', 'analyst');

-- Insert global rule parameters from rules.yaml
INSERT INTO rule_parameters (param_key, param_value, param_type, description) VALUES
('state_window_hours', '48', 'integer', 'Rolling-State window for builtins'),
('dns_window_hours', '24', 'integer', 'DNS tracking window'),
('smtp_bruteforce_threshold', '20', 'integer', 'SMTP bruteforce threshold'),
('reconnect_threshold', '20', 'integer', 'Multiple reconnection threshold'),
('multi_ports_threshold', '10', 'integer', 'Connection to multiple ports threshold'),
('exfil_min_total_bytes', '50000000', 'integer', 'Data exfiltration minimum total bytes (50MB)'),
('exfil_min_resp_bytes', '1000000', 'integer', 'Data exfiltration minimum response bytes (1MB)'),
('dns_txt_entropy_gt', '4.2', 'float', 'High entropy DNS TXT threshold'),
('known_ports', '[53,80,123,443,22,25,110,143,995,993,3306,5432,3389,445,139,20,21,8080,8443]', 'array', 'Known ports for unknown ports detection'),
('local_cidrs', '["10.0.0.0/18","192.168.10.0/24","172.16.0.0/18"]', 'array', 'Local network CIDRs');

-- ============================================================================
-- SECTION 16: COMMENTS FOR DOCUMENTATION
-- ============================================================================

COMMENT ON DATABASE ndr_db IS 'NDR Anomaly Detection System - Complete PostgreSQL Database';

-- ============================================================================
-- END OF SCHEMA
-- ============================================================================

-- Final statistics
SELECT
    'Schema created successfully!' as status,
    COUNT(*) FILTER (WHERE table_type = 'BASE TABLE') as total_tables,
    COUNT(*) FILTER (WHERE table_type = 'VIEW') as total_views
FROM information_schema.tables
WHERE table_schema = 'public';
