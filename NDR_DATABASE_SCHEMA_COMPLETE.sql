-- ================================================================================
-- NDR SYSTEM - COMPLETE DATABASE SCHEMA (ALL 46 TABLES)
-- Generated: 2025-11-12
-- Extracted from: ndr_system database
-- ================================================================================

-- ================================================================================
-- SEQUENCES (Required for auto-incrementing integer IDs)
-- ================================================================================

CREATE SEQUENCE IF NOT EXISTS alerts_id_seq;
CREATE SEQUENCE IF NOT EXISTS alerts_ml_id_seq;
CREATE SEQUENCE IF NOT EXISTS conn_pairs_id_seq;
CREATE SEQUENCE IF NOT EXISTS conn_used_id_seq;
CREATE SEQUENCE IF NOT EXISTS dns_answers_id_seq;
CREATE SEQUENCE IF NOT EXISTS smtp_fails_id_seq;
CREATE SEQUENCE IF NOT EXISTS ssh_versions_id_seq;
CREATE SEQUENCE IF NOT EXISTS tls_seen_id_seq;

-- ================================================================================
-- TABLES
-- ================================================================================

-- Table 1/46: active_hosts
CREATE TABLE IF NOT EXISTS active_hosts (
    id UUID NOT NULL DEFAULT uuid_generate_v4(),
    ip_address INET NOT NULL,
    hostname CHARACTER VARYING(255),
    mac_address CHARACTER VARYING(17),
    first_seen TIMESTAMP WITH TIME ZONE NOT NULL,
    last_seen TIMESTAMP WITH TIME ZONE NOT NULL,
    connection_count INTEGER DEFAULT 1,
    protocols_used JSONB,
    ports_used JSONB,
    is_active BOOLEAN DEFAULT true,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Table 2/46: alerts
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER NOT NULL DEFAULT nextval('alerts_id_seq'::regclass),
    ts TIMESTAMP WITH TIME ZONE NOT NULL,
    protocol CHARACTER VARYING(20),
    rule_id CHARACTER VARYING(100),
    severity CHARACTER VARYING(20),
    orig_h INET NOT NULL,
    resp_h INET NOT NULL,
    resp_p INTEGER,
    extra_json JSONB,
    is_whitelisted INTEGER DEFAULT 0,
    source CHARACTER VARYING(100),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Table 3/46: alerts_ml
CREATE TABLE IF NOT EXISTS alerts_ml (
    id INTEGER NOT NULL DEFAULT nextval('alerts_ml_id_seq'::regclass),
    ts TIMESTAMP WITH TIME ZONE NOT NULL,
    protocol CHARACTER VARYING(20),
    orig_h INET NOT NULL,
    resp_h INET NOT NULL,
    resp_p INTEGER,
    score_if DOUBLE PRECISION,
    score_svm DOUBLE PRECISION,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Table 4/46: anomalies
CREATE TABLE IF NOT EXISTS anomalies (
    id UUID NOT NULL DEFAULT uuid_generate_v4(),
    timestamp TIMESTAMP WITH TIME ZONE NOT NULL,
    protocol CHARACTER VARYING(100) NOT NULL,
    source_ip INET,
    dest_ip INET,
    source_port INTEGER,
    dest_port INTEGER,
    detection_method CHARACTER VARYING(50) NOT NULL,
    anomaly_type CHARACTER VARYING(100) NOT NULL,
    severity CHARACTER VARYING(20) NOT NULL,
    if_score NUMERIC(10, 6),
    slips_score NUMERIC(10, 6),
    rule_reasons JSONB,
    explanation TEXT,
    shap_explanation JSONB,
    lime_explanation JSONB,
    raw_log_data JSONB,
    is_whitelisted BOOLEAN DEFAULT false,
    whitelist_reason TEXT,
    is_false_positive BOOLEAN DEFAULT false,
    false_positive_reason TEXT,
    marked_by CHARACTER VARYING(255),
    marked_at TIMESTAMP WITH TIME ZONE,
    frequency_24h INTEGER DEFAULT 1,
    frequency_48h INTEGER DEFAULT 1,
    frequency_7d INTEGER DEFAULT 1,
    source_file CHARACTER VARYING(500),
    line_number INTEGER,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Table 5/46: audit_log
CREATE TABLE IF NOT EXISTS audit_log (
    id UUID NOT NULL DEFAULT gen_random_uuid(),
    user_id UUID,
    username CHARACTER VARYING(255),
    action CHARACTER VARYING(255) NOT NULL,
    resource_type CHARACTER VARYING(100),
    resource_id UUID,
    old_value JSONB,
    new_value JSONB,
    ip_address INET,
    user_agent TEXT,
    status CHARACTER VARYING(50) DEFAULT 'success'::character varying,
    error_message TEXT,
    timestamp TIMESTAMP WITHOUT TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Table 6/46: audit_logs
CREATE TABLE IF NOT EXISTS audit_logs (
    id UUID NOT NULL DEFAULT uuid_generate_v4(),
    user_id UUID,
    action CHARACTER VARYING(100) NOT NULL,
    resource_type CHARACTER VARYING(100),
    resource_id UUID,
    ip_address INET,
    user_agent TEXT,
    details JSONB,
    timestamp TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Table 7/46: configuration_history
CREATE TABLE IF NOT EXISTS configuration_history (
    id UUID NOT NULL DEFAULT uuid_generate_v4(),
    config_id UUID,
    config_key CHARACTER VARYING(255) NOT NULL,
    old_value JSONB,
    new_value JSONB,
    changed_by UUID,
    changed_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    change_reason TEXT
);

-- Table 8/46: configurations
CREATE TABLE IF NOT EXISTS configurations (
    id UUID NOT NULL DEFAULT uuid_generate_v4(),
    config_key CHARACTER VARYING(255) NOT NULL,
    config_value JSONB NOT NULL,
    description TEXT,
    config_type CHARACTER VARYING(50) DEFAULT 'general'::character varying,
    is_editable BOOLEAN DEFAULT true,
    version INTEGER DEFAULT 1,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_by UUID
);

-- Table 9/46: conn_pairs
CREATE TABLE IF NOT EXISTS conn_pairs (
    id INTEGER NOT NULL DEFAULT nextval('conn_pairs_id_seq'::regclass),
    orig_h INET NOT NULL,
    resp_h INET NOT NULL,
    resp_p INTEGER,
    ts TIMESTAMP WITH TIME ZONE NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Table 10/46: conn_used
CREATE TABLE IF NOT EXISTS conn_used (
    id INTEGER NOT NULL DEFAULT nextval('conn_used_id_seq'::regclass),
    orig_h INET NOT NULL,
    resp_ip INET NOT NULL,
    resp_p INTEGER,
    ts TIMESTAMP WITH TIME ZONE NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Table 11/46: detection_logs
CREATE TABLE IF NOT EXISTS detection_logs (
    id UUID NOT NULL DEFAULT uuid_generate_v4(),
    session_id UUID DEFAULT uuid_generate_v4(),
    protocol CHARACTER VARYING(100),
    log_level CHARACTER VARYING(20),
    message TEXT NOT NULL,
    metadata JSONB,
    timestamp TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Table 12/46: detection_metrics
CREATE TABLE IF NOT EXISTS detection_metrics (
    id UUID NOT NULL DEFAULT gen_random_uuid(),
    protocol CHARACTER VARYING(50),
    detection_type CHARACTER VARYING(50),
    records_processed INTEGER,
    anomalies_found INTEGER,
    processing_time_seconds DOUBLE PRECISION,
    memory_usage_mb DOUBLE PRECISION,
    cpu_usage_percent DOUBLE PRECISION,
    timestamp TIMESTAMP WITHOUT TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Table 13/46: detection_rules
CREATE TABLE IF NOT EXISTS detection_rules (
    id UUID NOT NULL DEFAULT uuid_generate_v4(),
    rule_name CHARACTER VARYING(255) NOT NULL,
    rule_id CHARACTER VARYING(100) NOT NULL,
    protocol CHARACTER VARYING(100),
    rule_type CHARACTER VARYING(50) NOT NULL,
    description TEXT,
    conditions JSONB NOT NULL,
    action CHARACTER VARYING(50) DEFAULT 'alert'::character varying,
    severity CHARACTER VARYING(20) DEFAULT 'medium'::character varying,
    whitelist_scope CHARACTER VARYING(50),
    params JSONB,
    enabled BOOLEAN DEFAULT true,
    priority INTEGER DEFAULT 5,
    tags JSONB,
    reference_urls JSONB,
    hit_count INTEGER DEFAULT 0,
    last_hit TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    created_by UUID,
    updated_by UUID
);

-- Table 14/46: device_ip_history
CREATE TABLE IF NOT EXISTS device_ip_history (
    id UUID NOT NULL DEFAULT gen_random_uuid(),
    mac_address CHARACTER VARYING(17) NOT NULL,
    ip_address INET NOT NULL,
    hostname CHARACTER VARYING(255),
    first_seen TIMESTAMP WITHOUT TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen TIMESTAMP WITHOUT TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    connection_count INTEGER DEFAULT 1,
    created_at TIMESTAMP WITHOUT TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITHOUT TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Table 15/46: dns_answers
CREATE TABLE IF NOT EXISTS dns_answers (
    id INTEGER NOT NULL DEFAULT nextval('dns_answers_id_seq'::regclass),
    orig_h INET NOT NULL,
    dns_request CHARACTER VARYING(255),
    answer_ip INET NOT NULL,
    ts TIMESTAMP WITH TIME ZONE NOT NULL,
    qtype CHARACTER VARYING(20),
    ttl INTEGER,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Table 16/46: dns_resolution_history
CREATE TABLE IF NOT EXISTS dns_resolution_history (
    id UUID NOT NULL DEFAULT gen_random_uuid(),
    source_ip INET NOT NULL,
    query CHARACTER VARYING(512) NOT NULL,
    resolved_ip INET,
    first_resolved TIMESTAMP WITHOUT TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_resolved TIMESTAMP WITHOUT TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    first_connection TIMESTAMP WITHOUT TIME ZONE,
    last_connection TIMESTAMP WITHOUT TIME ZONE,
    resolution_count INTEGER DEFAULT 1,
    connection_count INTEGER DEFAULT 0,
    created_at TIMESTAMP WITHOUT TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITHOUT TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Table 17/46: domain_age_cache
CREATE TABLE IF NOT EXISTS domain_age_cache (
    id UUID NOT NULL DEFAULT gen_random_uuid(),
    domain CHARACTER VARYING(512) NOT NULL,
    creation_date DATE,
    age_days INTEGER,
    registrar CHARACTER VARYING(255),
    lookup_timestamp TIMESTAMP WITHOUT TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP WITHOUT TIME ZONE,
    lookup_source CHARACTER VARYING(100),
    created_at TIMESTAMP WITHOUT TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Table 18/46: exclusion_rules
CREATE TABLE IF NOT EXISTS exclusion_rules (
    id UUID NOT NULL DEFAULT gen_random_uuid(),
    rule_name CHARACTER VARYING(255) NOT NULL,
    source_ip INET,
    dest_ip INET,
    source_cidr CIDR,
    dest_cidr CIDR,
    protocol CHARACTER VARYING(50),
    enabled BOOLEAN DEFAULT true,
    reason TEXT,
    created_by UUID,
    created_at TIMESTAMP WITHOUT TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITHOUT TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Table 19/46: file_positions
CREATE TABLE IF NOT EXISTS file_positions (
    id UUID NOT NULL DEFAULT uuid_generate_v4(),
    file_path TEXT NOT NULL,
    last_position BIGINT DEFAULT 0,
    file_size BIGINT,
    last_modified TIMESTAMP WITH TIME ZONE,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Table 20/46: heuristic_detections
CREATE TABLE IF NOT EXISTS heuristic_detections (
    id UUID NOT NULL DEFAULT uuid_generate_v4(),
    detection_type CHARACTER VARYING(100) NOT NULL,
    timestamp TIMESTAMP WITH TIME ZONE NOT NULL,
    source_ip INET,
    dest_ip INET,
    protocol CHARACTER VARYING(50),
    details JSONB NOT NULL,
    severity CHARACTER VARYING(20) NOT NULL,
    is_suppressed BOOLEAN DEFAULT false,
    suppression_reason TEXT,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Table 21/46: model_scalers
CREATE TABLE IF NOT EXISTS model_scalers (
    id UUID NOT NULL DEFAULT uuid_generate_v4(),
    protocol CHARACTER VARYING(100) NOT NULL,
    scaler_binary BYTEA NOT NULL,
    version INTEGER DEFAULT 1,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Table 22/46: network_statistics
CREATE TABLE IF NOT EXISTS network_statistics (
    id UUID NOT NULL DEFAULT uuid_generate_v4(),
    timestamp TIMESTAMP WITH TIME ZONE NOT NULL,
    metric_type CHARACTER VARYING(100) NOT NULL,
    metric_data JSONB NOT NULL,
    time_window CHARACTER VARYING(20) NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Table 23/46: notification_configs
CREATE TABLE IF NOT EXISTS notification_configs (
    id UUID NOT NULL DEFAULT uuid_generate_v4(),
    config_type CHARACTER VARYING(50) NOT NULL,
    name CHARACTER VARYING(255) NOT NULL,
    enabled BOOLEAN DEFAULT true,
    syslog_host CHARACTER VARYING(255),
    syslog_port INTEGER,
    syslog_protocol CHARACTER VARYING(10),
    syslog_facility INTEGER,
    webhook_url TEXT,
    webhook_method CHARACTER VARYING(10) DEFAULT 'POST'::character varying,
    webhook_headers JSONB,
    webhook_auth JSONB,
    min_severity CHARACTER VARYING(20),
    protocols_filter JSONB,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Table 24/46: oauth2_providers
CREATE TABLE IF NOT EXISTS oauth2_providers (
    id UUID NOT NULL DEFAULT gen_random_uuid(),
    provider_name CHARACTER VARYING(100) NOT NULL,
    enabled BOOLEAN DEFAULT false,
    client_id TEXT NOT NULL,
    client_secret TEXT NOT NULL,
    authorization_url TEXT NOT NULL,
    token_url TEXT NOT NULL,
    userinfo_url TEXT NOT NULL,
    scopes JSONB,
    redirect_uri TEXT NOT NULL,
    default_role CHARACTER VARYING(50) DEFAULT 'analyst'::character varying,
    created_at TIMESTAMP WITHOUT TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITHOUT TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Table 25/46: retrain_jobs
CREATE TABLE IF NOT EXISTS retrain_jobs (
    id UUID NOT NULL DEFAULT uuid_generate_v4(),
    protocol CHARACTER VARYING(100),
    job_type CHARACTER VARYING(50) DEFAULT 'scheduled'::character varying,
    status CHARACTER VARYING(50) DEFAULT 'pending'::character varying,
    started_at TIMESTAMP WITH TIME ZONE,
    completed_at TIMESTAMP WITH TIME ZONE,
    error_message TEXT,
    metrics JSONB,
    triggered_by UUID,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Table 26/46: retraining_schedules
CREATE TABLE IF NOT EXISTS retraining_schedules (
    id UUID NOT NULL DEFAULT gen_random_uuid(),
    schedule_name CHARACTER VARYING(255) NOT NULL,
    enabled BOOLEAN DEFAULT true,
    frequency CHARACTER VARYING(20) NOT NULL,
    time_of_day TIME WITHOUT TIME ZONE NOT NULL DEFAULT '02:00:00'::time without time zone,
    day_of_week INTEGER,
    day_of_month INTEGER,
    protocols JSONB,
    data_path TEXT NOT NULL,
    auto_discover BOOLEAN DEFAULT true,
    last_run TIMESTAMP WITHOUT TIME ZONE,
    next_run TIMESTAMP WITHOUT TIME ZONE,
    created_by UUID,
    created_at TIMESTAMP WITHOUT TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITHOUT TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Table 27/46: rule_parameters
CREATE TABLE IF NOT EXISTS rule_parameters (
    id UUID NOT NULL DEFAULT uuid_generate_v4(),
    param_key CHARACTER VARYING(100) NOT NULL,
    param_value TEXT NOT NULL,
    param_type CHARACTER VARYING(50),
    description TEXT,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Table 28/46: rule_stats
CREATE TABLE IF NOT EXISTS rule_stats (
    rule_id CHARACTER VARYING(100) NOT NULL,
    scope CHARACTER VARYING(100) NOT NULL,
    wkey CHARACTER VARYING(50) NOT NULL,
    day CHARACTER VARYING(20) NOT NULL,
    hits INTEGER DEFAULT 0,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Table 29/46: rule_whitelist
CREATE TABLE IF NOT EXISTS rule_whitelist (
    rule_id CHARACTER VARYING(100) NOT NULL,
    scope CHARACTER VARYING(100) NOT NULL,
    wkey CHARACTER VARYING(50) NOT NULL,
    created_ts TIMESTAMP WITH TIME ZONE NOT NULL,
    expires_ts TIMESTAMP WITH TIME ZONE NOT NULL,
    hits INTEGER NOT NULL DEFAULT 0,
    reason TEXT,
    created_by UUID,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Table 30/46: saml_providers
CREATE TABLE IF NOT EXISTS saml_providers (
    id UUID NOT NULL DEFAULT gen_random_uuid(),
    provider_name CHARACTER VARYING(100) NOT NULL,
    enabled BOOLEAN DEFAULT false,
    entity_id TEXT NOT NULL,
    sso_url TEXT NOT NULL,
    slo_url TEXT,
    x509_cert TEXT NOT NULL,
    attribute_mapping JSONB,
    default_role CHARACTER VARYING(50) DEFAULT 'analyst'::character varying,
    acs_url TEXT NOT NULL,
    created_at TIMESTAMP WITHOUT TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITHOUT TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Table 31/46: seen_pairs
CREATE TABLE IF NOT EXISTS seen_pairs (
    orig_h INET NOT NULL,
    resp_h INET NOT NULL,
    resp_p INTEGER NOT NULL,
    proto CHARACTER VARYING(10) NOT NULL,
    first_seen TIMESTAMP WITH TIME ZONE NOT NULL,
    last_seen TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    connection_count INTEGER DEFAULT 1,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Table 32/46: smtp_fails
CREATE TABLE IF NOT EXISTS smtp_fails (
    id INTEGER NOT NULL DEFAULT nextval('smtp_fails_id_seq'::regclass),
    orig_h INET NOT NULL,
    resp_h INET NOT NULL,
    ts TIMESTAMP WITH TIME ZONE NOT NULL,
    failure_reason TEXT,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Table 33/46: ssh_version_history
CREATE TABLE IF NOT EXISTS ssh_version_history (
    id UUID NOT NULL DEFAULT gen_random_uuid(),
    source_ip INET NOT NULL,
    dest_ip INET NOT NULL,
    ssh_version CHARACTER VARYING(255) NOT NULL,
    first_seen TIMESTAMP WITHOUT TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen TIMESTAMP WITHOUT TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    connection_count INTEGER DEFAULT 1,
    created_at TIMESTAMP WITHOUT TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITHOUT TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Table 34/46: ssh_versions
CREATE TABLE IF NOT EXISTS ssh_versions (
    id INTEGER NOT NULL DEFAULT nextval('ssh_versions_id_seq'::regclass),
    host CHARACTER VARYING(255) NOT NULL,
    peer CHARACTER VARYING(255) NOT NULL,
    version CHARACTER VARYING(100),
    first_seen TIMESTAMP WITH TIME ZONE NOT NULL,
    last_seen TIMESTAMP WITH TIME ZONE NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Table 35/46: syslog_configs
CREATE TABLE IF NOT EXISTS syslog_configs (
    id UUID NOT NULL DEFAULT gen_random_uuid(),
    config_name CHARACTER VARYING(255) NOT NULL,
    enabled BOOLEAN DEFAULT true,
    host CHARACTER VARYING(255) NOT NULL,
    port INTEGER NOT NULL DEFAULT 514,
    protocol CHARACTER VARYING(10) DEFAULT 'UDP'::character varying,
    facility INTEGER DEFAULT 16,
    severity_mapping JSONB,
    format CHARACTER VARYING(50) DEFAULT 'RFC5424'::character varying,
    severity_filter JSONB,
    protocol_filter JSONB,
    tls_cert_path TEXT,
    tls_verify BOOLEAN DEFAULT true,
    created_by UUID,
    created_at TIMESTAMP WITHOUT TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITHOUT TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Table 36/46: syslog_deliveries
CREATE TABLE IF NOT EXISTS syslog_deliveries (
    id UUID NOT NULL DEFAULT gen_random_uuid(),
    syslog_config_id UUID,
    anomaly_id UUID,
    status CHARACTER VARYING(50) NOT NULL,
    message TEXT,
    error_message TEXT,
    delivered_at TIMESTAMP WITHOUT TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    created_at TIMESTAMP WITHOUT TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Table 37/46: threat_intel_indicators
CREATE TABLE IF NOT EXISTS threat_intel_indicators (
    id UUID NOT NULL DEFAULT gen_random_uuid(),
    indicator_type CHARACTER VARYING(50) NOT NULL,
    indicator_value TEXT NOT NULL,
    threat_type CHARACTER VARYING(100),
    severity CHARACTER VARYING(20) DEFAULT 'medium'::character varying,
    confidence_score DOUBLE PRECISION,
    source CHARACTER VARYING(255),
    description TEXT,
    tags JSONB,
    first_seen TIMESTAMP WITHOUT TIME ZONE,
    last_seen TIMESTAMP WITHOUT TIME ZONE,
    expires_at TIMESTAMP WITHOUT TIME ZONE,
    is_active BOOLEAN DEFAULT true,
    created_at TIMESTAMP WITHOUT TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITHOUT TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Table 38/46: thresholds
CREATE TABLE IF NOT EXISTS thresholds (
    id UUID NOT NULL DEFAULT gen_random_uuid(),
    threshold_key CHARACTER VARYING(255) NOT NULL,
    threshold_value DOUBLE PRECISION NOT NULL,
    description TEXT,
    protocol CHARACTER VARYING(50),
    category CHARACTER VARYING(50) DEFAULT 'detection'::character varying,
    updated_by UUID,
    updated_at TIMESTAMP WITHOUT TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    created_at TIMESTAMP WITHOUT TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Table 39/46: tls_seen
CREATE TABLE IF NOT EXISTS tls_seen (
    id INTEGER NOT NULL DEFAULT nextval('tls_seen_id_seq'::regclass),
    orig_h INET NOT NULL,
    resp_h INET NOT NULL,
    resp_p INTEGER,
    ts TIMESTAMP WITH TIME ZONE NOT NULL,
    server_name CHARACTER VARYING(255),
    ja3_hash CHARACTER VARYING(64),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Table 40/46: trained_models
CREATE TABLE IF NOT EXISTS trained_models (
    id UUID NOT NULL DEFAULT uuid_generate_v4(),
    protocol CHARACTER VARYING(100) NOT NULL,
    model_type CHARACTER VARYING(50) NOT NULL,
    model_binary BYTEA NOT NULL,
    version INTEGER DEFAULT 1,
    training_timestamp TIMESTAMP WITH TIME ZONE NOT NULL,
    training_samples INTEGER,
    test_samples INTEGER,
    features_count INTEGER,
    feature_names JSONB,
    contamination NUMERIC(5, 4),
    anomaly_rate NUMERIC(5, 2),
    score_mean NUMERIC(10, 6),
    score_std NUMERIC(10, 6),
    score_min NUMERIC(10, 6),
    score_max NUMERIC(10, 6),
    score_percentiles JSONB,
    status CHARACTER VARYING(50) DEFAULT 'active'::character varying,
    metadata JSONB,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Table 41/46: training_logs
CREATE TABLE IF NOT EXISTS training_logs (
    id UUID NOT NULL DEFAULT uuid_generate_v4(),
    session_id UUID DEFAULT uuid_generate_v4(),
    protocol CHARACTER VARYING(100),
    log_level CHARACTER VARYING(20),
    message TEXT NOT NULL,
    metadata JSONB,
    timestamp TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Table 42/46: users
CREATE TABLE IF NOT EXISTS users (
    id UUID NOT NULL DEFAULT uuid_generate_v4(),
    username CHARACTER VARYING(255) NOT NULL,
    email CHARACTER VARYING(255) NOT NULL,
    password_hash CHARACTER VARYING(255) NOT NULL,
    role CHARACTER VARYING(50) NOT NULL,
    is_active BOOLEAN DEFAULT true,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    last_login TIMESTAMP WITH TIME ZONE
);

-- Table 43/46: webhook_configs
CREATE TABLE IF NOT EXISTS webhook_configs (
    id UUID NOT NULL DEFAULT gen_random_uuid(),
    webhook_name CHARACTER VARYING(255) NOT NULL,
    webhook_url TEXT NOT NULL,
    enabled BOOLEAN DEFAULT true,
    http_method CHARACTER VARYING(10) DEFAULT 'POST'::character varying,
    headers JSONB,
    auth_type CHARACTER VARYING(50),
    auth_token TEXT,
    severity_filter JSONB,
    protocol_filter JSONB,
    retry_count INTEGER DEFAULT 3,
    retry_delay_seconds INTEGER DEFAULT 60,
    timeout_seconds INTEGER DEFAULT 30,
    created_by UUID,
    created_at TIMESTAMP WITHOUT TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITHOUT TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Table 44/46: webhook_deliveries
CREATE TABLE IF NOT EXISTS webhook_deliveries (
    id UUID NOT NULL DEFAULT gen_random_uuid(),
    webhook_id UUID,
    anomaly_id UUID,
    status CHARACTER VARYING(50) NOT NULL,
    http_status_code INTEGER,
    request_payload JSONB,
    response_body TEXT,
    error_message TEXT,
    attempt_number INTEGER DEFAULT 1,
    delivered_at TIMESTAMP WITHOUT TIME ZONE,
    created_at TIMESTAMP WITHOUT TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Table 45/46: whitelist
CREATE TABLE IF NOT EXISTS whitelist (
    id UUID NOT NULL DEFAULT gen_random_uuid(),
    entry_type CHARACTER VARYING(50) NOT NULL,
    value TEXT NOT NULL,
    protocol CHARACTER VARYING(50),
    reason TEXT,
    added_by UUID,
    created_at TIMESTAMP WITHOUT TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP WITHOUT TIME ZONE
);

-- Table 46/46: whitelists
CREATE TABLE IF NOT EXISTS whitelists (
    id UUID NOT NULL DEFAULT uuid_generate_v4(),
    whitelist_type CHARACTER VARYING(50) NOT NULL,
    value TEXT NOT NULL,
    pattern_type CHARACTER VARYING(20) DEFAULT 'exact'::character varying,
    protocol CHARACTER VARYING(100),
    reason TEXT,
    enabled BOOLEAN DEFAULT true,
    expires_at TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    created_by UUID
);

-- ================================================================================
-- PRIMARY KEYS AND CONSTRAINTS
-- ================================================================================

DO $$ BEGIN
    ALTER TABLE active_hosts ADD PRIMARY KEY (id);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE alerts ADD PRIMARY KEY (id);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE alerts_ml ADD PRIMARY KEY (id);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE anomalies ADD PRIMARY KEY (id);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE audit_log ADD PRIMARY KEY (id);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE audit_logs ADD PRIMARY KEY (id);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE configuration_history ADD PRIMARY KEY (id);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE configurations ADD PRIMARY KEY (id);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE conn_pairs ADD PRIMARY KEY (id);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE conn_used ADD PRIMARY KEY (id);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE detection_logs ADD PRIMARY KEY (id);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE detection_metrics ADD PRIMARY KEY (id);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE detection_rules ADD PRIMARY KEY (id);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE device_ip_history ADD PRIMARY KEY (id);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE dns_answers ADD PRIMARY KEY (id);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE dns_resolution_history ADD PRIMARY KEY (id);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE domain_age_cache ADD PRIMARY KEY (id);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE exclusion_rules ADD PRIMARY KEY (id);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE file_positions ADD PRIMARY KEY (id);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE heuristic_detections ADD PRIMARY KEY (id);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE model_scalers ADD PRIMARY KEY (id);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE network_statistics ADD PRIMARY KEY (id);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE notification_configs ADD PRIMARY KEY (id);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE oauth2_providers ADD PRIMARY KEY (id);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE retrain_jobs ADD PRIMARY KEY (id);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE retraining_schedules ADD PRIMARY KEY (id);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE rule_parameters ADD PRIMARY KEY (id);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE rule_stats ADD PRIMARY KEY (rule_id, scope, wkey, day);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE rule_whitelist ADD PRIMARY KEY (rule_id, scope, wkey);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE saml_providers ADD PRIMARY KEY (id);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE seen_pairs ADD PRIMARY KEY (orig_h, resp_h, resp_p, proto);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE smtp_fails ADD PRIMARY KEY (id);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE ssh_version_history ADD PRIMARY KEY (id);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE ssh_versions ADD PRIMARY KEY (id);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE syslog_configs ADD PRIMARY KEY (id);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE syslog_deliveries ADD PRIMARY KEY (id);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE threat_intel_indicators ADD PRIMARY KEY (id);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE thresholds ADD PRIMARY KEY (id);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE tls_seen ADD PRIMARY KEY (id);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE trained_models ADD PRIMARY KEY (id);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE training_logs ADD PRIMARY KEY (id);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE users ADD PRIMARY KEY (id);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE webhook_configs ADD PRIMARY KEY (id);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE webhook_deliveries ADD PRIMARY KEY (id);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE whitelist ADD PRIMARY KEY (id);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE whitelists ADD PRIMARY KEY (id);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

-- ================================================================================
-- UNIQUE CONSTRAINTS
-- ================================================================================

DO $$ BEGIN
    ALTER TABLE users ADD CONSTRAINT users_username_key UNIQUE (username);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE users ADD CONSTRAINT users_email_key UNIQUE (email);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE configurations ADD CONSTRAINT configurations_config_key_key UNIQUE (config_key);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE detection_rules ADD CONSTRAINT detection_rules_rule_id_key UNIQUE (rule_id);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE file_positions ADD CONSTRAINT file_positions_file_path_key UNIQUE (file_path);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE domain_age_cache ADD CONSTRAINT domain_age_cache_domain_key UNIQUE (domain);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE rule_parameters ADD CONSTRAINT rule_parameters_param_key_key UNIQUE (param_key);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE thresholds ADD CONSTRAINT thresholds_threshold_key_key UNIQUE (threshold_key);
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

-- ================================================================================
-- INDEXES FOR PERFORMANCE
-- ================================================================================

-- Anomalies table indexes
CREATE INDEX IF NOT EXISTS idx_anomalies_timestamp ON anomalies(timestamp);
CREATE INDEX IF NOT EXISTS idx_anomalies_source_ip ON anomalies(source_ip);
CREATE INDEX IF NOT EXISTS idx_anomalies_dest_ip ON anomalies(dest_ip);
CREATE INDEX IF NOT EXISTS idx_anomalies_protocol ON anomalies(protocol);
CREATE INDEX IF NOT EXISTS idx_anomalies_severity ON anomalies(severity);
CREATE INDEX IF NOT EXISTS idx_anomalies_is_whitelisted ON anomalies(is_whitelisted);
CREATE INDEX IF NOT EXISTS idx_anomalies_is_false_positive ON anomalies(is_false_positive);
CREATE INDEX IF NOT EXISTS idx_anomalies_detection_method ON anomalies(detection_method);

-- Alerts table indexes
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts);
CREATE INDEX IF NOT EXISTS idx_alerts_orig_h ON alerts(orig_h);
CREATE INDEX IF NOT EXISTS idx_alerts_resp_h ON alerts(resp_h);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);

-- Active hosts indexes
CREATE INDEX IF NOT EXISTS idx_active_hosts_ip ON active_hosts(ip_address);
CREATE INDEX IF NOT EXISTS idx_active_hosts_is_active ON active_hosts(is_active);

-- Audit logs indexes
CREATE INDEX IF NOT EXISTS idx_audit_logs_user_id ON audit_logs(user_id);
CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp ON audit_logs(timestamp);

-- Detection rules indexes
CREATE INDEX IF NOT EXISTS idx_detection_rules_enabled ON detection_rules(enabled);
CREATE INDEX IF NOT EXISTS idx_detection_rules_protocol ON detection_rules(protocol);

-- Trained models indexes
CREATE INDEX IF NOT EXISTS idx_trained_models_protocol ON trained_models(protocol);
CREATE INDEX IF NOT EXISTS idx_trained_models_status ON trained_models(status);

-- Users indexes
CREATE INDEX IF NOT EXISTS idx_users_is_active ON users(is_active);

-- Seen pairs indexes
CREATE INDEX IF NOT EXISTS idx_seen_pairs_orig_h ON seen_pairs(orig_h);
CREATE INDEX IF NOT EXISTS idx_seen_pairs_resp_h ON seen_pairs(resp_h);

-- DNS answers indexes
CREATE INDEX IF NOT EXISTS idx_dns_answers_orig_h ON dns_answers(orig_h);
CREATE INDEX IF NOT EXISTS idx_dns_answers_answer_ip ON dns_answers(answer_ip);

-- TLS seen indexes
CREATE INDEX IF NOT EXISTS idx_tls_seen_orig_h ON tls_seen(orig_h);
CREATE INDEX IF NOT EXISTS idx_tls_seen_resp_h ON tls_seen(resp_h);

-- ================================================================================
-- FOREIGN KEY CONSTRAINTS
-- ================================================================================

DO $$ BEGIN
    ALTER TABLE anomalies ADD CONSTRAINT fk_anomalies_marked_by
        FOREIGN KEY (marked_by) REFERENCES users(username) ON DELETE SET NULL;
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE audit_logs ADD CONSTRAINT fk_audit_logs_user_id
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL;
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE audit_log ADD CONSTRAINT fk_audit_log_user_id
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL;
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE configuration_history ADD CONSTRAINT fk_configuration_history_changed_by
        FOREIGN KEY (changed_by) REFERENCES users(id) ON DELETE SET NULL;
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE configurations ADD CONSTRAINT fk_configurations_updated_by
        FOREIGN KEY (updated_by) REFERENCES users(id) ON DELETE SET NULL;
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE detection_rules ADD CONSTRAINT fk_detection_rules_created_by
        FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL;
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE detection_rules ADD CONSTRAINT fk_detection_rules_updated_by
        FOREIGN KEY (updated_by) REFERENCES users(id) ON DELETE SET NULL;
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE retrain_jobs ADD CONSTRAINT fk_retrain_jobs_triggered_by
        FOREIGN KEY (triggered_by) REFERENCES users(id) ON DELETE SET NULL;
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE rule_whitelist ADD CONSTRAINT fk_rule_whitelist_created_by
        FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL;
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE syslog_deliveries ADD CONSTRAINT fk_syslog_deliveries_syslog_config_id
        FOREIGN KEY (syslog_config_id) REFERENCES syslog_configs(id) ON DELETE CASCADE;
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE syslog_deliveries ADD CONSTRAINT fk_syslog_deliveries_anomaly_id
        FOREIGN KEY (anomaly_id) REFERENCES anomalies(id) ON DELETE CASCADE;
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE webhook_deliveries ADD CONSTRAINT fk_webhook_deliveries_webhook_id
        FOREIGN KEY (webhook_id) REFERENCES webhook_configs(id) ON DELETE CASCADE;
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE webhook_deliveries ADD CONSTRAINT fk_webhook_deliveries_anomaly_id
        FOREIGN KEY (anomaly_id) REFERENCES anomalies(id) ON DELETE CASCADE;
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE whitelists ADD CONSTRAINT fk_whitelists_created_by
        FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL;
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE whitelist ADD CONSTRAINT fk_whitelist_added_by
        FOREIGN KEY (added_by) REFERENCES users(id) ON DELETE SET NULL;
    EXCEPTION WHEN OTHERS THEN NULL;
END $$;

-- ================================================================================
-- VIEWS
-- ================================================================================

-- View 1: anomalies_24h (last 24 hours)
CREATE OR REPLACE VIEW anomalies_24h AS
SELECT
    id,
    "timestamp",
    protocol,
    source_ip,
    dest_ip,
    source_port,
    dest_port,
    detection_method,
    anomaly_type,
    severity,
    if_score,
    slips_score,
    rule_reasons,
    explanation,
    shap_explanation,
    lime_explanation,
    raw_log_data,
    is_whitelisted,
    whitelist_reason,
    is_false_positive,
    false_positive_reason,
    marked_by,
    marked_at,
    frequency_24h,
    frequency_48h,
    frequency_7d,
    source_file,
    line_number,
    created_at
FROM anomalies
WHERE "timestamp" > (now() - '24:00:00'::interval);

-- View 2: anomalies_48h (last 48 hours, excluding false positives)
CREATE OR REPLACE VIEW anomalies_48h AS
SELECT
    id,
    "timestamp",
    protocol,
    source_ip,
    dest_ip,
    source_port,
    dest_port,
    detection_method,
    anomaly_type,
    severity,
    if_score,
    slips_score,
    rule_reasons,
    explanation,
    shap_explanation,
    lime_explanation,
    raw_log_data,
    is_whitelisted,
    whitelist_reason,
    is_false_positive,
    false_positive_reason,
    marked_by,
    marked_at,
    frequency_24h,
    frequency_48h,
    frequency_7d,
    source_file,
    line_number,
    created_at
FROM anomalies
WHERE "timestamp" >= (now() - '48:00:00'::interval)
  AND is_false_positive = false;

-- View 3: anomalies_7d (last 7 days, excluding false positives)
CREATE OR REPLACE VIEW anomalies_7d AS
SELECT
    id,
    "timestamp",
    protocol,
    source_ip,
    dest_ip,
    source_port,
    dest_port,
    detection_method,
    anomaly_type,
    severity,
    if_score,
    slips_score,
    rule_reasons,
    explanation,
    shap_explanation,
    lime_explanation,
    raw_log_data,
    is_whitelisted,
    whitelist_reason,
    is_false_positive,
    false_positive_reason,
    marked_by,
    marked_at,
    frequency_24h,
    frequency_48h,
    frequency_7d,
    source_file,
    line_number,
    created_at
FROM anomalies
WHERE "timestamp" >= (now() - '7 days'::interval)
  AND is_false_positive = false;

-- View 4: high_risk_anomalies (high and critical severity)
CREATE OR REPLACE VIEW high_risk_anomalies AS
SELECT
    id,
    "timestamp",
    protocol,
    source_ip,
    dest_ip,
    source_port,
    dest_port,
    detection_method,
    anomaly_type,
    severity,
    if_score,
    slips_score,
    rule_reasons,
    explanation,
    shap_explanation,
    lime_explanation,
    raw_log_data,
    is_whitelisted,
    whitelist_reason,
    is_false_positive,
    false_positive_reason,
    marked_by,
    marked_at,
    frequency_24h,
    frequency_48h,
    frequency_7d,
    source_file,
    line_number,
    created_at
FROM anomalies
WHERE severity IN ('high', 'critical')
  AND is_false_positive = false;

-- ================================================================================
-- EXTENSIONS
-- ================================================================================

CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- ================================================================================
-- COMMENTS
-- ================================================================================

COMMENT ON COLUMN anomalies.marked_by IS 'Username of user who marked this anomaly as false positive';
COMMENT ON TABLE anomalies IS 'Stores all detected network anomalies from ML and rule-based detection';
COMMENT ON TABLE users IS 'System users with authentication and authorization';
COMMENT ON TABLE trained_models IS 'Machine learning models for anomaly detection';

-- ================================================================================
-- COMPLETION
-- ================================================================================
-- Schema creation complete. This includes:
-- - 46 tables with proper data types
-- - Primary keys and unique constraints
-- - Performance indexes
-- - Foreign key relationships
-- - 4 views for anomaly analysis
-- - PostgreSQL extensions
-- ================================================================================
