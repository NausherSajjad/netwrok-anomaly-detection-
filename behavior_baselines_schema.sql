-- ============================================
-- BEHAVIOR BASELINE TRACKING SYSTEM
-- ============================================
-- Stores learned normal patterns for anomaly detection
-- Enables >99% accuracy by identifying true deviations

-- ============================================
-- 1. Service Connection Duration Baselines
-- ============================================
-- Tracks normal connection durations per service (SSH, HTTPS, etc.)
-- Used by: long_connections detection technique
CREATE TABLE IF NOT EXISTS service_duration_baselines (
    id SERIAL PRIMARY KEY,
    service VARCHAR(50) NOT NULL,              -- e.g., 'ssh', 'https', 'http'
    dst_ip INET,                                -- Destination IP (optional, for per-server baselines)
    dst_port INTEGER,                           -- Destination port (optional)

    -- Statistical metrics
    sample_count INTEGER NOT NULL DEFAULT 0,    -- Number of connections in baseline
    mean_duration REAL NOT NULL,                -- Average duration (seconds)
    std_duration REAL NOT NULL,                 -- Standard deviation
    min_duration REAL NOT NULL,                 -- Minimum observed
    max_duration REAL NOT NULL,                 -- Maximum observed
    p50_duration REAL NOT NULL,                 -- Median (50th percentile)
    p95_duration REAL NOT NULL,                 -- 95th percentile
    p99_duration REAL NOT NULL,                 -- 99th percentile

    -- Metadata
    first_seen TIMESTAMP NOT NULL DEFAULT NOW(),
    last_updated TIMESTAMP NOT NULL DEFAULT NOW(),
    last_sample_time TIMESTAMP NOT NULL DEFAULT NOW(),

    -- Constraints
    UNIQUE(service, dst_ip, dst_port)
);

CREATE INDEX idx_service_duration_service ON service_duration_baselines(service);
CREATE INDEX idx_service_duration_updated ON service_duration_baselines(last_updated);

-- ============================================
-- 2. User Upload/Download Baselines
-- ============================================
-- Tracks normal data transfer patterns per user/host
-- Used by: data_exfiltration detection technique
CREATE TABLE IF NOT EXISTS user_transfer_baselines (
    id SERIAL PRIMARY KEY,
    src_ip INET NOT NULL,                       -- Source IP (user/host)
    dst_ip INET,                                -- Destination IP (optional, for per-dest baselines)
    protocol VARCHAR(20),                       -- Protocol (optional: 'tcp', 'udp')

    -- Upload statistics (orig_bytes)
    upload_sample_count INTEGER NOT NULL DEFAULT 0,
    mean_upload BIGINT NOT NULL,                -- Average upload bytes
    std_upload BIGINT NOT NULL,                 -- Standard deviation
    p95_upload BIGINT NOT NULL,                 -- 95th percentile
    p99_upload BIGINT NOT NULL,                 -- 99th percentile
    max_upload BIGINT NOT NULL,                 -- Maximum observed

    -- Download statistics (resp_bytes)
    download_sample_count INTEGER NOT NULL DEFAULT 0,
    mean_download BIGINT NOT NULL,              -- Average download bytes
    std_download BIGINT NOT NULL,               -- Standard deviation
    p95_download BIGINT NOT NULL,               -- 95th percentile
    p99_download BIGINT NOT NULL,               -- 99th percentile
    max_download BIGINT NOT NULL,               -- Maximum observed

    -- Metadata
    first_seen TIMESTAMP NOT NULL DEFAULT NOW(),
    last_updated TIMESTAMP NOT NULL DEFAULT NOW(),
    last_sample_time TIMESTAMP NOT NULL DEFAULT NOW(),

    -- Constraints
    UNIQUE(src_ip, dst_ip, protocol)
);

CREATE INDEX idx_user_transfer_src ON user_transfer_baselines(src_ip);
CREATE INDEX idx_user_transfer_updated ON user_transfer_baselines(last_updated);

-- ============================================
-- 3. Application Reconnection Baselines
-- ============================================
-- Tracks normal reconnection patterns per application/service
-- Used by: multiple_reconnections detection technique
CREATE TABLE IF NOT EXISTS reconnection_baselines (
    id SERIAL PRIMARY KEY,
    src_ip INET NOT NULL,                       -- Source IP
    dst_ip INET NOT NULL,                       -- Destination IP
    dst_port INTEGER NOT NULL,                  -- Destination port (identifies service)
    service VARCHAR(50),                        -- Service name (optional)

    -- Reconnection statistics (per hour)
    sample_count INTEGER NOT NULL DEFAULT 0,
    mean_reconnects_per_hour REAL NOT NULL,     -- Average reconnections per hour
    std_reconnects_per_hour REAL NOT NULL,      -- Standard deviation
    p95_reconnects_per_hour REAL NOT NULL,      -- 95th percentile
    p99_reconnects_per_hour REAL NOT NULL,      -- 99th percentile
    max_reconnects_per_hour INTEGER NOT NULL,   -- Maximum observed

    -- Metadata
    first_seen TIMESTAMP NOT NULL DEFAULT NOW(),
    last_updated TIMESTAMP NOT NULL DEFAULT NOW(),
    last_sample_time TIMESTAMP NOT NULL DEFAULT NOW(),

    -- Constraints
    UNIQUE(src_ip, dst_ip, dst_port)
);

CREATE INDEX idx_reconnection_pair ON reconnection_baselines(src_ip, dst_ip, dst_port);
CREATE INDEX idx_reconnection_updated ON reconnection_baselines(last_updated);

-- ============================================
-- 4. Network Port Usage Baselines
-- ============================================
-- Tracks which ports are commonly used in this network
-- Used by: unknown_ports detection technique
CREATE TABLE IF NOT EXISTS network_port_baselines (
    id SERIAL PRIMARY KEY,
    dst_port INTEGER NOT NULL UNIQUE,           -- Port number

    -- Usage statistics
    connection_count BIGINT NOT NULL DEFAULT 0, -- Total connections to this port
    unique_sources INTEGER NOT NULL DEFAULT 0,  -- Number of unique source IPs
    unique_destinations INTEGER NOT NULL DEFAULT 0, -- Number of unique dest IPs

    -- Common services on this port
    most_common_service VARCHAR(50),            -- Most frequently seen service name

    -- Metadata
    first_seen TIMESTAMP NOT NULL DEFAULT NOW(),
    last_updated TIMESTAMP NOT NULL DEFAULT NOW(),
    last_seen TIMESTAMP NOT NULL DEFAULT NOW()  -- Last time this port was used
);

CREATE INDEX idx_network_port ON network_port_baselines(dst_port);
CREATE INDEX idx_network_port_usage ON network_port_baselines(connection_count DESC);

-- ============================================
-- 5. DNS Query Pattern Baselines
-- ============================================
-- Tracks normal DNS query patterns per host
-- Used by: dns_never_used, no_dns_resolution techniques
CREATE TABLE IF NOT EXISTS dns_pattern_baselines (
    id SERIAL PRIMARY KEY,
    src_ip INET NOT NULL UNIQUE,                -- Source IP (host)

    -- DNS usage statistics
    total_queries BIGINT NOT NULL DEFAULT 0,    -- Total DNS queries made
    unique_domains INTEGER NOT NULL DEFAULT 0,  -- Number of unique domains queried

    -- Query frequency (per hour)
    mean_queries_per_hour REAL NOT NULL,        -- Average queries per hour
    std_queries_per_hour REAL NOT NULL,         -- Standard deviation
    p95_queries_per_hour REAL NOT NULL,         -- 95th percentile

    -- Behavioral flags
    uses_dns BOOLEAN NOT NULL DEFAULT TRUE,     -- Does this host normally use DNS?
    dns_before_connect_ratio REAL,              -- Ratio of DNS queries before connections

    -- Metadata
    first_seen TIMESTAMP NOT NULL DEFAULT NOW(),
    last_updated TIMESTAMP NOT NULL DEFAULT NOW(),
    last_query_time TIMESTAMP NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_dns_pattern_src ON dns_pattern_baselines(src_ip);
CREATE INDEX idx_dns_pattern_updated ON dns_pattern_baselines(last_updated);

-- ============================================
-- 6. Baseline Learning Status
-- ============================================
-- Tracks learning progress and baseline quality
CREATE TABLE IF NOT EXISTS baseline_learning_status (
    id SERIAL PRIMARY KEY,
    baseline_type VARCHAR(50) NOT NULL UNIQUE,  -- e.g., 'service_duration', 'user_transfer'

    -- Learning metrics
    total_baselines INTEGER NOT NULL DEFAULT 0, -- Number of baselines learned
    mature_baselines INTEGER NOT NULL DEFAULT 0,-- Baselines with enough samples (>100)
    learning_started TIMESTAMP NOT NULL DEFAULT NOW(),
    last_update TIMESTAMP NOT NULL DEFAULT NOW(),

    -- Quality metrics
    avg_sample_count REAL,                      -- Average samples per baseline
    min_sample_count INTEGER,                   -- Minimum samples in any baseline
    max_sample_count INTEGER,                   -- Maximum samples in any baseline

    -- Status
    is_ready BOOLEAN NOT NULL DEFAULT FALSE,    -- Ready for production use?
    confidence_level REAL                       -- Overall confidence (0.0-1.0)
);

-- Initialize baseline types
INSERT INTO baseline_learning_status (baseline_type, is_ready, confidence_level)
VALUES
    ('service_duration', FALSE, 0.0),
    ('user_transfer', FALSE, 0.0),
    ('reconnection', FALSE, 0.0),
    ('network_port', FALSE, 0.0),
    ('dns_pattern', FALSE, 0.0)
ON CONFLICT (baseline_type) DO NOTHING;

-- ============================================
-- 7. ML Model Performance Tracking
-- ============================================
-- Tracks accuracy and performance of ML models over time
CREATE TABLE IF NOT EXISTS ml_model_performance (
    id SERIAL PRIMARY KEY,
    protocol VARCHAR(50) NOT NULL,              -- Protocol (e.g., 'http', 'dns')
    model_type VARCHAR(50) NOT NULL,            -- e.g., 'isolation_forest', 'one_class_svm'

    -- Performance metrics
    true_positives INTEGER NOT NULL DEFAULT 0,
    false_positives INTEGER NOT NULL DEFAULT 0,
    true_negatives INTEGER NOT NULL DEFAULT 0,
    false_negatives INTEGER NOT NULL DEFAULT 0,

    -- Calculated metrics
    accuracy REAL,                              -- (TP + TN) / (TP + TN + FP + FN)
    precision_score REAL,                       -- TP / (TP + FP)
    recall_score REAL,                          -- TP / (TP + FN)
    f1_score REAL,                              -- 2 * (precision * recall) / (precision + recall)

    -- Model parameters
    contamination REAL,                         -- Contamination parameter (for tuning)
    n_estimators INTEGER,                       -- Number of trees (for Isolation Forest)

    -- Metadata
    model_version VARCHAR(50),                  -- Model version identifier
    trained_at TIMESTAMP NOT NULL DEFAULT NOW(),
    last_evaluated TIMESTAMP NOT NULL DEFAULT NOW(),
    evaluation_sample_size INTEGER,             -- Size of test set

    UNIQUE(protocol, model_type, model_version)
);

CREATE INDEX idx_ml_performance_protocol ON ml_model_performance(protocol);
CREATE INDEX idx_ml_performance_accuracy ON ml_model_performance(accuracy DESC);

-- ============================================
-- Comments
-- ============================================

COMMENT ON TABLE service_duration_baselines IS
'Learns normal connection duration patterns per service to reduce false positives in long_connections detection';

COMMENT ON TABLE user_transfer_baselines IS
'Learns normal upload/download patterns per user to reduce false positives in data_exfiltration detection';

COMMENT ON TABLE reconnection_baselines IS
'Learns normal reconnection patterns per application to reduce false positives in multiple_reconnections detection';

COMMENT ON TABLE network_port_baselines IS
'Learns which ports are commonly used in this network to reduce false positives in unknown_ports detection';

COMMENT ON TABLE dns_pattern_baselines IS
'Learns normal DNS usage patterns per host to reduce false positives in DNS-related detections';

COMMENT ON TABLE baseline_learning_status IS
'Tracks learning progress and baseline quality for each baseline type';

COMMENT ON TABLE ml_model_performance IS
'Tracks ML model accuracy over time to enable continual learning and optimization';
