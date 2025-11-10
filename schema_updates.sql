-- Additional database schema for authentication and user management
-- Run this to add missing tables for the NDR system

-- Users table for authentication
CREATE TABLE IF NOT EXISTS users (
    user_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username VARCHAR(50) UNIQUE NOT NULL,
    email VARCHAR(255) UNIQUE NOT NULL,
    hashed_password VARCHAR(255) NOT NULL,
    role VARCHAR(20) NOT NULL DEFAULT 'analyst',  -- admin, analyst, viewer
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_login TIMESTAMP,
    CONSTRAINT valid_role CHECK (role IN ('admin', 'analyst', 'viewer'))
);

-- Index for faster lookups
CREATE INDEX IF NOT EXISTS idx_users_username ON users(username);
CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
CREATE INDEX IF NOT EXISTS idx_users_role ON users(role);

-- User sessions table (optional - for tracking active sessions)
CREATE TABLE IF NOT EXISTS user_sessions (
    session_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    token_hash VARCHAR(64) NOT NULL,
    ip_address INET,
    user_agent TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP NOT NULL,
    is_active BOOLEAN DEFAULT TRUE
);

CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON user_sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_token_hash ON user_sessions(token_hash);

-- Audit log for tracking user actions
CREATE TABLE IF NOT EXISTS audit_log (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID REFERENCES users(user_id) ON DELETE SET NULL,
    username VARCHAR(50),
    action VARCHAR(100) NOT NULL,
    resource_type VARCHAR(50),
    resource_id VARCHAR(255),
    ip_address INET,
    user_agent TEXT,
    details JSONB,
    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_audit_log_user_id ON audit_log(user_id);
CREATE INDEX IF NOT EXISTS idx_audit_log_action ON audit_log(action);
CREATE INDEX IF NOT EXISTS idx_audit_log_timestamp ON audit_log(timestamp DESC);

-- Notification configuration table
CREATE TABLE IF NOT EXISTS notification_config (
    id SERIAL PRIMARY KEY,
    config_name VARCHAR(100) UNIQUE NOT NULL,
    notification_type VARCHAR(20) NOT NULL,  -- syslog, webhook, email
    config_data JSONB NOT NULL,
    is_enabled BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Notification history (track sent notifications)
CREATE TABLE IF NOT EXISTS notification_history (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    anomaly_id UUID REFERENCES anomalies(id) ON DELETE CASCADE,
    notification_type VARCHAR(20) NOT NULL,
    target VARCHAR(255),  -- syslog server, webhook URL, email address
    status VARCHAR(20) NOT NULL,  -- sent, failed, pending
    error_message TEXT,
    sent_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_notification_history_anomaly_id ON notification_history(anomaly_id);
CREATE INDEX IF NOT EXISTS idx_notification_history_status ON notification_history(status);

-- Whitelist management table (enhanced)
CREATE TABLE IF NOT EXISTS whitelist_entries (
    id SERIAL PRIMARY KEY,
    entry_type VARCHAR(20) NOT NULL,  -- ip, domain, cidr, user_agent
    value TEXT NOT NULL,
    protocol VARCHAR(50),
    reason TEXT,
    added_by UUID REFERENCES users(user_id) ON DELETE SET NULL,
    added_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP,
    is_active BOOLEAN DEFAULT TRUE,
    UNIQUE(entry_type, value, protocol)
);

CREATE INDEX IF NOT EXISTS idx_whitelist_type_value ON whitelist_entries(entry_type, value);

-- Training job queue for async retraining
CREATE TABLE IF NOT EXISTS training_jobs (
    job_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    triggered_by UUID REFERENCES users(user_id) ON DELETE SET NULL,
    job_type VARCHAR(50) NOT NULL,  -- full_retrain, incremental, protocol_specific
    protocols TEXT[],  -- Array of protocols to retrain
    status VARCHAR(20) NOT NULL DEFAULT 'pending',  -- pending, running, completed, failed
    progress_percent INTEGER DEFAULT 0,
    started_at TIMESTAMP,
    completed_at TIMESTAMP,
    error_message TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_training_jobs_status ON training_jobs(status);
CREATE INDEX IF NOT EXISTS idx_training_jobs_created_at ON training_jobs(created_at DESC);

-- Comments on important tables
COMMENT ON TABLE users IS 'User authentication and authorization table';
COMMENT ON TABLE audit_log IS 'Audit log for tracking all user actions';
COMMENT ON TABLE notification_config IS 'Configuration for syslog, webhook, and email notifications';
COMMENT ON TABLE notification_history IS 'History of all sent notifications';
COMMENT ON TABLE whitelist_entries IS 'Whitelist entries for false positive reduction';
COMMENT ON TABLE training_jobs IS 'Queue for managing async model training jobs';

-- Grant permissions (adjust as needed for your setup)
-- GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO ndr_admin;
-- GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO ndr_admin;
