# NDR System - Backend API Documentation

## Overview

This is the complete backend system for the Network Detection and Response (NDR) application. It provides comprehensive REST APIs for the frontend dashboard, implementing all features from the job requirements.

## Architecture

```
NDR Backend System
├── Database Layer (PostgreSQL)
│   ├── Models storage (trained ML models)
│   ├── Anomalies storage
│   ├── Users & Authentication
│   ├── Configuration & Settings
│   └── Audit logs
├── API Layer (FastAPI)
│   ├── Authentication APIs (JWT, OAuth2, SAML)
│   ├── Dashboard Statistics APIs
│   ├── Anomaly Management APIs
│   ├── Settings & Configuration APIs
│   ├── Analyzer/Protocol Status APIs
│   ├── Model Retraining APIs
│   └── Integration APIs (Syslog, Webhook)
├── Detection Layer
│   ├── ML Detection (Isolation Forest, SLIPS-SVM)
│   ├── Rule-based Detection (rules.yaml)
│   ├── False Positive Reduction
│   └── SHAP/LIME Explainability
└── Integration Layer
    ├── Syslog Integration (RFC5424, RFC3164, CEF, LEEF)
    ├── Webhook Integration (Slack, Teams, Discord, Custom)
    └── Notification Management
```

## Setup Instructions

### 1. Database Setup

**Prerequisites:**
- PostgreSQL 13+ installed
- Database user with CREATE privileges

**Step 1: Create Database**
```bash
# Connect to PostgreSQL
psql -U postgres

# Create database and user
CREATE DATABASE ndr_db;
CREATE USER ndr_admin WITH PASSWORD 'your_secure_password';
GRANT ALL PRIVILEGES ON DATABASE ndr_db TO ndr_admin;
```

**Step 2: Run Schema Updates**
```bash
# Run the main schema (from schema_updates.sql)
psql -U ndr_admin -d ndr_db -f schema_updates.sql

# Run the complete schema with new tables
psql -U ndr_admin -d ndr_db -f schema_updates_complete.sql
```

**Step 3: Configure Environment Variables**
Create a `.env` file in the project root:
```env
# Database Configuration
DB_HOST=localhost
DB_PORT=5432
DB_NAME=ndr_db
DB_USER=ndr_admin
DB_PASSWORD=your_secure_password
DB_MIN_CONNECTIONS=2
DB_MAX_CONNECTIONS=10

# JWT Configuration
JWT_SECRET_KEY=your-super-secret-jwt-key-change-in-production
JWT_ALGORITHM=HS256
ACCESS_TOKEN_EXPIRE_MINUTES=1440

# API Configuration
API_HOST=0.0.0.0
API_PORT=8000
API_CORS_ORIGINS=*
```

### 2. Python Dependencies

**Install required packages:**
```bash
pip install fastapi uvicorn psycopg2-binary python-jose[cryptography] passlib[bcrypt] python-dotenv requests pydantic python-multipart
```

### 3. Start the API Server

```bash
# Development mode (with auto-reload)
python api_server.py

# OR using uvicorn directly
uvicorn api_server:app --host 0.0.0.0 --port 8000 --reload

# Production mode
uvicorn api_server:app --host 0.0.0.0 --port 8000 --workers 4
```

**The API server will start on:** `http://localhost:8000`

**Access API documentation at:**
- Swagger UI: `http://localhost:8000/api/docs`
- ReDoc: `http://localhost:8000/api/redoc`

## API Endpoints Overview

### Authentication APIs (`/api/v1/auth`)

| Endpoint | Method | Description | Auth Required |
|----------|--------|-------------|---------------|
| `/auth/register` | POST | Register new user | No |
| `/auth/login` | POST | User login (returns JWT) | No |
| `/auth/refresh` | POST | Refresh JWT token | Yes |
| `/auth/me` | GET | Get current user info | Yes |
| `/auth/users` | GET | List all users | Yes (Admin) |

**Default Users:**
- Admin: `username: admin, password: admin123`
- Analyst: `username: analyst, password: analyst123`

**⚠️ IMPORTANT:** Change default passwords in production!

### Dashboard Statistics APIs (`/api/v1/statistics`)

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/statistics/overview` | GET | Dashboard overview stats |
| `/statistics/ports` | GET | Ports used in network |
| `/statistics/protocols` | GET | Protocols in use |
| `/statistics/active-hosts` | GET | Active hosts (source IPs) |
| `/statistics/top-talkers` | GET | Most active IPs |
| `/statistics/severity-distribution` | GET | Anomalies by severity |
| `/statistics/detection-methods` | GET | Detections by method |
| `/statistics/timeline` | GET | Time-series anomaly data |
| `/statistics/connections` | GET | Connection statistics |

### Anomaly Management APIs (`/api/v1/anomalies`)

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/anomalies` | GET | Get anomalies (paginated, filtered) |
| `/anomalies/{id}` | GET | Get anomaly details |
| `/anomalies/{id}/mark-false-positive` | POST | Mark as false positive |

**Query Parameters for `/anomalies`:**
- `page`: Page number (default: 1)
- `page_size`: Results per page (default: 50, max: 1000)
- `severity`: Filter by severity (critical, high, medium, low)
- `protocol`: Filter by protocol (conn, dns, http, etc.)
- `time_range`: Time range (24h, 48h, 7d, 30d)

### Settings & Configuration APIs (`/api/v1/settings`)

| Endpoint | Method | Description | Admin Only |
|----------|--------|-------------|------------|
| `/settings/thresholds` | GET | Get all thresholds | No |
| `/settings/thresholds` | POST | Create/update threshold | Yes |
| `/settings/thresholds/{key}` | DELETE | Delete threshold | Yes |
| `/settings/whitelist` | GET | Get whitelist entries | No |
| `/settings/whitelist` | POST | Add whitelist entry | Yes |
| `/settings/whitelist/{id}` | DELETE | Delete whitelist entry | Yes |
| `/settings/exclusions` | GET | Get exclusion rules | No |
| `/settings/exclusions` | POST | Add exclusion rule | Yes |
| `/settings/exclusions/{id}` | PUT | Update exclusion rule | Yes |
| `/settings/exclusions/{id}` | DELETE | Delete exclusion rule | Yes |
| `/settings/system` | GET | Get system settings | No |
| `/settings/system` | POST | Update system setting | Yes |
| `/settings/export` | GET | Export all settings | No |

### Analyzer/Protocol Status APIs (`/api/v1/analyzers`)

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/analyzers/overview` | GET | Analyzers overview |
| `/analyzers/protocols` | GET | List all protocols |
| `/analyzers/protocols/{protocol}` | GET | Protocol details |
| `/analyzers/models` | GET | List all trained models |
| `/analyzers/training-history` | GET | Training history logs |
| `/analyzers/detection-history` | GET | Detection history logs |
| `/analyzers/health` | GET | Analyzer health check |

### Model Retraining APIs (`/api/v1/retrain`)

| Endpoint | Method | Description | Admin Only |
|----------|--------|-------------|------------|
| `/retrain/start` | POST | Start manual retraining | Yes |
| `/retrain/status/{job_id}` | GET | Get training job status | No |
| `/retrain/jobs` | GET | List training jobs | No |
| `/retrain/quick/{protocol}` | POST | Quick retrain protocol | Yes |
| `/retrain/schedules` | GET | Get retraining schedules | No |
| `/retrain/schedules` | POST | Create schedule | Yes |
| `/retrain/schedules/{id}` | PUT | Update schedule | Yes |
| `/retrain/schedules/{id}` | DELETE | Delete schedule | Yes |

**Retraining Schedule Frequencies:**
- `daily`: Run every day at specified time
- `weekly`: Run weekly on specified day
- `monthly`: Run monthly on specified day

### Integration APIs (`/api/v1/integrations`)

#### Syslog Integration

| Endpoint | Method | Description | Admin Only |
|----------|--------|-------------|------------|
| `/integrations/syslog` | GET | Get syslog configs | No |
| `/integrations/syslog` | POST | Create syslog config | Yes |
| `/integrations/syslog/{id}` | PUT | Update syslog config | Yes |
| `/integrations/syslog/{id}` | DELETE | Delete syslog config | Yes |
| `/integrations/syslog/{id}/test` | POST | Test syslog connection | Yes |
| `/integrations/syslog/deliveries` | GET | Get syslog delivery logs | No |

**Supported Syslog Formats:**
- `RFC5424`: Modern syslog format
- `RFC3164`: Legacy BSD syslog
- `CEF`: Common Event Format (ArcSight, Splunk)
- `LEEF`: Log Event Extended Format (QRadar)

**Supported Protocols:**
- `UDP`: Port 514 (default)
- `TCP`: Port 514 or custom
- `TLS`: Encrypted syslog

#### Webhook Integration

| Endpoint | Method | Description | Admin Only |
|----------|--------|-------------|------------|
| `/integrations/webhook` | GET | Get webhook configs | No |
| `/integrations/webhook` | POST | Create webhook config | Yes |
| `/integrations/webhook/{id}` | PUT | Update webhook config | Yes |
| `/integrations/webhook/{id}` | DELETE | Delete webhook config | Yes |
| `/integrations/webhook/{id}/test` | POST | Test webhook endpoint | Yes |
| `/integrations/webhook/deliveries` | GET | Get webhook delivery logs | No |

**Supported Webhook Formats:**
- `standard`: Generic JSON format
- `slack`: Slack-compatible format
- `teams`: Microsoft Teams format
- `discord`: Discord webhook format

**Authentication Types:**
- `none`: No authentication
- `bearer`: Bearer token
- `basic`: Basic HTTP auth
- `api_key`: API key in header

### Integration Statistics

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/integrations/statistics` | GET | Get integration delivery stats |

## Role-Based Access Control (RBAC)

### Roles and Permissions

**Admin Role:**
- ✅ View anomalies
- ✅ Mark false positives
- ✅ Modify settings (thresholds, whitelist, exclusions)
- ✅ Manage users
- ✅ Trigger training
- ✅ Manage whitelist
- ✅ Export data
- ✅ Manage integrations (Syslog, Webhook)

**Analyst Role:**
- ✅ View anomalies
- ✅ Mark false positives
- ✅ Export data
- ❌ Modify settings
- ❌ Manage users
- ❌ Trigger training
- ❌ Manage whitelist

**Viewer Role:**
- ✅ View anomalies
- ❌ Everything else

### Using RBAC in API Calls

All protected endpoints require a JWT token in the `Authorization` header:

```bash
# Login to get token
curl -X POST http://localhost:8000/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username": "admin", "password": "admin123"}'

# Use token in subsequent requests
curl -X GET http://localhost:8000/api/v1/settings/thresholds \
  -H "Authorization: Bearer YOUR_JWT_TOKEN"
```

## Detection Techniques Implemented

### ✅ Completed Detection Techniques

1. **Long connections** - Connections exceeding duration threshold
2. **Successful SSH connections** - SSH authentication success
3. **Connections without DNS resolution** - Direct IP connections
4. **DNS resolutions to IPs never used** - DNS queries with no traffic
5. **Connections to unknown ports** - Non-standard port usage
6. **Data exfiltration** - Large outbound data transfers
7. **Connections to port 0** - Invalid port usage
8. **Multiple reconnection attempts** - Connection retry patterns
9. **Connection to multiple ports** - Port scanning behavior
10. **Bad SMTP logins** - Failed SMTP authentication
11. **SMTP login bruteforce** - Multiple SMTP auth failures
12. **DNS ARPA Scans** - PTR record enumeration
13. **Multiple SSH versions** - SSH version changing
14. **Weird HTTP methods** - Unusual HTTP verbs (PUT, DELETE, etc.)
15. **Non-SSL connections on port 443** - Cleartext on TLS port
16. **Connection to private IPs** - RFC1918 address communication
17. **High entropy DNS TXT answers** - Potential data exfiltration via DNS
18. **GRE tunnels** - GRE protocol usage
19. **GRE tunnel scan** - GRE tunnel enumeration
20. **Invalid DNS resolutions** - DNS errors (NXDOMAIN, etc.)
21. **Malicious JA3 hashes** (configurable) - TLS fingerprinting
22. **Malicious SSL certificates** (configurable) - Certificate blacklist
23. **Alerts from Zeek** (self-signed certs, invalid certs, scans) - Zeek notice log integration

### 📝 Detection Techniques Requiring External Data

These detection techniques require external APIs or threat intelligence feeds:

- **Young domains** - Requires domain age API (DomainTools, WhoisXML, etc.)
- **Zero Day detection** - Requires threat intelligence feed

### 🔄 State-Tracking Detection Techniques

These require persistent state tracking across detection runs:

- **Devices changing IPs** - Requires MAC-IP mapping history
- **SSH version changing** - Requires per-host SSH version history

## Syslog Integration Guide

### Example: Send to Splunk

```bash
curl -X POST http://localhost:8000/api/v1/integrations/syslog \
  -H "Authorization: Bearer YOUR_JWT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "config_name": "Splunk SIEM",
    "enabled": true,
    "host": "splunk.example.com",
    "port": 514,
    "protocol": "TCP",
    "facility": 16,
    "format": "CEF",
    "severity_filter": ["critical", "high"],
    "protocol_filter": null
  }'
```

### Example: Send to QRadar

```bash
curl -X POST http://localhost:8000/api/v1/integrations/syslog \
  -H "Authorization: Bearer YOUR_JWT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "config_name": "IBM QRadar",
    "enabled": true,
    "host": "qradar.example.com",
    "port": 514,
    "protocol": "UDP",
    "facility": 16,
    "format": "LEEF",
    "severity_filter": null,
    "protocol_filter": null
  }'
```

## Webhook Integration Guide

### Example: Send to Slack

```bash
curl -X POST http://localhost:8000/api/v1/integrations/webhook \
  -H "Authorization: Bearer YOUR_JWT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "webhook_name": "Slack Notifications",
    "webhook_url": "https://hooks.slack.com/services/YOUR/SLACK/WEBHOOK",
    "enabled": true,
    "http_method": "POST",
    "auth_type": "none",
    "severity_filter": ["critical", "high"],
    "retry_count": 3,
    "retry_delay_seconds": 60,
    "timeout_seconds": 30
  }'
```

### Example: Send to Microsoft Teams

```bash
curl -X POST http://localhost:8000/api/v1/integrations/webhook \
  -H "Authorization: Bearer YOUR_JWT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "webhook_name": "Teams Alerts",
    "webhook_url": "https://outlook.office.com/webhook/YOUR/TEAMS/WEBHOOK",
    "enabled": true,
    "http_method": "POST",
    "auth_type": "none",
    "severity_filter": ["critical"],
    "retry_count": 3,
    "retry_delay_seconds": 60,
    "timeout_seconds": 30
  }'
```

### Example: Custom Webhook with Bearer Auth

```bash
curl -X POST http://localhost:8000/api/v1/integrations/webhook \
  -H "Authorization: Bearer YOUR_JWT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "webhook_name": "Custom SOAR",
    "webhook_url": "https://soar.example.com/api/webhooks/ndr",
    "enabled": true,
    "http_method": "POST",
    "headers": {"X-Custom-Header": "value"},
    "auth_type": "bearer",
    "auth_token": "your-bearer-token-here",
    "severity_filter": null,
    "protocol_filter": null,
    "retry_count": 5,
    "retry_delay_seconds": 120,
    "timeout_seconds": 60
  }'
```

## Scheduled Retraining

### Example: Daily Retraining at 2 AM

```bash
curl -X POST http://localhost:8000/api/v1/retrain/schedules \
  -H "Authorization: Bearer YOUR_JWT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "schedule_name": "Daily Model Retrain",
    "enabled": true,
    "frequency": "daily",
    "time_of_day": "02:00",
    "protocols": null,
    "data_path": "/home/ubuntu/NSA",
    "auto_discover": true
  }'
```

### Example: Weekly Retraining on Sundays

```bash
curl -X POST http://localhost:8000/api/v1/retrain/schedules \
  -H "Authorization: Bearer YOUR_JWT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "schedule_name": "Weekly Sunday Retrain",
    "enabled": true,
    "frequency": "weekly",
    "time_of_day": "03:00",
    "day_of_week": 6,
    "protocols": ["conn", "dns", "http"],
    "data_path": "/home/ubuntu/NSA",
    "auto_discover": true
  }'
```

## Security Considerations

### Production Deployment Checklist

- [ ] Change default admin/analyst passwords
- [ ] Generate strong JWT_SECRET_KEY (use `openssl rand -hex 32`)
- [ ] Configure specific CORS origins (don't use `*` in production)
- [ ] Use HTTPS for API server (reverse proxy with nginx/Apache)
- [ ] Enable PostgreSQL SSL connections
- [ ] Restrict database access to application server only
- [ ] Set up firewall rules (allow only necessary ports)
- [ ] Enable audit logging for compliance
- [ ] Implement rate limiting for API endpoints
- [ ] Set up monitoring and alerting
- [ ] Regular security updates for dependencies
- [ ] Encrypt sensitive data (auth tokens) in database

### OAuth2 & SAML Setup

OAuth2 and SAML providers are partially implemented. To complete setup:

1. **OAuth2 (Google, GitHub):**
   - Update `oauth2_providers` table with your client ID/secret
   - Configure redirect URIs in provider dashboard
   - Implement callback handlers in `auth.py`

2. **SAML:**
   - Update `saml_providers` table with IdP metadata
   - Configure ACS URL in IdP
   - Implement assertion validation in `auth.py`

## Troubleshooting

### Database Connection Issues

```bash
# Test database connection
python -c "from database import get_db; db = get_db(); print('✅ Connected' if db.test_connection() else '❌ Failed')"
```

### API Server Not Starting

```bash
# Check if port 8000 is already in use
netstat -ano | findstr :8000  # Windows
lsof -i :8000  # Linux/Mac

# Try different port
uvicorn api_server:app --host 0.0.0.0 --port 8080
```

### Module Import Errors

```bash
# Ensure all dependencies are installed
pip install -r requirements.txt

# Check Python path
python -c "import sys; print('\n'.join(sys.path))"
```

## Support & Maintenance

### Logs

- **API Server Logs:** Console output (stdout)
- **Database Logs:** PostgreSQL log directory
- **Training Logs:** `training_logs` table in database
- **Detection Logs:** `detection_logs` table in database
- **Audit Logs:** `audit_log` table in database

### Monitoring

Health check endpoint: `GET /api/v1/health`

Returns:
```json
{
  "status": "healthy",
  "database": "connected",
  "timestamp": "2025-01-11T10:30:00Z"
}
```

## Files Overview

### Core Files
- `api_server.py` - Main FastAPI application
- `database.py` - Database connection and operations
- `anomaly_detector.py` - Core detection logic

### API Modules
- `auth_endpoints.py` - Authentication endpoints
- `settings_api.py` - Settings & configuration APIs
- `statistics_api.py` - Dashboard statistics APIs
- `analyzers_api.py` - Analyzer/protocol status APIs
- `retrain_api.py` - Model retraining APIs
- `integrations_api.py` - Syslog & Webhook APIs

### Integration Modules
- `syslog_integration.py` - Syslog client & formatting
- `webhook_integration.py` - Webhook client & delivery
- `notifications.py` - Notification manager

### Database Schemas
- `schema_updates.sql` - Original schema
- `schema_updates_complete.sql` - Complete schema with new tables

### Configuration
- `.env` - Environment variables
- `rules.yaml` - Detection rules configuration

## What's Next?

### Frontend Integration

The frontend should connect to these APIs:

1. **Dashboard Page:** Use `/api/v1/statistics/*` endpoints
2. **Anomalies Page:** Use `/api/v1/anomalies` endpoint
3. **Analyzers Page:** Use `/api/v1/analyzers/*` endpoints
4. **Settings Page:** Use `/api/v1/settings/*` endpoints

### Future Enhancements

- [ ] Complete OAuth2 implementation (Google, GitHub, Microsoft)
- [ ] Complete SAML implementation
- [ ] Implement state-tracking for advanced detections
- [ ] Add young domains detection with external API
- [ ] Add zero-day detection with threat intelligence feeds
- [ ] Implement GraphQL API option
- [ ] Add WebSocket support for real-time anomaly streaming
- [ ] Implement API rate limiting and throttling
- [ ] Add Prometheus metrics endpoint
- [ ] Create Docker containerization
- [ ] Add Kubernetes deployment manifests

---

**For questions or issues, please refer to the project documentation or contact the development team.**
