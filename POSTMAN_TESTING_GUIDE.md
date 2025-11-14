# NDR System - Complete Postman Testing Guide

## Setup Instructions

1. **Base URL**: `http://localhost:8000`
2. **Import Collection**: You can import `NDR_API_Postman_Collection.json` OR follow this guide manually
3. **Authentication**: Most endpoints require a Bearer token (get it from Step 1 below)

---

## 🔑 STEP 1: Login and Get Token (MUST DO FIRST!)

**Endpoint**: POST `/api/v1/auth/login/json`
**URL**: `http://localhost:8000/api/v1/auth/login/json`
**Method**: POST
**Headers**:
```
Content-Type: application/json
```

**Body** (raw JSON):
```json
{
    "username": "admin",
    "password": "admin123"
}
```

**Expected Response**:
```json
{
    "access_token": "eyJ0eXAiOiJKV1QiLCJhbGc...",
    "token_type": "bearer",
    "expires_in": 86400,
    "user": {
        "user_id": "uuid",
        "username": "admin",
        "email": "admin@ndr.local",
        "role": "admin"
    }
}
```

**⚠️ IMPORTANT**: Copy the `access_token` value. You'll use it in ALL subsequent requests as:
```
Authorization: Bearer YOUR_TOKEN_HERE
```

---

## 📊 CATEGORY 1: Health Check (No Auth Required)

### 1.1 Health Check
**URL**: `http://localhost:8000/api/v1/health`
**Method**: GET
**Headers**: None
**Body**: None

**Expected**: Database connection status

---

## 🔐 CATEGORY 2: Authentication

### 2.1 Get Current User
**URL**: `http://localhost:8000/api/v1/auth/me`
**Method**: GET
**Headers**:
```
Authorization: Bearer YOUR_TOKEN
```

### 2.2 Get User Permissions
**URL**: `http://localhost:8000/api/v1/auth/permissions`
**Method**: GET
**Headers**:
```
Authorization: Bearer YOUR_TOKEN
```

### 2.3 Register New User (Optional)
**URL**: `http://localhost:8000/api/v1/auth/register`
**Method**: POST
**Headers**:
```
Content-Type: application/json
```
**Body**:
```json
{
    "username": "testuser",
    "email": "test@example.com",
    "password": "password123",
    "role": "analyst"
}
```

---

## 📈 CATEGORY 3: Dashboard Statistics

### 3.1 Overview Stats
**URL**: `http://localhost:8000/api/v1/statistics/overview?time_range=24h`
**Method**: GET
**Headers**:
```
Authorization: Bearer YOUR_TOKEN
```

**Expected**: Total anomalies, hosts, connections, ports, protocols

### 3.2 Ports Used
**URL**: `http://localhost:8000/api/v1/statistics/ports?limit=20`
**Method**: GET
**Headers**:
```
Authorization: Bearer YOUR_TOKEN
```

### 3.3 Protocols Active
**URL**: `http://localhost:8000/api/v1/statistics/protocols`
**Method**: GET
**Headers**:
```
Authorization: Bearer YOUR_TOKEN
```

### 3.4 Active Hosts (Last 24h)
**URL**: `http://localhost:8000/api/v1/statistics/active-hosts?time_range=24h`
**Method**: GET
**Headers**:
```
Authorization: Bearer YOUR_TOKEN
```

### 3.5 Top Talkers
**URL**: `http://localhost:8000/api/v1/statistics/top-talkers?limit=10`
**Method**: GET
**Headers**:
```
Authorization: Bearer YOUR_TOKEN
```

### 3.6 Severity Distribution
**URL**: `http://localhost:8000/api/v1/statistics/severity-distribution`
**Method**: GET
**Headers**:
```
Authorization: Bearer YOUR_TOKEN
```

### 3.7 Detection Methods
**URL**: `http://localhost:8000/api/v1/statistics/detection-methods`
**Method**: GET
**Headers**:
```
Authorization: Bearer YOUR_TOKEN
```

### 3.8 Timeline Data (for charts)
**URL**: `http://localhost:8000/api/v1/statistics/timeline?time_range=7d&interval=1h`
**Method**: GET
**Headers**:
```
Authorization: Bearer YOUR_TOKEN
```

### 3.9 Connections Statistics
**URL**: `http://localhost:8000/api/v1/statistics/connections?time_range=24h`
**Method**: GET
**Headers**:
```
Authorization: Bearer YOUR_TOKEN
```

---

## 🚨 CATEGORY 4: Anomalies

### 4.1 List All Anomalies (Paginated)
**URL**: `http://localhost:8000/api/v1/anomalies?page=1&page_size=50&time_range=24h`
**Method**: GET
**Headers**:
```
Authorization: Bearer YOUR_TOKEN
```

**Expected**: List of anomalies with pagination info

### 4.2 List Critical Anomalies Only
**URL**: `http://localhost:8000/api/v1/anomalies?severity=critical&page_size=20`
**Method**: GET
**Headers**:
```
Authorization: Bearer YOUR_TOKEN
```

### 4.3 Filter by Protocol (e.g., conn)
**URL**: `http://localhost:8000/api/v1/anomalies?protocol=conn&page_size=20`
**Method**: GET
**Headers**:
```
Authorization: Bearer YOUR_TOKEN
```

### 4.4 Get Anomaly Details
**URL**: `http://localhost:8000/api/v1/anomalies/{anomaly_id}`
**Method**: GET
**Headers**:
```
Authorization: Bearer YOUR_TOKEN
```

**Note**: Replace `{anomaly_id}` with an actual ID from the list above

### 4.5 Mark Anomaly as False Positive
**URL**: `http://localhost:8000/api/v1/anomalies/{anomaly_id}/mark-false-positive`
**Method**: POST
**Headers**:
```
Authorization: Bearer YOUR_TOKEN
Content-Type: application/json
```
**Body**:
```json
{
    "reason": "Known internal service"
}
```

---

## 🔬 CATEGORY 5: Analyzers & Models

### 5.1 Analyzers Overview
**URL**: `http://localhost:8000/api/v1/analyzers/overview`
**Method**: GET
**Headers**:
```
Authorization: Bearer YOUR_TOKEN
```

**Expected**: Total protocols, active models, training stats

### 5.2 List All Protocols Being Analyzed
**URL**: `http://localhost:8000/api/v1/analyzers/protocols`
**Method**: GET
**Headers**:
```
Authorization: Bearer YOUR_TOKEN
```

### 5.3 Get Protocol Details (e.g., conn)
**URL**: `http://localhost:8000/api/v1/analyzers/protocols/conn`
**Method**: GET
**Headers**:
```
Authorization: Bearer YOUR_TOKEN
```

**Try with**: `conn`, `dns`, `http`, `ssh`, `ssl`

### 5.4 List All Trained Models
**URL**: `http://localhost:8000/api/v1/analyzers/models`
**Method**: GET
**Headers**:
```
Authorization: Bearer YOUR_TOKEN
```

**Expected**: 80 models (Isolation Forest + SLIPS SVM for each protocol)

### 5.5 Training History
**URL**: `http://localhost:8000/api/v1/analyzers/training-history?days=30`
**Method**: GET
**Headers**:
```
Authorization: Bearer YOUR_TOKEN
```

### 5.6 Detection History
**URL**: `http://localhost:8000/api/v1/analyzers/detection-history?days=7`
**Method**: GET
**Headers**:
```
Authorization: Bearer YOUR_TOKEN
```

### 5.7 Analyzer Health Check
**URL**: `http://localhost:8000/api/v1/analyzers/health`
**Method**: GET
**Headers**:
```
Authorization: Bearer YOUR_TOKEN
```

---

## ⚙️ CATEGORY 6: Settings

### 6.1 Get All Thresholds
**URL**: `http://localhost:8000/api/v1/settings/thresholds`
**Method**: GET
**Headers**:
```
Authorization: Bearer YOUR_TOKEN
```

### 6.2 Create/Update Threshold
**URL**: `http://localhost:8000/api/v1/settings/thresholds`
**Method**: POST
**Headers**:
```
Authorization: Bearer YOUR_TOKEN
Content-Type: application/json
```
**Body**:
```json
{
    "threshold_key": "isolation_forest_threshold",
    "threshold_value": -0.6,
    "description": "Updated IF threshold",
    "protocol": "conn",
    "category": "ml"
}
```

### 6.3 Get Whitelist
**URL**: `http://localhost:8000/api/v1/settings/whitelist`
**Method**: GET
**Headers**:
```
Authorization: Bearer YOUR_TOKEN
```

### 6.4 Add to Whitelist (IP)
**URL**: `http://localhost:8000/api/v1/settings/whitelist`
**Method**: POST
**Headers**:
```
Authorization: Bearer YOUR_TOKEN
Content-Type: application/json
```
**Body**:
```json
{
    "entry_type": "ip",
    "value": "192.168.1.100",
    "protocol": null,
    "reason": "Internal database server"
}
```

### 6.5 Add to Whitelist (Domain)
**URL**: `http://localhost:8000/api/v1/settings/whitelist`
**Method**: POST
**Headers**:
```
Authorization: Bearer YOUR_TOKEN
Content-Type: application/json
```
**Body**:
```json
{
    "entry_type": "domain",
    "value": "example.com",
    "protocol": null,
    "reason": "Trusted partner domain"
}
```

### 6.6 Get Exclusion Rules
**URL**: `http://localhost:8000/api/v1/settings/exclusions`
**Method**: GET
**Headers**:
```
Authorization: Bearer YOUR_TOKEN
```

### 6.7 Add Exclusion Rule
**URL**: `http://localhost:8000/api/v1/settings/exclusions`
**Method**: POST
**Headers**:
```
Authorization: Bearer YOUR_TOKEN
Content-Type: application/json
```
**Body**:
```json
{
    "rule_name": "Exclude internal traffic",
    "source_cidr": "192.168.1.0/24",
    "dest_cidr": "192.168.1.0/24",
    "protocol": null,
    "enabled": true,
    "reason": "Internal network traffic"
}
```

### 6.8 Get System Settings
**URL**: `http://localhost:8000/api/v1/settings/system`
**Method**: GET
**Headers**:
```
Authorization: Bearer YOUR_TOKEN
```

### 6.9 Export All Settings
**URL**: `http://localhost:8000/api/v1/settings/export`
**Method**: GET
**Headers**:
```
Authorization: Bearer YOUR_TOKEN
```

---

## 🔄 CATEGORY 7: Retraining

### 7.1 Start Manual Retraining
**URL**: `http://localhost:8000/api/v1/retrain/start`
**Method**: POST
**Headers**:
```
Authorization: Bearer YOUR_TOKEN
Content-Type: application/json
```
**Body**:
```json
{
    "protocols": ["conn", "dns"],
    "data_path": "/home/ubuntu/NSA",
    "auto_discover": true
}
```

**⚠️ Note**: This will start a long-running process. Get job_id from response.

### 7.2 Get Retraining Job Status
**URL**: `http://localhost:8000/api/v1/retrain/status/{job_id}`
**Method**: GET
**Headers**:
```
Authorization: Bearer YOUR_TOKEN
```

### 7.3 List All Training Jobs
**URL**: `http://localhost:8000/api/v1/retrain/jobs`
**Method**: GET
**Headers**:
```
Authorization: Bearer YOUR_TOKEN
```

### 7.4 Quick Retrain Single Protocol
**URL**: `http://localhost:8000/api/v1/retrain/quick/conn`
**Method**: POST
**Headers**:
```
Authorization: Bearer YOUR_TOKEN
Content-Type: application/json
```
**Body**:
```json
{
    "data_path": "/home/ubuntu/NSA"
}
```

### 7.5 Get Retraining Schedules
**URL**: `http://localhost:8000/api/v1/retrain/schedules`
**Method**: GET
**Headers**:
```
Authorization: Bearer YOUR_TOKEN
```

### 7.6 Create Retraining Schedule
**URL**: `http://localhost:8000/api/v1/retrain/schedules`
**Method**: POST
**Headers**:
```
Authorization: Bearer YOUR_TOKEN
Content-Type: application/json
```
**Body**:
```json
{
    "schedule_name": "Daily 2AM Retrain",
    "enabled": true,
    "frequency": "daily",
    "time_of_day": "02:00",
    "protocols": null,
    "data_path": "/home/ubuntu/NSA",
    "auto_discover": true
}
```

---

## 🔗 CATEGORY 8: Integrations

### 8.1 Webhook - List Configs
**URL**: `http://localhost:8000/api/v1/integrations/webhook`
**Method**: GET
**Headers**:
```
Authorization: Bearer YOUR_TOKEN
```

### 8.2 Webhook - Create Config
**URL**: `http://localhost:8000/api/v1/integrations/webhook`
**Method**: POST
**Headers**:
```
Authorization: Bearer YOUR_TOKEN
Content-Type: application/json
```
**Body**:
```json
{
    "webhook_name": "Slack Alerts",
    "webhook_url": "https://hooks.slack.com/services/YOUR/WEBHOOK/URL",
    "enabled": true,
    "http_method": "POST",
    "auth_type": "none",
    "severity_filter": ["critical", "high"],
    "retry_count": 3,
    "retry_delay_seconds": 60,
    "timeout_seconds": 30
}
```

### 8.3 Webhook - Test
**URL**: `http://localhost:8000/api/v1/integrations/webhook/{webhook_id}/test`
**Method**: POST
**Headers**:
```
Authorization: Bearer YOUR_TOKEN
```

### 8.4 Syslog - List Configs
**URL**: `http://localhost:8000/api/v1/integrations/syslog`
**Method**: GET
**Headers**:
```
Authorization: Bearer YOUR_TOKEN
```

### 8.5 Syslog - Create Config
**URL**: `http://localhost:8000/api/v1/integrations/syslog`
**Method**: POST
**Headers**:
```
Authorization: Bearer YOUR_TOKEN
Content-Type: application/json
```
**Body**:
```json
{
    "config_name": "Splunk SIEM",
    "enabled": true,
    "host": "splunk.example.com",
    "port": 514,
    "protocol": "TCP",
    "facility": 16,
    "format": "CEF",
    "severity_filter": ["critical", "high"]
}
```

### 8.6 Integration Statistics
**URL**: `http://localhost:8000/api/v1/integrations/statistics`
**Method**: GET
**Headers**:
```
Authorization: Bearer YOUR_TOKEN
```

---

## 🎯 TESTING CHECKLIST

Use this to track your testing progress:

### Authentication
- [ ] Login and get token
- [ ] Get current user
- [ ] Get permissions
- [ ] Health check

### Dashboard Statistics (9 endpoints)
- [ ] Overview stats
- [ ] Ports used
- [ ] Protocols active
- [ ] Active hosts
- [ ] Top talkers
- [ ] Severity distribution
- [ ] Detection methods
- [ ] Timeline data
- [ ] Connections stats

### Anomalies (5 endpoints)
- [ ] List all anomalies
- [ ] List critical anomalies
- [ ] Filter by protocol
- [ ] Get anomaly details
- [ ] Mark false positive

### Analyzers (7 endpoints)
- [ ] Analyzers overview
- [ ] List protocols
- [ ] Protocol details (conn)
- [ ] List all models
- [ ] Training history
- [ ] Detection history
- [ ] Health check

### Settings (9 endpoints)
- [ ] Get thresholds
- [ ] Update threshold
- [ ] Get whitelist
- [ ] Add to whitelist
- [ ] Get exclusions
- [ ] Add exclusion
- [ ] Get system settings
- [ ] Export settings

### Retraining (6 endpoints)
- [ ] List training jobs
- [ ] Get retraining schedules
- [ ] Create schedule (optional - don't run start/quick unless needed)

### Integrations (6 endpoints)
- [ ] List webhook configs
- [ ] List syslog configs
- [ ] Integration statistics

---

## 📝 IMPORTANT NOTES

1. **Always login first** to get the token
2. **Replace YOUR_TOKEN** with the actual token in all requests
3. **Replace {anomaly_id}** with actual ID from the anomaly list
4. **Don't run retraining** unless you want to start a long process
5. **Database has 3.7M anomalies** already stored, so list endpoints will return data
6. **80 models are trained** (40 protocols × 2 model types)

---

## 🚀 RECOMMENDED TESTING ORDER

1. **Health Check** (no auth)
2. **Login** (get token)
3. **Dashboard Statistics** (verify data is flowing)
4. **Analyzers Overview & Models** (verify 80 models exist)
5. **Anomalies List** (verify 3.7M+ anomalies)
6. **Settings** (view configs)
7. **Integrations** (view webhook/syslog configs)
8. **Retraining** (view schedules only)

---

## ✅ EXPECTED RESULTS

- **Dashboard**: Should show data for 3.7M anomalies across 40 protocols
- **Models**: Should show 80 models (40 protocols × 2 types)
- **Protocols**: conn, dns, http, ssh, ssl, smtp, etc.
- **Users**: admin (admin role), analyst (analyst role)
- **All responses**: Should return 200 OK with JSON data

---

Good luck with testing! Let me know which endpoint fails (if any) and I'll help debug.
