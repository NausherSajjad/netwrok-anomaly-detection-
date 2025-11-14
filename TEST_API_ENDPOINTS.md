# NDR API Endpoints - Testing Guide

## Step-by-Step Testing Instructions

### Prerequisites
1. Database must be running and schema updated
2. API server must be running: `python api_server.py`
3. Use Postman, curl, or the provided Python script

---

## 1️⃣ Authentication APIs

### 1.1 Register New User
```bash
curl -X POST http://localhost:8000/api/v1/auth/register \
  -H "Content-Type: application/json" \
  -d '{
    "username": "testuser",
    "email": "test@example.com",
    "password": "password123",
    "role": "analyst"
  }'
```

**Expected Response:**
```json
{
  "user_id": "uuid-here",
  "username": "testuser",
  "email": "test@example.com",
  "role": "analyst",
  "is_active": true
}
```

### 1.2 Login (Get JWT Token)
```bash
curl -X POST http://localhost:8000/api/v1/auth/login/json \
  -H "Content-Type: application/json" \
  -d '{
    "username": "admin",
    "password": "admin123"
  }'
```

**Expected Response:**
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

**💾 SAVE THE TOKEN** - You'll need it for all protected endpoints!

### 1.3 Get Current User Info
```bash
curl -X GET http://localhost:8000/api/v1/auth/me \
  -H "Authorization: Bearer YOUR_TOKEN_HERE"
```

### 1.4 Get User Permissions
```bash
curl -X GET http://localhost:8000/api/v1/auth/permissions \
  -H "Authorization: Bearer YOUR_TOKEN_HERE"
```

---

## 2️⃣ Dashboard Statistics APIs

### 2.1 Overview Stats
```bash
curl -X GET "http://localhost:8000/api/v1/statistics/overview?time_range=24h" \
  -H "Authorization: Bearer YOUR_TOKEN_HERE"
```

### 2.2 Ports Used
```bash
curl -X GET "http://localhost:8000/api/v1/statistics/ports?limit=20" \
  -H "Authorization: Bearer YOUR_TOKEN_HERE"
```

### 2.3 Protocols Active
```bash
curl -X GET http://localhost:8000/api/v1/statistics/protocols \
  -H "Authorization: Bearer YOUR_TOKEN_HERE"
```

### 2.4 Active Hosts
```bash
curl -X GET "http://localhost:8000/api/v1/statistics/active-hosts?time_range=24h" \
  -H "Authorization: Bearer YOUR_TOKEN_HERE"
```

### 2.5 Timeline Data
```bash
curl -X GET "http://localhost:8000/api/v1/statistics/timeline?time_range=7d&interval=1h" \
  -H "Authorization: Bearer YOUR_TOKEN_HERE"
```

---

## 3️⃣ Anomalies APIs

### 3.1 List Anomalies (with filters)
```bash
# All anomalies (paginated)
curl -X GET "http://localhost:8000/api/v1/anomalies?page=1&page_size=50" \
  -H "Authorization: Bearer YOUR_TOKEN_HERE"

# Filter by severity
curl -X GET "http://localhost:8000/api/v1/anomalies?severity=critical&page_size=20" \
  -H "Authorization: Bearer YOUR_TOKEN_HERE"

# Filter by protocol
curl -X GET "http://localhost:8000/api/v1/anomalies?protocol=conn&page_size=20" \
  -H "Authorization: Bearer YOUR_TOKEN_HERE"

# Filter by time range
curl -X GET "http://localhost:8000/api/v1/anomalies?time_range=24h" \
  -H "Authorization: Bearer YOUR_TOKEN_HERE"
```

### 3.2 Get Anomaly Details
```bash
curl -X GET http://localhost:8000/api/v1/anomalies/ANOMALY_ID_HERE \
  -H "Authorization: Bearer YOUR_TOKEN_HERE"
```

### 3.3 Mark False Positive
```bash
curl -X POST http://localhost:8000/api/v1/anomalies/ANOMALY_ID_HERE/mark-false-positive \
  -H "Authorization: Bearer YOUR_TOKEN_HERE" \
  -H "Content-Type: application/json" \
  -d '{"reason": "Known internal service"}'
```

---

## 4️⃣ Analyzers APIs

### 4.1 Analyzers Overview
```bash
curl -X GET http://localhost:8000/api/v1/analyzers/overview \
  -H "Authorization: Bearer YOUR_TOKEN_HERE"
```

### 4.2 List Protocols
```bash
curl -X GET http://localhost:8000/api/v1/analyzers/protocols \
  -H "Authorization: Bearer YOUR_TOKEN_HERE"
```

### 4.3 Protocol Details
```bash
curl -X GET http://localhost:8000/api/v1/analyzers/protocols/conn \
  -H "Authorization: Bearer YOUR_TOKEN_HERE"
```

### 4.4 List Trained Models
```bash
curl -X GET http://localhost:8000/api/v1/analyzers/models \
  -H "Authorization: Bearer YOUR_TOKEN_HERE"
```

### 4.5 Training History
```bash
curl -X GET "http://localhost:8000/api/v1/analyzers/training-history?limit=50" \
  -H "Authorization: Bearer YOUR_TOKEN_HERE"
```

### 4.6 Health Check
```bash
curl -X GET http://localhost:8000/api/v1/analyzers/health \
  -H "Authorization: Bearer YOUR_TOKEN_HERE"
```

---

## 5️⃣ Settings APIs

### 5.1 Get All Thresholds
```bash
curl -X GET http://localhost:8000/api/v1/settings/thresholds \
  -H "Authorization: Bearer YOUR_TOKEN_HERE"
```

### 5.2 Update Threshold
```bash
curl -X POST http://localhost:8000/api/v1/settings/thresholds \
  -H "Authorization: Bearer YOUR_TOKEN_HERE" \
  -H "Content-Type: application/json" \
  -d '{
    "threshold_key": "isolation_forest_threshold",
    "threshold_value": -0.6,
    "description": "Updated IF threshold",
    "protocol": "conn",
    "category": "ml"
  }'
```

### 5.3 Get Whitelist
```bash
curl -X GET http://localhost:8000/api/v1/settings/whitelist \
  -H "Authorization: Bearer YOUR_TOKEN_HERE"
```

### 5.4 Add Whitelist Entry
```bash
curl -X POST http://localhost:8000/api/v1/settings/whitelist \
  -H "Authorization: Bearer YOUR_TOKEN_HERE" \
  -H "Content-Type: application/json" \
  -d '{
    "entry_type": "ip",
    "value": "192.168.1.100",
    "protocol": null,
    "reason": "Internal database server"
  }'
```

### 5.5 Get Exclusion Rules
```bash
curl -X GET http://localhost:8000/api/v1/settings/exclusions \
  -H "Authorization: Bearer YOUR_TOKEN_HERE"
```

### 5.6 Add Exclusion Rule
```bash
curl -X POST http://localhost:8000/api/v1/settings/exclusions \
  -H "Authorization: Bearer YOUR_TOKEN_HERE" \
  -H "Content-Type: application/json" \
  -d '{
    "rule_name": "Exclude internal traffic",
    "source_cidr": "192.168.1.0/24",
    "dest_cidr": "192.168.1.0/24",
    "protocol": null,
    "enabled": true,
    "reason": "Internal network traffic"
  }'
```

### 5.7 Export All Settings
```bash
curl -X GET http://localhost:8000/api/v1/settings/export \
  -H "Authorization: Bearer YOUR_TOKEN_HERE" \
  --output settings_backup.json
```

---

## 6️⃣ Retraining APIs

### 6.1 Start Manual Retraining
```bash
curl -X POST http://localhost:8000/api/v1/retrain/start \
  -H "Authorization: Bearer YOUR_TOKEN_HERE" \
  -H "Content-Type: application/json" \
  -d '{
    "protocols": ["conn", "dns"],
    "data_path": "/home/ubuntu/NSA",
    "auto_discover": true
  }'
```

### 6.2 Get Retraining Job Status
```bash
curl -X GET http://localhost:8000/api/v1/retrain/status/JOB_ID_HERE \
  -H "Authorization: Bearer YOUR_TOKEN_HERE"
```

### 6.3 List All Training Jobs
```bash
curl -X GET http://localhost:8000/api/v1/retrain/jobs \
  -H "Authorization: Bearer YOUR_TOKEN_HERE"
```

### 6.4 Quick Retrain Single Protocol
```bash
curl -X POST http://localhost:8000/api/v1/retrain/quick/conn \
  -H "Authorization: Bearer YOUR_TOKEN_HERE" \
  -H "Content-Type: application/json" \
  -d '{
    "data_path": "/home/ubuntu/NSA"
  }'
```

### 6.5 Get Retraining Schedules
```bash
curl -X GET http://localhost:8000/api/v1/retrain/schedules \
  -H "Authorization: Bearer YOUR_TOKEN_HERE"
```

### 6.6 Create Retraining Schedule
```bash
curl -X POST http://localhost:8000/api/v1/retrain/schedules \
  -H "Authorization: Bearer YOUR_TOKEN_HERE" \
  -H "Content-Type: application/json" \
  -d '{
    "schedule_name": "Daily 2AM Retrain",
    "enabled": true,
    "frequency": "daily",
    "time_of_day": "02:00",
    "protocols": null,
    "data_path": "/home/ubuntu/NSA",
    "auto_discover": true
  }'
```

---

## 7️⃣ Integration APIs

### 7.1 Webhook - List Configs
```bash
curl -X GET http://localhost:8000/api/v1/integrations/webhook \
  -H "Authorization: Bearer YOUR_TOKEN_HERE"
```

### 7.2 Webhook - Create Config
```bash
curl -X POST http://localhost:8000/api/v1/integrations/webhook \
  -H "Authorization: Bearer YOUR_TOKEN_HERE" \
  -H "Content-Type: application/json" \
  -d '{
    "webhook_name": "Slack Alerts",
    "webhook_url": "https://hooks.slack.com/services/YOUR/WEBHOOK/URL",
    "enabled": true,
    "http_method": "POST",
    "auth_type": "none",
    "severity_filter": ["critical", "high"],
    "retry_count": 3,
    "retry_delay_seconds": 60,
    "timeout_seconds": 30
  }'
```

### 7.3 Webhook - Test Endpoint
```bash
curl -X POST http://localhost:8000/api/v1/integrations/webhook/WEBHOOK_ID/test \
  -H "Authorization: Bearer YOUR_TOKEN_HERE"
```

### 7.4 Syslog - List Configs
```bash
curl -X GET http://localhost:8000/api/v1/integrations/syslog \
  -H "Authorization: Bearer YOUR_TOKEN_HERE"
```

### 7.5 Syslog - Create Config
```bash
curl -X POST http://localhost:8000/api/v1/integrations/syslog \
  -H "Authorization: Bearer YOUR_TOKEN_HERE" \
  -H "Content-Type: application/json" \
  -d '{
    "config_name": "Splunk SIEM",
    "enabled": true,
    "host": "splunk.example.com",
    "port": 514,
    "protocol": "TCP",
    "facility": 16,
    "format": "CEF",
    "severity_filter": ["critical", "high"]
  }'
```

### 7.6 Integration Statistics
```bash
curl -X GET http://localhost:8000/api/v1/integrations/statistics \
  -H "Authorization: Bearer YOUR_TOKEN_HERE"
```

---

## 8️⃣ OAuth2 & SAML (Browser Only)

### 8.1 OAuth2 - Google Login
Open in browser:
```
http://localhost:8000/api/v1/auth/oauth/google/authorize
```

### 8.2 OAuth2 - GitHub Login
Open in browser:
```
http://localhost:8000/api/v1/auth/oauth/github/authorize
```

### 8.3 SAML - SSO Login
Open in browser:
```
http://localhost:8000/api/v1/auth/saml/login
```

### 8.4 SAML - Get Metadata
```bash
curl -X GET http://localhost:8000/api/v1/auth/saml/metadata
```

---

## 📊 Testing Checklist

- [ ] 1. Database connection works
- [ ] 2. User registration works
- [ ] 3. Login returns valid JWT token
- [ ] 4. Dashboard statistics API works
- [ ] 5. Anomalies list API works
- [ ] 6. Anomaly details API works
- [ ] 7. False positive marking works
- [ ] 8. Analyzers overview works
- [ ] 9. Protocol list works
- [ ] 10. Trained models list works
- [ ] 11. Thresholds CRUD works
- [ ] 12. Whitelist CRUD works
- [ ] 13. Exclusions CRUD works
- [ ] 14. Manual retraining trigger works
- [ ] 15. Retraining schedule CRUD works
- [ ] 16. Webhook CRUD works
- [ ] 17. Webhook test works
- [ ] 18. Syslog CRUD works
- [ ] 19. Integration statistics works
- [ ] 20. Settings export works

---

## 🐍 Automated Testing Script

Save as `test_apis.py`:

```python
import requests
import json

BASE_URL = "http://localhost:8000"
TOKEN = None

def login():
    global TOKEN
    response = requests.post(
        f"{BASE_URL}/api/v1/auth/login/json",
        json={"username": "admin", "password": "admin123"}
    )
    TOKEN = response.json()["access_token"]
    print(f"✅ Login successful. Token: {TOKEN[:20]}...")

def test_endpoint(name, method, path, **kwargs):
    headers = {"Authorization": f"Bearer {TOKEN}"}
    if method == "GET":
        response = requests.get(f"{BASE_URL}{path}", headers=headers, **kwargs)
    elif method == "POST":
        response = requests.post(f"{BASE_URL}{path}", headers=headers, **kwargs)

    if response.status_code < 300:
        print(f"✅ {name}: {response.status_code}")
    else:
        print(f"❌ {name}: {response.status_code} - {response.text[:100]}")

# Run tests
login()
test_endpoint("Get current user", "GET", "/api/v1/auth/me")
test_endpoint("Get overview stats", "GET", "/api/v1/statistics/overview", params={"time_range": "24h"})
test_endpoint("List anomalies", "GET", "/api/v1/anomalies", params={"page": 1, "page_size": 10})
# Add more tests...
```

Run with:
```bash
python test_apis.py
```

---

**Next**: Run the database test first, then test APIs!
