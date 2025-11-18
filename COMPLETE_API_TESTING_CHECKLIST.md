# Complete API Testing Checklist for NDR System

## Overview
This document provides a complete checklist for testing all NDR System APIs using Postman.

**Base URL**: `http://localhost:8000`

---

## ✅ Already Tested (As per user)
- Authentication APIs
- Dashboard Statistics APIs
- Analyzers APIs

---

## 🔄 Need to Test

### 1. Settings API (`/api/v1/settings`)

#### Thresholds Management
- [ ] `GET /api/v1/settings/thresholds` - Get all thresholds
- [ ] `GET /api/v1/settings/thresholds/{key}` - Get specific threshold
- [ ] `POST /api/v1/settings/thresholds` - Create threshold
- [ ] `PUT /api/v1/settings/thresholds/{key}` - Update threshold
- [ ] `DELETE /api/v1/settings/thresholds/{key}` - Delete threshold

#### Whitelist Management
- [ ] `GET /api/v1/settings/whitelist` - Get all whitelist entries
- [ ] `POST /api/v1/settings/whitelist` - Add whitelist entry
- [ ] `DELETE /api/v1/settings/whitelist/{id}` - Remove whitelist entry

#### Exclusion Rules
- [ ] `GET /api/v1/settings/exclusions` - Get all exclusion rules
- [ ] `POST /api/v1/settings/exclusions` - Create exclusion rule
- [ ] `PUT /api/v1/settings/exclusions/{id}` - Update exclusion rule
- [ ] `DELETE /api/v1/settings/exclusions/{id}` - Delete exclusion rule

#### Detection Rules
- [ ] `GET /api/v1/settings/rules` - Get all detection rules
- [ ] `GET /api/v1/settings/rules/{rule_id}` - Get specific rule
- [ ] `POST /api/v1/settings/rules` - Create detection rule
- [ ] `PUT /api/v1/settings/rules/{rule_id}` - Update detection rule
- [ ] `DELETE /api/v1/settings/rules/{rule_id}` - Delete detection rule
- [ ] `POST /api/v1/settings/rules/{rule_id}/toggle` - Enable/disable rule

#### System Configuration
- [ ] `GET /api/v1/settings/system` - Get system settings
- [ ] `PUT /api/v1/settings/system` - Update system settings

---

### 2. Integrations API (`/api/v1/integrations`)

#### Syslog Integration
- [ ] `GET /api/v1/integrations/syslog` - Get all syslog configs
- [ ] `GET /api/v1/integrations/syslog/{id}` - Get specific syslog config
- [ ] `POST /api/v1/integrations/syslog` - Create syslog config
- [ ] `PUT /api/v1/integrations/syslog/{id}` - Update syslog config
- [ ] `DELETE /api/v1/integrations/syslog/{id}` - Delete syslog config
- [ ] `POST /api/v1/integrations/syslog/{id}/test` - Test syslog connection
- [ ] `POST /api/v1/integrations/syslog/{id}/toggle` - Enable/disable syslog
- [ ] `GET /api/v1/integrations/syslog/{id}/deliveries` - Get delivery logs

#### Webhook Integration
- [ ] `GET /api/v1/integrations/webhook` - Get all webhook configs
- [ ] `GET /api/v1/integrations/webhook/{id}` - Get specific webhook config
- [ ] `POST /api/v1/integrations/webhook` - Create webhook config
- [ ] `PUT /api/v1/integrations/webhook/{id}` - Update webhook config
- [ ] `DELETE /api/v1/integrations/webhook/{id}` - Delete webhook config
- [ ] `POST /api/v1/integrations/webhook/{id}/test` - Test webhook
- [ ] `POST /api/v1/integrations/webhook/{id}/toggle` - Enable/disable webhook
- [ ] `GET /api/v1/integrations/webhook/{id}/deliveries` - Get delivery logs

#### Integration Statistics
- [ ] `GET /api/v1/integrations/stats` - Get integration statistics
- [ ] `GET /api/v1/integrations/health` - Get integration health status

---

### 3. Model Retraining API (`/api/v1/retrain`)

#### Manual Retraining
- [ ] `POST /api/v1/retrain/trigger` - Trigger manual retraining
- [ ] `POST /api/v1/retrain/trigger/{protocol}` - Trigger retraining for specific protocol
- [ ] `GET /api/v1/retrain/status` - Get current retraining status
- [ ] `GET /api/v1/retrain/jobs` - Get all retraining jobs
- [ ] `GET /api/v1/retrain/jobs/{job_id}` - Get specific job status

#### Scheduled Retraining
- [ ] `GET /api/v1/retrain/schedules` - Get all retraining schedules
- [ ] `POST /api/v1/retrain/schedules` - Create retraining schedule
- [ ] `PUT /api/v1/retrain/schedules/{id}` - Update schedule
- [ ] `DELETE /api/v1/retrain/schedules/{id}` - Delete schedule
- [ ] `POST /api/v1/retrain/schedules/{id}/toggle` - Enable/disable schedule

#### Retraining History
- [ ] `GET /api/v1/retrain/history` - Get retraining history
- [ ] `GET /api/v1/retrain/history/{protocol}` - Get history for specific protocol

---

## Testing Process

### Prerequisites
1. **Start the API Server**:
   ```bash
   python api_server.py
   ```

2. **Import Postman Collection**:
   - Open Postman
   - Import `NDR_API_Postman_Collection.json`

3. **Set Environment Variables**:
   - `base_url`: `http://localhost:8000`
   - `access_token`: (will be set automatically after login)

### Step-by-Step Testing

#### Step 1: Authentication
1. Run "Login (Get Token)" request
2. Verify `access_token` is set in collection variables
3. Run "Get Current User" to verify authentication

#### Step 2: Settings API Testing
1. **Test Thresholds**:
   - Get all thresholds
   - Create a new threshold
   - Update the threshold
   - Delete the threshold

2. **Test Whitelist**:
   - Get whitelist entries
   - Add IP to whitelist
   - Add domain to whitelist
   - Remove entries

3. **Test Exclusion Rules**:
   - Create exclusion for internal network (e.g., 192.168.0.0/16)
   - List exclusions
   - Update exclusion
   - Delete exclusion

4. **Test Detection Rules**:
   - List all rules
   - Create custom rule
   - Enable/disable rule
   - Update rule conditions
   - Delete rule

#### Step 3: Integrations API Testing
1. **Test Syslog Integration**:
   - Create syslog config pointing to test syslog server
   - Test connection
   - Enable the configuration
   - Check delivery logs
   - Disable and delete

2. **Test Webhook Integration**:
   - Create webhook pointing to webhook.site or requestbin.com
   - Test webhook delivery
   - Check delivery logs
   - Verify payload format
   - Disable and delete

3. **Test Integration Health**:
   - Get integration statistics
   - Verify health status

#### Step 4: Retraining API Testing
1. **Manual Retraining**:
   - Trigger manual retraining for all protocols
   - Check retraining status
   - Monitor job progress

2. **Scheduled Retraining**:
   - Create daily retraining schedule
   - List schedules
   - Disable schedule
   - Delete schedule

3. **Retraining History**:
   - View retraining history
   - Check metrics and results

---

## Expected Results

### Success Criteria
✅ All endpoints return proper HTTP status codes
✅ Authentication is required where appropriate
✅ Role-based access control works (admin vs analyst)
✅ Data validation works (invalid inputs are rejected)
✅ Database operations complete successfully
✅ Integrations can be tested and deliver messages
✅ Retraining jobs can be triggered and monitored

### Common Issues to Watch For
⚠️ 401 Unauthorized - Token expired or invalid
⚠️ 403 Forbidden - Insufficient permissions
⚠️ 404 Not Found - Resource doesn't exist
⚠️ 422 Validation Error - Invalid input data
⚠️ 500 Internal Server Error - Server-side issue

---

## API Documentation

For detailed API documentation with request/response examples:
- Swagger UI: `http://localhost:8000/api/docs`
- ReDoc: `http://localhost:8000/api/redoc`

---

## Support

If you encounter issues:
1. Check API server logs
2. Verify database connection
3. Ensure all dependencies are installed
4. Check the detailed API documentation in `API_ENDPOINTS_EXPLAINED.md`
