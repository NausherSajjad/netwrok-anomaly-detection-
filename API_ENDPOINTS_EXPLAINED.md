# NDR System API Endpoints - Purpose & Usage Explained

## 🎯 Overview
This document explains what each endpoint does and how the frontend should use it.

---

## 🔐 CATEGORY 1: Authentication
**Purpose**: User login, registration, and session management

### 1.1 POST `/api/v1/auth/login/json`
**What it does**: Authenticates user and returns JWT token
**Frontend use**: Login page - user enters username/password, gets token, store in localStorage/sessionStorage
**Returns**: JWT token that expires in 24 hours

### 1.2 POST `/api/v1/auth/register`
**What it does**: Creates new user account
**Frontend use**: Registration form for creating new users (admin only)
**Returns**: New user details

### 1.3 GET `/api/v1/auth/me`
**What it does**: Gets current logged-in user's profile
**Frontend use**: Display user info in navbar/header, verify session is valid
**Returns**: Username, email, role, permissions

### 1.4 GET `/api/v1/auth/permissions`
**What it does**: Lists what the current user is allowed to do
**Frontend use**: Show/hide buttons based on permissions (e.g., hide "Delete" if user can't delete)
**Returns**: List of permissions like "can_view_anomalies", "can_manage_settings", etc.

### 1.5 POST `/api/v1/auth/logout`
**What it does**: Invalidates the current session token
**Frontend use**: Logout button - clear token from storage, redirect to login

### 1.6 GET `/api/v1/health`
**What it does**: Check if API server and database are running
**Frontend use**: Health check page, or show warning banner if system is down
**Returns**: Database status, server uptime

---

## 📊 CATEGORY 2: Dashboard Statistics
**Purpose**: Provide data for the Overview/Dashboard page

### 2.1 GET `/api/v1/statistics/overview?time_range=24h`
**What it does**: Gets summary statistics for dashboard homepage
**Frontend use**: **Dashboard Overview Page** - display cards/widgets with:
  - Total anomalies detected (24h, 48h, 7d)
  - Critical anomalies count
  - Active hosts count
  - Total outbound connections
  - Ports being used
  - Protocols in use
**Returns**: All the numbers you need for dashboard cards

**Example Frontend Display**:
```
┌─────────────────┐  ┌─────────────────┐  ┌─────────────────┐
│ Anomalies (24h) │  │ Active Hosts    │  │ Critical Alerts │
│     1,234       │  │      156        │  │       23        │
└─────────────────┘  └─────────────────┘  └─────────────────┘
```

### 2.2 GET `/api/v1/statistics/ports?limit=20`
**What it does**: Lists top ports being used in network traffic
**Frontend use**: **Dashboard "Ports Used" widget** - show bar chart or table
**Returns**: Port number, protocol, hit count

**Example Frontend Display**:
```
Top Ports Used:
- Port 443 (HTTPS): 5,234 connections
- Port 80 (HTTP): 3,456 connections
- Port 22 (SSH): 234 connections
```

### 2.3 GET `/api/v1/statistics/protocols`
**What it does**: Lists active protocols being monitored
**Frontend use**: **Dashboard "Protocols in Use" widget** - show pie chart or list
**Returns**: Protocol names and counts

**Example Frontend Display**:
```
Active Protocols:
- HTTP: 45%
- DNS: 30%
- SSH: 15%
- SSL: 10%
```

### 2.4 GET `/api/v1/statistics/active-hosts?time_range=24h`
**What it does**: Lists hosts that had network activity
**Frontend use**: **Dashboard "Active Hosts" widget** - show list of IPs
**Returns**: Source IPs and connection counts

**Example Frontend Display**:
```
Active Hosts (24h): 156 hosts
- 192.168.1.100: 534 connections
- 192.168.1.101: 423 connections
- 192.168.1.102: 234 connections
```

### 2.5 GET `/api/v1/statistics/top-talkers?limit=10`
**What it does**: Shows hosts with most network traffic
**Frontend use**: **Dashboard "Top Talkers" widget** - identify chatty hosts
**Returns**: IPs with highest connection counts

### 2.6 GET `/api/v1/statistics/severity-distribution`
**What it does**: Breaks down anomalies by severity level
**Frontend use**: **Dashboard severity chart** - show critical vs high vs medium vs low
**Returns**: Count per severity level

**Example Frontend Display**:
```
Severity Distribution:
🔴 Critical: 23
🟠 High: 145
🟡 Medium: 567
🟢 Low: 1,234
```

### 2.7 GET `/api/v1/statistics/detection-methods`
**What it does**: Shows which detection method found anomalies
**Frontend use**: **Dashboard chart** - ML vs Rule-based detection comparison
**Returns**: Isolation Forest count, SLIPS count, Rule-based count

**Example Frontend Display**:
```
Detection Methods:
- Isolation Forest: 45%
- SLIPS One-Class SVM: 35%
- Rule-based: 20%
```

### 2.8 GET `/api/v1/statistics/timeline?time_range=7d&interval=1h`
**What it does**: Gets time-series data for charts
**Frontend use**: **Dashboard timeline chart** - line/area chart showing anomalies over time
**Returns**: Hourly/daily counts of anomalies

**Example Frontend Display**:
```
Anomalies Over Time (7 days):
    ^
200 |     *
150 |   *   *
100 | *       *
 50 |*         *
    └──────────────>
    Mon  Tue  Wed
```

### 2.9 GET `/api/v1/statistics/connections?time_range=24h`
**What it does**: Total connection statistics
**Frontend use**: **Dashboard connections widget**
**Returns**: Total inbound, outbound, internal connections

---

## 🚨 CATEGORY 3: Anomalies
**Purpose**: View, filter, and manage detected anomalies

### 3.1 GET `/api/v1/anomalies?page=1&page_size=50&time_range=24h`
**What it does**: Gets paginated list of all anomalies
**Frontend use**: **Anomalies Page** - main table/list view with pagination
**Returns**: Array of anomalies with all details

**Example Frontend Display**:
```
┌────────────────────────────────────────────────────────────────┐
│ Anomalies (Page 1 of 50)                                      │
├──────────┬──────────┬──────────┬──────────┬──────────────────┤
│ Time     │ Src IP   │ Dst IP   │ Protocol │ Type            │
├──────────┼──────────┼──────────┼──────────┼──────────────────┤
│ 14:32:10 │ 10.0.0.5 │ 1.2.3.4  │ SSH      │ Multiple logins │
│ 14:31:45 │ 10.0.0.8 │ 5.6.7.8  │ DNS      │ DGA detected    │
│ 14:30:22 │ 10.0.0.3 │ 9.10.11  │ HTTP     │ Data exfil      │
└──────────┴──────────┴──────────┴──────────┴──────────────────┘
```

### 3.2 GET `/api/v1/anomalies?severity=critical&page_size=20`
**What it does**: Filters anomalies by severity
**Frontend use**: **Anomalies Page filter** - user clicks "Show Critical Only"
**Returns**: Filtered list

### 3.3 GET `/api/v1/anomalies?protocol=conn&page_size=20`
**What it does**: Filters anomalies by protocol
**Frontend use**: **Anomalies Page filter** - user selects protocol from dropdown
**Returns**: Filtered list

### 3.4 GET `/api/v1/anomalies/{anomaly_id}`
**What it does**: Gets complete details of one anomaly
**Frontend use**: **Anomaly Detail Modal** - user clicks on anomaly, shows popup with full info
**Returns**: All fields including explanation, scores, timestamps

**Example Frontend Display**:
```
┌────────────────────────────────────────┐
│ Anomaly Details                        │
├────────────────────────────────────────┤
│ ID: abc-123-def                        │
│ Time: 2025-01-12 14:32:10             │
│ Source: 192.168.1.100:54321           │
│ Destination: 8.8.8.8:22               │
│ Protocol: SSH                          │
│ Type: Multiple SSH Login Attempts     │
│ Severity: CRITICAL                     │
│ IF Score: -0.82                        │
│ SLIPS Score: 0.91                      │
│                                        │
│ Explanation: Detected 50 failed SSH   │
│ login attempts in 5 minutes from      │
│ this source.                           │
│                                        │
│ [Mark as False Positive] [Whitelist]  │
└────────────────────────────────────────┘
```

### 3.5 POST `/api/v1/anomalies/{anomaly_id}/mark-false-positive`
**What it does**: Marks an anomaly as false positive (not a real threat)
**Frontend use**: **"Mark as False Positive" button** in anomaly detail view
**User flow**: User reviews anomaly → realizes it's benign → marks as FP → won't show in future

---

## 🔬 CATEGORY 4: Analyzers (Protocol Status)
**Purpose**: Show which protocols are being monitored and model status

### 4.1 GET `/api/v1/analyzers/overview`
**What it does**: Gets high-level analyzer statistics
**Frontend use**: **Analyzers Page header** - summary cards
**Returns**: Total protocols, active models count, last training time

**Example Frontend Display**:
```
┌─────────────────────────────────────────────────────┐
│ Analyzers Overview                                  │
├─────────────────┬─────────────────┬─────────────────┤
│ Total Protocols │ Active Models   │ Last Trained    │
│       40        │       80        │  2 hours ago    │
└─────────────────┴─────────────────┴─────────────────┘
```

### 4.2 GET `/api/v1/analyzers/protocols`
**What it does**: Lists all protocols being analyzed
**Frontend use**: **Analyzers Page** - main table showing protocol status
**Returns**: Protocol name, model status, last detection time

**Example Frontend Display**:
```
┌──────────────────────────────────────────────────────────────┐
│ Protocols Being Analyzed                                     │
├──────────┬───────┬─────────┬─────────┬──────────────────────┤
│ Protocol │ ML    │ Rules   │ Active  │ Last Detection       │
├──────────┼───────┼─────────┼─────────┼──────────────────────┤
│ CONN     │ ✓ Yes │ ✓ Yes   │ ✓ Yes   │ 2 mins ago          │
│ DNS      │ ✓ Yes │ ✓ Yes   │ ✓ Yes   │ 5 mins ago          │
│ HTTP     │ ✓ Yes │ ✓ Yes   │ ✓ Yes   │ 1 min ago           │
│ SSH      │ ✓ Yes │ ✓ Yes   │ ✓ Yes   │ 10 secs ago         │
│ SSL      │ ✓ Yes │ ✓ Yes   │ ✓ Yes   │ 30 secs ago         │
└──────────┴───────┴─────────┴─────────┴──────────────────────┘
```

### 4.3 GET `/api/v1/analyzers/protocols/conn`
**What it does**: Shows detailed info for one protocol
**Frontend use**: **Protocol Detail Page** - click on protocol → see full details
**Returns**: Models trained, features used, anomaly counts, rules configured

**Example Frontend Display**:
```
┌────────────────────────────────────────┐
│ CONN Protocol Details                  │
├────────────────────────────────────────┤
│ Status: Active                         │
│ Last Trained: 2 hours ago             │
│ Training Samples: 1,234,567           │
│ Features: 15                           │
│                                        │
│ Models:                                │
│ • Isolation Forest (active)            │
│   - Anomaly rate: 2.3%                │
│ • SLIPS One-Class SVM (active)         │
│   - Anomaly rate: 1.8%                │
│                                        │
│ Detection Rules: 8 active              │
│ Anomalies (24h): 234                   │
└────────────────────────────────────────┘
```

### 4.4 GET `/api/v1/analyzers/models`
**What it does**: Lists all trained ML models
**Frontend use**: **Models Page** - table of all models with their stats
**Returns**: Model type, protocol, training date, performance metrics

**Example Frontend Display**:
```
┌────────────────────────────────────────────────────────────┐
│ Trained Models (80 total)                                 │
├──────────┬────────────────┬─────────────┬────────────────┤
│ Protocol │ Model Type     │ Trained     │ Samples        │
├──────────┼────────────────┼─────────────┼────────────────┤
│ CONN     │ Iso. Forest    │ 2 hrs ago   │ 1.2M           │
│ CONN     │ SLIPS SVM      │ 2 hrs ago   │ 1.2M           │
│ DNS      │ Iso. Forest    │ 2 hrs ago   │ 856K           │
│ DNS      │ SLIPS SVM      │ 2 hrs ago   │ 856K           │
└──────────┴────────────────┴─────────────┴────────────────┘
```

### 4.5 GET `/api/v1/analyzers/training-history?days=30`
**What it does**: Shows history of all training runs
**Frontend use**: **Training History Page** - log of when models were trained
**Returns**: Training sessions with timestamps, protocols, status

### 4.6 GET `/api/v1/analyzers/detection-history?days=7`
**What it does**: Shows history of detection runs
**Frontend use**: **Detection History Page** - log of when detection ran
**Returns**: Detection sessions with timestamps, anomalies found

### 4.7 GET `/api/v1/analyzers/health`
**What it does**: Checks if analyzers are working properly
**Frontend use**: **System Health Page** - show warnings if models are stale or missing
**Returns**: Health status, issues detected, recommendations

**Example Frontend Display**:
```
┌────────────────────────────────────────┐
│ Analyzer Health: ⚠️ WARNING            │
├────────────────────────────────────────┤
│ Issues Detected:                       │
│ • Protocol 'HTTP' models are stale     │
│   (last trained 45 days ago)           │
│ • Protocol 'SMTP' has no detections    │
│   in last 7 days                       │
│                                        │
│ Recommendations:                       │
│ • Retrain HTTP models                  │
│ • Check if SMTP logs are being         │
│   ingested                             │
└────────────────────────────────────────┘
```

---

## ⚙️ CATEGORY 5: Settings
**Purpose**: Configure thresholds, whitelist, and system settings

### 5.1 GET `/api/v1/settings/thresholds`
**What it does**: Gets all detection threshold configurations
**Frontend use**: **Settings Page → Thresholds Tab** - show editable threshold values
**Returns**: Threshold keys, values, descriptions

**Example Frontend Display**:
```
┌────────────────────────────────────────────────────┐
│ Detection Thresholds                               │
├────────────────────────────────────┬───────────────┤
│ Setting                            │ Value         │
├────────────────────────────────────┼───────────────┤
│ Isolation Forest Threshold         │ -0.5 [Edit]  │
│ SLIPS SVM Threshold               │ 0.8  [Edit]  │
│ Long Connection Duration (sec)     │ 3600 [Edit]  │
│ SSH Login Attempts Limit           │ 5    [Edit]  │
│ DGA Domain Entropy Threshold       │ 3.5  [Edit]  │
└────────────────────────────────────┴───────────────┘
```

### 5.2 POST `/api/v1/settings/thresholds`
**What it does**: Updates a threshold value
**Frontend use**: User clicks "Edit" → changes value → saves
**Example**: Change "SSH Login Attempts Limit" from 5 to 10

### 5.3 GET `/api/v1/settings/whitelist`
**What it does**: Gets all whitelisted IPs, domains, ports
**Frontend use**: **Settings Page → Whitelist Tab** - show list of trusted entities
**Returns**: Whitelisted items with reasons

**Example Frontend Display**:
```
┌─────────────────────────────────────────────────────────┐
│ Whitelist (Trusted Entities)                           │
├───────┬──────────────────┬──────────────────────────────┤
│ Type  │ Value            │ Reason                       │
├───────┼──────────────────┼──────────────────────────────┤
│ IP    │ 192.168.1.100    │ Internal DB server   [Delete]│
│ IP    │ 10.0.0.50        │ Backup server        [Delete]│
│ Domain│ google.com       │ Known safe domain    [Delete]│
│ Port  │ 8080             │ Internal app server  [Delete]│
└───────┴──────────────────┴──────────────────────────────┘
[+ Add New]
```

### 5.4 POST `/api/v1/settings/whitelist`
**What it does**: Adds new entry to whitelist
**Frontend use**: User clicks "Add New" → fills form → submits
**Example**: Add IP 192.168.1.200 as "Development server"

### 5.5 GET `/api/v1/settings/exclusions`
**What it does**: Gets exclusion rules (traffic to ignore completely)
**Frontend use**: **Settings Page → Exclusions Tab** - traffic patterns to exclude from detection
**Returns**: Exclusion rules (CIDR ranges, IP pairs, protocols)

**Example Frontend Display**:
```
┌──────────────────────────────────────────────────────────┐
│ Exclusion Rules (Traffic to Ignore)                     │
├───────────────┬───────────────┬────────────────┬────────┤
│ Source CIDR   │ Dest CIDR     │ Reason         │ Status │
├───────────────┼───────────────┼────────────────┼────────┤
│ 192.168.1.0/24│ 192.168.1.0/24│ Internal LAN   │ ✓ On   │
│ 10.0.0.0/8    │ 10.0.0.0/8    │ Private network│ ✓ On   │
└───────────────┴───────────────┴────────────────┴────────┘
```

### 5.6 POST `/api/v1/settings/exclusions`
**What it does**: Adds new exclusion rule
**Frontend use**: User creates rule to exclude internal traffic from detection

### 5.7 GET `/api/v1/settings/system`
**What it does**: Gets general system settings
**Frontend use**: **Settings Page → System Tab** - general configurations
**Returns**: System-wide settings

### 5.8 GET `/api/v1/settings/export`
**What it does**: Exports all settings as JSON file
**Frontend use**: **"Export Settings" button** - backup all configurations
**User flow**: Click export → download JSON file → can import later

---

## 🔄 CATEGORY 6: Retraining
**Purpose**: Manually trigger model retraining or schedule automatic retraining

### 6.1 POST `/api/v1/retrain/start`
**What it does**: Starts manual model retraining process
**Frontend use**: **Settings Page → "Trigger Retraining" button**
**User flow**: Admin clicks button → selects protocols → starts training (takes hours)
**Returns**: Job ID to track progress

**Example Frontend Display**:
```
┌────────────────────────────────────────┐
│ Manual Model Retraining                │
├────────────────────────────────────────┤
│ Select protocols to retrain:           │
│ ☑ CONN                                 │
│ ☑ DNS                                  │
│ ☐ HTTP                                 │
│ ☐ SSH                                  │
│ ☐ All protocols                        │
│                                        │
│ Data path: /home/ubuntu/NSA           │
│ ☑ Auto-discover date folders          │
│                                        │
│ [Start Retraining] (may take hours)   │
└────────────────────────────────────────┘
```

### 6.2 GET `/api/v1/retrain/status/{job_id}`
**What it does**: Checks status of a retraining job
**Frontend use**: **Progress bar** showing retraining progress
**Returns**: Status (pending, running, completed, failed), progress percentage

**Example Frontend Display**:
```
Retraining Job Status:
[████████░░░░░░░░░░] 45% - Training DNS protocol...
```

### 6.3 GET `/api/v1/retrain/jobs`
**What it does**: Lists all retraining jobs (past and current)
**Frontend use**: **Training Jobs History Page**
**Returns**: Job history with status, start/end times

### 6.4 POST `/api/v1/retrain/quick/conn`
**What it does**: Quick retrain for single protocol
**Frontend use**: **Protocol detail page** - "Quick Retrain" button
**User flow**: View CONN protocol → click "Retrain This Protocol"

### 6.5 GET `/api/v1/retrain/schedules`
**What it does**: Gets all scheduled automatic retraining jobs
**Frontend use**: **Settings Page → Auto-Retrain Tab** - show scheduled jobs
**Returns**: Schedule configs (daily/weekly/monthly at specific times)

**Example Frontend Display**:
```
┌────────────────────────────────────────────────────────┐
│ Auto-Retrain Schedules                                 │
├──────────────────┬────────────┬───────────┬───────────┤
│ Schedule Name    │ Frequency  │ Time      │ Status    │
├──────────────────┼────────────┼───────────┼───────────┤
│ Daily 2AM Retrain│ Daily      │ 02:00     │ ✓ Enabled │
│ Weekly Sunday    │ Weekly     │ 00:00     │ ✗ Disabled│
└──────────────────┴────────────┴───────────┴───────────┘
[+ Add New Schedule]
```

### 6.6 POST `/api/v1/retrain/schedules`
**What it does**: Creates new automatic retraining schedule
**Frontend use**: **"Add New Schedule" button** - schedule daily/weekly retraining
**Example**: "Retrain all models every Sunday at 2 AM"

---

## 🔗 CATEGORY 7: Integrations
**Purpose**: Configure webhooks and syslog forwarding for alerts

### 7.1 GET `/api/v1/integrations/webhook`
**What it does**: Lists all webhook configurations
**Frontend use**: **Integrations Page → Webhooks Tab** - show configured webhooks
**Returns**: Webhook URLs, status, delivery stats

**Example Frontend Display**:
```
┌──────────────────────────────────────────────────────────┐
│ Webhook Integrations                                     │
├────────────────┬────────────────┬────────┬──────────────┤
│ Name           │ URL            │ Status │ Last Delivery│
├────────────────┼────────────────┼────────┼──────────────┤
│ Slack Alerts   │ hooks.slack... │ ✓ On   │ 2 mins ago   │
│ Teams Critical │ webhook.teams..│ ✓ On   │ 5 mins ago   │
│ Discord Feed   │ discord.com... │ ✗ Off  │ Never        │
└────────────────┴────────────────┴────────┴──────────────┘
[+ Add Webhook]
```

### 7.2 POST `/api/v1/integrations/webhook`
**What it does**: Creates new webhook integration
**Frontend use**: **"Add Webhook" button** - configure Slack/Teams/Discord notifications
**User flow**: User adds Slack webhook URL → NDR sends critical anomalies to Slack

**Example Frontend Form**:
```
┌────────────────────────────────────────┐
│ Add Webhook                            │
├────────────────────────────────────────┤
│ Name: Slack Security Channel           │
│ URL: https://hooks.slack.com/...       │
│ Method: POST                           │
│ Format: Slack                          │
│                                        │
│ Send alerts for:                       │
│ ☑ Critical severity                    │
│ ☑ High severity                        │
│ ☐ Medium severity                      │
│ ☐ Low severity                         │
│                                        │
│ [Save] [Test Webhook]                  │
└────────────────────────────────────────┘
```

### 7.3 POST `/api/v1/integrations/webhook/{webhook_id}/test`
**What it does**: Sends test notification to webhook
**Frontend use**: **"Test Webhook" button** - verify webhook works before saving
**Returns**: Success/failure status

### 7.4 GET `/api/v1/integrations/syslog`
**What it does**: Lists all syslog server configurations
**Frontend use**: **Integrations Page → Syslog Tab** - show SIEM integrations
**Returns**: Syslog servers (Splunk, QRadar, etc.)

**Example Frontend Display**:
```
┌──────────────────────────────────────────────────────────┐
│ Syslog Integrations (SIEM)                               │
├────────────────┬────────────────┬──────┬────────┬────────┤
│ Name           │ Host           │ Port │ Format │ Status │
├────────────────┼────────────────┼──────┼────────┼────────┤
│ Splunk SIEM    │ splunk.corp... │ 514  │ CEF    │ ✓ On   │
│ QRadar         │ qradar.corp... │ 514  │ LEEF   │ ✓ On   │
└────────────────┴────────────────┴──────┴────────┴────────┘
```

### 7.5 POST `/api/v1/integrations/syslog`
**What it does**: Adds new syslog server configuration
**Frontend use**: **"Add Syslog" button** - forward alerts to Splunk/QRadar/etc.
**User flow**: Enter Splunk server IP → NDR forwards all anomalies to Splunk

### 7.6 GET `/api/v1/integrations/statistics`
**What it does**: Shows integration delivery statistics
**Frontend use**: **Integration dashboard** - show how many alerts were sent
**Returns**: Webhook delivery success/failure counts, syslog delivery stats

**Example Frontend Display**:
```
┌────────────────────────────────────────┐
│ Integration Statistics (24h)           │
├────────────────────────────────────────┤
│ Webhooks:                              │
│ • Total sent: 234                      │
│ • Successful: 232 (99.1%)              │
│ • Failed: 2 (0.9%)                     │
│                                        │
│ Syslog:                                │
│ • Total sent: 234                      │
│ • Successful: 234 (100%)               │
│ • Failed: 0                            │
└────────────────────────────────────────┘
```

---

## 🗺️ Frontend Page Mapping

Here's how endpoints map to frontend pages:

### **Dashboard / Overview Page**
Uses:
- `/api/v1/statistics/overview` - Summary cards
- `/api/v1/statistics/ports` - Ports widget
- `/api/v1/statistics/protocols` - Protocols widget
- `/api/v1/statistics/timeline` - Chart
- `/api/v1/statistics/severity-distribution` - Severity chart

### **Anomalies Page**
Uses:
- `/api/v1/anomalies` - Main table with filters
- `/api/v1/anomalies/{id}` - Detail modal
- `/api/v1/anomalies/{id}/mark-false-positive` - Mark FP button

### **Analyzers Page**
Uses:
- `/api/v1/analyzers/overview` - Summary
- `/api/v1/analyzers/protocols` - Protocol list
- `/api/v1/analyzers/protocols/{protocol}` - Protocol details
- `/api/v1/analyzers/models` - Models list
- `/api/v1/analyzers/health` - Health status

### **Settings Page** (Multiple Tabs)
**Thresholds Tab**:
- `/api/v1/settings/thresholds` (GET/POST)

**Whitelist Tab**:
- `/api/v1/settings/whitelist` (GET/POST/DELETE)

**Exclusions Tab**:
- `/api/v1/settings/exclusions` (GET/POST/DELETE)

**Auto-Retrain Tab**:
- `/api/v1/retrain/schedules` (GET/POST/DELETE)
- `/api/v1/retrain/start` - Manual retrain button

**Integrations Tab**:
- `/api/v1/integrations/webhook` (GET/POST)
- `/api/v1/integrations/syslog` (GET/POST)

### **Login Page**
Uses:
- `/api/v1/auth/login/json` - Login form
- `/api/v1/auth/register` - Registration form

---

## 🎯 Key Takeaways

1. **Dashboard** = Read-only statistics for overview
2. **Anomalies** = Browse, filter, and manage detected threats
3. **Analyzers** = See which protocols are monitored and model status
4. **Settings** = Configure thresholds, whitelist, exclusions, integrations
5. **All write operations** (POST/PUT/DELETE) require admin role
6. **All endpoints** (except login/health) require Bearer token

---

## 🚀 Testing Priority

**Test these first** (most important for frontend):
1. Login (to get token)
2. Dashboard overview (main page)
3. Anomalies list (main feature)
4. Analyzers overview (show system is working)
5. Settings read (show current configs)

Let me know which endpoint you need more clarification on!
