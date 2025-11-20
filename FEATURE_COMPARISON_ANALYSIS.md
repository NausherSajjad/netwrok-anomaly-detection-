# 🔍 FEATURE COMPARISON ANALYSIS - RDP & Missing Protocols Fix

**Date:** 2025-11-20
**Purpose:** Document which protocols are missing configuration and what features will be used after the fix

---

## 📊 PROTOCOLS FOUND IN YOUR ZEEK LOGS

**Total: 44 protocols**

```
analyzer, capture_loss, conn, conn-summary, dce_rpc, dhcp, dns, dpd, files, ftp,
http, kerberos, known_certs, known_hosts, known_services, ldap, ldap_search,
mqtt_connect, mysql, notice, ntlm, ntp, ocsp, pe, quic, radius, rdp, reporter,
sip, smb_files, smb_mapping, smtp, snmp, socks, software, ssh, ssl, stats,
syslog, telemetry, tunnel, websocket, weird, x509
```

---

## 📋 CURRENT CONFIGURATION STATUS

### ✅ In comprehensive_thresholds.json (24 protocols)

```
conn, dhcp, dns, dpd, files, ftp, http, kerberos, known_service, ldap,
ldapsearch, mysql, ntlm, ntp, quic, sip, smtp, snmp, software, ssh, syslog,
tunnel, websocket, x509
```

### ✅ In config.json (23 protocols)

```
conn, dhcp, dns, dpd, files, ftp, http, kerberos, known_services, ldap,
ldap_search, mysql, ntlm, ntp, quic, sip, smtp, snmp, ssh, syslog, tunnel,
websocket, x509
```

### ❌ MISSING - Not Configured ANYWHERE (20 protocols)

**These protocols use ALL fields (including noise) because they're not configured:**

```
1.  rdp                  ← CLIENT'S MAIN ISSUE
2.  smb_files
3.  smb_mapping
4.  radius
5.  socks
6.  mqtt_connect
7.  analyzer
8.  notice
9.  weird
10. pe
11. ocsp
12. dce_rpc
13. capture_loss
14. conn-summary
15. reporter
16. stats
17. telemetry
18. known_certs
19. known_hosts
20. ssl
```

---

## 🔴 THE RDP PROBLEM - DETAILED BREAKDOWN

### CURRENT BEHAVIOR (Uses ALL 20 fields):

```python
[rdp] Using fields for ML: [
  'id.orig_h',              # ✅ Source IP
  'id.orig_p',              # ❌ Random source port (ephemeral)
  'id.resp_h',              # ✅ Dest IP
  'id.resp_p',              # ✅ Dest port
  'cookie',                 # ❌ NOISE - Random session GUID
  'result',                 # ✅ Connection result
  'security_protocol',      # ✅ Security protocol
  'client_channels',        # ❌ NOISE - Client config
  'keyboard_layout',        # ❌ NOISE - User preference
  'client_build',           # ❌ NOISE - Windows build
  'client_name',            # ❌ NOISE - Random computer name
  'client_dig_product_id',  # ❌ NOISE - Random product ID
  'desktop_width',          # ✅ Screen width
  'desktop_height',         # ✅ Screen height
  'requested_color_depth',  # ❌ NOISE - Display setting
  'cert_type',              # ❌ NOISE - Cert metadata
  'cert_count',             # ✅ Number of certificates
  'cert_permanent',         # ❌ NOISE - Cert flag
  'encryption_level',       # ✅ Encryption strength
  'encryption_method'       # ✅ Encryption type
]
```

**Result:**
- Total fields: 20
- Good features: 10 (50%)
- Noise features: 10 (50%)
- **Problem:** Model learns from noise like random cookie strings!

### AFTER FIX (Uses ONLY 10 configured fields):

```python
[rdp] Using fields for ML: [
  'id.orig_h',          # ✅ Source IP (text)
  'id.resp_h',          # ✅ Dest IP (text)
  'id.resp_p',          # ✅ Dest port (numeric)
  'desktop_width',      # ✅ Screen width (numeric)
  'desktop_height',     # ✅ Screen height (numeric)
  'cert_count',         # ✅ Cert count (numeric)
  'result',             # ✅ Result (categorical)
  'security_protocol',  # ✅ Security (categorical)
  'encryption_level',   # ✅ Encryption level (categorical)
  'encryption_method'   # ✅ Encryption method (categorical)
]
```

**EXCLUDED (noise fields will NOT be used):**
```
❌ cookie, id.orig_p, client_channels, keyboard_layout, client_build,
   client_name, client_dig_product_id, requested_color_depth, cert_type,
   cert_permanent
```

**Result:**
- Total fields: 10
- Good features: 10 (100%)
- Noise features: 0 (0%)
- **Solution:** Model learns ONLY from meaningful behavioral patterns!

---

## 📝 NEW PROTOCOLS TO ADD TO config.json

### 1. RDP (Remote Desktop Protocol)

**Why it matters:** Common Windows remote access protocol
**Current problem:** Uses random cookie, client names = noise

```json
"rdp": {
  "numeric": ["id.resp_p", "desktop_width", "desktop_height", "cert_count"],
  "categorical": ["result", "security_protocol", "encryption_level", "encryption_method"],
  "text": ["id.orig_h", "id.resp_h"],
  "derived": ["non_standard_rdp_port", "unusual_resolution"]
}
```

### 2. SMB_FILES (SMB File Operations)

**Why it matters:** File sharing activity, exfiltration detection
**Current problem:** Would use all fields including random file names

```json
"smb_files": {
  "numeric": ["id.resp_p", "size", "times_accessed", "times_created", "times_modified"],
  "categorical": ["action"],
  "text": ["id.orig_h", "id.resp_h", "path", "name"],
  "derived": ["suspicious_path", "large_file_transfer"]
}
```

### 3. SMB_MAPPING (SMB Share Mappings)

**Why it matters:** Network share access patterns
**Current problem:** Would use all fields including random share names

```json
"smb_mapping": {
  "numeric": ["id.resp_p"],
  "categorical": ["service"],
  "text": ["id.orig_h", "id.resp_h", "path", "native_file_system"],
  "derived": ["unusual_share"]
}
```

### 4. RADIUS (Authentication)

**Why it matters:** Network access authentication
**Current problem:** Would use all fields including random session IDs

```json
"radius": {
  "numeric": ["id.resp_p", "ttl"],
  "categorical": ["result"],
  "text": ["id.orig_h", "id.resp_h", "username", "mac"],
  "derived": ["auth_failure", "unusual_ttl"]
}
```

### 5. SOCKS (Proxy Protocol)

**Why it matters:** Proxy connections, potential tunneling
**Current problem:** Would use all fields including random client data

```json
"socks": {
  "numeric": ["id.resp_p", "request_port"],
  "categorical": ["version", "status"],
  "text": ["id.orig_h", "id.resp_h", "request_host"],
  "derived": ["proxy_to_external"]
}
```

### 6. MQTT_CONNECT (IoT Protocol)

**Why it matters:** IoT device communication
**Current problem:** Would use all fields including random client IDs

```json
"mqtt_connect": {
  "numeric": ["id.resp_p", "keep_alive"],
  "categorical": ["clean_session"],
  "text": ["id.orig_h", "id.resp_h", "client_id"],
  "derived": ["unusual_keepalive"]
}
```

### 7. ANALYZER (Zeek Analysis Events)

**Why it matters:** Protocol analysis failures
**Current problem:** Would use all fields including verbose error messages

```json
"analyzer": {
  "numeric": ["id.resp_p"],
  "categorical": ["analyzer_kind", "analyzer_name"],
  "text": ["id.orig_h", "id.resp_h", "failure_reason"],
  "derived": ["analysis_failure"]
}
```

### 8. NOTICE (Zeek Notices)

**Why it matters:** Important security events flagged by Zeek
**Current problem:** Would use all fields including long text messages

```json
"notice": {
  "numeric": ["id.resp_p"],
  "categorical": ["note", "actions"],
  "text": ["id.orig_h", "id.resp_h", "msg", "sub"],
  "derived": ["critical_notice"]
}
```

### 9. WEIRD (Protocol Violations)

**Why it matters:** Abnormal protocol behavior
**Current problem:** Would use all fields including verbose descriptions

```json
"weird": {
  "numeric": ["id.resp_p"],
  "categorical": ["name"],
  "text": ["id.orig_h", "id.resp_h", "addl"],
  "derived": ["protocol_violation"]
}
```

### 10. PE (Portable Executable)

**Why it matters:** Windows executable file metadata
**Current problem:** Would use all fields including large binary data

```json
"pe": {
  "numeric": ["compile_ts"],
  "categorical": ["machine", "os", "subsystem", "is_exe", "is_64bit", "has_import_table"],
  "text": ["id"],
  "derived": ["suspicious_pe"]
}
```

### 11. SOFTWARE (Software Inventory)

**Why it matters:** Installed software tracking
**Already in comprehensive_thresholds.json but missing from config.json**

```json
"software": {
  "numeric": [],
  "categorical": ["software_type"],
  "text": ["host", "name", "version"],
  "derived": ["outdated_software", "suspicious_version"]
}
```

---

## 📈 IMPACT SUMMARY

### BEFORE FIX:
```
Protocols in logs: 44
Configured protocols: 24
Missing protocols: 20 (45%)

For missing protocols (like RDP):
  - Uses ALL fields from log
  - Includes random identifiers, session IDs, user preferences
  - Creates noisy features
  - Model quality: POOR
  - False positives: HIGH
```

### AFTER FIX:
```
Protocols in logs: 44
Configured protocols: 35 (adding 11 new)
Missing protocols: 9 (20%) - mostly utility logs

For all configured protocols (including RDP):
  - Uses ONLY specified fields
  - Excludes random identifiers and noise
  - Creates clean features
  - Model quality: GOOD
  - False positives: REDUCED
```

---

## ✅ PROTOCOLS WE'RE NOT ADDING (and why)

These protocols are too low-level or utility-focused for ML anomaly detection:

1. **capture_loss** - Zeek packet capture statistics (system metric, not security)
2. **conn-summary** - Summary statistics (derived data)
3. **dce_rpc** - Too complex, rarely used
4. **ocsp** - Certificate status checking (metadata only)
5. **reporter** - Zeek internal errors (system log)
6. **stats** - Zeek statistics (system metric)
7. **telemetry** - Zeek telemetry (system metric)
8. **known_certs** - Certificate inventory (static data)
9. **known_hosts** - Host inventory (static data)
10. **ssl** - Deprecated (use x509 instead)

---

## 🎯 SUMMARY

**Question:** How do we know these protocols are missing?

**Answer:** By comparing:
1. ✅ Protocols in your actual zeek_logs/ directory (44 protocols)
2. ✅ Protocols in comprehensive_thresholds.json (24 protocols)
3. ✅ Protocols in config.json (23 protocols)
4. ✅ Training logs showing which use "all fields" fallback

**Result:** 20 protocols are missing, with RDP being the most critical because it:
- Uses random `cookie` field (session GUID)
- Uses random `client_name` (computer names)
- Uses user preferences (`keyboard_layout`, `color_depth`)
- All create noise that destroys model quality

**Fix:** Add 11 important protocols to config.json with curated feature lists, excluding all noise fields.

---

**Generated:** 2025-11-20
**Purpose:** Guide for implementing RDP and missing protocol feature configuration fix
