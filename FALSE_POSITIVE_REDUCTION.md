# False Positive Reduction Features

This document explains the false positive reduction features implemented in the Enhanced Live Anomaly Detector to reduce noise and improve detection accuracy.

## Overview

The system now includes multiple layers of false positive reduction:

1. **Whitelisting System** - Trusted IPs, domains, services, and user agents
2. **Query Filtering** - Benign pattern detection for DNS, HTTP, and SSL
3. **Protocol-Specific Thresholds** - Fine-tuned sensitivity per protocol
4. **Auto-Exclusion** - Automatic filtering of common false positives
5. **Severity Adjustment** - Dynamic severity reduction for whitelisted items

## Configuration

All false positive reduction settings are configured in `comprehensive_thresholds.json` under the `false_positive_reduction` section.

### Whitelists

```json
"whitelists": {
  "trusted_ips": ["127.0.0.1", "192.168.1.1", "10.0.0.1"],
  "trusted_domains": ["google.com", "microsoft.com", "*.googleapis.com"],
  "trusted_services": ["ntp", "dhcp", "dns", "http", "https"],
  "trusted_user_agents": ["Mozilla/5.0", "Chrome/", "Firefox/"]
}
```

### Query Filters

```json
"query_filters": {
  "dns_benign_patterns": ["dmarc.", "spf.", "test.local", "*.local"],
  "http_benign_patterns": ["/favicon.ico", "/robots.txt", "/health", "/status"],
  "ssl_benign_patterns": ["*.google.com", "*.microsoft.com"]
}
```

### Protocol-Specific Thresholds

```json
"protocol_specific_thresholds": {
  "conn": {
    "long_connection_seconds": 7200,
    "high_data_transfer_bytes": 50000000
  },
  "dns": {
    "dga_entropy_threshold": 4.0,
    "dns_tunneling_threshold": 150
  }
}
```

### Auto-Exclusion

```json
"auto_exclusion": {
  "enabled": true,
  "exclude_private_ips": true,
  "exclude_localhost": true,
  "exclude_common_ports": [80, 443, 22, 53],
  "exclude_whitelisted_patterns": true
}
```

### Severity Adjustment

```json
"severity_adjustment": {
  "reduce_severity_for_whitelisted": true,
  "reduce_severity_for_private_ips": true,
  "reduce_severity_for_common_patterns": true,
  "severity_reduction_factor": 0.5
}
```

## How It Works

### 1. Whitelisting

The system checks each anomaly against whitelisted items:

- **Trusted IPs**: Localhost, private IPs, known good IPs
- **Trusted Domains**: Major services, CDNs, trusted patterns
- **Trusted Services**: Common legitimate services
- **Trusted User Agents**: Standard browser and tool user agents

### 2. Query Filtering

Filters out common benign patterns:

- **DNS**: dmarc, spf, test domains, local domains
- **HTTP**: Health checks, status endpoints, common static files
- **SSL**: Trusted certificate authorities and services

### 3. Protocol-Specific Thresholds

Each protocol has customized thresholds:

- **Conn**: Higher thresholds for long connections and data transfer
- **DNS**: Adjusted entropy and tunneling thresholds
- **HTTP**: Modified frequency and payload thresholds
- **SSL**: Relaxed error thresholds
- **SSH**: Increased auth failure tolerance

### 4. Auto-Exclusion

Automatically excludes common false positives:

- Private IP addresses (192.168.x.x, 10.x.x.x, etc.)
- Localhost traffic (127.0.0.1, ::1)
- Common ports (80, 443, 22, 53, etc.)
- Whitelisted patterns (when enabled)

### 5. Severity Adjustment

Reduces severity for certain types of anomalies:

- Whitelisted items: High → Medium, Medium → Low
- Private IPs: Reduces severity for internal traffic
- Common patterns: Reduces severity for benign queries

## Usage

### Running with False Positive Reduction

```bash
# Set your current folder
export CURRENT_FOLDER="/path/to/your/zeek/logs"

# Run the enhanced detector
python enhanced_live_detector.py
```

### Testing False Positive Reduction

```bash
# Test the features with sample data
python test_fp_reduction.py
```

### Configuration Examples

#### For Enterprise Networks

```json
"whitelists": {
  "trusted_ips": [
    "192.168.1.1", "192.168.1.10", "10.0.0.1",
    "172.16.0.1", "172.16.0.10"
  ],
  "trusted_domains": [
    "*.company.com", "*.internal", "*.corp",
    "google.com", "microsoft.com", "*.office365.com"
  ]
}
```

#### For High-Security Environments

```json
"auto_exclusion": {
  "enabled": false,
  "exclude_private_ips": false,
  "exclude_localhost": false
},
"severity_adjustment": {
  "reduce_severity_for_whitelisted": false,
  "reduce_severity_for_private_ips": false
}
```

#### For Development/Testing

```json
"query_filters": {
  "dns_benign_patterns": [
    "*.local", "*.test", "*.dev", "*.staging",
    "localhost", "test.local", "dev.local"
  ],
  "http_benign_patterns": [
    "/health", "/status", "/ping", "/metrics",
    "/api/health", "/api/status", "/favicon.ico"
  ]
}
```

## Monitoring and Statistics

The system provides detailed statistics on false positive reduction:

```
📊 False Positive Reduction Statistics:
  🔇 Auto-excluded: 15
  🔇 Whitelisted: 8
  🔇 Filtered queries: 12
  ⚖️ Severity adjusted: 5
```

## Anomaly Metadata

Each anomaly now includes false positive reduction metadata:

```json
{
  "protocol": "dns",
  "severity": "medium",
  "fp_reduction": {
    "is_whitelisted": false,
    "whitelist_reason": "",
    "is_benign_query": true,
    "benign_reason": "Benign DNS pattern: *.local",
    "should_exclude": false,
    "exclude_reason": "",
    "severity_adjusted": true,
    "original_severity": "high"
  }
}
```

## Best Practices

1. **Start Conservative**: Begin with broad whitelists and tighten gradually
2. **Monitor Statistics**: Watch FP reduction stats to ensure you're not over-filtering
3. **Regular Review**: Periodically review and update whitelists and filters
4. **Environment-Specific**: Adjust thresholds based on your network characteristics
5. **Test Thoroughly**: Use the test script to verify your configuration

## Troubleshooting

### Too Many False Positives

1. Add more items to whitelists
2. Enable auto-exclusion features
3. Adjust protocol-specific thresholds
4. Add more benign patterns to query filters

### Too Many False Negatives

1. Reduce whitelist scope
2. Disable auto-exclusion
3. Lower protocol-specific thresholds
4. Reduce benign pattern filters

### Performance Issues

1. Optimize whitelist size
2. Use wildcard patterns efficiently
3. Consider disabling unused features
4. Monitor system resources

## Security Considerations

- **Whitelist Security**: Ensure whitelisted items are truly trusted
- **Pattern Validation**: Verify benign patterns don't mask real threats
- **Regular Updates**: Keep whitelists and filters current
- **Audit Logs**: Monitor FP reduction decisions for security implications

## Support

For questions or issues with false positive reduction features:

1. Check the configuration in `comprehensive_thresholds.json`
2. Run the test script to verify functionality
3. Review the logs for detailed information
4. Adjust settings based on your specific environment 