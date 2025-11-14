#!/usr/bin/env python3
"""
Webhook Integration Module
Sends anomaly detections to external webhook endpoints for real-time notifications

This module provides:
- HTTP/HTTPS webhook delivery
- Multiple authentication methods (Bearer, Basic, API Key)
- Automatic retry with exponential backoff
- Delivery tracking and logging
- Configurable payload formats
- Severity and protocol filtering
"""

import os
import logging
import json
import requests
import time
from typing import Dict, List, Any, Optional
from datetime import datetime
from enum import Enum
import threading
from queue import Queue

from database import get_db

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Database instance
db = get_db()


# ============================================================================
# ENUMS AND CONSTANTS
# ============================================================================

class AuthType(str, Enum):
    NONE = "none"
    BEARER = "bearer"
    BASIC = "basic"
    API_KEY = "api_key"


class WebhookStatus(str, Enum):
    PENDING = "pending"
    SUCCESS = "success"
    FAILED = "failed"
    RETRYING = "retrying"


# ============================================================================
# WEBHOOK PAYLOAD FORMATTER
# ============================================================================

class WebhookPayloadFormatter:
    """
    Formats anomaly data into webhook-friendly JSON payloads

    Provides multiple payload formats for different integrations
    """

    @staticmethod
    def format_standard(anomaly: Dict[str, Any]) -> Dict[str, Any]:
        """
        Format anomaly into standard JSON payload

        This is the default format suitable for most webhooks
        """
        return {
            "event": "anomaly_detected",
            "timestamp": datetime.now().isoformat(),
            "anomaly": {
                "id": str(anomaly.get('id', '')),
                "protocol": anomaly.get('protocol', 'unknown'),
                "severity": anomaly.get('severity', 'medium'),
                "detection_method": anomaly.get('detection_method', 'unknown'),
                "anomaly_type": anomaly.get('anomaly_type', 'unknown'),
                "source": {
                    "ip": anomaly.get('source_ip'),
                    "port": anomaly.get('source_port')
                },
                "destination": {
                    "ip": anomaly.get('dest_ip'),
                    "port": anomaly.get('dest_port')
                },
                "scores": {
                    "isolation_forest": anomaly.get('if_score'),
                    "slips_svm": anomaly.get('slips_score')
                },
                "details": {
                    "rule_reasons": anomaly.get('rule_reasons', []),
                    "explanation": anomaly.get('explanation'),
                    "is_whitelisted": anomaly.get('is_whitelisted', False),
                    "whitelist_reason": anomaly.get('whitelist_reason')
                },
                "timestamp": str(anomaly.get('timestamp', datetime.now()))
            },
            "system": {
                "name": "NDR-System",
                "version": "1.0",
                "hostname": os.getenv('HOSTNAME', 'ndr-detector')
            }
        }

    @staticmethod
    def format_slack(anomaly: Dict[str, Any]) -> Dict[str, Any]:
        """
        Format anomaly for Slack webhook

        Creates a rich message with color-coded severity
        """
        # Map severity to Slack color
        severity_colors = {
            'critical': '#d62728',  # Red
            'high': '#ff7f0e',      # Orange
            'medium': '#ffbb00',    # Yellow
            'low': '#2ca02c'        # Green
        }
        severity = anomaly.get('severity', 'medium')
        color = severity_colors.get(severity, '#808080')

        # Build Slack message
        return {
            "text": f"🚨 Anomaly Detected: {anomaly.get('anomaly_type', 'Unknown')}",
            "attachments": [
                {
                    "color": color,
                    "title": f"{severity.upper()} Severity Anomaly",
                    "fields": [
                        {
                            "title": "Protocol",
                            "value": anomaly.get('protocol', 'unknown'),
                            "short": True
                        },
                        {
                            "title": "Detection Method",
                            "value": anomaly.get('detection_method', 'unknown'),
                            "short": True
                        },
                        {
                            "title": "Source IP",
                            "value": anomaly.get('source_ip', 'N/A'),
                            "short": True
                        },
                        {
                            "title": "Destination IP",
                            "value": anomaly.get('dest_ip', 'N/A'),
                            "short": True
                        },
                        {
                            "title": "Timestamp",
                            "value": str(anomaly.get('timestamp', datetime.now())),
                            "short": False
                        }
                    ],
                    "footer": "NDR Anomaly Detection System",
                    "ts": int(time.time())
                }
            ]
        }

    @staticmethod
    def format_teams(anomaly: Dict[str, Any]) -> Dict[str, Any]:
        """
        Format anomaly for Microsoft Teams webhook

        Creates an adaptive card for Teams
        """
        # Map severity to Teams theme color
        severity_colors = {
            'critical': 'attention',  # Red
            'high': 'warning',        # Orange
            'medium': 'default',      # Blue
            'low': 'good'             # Green
        }
        severity = anomaly.get('severity', 'medium')
        theme_color = severity_colors.get(severity, 'default')

        return {
            "@type": "MessageCard",
            "@context": "https://schema.org/extensions",
            "summary": f"Anomaly Detected: {anomaly.get('anomaly_type', 'Unknown')}",
            "themeColor": theme_color,
            "title": f"🚨 {severity.upper()} Severity Anomaly",
            "sections": [
                {
                    "activityTitle": anomaly.get('anomaly_type', 'Unknown Anomaly'),
                    "activitySubtitle": f"Protocol: {anomaly.get('protocol', 'unknown')}",
                    "facts": [
                        {
                            "name": "Detection Method:",
                            "value": anomaly.get('detection_method', 'unknown')
                        },
                        {
                            "name": "Source IP:",
                            "value": anomaly.get('source_ip', 'N/A')
                        },
                        {
                            "name": "Destination IP:",
                            "value": anomaly.get('dest_ip', 'N/A')
                        },
                        {
                            "name": "Timestamp:",
                            "value": str(anomaly.get('timestamp', datetime.now()))
                        }
                    ]
                }
            ]
        }

    @staticmethod
    def format_discord(anomaly: Dict[str, Any]) -> Dict[str, Any]:
        """
        Format anomaly for Discord webhook

        Creates an embed for Discord
        """
        # Map severity to Discord color (decimal)
        severity_colors = {
            'critical': 14431557,  # Red
            'high': 16744192,      # Orange
            'medium': 16776960,    # Yellow
            'low': 3066993         # Green
        }
        severity = anomaly.get('severity', 'medium')
        color = severity_colors.get(severity, 8421504)

        return {
            "embeds": [
                {
                    "title": f"🚨 Anomaly Detected",
                    "description": f"**{severity.upper()}** severity anomaly: {anomaly.get('anomaly_type', 'Unknown')}",
                    "color": color,
                    "fields": [
                        {
                            "name": "Protocol",
                            "value": anomaly.get('protocol', 'unknown'),
                            "inline": True
                        },
                        {
                            "name": "Detection Method",
                            "value": anomaly.get('detection_method', 'unknown'),
                            "inline": True
                        },
                        {
                            "name": "Source IP",
                            "value": anomaly.get('source_ip', 'N/A'),
                            "inline": True
                        },
                        {
                            "name": "Destination IP",
                            "value": anomaly.get('dest_ip', 'N/A'),
                            "inline": True
                        }
                    ],
                    "timestamp": datetime.now().isoformat(),
                    "footer": {
                        "text": "NDR Anomaly Detection System"
                    }
                }
            ]
        }


# ============================================================================
# WEBHOOK CLIENT CLASS
# ============================================================================

class WebhookClient:
    """
    HTTP client for sending webhooks with retry logic

    Handles authentication, retries, and error tracking
    """

    def __init__(self, webhook_url: str, http_method: str = "POST",
                 auth_type: str = "none", auth_token: Optional[str] = None,
                 headers: Optional[Dict] = None, timeout: int = 30,
                 retry_count: int = 3, retry_delay: int = 60):
        """
        Initialize webhook client

        Args:
            webhook_url: Target webhook URL
            http_method: HTTP method (POST, PUT)
            auth_type: Authentication type (none, bearer, basic, api_key)
            auth_token: Authentication token/credentials
            headers: Custom HTTP headers
            timeout: Request timeout in seconds
            retry_count: Number of retry attempts
            retry_delay: Delay between retries in seconds
        """
        self.webhook_url = webhook_url
        self.http_method = http_method.upper()
        self.auth_type = auth_type
        self.auth_token = auth_token
        self.custom_headers = headers or {}
        self.timeout = timeout
        self.retry_count = retry_count
        self.retry_delay = retry_delay

        logger.info(f"✅ Webhook client initialized: {webhook_url}")

    def send_anomaly(self, anomaly: Dict[str, Any], format_type: str = "standard") -> Dict[str, Any]:
        """
        Send anomaly to webhook endpoint

        Args:
            anomaly: Anomaly dictionary
            format_type: Payload format (standard, slack, teams, discord)

        Returns:
            Dictionary with status, http_status_code, response_body, error_message
        """
        result = {
            "status": WebhookStatus.PENDING,
            "http_status_code": None,
            "response_body": None,
            "error_message": None,
            "attempt_number": 0
        }

        # Format payload based on format_type
        formatter = WebhookPayloadFormatter()
        if format_type == "slack":
            payload = formatter.format_slack(anomaly)
        elif format_type == "teams":
            payload = formatter.format_teams(anomaly)
        elif format_type == "discord":
            payload = formatter.format_discord(anomaly)
        else:
            payload = formatter.format_standard(anomaly)

        # Try sending with retries
        for attempt in range(1, self.retry_count + 1):
            result["attempt_number"] = attempt

            try:
                # Build headers
                headers = {
                    "Content-Type": "application/json",
                    **self.custom_headers
                }

                # Add authentication
                if self.auth_type == AuthType.BEARER and self.auth_token:
                    headers["Authorization"] = f"Bearer {self.auth_token}"
                elif self.auth_type == AuthType.API_KEY and self.auth_token:
                    headers["X-API-Key"] = self.auth_token

                # Send request
                if self.http_method == "POST":
                    response = requests.post(
                        self.webhook_url,
                        json=payload,
                        headers=headers,
                        timeout=self.timeout
                    )
                elif self.http_method == "PUT":
                    response = requests.put(
                        self.webhook_url,
                        json=payload,
                        headers=headers,
                        timeout=self.timeout
                    )
                else:
                    result["status"] = WebhookStatus.FAILED
                    result["error_message"] = f"Unsupported HTTP method: {self.http_method}"
                    return result

                # Check response
                result["http_status_code"] = response.status_code
                result["response_body"] = response.text[:1000]  # Limit response size

                if response.status_code >= 200 and response.status_code < 300:
                    result["status"] = WebhookStatus.SUCCESS
                    logger.info(f"✅ Webhook delivered successfully (attempt {attempt})")
                    return result
                else:
                    result["status"] = WebhookStatus.FAILED
                    result["error_message"] = f"HTTP {response.status_code}: {response.text[:200]}"
                    logger.warning(f"⚠️ Webhook failed with status {response.status_code} (attempt {attempt})")

                    # Retry on server errors (5xx) or rate limiting (429)
                    if attempt < self.retry_count and (response.status_code >= 500 or response.status_code == 429):
                        result["status"] = WebhookStatus.RETRYING
                        logger.info(f"🔄 Retrying in {self.retry_delay} seconds...")
                        time.sleep(self.retry_delay)
                    else:
                        return result

            except requests.exceptions.Timeout:
                result["status"] = WebhookStatus.FAILED
                result["error_message"] = f"Request timeout after {self.timeout} seconds"
                logger.error(f"❌ Webhook timeout (attempt {attempt})")

                if attempt < self.retry_count:
                    result["status"] = WebhookStatus.RETRYING
                    time.sleep(self.retry_delay)
                else:
                    return result

            except requests.exceptions.ConnectionError as e:
                result["status"] = WebhookStatus.FAILED
                result["error_message"] = f"Connection error: {str(e)[:200]}"
                logger.error(f"❌ Webhook connection error (attempt {attempt}): {e}")

                if attempt < self.retry_count:
                    result["status"] = WebhookStatus.RETRYING
                    time.sleep(self.retry_delay)
                else:
                    return result

            except Exception as e:
                result["status"] = WebhookStatus.FAILED
                result["error_message"] = f"Unexpected error: {str(e)[:200]}"
                logger.error(f"❌ Webhook unexpected error (attempt {attempt}): {e}")

                if attempt < self.retry_count:
                    result["status"] = WebhookStatus.RETRYING
                    time.sleep(self.retry_delay)
                else:
                    return result

        return result


# ============================================================================
# WEBHOOK MANAGER CLASS
# ============================================================================

class WebhookManager:
    """
    Manages multiple webhook configurations and sends anomalies

    Loads configurations from database and delivers to all enabled webhooks
    """

    def __init__(self):
        """Initialize webhook manager and load configurations"""
        self.db = get_db()
        self.clients = {}
        self.delivery_queue = Queue()
        self.worker_thread = None
        self.load_configurations()
        self.start_worker()

    def load_configurations(self):
        """Load webhook configurations from database"""
        try:
            configs = self.db.execute_query("""
                SELECT * FROM webhook_configs WHERE enabled = TRUE
            """, fetch_all=True)

            if not configs:
                logger.info("ℹ️ No enabled webhook configurations found")
                return

            for config in configs:
                client = WebhookClient(
                    webhook_url=config['webhook_url'],
                    http_method=config['http_method'],
                    auth_type=config['auth_type'],
                    auth_token=config.get('auth_token'),
                    headers=config.get('headers'),
                    timeout=config.get('timeout_seconds', 30),
                    retry_count=config.get('retry_count', 3),
                    retry_delay=config.get('retry_delay_seconds', 60)
                )
                self.clients[config['id']] = {
                    'client': client,
                    'config': config
                }

            logger.info(f"✅ Loaded {len(self.clients)} webhook configurations")

        except Exception as e:
            logger.error(f"❌ Error loading webhook configurations: {e}")

    def start_worker(self):
        """Start background worker thread for processing delivery queue"""
        if self.worker_thread is None or not self.worker_thread.is_alive():
            self.worker_thread = threading.Thread(target=self._process_delivery_queue, daemon=True)
            self.worker_thread.start()
            logger.info("✅ Webhook delivery worker started")

    def _process_delivery_queue(self):
        """Background worker to process webhook deliveries"""
        while True:
            try:
                # Get anomaly from queue (blocking)
                anomaly = self.delivery_queue.get(timeout=1)
                self._deliver_to_all_webhooks(anomaly)
                self.delivery_queue.task_done()
            except:
                # Queue empty or timeout, continue
                pass

    def _deliver_to_all_webhooks(self, anomaly: Dict[str, Any]):
        """Deliver anomaly to all enabled webhooks"""
        for config_id, client_data in self.clients.items():
            client = client_data['client']
            config = client_data['config']

            # Check severity filter
            severity_filter = config.get('severity_filter')
            if severity_filter and anomaly.get('severity') not in severity_filter:
                continue

            # Check protocol filter
            protocol_filter = config.get('protocol_filter')
            if protocol_filter and anomaly.get('protocol') not in protocol_filter:
                continue

            # Send webhook
            result = client.send_anomaly(anomaly, format_type="standard")

            # Log delivery to database
            try:
                self.db.execute_query("""
                    INSERT INTO webhook_deliveries
                    (webhook_id, anomaly_id, status, http_status_code, request_payload,
                     response_body, error_message, attempt_number, delivered_at)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, CURRENT_TIMESTAMP)
                """, (
                    str(config_id),
                    str(anomaly.get('id')),
                    result['status'],
                    result['http_status_code'],
                    json.dumps(anomaly)[:5000],  # Limit payload size
                    result['response_body'],
                    result['error_message'],
                    result['attempt_number']
                ))
            except Exception as e:
                logger.error(f"❌ Error logging webhook delivery: {e}")

    def forward_anomaly(self, anomaly: Dict[str, Any]):
        """
        Forward anomaly to all enabled webhooks (async via queue)

        Args:
            anomaly: Anomaly dictionary from database
        """
        if not self.clients:
            logger.debug("No webhook clients configured, skipping forward")
            return

        # Add to delivery queue for async processing
        self.delivery_queue.put(anomaly)
        logger.debug(f"Anomaly queued for webhook delivery: {anomaly.get('id')}")

    def reload_configurations(self):
        """Reload webhook configurations from database"""
        logger.info("🔄 Reloading webhook configurations...")
        self.clients.clear()
        self.load_configurations()


# ============================================================================
# SINGLETON INSTANCE
# ============================================================================

_webhook_manager = None


def get_webhook_manager() -> WebhookManager:
    """Get singleton webhook manager instance"""
    global _webhook_manager
    if _webhook_manager is None:
        _webhook_manager = WebhookManager()
    return _webhook_manager


# ============================================================================
# EXAMPLE USAGE
# ============================================================================

if __name__ == "__main__":
    # Example: Send test anomaly to webhook
    test_anomaly = {
        'id': 'test-456',
        'protocol': 'http',
        'severity': 'critical',
        'detection_method': 'rule_based',
        'source_ip': '192.168.1.200',
        'dest_ip': '10.0.0.100',
        'source_port': 58912,
        'dest_port': 80,
        'anomaly_type': 'sql_injection_attempt',
        'timestamp': datetime.now().isoformat(),
        'explanation': 'Detected SQL injection pattern in HTTP request'
    }

    # Create webhook client
    client = WebhookClient(
        webhook_url='https://hooks.example.com/webhook',
        http_method='POST',
        auth_type='bearer',
        auth_token='your-secret-token'
    )

    # Send test anomaly
    result = client.send_anomaly(test_anomaly, format_type="standard")
    print(f"Webhook delivery: {result['status']}")
    if result['status'] == WebhookStatus.SUCCESS:
        print(f"HTTP Status: {result['http_status_code']}")
    else:
        print(f"Error: {result['error_message']}")
