#!/usr/bin/env python3
"""
Notification Module for NDR System
Supports Syslog and Webhook notifications for anomaly alerts
"""

import os
import json
import logging
import socket
import requests
from datetime import datetime
from typing import Dict, Any, Optional, List
from enum import Enum
import asyncio
import aiohttp

from database import get_db

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

db = get_db()


# ============================================================================
# ENUMS AND CONSTANTS
# ============================================================================

class NotificationType(str, Enum):
    SYSLOG = "syslog"
    WEBHOOK = "webhook"
    EMAIL = "email"  # Future support


class SyslogSeverity(int, Enum):
    EMERGENCY = 0
    ALERT = 1
    CRITICAL = 2
    ERROR = 3
    WARNING = 4
    NOTICE = 5
    INFORMATIONAL = 6
    DEBUG = 7


class SyslogFacility(int, Enum):
    KERN = 0
    USER = 1
    MAIL = 2
    DAEMON = 3
    AUTH = 4
    SYSLOG = 5
    LPR = 6
    NEWS = 7
    UUCP = 8
    CRON = 9
    AUTHPRIV = 10
    FTP = 11
    LOCAL0 = 16
    LOCAL1 = 17
    LOCAL2 = 18
    LOCAL3 = 19
    LOCAL4 = 20
    LOCAL5 = 21
    LOCAL6 = 22
    LOCAL7 = 23


# ============================================================================
# SYSLOG HANDLER
# ============================================================================

class SyslogHandler:
    """Syslog notification handler - RFC 5424 compliant"""

    def __init__(
        self,
        host: str = "localhost",
        port: int = 514,
        facility: SyslogFacility = SyslogFacility.LOCAL0,
        protocol: str = "udp"
    ):
        self.host = host
        self.port = port
        self.facility = facility
        self.protocol = protocol.lower()
        self.socket = None
        self._connect()

    def _connect(self):
        """Connect to syslog server"""
        try:
            if self.protocol == "udp":
                self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            elif self.protocol == "tcp":
                self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                self.socket.connect((self.host, self.port))
            logger.info(f"✅ Syslog handler connected to {self.host}:{self.port} ({self.protocol.upper()})")
        except Exception as e:
            logger.error(f"❌ Failed to connect to syslog server: {e}")
            self.socket = None

    def _map_severity(self, anomaly_severity: str) -> SyslogSeverity:
        """Map anomaly severity to syslog severity"""
        severity_map = {
            "critical": SyslogSeverity.CRITICAL,
            "high": SyslogSeverity.ERROR,
            "medium": SyslogSeverity.WARNING,
            "low": SyslogSeverity.NOTICE,
            "info": SyslogSeverity.INFORMATIONAL
        }
        return severity_map.get(anomaly_severity.lower(), SyslogSeverity.NOTICE)

    def _calculate_priority(self, severity: SyslogSeverity) -> int:
        """Calculate syslog priority (PRI)"""
        return (self.facility.value * 8) + severity.value

    def _format_message(self, anomaly: Dict[str, Any]) -> str:
        """Format anomaly as RFC 5424 syslog message"""
        severity = self._map_severity(anomaly.get('severity', 'medium'))
        priority = self._calculate_priority(severity)

        # RFC 5424 format: <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID SD MSG
        timestamp = datetime.utcnow().isoformat() + "Z"
        hostname = socket.gethostname()
        app_name = "NDR-System"
        proc_id = str(os.getpid())
        msg_id = anomaly.get('anomaly_type', 'ANOMALY')

        # Structured data
        sd = f"[anomaly@48577 " \
             f"protocol=\"{anomaly.get('protocol', 'unknown')}\" " \
             f"source_ip=\"{anomaly.get('source_ip', '-')}\" " \
             f"dest_ip=\"{anomaly.get('dest_ip', '-')}\" " \
             f"detection=\"{anomaly.get('detection_method', 'unknown')}\"]"

        # Message
        msg = f"Anomaly detected: {anomaly.get('explanation', 'Unknown anomaly')}"

        # Construct full message
        syslog_msg = f"<{priority}>1 {timestamp} {hostname} {app_name} {proc_id} {msg_id} {sd} {msg}"
        return syslog_msg

    def send_notification(self, anomaly: Dict[str, Any]) -> bool:
        """Send anomaly notification to syslog"""
        if not self.socket:
            logger.error("❌ Syslog socket not connected")
            return False

        try:
            message = self._format_message(anomaly)
            message_bytes = message.encode('utf-8')

            if self.protocol == "udp":
                self.socket.sendto(message_bytes, (self.host, self.port))
            elif self.protocol == "tcp":
                self.socket.send(message_bytes + b'\n')

            logger.debug(f"📤 Syslog notification sent for anomaly {anomaly.get('id', 'unknown')}")
            return True

        except Exception as e:
            logger.error(f"❌ Failed to send syslog notification: {e}")
            # Try to reconnect
            self._connect()
            return False

    def close(self):
        """Close syslog connection"""
        if self.socket:
            self.socket.close()
            logger.info("🔌 Syslog connection closed")


# ============================================================================
# WEBHOOK HANDLER
# ============================================================================

class WebhookHandler:
    """Webhook notification handler"""

    def __init__(
        self,
        url: str,
        method: str = "POST",
        headers: Optional[Dict[str, str]] = None,
        auth_token: Optional[str] = None,
        timeout: int = 10
    ):
        self.url = url
        self.method = method.upper()
        self.headers = headers or {"Content-Type": "application/json"}
        self.timeout = timeout

        if auth_token:
            self.headers["Authorization"] = f"Bearer {auth_token}"

        logger.info(f"✅ Webhook handler initialized for {url}")

    def _format_payload(self, anomaly: Dict[str, Any]) -> Dict[str, Any]:
        """Format anomaly as webhook payload"""
        return {
            "event": "anomaly_detected",
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "anomaly": {
                "id": str(anomaly.get('id', '')),
                "severity": anomaly.get('severity', 'unknown'),
                "protocol": anomaly.get('protocol', 'unknown'),
                "anomaly_type": anomaly.get('anomaly_type', 'unknown'),
                "detection_method": anomaly.get('detection_method', 'unknown'),
                "source_ip": anomaly.get('source_ip', None),
                "dest_ip": anomaly.get('dest_ip', None),
                "source_port": anomaly.get('source_port', None),
                "dest_port": anomaly.get('dest_port', None),
                "if_score": anomaly.get('if_score', None),
                "slips_score": anomaly.get('slips_score', None),
                "explanation": anomaly.get('explanation', None),
                "detected_at": anomaly.get('detected_at', anomaly.get('timestamp', '')),
                "is_whitelisted": anomaly.get('is_whitelisted', False)
            }
        }

    def send_notification(self, anomaly: Dict[str, Any]) -> bool:
        """Send anomaly notification to webhook"""
        try:
            payload = self._format_payload(anomaly)

            if self.method == "POST":
                response = requests.post(
                    self.url,
                    json=payload,
                    headers=self.headers,
                    timeout=self.timeout
                )
            elif self.method == "PUT":
                response = requests.put(
                    self.url,
                    json=payload,
                    headers=self.headers,
                    timeout=self.timeout
                )
            else:
                logger.error(f"❌ Unsupported HTTP method: {self.method}")
                return False

            if response.status_code in [200, 201, 202, 204]:
                logger.debug(f"📤 Webhook notification sent successfully: {response.status_code}")
                return True
            else:
                logger.error(f"❌ Webhook returned error: {response.status_code} - {response.text}")
                return False

        except requests.exceptions.Timeout:
            logger.error(f"❌ Webhook timeout after {self.timeout}s")
            return False
        except Exception as e:
            logger.error(f"❌ Failed to send webhook notification: {e}")
            return False

    async def send_notification_async(self, anomaly: Dict[str, Any]) -> bool:
        """Send anomaly notification to webhook (async)"""
        try:
            payload = self._format_payload(anomaly)

            async with aiohttp.ClientSession() as session:
                if self.method == "POST":
                    async with session.post(
                        self.url,
                        json=payload,
                        headers=self.headers,
                        timeout=aiohttp.ClientTimeout(total=self.timeout)
                    ) as response:
                        success = response.status in [200, 201, 202, 204]
                        if success:
                            logger.debug(f"📤 Webhook notification sent: {response.status}")
                        else:
                            logger.error(f"❌ Webhook error: {response.status}")
                        return success

        except asyncio.TimeoutError:
            logger.error(f"❌ Webhook timeout after {self.timeout}s")
            return False
        except Exception as e:
            logger.error(f"❌ Failed to send webhook notification: {e}")
            return False


# ============================================================================
# NOTIFICATION MANAGER
# ============================================================================

class NotificationManager:
    """Central notification manager"""

    def __init__(self):
        self.handlers = []
        self.load_handlers_from_config()

    def load_handlers_from_config(self):
        """Load notification handlers from database configuration"""
        try:
            config = db.load_config('notification_config')

            if not config:
                logger.info("⚠️  No notification configuration found")
                return

            # Load Syslog handlers
            if config.get('syslog', {}).get('enabled'):
                syslog_config = config['syslog']
                handler = SyslogHandler(
                    host=syslog_config.get('host', 'localhost'),
                    port=syslog_config.get('port', 514),
                    facility=SyslogFacility[syslog_config.get('facility', 'LOCAL0')],
                    protocol=syslog_config.get('protocol', 'udp')
                )
                self.handlers.append(handler)
                logger.info("✅ Syslog handler loaded from config")

            # Load Webhook handlers
            if config.get('webhooks', {}).get('enabled'):
                for webhook_config in config['webhooks'].get('endpoints', []):
                    handler = WebhookHandler(
                        url=webhook_config['url'],
                        method=webhook_config.get('method', 'POST'),
                        headers=webhook_config.get('headers'),
                        auth_token=webhook_config.get('auth_token'),
                        timeout=webhook_config.get('timeout', 10)
                    )
                    self.handlers.append(handler)
                logger.info(f"✅ {len(config['webhooks']['endpoints'])} webhook handler(s) loaded")

        except Exception as e:
            logger.error(f"❌ Error loading notification handlers: {e}")

    def add_handler(self, handler):
        """Add notification handler"""
        self.handlers.append(handler)
        logger.info(f"✅ Added {handler.__class__.__name__}")

    def send_notification(self, anomaly: Dict[str, Any], severity_filter: Optional[List[str]] = None) -> Dict[str, bool]:
        """Send notification to all configured handlers"""
        # Apply severity filter
        if severity_filter and anomaly.get('severity') not in severity_filter:
            logger.debug(f"Skipping notification - severity {anomaly.get('severity')} not in filter")
            return {}

        results = {}
        for handler in self.handlers:
            handler_name = handler.__class__.__name__
            try:
                success = handler.send_notification(anomaly)
                results[handler_name] = success
            except Exception as e:
                logger.error(f"❌ Error in {handler_name}: {e}")
                results[handler_name] = False

        return results

    async def send_notification_async(self, anomaly: Dict[str, Any], severity_filter: Optional[List[str]] = None):
        """Send notification to all configured handlers (async)"""
        if severity_filter and anomaly.get('severity') not in severity_filter:
            return {}

        tasks = []
        for handler in self.handlers:
            if hasattr(handler, 'send_notification_async'):
                tasks.append(handler.send_notification_async(anomaly))
            else:
                # Use sync method in thread executor
                tasks.append(asyncio.to_thread(handler.send_notification, anomaly))

        results = await asyncio.gather(*tasks, return_exceptions=True)
        return {
            handler.__class__.__name__: result
            for handler, result in zip(self.handlers, results)
            if not isinstance(result, Exception)
        }

    def close_all(self):
        """Close all notification handlers"""
        for handler in self.handlers:
            if hasattr(handler, 'close'):
                handler.close()


# ============================================================================
# GLOBAL NOTIFICATION MANAGER
# ============================================================================

_notification_manager = None


def get_notification_manager() -> NotificationManager:
    """Get singleton notification manager"""
    global _notification_manager
    if _notification_manager is None:
        _notification_manager = NotificationManager()
    return _notification_manager


# ============================================================================
# EXAMPLE USAGE
# ============================================================================

if __name__ == "__main__":
    print("\n" + "="*70)
    print("NOTIFICATION MODULE - TESTING")
    print("="*70 + "\n")

    # Initialize notification manager
    nm = get_notification_manager()

    # Add test handlers
    nm.add_handler(SyslogHandler(host="localhost", port=514))
    nm.add_handler(WebhookHandler(url="http://localhost:8080/webhook"))

    # Test anomaly
    test_anomaly = {
        "id": "test-123",
        "severity": "high",
        "protocol": "conn",
        "anomaly_type": "long_connection",
        "detection_method": "rule_based",
        "source_ip": "192.168.1.100",
        "dest_ip": "10.0.0.50",
        "source_port": 54321,
        "dest_port": 443,
        "explanation": "Connection duration exceeds threshold",
        "detected_at": datetime.utcnow().isoformat()
    }

    # Send notification
    print("📤 Sending test notification...")
    results = nm.send_notification(test_anomaly, severity_filter=["high", "critical"])
    print(f"Results: {results}")

    # Cleanup
    nm.close_all()
    print("\n✅ Test complete")
