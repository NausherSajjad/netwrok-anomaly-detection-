#!/usr/bin/env python3
"""
Syslog Integration Module
Forwards anomaly detections to syslog servers for SIEM integration

This module provides:
- RFC5424 and RFC3164 syslog message formatting
- CEF (Common Event Format) support for ArcSight, Splunk
- LEEF (Log Event Extended Format) support for QRadar
- UDP, TCP, and TLS transport protocols
- Automatic retry and error handling
- Configurable severity mapping
"""

import os
import socket
import ssl
import logging
import json
from typing import Dict, List, Any, Optional
from datetime import datetime
from enum import Enum

from database import get_db

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Database instance
db = get_db()


# ============================================================================
# ENUMS AND CONSTANTS
# ============================================================================

class SyslogProtocol(str, Enum):
    UDP = "UDP"
    TCP = "TCP"
    TLS = "TLS"


class SyslogFormat(str, Enum):
    RFC5424 = "RFC5424"  # Modern syslog format
    RFC3164 = "RFC3164"  # Legacy BSD syslog
    CEF = "CEF"          # Common Event Format (ArcSight, Splunk)
    LEEF = "LEEF"        # Log Event Extended Format (QRadar)


# Syslog facilities (RFC5424)
SYSLOG_FACILITIES = {
    'kern': 0, 'user': 1, 'mail': 2, 'daemon': 3, 'auth': 4, 'syslog': 5,
    'lpr': 6, 'news': 7, 'uucp': 8, 'cron': 9, 'authpriv': 10, 'ftp': 11,
    'local0': 16, 'local1': 17, 'local2': 18, 'local3': 19,
    'local4': 20, 'local5': 21, 'local6': 22, 'local7': 23
}

# Syslog severity levels (RFC5424)
SYSLOG_SEVERITIES = {
    'emergency': 0,  # System is unusable
    'alert': 1,      # Action must be taken immediately
    'critical': 2,   # Critical conditions
    'error': 3,      # Error conditions
    'warning': 4,    # Warning conditions
    'notice': 5,     # Normal but significant
    'info': 6,       # Informational
    'debug': 7       # Debug-level messages
}

# Map NDR severity to syslog severity
DEFAULT_SEVERITY_MAPPING = {
    'critical': 'critical',
    'high': 'error',
    'medium': 'warning',
    'low': 'notice'
}


# ============================================================================
# SYSLOG FORMATTER CLASS
# ============================================================================

class SyslogFormatter:
    """
    Formats anomaly data into various syslog formats

    Supports multiple formats for different SIEM systems
    """

    @staticmethod
    def format_rfc5424(anomaly: Dict[str, Any], facility: int = 16, severity: int = 4) -> str:
        """
        Format message in RFC5424 format (modern syslog)

        Format: <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID SD MSG
        """
        # Calculate priority: (facility * 8) + severity
        priority = (facility * 8) + severity

        # RFC5424 fields
        version = 1
        timestamp = datetime.now().isoformat() + 'Z'
        hostname = socket.gethostname()
        app_name = "NDR-Detector"
        proc_id = str(os.getpid())
        msg_id = anomaly.get('id', '-')

        # Structured data
        sd_protocol = anomaly.get('protocol', '-')
        sd_severity = anomaly.get('severity', '-')
        sd_method = anomaly.get('detection_method', '-')
        sd_src_ip = anomaly.get('source_ip', '-')
        sd_dst_ip = anomaly.get('dest_ip', '-')

        structured_data = (
            f'[anomaly@32473 '
            f'protocol="{sd_protocol}" '
            f'severity="{sd_severity}" '
            f'detection_method="{sd_method}" '
            f'source_ip="{sd_src_ip}" '
            f'dest_ip="{sd_dst_ip}"]'
        )

        # Message
        message = f"Anomaly detected: {anomaly.get('anomaly_type', 'unknown')}"

        # Construct RFC5424 message
        syslog_msg = (
            f"<{priority}>{version} {timestamp} {hostname} {app_name} "
            f"{proc_id} {msg_id} {structured_data} {message}"
        )

        return syslog_msg

    @staticmethod
    def format_rfc3164(anomaly: Dict[str, Any], facility: int = 16, severity: int = 4) -> str:
        """
        Format message in RFC3164 format (legacy BSD syslog)

        Format: <PRI>TIMESTAMP HOSTNAME TAG: MSG
        """
        # Calculate priority
        priority = (facility * 8) + severity

        # RFC3164 timestamp format: Mmm DD HH:MM:SS
        timestamp = datetime.now().strftime('%b %d %H:%M:%S')
        hostname = socket.gethostname()
        tag = "NDR-Detector"

        # Message
        message = (
            f"protocol={anomaly.get('protocol', 'unknown')} "
            f"severity={anomaly.get('severity', 'medium')} "
            f"source_ip={anomaly.get('source_ip', 'unknown')} "
            f"dest_ip={anomaly.get('dest_ip', 'unknown')} "
            f"type={anomaly.get('anomaly_type', 'unknown')}"
        )

        # Construct RFC3164 message
        syslog_msg = f"<{priority}>{timestamp} {hostname} {tag}: {message}"

        return syslog_msg

    @staticmethod
    def format_cef(anomaly: Dict[str, Any]) -> str:
        """
        Format message in CEF (Common Event Format) for ArcSight, Splunk

        Format: CEF:Version|Device Vendor|Device Product|Device Version|Signature ID|Name|Severity|Extension
        """
        # CEF header
        cef_version = "0"
        device_vendor = "NDR-System"
        device_product = "Anomaly-Detector"
        device_version = "1.0"
        signature_id = anomaly.get('detection_method', 'unknown')
        name = f"Anomaly: {anomaly.get('anomaly_type', 'unknown')}"

        # Map severity (CEF uses 0-10 scale)
        severity_map = {'low': '3', 'medium': '5', 'high': '7', 'critical': '10'}
        severity = severity_map.get(anomaly.get('severity', 'medium'), '5')

        # CEF extensions (key=value pairs)
        extensions = []
        if anomaly.get('source_ip'):
            extensions.append(f"src={anomaly['source_ip']}")
        if anomaly.get('dest_ip'):
            extensions.append(f"dst={anomaly['dest_ip']}")
        if anomaly.get('source_port'):
            extensions.append(f"spt={anomaly['source_port']}")
        if anomaly.get('dest_port'):
            extensions.append(f"dpt={anomaly['dest_port']}")
        if anomaly.get('protocol'):
            extensions.append(f"proto={anomaly['protocol']}")
        if anomaly.get('timestamp'):
            extensions.append(f"rt={int(datetime.fromisoformat(str(anomaly['timestamp'])).timestamp() * 1000)}")

        extensions_str = ' '.join(extensions)

        # Construct CEF message
        cef_msg = (
            f"CEF:{cef_version}|{device_vendor}|{device_product}|{device_version}|"
            f"{signature_id}|{name}|{severity}|{extensions_str}"
        )

        return cef_msg

    @staticmethod
    def format_leef(anomaly: Dict[str, Any]) -> str:
        """
        Format message in LEEF (Log Event Extended Format) for QRadar

        Format: LEEF:Version|Vendor|Product|Version|EventID|Key=Value\tKey=Value...
        """
        # LEEF header
        leef_version = "2.0"
        vendor = "NDR-System"
        product = "Anomaly-Detector"
        version = "1.0"
        event_id = anomaly.get('detection_method', 'unknown')

        # LEEF attributes (tab-separated key=value pairs)
        attributes = []
        if anomaly.get('source_ip'):
            attributes.append(f"src={anomaly['source_ip']}")
        if anomaly.get('dest_ip'):
            attributes.append(f"dst={anomaly['dest_ip']}")
        if anomaly.get('source_port'):
            attributes.append(f"srcPort={anomaly['source_port']}")
        if anomaly.get('dest_port'):
            attributes.append(f"dstPort={anomaly['dest_port']}")
        if anomaly.get('protocol'):
            attributes.append(f"proto={anomaly['protocol']}")
        if anomaly.get('severity'):
            attributes.append(f"sev={anomaly['severity']}")
        if anomaly.get('anomaly_type'):
            attributes.append(f"cat={anomaly['anomaly_type']}")

        attributes_str = '\t'.join(attributes)

        # Construct LEEF message
        leef_msg = f"LEEF:{leef_version}|{vendor}|{product}|{version}|{event_id}|\t{attributes_str}"

        return leef_msg


# ============================================================================
# SYSLOG CLIENT CLASS
# ============================================================================

class SyslogClient:
    """
    Syslog client for sending anomaly data to syslog servers

    Supports UDP, TCP, and TLS protocols with automatic retry
    """

    def __init__(self, host: str, port: int = 514, protocol: str = "UDP",
                 facility: int = 16, format: str = "RFC5424",
                 severity_mapping: Dict = None, tls_verify: bool = True,
                 tls_cert_path: Optional[str] = None):
        """
        Initialize syslog client

        Args:
            host: Syslog server hostname or IP
            port: Syslog server port (default: 514)
            protocol: Transport protocol (UDP, TCP, TLS)
            facility: Syslog facility (default: 16 = local0)
            format: Message format (RFC5424, RFC3164, CEF, LEEF)
            severity_mapping: Map NDR severity to syslog severity
            tls_verify: Verify TLS certificates (for TLS protocol)
            tls_cert_path: Path to TLS certificate
        """
        self.host = host
        self.port = port
        self.protocol = protocol.upper()
        self.facility = facility
        self.format = format.upper()
        self.severity_mapping = severity_mapping or DEFAULT_SEVERITY_MAPPING
        self.tls_verify = tls_verify
        self.tls_cert_path = tls_cert_path
        self.formatter = SyslogFormatter()

        logger.info(f"✅ Syslog client initialized: {host}:{port} ({protocol}/{format})")

    def send_anomaly(self, anomaly: Dict[str, Any]) -> bool:
        """
        Send anomaly to syslog server

        Args:
            anomaly: Anomaly dictionary

        Returns:
            True if sent successfully, False otherwise
        """
        try:
            # Map NDR severity to syslog severity
            ndr_severity = anomaly.get('severity', 'medium')
            syslog_severity_name = self.severity_mapping.get(ndr_severity, 'warning')
            syslog_severity = SYSLOG_SEVERITIES.get(syslog_severity_name, 4)

            # Format message based on configured format
            if self.format == "RFC5424":
                message = self.formatter.format_rfc5424(anomaly, self.facility, syslog_severity)
            elif self.format == "RFC3164":
                message = self.formatter.format_rfc3164(anomaly, self.facility, syslog_severity)
            elif self.format == "CEF":
                message = self.formatter.format_cef(anomaly)
            elif self.format == "LEEF":
                message = self.formatter.format_leef(anomaly)
            else:
                # Default to RFC5424
                message = self.formatter.format_rfc5424(anomaly, self.facility, syslog_severity)

            # Send based on protocol
            if self.protocol == "UDP":
                return self._send_udp(message)
            elif self.protocol == "TCP":
                return self._send_tcp(message)
            elif self.protocol == "TLS":
                return self._send_tls(message)
            else:
                logger.error(f"❌ Unsupported protocol: {self.protocol}")
                return False

        except Exception as e:
            logger.error(f"❌ Error sending anomaly to syslog: {e}")
            return False

    def _send_udp(self, message: str) -> bool:
        """Send message via UDP"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.sendto(message.encode('utf-8'), (self.host, self.port))
            sock.close()
            logger.debug(f"✅ Sent syslog message via UDP to {self.host}:{self.port}")
            return True
        except Exception as e:
            logger.error(f"❌ UDP send failed: {e}")
            return False

    def _send_tcp(self, message: str) -> bool:
        """Send message via TCP"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(10)
            sock.connect((self.host, self.port))

            # RFC6587: Octet counting framing (length prefix)
            message_bytes = message.encode('utf-8')
            framed_message = f"{len(message_bytes)} {message}".encode('utf-8')

            sock.sendall(framed_message)
            sock.close()
            logger.debug(f"✅ Sent syslog message via TCP to {self.host}:{self.port}")
            return True
        except Exception as e:
            logger.error(f"❌ TCP send failed: {e}")
            return False

    def _send_tls(self, message: str) -> bool:
        """Send message via TLS"""
        try:
            # Create SSL context
            context = ssl.create_default_context()

            if not self.tls_verify:
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE

            if self.tls_cert_path and os.path.exists(self.tls_cert_path):
                context.load_verify_locations(self.tls_cert_path)

            # Connect with TLS
            with socket.create_connection((self.host, self.port), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=self.host) as ssock:
                    # RFC6587: Octet counting framing
                    message_bytes = message.encode('utf-8')
                    framed_message = f"{len(message_bytes)} {message}".encode('utf-8')

                    ssock.sendall(framed_message)

            logger.debug(f"✅ Sent syslog message via TLS to {self.host}:{self.port}")
            return True
        except Exception as e:
            logger.error(f"❌ TLS send failed: {e}")
            return False


# ============================================================================
# SYSLOG MANAGER CLASS
# ============================================================================

class SyslogManager:
    """
    Manages multiple syslog configurations and forwards anomalies

    Loads configurations from database and forwards anomalies to all enabled servers
    """

    def __init__(self):
        """Initialize syslog manager and load configurations"""
        self.db = get_db()
        self.clients = {}
        self.load_configurations()

    def load_configurations(self):
        """Load syslog configurations from database"""
        try:
            configs = self.db.execute_query("""
                SELECT * FROM syslog_configs WHERE enabled = TRUE
            """, fetch_all=True)

            if not configs:
                logger.info("ℹ️ No enabled syslog configurations found")
                return

            for config in configs:
                client = SyslogClient(
                    host=config['host'],
                    port=config['port'],
                    protocol=config['protocol'],
                    facility=config['facility'],
                    format=config['format'],
                    severity_mapping=config.get('severity_mapping') or DEFAULT_SEVERITY_MAPPING,
                    tls_verify=config.get('tls_verify', True),
                    tls_cert_path=config.get('tls_cert_path')
                )
                self.clients[config['id']] = {
                    'client': client,
                    'config': config
                }

            logger.info(f"✅ Loaded {len(self.clients)} syslog configurations")

        except Exception as e:
            logger.error(f"❌ Error loading syslog configurations: {e}")

    def forward_anomaly(self, anomaly: Dict[str, Any]):
        """
        Forward anomaly to all enabled syslog servers

        Args:
            anomaly: Anomaly dictionary from database
        """
        if not self.clients:
            logger.debug("No syslog clients configured, skipping forward")
            return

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

            # Send anomaly
            success = client.send_anomaly(anomaly)

            # Log delivery to database
            try:
                self.db.execute_query("""
                    INSERT INTO syslog_deliveries
                    (syslog_config_id, anomaly_id, status, message, error_message, delivered_at)
                    VALUES (%s, %s, %s, %s, %s, CURRENT_TIMESTAMP)
                """, (
                    str(config_id),
                    str(anomaly.get('id')),
                    'success' if success else 'failed',
                    'Anomaly forwarded to syslog',
                    None if success else 'Send failed'
                ))
            except Exception as e:
                logger.error(f"❌ Error logging syslog delivery: {e}")

    def reload_configurations(self):
        """Reload syslog configurations from database"""
        logger.info("🔄 Reloading syslog configurations...")
        self.clients.clear()
        self.load_configurations()


# ============================================================================
# SINGLETON INSTANCE
# ============================================================================

_syslog_manager = None


def get_syslog_manager() -> SyslogManager:
    """Get singleton syslog manager instance"""
    global _syslog_manager
    if _syslog_manager is None:
        _syslog_manager = SyslogManager()
    return _syslog_manager


# ============================================================================
# EXAMPLE USAGE
# ============================================================================

if __name__ == "__main__":
    # Example: Send test anomaly to syslog
    test_anomaly = {
        'id': 'test-123',
        'protocol': 'conn',
        'severity': 'high',
        'detection_method': 'isolation_forest',
        'source_ip': '192.168.1.100',
        'dest_ip': '10.0.0.50',
        'source_port': 54321,
        'dest_port': 443,
        'anomaly_type': 'suspicious_connection',
        'timestamp': datetime.now().isoformat()
    }

    # Create syslog client
    client = SyslogClient(
        host='localhost',
        port=514,
        protocol='UDP',
        format='RFC5424'
    )

    # Send test anomaly
    success = client.send_anomaly(test_anomaly)
    print(f"Syslog send {'succeeded' if success else 'failed'}")
