#!/usr/bin/env python3
"""
Behavior Baseline Tracking System
==================================
Learns normal patterns and identifies deviations for high-accuracy anomaly detection.

This module provides behavior modeling to define baselines and identify deviations,
addressing the client requirement for >99% true positive rate.

Key Features:
- Service connection duration baselines (reduces long_connections false positives)
- User upload/download baselines (reduces data_exfiltration false positives)
- Application reconnection baselines (reduces multiple_reconnections false positives)
- Network port usage baselines (reduces unknown_ports false positives)
- DNS pattern baselines (reduces DNS-related false positives)
"""

import logging
import numpy as np
import pandas as pd
from datetime import datetime, timedelta
from typing import Optional, Tuple, Dict, Any
from database import get_db

logger = logging.getLogger(__name__)


class BehaviorBaselines:
    """
    Manages behavior baselines for anomaly detection.

    This class learns normal patterns from network traffic and provides
    methods to detect anomalous deviations with high accuracy.
    """

    def __init__(self):
        """Initialize behavior baseline tracker."""
        self.db = get_db()
        self._ensure_tables_exist()

        # Configuration
        self.min_samples_for_mature_baseline = 100  # Need 100+ samples for reliable baseline
        self.baseline_update_interval_hours = 24    # Update baselines daily
        self.anomaly_threshold_sigma = 3.0          # 3 standard deviations = anomaly

        logger.info("✅ Behavior baseline tracker initialized")

    def _ensure_tables_exist(self):
        """Ensure all baseline tables exist in database."""
        try:
            with self.db.get_connection() as conn:
                with conn.cursor() as cur:
                    # Check if baseline tables exist
                    cur.execute("""
                        SELECT table_name
                        FROM information_schema.tables
                        WHERE table_schema = 'public'
                        AND table_name = 'service_duration_baselines'
                    """)

                    if cur.fetchone() is None:
                        logger.warning("⚠️  Baseline tables not found. Run: psql -U ndr_admin -d ndr_db -f behavior_baselines_schema.sql")
        except Exception as e:
            logger.error(f"Error checking baseline tables: {e}")

    # =============================================
    # 1. SERVICE DURATION BASELINES
    # =============================================

    def learn_service_duration(self, service: str, duration: float, dst_ip: str = None, dst_port: int = None):
        """
        Learn normal connection duration for a service.

        Args:
            service: Service name (e.g., 'ssh', 'https', 'http')
            duration: Connection duration in seconds
            dst_ip: Destination IP (optional, for per-server baselines)
            dst_port: Destination port (optional)
        """
        try:
            with self.db.get_connection() as conn:
                with conn.cursor() as cur:
                    # Check if baseline exists
                    cur.execute("""
                        SELECT id, sample_count, mean_duration, std_duration,
                               min_duration, max_duration, p50_duration, p95_duration, p99_duration
                        FROM service_duration_baselines
                        WHERE service = %s
                        AND (dst_ip = %s OR (dst_ip IS NULL AND %s IS NULL))
                        AND (dst_port = %s OR (dst_port IS NULL AND %s IS NULL))
                    """, (service, dst_ip, dst_ip, dst_port, dst_port))

                    row = cur.fetchone()

                    if row is None:
                        # Create new baseline
                        cur.execute("""
                            INSERT INTO service_duration_baselines
                            (service, dst_ip, dst_port, sample_count, mean_duration, std_duration,
                             min_duration, max_duration, p50_duration, p95_duration, p99_duration)
                            VALUES (%s, %s, %s, 1, %s, 0, %s, %s, %s, %s, %s)
                        """, (service, dst_ip, dst_port, duration, duration, duration, duration, duration, duration))
                    else:
                        # Update existing baseline using incremental statistics
                        baseline_id, count, mean, std, min_val, max_val, p50, p95, p99 = row

                        # Incremental mean and variance (Welford's algorithm)
                        new_count = count + 1
                        delta = duration - mean
                        new_mean = mean + delta / new_count
                        delta2 = duration - new_mean
                        new_variance = ((count * (std ** 2)) + delta * delta2) / new_count
                        new_std = float(np.sqrt(new_variance)) if new_variance > 0 else 0.0

                        # Update min/max
                        new_min = min(min_val, duration)
                        new_max = max(max_val, duration)

                        # For percentiles, we need to recalculate (simplified estimation)
                        # In production, use a sketch algorithm like t-digest
                        new_p50 = (p50 * 0.95 + duration * 0.05)  # Exponential moving average
                        new_p95 = max(p95, duration) if duration > p95 else (p95 * 0.95 + duration * 0.05)
                        new_p99 = max(p99, duration) if duration > p99 else (p99 * 0.95 + duration * 0.05)

                        cur.execute("""
                            UPDATE service_duration_baselines
                            SET sample_count = %s, mean_duration = %s, std_duration = %s,
                                min_duration = %s, max_duration = %s,
                                p50_duration = %s, p95_duration = %s, p99_duration = %s,
                                last_updated = NOW(), last_sample_time = NOW()
                            WHERE id = %s
                        """, (new_count, new_mean, new_std, new_min, new_max, new_p50, new_p95, new_p99, baseline_id))

                    conn.commit()
        except Exception as e:
            logger.error(f"Error learning service duration baseline: {e}")

    def is_duration_anomalous(self, service: str, duration: float, dst_ip: str = None, dst_port: int = None) -> Tuple[bool, float, str]:
        """
        Check if connection duration is anomalous based on learned baseline.

        Args:
            service: Service name
            duration: Connection duration to check
            dst_ip: Destination IP (optional)
            dst_port: Destination port (optional)

        Returns:
            (is_anomalous, confidence, reason)
        """
        try:
            with self.db.get_connection() as conn:
                with conn.cursor() as cur:
                    # Get baseline
                    cur.execute("""
                        SELECT sample_count, mean_duration, std_duration, p99_duration
                        FROM service_duration_baselines
                        WHERE service = %s
                        AND (dst_ip = %s OR (dst_ip IS NULL AND %s IS NULL))
                        AND (dst_port = %s OR (dst_port IS NULL AND %s IS NULL))
                    """, (service, dst_ip, dst_ip, dst_port, dst_port))

                    row = cur.fetchone()

                    if row is None:
                        # No baseline yet - cannot determine if anomalous
                        return False, 0.0, "No baseline available"

                    count, mean, std, p99 = row

                    # Check if baseline is mature enough
                    if count < self.min_samples_for_mature_baseline:
                        # Immature baseline - use conservative approach
                        return False, 0.0, f"Baseline immature ({count}/{self.min_samples_for_mature_baseline} samples)"

                    # Calculate deviation in standard deviations (sigma)
                    if std > 0:
                        sigma = abs(duration - mean) / std
                    else:
                        # No variance - check if exactly equal
                        sigma = 0 if duration == mean else 999

                    # Check if anomalous
                    is_anomalous = sigma > self.anomaly_threshold_sigma

                    # Calculate confidence based on deviation
                    confidence = min(sigma / self.anomaly_threshold_sigma, 1.0) if is_anomalous else 0.0

                    # Generate reason
                    if is_anomalous:
                        reason = f"Duration {duration:.0f}s is {sigma:.1f}σ from baseline mean {mean:.0f}s (threshold: {self.anomaly_threshold_sigma}σ)"
                    else:
                        reason = f"Duration {duration:.0f}s within normal range (mean: {mean:.0f}s ± {std:.0f}s)"

                    return is_anomalous, confidence, reason
        except Exception as e:
            logger.error(f"Error checking duration anomaly: {e}")
            return False, 0.0, f"Error: {e}"

    # =============================================
    # 2. USER TRANSFER BASELINES
    # =============================================

    def learn_user_transfer(self, src_ip: str, upload_bytes: int, download_bytes: int,
                           dst_ip: str = None, protocol: str = None):
        """
        Learn normal upload/download patterns for a user/host.

        Args:
            src_ip: Source IP (user)
            upload_bytes: Bytes uploaded (orig_bytes)
            download_bytes: Bytes downloaded (resp_bytes)
            dst_ip: Destination IP (optional)
            protocol: Protocol (optional)
        """
        try:
            with self.db.get_connection() as conn:
                with conn.cursor() as cur:
                    # Check if baseline exists
                    cur.execute("""
                        SELECT id, upload_sample_count, mean_upload, std_upload, p95_upload, p99_upload, max_upload,
                               download_sample_count, mean_download, std_download, p95_download, p99_download, max_download
                        FROM user_transfer_baselines
                        WHERE src_ip = %s
                        AND (dst_ip = %s OR (dst_ip IS NULL AND %s IS NULL))
                        AND (protocol = %s OR (protocol IS NULL AND %s IS NULL))
                    """, (src_ip, dst_ip, dst_ip, protocol, protocol))

                    row = cur.fetchone()

                    if row is None:
                        # Create new baseline
                        cur.execute("""
                            INSERT INTO user_transfer_baselines
                            (src_ip, dst_ip, protocol,
                             upload_sample_count, mean_upload, std_upload, p95_upload, p99_upload, max_upload,
                             download_sample_count, mean_download, std_download, p95_download, p99_download, max_download)
                            VALUES (%s, %s, %s, 1, %s, 0, %s, %s, %s, 1, %s, 0, %s, %s, %s)
                        """, (src_ip, dst_ip, protocol,
                             upload_bytes, upload_bytes, upload_bytes, upload_bytes,
                             download_bytes, download_bytes, download_bytes, download_bytes))
                    else:
                        # Update existing baseline (upload)
                        baseline_id = row[0]
                        up_count, up_mean, up_std, up_p95, up_p99, up_max = row[1:7]

                        new_up_count = up_count + 1
                        delta = upload_bytes - up_mean
                        new_up_mean = up_mean + delta / new_up_count
                        delta2 = upload_bytes - new_up_mean
                        new_up_variance = ((up_count * (up_std ** 2)) + delta * delta2) / new_up_count
                        new_up_std = float(np.sqrt(new_up_variance)) if new_up_variance > 0 else 0.0
                        new_up_max = max(up_max, upload_bytes)
                        new_up_p95 = float(max(up_p95, upload_bytes) if upload_bytes > up_p95 else (up_p95 * 0.95 + upload_bytes * 0.05))
                        new_up_p99 = float(max(up_p99, upload_bytes) if upload_bytes > up_p99 else (up_p99 * 0.95 + upload_bytes * 0.05))

                        # Update existing baseline (download)
                        down_count, down_mean, down_std, down_p95, down_p99, down_max = row[7:13]

                        new_down_count = down_count + 1
                        delta = download_bytes - down_mean
                        new_down_mean = down_mean + delta / new_down_count
                        delta2 = download_bytes - new_down_mean
                        new_down_variance = ((down_count * (down_std ** 2)) + delta * delta2) / new_down_count
                        new_down_std = float(np.sqrt(new_down_variance)) if new_down_variance > 0 else 0.0
                        new_down_max = max(down_max, download_bytes)
                        new_down_p95 = float(max(down_p95, download_bytes) if download_bytes > down_p95 else (down_p95 * 0.95 + download_bytes * 0.05))
                        new_down_p99 = float(max(down_p99, download_bytes) if download_bytes > down_p99 else (down_p99 * 0.95 + download_bytes * 0.05))

                        cur.execute("""
                            UPDATE user_transfer_baselines
                            SET upload_sample_count = %s, mean_upload = %s, std_upload = %s,
                                p95_upload = %s, p99_upload = %s, max_upload = %s,
                                download_sample_count = %s, mean_download = %s, std_download = %s,
                                p95_download = %s, p99_download = %s, max_download = %s,
                                last_updated = NOW(), last_sample_time = NOW()
                            WHERE id = %s
                        """, (new_up_count, new_up_mean, new_up_std, new_up_p95, new_up_p99, new_up_max,
                              new_down_count, new_down_mean, new_down_std, new_down_p95, new_down_p99, new_down_max,
                              baseline_id))

                    conn.commit()
        except Exception as e:
            logger.error(f"Error learning user transfer baseline: {e}")

    def is_upload_anomalous(self, src_ip: str, upload_bytes: int, dst_ip: str = None, protocol: str = None) -> Tuple[bool, float, str]:
        """
        Check if upload volume is anomalous (potential data exfiltration).

        Returns:
            (is_anomalous, confidence, reason)
        """
        try:
            with self.db.get_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute("""
                        SELECT upload_sample_count, mean_upload, std_upload, p95_upload, p99_upload
                        FROM user_transfer_baselines
                        WHERE src_ip = %s
                        AND (dst_ip = %s OR (dst_ip IS NULL AND %s IS NULL))
                        AND (protocol = %s OR (protocol IS NULL AND %s IS NULL))
                    """, (src_ip, dst_ip, dst_ip, protocol, protocol))

                    row = cur.fetchone()

                    if row is None or row[0] < self.min_samples_for_mature_baseline:
                        return False, 0.0, "No mature baseline"

                    count, mean, std, p95, p99 = row

                    # Check if upload exceeds p95 (top 5% of transfers)
                    if upload_bytes > p99:
                        confidence = min((upload_bytes - p99) / (p99 + 1), 1.0)
                        return True, confidence, f"Upload {upload_bytes:,} bytes exceeds p99 baseline {p99:,} bytes"
                    elif upload_bytes > p95:
                        confidence = min((upload_bytes - p95) / (p99 - p95 + 1), 0.7)
                        return True, confidence, f"Upload {upload_bytes:,} bytes exceeds p95 baseline {p95:,} bytes"
                    else:
                        return False, 0.0, f"Upload {upload_bytes:,} bytes within normal range (p95: {p95:,})"
        except Exception as e:
            logger.error(f"Error checking upload anomaly: {e}")
            return False, 0.0, f"Error: {e}"

    # =============================================
    # 3. NETWORK PORT BASELINES
    # =============================================

    def learn_network_port(self, dst_port: int, service: str = None):
        """
        Learn which ports are commonly used in this network.

        Args:
            dst_port: Destination port number
            service: Service name (optional)
        """
        try:
            with self.db.get_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute("""
                        INSERT INTO network_port_baselines (dst_port, connection_count, unique_sources, unique_destinations, most_common_service)
                        VALUES (%s, 1, 1, 1, %s)
                        ON CONFLICT (dst_port) DO UPDATE
                        SET connection_count = network_port_baselines.connection_count + 1,
                            most_common_service = COALESCE(%s, network_port_baselines.most_common_service),
                            last_updated = NOW(),
                            last_seen = NOW()
                    """, (dst_port, service, service))
                    conn.commit()
        except Exception as e:
            logger.error(f"Error learning network port: {e}")

    def is_port_known(self, dst_port: int, min_connections: int = 10) -> Tuple[bool, str]:
        """
        Check if port is commonly used in this network.

        Args:
            dst_port: Port to check
            min_connections: Minimum connections to consider port "known"

        Returns:
            (is_known, service_name)
        """
        try:
            with self.db.get_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute("""
                        SELECT connection_count, most_common_service
                        FROM network_port_baselines
                        WHERE dst_port = %s
                    """, (dst_port,))

                    row = cur.fetchone()

                    if row is None:
                        return False, "Unknown"

                    count, service = row

                    if count >= min_connections:
                        return True, service or "Unknown"
                    else:
                        return False, "Rare"
        except Exception as e:
            logger.error(f"Error checking port: {e}")
            return False, "Error"

    # =============================================
    # 4. BASELINE QUALITY METRICS
    # =============================================

    def get_baseline_quality(self, baseline_type: str) -> Dict[str, Any]:
        """
        Get quality metrics for a baseline type.

        Args:
            baseline_type: Type of baseline ('service_duration', 'user_transfer', etc.)

        Returns:
            Dictionary with quality metrics
        """
        try:
            with self.db.get_connection() as conn:
                with conn.cursor() as cur:
                    # Get counts based on baseline type
                    table_map = {
                        'service_duration': 'service_duration_baselines',
                        'user_transfer': 'user_transfer_baselines',
                        'reconnection': 'reconnection_baselines',
                        'network_port': 'network_port_baselines',
                        'dns_pattern': 'dns_pattern_baselines'
                    }

                    if baseline_type not in table_map:
                        return {"error": "Invalid baseline type"}

                    table_name = table_map[baseline_type]

                    # Get total baselines
                    cur.execute(f"SELECT COUNT(*) FROM {table_name}")
                    total = cur.fetchone()[0]

                    # Get mature baselines (sample_count >= 100)
                    # Different tables use different column names
                    if baseline_type == 'network_port':
                        cur.execute(f"SELECT COUNT(*) FROM {table_name} WHERE connection_count >= %s",
                                   (self.min_samples_for_mature_baseline,))
                    elif baseline_type == 'user_transfer':
                        cur.execute(f"SELECT COUNT(*) FROM {table_name} WHERE upload_sample_count >= %s",
                                   (self.min_samples_for_mature_baseline,))
                    elif baseline_type == 'dns_pattern':
                        cur.execute(f"SELECT COUNT(*) FROM {table_name} WHERE total_queries >= %s",
                                   (self.min_samples_for_mature_baseline,))
                    else:
                        # service_duration and reconnection use sample_count
                        cur.execute(f"SELECT COUNT(*) FROM {table_name} WHERE sample_count >= %s",
                                   (self.min_samples_for_mature_baseline,))
                    mature = cur.fetchone()[0]

                    # Calculate readiness
                    is_ready = mature >= 10  # Need at least 10 mature baselines
                    confidence = min(mature / 50.0, 1.0)  # Full confidence at 50+ mature baselines

                    # Update status table
                    cur.execute("""
                        UPDATE baseline_learning_status
                        SET total_baselines = %s,
                            mature_baselines = %s,
                            is_ready = %s,
                            confidence_level = %s,
                            last_update = NOW()
                        WHERE baseline_type = %s
                    """, (total, mature, is_ready, confidence, baseline_type))
                    conn.commit()

                    return {
                        'baseline_type': baseline_type,
                        'total_baselines': total,
                        'mature_baselines': mature,
                        'is_ready': is_ready,
                        'confidence': confidence,
                        'maturity_threshold': self.min_samples_for_mature_baseline
                    }
        except Exception as e:
            logger.error(f"Error getting baseline quality: {e}")
            return {"error": str(e)}

    def get_all_baseline_status(self) -> Dict[str, Any]:
        """Get status of all baseline types."""
        return {
            'service_duration': self.get_baseline_quality('service_duration'),
            'user_transfer': self.get_baseline_quality('user_transfer'),
            'reconnection': self.get_baseline_quality('reconnection'),
            'network_port': self.get_baseline_quality('network_port'),
            'dns_pattern': self.get_baseline_quality('dns_pattern')
        }


# Global instance
_baseline_tracker = None

def get_baseline_tracker() -> BehaviorBaselines:
    """Get singleton baseline tracker instance."""
    global _baseline_tracker
    if _baseline_tracker is None:
        _baseline_tracker = BehaviorBaselines()
    return _baseline_tracker


if __name__ == "__main__":
    # Test behavior baselines
    logging.basicConfig(level=logging.INFO)

    tracker = get_baseline_tracker()

    # Test service duration learning
    print("\n📊 Testing service duration baseline...")
    tracker.learn_service_duration('ssh', 300)
    tracker.learn_service_duration('ssh', 350)
    tracker.learn_service_duration('ssh', 280)

    # Check if anomalous
    is_anom, conf, reason = tracker.is_duration_anomalous('ssh', 10000)
    print(f"  10000s duration: anomalous={is_anom}, confidence={conf:.2f}, reason={reason}")

    # Test user transfer learning
    print("\n📊 Testing user transfer baseline...")
    tracker.learn_user_transfer('192.168.1.100', 1000000, 500000)
    tracker.learn_user_transfer('192.168.1.100', 1200000, 600000)

    # Test port learning
    print("\n📊 Testing network port baseline...")
    tracker.learn_network_port(8080, 'http')
    tracker.learn_network_port(8080, 'http')
    is_known, service = tracker.is_port_known(8080)
    print(f"  Port 8080: known={is_known}, service={service}")

    # Get baseline status
    print("\n📊 Baseline quality status:")
    status = tracker.get_all_baseline_status()
    for baseline_type, metrics in status.items():
        if 'error' not in metrics:
            print(f"  {baseline_type}: {metrics['mature_baselines']}/{metrics['total_baselines']} mature, "
                  f"ready={metrics['is_ready']}, confidence={metrics['confidence']:.2f}")
