#!/usr/bin/env python3
"""
Statistics and Dashboard API Endpoints
Provides comprehensive statistics for the NDR dashboard

This module provides statistics endpoints for the frontend dashboard including:
- Anomalies detected (24h, 48h, 7d)
- Active hosts (source IPs seen in last 24h)
- Ports used in the network
- Protocols in use
- Total outbound connections
- Top talkers (most active IPs)
- Severity distribution
- Detection method breakdown
"""

import logging
from typing import Dict, List, Any, Optional
from datetime import datetime, timedelta
from pydantic import BaseModel, Field
from fastapi import APIRouter, Depends, HTTPException, Query

from api.dependencies.auth import get_current_active_user, require_permission, User
from database import get_db

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Database instance
db = get_db()

# Router for statistics endpoints
router = APIRouter(prefix="/api/v1/statistics", tags=["statistics"])


# ============================================================================
# PYDANTIC MODELS FOR RESPONSES
# ============================================================================

class DashboardOverview(BaseModel):
    """Dashboard overview statistics"""
    anomalies_24h: int = Field(..., description="Anomalies detected in last 24 hours")
    anomalies_48h: int = Field(..., description="Anomalies detected in last 48 hours")
    anomalies_7d: int = Field(..., description="Anomalies detected in last 7 days")
    active_hosts_24h: int = Field(..., description="Unique source IPs seen in last 24 hours")
    total_outbound_connections_24h: int = Field(..., description="Total connections in last 24 hours")
    protocols_in_use: int = Field(..., description="Number of unique protocols detected")
    ports_in_use: int = Field(..., description="Number of unique ports detected")
    critical_anomalies_24h: int = Field(..., description="Critical severity anomalies in last 24 hours")


class PortStatistic(BaseModel):
    """Statistics for a single port"""
    port: int
    protocol: Optional[str]
    count: int
    last_seen: datetime


class ProtocolStatistic(BaseModel):
    """Statistics for a single protocol"""
    protocol: str
    count: int
    anomaly_count: int
    last_seen: datetime


# ============================================================================
# DASHBOARD OVERVIEW ENDPOINT
# ============================================================================

@router.get("/overview", response_model=DashboardOverview, summary="Get dashboard overview")
async def get_dashboard_overview(
    current_user: User = Depends(require_permission("can_view_anomalies"))
):
    """
    Get comprehensive dashboard overview statistics

    Returns:
    - Anomaly counts for 24h, 48h, and 7d
    - Active hosts count
    - Total outbound connections
    - Protocols and ports in use
    - Critical anomalies count
    """
    try:
        stats = {}

        # ===== ANOMALY COUNTS =====
        # Anomalies in last 24 hours
        result = db.execute_query("""
            SELECT COUNT(*) as count FROM anomalies
            WHERE timestamp > NOW() - INTERVAL '24 hours'
        """, fetch_one=True)
        stats['anomalies_24h'] = result['count'] if result else 0

        # Anomalies in last 48 hours
        result = db.execute_query("""
            SELECT COUNT(*) as count FROM anomalies
            WHERE timestamp > NOW() - INTERVAL '48 hours'
        """, fetch_one=True)
        stats['anomalies_48h'] = result['count'] if result else 0

        # Anomalies in last 7 days
        result = db.execute_query("""
            SELECT COUNT(*) as count FROM anomalies
            WHERE timestamp > NOW() - INTERVAL '24 hours'
        """, fetch_one=True)
        stats['anomalies_7d'] = result['count'] if result else 0

        # ===== ACTIVE HOSTS (Unique source IPs) =====
        result = db.execute_query("""
            SELECT COUNT(DISTINCT source_ip) as count FROM anomalies
            WHERE timestamp > NOW() - INTERVAL '24 hours'
            AND source_ip IS NOT NULL
        """, fetch_one=True)
        stats['active_hosts_24h'] = result['count'] if result else 0

        # ===== TOTAL OUTBOUND CONNECTIONS =====
        # This counts all anomalies as proxy for connections
        # In production, this should query actual connection logs
        result = db.execute_query("""
            SELECT COUNT(*) as count FROM anomalies
            WHERE timestamp > NOW() - INTERVAL '24 hours'
        """, fetch_one=True)
        stats['total_outbound_connections_24h'] = result['count'] if result else 0

        # ===== PROTOCOLS IN USE =====
        result = db.execute_query("""
            SELECT COUNT(DISTINCT protocol) as count FROM anomalies
            WHERE timestamp > NOW() - INTERVAL '24 hours'
            AND protocol IS NOT NULL
        """, fetch_one=True)
        stats['protocols_in_use'] = result['count'] if result else 0

        # ===== PORTS IN USE =====
        result = db.execute_query("""
            SELECT COUNT(DISTINCT dest_port) as count FROM anomalies
            WHERE timestamp > NOW() - INTERVAL '24 hours'
            AND dest_port IS NOT NULL
        """, fetch_one=True)
        stats['ports_in_use'] = result['count'] if result else 0

        # ===== CRITICAL ANOMALIES =====
        result = db.execute_query("""
            SELECT COUNT(*) as count FROM anomalies
            WHERE severity = 'critical'
            AND timestamp > NOW() - INTERVAL '24 hours'
        """, fetch_one=True)
        stats['critical_anomalies_24h'] = result['count'] if result else 0

        logger.info(f"📊 Dashboard overview requested by {current_user.username}")

        return DashboardOverview(**stats)

    except Exception as e:
        logger.error(f"Error getting dashboard overview: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# PORTS STATISTICS ENDPOINT
# ============================================================================

@router.get("/ports", summary="Get ports statistics")
async def get_ports_statistics(
    hours: int = Query(default=24, description="Time window in hours"),
    limit: int = Query(default=50, description="Max number of ports to return"),
    current_user: User = Depends(require_permission("can_view_anomalies"))
):
    """
    Get statistics about ports used in the network

    Query Parameters:
    - hours: Time window to analyze (default: 24 hours)
    - limit: Maximum number of ports to return (default: 50)

    Returns list of ports with their usage counts and protocols
    """
    try:
        results = db.execute_query("""
            SELECT
                dest_port as port,
                protocol,
                COUNT(*) as count,
                MAX(timestamp) as last_seen
            FROM anomalies
            WHERE timestamp > NOW() - INTERVAL '%s hours'
            AND dest_port IS NOT NULL
            GROUP BY dest_port, protocol
            ORDER BY count DESC
            LIMIT %s
        """, (hours, limit), fetch_all=True)

        return {
            "success": True,
            "time_window_hours": hours,
            "count": len(results) if results else 0,
            "ports": results or []
        }
    except Exception as e:
        logger.error(f"Error getting ports statistics: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# PROTOCOLS STATISTICS ENDPOINT
# ============================================================================

@router.get("/protocols", summary="Get protocols statistics")
async def get_protocols_statistics(
    hours: int = Query(default=24, description="Time window in hours"),
    current_user: User = Depends(require_permission("can_view_anomalies"))
):
    """
    Get statistics about protocols in use

    Query Parameters:
    - hours: Time window to analyze (default: 24 hours)

    Returns list of protocols with usage counts and anomaly counts
    """
    try:
        results = db.execute_query("""
            SELECT
                protocol,
                COUNT(*) as count,
                COUNT(*) as anomaly_count,
                MAX(timestamp) as last_seen
            FROM anomalies
            WHERE timestamp > NOW() - INTERVAL '%s hours'
            AND protocol IS NOT NULL
            GROUP BY protocol
            ORDER BY count DESC
        """, (hours,), fetch_all=True)

        return {
            "success": True,
            "time_window_hours": hours,
            "count": len(results) if results else 0,
            "protocols": results or []
        }
    except Exception as e:
        logger.error(f"Error getting protocols statistics: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# ACTIVE HOSTS ENDPOINT
# ============================================================================

@router.get("/active-hosts", summary="Get active hosts")
async def get_active_hosts(
    hours: int = Query(default=24, description="Time window in hours"),
    limit: int = Query(default=100, description="Max number of hosts to return"),
    current_user: User = Depends(require_permission("can_view_anomalies"))
):
    """
    Get list of active hosts (source IPs) seen in the time window

    Query Parameters:
    - hours: Time window to analyze (default: 24 hours)
    - limit: Maximum number of hosts to return (default: 100)

    Returns list of source IPs with their activity counts
    """
    try:
        results = db.execute_query("""
            SELECT
                source_ip,
                COUNT(*) as activity_count,
                COUNT(DISTINCT dest_ip) as unique_destinations,
                MAX(timestamp) as last_seen,
                MAX(severity) as max_severity
            FROM anomalies
            WHERE timestamp > NOW() - INTERVAL '%s hours'
            AND source_ip IS NOT NULL
            GROUP BY source_ip
            ORDER BY activity_count DESC
            LIMIT %s
        """, (hours, limit), fetch_all=True)

        return {
            "success": True,
            "time_window_hours": hours,
            "count": len(results) if results else 0,
            "active_hosts": results or []
        }
    except Exception as e:
        logger.error(f"Error getting active hosts: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# TOP TALKERS ENDPOINT
# ============================================================================

@router.get("/top-talkers", summary="Get top talkers")
async def get_top_talkers(
    hours: int = Query(default=24, description="Time window in hours"),
    limit: int = Query(default=20, description="Max number of talkers to return"),
    current_user: User = Depends(require_permission("can_view_anomalies"))
):
    """
    Get top talkers (most active IP addresses)

    Query Parameters:
    - hours: Time window to analyze (default: 24 hours)
    - limit: Maximum number of talkers to return (default: 20)

    Returns list of most active IPs (both source and destination)
    """
    try:
        # Get top source IPs
        source_results = db.execute_query("""
            SELECT
                source_ip as ip_address,
                'source' as direction,
                COUNT(*) as count,
                MAX(timestamp) as last_seen
            FROM anomalies
            WHERE timestamp > NOW() - INTERVAL '%s hours'
            AND source_ip IS NOT NULL
            GROUP BY source_ip
            ORDER BY count DESC
            LIMIT %s
        """, (hours, limit), fetch_all=True)

        # Get top destination IPs
        dest_results = db.execute_query("""
            SELECT
                dest_ip as ip_address,
                'destination' as direction,
                COUNT(*) as count,
                MAX(timestamp) as last_seen
            FROM anomalies
            WHERE timestamp > NOW() - INTERVAL '%s hours'
            AND dest_ip IS NOT NULL
            GROUP BY dest_ip
            ORDER BY count DESC
            LIMIT %s
        """, (hours, limit), fetch_all=True)

        return {
            "success": True,
            "time_window_hours": hours,
            "top_sources": source_results or [],
            "top_destinations": dest_results or []
        }
    except Exception as e:
        logger.error(f"Error getting top talkers: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# SEVERITY DISTRIBUTION ENDPOINT
# ============================================================================

@router.get("/severity-distribution", summary="Get severity distribution")
async def get_severity_distribution(
    hours: int = Query(default=24, description="Time window in hours"),
    current_user: User = Depends(require_permission("can_view_anomalies"))
):
    """
    Get distribution of anomalies by severity level

    Query Parameters:
    - hours: Time window to analyze (default: 24 hours)

    Returns count of anomalies for each severity level
    """
    try:
        results = db.execute_query("""
            SELECT
                severity,
                COUNT(*) as count
            FROM anomalies
            WHERE timestamp > NOW() - INTERVAL '%s hours'
            GROUP BY severity
            ORDER BY
                CASE severity
                    WHEN 'critical' THEN 1
                    WHEN 'high' THEN 2
                    WHEN 'medium' THEN 3
                    WHEN 'low' THEN 4
                    ELSE 5
                END
        """, (hours,), fetch_all=True)

        return {
            "success": True,
            "time_window_hours": hours,
            "distribution": results or []
        }
    except Exception as e:
        logger.error(f"Error getting severity distribution: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# DETECTION METHOD BREAKDOWN ENDPOINT
# ============================================================================

@router.get("/detection-methods", summary="Get detection method breakdown")
async def get_detection_methods(
    hours: int = Query(default=24, description="Time window in hours"),
    current_user: User = Depends(require_permission("can_view_anomalies"))
):
    """
    Get breakdown of anomalies by detection method

    Query Parameters:
    - hours: Time window to analyze (default: 24 hours)

    Returns count of anomalies for each detection method (ML, rule-based, etc.)
    """
    try:
        results = db.execute_query("""
            SELECT
                detection_method,
                COUNT(*) as count,
                COUNT(CASE WHEN severity = 'critical' THEN 1 END) as critical_count,
                COUNT(CASE WHEN severity = 'high' THEN 1 END) as high_count,
                COUNT(CASE WHEN severity = 'medium' THEN 1 END) as medium_count,
                COUNT(CASE WHEN severity = 'low' THEN 1 END) as low_count
            FROM anomalies
            WHERE timestamp > NOW() - INTERVAL '%s hours'
            GROUP BY detection_method
            ORDER BY count DESC
        """, (hours,), fetch_all=True)

        return {
            "success": True,
            "time_window_hours": hours,
            "methods": results or []
        }
    except Exception as e:
        logger.error(f"Error getting detection methods: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# TIMELINE ENDPOINT (Anomalies over time)
# ============================================================================

@router.get("/timeline", summary="Get anomalies timeline")
async def get_anomalies_timeline(
    hours: int = Query(default=24, description="Time window in hours"),
    interval_minutes: int = Query(default=60, description="Grouping interval in minutes"),
    current_user: User = Depends(require_permission("can_view_anomalies"))
):
    """
    Get anomalies timeline (time-series data)

    Query Parameters:
    - hours: Time window to analyze (default: 24 hours)
    - interval_minutes: Grouping interval (default: 60 minutes)

    Returns time-series data of anomaly counts
    """
    try:
        results = db.execute_query("""
            SELECT
                DATE_TRUNC('hour', timestamp) as time_bucket,
                COUNT(*) as count,
                COUNT(CASE WHEN severity = 'critical' THEN 1 END) as critical,
                COUNT(CASE WHEN severity = 'high' THEN 1 END) as high,
                COUNT(CASE WHEN severity = 'medium' THEN 1 END) as medium,
                COUNT(CASE WHEN severity = 'low' THEN 1 END) as low
            FROM anomalies
            WHERE timestamp > NOW() - INTERVAL '%s hours'
            GROUP BY time_bucket
            ORDER BY time_bucket DESC
        """, (hours,), fetch_all=True)

        return {
            "success": True,
            "time_window_hours": hours,
            "interval_minutes": interval_minutes,
            "data_points": len(results) if results else 0,
            "timeline": results or []
        }
    except Exception as e:
        logger.error(f"Error getting anomalies timeline: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# CONNECTION STATISTICS ENDPOINT
# ============================================================================

@router.get("/connections", summary="Get connection statistics")
async def get_connection_statistics(
    hours: int = Query(default=24, description="Time window in hours"),
    current_user: User = Depends(require_permission("can_view_anomalies"))
):
    """
    Get comprehensive connection statistics

    Query Parameters:
    - hours: Time window to analyze (default: 24 hours)

    Returns total connections, inbound/outbound counts, etc.
    """
    try:
        # Total connections (using anomalies as proxy)
        total = db.execute_query("""
            SELECT COUNT(*) as count FROM anomalies
            WHERE timestamp > NOW() - INTERVAL '%s hours'
        """, (hours,), fetch_one=True)

        # Unique source-destination pairs
        unique_pairs = db.execute_query("""
            SELECT COUNT(DISTINCT (source_ip, dest_ip)) as count
            FROM anomalies
            WHERE timestamp > NOW() - INTERVAL '%s hours'
            AND source_ip IS NOT NULL AND dest_ip IS NOT NULL
        """, (hours,), fetch_one=True)

        # By protocol
        by_protocol = db.execute_query("""
            SELECT protocol, COUNT(*) as count
            FROM anomalies
            WHERE timestamp > NOW() - INTERVAL '%s hours'
            AND protocol IS NOT NULL
            GROUP BY protocol
            ORDER BY count DESC
        """, (hours,), fetch_all=True)

        return {
            "success": True,
            "time_window_hours": hours,
            "total_connections": total['count'] if total else 0,
            "unique_pairs": unique_pairs['count'] if unique_pairs else 0,
            "by_protocol": by_protocol or []
        }
    except Exception as e:
        logger.error(f"Error getting connection statistics: {e}")
        raise HTTPException(status_code=500, detail=str(e))
