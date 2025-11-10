#!/usr/bin/env python3
"""
FastAPI Backend Server for NDR System
Provides REST APIs for the frontend dashboard
"""

import os
import logging
from datetime import datetime, timedelta
from typing import List, Dict, Any, Optional
from fastapi import FastAPI, HTTPException, Depends, status, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel
import uvicorn

from database import get_db
from auth_endpoints import auth_router
from notifications import get_notification_manager

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Initialize FastAPI app
app = FastAPI(
    title="NDR System API",
    description="Network Detection and Response System - Backend API",
    version="1.0.0"
)

# Include authentication router
app.include_router(auth_router)

# Initialize notification manager
notification_manager = get_notification_manager()

# Configure CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Configure this properly in production
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Security
security = HTTPBearer()

# Database instance
db = get_db()


# ============================================================================
# PYDANTIC MODELS
# ============================================================================

class DashboardStats(BaseModel):
    ports_used: List[Dict[str, Any]]
    protocols_active: List[str]
    active_hosts_24h: int
    total_outbound_24h: int
    anomalies_24h: int
    anomalies_48h: int
    anomalies_7d: int
    critical_anomalies_24h: int


class AnomalyResponse(BaseModel):
    id: str
    timestamp: datetime
    source_ip: Optional[str]
    dest_ip: Optional[str]
    source_port: Optional[int]
    dest_port: Optional[int]
    protocol: str
    anomaly_type: str
    detection_method: str
    severity: str
    if_score: Optional[float]
    slips_score: Optional[float]
    explanation: Optional[str]
    is_whitelisted: bool
    is_false_positive: bool


class AnalyzerInfo(BaseModel):
    protocol: str
    model_types: List[str]
    status: str
    features_count: int
    training_samples: Optional[int]


class ThresholdUpdate(BaseModel):
    config_key: str
    config_value: Any
    description: Optional[str]


class WhitelistEntry(BaseModel):
    entry_type: str  # 'ip', 'domain', 'cidr'
    value: str
    reason: Optional[str]


class FalsePositiveMarkRequest(BaseModel):
    anomaly_id: str
    reason: str
    marked_by: Optional[str]


# ============================================================================
# AUTHENTICATION (Basic implementation - extend with OAuth/SAML)
# ============================================================================

async def verify_token(credentials: HTTPAuthorizationCredentials = Depends(security)):
    """
    Verify JWT token (placeholder - implement proper JWT validation)
    TODO: Implement proper OAuth2/SAML authentication
    """
    # For now, accept any token
    # In production, validate JWT token and check permissions
    return {"user_id": "test_user", "role": "admin"}


# ============================================================================
# DASHBOARD ENDPOINTS
# ============================================================================

@app.get("/api/v1/dashboard/overview", response_model=DashboardStats)
async def get_dashboard_overview():
    """Get overview statistics for dashboard"""
    try:
        # Get anomaly counts
        anomalies_24h = db.execute_query("""
            SELECT COUNT(*) as count FROM anomalies
            WHERE detected_at > NOW() - INTERVAL '24 hours'
        """, fetch_one=True)

        anomalies_48h = db.execute_query("""
            SELECT COUNT(*) as count FROM anomalies
            WHERE detected_at > NOW() - INTERVAL '48 hours'
        """, fetch_one=True)

        anomalies_7d = db.execute_query("""
            SELECT COUNT(*) as count FROM anomalies
            WHERE detected_at > NOW() - INTERVAL '7 days'
        """, fetch_one=True)

        critical_24h = db.execute_query("""
            SELECT COUNT(*) as count FROM anomalies
            WHERE severity = 'critical' AND detected_at > NOW() - INTERVAL '24 hours'
        """, fetch_one=True)

        # Active hosts in last 24h
        active_hosts = db.execute_query("""
            SELECT COUNT(DISTINCT source_ip) as count FROM anomalies
            WHERE detected_at > NOW() - INTERVAL '24 hours'
        """, fetch_one=True)

        # Total outbound connections (approximation from anomalies)
        outbound_conns = db.execute_query("""
            SELECT COUNT(*) as count FROM anomalies
            WHERE protocol = 'conn' AND detected_at > NOW() - INTERVAL '24 hours'
        """, fetch_one=True)

        # Ports used in network
        ports_used = db.execute_query("""
            SELECT dest_port, COUNT(*) as count
            FROM anomalies
            WHERE dest_port IS NOT NULL AND detected_at > NOW() - INTERVAL '24 hours'
            GROUP BY dest_port
            ORDER BY count DESC
            LIMIT 20
        """, fetch_all=True) or []

        # Active protocols
        protocols = db.execute_query("""
            SELECT DISTINCT protocol FROM anomalies
            WHERE detected_at > NOW() - INTERVAL '24 hours'
        """, fetch_all=True) or []

        return DashboardStats(
            ports_used=ports_used,
            protocols_active=[p['protocol'] for p in protocols],
            active_hosts_24h=active_hosts['count'] if active_hosts else 0,
            total_outbound_24h=outbound_conns['count'] if outbound_conns else 0,
            anomalies_24h=anomalies_24h['count'] if anomalies_24h else 0,
            anomalies_48h=anomalies_48h['count'] if anomalies_48h else 0,
            anomalies_7d=anomalies_7d['count'] if anomalies_7d else 0,
            critical_anomalies_24h=critical_24h['count'] if critical_24h else 0
        )

    except Exception as e:
        logger.error(f"Error getting dashboard overview: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/v1/dashboard/ports")
async def get_ports_usage():
    """Get ports used in the network"""
    try:
        ports = db.execute_query("""
            SELECT dest_port, COUNT(*) as hits, protocol
            FROM anomalies
            WHERE dest_port IS NOT NULL
              AND detected_at > NOW() - INTERVAL '24 hours'
            GROUP BY dest_port, protocol
            ORDER BY hits DESC
            LIMIT 50
        """, fetch_all=True)

        return {"ports": ports or []}
    except Exception as e:
        logger.error(f"Error getting ports usage: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/v1/dashboard/protocols")
async def get_protocols():
    """Get protocols in use"""
    try:
        protocols = db.execute_query("""
            SELECT protocol, COUNT(*) as count
            FROM anomalies
            WHERE detected_at > NOW() - INTERVAL '24 hours'
            GROUP BY protocol
            ORDER BY count DESC
        """, fetch_all=True)

        return {"protocols": protocols or []}
    except Exception as e:
        logger.error(f"Error getting protocols: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# ANOMALIES ENDPOINTS
# ============================================================================

@app.get("/api/v1/anomalies")
async def get_anomalies(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=1000),
    severity: Optional[str] = Query(None),
    protocol: Optional[str] = Query(None),
    time_range: str = Query("24h", regex="^(24h|48h|7d|30d)$")
):
    """Get paginated list of anomalies with filters"""
    try:
        # Calculate time range
        time_map = {"24h": 1, "48h": 2, "7d": 7, "30d": 30}
        days = time_map.get(time_range, 1)

        # Build query
        where_clauses = [f"detected_at > NOW() - INTERVAL '{days} days'"]
        params = []

        if severity:
            where_clauses.append("severity = %s")
            params.append(severity)

        if protocol:
            where_clauses.append("protocol = %s")
            params.append(protocol)

        where_sql = " AND ".join(where_clauses)
        offset = (page - 1) * page_size

        # Get total count
        count_query = f"SELECT COUNT(*) as total FROM anomalies WHERE {where_sql}"
        total_result = db.execute_query(count_query, tuple(params), fetch_one=True)
        total = total_result['total'] if total_result else 0

        # Get anomalies
        query = f"""
            SELECT id, detected_at as timestamp, source_ip, dest_ip, source_port, dest_port,
                   protocol, anomaly_type, detection_method, severity, if_score, slips_score,
                   explanation, is_whitelisted, is_false_positive
            FROM anomalies
            WHERE {where_sql}
            ORDER BY detected_at DESC
            LIMIT %s OFFSET %s
        """
        params.extend([page_size, offset])

        anomalies = db.execute_query(query, tuple(params), fetch_all=True)

        return {
            "anomalies": anomalies or [],
            "total": total,
            "page": page,
            "page_size": page_size,
            "total_pages": (total + page_size - 1) // page_size
        }

    except Exception as e:
        logger.error(f"Error getting anomalies: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/v1/anomalies/{anomaly_id}")
async def get_anomaly_detail(anomaly_id: str):
    """Get detailed information about a specific anomaly"""
    try:
        anomaly = db.execute_query("""
            SELECT * FROM anomalies WHERE id = %s::uuid
        """, (anomaly_id,), fetch_one=True)

        if not anomaly:
            raise HTTPException(status_code=404, detail="Anomaly not found")

        return anomaly

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting anomaly detail: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/v1/anomalies/{anomaly_id}/mark-false-positive")
async def mark_false_positive(
    anomaly_id: str,
    request: FalsePositiveMarkRequest,
    user: dict = Depends(verify_token)
):
    """Mark an anomaly as false positive"""
    try:
        success = db.mark_false_positive(
            anomaly_id=anomaly_id,
            reason=request.reason,
            marked_by=request.marked_by or user.get('user_id')
        )

        if not success:
            raise HTTPException(status_code=500, detail="Failed to mark as false positive")

        return {"message": "Anomaly marked as false positive", "anomaly_id": anomaly_id}

    except Exception as e:
        logger.error(f"Error marking false positive: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# ANALYZERS ENDPOINTS
# ============================================================================

@app.get("/api/v1/analyzers")
async def get_analyzers():
    """Get list of active analyzers (protocols with trained models)"""
    try:
        models = db.get_active_models()

        # Group by protocol
        analyzers_map = {}
        for model in models:
            protocol = model['protocol']
            if protocol not in analyzers_map:
                analyzers_map[protocol] = {
                    'protocol': protocol,
                    'model_types': [],
                    'status': 'active'
                }
            analyzers_map[protocol]['model_types'].append(model['model_type'])

        # Get additional metadata
        for protocol in analyzers_map:
            model_info = db.load_latest_model(protocol, 'isolation_forest')
            if model_info:
                metadata = model_info.get('metadata', {})
                analyzers_map[protocol]['features_count'] = len(metadata.get('feature_names', []))
                analyzers_map[protocol]['training_samples'] = metadata.get('training_samples')

        return {"analyzers": list(analyzers_map.values())}

    except Exception as e:
        logger.error(f"Error getting analyzers: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# SETTINGS ENDPOINTS
# ============================================================================

@app.get("/api/v1/settings/thresholds")
async def get_thresholds():
    """Get all threshold configurations"""
    try:
        configs = db.load_all_configs()
        return {"thresholds": configs}
    except Exception as e:
        logger.error(f"Error getting thresholds: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.put("/api/v1/settings/thresholds")
async def update_threshold(
    request: ThresholdUpdate,
    user: dict = Depends(verify_token)
):
    """Update threshold configuration"""
    try:
        # Check if user has admin role
        if user.get('role') != 'admin':
            raise HTTPException(status_code=403, detail="Admin access required")

        success = db.save_config(
            config_key=request.config_key,
            config_value=request.config_value,
            config_type='threshold',
            description=request.description,
            updated_by=user.get('user_id')
        )

        if not success:
            raise HTTPException(status_code=500, detail="Failed to update threshold")

        return {"message": "Threshold updated successfully", "config_key": request.config_key}

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error updating threshold: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/v1/settings/whitelist")
async def get_whitelist():
    """Get whitelist entries"""
    try:
        # Load whitelist from config
        config = db.load_config('whitelist')
        return {"whitelist": config or {"ips": [], "domains": [], "cidrs": []}}
    except Exception as e:
        logger.error(f"Error getting whitelist: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/v1/settings/whitelist")
async def add_to_whitelist(
    request: WhitelistEntry,
    user: dict = Depends(verify_token)
):
    """Add entry to whitelist"""
    try:
        # Check if user has admin role
        if user.get('role') != 'admin':
            raise HTTPException(status_code=403, detail="Admin access required")

        # Load current whitelist
        whitelist = db.load_config('whitelist') or {"ips": [], "domains": [], "cidrs": []}

        # Add entry
        if request.entry_type == 'ip':
            if request.value not in whitelist.get('ips', []):
                whitelist.setdefault('ips', []).append(request.value)
        elif request.entry_type == 'domain':
            if request.value not in whitelist.get('domains', []):
                whitelist.setdefault('domains', []).append(request.value)
        elif request.entry_type == 'cidr':
            if request.value not in whitelist.get('cidrs', []):
                whitelist.setdefault('cidrs', []).append(request.value)

        # Save back
        success = db.save_config('whitelist', whitelist, 'whitelist', 'Updated whitelist', user.get('user_id'))

        if not success:
            raise HTTPException(status_code=500, detail="Failed to update whitelist")

        return {"message": "Entry added to whitelist", "entry": request.value}

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error adding to whitelist: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# TRAINING ENDPOINTS
# ============================================================================

@app.post("/api/v1/training/trigger")
async def trigger_retraining(user: dict = Depends(verify_token)):
    """Trigger model retraining"""
    try:
        # Check if user has admin role
        if user.get('role') != 'admin':
            raise HTTPException(status_code=403, detail="Admin access required")

        # TODO: Implement async training trigger
        # This should create a background job to retrain models

        return {"message": "Retraining job queued", "status": "pending"}

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error triggering retraining: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/v1/training/status")
async def get_training_status():
    """Get current training status"""
    try:
        # Get latest training logs
        logs = db.execute_query("""
            SELECT protocol, log_level, message, timestamp
            FROM training_logs
            ORDER BY timestamp DESC
            LIMIT 50
        """, fetch_all=True)

        return {"logs": logs or [], "status": "completed"}

    except Exception as e:
        logger.error(f"Error getting training status: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# STATISTICS ENDPOINTS
# ============================================================================

@app.get("/api/v1/statistics/time-series")
async def get_time_series_stats(
    metric: str = Query("anomalies", regex="^(anomalies|connections|protocols)$"),
    interval: str = Query("1h", regex="^(1h|6h|24h)$"),
    duration: str = Query("7d", regex="^(24h|7d|30d)$")
):
    """Get time-series statistics for charts"""
    try:
        # Calculate time range
        duration_map = {"24h": 1, "7d": 7, "30d": 30}
        days = duration_map.get(duration, 7)

        # Calculate interval
        interval_map = {"1h": "1 hour", "6h": "6 hours", "24h": "1 day"}
        time_interval = interval_map.get(interval, "1 hour")

        if metric == "anomalies":
            query = f"""
                SELECT
                    date_trunc('hour', detected_at) as time_bucket,
                    COUNT(*) as count,
                    severity
                FROM anomalies
                WHERE detected_at > NOW() - INTERVAL '{days} days'
                GROUP BY time_bucket, severity
                ORDER BY time_bucket DESC
            """
        else:
            # Placeholder for other metrics
            query = f"""
                SELECT
                    date_trunc('hour', detected_at) as time_bucket,
                    COUNT(*) as count
                FROM anomalies
                WHERE detected_at > NOW() - INTERVAL '{days} days'
                GROUP BY time_bucket
                ORDER BY time_bucket DESC
            """

        results = db.execute_query(query, fetch_all=True)

        return {"data": results or []}

    except Exception as e:
        logger.error(f"Error getting time-series stats: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# HEALTH CHECK
# ============================================================================

@app.get("/api/v1/health")
async def health_check():
    """Health check endpoint"""
    try:
        db_status = db.test_connection()
        return {
            "status": "healthy" if db_status else "unhealthy",
            "database": "connected" if db_status else "disconnected",
            "timestamp": datetime.now().isoformat()
        }
    except Exception as e:
        return {
            "status": "unhealthy",
            "error": str(e),
            "timestamp": datetime.now().isoformat()
        }


# ============================================================================
# MAIN
# ============================================================================

if __name__ == "__main__":
    logger.info("🚀 Starting NDR API Server...")
    uvicorn.run(
        "api_server:app",
        host="0.0.0.0",
        port=8000,
        reload=True,
        log_level="info"
    )
