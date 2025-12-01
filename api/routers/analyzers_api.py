#!/usr/bin/env python3
"""
Analyzers and Protocol Status API Endpoints
Provides information about active analyzers, protocols being monitored, and model status

This module provides endpoints for:
- List of protocols being analyzed
- Status of trained models for each protocol
- Analyzer health and performance metrics
- Last detection run information
- Model training history and statistics
"""

import os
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

# Router for analyzers endpoints
router = APIRouter(prefix="/api/v1/analyzers", tags=["analyzers"])


# ============================================================================
# PYDANTIC MODELS FOR RESPONSES
# ============================================================================

class ProtocolAnalyzerStatus(BaseModel):
    """Status of analyzer for a specific protocol"""
    protocol: str = Field(..., description="Protocol name (e.g., conn, dns, http)")
    has_isolation_forest: bool = Field(..., description="Has Isolation Forest model trained")
    has_slips_svm: bool = Field(..., description="Has SLIPS One-Class SVM model trained")
    has_scaler: bool = Field(..., description="Has feature scaler trained")
    has_rules: bool = Field(..., description="Has detection rules configured")
    is_active: bool = Field(..., description="Is currently being analyzed")
    last_trained: Optional[datetime] = Field(None, description="Last training timestamp")
    last_detection: Optional[datetime] = Field(None, description="Last detection run timestamp")
    training_samples: Optional[int] = Field(None, description="Number of samples used for training")
    anomaly_count_24h: int = Field(default=0, description="Anomalies detected in last 24h")


class ModelInfo(BaseModel):
    """Information about a trained model"""
    model_config = {"protected_namespaces": ()}

    model_id: str
    protocol: str
    model_type: str
    status: str
    version: int
    training_samples: Optional[int]
    features_count: Optional[int]
    training_timestamp: datetime
    score_mean: Optional[float]
    score_std: Optional[float]


class AnalyzerOverview(BaseModel):
    """Overview of all analyzers"""
    total_protocols: int
    active_protocols: int
    total_models: int
    active_models: int
    protocols_with_ml: int
    protocols_with_rules: int
    last_training_run: Optional[datetime]
    last_detection_run: Optional[datetime]


# ============================================================================
# ANALYZER OVERVIEW ENDPOINT
# ============================================================================

@router.get("/overview", response_model=AnalyzerOverview, summary="Get analyzers overview")
async def get_analyzers_overview(
    current_user: User = Depends(require_permission("can_view_anomalies"))
):
    """
    Get comprehensive overview of all analyzers

    Returns counts and status of:
    - Total protocols configured
    - Active protocols being analyzed
    - Total/active models
    - Protocols with ML vs rule-based detection
    - Last training and detection run timestamps
    """
    try:
        # Get distinct protocols from models
        protocols_result = db.execute_query("""
            SELECT COUNT(DISTINCT protocol) as count
            FROM trained_models
            WHERE status = 'active'
        """, fetch_one=True)
        total_protocols = protocols_result['count'] if protocols_result else 0

        # Active protocols (those with recent anomalies)
        active_result = db.execute_query("""
            SELECT COUNT(DISTINCT protocol) as count
            FROM anomalies
            WHERE timestamp > NOW() - INTERVAL '24 hours'
        """, fetch_one=True)
        active_protocols = active_result['count'] if active_result else 0

        # Total models
        models_result = db.execute_query("""
            SELECT COUNT(*) as count
            FROM trained_models
        """, fetch_one=True)
        total_models = models_result['count'] if models_result else 0

        # Active models
        active_models_result = db.execute_query("""
            SELECT COUNT(*) as count
            FROM trained_models
            WHERE status = 'active'
        """, fetch_one=True)
        active_models = active_models_result['count'] if active_models_result else 0

        # Protocols with ML (have trained models)
        ml_protocols_result = db.execute_query("""
            SELECT COUNT(DISTINCT protocol) as count
            FROM trained_models
            WHERE status = 'active'
        """, fetch_one=True)
        protocols_with_ml = ml_protocols_result['count'] if ml_protocols_result else 0

        # Protocols with rules (check detection_rules table)
        rules_protocols_result = db.execute_query("""
            SELECT COUNT(DISTINCT protocol) as count
            FROM detection_rules
            WHERE enabled = TRUE
        """, fetch_one=True)
        protocols_with_rules = rules_protocols_result['count'] if rules_protocols_result else 0

        # Last training run
        last_training_result = db.execute_query("""
            SELECT MAX(training_timestamp) as last_training
            FROM trained_models
        """, fetch_one=True)
        last_training_run = last_training_result['last_training'] if last_training_result else None

        # Last detection run (from anomalies table)
        last_detection_result = db.execute_query("""
            SELECT MAX(timestamp) as last_detection
            FROM anomalies
        """, fetch_one=True)
        last_detection_run = last_detection_result['last_detection'] if last_detection_result else None

        return AnalyzerOverview(
            total_protocols=total_protocols,
            active_protocols=active_protocols,
            total_models=total_models,
            active_models=active_models,
            protocols_with_ml=protocols_with_ml,
            protocols_with_rules=protocols_with_rules,
            last_training_run=last_training_run,
            last_detection_run=last_detection_run
        )

    except Exception as e:
        logger.error(f"Error getting analyzers overview: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# PROTOCOLS LIST ENDPOINT
# ============================================================================

@router.get("/protocols", summary="Get all protocols being analyzed")
async def get_protocols_list(
    active_only: bool = Query(default=False, description="Return only active protocols"),
    current_user: User = Depends(require_permission("can_view_anomalies"))
):
    """
    Get list of all protocols being analyzed

    Query Parameters:
    - active_only: If true, return only protocols with recent activity (default: false)

    Returns list of protocols with their analyzer status
    """
    try:
        # Get all protocols from trained_models
        protocols_query = """
            SELECT DISTINCT protocol
            FROM trained_models
            WHERE status = 'active'
            ORDER BY protocol
        """
        protocols_result = db.execute_query(protocols_query, fetch_all=True)

        if not protocols_result:
            return {
                "success": True,
                "count": 0,
                "protocols": []
            }

        protocols_list = []

        for row in protocols_result:
            protocol = row['protocol']

            # Check for Isolation Forest model
            iso_result = db.execute_query("""
                SELECT COUNT(*) as count FROM trained_models
                WHERE protocol = %s AND model_type = 'isolation_forest' AND status = 'active'
            """, (protocol,), fetch_one=True)
            has_isolation_forest = (iso_result and iso_result['count'] > 0)

            # Check for SLIPS SVM model
            slips_result = db.execute_query("""
                SELECT COUNT(*) as count FROM trained_models
                WHERE protocol = %s AND model_type = 'slips_ocsvm' AND status = 'active'
            """, (protocol,), fetch_one=True)
            has_slips_svm = (slips_result and slips_result['count'] > 0)

            # Check for scaler
            scaler_result = db.execute_query("""
                SELECT COUNT(*) as count FROM model_scalers
                WHERE protocol = %s
            """, (protocol,), fetch_one=True)
            has_scaler = (scaler_result and scaler_result['count'] > 0)

            # Check for rules
            rules_result = db.execute_query("""
                SELECT COUNT(*) as count FROM detection_rules
                WHERE protocol = %s AND enabled = TRUE
            """, (protocol,), fetch_one=True)
            has_rules = (rules_result and rules_result['count'] > 0)

            # Get last training timestamp
            training_result = db.execute_query("""
                SELECT MAX(training_timestamp) as last_trained
                FROM trained_models
                WHERE protocol = %s
            """, (protocol,), fetch_one=True)
            last_trained = training_result['last_trained'] if training_result else None

            # Get last detection timestamp
            detection_result = db.execute_query("""
                SELECT MAX(timestamp) as last_detection
                FROM anomalies
                WHERE protocol = %s
            """, (protocol,), fetch_one=True)
            last_detection = detection_result['last_detection'] if detection_result else None

            # Get training samples count
            samples_result = db.execute_query("""
                SELECT training_samples FROM trained_models
                WHERE protocol = %s AND status = 'active'
                ORDER BY training_timestamp DESC
                LIMIT 1
            """, (protocol,), fetch_one=True)
            training_samples = samples_result['training_samples'] if samples_result else None

            # Get anomaly count in last 24h
            anomaly_result = db.execute_query("""
                SELECT COUNT(*) as count FROM anomalies
                WHERE protocol = %s AND timestamp > NOW() - INTERVAL '24 hours'
            """, (protocol,), fetch_one=True)
            anomaly_count_24h = anomaly_result['count'] if anomaly_result else 0

            # Determine if active (has recent detections in last 24h)
            is_active = False
            if last_detection:
                is_active = (datetime.now() - last_detection).total_seconds() < 86400

            # Filter by active_only if requested
            if active_only and not is_active:
                continue

            protocols_list.append(ProtocolAnalyzerStatus(
                protocol=protocol,
                has_isolation_forest=has_isolation_forest,
                has_slips_svm=has_slips_svm,
                has_scaler=has_scaler,
                has_rules=has_rules,
                is_active=is_active,
                last_trained=last_trained,
                last_detection=last_detection,
                training_samples=training_samples,
                anomaly_count_24h=anomaly_count_24h
            ))

        return {
            "success": True,
            "count": len(protocols_list),
            "protocols": [p.dict() for p in protocols_list]
        }

    except Exception as e:
        logger.error(f"Error getting protocols list: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# PROTOCOL DETAIL ENDPOINT
# ============================================================================

@router.get("/protocols/{protocol}", summary="Get protocol analyzer details")
async def get_protocol_details(
    protocol: str,
    current_user: User = Depends(require_permission("can_view_anomalies"))
):
    """
    Get detailed information about a specific protocol analyzer

    Path Parameters:
    - protocol: Protocol name (e.g., conn, dns, http)

    Returns comprehensive details including models, rules, and statistics
    """
    try:
        # Get all models for this protocol
        models_result = db.execute_query("""
            SELECT
                id, protocol, model_type, status, version,
                training_samples, test_samples, features_count, feature_names,
                contamination, anomaly_rate, score_mean, score_std,
                score_min, score_max, training_timestamp, created_at
            FROM trained_models
            WHERE protocol = %s
            ORDER BY training_timestamp DESC
        """, (protocol,), fetch_all=True)

        # Get scaler info
        scaler_result = db.execute_query("""
            SELECT id, protocol, version, created_at
            FROM model_scalers
            WHERE protocol = %s
            ORDER BY created_at DESC
            LIMIT 1
        """, (protocol,), fetch_one=True)

        # Get rules for this protocol
        rules_result = db.execute_query("""
            SELECT rule_id, rule_name, rule_type, severity, enabled, description
            FROM detection_rules
            WHERE protocol = %s
            ORDER BY rule_name
        """, (protocol,), fetch_all=True)

        # Get recent anomalies stats
        anomalies_24h = db.execute_query("""
            SELECT COUNT(*) as count FROM anomalies
            WHERE protocol = %s AND timestamp > NOW() - INTERVAL '24 hours'
        """, (protocol,), fetch_one=True)

        anomalies_7d = db.execute_query("""
            SELECT COUNT(*) as count FROM anomalies
            WHERE protocol = %s AND timestamp > NOW() - INTERVAL '7 days'
        """, (protocol,), fetch_one=True)

        # Get anomalies by severity
        severity_dist = db.execute_query("""
            SELECT severity, COUNT(*) as count
            FROM anomalies
            WHERE protocol = %s AND timestamp > NOW() - INTERVAL '24 hours'
            GROUP BY severity
        """, (protocol,), fetch_all=True)

        return {
            "success": True,
            "protocol": protocol,
            "models": models_result or [],
            "scaler": scaler_result,
            "rules": rules_result or [],
            "statistics": {
                "anomalies_24h": anomalies_24h['count'] if anomalies_24h else 0,
                "anomalies_7d": anomalies_7d['count'] if anomalies_7d else 0,
                "severity_distribution": severity_dist or []
            }
        }

    except Exception as e:
        logger.error(f"Error getting protocol details: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# MODELS LIST ENDPOINT
# ============================================================================

@router.get("/models", summary="Get all trained models")
async def get_all_models(
    protocol: Optional[str] = Query(None, description="Filter by protocol"),
    model_type: Optional[str] = Query(None, description="Filter by model type"),
    status: Optional[str] = Query(default="active", description="Filter by status"),
    current_user: User = Depends(require_permission("can_view_anomalies"))
):
    """
    Get list of all trained models

    Query Parameters:
    - protocol: Filter by protocol (optional)
    - model_type: Filter by model type (isolation_forest, slips_ocsvm) (optional)
    - status: Filter by status (active, archived, etc.) (default: active)

    Returns list of models with their metadata
    """
    try:
        query = """
            SELECT
                id, protocol, model_type, status, version,
                training_samples, test_samples, features_count,
                contamination, anomaly_rate, score_mean, score_std,
                score_min, score_max, training_timestamp, created_at
            FROM trained_models
            WHERE 1=1
        """
        params = []

        if protocol:
            query += " AND protocol = %s"
            params.append(protocol)

        if model_type:
            query += " AND model_type = %s"
            params.append(model_type)

        if status:
            query += " AND status = %s"
            params.append(status)

        query += " ORDER BY training_timestamp DESC"

        results = db.execute_query(query, tuple(params) if params else None, fetch_all=True)

        return {
            "success": True,
            "count": len(results) if results else 0,
            "models": results or []
        }

    except Exception as e:
        logger.error(f"Error getting models list: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# TRAINING HISTORY ENDPOINT
# ============================================================================

@router.get("/training-history", summary="Get training history")
async def get_training_history(
    protocol: Optional[str] = Query(None, description="Filter by protocol"),
    days: int = Query(default=30, description="Number of days to look back"),
    current_user: User = Depends(require_permission("can_view_anomalies"))
):
    """
    Get training history and logs

    Query Parameters:
    - protocol: Filter by protocol (optional)
    - days: Number of days to look back (default: 30)

    Returns list of training sessions with logs
    """
    try:
        query = """
            SELECT
                id, protocol, log_level, message, session_id, timestamp
            FROM training_logs
            WHERE timestamp > NOW() - INTERVAL '%s days'
        """
        params = [days]

        if protocol:
            query += " AND protocol = %s"
            params.append(protocol)

        query += " ORDER BY timestamp DESC LIMIT 1000"

        results = db.execute_query(query, tuple(params), fetch_all=True)

        return {
            "success": True,
            "days_back": days,
            "count": len(results) if results else 0,
            "training_logs": results or []
        }

    except Exception as e:
        logger.error(f"Error getting training history: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# DETECTION HISTORY ENDPOINT
# ============================================================================

@router.get("/detection-history", summary="Get detection history")
async def get_detection_history(
    protocol: Optional[str] = Query(None, description="Filter by protocol"),
    days: int = Query(default=7, description="Number of days to look back"),
    current_user: User = Depends(require_permission("can_view_anomalies"))
):
    """
    Get detection history and logs

    Query Parameters:
    - protocol: Filter by protocol (optional)
    - days: Number of days to look back (default: 7)

    Returns list of detection runs with logs
    """
    try:
        query = """
            SELECT
                id, protocol, log_level, message, session_id, metadata, timestamp
            FROM detection_logs
            WHERE timestamp > NOW() - INTERVAL '%s days'
        """
        params = [days]

        if protocol:
            query += " AND protocol = %s"
            params.append(protocol)

        query += " ORDER BY timestamp DESC LIMIT 1000"

        results = db.execute_query(query, tuple(params), fetch_all=True)

        return {
            "success": True,
            "days_back": days,
            "count": len(results) if results else 0,
            "detection_logs": results or []
        }

    except Exception as e:
        logger.error(f"Error getting detection history: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# ANALYZER HEALTH CHECK ENDPOINT
# ============================================================================

@router.get("/health", summary="Check analyzer health")
async def check_analyzer_health(
    current_user: User = Depends(require_permission("can_view_anomalies"))
):
    """
    Check health status of all analyzers

    Returns:
    - Overall health status
    - Issues detected (missing models, stale data, etc.)
    - Recommendations
    """
    try:
        issues = []
        recommendations = []

        # Check 1: Protocols without ML models
        protocols_without_ml = db.execute_query("""
            SELECT DISTINCT protocol FROM detection_rules
            WHERE enabled = TRUE
            AND protocol NOT IN (
                SELECT DISTINCT protocol FROM trained_models WHERE status = 'active'
            )
        """, fetch_all=True)

        if protocols_without_ml:
            for row in protocols_without_ml:
                issues.append(f"Protocol '{row['protocol']}' has rules but no trained ML models")
                recommendations.append(f"Train ML models for protocol '{row['protocol']}'")

        # Check 2: Stale models (not trained in last 30 days)
        stale_models = db.execute_query("""
            SELECT protocol, MAX(training_timestamp) as last_training
            FROM trained_models
            WHERE status = 'active'
            GROUP BY protocol
            HAVING MAX(training_timestamp) < NOW() - INTERVAL '30 days'
        """, fetch_all=True)

        if stale_models:
            for row in stale_models:
                issues.append(f"Protocol '{row['protocol']}' models are stale (last trained: {row['last_training']})")
                recommendations.append(f"Retrain models for protocol '{row['protocol']}'")

        # Check 3: Protocols with no recent detections (might be inactive)
        inactive_protocols = db.execute_query("""
            SELECT DISTINCT tm.protocol
            FROM trained_models tm
            WHERE tm.status = 'active'
            AND tm.protocol NOT IN (
                SELECT DISTINCT protocol FROM anomalies
                WHERE timestamp > NOW() - INTERVAL '7 days'
            )
        """, fetch_all=True)

        if inactive_protocols:
            for row in inactive_protocols:
                issues.append(f"Protocol '{row['protocol']}' has no detections in last 7 days")
                recommendations.append(f"Check if protocol '{row['protocol']}' logs are being ingested")

        # Overall health status
        if len(issues) == 0:
            health_status = "healthy"
        elif len(issues) <= 3:
            health_status = "warning"
        else:
            health_status = "critical"

        return {
            "success": True,
            "health_status": health_status,
            "issues_count": len(issues),
            "issues": issues,
            "recommendations": recommendations,
            "checked_at": datetime.now().isoformat()
        }

    except Exception as e:
        logger.error(f"Error checking analyzer health: {e}")
        raise HTTPException(status_code=500, detail=str(e))
