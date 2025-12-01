#!/usr/bin/env python3
"""
Integrations API Endpoints
Manages Syslog and Webhook integrations for anomaly forwarding

This module provides CRUD endpoints for:
- Syslog configurations (add, update, delete, test)
- Webhook configurations (add, update, delete, test)
- Delivery logs and statistics
- Integration health monitoring
"""

import os
import logging
import uuid as uuid_lib
from typing import Dict, List, Any, Optional
from datetime import datetime
from pydantic import BaseModel, Field, HttpUrl
from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks, Query
from psycopg2.extras import Json

from api.dependencies.auth import get_current_active_user, require_permission, User
from database import get_db
from syslog_integration import get_syslog_manager, SyslogClient
from webhook_integration import get_webhook_manager, WebhookClient

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Database instance
db = get_db()

# Router for integrations endpoints
router = APIRouter(prefix="/api/v1/integrations", tags=["integrations"])


# ============================================================================
# HELPER FUNCTIONS
# ============================================================================

def validate_uuid(uuid_string: str, param_name: str = "ID") -> str:
    """Validate that a string is a valid UUID, raise HTTPException if not"""
    try:
        uuid_lib.UUID(uuid_string)
        return uuid_string
    except ValueError:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid {param_name}: '{uuid_string}' is not a valid UUID. Please provide a valid UUID (e.g., '123e4567-e89b-12d3-a456-426614174000')"
        )


# ============================================================================
# PYDANTIC MODELS FOR SYSLOG
# ============================================================================

class SyslogConfig(BaseModel):
    """Model for syslog configuration"""
    config_name: str = Field(..., description="Name for this syslog configuration")
    enabled: bool = Field(default=True, description="Whether this config is active")
    host: str = Field(..., description="Syslog server hostname or IP")
    port: int = Field(default=514, description="Syslog server port")
    protocol: str = Field(default="UDP", description="Protocol: UDP, TCP, or TLS")
    facility: int = Field(default=16, description="Syslog facility (0-23)")
    format: str = Field(default="RFC5424", description="Format: RFC5424, RFC3164, CEF, LEEF")
    severity_filter: Optional[List[str]] = Field(None, description="Filter by severity (null = all)")
    protocol_filter: Optional[List[str]] = Field(None, description="Filter by protocol (null = all)")
    tls_cert_path: Optional[str] = Field(None, description="Path to TLS certificate (for TLS protocol)")
    tls_verify: bool = Field(default=True, description="Verify TLS certificates")


# ============================================================================
# PYDANTIC MODELS FOR WEBHOOK
# ============================================================================

class WebhookConfig(BaseModel):
    """Model for webhook configuration"""
    webhook_name: str = Field(..., description="Name for this webhook")
    webhook_url: str = Field(..., description="Webhook endpoint URL")
    enabled: bool = Field(default=True, description="Whether this webhook is active")
    http_method: str = Field(default="POST", description="HTTP method: POST or PUT")
    headers: Optional[Dict[str, str]] = Field(None, description="Custom HTTP headers")
    auth_type: str = Field(default="none", description="Auth type: none, bearer, basic, api_key")
    auth_token: Optional[str] = Field(None, description="Auth token/key")
    severity_filter: Optional[List[str]] = Field(None, description="Filter by severity (null = all)")
    protocol_filter: Optional[List[str]] = Field(None, description="Filter by protocol (null = all)")
    retry_count: int = Field(default=3, description="Number of retry attempts")
    retry_delay_seconds: int = Field(default=60, description="Delay between retries")
    timeout_seconds: int = Field(default=30, description="Request timeout")


# ============================================================================
# SYSLOG CONFIGURATION ENDPOINTS
# ============================================================================

@router.get("/syslog", summary="Get all syslog configurations")
async def get_syslog_configs(
    enabled_only: bool = Query(default=False, description="Return only enabled configs"),
    current_user: User = Depends(require_permission("can_view_anomalies"))
):
    """
    Get all syslog configurations

    Query Parameters:
    - enabled_only: Return only enabled configs (default: false)
    """
    try:
        if enabled_only:
            query = "SELECT * FROM syslog_configs WHERE enabled = TRUE ORDER BY created_at DESC"
        else:
            query = "SELECT * FROM syslog_configs ORDER BY created_at DESC"

        results = db.execute_query(query, fetch_all=True)

        return {
            "success": True,
            "count": len(results) if results else 0,
            "syslog_configs": results or []
        }
    except Exception as e:
        logger.error(f"Error getting syslog configs: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/syslog", summary="Create syslog configuration")
async def create_syslog_config(
    config: SyslogConfig,
    current_user: User = Depends(require_permission("can_modify_settings"))
):
    """
    Create a new syslog configuration

    Requires 'can_modify_settings' permission (Admin only)
    """
    try:
        with db.get_connection() as conn:
            with conn.cursor() as cur:
                cur.execute("""
                    INSERT INTO syslog_configs
                    (config_name, enabled, host, port, protocol, facility, format,
                     severity_filter, protocol_filter, tls_cert_path, tls_verify, created_by)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    RETURNING id
                """, (
                    config.config_name, config.enabled, config.host, config.port,
                    config.protocol, config.facility, config.format,
                    Json(config.severity_filter or []), Json(config.protocol_filter or []),
                    config.tls_cert_path, config.tls_verify, current_user.id
                ))
                config_id = cur.fetchone()[0]
                conn.commit()

        # Reload syslog manager
        get_syslog_manager().reload_configurations()

        logger.info(f"✅ Syslog config created: {config.config_name}")

        return {
            "success": True,
            "message": "Syslog configuration created",
            "config_id": str(config_id)
        }
    except Exception as e:
        logger.error(f"Error creating syslog config: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.put("/syslog/{config_id}", summary="Update syslog configuration")
async def update_syslog_config(
    config_id: str,
    config: SyslogConfig,
    current_user: User = Depends(require_permission("can_modify_settings"))
):
    """
    Update a syslog configuration

    Requires 'can_modify_settings' permission (Admin only)
    """
    try:
        # Validate UUID
        validate_uuid(config_id, "syslog config_id")

        with db.get_connection() as conn:
            with conn.cursor() as cur:
                cur.execute("""
                    UPDATE syslog_configs SET
                        config_name = %s, enabled = %s, host = %s, port = %s,
                        protocol = %s, facility = %s, format = %s,
                        severity_filter = %s, protocol_filter = %s,
                        tls_cert_path = %s, tls_verify = %s, updated_at = CURRENT_TIMESTAMP
                    WHERE id = %s::uuid
                """, (
                    config.config_name, config.enabled, config.host, config.port,
                    config.protocol, config.facility, config.format,
                    Json(config.severity_filter or []), Json(config.protocol_filter or []),
                    config.tls_cert_path, config.tls_verify, config_id
                ))
                conn.commit()

        # Reload syslog manager
        get_syslog_manager().reload_configurations()

        logger.info(f"✅ Syslog config updated: {config_id}")

        return {
            "success": True,
            "message": "Syslog configuration updated"
        }
    except Exception as e:
        logger.error(f"Error updating syslog config: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.delete("/syslog/{config_id}", summary="Delete syslog configuration")
async def delete_syslog_config(
    config_id: str,
    current_user: User = Depends(require_permission("can_modify_settings"))
):
    """
    Delete a syslog configuration

    Requires 'can_modify_settings' permission (Admin only)
    """
    try:
        # Validate UUID
        validate_uuid(config_id, "syslog config_id")

        with db.get_connection() as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM syslog_configs WHERE id = %s::uuid", (config_id,))
                conn.commit()

        # Reload syslog manager
        get_syslog_manager().reload_configurations()

        logger.info(f"✅ Syslog config deleted: {config_id}")

        return {
            "success": True,
            "message": "Syslog configuration deleted"
        }
    except Exception as e:
        logger.error(f"Error deleting syslog config: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/syslog/{config_id}/test", summary="Test syslog configuration")
async def test_syslog_config(
    config_id: str,
    current_user: User = Depends(require_permission("can_modify_settings"))
):
    """
    Send a test message to a syslog server

    Requires 'can_modify_settings' permission (Admin only)
    """
    try:
        # Validate UUID
        validate_uuid(config_id, "syslog config_id")

        # Get config from database
        config = db.execute_query("""
            SELECT * FROM syslog_configs WHERE id = %s::uuid
        """, (config_id,), fetch_one=True)

        if not config:
            raise HTTPException(status_code=404, detail="Syslog config not found")

        # Create test anomaly
        test_anomaly = {
            'id': 'test-syslog',
            'protocol': 'test',
            'severity': 'low',
            'detection_method': 'test',
            'source_ip': '127.0.0.1',
            'dest_ip': '127.0.0.1',
            'anomaly_type': 'syslog_test',
            'timestamp': datetime.now().isoformat()
        }

        # Create syslog client and send test
        client = SyslogClient(
            host=config['host'],
            port=config['port'],
            protocol=config['protocol'],
            facility=config['facility'],
            format=config['format'],
            tls_verify=config.get('tls_verify', True),
            tls_cert_path=config.get('tls_cert_path')
        )

        success = client.send_anomaly(test_anomaly)

        if success:
            return {
                "success": True,
                "message": "Test message sent successfully"
            }
        else:
            raise HTTPException(status_code=500, detail="Failed to send test message")

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error testing syslog config: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/syslog/deliveries", summary="Get syslog delivery logs")
async def get_syslog_deliveries(
    config_id: Optional[str] = Query(None, description="Filter by config ID"),
    status: Optional[str] = Query(None, description="Filter by status"),
    limit: int = Query(default=100, description="Max results"),
    current_user: User = Depends(require_permission("can_view_anomalies"))
):
    """
    Get syslog delivery logs

    Query Parameters:
    - config_id: Filter by syslog config (optional)
    - status: Filter by status (success, failed) (optional)
    - limit: Max results (default: 100)
    """
    try:
        query = "SELECT * FROM syslog_deliveries WHERE 1=1"
        params = []

        if config_id:
            # Validate UUID if provided
            validate_uuid(config_id, "config_id")
            query += " AND syslog_config_id = %s::uuid"
            params.append(config_id)

        if status:
            query += " AND status = %s"
            params.append(status)

        query += " ORDER BY created_at DESC LIMIT %s"
        params.append(limit)

        results = db.execute_query(query, tuple(params), fetch_all=True)

        return {
            "success": True,
            "count": len(results) if results else 0,
            "deliveries": results or []
        }
    except Exception as e:
        logger.error(f"Error getting syslog deliveries: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# WEBHOOK CONFIGURATION ENDPOINTS
# ============================================================================

@router.get("/webhook", summary="Get all webhook configurations")
async def get_webhook_configs(
    enabled_only: bool = Query(default=False, description="Return only enabled webhooks"),
    current_user: User = Depends(require_permission("can_view_anomalies"))
):
    """
    Get all webhook configurations

    Query Parameters:
    - enabled_only: Return only enabled webhooks (default: false)
    """
    try:
        if enabled_only:
            query = "SELECT * FROM webhook_configs WHERE enabled = TRUE ORDER BY created_at DESC"
        else:
            query = "SELECT * FROM webhook_configs ORDER BY created_at DESC"

        results = db.execute_query(query, fetch_all=True)

        return {
            "success": True,
            "count": len(results) if results else 0,
            "webhook_configs": results or []
        }
    except Exception as e:
        logger.error(f"Error getting webhook configs: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/webhook", summary="Create webhook configuration")
async def create_webhook_config(
    config: WebhookConfig,
    current_user: User = Depends(require_permission("can_modify_settings"))
):
    """
    Create a new webhook configuration

    Requires 'can_modify_settings' permission (Admin only)
    """
    try:
        with db.get_connection() as conn:
            with conn.cursor() as cur:
                cur.execute("""
                    INSERT INTO webhook_configs
                    (webhook_name, webhook_url, enabled, http_method, headers, auth_type,
                     auth_token, severity_filter, protocol_filter, retry_count,
                     retry_delay_seconds, timeout_seconds, created_by)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    RETURNING id
                """, (
                    config.webhook_name, config.webhook_url, config.enabled,
                    config.http_method, Json(config.headers or {}), config.auth_type,
                    config.auth_token, Json(config.severity_filter or []), Json(config.protocol_filter or []),
                    config.retry_count, config.retry_delay_seconds,
                    config.timeout_seconds, current_user.id
                ))
                config_id = cur.fetchone()[0]
                conn.commit()

        # Reload webhook manager
        get_webhook_manager().reload_configurations()

        logger.info(f"✅ Webhook config created: {config.webhook_name}")

        return {
            "success": True,
            "message": "Webhook configuration created",
            "config_id": str(config_id)
        }
    except Exception as e:
        logger.error(f"Error creating webhook config: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.put("/webhook/{config_id}", summary="Update webhook configuration")
async def update_webhook_config(
    config_id: str,
    config: WebhookConfig,
    current_user: User = Depends(require_permission("can_modify_settings"))
):
    """
    Update a webhook configuration

    Requires 'can_modify_settings' permission (Admin only)
    """
    try:
        # Validate UUID
        validate_uuid(config_id, "webhook config_id")

        with db.get_connection() as conn:
            with conn.cursor() as cur:
                cur.execute("""
                    UPDATE webhook_configs SET
                        webhook_name = %s, webhook_url = %s, enabled = %s,
                        http_method = %s, headers = %s, auth_type = %s,
                        auth_token = %s, severity_filter = %s,
                        protocol_filter = %s, retry_count = %s,
                        retry_delay_seconds = %s, timeout_seconds = %s,
                        updated_at = CURRENT_TIMESTAMP
                    WHERE id = %s::uuid
                """, (
                    config.webhook_name, config.webhook_url, config.enabled,
                    config.http_method, Json(config.headers or {}), config.auth_type,
                    config.auth_token, Json(config.severity_filter or []), Json(config.protocol_filter or []),
                    config.retry_count, config.retry_delay_seconds,
                    config.timeout_seconds, config_id
                ))
                conn.commit()

        # Reload webhook manager
        get_webhook_manager().reload_configurations()

        logger.info(f"✅ Webhook config updated: {config_id}")

        return {
            "success": True,
            "message": "Webhook configuration updated"
        }
    except Exception as e:
        logger.error(f"Error updating webhook config: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.delete("/webhook/{config_id}", summary="Delete webhook configuration")
async def delete_webhook_config(
    config_id: str,
    current_user: User = Depends(require_permission("can_modify_settings"))
):
    """
    Delete a webhook configuration

    Requires 'can_modify_settings' permission (Admin only)
    """
    try:
        # Validate UUID
        validate_uuid(config_id, "webhook config_id")

        with db.get_connection() as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM webhook_configs WHERE id = %s::uuid", (config_id,))
                conn.commit()

        # Reload webhook manager
        get_webhook_manager().reload_configurations()

        logger.info(f"✅ Webhook config deleted: {config_id}")

        return {
            "success": True,
            "message": "Webhook configuration deleted"
        }
    except Exception as e:
        logger.error(f"Error deleting webhook config: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/webhook/{config_id}/test", summary="Test webhook configuration")
async def test_webhook_config(
    config_id: str,
    current_user: User = Depends(require_permission("can_modify_settings"))
):
    """
    Send a test message to a webhook

    Requires 'can_modify_settings' permission (Admin only)
    """
    try:
        # Validate UUID
        validate_uuid(config_id, "webhook config_id")

        # Get config from database
        config = db.execute_query("""
            SELECT * FROM webhook_configs WHERE id = %s::uuid
        """, (config_id,), fetch_one=True)

        if not config:
            raise HTTPException(status_code=404, detail="Webhook config not found")

        # Create test anomaly
        test_anomaly = {
            'id': 'test-webhook',
            'protocol': 'test',
            'severity': 'low',
            'detection_method': 'test',
            'source_ip': '127.0.0.1',
            'dest_ip': '127.0.0.1',
            'anomaly_type': 'webhook_test',
            'timestamp': datetime.now().isoformat(),
            'explanation': 'This is a test message from NDR system'
        }

        # Create webhook client and send test
        client = WebhookClient(
            webhook_url=config['webhook_url'],
            http_method=config['http_method'],
            auth_type=config['auth_type'],
            auth_token=config.get('auth_token'),
            headers=config.get('headers'),
            timeout=config.get('timeout_seconds', 30),
            retry_count=1,  # Only try once for test
            retry_delay=0
        )

        result = client.send_anomaly(test_anomaly, format_type="standard")

        if result['status'] == 'success':
            return {
                "success": True,
                "message": "Test webhook sent successfully",
                "http_status": result['http_status_code'],
                "response": result['response_body']
            }
        else:
            raise HTTPException(
                status_code=500,
                detail=f"Webhook test failed: {result['error_message']}"
            )

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error testing webhook config: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/webhook/deliveries", summary="Get webhook delivery logs")
async def get_webhook_deliveries(
    config_id: Optional[str] = Query(None, description="Filter by webhook ID"),
    status: Optional[str] = Query(None, description="Filter by status"),
    limit: int = Query(default=100, description="Max results"),
    current_user: User = Depends(require_permission("can_view_anomalies"))
):
    """
    Get webhook delivery logs

    Query Parameters:
    - config_id: Filter by webhook config (optional)
    - status: Filter by status (success, failed, pending, retrying) (optional)
    - limit: Max results (default: 100)
    """
    try:
        query = "SELECT * FROM webhook_deliveries WHERE 1=1"
        params = []

        if config_id:
            # Validate UUID if provided
            validate_uuid(config_id, "config_id")
            query += " AND webhook_id = %s::uuid"
            params.append(config_id)

        if status:
            query += " AND status = %s"
            params.append(status)

        query += " ORDER BY created_at DESC LIMIT %s"
        params.append(limit)

        results = db.execute_query(query, tuple(params), fetch_all=True)

        return {
            "success": True,
            "count": len(results) if results else 0,
            "deliveries": results or []
        }
    except Exception as e:
        logger.error(f"Error getting webhook deliveries: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# INTEGRATION STATISTICS
# ============================================================================

@router.get("/statistics", summary="Get integration statistics")
async def get_integration_statistics(
    hours: int = Query(default=24, description="Time window in hours"),
    current_user: User = Depends(require_permission("can_view_anomalies"))
):
    """
    Get statistics about syslog and webhook deliveries

    Query Parameters:
    - hours: Time window to analyze (default: 24 hours)
    """
    try:
        # Syslog statistics
        syslog_stats = db.execute_query("""
            SELECT
                COUNT(*) as total_deliveries,
                COUNT(CASE WHEN status = 'success' THEN 1 END) as successful,
                COUNT(CASE WHEN status = 'failed' THEN 1 END) as failed
            FROM syslog_deliveries
            WHERE created_at > NOW() - INTERVAL '%s hours'
        """, (hours,), fetch_one=True)

        # Webhook statistics
        webhook_stats = db.execute_query("""
            SELECT
                COUNT(*) as total_deliveries,
                COUNT(CASE WHEN status = 'success' THEN 1 END) as successful,
                COUNT(CASE WHEN status = 'failed' THEN 1 END) as failed,
                COUNT(CASE WHEN status = 'retrying' THEN 1 END) as retrying
            FROM webhook_deliveries
            WHERE created_at > NOW() - INTERVAL '%s hours'
        """, (hours,), fetch_one=True)

        return {
            "success": True,
            "time_window_hours": hours,
            "syslog": syslog_stats or {},
            "webhook": webhook_stats or {}
        }
    except Exception as e:
        logger.error(f"Error getting integration statistics: {e}")
        raise HTTPException(status_code=500, detail=str(e))
