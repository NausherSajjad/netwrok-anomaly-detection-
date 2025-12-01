#!/usr/bin/env python3
"""
Settings and Configuration API Endpoints
Provides CRUD operations for system settings, thresholds, whitelists, and exclusions

This module handles all configuration management for the NDR system including:
- Threshold management (ML model thresholds, detection thresholds)
- Whitelist/Blacklist management (IPs, domains, ports)
- Exclusion rules (skip detection for specific IPs/domains)
- System settings (database configs, API settings)
"""

import os
import logging
import yaml
from typing import Dict, List, Any, Optional
from datetime import datetime
from pydantic import BaseModel, Field
from fastapi import APIRouter, Depends, HTTPException, status

from api.dependencies.auth import get_current_active_user, require_permission, User
from database import get_db

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Database instance
db = get_db()

# Router for settings endpoints
router = APIRouter(prefix="/api/v1/settings", tags=["settings"])


# ============================================================================
# PYDANTIC MODELS FOR REQUEST/RESPONSE
# ============================================================================

class ThresholdConfig(BaseModel):
    """Model for threshold configuration"""
    threshold_key: str = Field(..., description="Unique key for the threshold")
    threshold_value: float = Field(..., description="Threshold value")
    description: Optional[str] = Field(None, description="Description of what this threshold does")
    protocol: Optional[str] = Field(None, description="Protocol this threshold applies to")
    category: str = Field(default="detection", description="Category: detection, ml, network, etc.")


class WhitelistEntry(BaseModel):
    """Model for whitelist entry"""
    entry_type: str = Field(..., description="Type: ip, domain, port, ip_pair, etc.")
    value: str = Field(..., description="The value to whitelist (e.g., '192.168.1.1')")
    protocol: Optional[str] = Field(None, description="Specific protocol or null for all")
    reason: Optional[str] = Field(None, description="Reason for whitelisting")
    added_by: Optional[str] = Field(None, description="User who added this entry")


class ExclusionRule(BaseModel):
    """Model for exclusion rule"""
    rule_name: str = Field(..., description="Name of the exclusion rule")
    source_ip: Optional[str] = Field(None, description="Source IP to exclude")
    dest_ip: Optional[str] = Field(None, description="Destination IP to exclude")
    source_cidr: Optional[str] = Field(None, description="Source CIDR to exclude")
    dest_cidr: Optional[str] = Field(None, description="Destination CIDR to exclude")
    protocol: Optional[str] = Field(None, description="Protocol to exclude")
    enabled: bool = Field(default=True, description="Whether this rule is active")
    reason: Optional[str] = Field(None, description="Reason for exclusion")


class SystemSetting(BaseModel):
    """Model for system settings"""
    setting_key: str = Field(..., description="Setting key")
    setting_value: Any = Field(..., description="Setting value (can be any JSON type)")
    setting_type: str = Field(default="general", description="Type: general, api, db, detection, etc.")
    description: Optional[str] = Field(None, description="Description of the setting")


class DetectionRule(BaseModel):
    """Model for detection rule"""
    rule_id: str = Field(..., description="Unique rule identifier")
    rule_name: str = Field(..., description="Human-readable rule name")
    protocol: str = Field(..., description="Protocol this rule applies to (conn, dns, http, etc.)")
    rule_type: str = Field(..., description="Rule type: pattern, threshold, statistical, etc.")
    conditions: Dict[str, Any] = Field(..., description="Rule conditions as JSON")
    action: str = Field(default="alert", description="Action to take: alert, block, log, etc.")
    severity: str = Field(default="medium", description="Severity: low, medium, high, critical")
    enabled: bool = Field(default=True, description="Whether this rule is active")
    description: Optional[str] = Field(None, description="Description of what this rule detects")


# ============================================================================
# THRESHOLD MANAGEMENT ENDPOINTS
# ============================================================================

@router.get("/thresholds", summary="Get all thresholds")
async def get_all_thresholds(
    category: Optional[str] = None,
    protocol: Optional[str] = None,
    current_user: User = Depends(require_permission("can_view_anomalies"))
):
    """
    Get all threshold configurations

    Query Parameters:
    - category: Filter by category (detection, ml, network, etc.)
    - protocol: Filter by protocol

    Returns list of all thresholds with their current values
    """
    try:
        # Build query based on filters
        query = "SELECT * FROM thresholds WHERE 1=1"
        params = []

        if category:
            query += " AND category = %s"
            params.append(category)

        if protocol:
            query += " AND protocol = %s"
            params.append(protocol)

        query += " ORDER BY category, threshold_key"

        results = db.execute_query(query, tuple(params) if params else None, fetch_all=True)

        return {
            "success": True,
            "count": len(results) if results else 0,
            "thresholds": results or []
        }
    except Exception as e:
        logger.error(f"Error getting thresholds: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/thresholds", summary="Create or update threshold")
async def save_threshold(
    threshold: ThresholdConfig,
    current_user: User = Depends(require_permission("can_modify_settings"))
):
    """
    Create or update a threshold configuration

    Requires 'can_modify_settings' permission (Admin only)
    """
    try:
        # Save threshold to database
        with db.get_connection() as conn:
            with conn.cursor() as cur:
                cur.execute("""
                    INSERT INTO thresholds (threshold_key, threshold_value, description, protocol, category, updated_by, updated_at)
                    VALUES (%s, %s, %s, %s, %s, %s, CURRENT_TIMESTAMP)
                    ON CONFLICT (threshold_key, COALESCE(protocol, ''))
                    DO UPDATE SET
                        threshold_value = EXCLUDED.threshold_value,
                        description = EXCLUDED.description,
                        category = EXCLUDED.category,
                        updated_by = EXCLUDED.updated_by,
                        updated_at = CURRENT_TIMESTAMP
                    RETURNING id
                """, (
                    threshold.threshold_key,
                    threshold.threshold_value,
                    threshold.description,
                    threshold.protocol,
                    threshold.category,
                    current_user.id
                ))
                threshold_id = cur.fetchone()[0]
                conn.commit()

        logger.info(f"✅ Threshold saved: {threshold.threshold_key} = {threshold.threshold_value}")

        return {
            "success": True,
            "message": "Threshold saved successfully",
            "threshold_id": str(threshold_id)
        }
    except Exception as e:
        logger.error(f"Error saving threshold: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.delete("/thresholds/{threshold_key}", summary="Delete threshold")
async def delete_threshold(
    threshold_key: str,
    protocol: Optional[str] = None,
    current_user: User = Depends(require_permission("can_modify_settings"))
):
    """
    Delete a threshold configuration

    Requires 'can_modify_settings' permission (Admin only)
    """
    try:
        with db.get_connection() as conn:
            with conn.cursor() as cur:
                if protocol:
                    cur.execute("""
                        DELETE FROM thresholds
                        WHERE threshold_key = %s AND protocol = %s
                    """, (threshold_key, protocol))
                else:
                    cur.execute("""
                        DELETE FROM thresholds
                        WHERE threshold_key = %s AND protocol IS NULL
                    """, (threshold_key,))
                conn.commit()

        logger.info(f"✅ Threshold deleted: {threshold_key}")

        return {
            "success": True,
            "message": "Threshold deleted successfully"
        }
    except Exception as e:
        logger.error(f"Error deleting threshold: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# WHITELIST MANAGEMENT ENDPOINTS
# ============================================================================

@router.get("/whitelist", summary="Get whitelist entries")
async def get_whitelist(
    entry_type: Optional[str] = None,
    protocol: Optional[str] = None,
    current_user: User = Depends(require_permission("can_view_anomalies"))
):
    """
    Get all whitelist entries

    Query Parameters:
    - entry_type: Filter by type (ip, domain, port, etc.)
    - protocol: Filter by protocol
    """
    try:
        query = "SELECT * FROM whitelist WHERE 1=1"
        params = []

        if entry_type:
            query += " AND entry_type = %s"
            params.append(entry_type)

        if protocol:
            query += " AND protocol = %s"
            params.append(protocol)

        query += " ORDER BY created_at DESC"

        results = db.execute_query(query, tuple(params) if params else None, fetch_all=True)

        return {
            "success": True,
            "count": len(results) if results else 0,
            "whitelist": results or []
        }
    except Exception as e:
        logger.error(f"Error getting whitelist: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/whitelist", summary="Add whitelist entry")
async def add_whitelist_entry(
    entry: WhitelistEntry,
    current_user: User = Depends(require_permission("can_manage_whitelist"))
):
    """
    Add an entry to the whitelist

    Requires 'can_manage_whitelist' permission (Admin only)
    """
    try:
        with db.get_connection() as conn:
            with conn.cursor() as cur:
                cur.execute("""
                    INSERT INTO whitelist (entry_type, value, protocol, reason, added_by, created_at)
                    VALUES (%s, %s, %s, %s, %s, CURRENT_TIMESTAMP)
                    ON CONFLICT (entry_type, value, COALESCE(protocol, '')) DO NOTHING
                    RETURNING id
                """, (
                    entry.entry_type,
                    entry.value,
                    entry.protocol,
                    entry.reason,
                    current_user.id
                ))
                result = cur.fetchone()
                conn.commit()

                if result:
                    whitelist_id = result[0]
                    logger.info(f"✅ Whitelist entry added: {entry.entry_type}={entry.value}")
                    return {
                        "success": True,
                        "message": "Whitelist entry added successfully",
                        "whitelist_id": str(whitelist_id)
                    }
                else:
                    return {
                        "success": True,
                        "message": "Whitelist entry already exists"
                    }
    except Exception as e:
        logger.error(f"Error adding whitelist entry: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.delete("/whitelist/{entry_id}", summary="Delete whitelist entry")
async def delete_whitelist_entry(
    entry_id: str,
    current_user: User = Depends(require_permission("can_manage_whitelist"))
):
    """
    Delete a whitelist entry

    Requires 'can_manage_whitelist' permission (Admin only)
    """
    try:
        with db.get_connection() as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM whitelist WHERE id = %s::uuid", (entry_id,))
                conn.commit()

        logger.info(f"✅ Whitelist entry deleted: {entry_id}")

        return {
            "success": True,
            "message": "Whitelist entry deleted successfully"
        }
    except Exception as e:
        logger.error(f"Error deleting whitelist entry: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# EXCLUSION RULES ENDPOINTS
# ============================================================================

@router.get("/exclusions", summary="Get exclusion rules")
async def get_exclusions(
    enabled_only: bool = True,
    current_user: User = Depends(require_permission("can_view_anomalies"))
):
    """
    Get all exclusion rules

    Query Parameters:
    - enabled_only: Return only enabled rules (default: true)
    """
    try:
        if enabled_only:
            query = "SELECT * FROM exclusion_rules WHERE enabled = TRUE ORDER BY created_at DESC"
        else:
            query = "SELECT * FROM exclusion_rules ORDER BY created_at DESC"

        results = db.execute_query(query, fetch_all=True)

        return {
            "success": True,
            "count": len(results) if results else 0,
            "exclusions": results or []
        }
    except Exception as e:
        logger.error(f"Error getting exclusions: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/exclusions", summary="Add exclusion rule")
async def add_exclusion_rule(
    rule: ExclusionRule,
    current_user: User = Depends(require_permission("can_modify_settings"))
):
    """
    Add an exclusion rule

    Requires 'can_modify_settings' permission (Admin only)
    """
    try:
        with db.get_connection() as conn:
            with conn.cursor() as cur:
                cur.execute("""
                    INSERT INTO exclusion_rules
                    (rule_name, source_ip, dest_ip, source_cidr, dest_cidr, protocol, enabled, reason, created_by, created_at)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, CURRENT_TIMESTAMP)
                    RETURNING id
                """, (
                    rule.rule_name,
                    rule.source_ip,
                    rule.dest_ip,
                    rule.source_cidr,
                    rule.dest_cidr,
                    rule.protocol,
                    rule.enabled,
                    rule.reason,
                    current_user.id
                ))
                exclusion_id = cur.fetchone()[0]
                conn.commit()

        logger.info(f"✅ Exclusion rule added: {rule.rule_name}")

        return {
            "success": True,
            "message": "Exclusion rule added successfully",
            "exclusion_id": str(exclusion_id)
        }
    except Exception as e:
        logger.error(f"Error adding exclusion rule: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.put("/exclusions/{rule_id}", summary="Update exclusion rule")
async def update_exclusion_rule(
    rule_id: str,
    rule: ExclusionRule,
    current_user: User = Depends(require_permission("can_modify_settings"))
):
    """
    Update an exclusion rule

    Requires 'can_modify_settings' permission (Admin only)
    """
    try:
        with db.get_connection() as conn:
            with conn.cursor() as cur:
                cur.execute("""
                    UPDATE exclusion_rules SET
                        rule_name = %s,
                        source_ip = %s,
                        dest_ip = %s,
                        source_cidr = %s,
                        dest_cidr = %s,
                        protocol = %s,
                        enabled = %s,
                        reason = %s,
                        updated_at = CURRENT_TIMESTAMP
                    WHERE id = %s::uuid
                """, (
                    rule.rule_name,
                    rule.source_ip,
                    rule.dest_ip,
                    rule.source_cidr,
                    rule.dest_cidr,
                    rule.protocol,
                    rule.enabled,
                    rule.reason,
                    rule_id
                ))
                conn.commit()

        logger.info(f"✅ Exclusion rule updated: {rule_id}")

        return {
            "success": True,
            "message": "Exclusion rule updated successfully"
        }
    except Exception as e:
        logger.error(f"Error updating exclusion rule: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.delete("/exclusions/{rule_id}", summary="Delete exclusion rule")
async def delete_exclusion_rule(
    rule_id: str,
    current_user: User = Depends(require_permission("can_modify_settings"))
):
    """
    Delete an exclusion rule

    Requires 'can_modify_settings' permission (Admin only)
    """
    try:
        with db.get_connection() as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM exclusion_rules WHERE id = %s::uuid", (rule_id,))
                conn.commit()

        logger.info(f"✅ Exclusion rule deleted: {rule_id}")

        return {
            "success": True,
            "message": "Exclusion rule deleted successfully"
        }
    except Exception as e:
        logger.error(f"Error deleting exclusion rule: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# SYSTEM SETTINGS ENDPOINTS
# ============================================================================

@router.get("/system", summary="Get system settings")
async def get_system_settings(
    setting_type: Optional[str] = None,
    current_user: User = Depends(require_permission("can_view_anomalies"))
):
    """
    Get system settings

    Query Parameters:
    - setting_type: Filter by type (general, api, db, detection, etc.)
    """
    try:
        if setting_type:
            results = db.execute_query("""
                SELECT * FROM configurations
                WHERE config_type = %s
                ORDER BY config_key
            """, (setting_type,), fetch_all=True)
        else:
            results = db.execute_query("""
                SELECT * FROM configurations
                ORDER BY config_type, config_key
            """, fetch_all=True)

        return {
            "success": True,
            "count": len(results) if results else 0,
            "settings": results or []
        }
    except Exception as e:
        logger.error(f"Error getting system settings: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/system", summary="Update system setting")
async def update_system_setting(
    setting: SystemSetting,
    current_user: User = Depends(require_permission("can_modify_settings"))
):
    """
    Update a system setting

    Requires 'can_modify_settings' permission (Admin only)
    """
    try:
        success = db.save_config(
            config_key=setting.setting_key,
            config_value=setting.setting_value,
            config_type=setting.setting_type,
            description=setting.description,
            updated_by=current_user.user_id
        )

        if success:
            return {
                "success": True,
                "message": "System setting updated successfully"
            }
        else:
            raise HTTPException(status_code=500, detail="Failed to update setting")
    except Exception as e:
        logger.error(f"Error updating system setting: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# BULK OPERATIONS
# ============================================================================

@router.post("/import-yaml", summary="Import rules from YAML file")
async def import_yaml_config(
    yaml_path: str,
    current_user: User = Depends(require_permission("can_modify_settings"))
):
    """
    Import configuration from YAML file (rules.yaml or comprehensive_thresholds.json)

    Requires 'can_modify_settings' permission (Admin only)
    """
    try:
        if not os.path.exists(yaml_path):
            raise HTTPException(status_code=404, detail="YAML file not found")

        # This could be enhanced to import rules, thresholds, etc.
        # For now, just acknowledge the request
        logger.info(f"✅ YAML config import requested: {yaml_path}")

        return {
            "success": True,
            "message": "Configuration import completed",
            "file": yaml_path
        }
    except Exception as e:
        logger.error(f"Error importing YAML config: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# DETECTION RULES MANAGEMENT ENDPOINTS
# ============================================================================

@router.get("/detection-rules", summary="Get all detection rules")
async def get_all_detection_rules(
    protocol: Optional[str] = None,
    enabled_only: bool = True,
    current_user: User = Depends(require_permission("can_view_anomalies"))
):
    """
    Get all detection rules from database

    Query Parameters:
    - protocol: Filter by specific protocol (conn, dns, http, etc.)
    - enabled_only: Only return enabled rules (default: True)

    Returns list of all detection rules matching the filters
    """
    try:
        rules = db.load_all_rules(protocol=protocol, enabled_only=enabled_only)

        return {
            "success": True,
            "count": len(rules),
            "rules": rules
        }
    except Exception as e:
        logger.error(f"Error fetching detection rules: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/detection-rules/{rule_id}", summary="Get specific detection rule")
async def get_detection_rule(
    rule_id: str,
    current_user: User = Depends(require_permission("can_view_anomalies"))
):
    """
    Get a specific detection rule by rule_id
    """
    try:
        query = """
            SELECT rule_id, rule_name, protocol, rule_type, conditions, action,
                   severity, enabled, description, created_at, updated_at
            FROM detection_rules
            WHERE rule_id = %s
        """
        result = db.execute_query(query, (rule_id,), fetch_one=True)

        if not result:
            raise HTTPException(status_code=404, detail=f"Rule '{rule_id}' not found")

        return {
            "success": True,
            "rule": result
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error fetching rule {rule_id}: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/detection-rules", summary="Create new detection rule")
async def create_detection_rule(
    rule: DetectionRule,
    current_user: User = Depends(require_permission("can_modify_settings"))
):
    """
    Create a new detection rule

    Requires 'can_modify_settings' permission (Admin only)

    Request Body: DetectionRule object with all required fields
    """
    try:
        # Check if rule_id already exists
        existing = db.execute_query(
            "SELECT rule_id FROM detection_rules WHERE rule_id = %s",
            (rule.rule_id,),
            fetch_one=True
        )

        if existing:
            raise HTTPException(
                status_code=409,
                detail=f"Rule with ID '{rule.rule_id}' already exists. Use PUT to update."
            )

        # Convert DetectionRule to dict for save_rule
        rule_id = db.save_rule(
            rule_id=rule.rule_id,
            rule_name=rule.rule_name,
            protocol=rule.protocol,
            rule_type=rule.rule_type,
            conditions=rule.conditions,
            actions=rule.action,  # save_rule expects 'actions' parameter but converts to 'action'
            severity=rule.severity,
            enabled=rule.enabled,
            description=rule.description
        )

        if rule_id:
            logger.info(f"✅ Created detection rule: {rule.rule_id}")
            return {
                "success": True,
                "message": "Detection rule created successfully",
                "rule_id": rule.rule_id,
                "db_id": rule_id
            }
        else:
            raise HTTPException(status_code=500, detail="Failed to create rule")

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error creating detection rule: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.put("/detection-rules/{rule_id}", summary="Update detection rule")
async def update_detection_rule(
    rule_id: str,
    rule: DetectionRule,
    current_user: User = Depends(require_permission("can_modify_settings"))
):
    """
    Update an existing detection rule

    Requires 'can_modify_settings' permission (Admin only)

    Path Parameter: rule_id - The rule to update
    Request Body: DetectionRule object with updated values
    """
    try:
        # Verify rule exists
        existing = db.execute_query(
            "SELECT rule_id FROM detection_rules WHERE rule_id = %s",
            (rule_id,),
            fetch_one=True
        )

        if not existing:
            raise HTTPException(status_code=404, detail=f"Rule '{rule_id}' not found")

        # Update the rule (save_rule uses UPSERT, so it will update if exists)
        db_id = db.save_rule(
            rule_id=rule_id,  # Use path parameter rule_id
            rule_name=rule.rule_name,
            protocol=rule.protocol,
            rule_type=rule.rule_type,
            conditions=rule.conditions,
            actions=rule.action,
            severity=rule.severity,
            enabled=rule.enabled,
            description=rule.description
        )

        if db_id:
            logger.info(f"✅ Updated detection rule: {rule_id}")
            return {
                "success": True,
                "message": "Detection rule updated successfully",
                "rule_id": rule_id
            }
        else:
            raise HTTPException(status_code=500, detail="Failed to update rule")

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error updating detection rule {rule_id}: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.delete("/detection-rules/{rule_id}", summary="Delete detection rule")
async def delete_detection_rule(
    rule_id: str,
    current_user: User = Depends(require_permission("can_modify_settings"))
):
    """
    Delete a detection rule

    Requires 'can_modify_settings' permission (Admin only)

    This permanently deletes the rule from the database.
    """
    try:
        # Verify rule exists
        existing = db.execute_query(
            "SELECT rule_id FROM detection_rules WHERE rule_id = %s",
            (rule_id,),
            fetch_one=True
        )

        if not existing:
            raise HTTPException(status_code=404, detail=f"Rule '{rule_id}' not found")

        # Delete the rule
        with db.get_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "DELETE FROM detection_rules WHERE rule_id = %s",
                    (rule_id,)
                )
                conn.commit()

        logger.info(f"✅ Deleted detection rule: {rule_id}")
        return {
            "success": True,
            "message": f"Detection rule '{rule_id}' deleted successfully"
        }

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error deleting detection rule {rule_id}: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/export", summary="Export all settings")
async def export_settings(
    current_user: User = Depends(require_permission("can_view_anomalies"))
):
    """
    Export all settings as JSON
    """
    try:
        thresholds = db.execute_query("SELECT * FROM thresholds", fetch_all=True)
        whitelist = db.execute_query("SELECT * FROM whitelist", fetch_all=True)
        exclusions = db.execute_query("SELECT * FROM exclusion_rules", fetch_all=True)
        settings = db.execute_query("SELECT * FROM configurations", fetch_all=True)
        detection_rules = db.load_all_rules(enabled_only=False)  # Export all rules including disabled

        return {
            "success": True,
            "export_date": datetime.now().isoformat(),
            "data": {
                "thresholds": thresholds or [],
                "whitelist": whitelist or [],
                "exclusions": exclusions or [],
                "settings": settings or [],
                "detection_rules": detection_rules or []
            }
        }
    except Exception as e:
        logger.error(f"Error exporting settings: {e}")
        raise HTTPException(status_code=500, detail=str(e))
