#!/usr/bin/env python3
"""
Model Retraining API Endpoints
Provides manual and automatic retraining capabilities for ML models

This module handles:
- Manual retraining triggers for specific protocols or all protocols
- Scheduled automatic retraining (daily, weekly, monthly)
- Retraining job status and history
- Retraining configuration (data sources, schedules, parameters)
"""

import os
import logging
import subprocess
import threading
from typing import Dict, List, Any, Optional
from datetime import datetime, timedelta
from pydantic import BaseModel, Field
from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks, Query

from auth import get_current_active_user, require_permission, User
from database import get_db

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Database instance
db = get_db()

# Router for retraining endpoints
router = APIRouter(prefix="/api/v1/retrain", tags=["retrain"])

# Global dict to track running training jobs
training_jobs = {}


# ============================================================================
# PYDANTIC MODELS FOR REQUEST/RESPONSE
# ============================================================================

class RetrainingRequest(BaseModel):
    """Request model for manual retraining"""
    protocols: Optional[List[str]] = Field(None, description="List of protocols to retrain (null = all)")
    data_path: str = Field(..., description="Path to training data directory")
    auto_discover: bool = Field(default=True, description="Auto-discover date folders")
    chunk_size: int = Field(default=150, description="Chunk size in MB for large files")
    max_slips_samples: int = Field(default=50000, description="Max samples for SLIPS training")
    cpu_cores: Optional[int] = Field(None, description="Number of CPU cores to use")


class RetrainingSchedule(BaseModel):
    """Model for retraining schedule configuration"""
    schedule_name: str = Field(..., description="Name of the schedule")
    enabled: bool = Field(default=True, description="Whether schedule is active")
    frequency: str = Field(..., description="Frequency: daily, weekly, monthly")
    time_of_day: str = Field(default="02:00", description="Time to run (HH:MM format)")
    day_of_week: Optional[int] = Field(None, description="Day of week for weekly (0=Monday, 6=Sunday)")
    day_of_month: Optional[int] = Field(None, description="Day of month for monthly (1-31)")
    protocols: Optional[List[str]] = Field(None, description="Protocols to retrain (null = all)")
    data_path: str = Field(..., description="Path to training data")
    auto_discover: bool = Field(default=True, description="Auto-discover date folders")


class TrainingJobStatus(BaseModel):
    """Status of a training job"""
    job_id: str
    status: str  # running, completed, failed
    started_at: datetime
    completed_at: Optional[datetime]
    protocols: Optional[List[str]]
    progress: float  # 0.0 to 1.0
    message: str
    error: Optional[str]


# ============================================================================
# MANUAL RETRAINING ENDPOINT
# ============================================================================

@router.post("/start", summary="Start manual retraining")
async def start_manual_retraining(
    request: RetrainingRequest,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(require_permission("can_trigger_training"))
):
    """
    Start manual retraining of ML models

    Requires 'can_trigger_training' permission (Admin only)

    This will run the training process in the background and return immediately.
    Use the /status/{job_id} endpoint to check progress.
    """
    try:
        # Validate data path
        if not os.path.exists(request.data_path):
            raise HTTPException(status_code=404, detail=f"Data path not found: {request.data_path}")

        # Generate job ID
        job_id = f"training_{datetime.now().strftime('%Y%m%d_%H%M%S')}"

        # Initialize job status
        training_jobs[job_id] = {
            "job_id": job_id,
            "status": "running",
            "started_at": datetime.now(),
            "completed_at": None,
            "protocols": request.protocols,
            "progress": 0.0,
            "message": "Initializing training...",
            "error": None,
            "started_by": current_user.username
        }

        # Add background task
        background_tasks.add_task(
            run_training_job,
            job_id=job_id,
            request=request,
            user_id=current_user.id
        )

        logger.info(f"✅ Training job started: {job_id} by {current_user.username}")

        return {
            "success": True,
            "message": "Training job started",
            "job_id": job_id,
            "status_url": f"/api/v1/retrain/status/{job_id}"
        }

    except Exception as e:
        logger.error(f"Error starting retraining: {e}")
        raise HTTPException(status_code=500, detail=str(e))


def run_training_job(job_id: str, request: RetrainingRequest, user_id: str):
    """
    Background task to run the training process

    This function executes the train_with_splitter.py script and monitors progress
    """
    try:
        # Update status
        training_jobs[job_id]["message"] = "Starting training process..."
        training_jobs[job_id]["progress"] = 0.1

        # Build command
        cmd = [
            "python",
            "train_with_splitter.py",
            "--data", request.data_path,
            "--train",
            "--chunk-size", str(request.chunk_size),
            "--max-slips-samples", str(request.max_slips_samples)
        ]

        if request.auto_discover:
            cmd.append("--auto-discover")

        if request.cpu_cores:
            cmd.extend(["--cpu-cores", str(request.cpu_cores)])

        # Log training start to database
        session_id = job_id
        for protocol in (request.protocols or ["all"]):
            db.log_training_session(
                protocol=protocol,
                status="started",
                log_level="INFO",
                message=f"Manual training started by user {user_id}",
                session_id=session_id
            )

        # Update progress
        training_jobs[job_id]["message"] = "Training models..."
        training_jobs[job_id]["progress"] = 0.3

        # Execute training command
        logger.info(f"Executing training command: {' '.join(cmd)}")
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=7200  # 2 hour timeout
        )

        # Update progress
        training_jobs[job_id]["progress"] = 0.9

        # Check result
        if result.returncode == 0:
            training_jobs[job_id]["status"] = "completed"
            training_jobs[job_id]["progress"] = 1.0
            training_jobs[job_id]["message"] = "Training completed successfully"
            training_jobs[job_id]["completed_at"] = datetime.now()

            # Log success to database
            for protocol in (request.protocols or ["all"]):
                db.log_training_session(
                    protocol=protocol,
                    status="completed",
                    log_level="INFO",
                    message="Training completed successfully",
                    session_id=session_id
                )

            logger.info(f"✅ Training job completed: {job_id}")
        else:
            training_jobs[job_id]["status"] = "failed"
            training_jobs[job_id]["message"] = "Training failed"
            training_jobs[job_id]["error"] = result.stderr
            training_jobs[job_id]["completed_at"] = datetime.now()

            # Log failure to database
            for protocol in (request.protocols or ["all"]):
                db.log_training_session(
                    protocol=protocol,
                    status="failed",
                    log_level="ERROR",
                    message=f"Training failed: {result.stderr[:500]}",
                    session_id=session_id
                )

            logger.error(f"❌ Training job failed: {job_id}")
            logger.error(f"Error: {result.stderr}")

    except subprocess.TimeoutExpired:
        training_jobs[job_id]["status"] = "failed"
        training_jobs[job_id]["message"] = "Training timed out"
        training_jobs[job_id]["error"] = "Training process exceeded 2 hour timeout"
        training_jobs[job_id]["completed_at"] = datetime.now()
        logger.error(f"❌ Training job timed out: {job_id}")

    except Exception as e:
        training_jobs[job_id]["status"] = "failed"
        training_jobs[job_id]["message"] = "Training failed with exception"
        training_jobs[job_id]["error"] = str(e)
        training_jobs[job_id]["completed_at"] = datetime.now()
        logger.error(f"❌ Training job exception: {job_id} - {e}")


# ============================================================================
# TRAINING JOB STATUS ENDPOINT
# ============================================================================

@router.get("/status/{job_id}", summary="Get training job status")
async def get_training_status(
    job_id: str,
    current_user: User = Depends(require_permission("can_view_anomalies"))
):
    """
    Get status of a training job

    Path Parameters:
    - job_id: The job ID returned from /start endpoint

    Returns current status, progress, and any errors
    """
    try:
        if job_id not in training_jobs:
            raise HTTPException(status_code=404, detail=f"Training job not found: {job_id}")

        job_status = training_jobs[job_id]

        return {
            "success": True,
            "job": job_status
        }

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting training status: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# LIST TRAINING JOBS ENDPOINT
# ============================================================================

@router.get("/jobs", summary="List all training jobs")
async def list_training_jobs(
    status: Optional[str] = Query(None, description="Filter by status: running, completed, failed"),
    limit: int = Query(default=50, description="Max number of jobs to return"),
    current_user: User = Depends(require_permission("can_view_anomalies"))
):
    """
    List all training jobs (both in-memory and from database)

    Query Parameters:
    - status: Filter by status (optional)
    - limit: Max results to return (default: 50)

    Returns list of training jobs with their status
    """
    try:
        # Get in-memory jobs
        jobs_list = list(training_jobs.values())

        # Filter by status if provided
        if status:
            jobs_list = [j for j in jobs_list if j["status"] == status]

        # Sort by started_at descending
        jobs_list.sort(key=lambda x: x["started_at"], reverse=True)

        # Apply limit
        jobs_list = jobs_list[:limit]

        return {
            "success": True,
            "count": len(jobs_list),
            "jobs": jobs_list
        }

    except Exception as e:
        logger.error(f"Error listing training jobs: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# SCHEDULED RETRAINING ENDPOINTS
# ============================================================================

@router.get("/schedules", summary="Get retraining schedules")
async def get_retraining_schedules(
    enabled_only: bool = Query(default=True, description="Return only enabled schedules"),
    current_user: User = Depends(require_permission("can_view_anomalies"))
):
    """
    Get all configured retraining schedules

    Query Parameters:
    - enabled_only: Return only enabled schedules (default: true)

    Returns list of scheduled retraining configurations
    """
    try:
        if enabled_only:
            query = """
                SELECT * FROM retraining_schedules
                WHERE enabled = TRUE
                ORDER BY created_at DESC
            """
        else:
            query = """
                SELECT * FROM retraining_schedules
                ORDER BY created_at DESC
            """

        results = db.execute_query(query, fetch_all=True)

        return {
            "success": True,
            "count": len(results) if results else 0,
            "schedules": results or []
        }

    except Exception as e:
        logger.error(f"Error getting retraining schedules: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/schedules", summary="Create retraining schedule")
async def create_retraining_schedule(
    schedule: RetrainingSchedule,
    current_user: User = Depends(require_permission("can_modify_settings"))
):
    """
    Create a new automatic retraining schedule

    Requires 'can_modify_settings' permission (Admin only)

    Supports daily, weekly, and monthly schedules
    """
    try:
        # Validate frequency
        if schedule.frequency not in ["daily", "weekly", "monthly"]:
            raise HTTPException(status_code=400, detail="Frequency must be daily, weekly, or monthly")

        # Validate weekly schedule
        if schedule.frequency == "weekly" and schedule.day_of_week is None:
            raise HTTPException(status_code=400, detail="day_of_week required for weekly schedule")

        # Validate monthly schedule
        if schedule.frequency == "monthly" and schedule.day_of_month is None:
            raise HTTPException(status_code=400, detail="day_of_month required for monthly schedule")

        # Validate data path
        if not os.path.exists(schedule.data_path):
            raise HTTPException(status_code=404, detail=f"Data path not found: {schedule.data_path}")

        # Insert into database
        with db.get_connection() as conn:
            with conn.cursor() as cur:
                cur.execute("""
                    INSERT INTO retraining_schedules
                    (schedule_name, enabled, frequency, time_of_day, day_of_week, day_of_month,
                     protocols, data_path, auto_discover, created_by, created_at)
                    VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s, CURRENT_TIMESTAMP)
                    RETURNING id
                """, (
                    schedule.schedule_name,
                    schedule.enabled,
                    schedule.frequency,
                    schedule.time_of_day,
                    schedule.day_of_week,
                    schedule.day_of_month,
                    schedule.protocols,
                    schedule.data_path,
                    schedule.auto_discover,
                    current_user.id
                ))
                schedule_id = cur.fetchone()[0]
                conn.commit()

        logger.info(f"✅ Retraining schedule created: {schedule.schedule_name} by {current_user.username}")

        return {
            "success": True,
            "message": "Retraining schedule created",
            "schedule_id": str(schedule_id)
        }

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error creating retraining schedule: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.put("/schedules/{schedule_id}", summary="Update retraining schedule")
async def update_retraining_schedule(
    schedule_id: str,
    schedule: RetrainingSchedule,
    current_user: User = Depends(require_permission("can_modify_settings"))
):
    """
    Update an existing retraining schedule

    Requires 'can_modify_settings' permission (Admin only)
    """
    try:
        with db.get_connection() as conn:
            with conn.cursor() as cur:
                cur.execute("""
                    UPDATE retraining_schedules SET
                        schedule_name = %s,
                        enabled = %s,
                        frequency = %s,
                        time_of_day = %s,
                        day_of_week = %s,
                        day_of_month = %s,
                        protocols = %s::jsonb,
                        data_path = %s,
                        auto_discover = %s,
                        updated_at = CURRENT_TIMESTAMP
                    WHERE id = %s::uuid
                """, (
                    schedule.schedule_name,
                    schedule.enabled,
                    schedule.frequency,
                    schedule.time_of_day,
                    schedule.day_of_week,
                    schedule.day_of_month,
                    schedule.protocols,
                    schedule.data_path,
                    schedule.auto_discover,
                    schedule_id
                ))
                conn.commit()

        logger.info(f"✅ Retraining schedule updated: {schedule_id}")

        return {
            "success": True,
            "message": "Retraining schedule updated"
        }

    except Exception as e:
        logger.error(f"Error updating retraining schedule: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.delete("/schedules/{schedule_id}", summary="Delete retraining schedule")
async def delete_retraining_schedule(
    schedule_id: str,
    current_user: User = Depends(require_permission("can_modify_settings"))
):
    """
    Delete a retraining schedule

    Requires 'can_modify_settings' permission (Admin only)
    """
    try:
        with db.get_connection() as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM retraining_schedules WHERE id = %s::uuid", (schedule_id,))
                conn.commit()

        logger.info(f"✅ Retraining schedule deleted: {schedule_id}")

        return {
            "success": True,
            "message": "Retraining schedule deleted"
        }

    except Exception as e:
        logger.error(f"Error deleting retraining schedule: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# QUICK RETRAIN ENDPOINT (for specific protocol)
# ============================================================================

@router.post("/quick/{protocol}", summary="Quick retrain for specific protocol")
async def quick_retrain_protocol(
    protocol: str,
    data_path: str = Query(..., description="Path to training data"),
    background_tasks: BackgroundTasks = BackgroundTasks(),
    current_user: User = Depends(require_permission("can_trigger_training"))
):
    """
    Quick retraining for a specific protocol

    Requires 'can_trigger_training' permission (Admin only)

    Uses default parameters for quick retraining
    """
    try:
        request = RetrainingRequest(
            protocols=[protocol],
            data_path=data_path,
            auto_discover=True,
            chunk_size=150,
            max_slips_samples=50000
        )

        return await start_manual_retraining(request, background_tasks, current_user)

    except Exception as e:
        logger.error(f"Error in quick retrain: {e}")
        raise HTTPException(status_code=500, detail=str(e))
