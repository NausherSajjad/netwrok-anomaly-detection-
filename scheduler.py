#!/usr/bin/env python3
"""
Background Scheduler for Auto-Retraining
Monitors retraining schedules and executes training jobs automatically

Install: pip install apscheduler
"""

import os
import logging
import subprocess
from datetime import datetime, timedelta
from typing import List, Dict, Any

try:
    from apscheduler.schedulers.background import BackgroundScheduler
    from apscheduler.triggers.cron import CronTrigger
    from apscheduler.events import EVENT_JOB_EXECUTED, EVENT_JOB_ERROR
    SCHEDULER_AVAILABLE = True
except ImportError:
    SCHEDULER_AVAILABLE = False
    logging.warning("⚠️  APScheduler not installed. Auto-retrain scheduler will not be available.")

from database import get_db

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Database instance
db = get_db()


# ============================================================================
# SCHEDULER CLASS
# ============================================================================

class RetrainingScheduler:
    """Background scheduler for automatic model retraining"""

    def __init__(self):
        """Initialize the scheduler"""
        if not SCHEDULER_AVAILABLE:
            raise ImportError("APScheduler not installed. Install with: pip install apscheduler")

        self.scheduler = BackgroundScheduler()
        self.scheduler.add_listener(self.job_listener, EVENT_JOB_EXECUTED | EVENT_JOB_ERROR)
        self.running = False

        logger.info("📅 Retraining scheduler initialized")

    def job_listener(self, event):
        """Listen to job execution events"""
        if event.exception:
            logger.error(f"❌ Scheduled job failed: {event.job_id} - {event.exception}")
        else:
            logger.info(f"✅ Scheduled job completed: {event.job_id}")

    def load_schedules(self):
        """Load all enabled schedules from database"""
        try:
            schedules = db.execute_query("""
                SELECT * FROM retraining_schedules
                WHERE enabled = TRUE
                ORDER BY created_at
            """, fetch_all=True)

            if not schedules:
                logger.info("ℹ️  No enabled retraining schedules found")
                return

            logger.info(f"📋 Loading {len(schedules)} retraining schedule(s)...")

            for schedule in schedules:
                self.add_schedule(schedule)

            logger.info(f"✅ Loaded {len(schedules)} retraining schedule(s)")

        except Exception as e:
            logger.error(f"❌ Error loading schedules: {e}")

    def add_schedule(self, schedule: Dict[str, Any]):
        """
        Add a retraining schedule to the scheduler

        Args:
            schedule: Schedule dictionary from database
        """
        try:
            schedule_id = str(schedule['id'])
            schedule_name = schedule['schedule_name']
            frequency = schedule['frequency']
            time_of_day = schedule['time_of_day']
            day_of_week = schedule.get('day_of_week')
            day_of_month = schedule.get('day_of_month')
            protocols = schedule.get('protocols')
            data_path = schedule['data_path']
            auto_discover = schedule.get('auto_discover', True)

            # Parse time
            hour, minute = map(int, str(time_of_day).split(':')[:2])

            # Create cron trigger based on frequency
            if frequency == 'daily':
                trigger = CronTrigger(hour=hour, minute=minute)
            elif frequency == 'weekly':
                if day_of_week is None:
                    logger.warning(f"⚠️  Weekly schedule '{schedule_name}' missing day_of_week, defaulting to Monday")
                    day_of_week = 0
                trigger = CronTrigger(day_of_week=day_of_week, hour=hour, minute=minute)
            elif frequency == 'monthly':
                if day_of_month is None:
                    logger.warning(f"⚠️  Monthly schedule '{schedule_name}' missing day_of_month, defaulting to 1st")
                    day_of_month = 1
                trigger = CronTrigger(day=day_of_month, hour=hour, minute=minute)
            else:
                logger.error(f"❌ Unknown frequency '{frequency}' for schedule '{schedule_name}'")
                return

            # Add job to scheduler
            self.scheduler.add_job(
                func=self.execute_retraining,
                trigger=trigger,
                args=[schedule_id, data_path, protocols, auto_discover],
                id=f"retrain_{schedule_id}",
                name=schedule_name,
                replace_existing=True
            )

            # Update next_run in database
            next_run = self.scheduler.get_job(f"retrain_{schedule_id}").next_run_time
            self.update_next_run(schedule_id, next_run)

            logger.info(f"✅ Added schedule: {schedule_name} ({frequency}) - Next run: {next_run}")

        except Exception as e:
            logger.error(f"❌ Error adding schedule '{schedule.get('schedule_name')}': {e}")

    def remove_schedule(self, schedule_id: str):
        """Remove a schedule from the scheduler"""
        try:
            job_id = f"retrain_{schedule_id}"
            self.scheduler.remove_job(job_id)
            logger.info(f"✅ Removed schedule: {job_id}")
        except Exception as e:
            logger.error(f"❌ Error removing schedule: {e}")

    def update_next_run(self, schedule_id: str, next_run: datetime):
        """Update next_run timestamp in database"""
        try:
            db.execute_query("""
                UPDATE retraining_schedules
                SET next_run = %s
                WHERE id = %s::uuid
            """, (next_run, schedule_id))
        except Exception as e:
            logger.error(f"❌ Error updating next_run: {e}")

    def execute_retraining(self, schedule_id: str, data_path: str, protocols: List[str], auto_discover: bool):
        """
        Execute model retraining

        Args:
            schedule_id: Schedule ID
            data_path: Path to training data
            protocols: List of protocols to retrain (or None for all)
            auto_discover: Auto-discover date folders
        """
        try:
            logger.info(f"🔄 Starting scheduled retraining: {schedule_id}")

            # Update last_run in database
            db.execute_query("""
                UPDATE retraining_schedules
                SET last_run = CURRENT_TIMESTAMP
                WHERE id = %s::uuid
            """, (schedule_id,))

            # Build training command
            cmd = [
                "python",
                "train_with_splitter.py",
                "--data", data_path,
                "--train",
                "--chunk-size", "150",
                "--max-slips-samples", "50000"
            ]

            if auto_discover:
                cmd.append("--auto-discover")

            # Log training start
            session_id = f"scheduled_{schedule_id}_{datetime.now().strftime('%Y%m%d_%H%M%S')}"

            for protocol in (protocols or ["all"]):
                db.log_training_session(
                    protocol=protocol,
                    status="started",
                    log_level="INFO",
                    message=f"Scheduled training started (schedule: {schedule_id})",
                    session_id=session_id
                )

            # Execute training
            logger.info(f"Executing: {' '.join(cmd)}")
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=7200  # 2 hour timeout
            )

            # Log result
            if result.returncode == 0:
                for protocol in (protocols or ["all"]):
                    db.log_training_session(
                        protocol=protocol,
                        status="completed",
                        log_level="INFO",
                        message="Scheduled training completed successfully",
                        session_id=session_id
                    )
                logger.info(f"✅ Scheduled retraining completed: {schedule_id}")
            else:
                for protocol in (protocols or ["all"]):
                    db.log_training_session(
                        protocol=protocol,
                        status="failed",
                        log_level="ERROR",
                        message=f"Scheduled training failed: {result.stderr[:500]}",
                        session_id=session_id
                    )
                logger.error(f"❌ Scheduled retraining failed: {schedule_id}")
                logger.error(f"Error: {result.stderr}")

            # Update next_run for next execution
            next_run = self.scheduler.get_job(f"retrain_{schedule_id}").next_run_time
            self.update_next_run(schedule_id, next_run)

        except subprocess.TimeoutExpired:
            logger.error(f"❌ Scheduled retraining timed out: {schedule_id}")
        except Exception as e:
            logger.error(f"❌ Error in scheduled retraining: {e}")

    def reload_schedules(self):
        """Reload all schedules from database"""
        logger.info("🔄 Reloading schedules...")

        # Remove all existing jobs
        for job in self.scheduler.get_jobs():
            if job.id.startswith("retrain_"):
                self.scheduler.remove_job(job.id)

        # Load schedules again
        self.load_schedules()

    def start(self):
        """Start the scheduler"""
        if not self.running:
            # Load schedules from database
            self.load_schedules()

            # Start scheduler
            self.scheduler.start()
            self.running = True

            logger.info("✅ Retraining scheduler started")
            logger.info(f"📅 Active jobs: {len(self.scheduler.get_jobs())}")

            # Print job details
            for job in self.scheduler.get_jobs():
                logger.info(f"   - {job.name}: Next run at {job.next_run_time}")

    def stop(self):
        """Stop the scheduler"""
        if self.running:
            self.scheduler.shutdown()
            self.running = False
            logger.info("⏹️  Retraining scheduler stopped")

    def get_status(self) -> Dict[str, Any]:
        """Get scheduler status"""
        jobs = self.scheduler.get_jobs()

        job_list = []
        for job in jobs:
            job_list.append({
                "job_id": job.id,
                "name": job.name,
                "next_run": job.next_run_time.isoformat() if job.next_run_time else None
            })

        return {
            "running": self.running,
            "jobs_count": len(jobs),
            "jobs": job_list
        }


# ============================================================================
# SINGLETON INSTANCE
# ============================================================================

_scheduler_instance = None


def get_scheduler() -> RetrainingScheduler:
    """Get singleton scheduler instance"""
    global _scheduler_instance

    if _scheduler_instance is None:
        if not SCHEDULER_AVAILABLE:
            logger.warning("⚠️  APScheduler not available, scheduler disabled")
            return None

        _scheduler_instance = RetrainingScheduler()

    return _scheduler_instance


def start_scheduler():
    """Start the background scheduler"""
    scheduler = get_scheduler()
    if scheduler:
        scheduler.start()


def stop_scheduler():
    """Stop the background scheduler"""
    scheduler = get_scheduler()
    if scheduler:
        scheduler.stop()


# ============================================================================
# MAIN - FOR STANDALONE TESTING
# ============================================================================

if __name__ == "__main__":
    logger.info("🚀 Starting retraining scheduler (standalone mode)...")

    scheduler = get_scheduler()
    scheduler.start()

    # Keep running
    try:
        import time
        while True:
            time.sleep(60)
    except KeyboardInterrupt:
        logger.info("⏹️  Shutting down scheduler...")
        scheduler.stop()
