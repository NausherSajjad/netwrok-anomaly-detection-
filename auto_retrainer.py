#!/usr/bin/env python3
"""
Auto-Retraining Service for Network Security Analyzer
Handles periodic retraining based on configurable conditions
"""

import os
import json
import time
import logging
import threading
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, Any, Optional, List
import schedule

from model_trainer import ModelTrainer
from anomaly_detector import AnomalyDetector

# Import notification system
try:
    from notifications import get_notification_manager
    NOTIFICATIONS_AVAILABLE = True
except ImportError:
    NOTIFICATIONS_AVAILABLE = False
    logger.warning("⚠️  Notifications module not available")

# Import webhook integration
try:
    from webhook_integration import WebhookClient
    WEBHOOK_AVAILABLE = True
except ImportError:
    WEBHOOK_AVAILABLE = False
    logger.warning("⚠️  Webhook module not available")

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

class AutoRetrainer:
    """
    Automatic retraining service that monitors conditions and retrains models
    """
    
    def __init__(self, config_file: str = "config.json"):
        self.config_file = config_file
        self.config = self._load_config()
        self.auto_config = self.config.get('auto_retraining', {})
        
        # Initialize components
        self.trainer = ModelTrainer(
            models_dir=self.config['output']['models_dir'],
            results_dir=self.config['output']['results_dir']
        )
        
        self.detector = AnomalyDetector(
            models_dir=self.config['output']['models_dir'],
            results_dir=self.config['output']['results_dir']
        )
        
        # Tracking variables
        self.detection_count = 0
        self.last_training_time = self._get_last_training_time()
        self.last_data_check = datetime.now()
        
        # Threading
        self.running = False
        self.retrain_thread = None
        
    def _load_config(self) -> Dict[str, Any]:
        """Load configuration from file"""
        try:
            with open(self.config_file, 'r') as f:
                config = json.load(f)
            logger.info(f"✅ Loaded configuration from {self.config_file}")
            return config
        except Exception as e:
            logger.error(f"❌ Error loading config: {e}")
            return {}
    
    def _get_last_training_time(self) -> datetime:
        """Get the last training time from model metadata"""
        models_dir = Path(self.config['output']['models_dir'])
        if not models_dir.exists():
            return datetime.now() - timedelta(hours=24)  # Default to 24 hours ago
        
        # Find the most recent training time from any protocol
        latest_time = datetime.now() - timedelta(hours=24)
        
        for protocol_dir in models_dir.iterdir():
            if protocol_dir.is_dir():
                metadata_file = protocol_dir / 'metadata.json'
                if metadata_file.exists():
                    try:
                        with open(metadata_file, 'r') as f:
                            metadata = json.load(f)
                            train_time = datetime.fromisoformat(metadata.get('training_timestamp', ''))
                            if train_time > latest_time:
                                latest_time = train_time
                    except Exception as e:
                        logger.warning(f"Error reading metadata for {protocol_dir.name}: {e}")
        
        return latest_time
    
    def _check_retraining_conditions(self) -> bool:
        """Check if retraining conditions are met"""
        if not self.auto_config.get('enabled', False):
            return False
        
        conditions = self.auto_config.get('conditions', {})
        schedule_config = self.auto_config.get('schedule', {})
        
        current_time = datetime.now()
        
        # Check frequency (hours since last training)
        frequency_hours = schedule_config.get('frequency_hours', 24)
        if (current_time - self.last_training_time).total_seconds() < frequency_hours * 3600:
            logger.debug("⏰ Too soon for retraining (frequency check)")
            return False
        
        # Check detection count
        retrain_after_detections = schedule_config.get('retrain_after_detections', 10)
        if self.detection_count < retrain_after_detections:
            logger.debug(f"📊 Not enough detections for retraining ({self.detection_count}/{retrain_after_detections})")
            return False
        
        # Check model age
        max_model_age_hours = conditions.get('max_model_age_hours', 168)
        if (current_time - self.last_training_time).total_seconds() < max_model_age_hours * 3600:
            logger.debug("⏰ Models not old enough for retraining")
            return False
        
        # Check for new data (simplified check)
        min_data_age_hours = schedule_config.get('min_data_age_hours', 6)
        if (current_time - self.last_data_check).total_seconds() < min_data_age_hours * 3600:
            logger.debug("📁 Data too recent for retraining")
            return False
        
        logger.info("✅ All retraining conditions met")
        return True
    
    def _get_excluded_protocols(self) -> List[str]:
        """Get list of protocols to exclude from training"""
        return self.config.get('data', {}).get('excluded_protocols', [])
    
    def _discover_training_data(self, parent_dir: str) -> List[str]:
        """Discover date folders for training, excluding 'current'"""
        from train import discover_date_folders
        return discover_date_folders(parent_dir)
    
    def _perform_retraining(self, data_dirs: List[str]) -> bool:
        """Perform the actual retraining"""
        try:
            logger.info("🔄 Starting automatic retraining...")
            
            # Get excluded protocols
            excluded_protocols = self._get_excluded_protocols()
            if excluded_protocols:
                logger.info(f"🚫 Excluding protocols: {', '.join(excluded_protocols)}")
            
            # Train models with excluded protocols
            results = self.trainer.train_models(
                data_dirs=data_dirs,
                excluded_protocols=excluded_protocols,
                min_samples=self.config['training']['min_samples'],
                max_samples=self.config['training']['max_samples'],
                contamination=self.config['training']['contamination'],
                n_estimators=self.config['training']['n_estimators'],
                random_state=self.config['training']['random_state'],
                test_size=self.config['training']['test_size'],
                synthetic_anomalies=self.config['training']['synthetic_anomalies'],
                n_jobs=self.config['training']['n_jobs'],
                max_samples_per_tree=self.config['training']['max_samples_per_tree']
            )
            
            if results.get('status') == 'success':
                self.last_training_time = datetime.now()
                self.detection_count = 0  # Reset detection counter
                logger.info("✅ Automatic retraining completed successfully")
                self._send_notification("Auto-retraining completed successfully", "success")
                return True
            else:
                logger.error(f"❌ Automatic retraining failed: {results.get('error', 'Unknown error')}")
                self._send_notification("Auto-retraining failed", "error")
                return False
                
        except Exception as e:
            logger.error(f"❌ Error during automatic retraining: {e}")
            self._send_notification(f"Auto-retraining error: {e}", "error")
            return False
    
    def _send_notification(self, message: str, level: str = "info"):
        """Send notification based on configuration"""
        notifications = self.auto_config.get('notifications', {})

        # Email notifications (via NotificationManager if available)
        if notifications.get('email_enabled', False) and NOTIFICATIONS_AVAILABLE:
            try:
                notif_manager = get_notification_manager()
                # Create anomaly-like event for notification system
                event = {
                    'anomaly_type': 'auto_retrain_event',
                    'severity': 'medium' if level.lower() == 'info' else 'high',
                    'message': message,
                    'timestamp': datetime.now().isoformat()
                }
                notif_manager.send_notification(event)
                logger.info(f"✅ Email notification sent: {message}")
            except Exception as e:
                logger.error(f"❌ Email notification failed: {e}")
        elif notifications.get('email_enabled', False):
            logger.warning(f"⚠️  Email notification requested but NotificationManager not available: {message}")

        # Webhook notifications
        if notifications.get('webhook_enabled', False) and WEBHOOK_AVAILABLE:
            try:
                # Get webhook configs from database
                from database import get_db
                db = get_db()
                webhook_configs = db.execute_query("""
                    SELECT * FROM webhook_configs WHERE enabled = TRUE
                """, fetch_all=True)

                for config in (webhook_configs or []):
                    try:
                        client = WebhookClient(
                            url=config['url'],
                            webhook_type=config.get('webhook_type', 'generic'),
                            secret=config.get('secret')
                        )

                        # Send webhook with retrain event
                        event = {
                            'event_type': 'auto_retrain',
                            'severity': level,
                            'message': message,
                            'timestamp': datetime.now().isoformat()
                        }

                        success = client.send_notification(event)
                        if success:
                            logger.info(f"✅ Webhook notification sent to {config['url']}: {message}")
                    except Exception as e:
                        logger.error(f"❌ Webhook notification failed for {config['url']}: {e}")
            except Exception as e:
                logger.error(f"❌ Webhook notification setup failed: {e}")
        elif notifications.get('webhook_enabled', False):
            logger.warning(f"⚠️  Webhook notification requested but WebhookClient not available: {message}")

        # Always log the notification
        log_level = notifications.get('log_level', 'INFO')
        if level.upper() == log_level or level == 'error':
            logger.info(f"🔔 Notification: {message}")
    
    def increment_detection_count(self):
        """Increment detection counter (called after each detection)"""
        self.detection_count += 1
        logger.debug(f"📊 Detection count: {self.detection_count}")
    
    def check_and_retrain(self, parent_dir: str):
        """Check conditions and retrain if needed"""
        if not self._check_retraining_conditions():
            return
        
        # Discover training data
        data_dirs = self._discover_training_data(parent_dir)
        if not data_dirs:
            logger.warning("⚠️ No training data found for auto-retraining")
            return
        
        # Perform retraining
        success = self._perform_retraining(data_dirs)
        if success:
            # Reload detector with new models
            self.detector = AnomalyDetector(
                models_dir=self.config['output']['models_dir'],
                results_dir=self.config['output']['results_dir']
            )
    
    def start_monitoring(self, parent_dir: str, check_interval_minutes: int = 60):
        """Start the monitoring thread"""
        if self.running:
            logger.warning("⚠️ Auto-retrainer is already running")
            return
        
        self.running = True
        logger.info(f"🚀 Starting auto-retrainer monitoring (check every {check_interval_minutes} minutes)")
        
        def monitor_loop():
            while self.running:
                try:
                    self.check_and_retrain(parent_dir)
                    time.sleep(check_interval_minutes * 60)
                except Exception as e:
                    logger.error(f"❌ Error in monitoring loop: {e}")
                    time.sleep(60)  # Wait 1 minute before retrying
        
        self.retrain_thread = threading.Thread(target=monitor_loop, daemon=True)
        self.retrain_thread.start()
    
    def stop_monitoring(self):
        """Stop the monitoring thread"""
        if not self.running:
            return
        
        self.running = False
        if self.retrain_thread:
            self.retrain_thread.join(timeout=10)
        logger.info("🛑 Auto-retrainer monitoring stopped")
    
    def get_status(self) -> Dict[str, Any]:
        """Get current status of the auto-retrainer"""
        return {
            'enabled': self.auto_config.get('enabled', False),
            'running': self.running,
            'detection_count': self.detection_count,
            'last_training_time': self.last_training_time.isoformat(),
            'last_data_check': self.last_data_check.isoformat(),
            'excluded_protocols': self._get_excluded_protocols(),
            'next_check_time': (datetime.now() + timedelta(hours=1)).isoformat() if self.running else None
        }

def main():
    """Main function for standalone auto-retrainer"""
    import argparse
    
    parser = argparse.ArgumentParser(description="Auto-Retraining Service")
    parser.add_argument('--data', required=True, help='Parent directory containing date folders')
    parser.add_argument('--config', default='config.json', help='Configuration file')
    parser.add_argument('--check-interval', type=int, default=60, help='Check interval in minutes')
    parser.add_argument('--status', action='store_true', help='Show status and exit')
    
    args = parser.parse_args()
    
    retrainer = AutoRetrainer(args.config)
    
    if args.status:
        status = retrainer.get_status()
        print(json.dumps(status, indent=2))
        return
    
    if not retrainer.auto_config.get('enabled', False):
        logger.error("❌ Auto-retraining is disabled in config file")
        return
    
    try:
        retrainer.start_monitoring(args.data, args.check_interval)
        
        # Keep the main thread alive
        while True:
            time.sleep(1)
            
    except KeyboardInterrupt:
        logger.info("🛑 Received interrupt signal")
        retrainer.stop_monitoring()

if __name__ == "__main__":
    main() 