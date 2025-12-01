#!/usr/bin/env python3
"""
PostgreSQL Database Module for NDR System
Provides centralized database access for all components
"""

import os
import json
import logging
import pickle
from datetime import datetime
from typing import Dict, List, Any, Optional, Tuple
import psycopg2
from psycopg2.extras import RealDictCursor, Json
from psycopg2.pool import SimpleConnectionPool
from contextlib import contextmanager

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class Database:
    """
    Central database module for PostgreSQL integration.
    Handles all database operations for configs, rules, models, and detections.
    """

    def __init__(self):
        """Initialize database connection pool"""
        self.pool = None
        self._initialize_connection_pool()

    def _initialize_connection_pool(self):
        """Create connection pool from environment variables"""
        try:
            # Load from .env file
            from dotenv import load_dotenv
            load_dotenv()

            # Get database configuration
            db_config = {
                'host': os.getenv('DB_HOST', 'localhost'),
                'port': int(os.getenv('DB_PORT', 5432)),
                'database': os.getenv('DB_NAME', 'ndr_db'),
                'user': os.getenv('DB_USER', 'ndr_admin'),
                'password': os.getenv('DB_PASSWORD', ''),
            }

            min_conn = int(os.getenv('DB_MIN_CONNECTIONS', 2))
            max_conn = int(os.getenv('DB_MAX_CONNECTIONS', 10))

            # Create connection pool
            self.pool = SimpleConnectionPool(
                minconn=min_conn,
                maxconn=max_conn,
                **db_config
            )

            logger.info(f"✅ Database connection pool initialized ({min_conn}-{max_conn} connections)")

        except Exception as e:
            logger.error(f"❌ Failed to initialize database pool: {e}")
            raise

    @contextmanager
    def get_connection(self):
        """Get a connection from the pool"""
        conn = None
        try:
            conn = self.pool.getconn()
            yield conn
        finally:
            if conn:
                self.pool.putconn(conn)

    def test_connection(self) -> bool:
        """Test database connection"""
        try:
            with self.get_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT 1")
                    return True
        except Exception as e:
            logger.error(f"❌ Connection test failed: {e}")
            return False

    def execute_query(self, query: str, params: tuple = None, fetch_one: bool = False, fetch_all: bool = True):
        """Execute a query and return results"""
        try:
            with self.get_connection() as conn:
                with conn.cursor(cursor_factory=RealDictCursor) as cur:
                    cur.execute(query, params)

                    # Handle SELECT queries OR queries with RETURNING clause
                    query_upper = query.strip().upper()
                    if query_upper.startswith('SELECT') or 'RETURNING' in query_upper:
                        if fetch_one:
                            result = cur.fetchone()
                            result_dict = dict(result) if result else None
                        elif fetch_all:
                            result_dict = [dict(row) for row in cur.fetchall()]
                        else:
                            result_dict = None

                        # Commit if this is an INSERT/UPDATE/DELETE with RETURNING
                        if not query_upper.startswith('SELECT'):
                            conn.commit()

                        return result_dict

                    # Commit for INSERT/UPDATE/DELETE without RETURNING
                    conn.commit()
                    return None

        except Exception as e:
            logger.error(f"❌ Query execution failed: {e}")
            logger.error(f"   Query: {query}")
            return None

    # =========================================================================
    # CONFIGURATION MANAGEMENT
    # =========================================================================

    def save_config(self, config_key: str, config_value: Any, config_type: str = 'general',
                   description: str = '', updated_by: str = None):
        """Save configuration to database"""
        try:
            with self.get_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute("""
                        INSERT INTO configurations (config_key, config_value, config_type, description, updated_by)
                        VALUES (%s, %s, %s, %s, %s)
                        ON CONFLICT (config_key)
                        DO UPDATE SET
                            config_value = EXCLUDED.config_value,
                            config_type = EXCLUDED.config_type,
                            description = EXCLUDED.description,
                            updated_by = EXCLUDED.updated_by,
                            updated_at = CURRENT_TIMESTAMP
                    """, (config_key, Json(config_value), config_type, description, updated_by))
                    conn.commit()
                    logger.info(f"✅ Saved config: {config_key}")
                    return True
        except Exception as e:
            logger.error(f"❌ Failed to save config {config_key}: {e}")
            return False

    def load_config(self, config_key: str) -> Optional[Any]:
        """Load configuration from database"""
        try:
            result = self.execute_query("""
                SELECT config_value FROM configurations
                WHERE config_key = %s
            """, (config_key,), fetch_one=True)

            return result['config_value'] if result else None
        except Exception as e:
            logger.error(f"❌ Failed to load config {config_key}: {e}")
            return None

    def load_all_configs(self) -> Dict[str, Any]:
        """Load all configurations from database"""
        try:
            results = self.execute_query("""
                SELECT config_key, config_value FROM configurations
            """, fetch_all=True)

            if results:
                return {row['config_key']: row['config_value'] for row in results}
            return {}
        except Exception as e:
            logger.error(f"❌ Failed to load all configs: {e}")
            return {}

    # =========================================================================
    # MODEL MANAGEMENT
    # =========================================================================

    def save_model(self, protocol: str, model_type: str, model_object: Any,
                  metadata: Dict = None, version: int = 1, training_samples: int = None,
                  test_samples: int = None, features_count: int = None, feature_names: List = None,
                  contamination: float = None, anomaly_rate: float = None,
                  score_mean: float = None, score_std: float = None,
                  score_min: float = None, score_max: float = None,
                  score_percentiles: Dict = None) -> Optional[int]:
        """Save trained model to database (archives old models with same protocol/type/version)"""
        try:
            import numpy as np

            # Helper function to convert numpy types to Python native types
            def convert_numpy_types(obj):
                if isinstance(obj, dict):
                    return {k: convert_numpy_types(v) for k, v in obj.items()}
                elif isinstance(obj, list):
                    return [convert_numpy_types(item) for item in obj]
                elif isinstance(obj, (np.integer, np.int64, np.int32)):
                    return int(obj)
                elif isinstance(obj, (np.floating, np.float64, np.float32)):
                    return float(obj)
                elif isinstance(obj, np.ndarray):
                    return obj.tolist()
                else:
                    return obj

            # Convert all numpy types to native Python types
            metadata_clean = convert_numpy_types(metadata) if metadata else {}
            feature_names_clean = convert_numpy_types(feature_names) if feature_names else []
            score_percentiles_clean = convert_numpy_types(score_percentiles) if score_percentiles else {}

            # Convert scalar parameters to native Python types
            contamination_clean = float(contamination) if contamination is not None else None
            anomaly_rate_clean = float(anomaly_rate) if anomaly_rate is not None else None
            score_mean_clean = float(score_mean) if score_mean is not None else None
            score_std_clean = float(score_std) if score_std is not None else None
            score_min_clean = float(score_min) if score_min is not None else None
            score_max_clean = float(score_max) if score_max is not None else None
            training_samples_clean = int(training_samples) if training_samples is not None else None
            test_samples_clean = int(test_samples) if test_samples is not None else None
            features_count_clean = int(features_count) if features_count is not None else None

            # Serialize model with highest protocol for compression
            import gc
            logger.info(f"📦 Serializing {model_type} model for {protocol}...")
            model_binary = pickle.dumps(model_object, protocol=pickle.HIGHEST_PROTOCOL)
            model_size_mb = len(model_binary) / (1024 * 1024)
            logger.info(f"💾 Serialized {model_type} for {protocol}: {model_size_mb:.2f} MB")

            # CRITICAL: Delete model_object immediately to free memory
            del model_object
            gc.collect()
            logger.debug(f"🧹 Freed model object memory for {protocol}/{model_type}")

            with self.get_connection() as conn:
                with conn.cursor() as cur:
                    # Delete any existing models with same protocol, model_type, version
                    cur.execute("""
                        DELETE FROM trained_models
                        WHERE protocol = %s AND model_type = %s AND version = %s
                    """, (protocol, model_type, version))

                    # Now insert the new model
                    cur.execute("""
                        INSERT INTO trained_models
                        (protocol, model_type, model_binary, metadata, version, status,
                         training_samples, test_samples, features_count, feature_names,
                         contamination, anomaly_rate, score_mean, score_std, score_min, score_max,
                         score_percentiles, training_timestamp)
                        VALUES (%s, %s, %s, %s, %s, 'active', %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, CURRENT_TIMESTAMP)
                        RETURNING id
                    """, (protocol, model_type, psycopg2.Binary(model_binary), Json(metadata_clean),
                          version, training_samples_clean, test_samples_clean, features_count_clean, Json(feature_names_clean),
                          contamination_clean, anomaly_rate_clean, score_mean_clean, score_std_clean, score_min_clean, score_max_clean,
                          Json(score_percentiles_clean)))

                    model_id = cur.fetchone()[0]
                    conn.commit()

            # CRITICAL: Delete model_binary immediately after commit to free memory
            del model_binary
            gc.collect()
            logger.info(f"✅ Saved {model_type} model for {protocol} (ID: {model_id}) and freed memory")
            return model_id

        except Exception as e:
            logger.error(f"❌ Failed to save model {protocol}/{model_type}: {e}")
            return None

    def load_latest_model(self, protocol: str, model_type: str) -> Optional[Dict[str, Any]]:
        """Load latest model from database with metadata"""
        try:
            with self.get_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute("""
                        SELECT model_binary, metadata, training_samples,
                               features_count, feature_names, contamination,
                               score_mean, score_std, score_min, score_max, score_percentiles
                        FROM trained_models
                        WHERE protocol = %s AND model_type = %s AND status = 'active'
                        ORDER BY created_at DESC
                        LIMIT 1
                    """, (protocol, model_type))

                    result = cur.fetchone()
                    if result:
                        model_object = pickle.loads(bytes(result[0]))
                        metadata = result[1] or {}
                        training_samples = result[2]
                        features_count = result[3]
                        feature_names = result[4] or []
                        contamination = result[5]
                        score_mean = result[6]
                        score_std = result[7]
                        score_min = result[8]
                        score_max = result[9]
                        score_percentiles = result[10] or {}

                        # Enhance metadata with feature information and score statistics
                        if feature_names and 'feature_columns' not in metadata:
                            metadata['feature_columns'] = feature_names
                        if training_samples and 'training_samples' not in metadata:
                            metadata['training_samples'] = training_samples

                        # Add score statistics to metadata for threshold calculations
                        if contamination is not None:
                            metadata['contamination'] = float(contamination)
                        if score_mean is not None:
                            metadata['score_mean'] = float(score_mean)
                        if score_std is not None:
                            metadata['score_std'] = float(score_std)
                        if score_min is not None:
                            metadata['score_min'] = float(score_min)
                        if score_max is not None:
                            metadata['score_max'] = float(score_max)
                        if score_percentiles:
                            metadata['score_percentiles'] = score_percentiles

                        logger.info(f"✅ Loaded {model_type} model for {protocol}")
                        return {
                            'model': model_object,
                            'metadata': metadata
                        }
                    else:
                        logger.warning(f"⚠️ No model found for {protocol}/{model_type}")
                        return None

        except Exception as e:
            logger.error(f"❌ Failed to load model {protocol}/{model_type}: {e}")
            return None

    def load_model(self, protocol: str, model_type: str) -> Tuple[Optional[Any], Dict[str, Any]]:
        """Load model from database - returns (model, metadata) tuple"""
        try:
            result = self.load_latest_model(protocol, model_type)
            if result:
                return result['model'], result['metadata']
            return None, {}
        except Exception as e:
            logger.error(f"❌ Failed to load model {protocol}/{model_type}: {e}")
            return None, {}

    def get_active_models(self) -> List[Dict[str, Any]]:
        """Get list of all active models"""
        try:
            results = self.execute_query("""
                SELECT DISTINCT protocol, model_type
                FROM trained_models
                WHERE status = 'active'
                ORDER BY protocol, model_type
            """, fetch_all=True)

            return results if results else []
        except Exception as e:
            logger.error(f"❌ Failed to get active models: {e}")
            return []

    def save_scaler(self, protocol: str, scaler_object: Any, version: int = 1) -> Optional[int]:
        """Save scaler to database"""
        try:
            import gc
            scaler_binary = pickle.dumps(scaler_object, protocol=pickle.HIGHEST_PROTOCOL)

            # Delete scaler object immediately to free memory
            del scaler_object
            gc.collect()

            with self.get_connection() as conn:
                with conn.cursor() as cur:
                    # Delete old scaler for this protocol (consistent with save_model pattern)
                    cur.execute("""
                        DELETE FROM model_scalers WHERE protocol = %s
                    """, (protocol,))

                    # Insert new scaler
                    cur.execute("""
                        INSERT INTO model_scalers
                        (protocol, scaler_binary, version)
                        VALUES (%s, %s, %s)
                        RETURNING id
                    """, (protocol, psycopg2.Binary(scaler_binary), version))

                    scaler_id = cur.fetchone()[0]
                    conn.commit()

            # Delete scaler_binary after commit
            del scaler_binary
            gc.collect()

            logger.info(f"✅ Saved scaler for {protocol} (ID: {scaler_id}) and freed memory")
            return scaler_id

        except Exception as e:
            logger.error(f"❌ Failed to save scaler for {protocol}: {e}")
            return None

    def load_scaler(self, protocol: str) -> Optional[Dict[str, Any]]:
        """Load scaler from database"""
        try:
            with self.get_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute("""
                        SELECT scaler_binary FROM model_scalers
                        WHERE protocol = %s
                        ORDER BY created_at DESC
                        LIMIT 1
                    """, (protocol,))

                    result = cur.fetchone()
                    if result:
                        scaler_object = pickle.loads(bytes(result[0]))
                        logger.info(f"✅ Loaded scaler for {protocol}")
                        return {
                            'scaler': scaler_object
                        }
                    else:
                        logger.warning(f"⚠️ No scaler found for {protocol}")
                        return None

        except Exception as e:
            logger.error(f"❌ Failed to load scaler for {protocol}: {e}")
            return None

    # =========================================================================
    # ANOMALY DETECTION
    # =========================================================================

    def insert_anomaly(self, timestamp, protocol: str, detection_method: str,
                      severity: str = 'medium',
                      source_ip: str = None, dest_ip: str = None,
                      source_port: int = None, dest_port: int = None,
                      anomaly_type: str = 'unknown', if_score: float = None,
                      slips_score: float = None, rule_reasons: List = None,
                      explanation: str = None, raw_log_data: Dict = None,
                      is_whitelisted: bool = False, whitelist_reason: str = None,
                      source_file: str = None, line_number: int = None) -> Optional[int]:
        """Insert anomaly detection result"""
        try:
            # ✅ FIX: Convert NaN/invalid values to None for INET and INTEGER columns
            import math

            # Handle source_ip - convert NaN, "-", empty string to None
            if source_ip is not None:
                if isinstance(source_ip, float) and math.isnan(source_ip):
                    source_ip = None
                elif isinstance(source_ip, str) and (source_ip in ['-', '', 'nan', 'NaN'] or source_ip.lower() == 'nan'):
                    source_ip = None

            # Handle dest_ip - convert NaN, "-", empty string to None
            if dest_ip is not None:
                if isinstance(dest_ip, float) and math.isnan(dest_ip):
                    dest_ip = None
                elif isinstance(dest_ip, str) and (dest_ip in ['-', '', 'nan', 'NaN'] or dest_ip.lower() == 'nan'):
                    dest_ip = None

            # Handle source_port - convert "-", "0", invalid to None
            if source_port is not None:
                if isinstance(source_port, str) and source_port in ['-', '']:
                    source_port = None
                elif isinstance(source_port, str):
                    try:
                        source_port = int(source_port)
                        if source_port == 0:
                            source_port = None
                    except ValueError:
                        source_port = None

            # Handle dest_port - convert "-", "0", invalid to None
            if dest_port is not None:
                if isinstance(dest_port, str) and dest_port in ['-', '']:
                    dest_port = None
                elif isinstance(dest_port, str):
                    try:
                        dest_port = int(dest_port)
                        if dest_port == 0:
                            dest_port = None
                    except ValueError:
                        dest_port = None

            with self.get_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute("""
                        INSERT INTO anomalies
                        (timestamp, protocol, detection_method, severity,
                         source_ip, dest_ip, source_port, dest_port, anomaly_type,
                         if_score, slips_score, rule_reasons, explanation, raw_log_data,
                         is_whitelisted, whitelist_reason, source_file, line_number)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                        RETURNING id
                    """, (timestamp, protocol, detection_method, severity,
                          source_ip, dest_ip, source_port, dest_port, anomaly_type,
                          if_score, slips_score, Json(rule_reasons or []), explanation,
                          Json(raw_log_data or {}), is_whitelisted, whitelist_reason,
                          source_file, line_number))

                    anomaly_id = cur.fetchone()[0]
                    conn.commit()
                    return anomaly_id

        except Exception as e:
            logger.error(f"❌ Failed to insert anomaly: {e}")
            return None

    def insert_heuristic_detection(self, detection_type: str, timestamp,
                                   source_ip: str = None, dest_ip: str = None,
                                   protocol: str = None,
                                   severity: str = 'medium',
                                   details: Dict = None) -> Optional[int]:
        """Insert heuristic detection result"""
        try:
            # Ensure severity is never None (database constraint)
            if severity is None:
                severity = 'medium'

            # Convert Unix timestamp to datetime if needed
            if isinstance(timestamp, (int, float, str)):
                try:
                    timestamp = datetime.fromtimestamp(float(timestamp))
                except (ValueError, TypeError):
                    timestamp = datetime.now()

            # ✅ FIX: Convert NaN/invalid values to None for INET columns
            import math

            # Handle source_ip - convert NaN, "-", empty string to None
            if source_ip is not None:
                if isinstance(source_ip, float) and math.isnan(source_ip):
                    source_ip = None
                elif isinstance(source_ip, str) and (source_ip.lower() in ['nan', '-', ''] or source_ip == 'nan'):
                    source_ip = None

            # Handle dest_ip - convert NaN, "-", empty string to None
            if dest_ip is not None:
                if isinstance(dest_ip, float) and math.isnan(dest_ip):
                    dest_ip = None
                elif isinstance(dest_ip, str) and (dest_ip.lower() in ['nan', '-', ''] or dest_ip == 'nan'):
                    dest_ip = None

            with self.get_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute("""
                        INSERT INTO heuristic_detections
                        (detection_type, timestamp, source_ip, dest_ip, protocol,
                         severity, details)
                        VALUES (%s, %s, %s, %s, %s, %s, %s)
                        RETURNING id
                    """, (detection_type, timestamp, source_ip, dest_ip, protocol,
                          severity, Json(details or {})))

                    detection_id = cur.fetchone()[0]
                    conn.commit()
                    return detection_id

        except Exception as e:
            logger.error(f"❌ Failed to insert heuristic detection: {e}")
            return None

    def mark_false_positive(self, anomaly_id: str, reason: str, marked_by: str = None) -> bool:
        """Mark anomaly as false positive

        Args:
            anomaly_id: UUID of anomaly to mark
            reason: Reason for marking as false positive
            marked_by: Username who marked it (after migration: VARCHAR column)
        """
        try:
            with self.get_connection() as conn:
                with conn.cursor() as cur:
                    # Store username in marked_by column for audit trail
                    cur.execute("""
                        UPDATE anomalies
                        SET is_false_positive = TRUE,
                            false_positive_reason = %s,
                            marked_by = %s,
                            marked_at = CURRENT_TIMESTAMP
                        WHERE id = %s::uuid
                    """, (reason, marked_by, anomaly_id))
                    conn.commit()
                    return True
        except Exception as e:
            logger.error(f"❌ Failed to mark false positive: {e}")
            return False

    # =========================================================================
    # FILE POSITION TRACKING (for incremental reading)
    # =========================================================================

    def save_file_position(self, file_path: str, last_position: int, file_size: int = None, last_modified = None):
        """Save file reading position for incremental processing"""
        try:
            with self.get_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute("""
                        INSERT INTO file_positions (file_path, last_position, file_size, last_modified)
                        VALUES (%s, %s, %s, %s)
                        ON CONFLICT (file_path)
                        DO UPDATE SET
                            last_position = EXCLUDED.last_position,
                            file_size = EXCLUDED.file_size,
                            last_modified = EXCLUDED.last_modified,
                            updated_at = CURRENT_TIMESTAMP
                    """, (file_path, last_position, file_size, last_modified))
                    conn.commit()
        except Exception as e:
            logger.error(f"❌ Failed to save file position: {e}")

    def get_file_position(self, file_path: str) -> Optional[int]:
        """Get last read position for a file"""
        try:
            result = self.execute_query("""
                SELECT last_position FROM file_positions
                WHERE file_path = %s
            """, (file_path,), fetch_one=True)

            return result['last_position'] if result else 0
        except Exception as e:
            logger.error(f"❌ Failed to get file position: {e}")
            return 0

    # =========================================================================
    # STATISTICS & DASHBOARD
    # =========================================================================

    def get_dashboard_stats(self) -> Dict[str, Any]:
        """Get dashboard statistics"""
        try:
            stats = {}

            # Anomalies in last 24 hours
            result = self.execute_query("""
                SELECT COUNT(*) as count FROM anomalies
                WHERE timestamp > NOW() - INTERVAL '24 hours'
            """, fetch_one=True)
            stats['anomalies_24h'] = result['count'] if result else 0

            # Active hosts
            result = self.execute_query("""
                SELECT COUNT(DISTINCT source_ip) as count FROM anomalies
                WHERE timestamp > NOW() - INTERVAL '24 hours'
            """, fetch_one=True)
            stats['active_hosts_24h'] = result['count'] if result else 0

            # Critical severity anomalies
            result = self.execute_query("""
                SELECT COUNT(*) as count FROM anomalies
                WHERE severity = 'critical' AND timestamp > NOW() - INTERVAL '24 hours'
            """, fetch_one=True)
            stats['critical_anomalies_24h'] = result['count'] if result else 0

            return stats

        except Exception as e:
            logger.error(f"❌ Failed to get dashboard stats: {e}")
            return {}

    # =========================================================================
    # TRAINING & DETECTION LOGGING
    # =========================================================================

    def log_training_session(self, protocol: str, status: str = 'completed',
                            samples_count: int = None, training_duration: float = None,
                            model_version: int = 1, log_level: str = 'INFO',
                            message: str = None, session_id: str = None) -> Optional[int]:
        """Log training session to training_logs table"""
        try:
            with self.get_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute("""
                        INSERT INTO training_logs
                        (protocol, log_level, message, session_id, timestamp)
                        VALUES (%s, %s, %s, %s, CURRENT_TIMESTAMP)
                        RETURNING id
                    """, (protocol, log_level,
                          message or f"Training {status}: {samples_count} samples, duration: {training_duration}s",
                          session_id))

                    log_id = cur.fetchone()[0]
                    conn.commit()
                    return log_id

        except Exception as e:
            logger.error(f"❌ Failed to log training session: {e}")
            return None

    def log_detection_event(self, protocol: str, log_level: str = 'INFO',
                           message: str = None, session_id: str = None,
                           details: Dict = None) -> Optional[int]:
        """Log detection event to detection_logs table"""
        try:
            with self.get_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute("""
                        INSERT INTO detection_logs
                        (protocol, log_level, message, session_id, details, timestamp)
                        VALUES (%s, %s, %s, %s, %s, CURRENT_TIMESTAMP)
                        RETURNING id
                    """, (protocol, log_level, message, session_id, Json(details or {})))

                    log_id = cur.fetchone()[0]
                    conn.commit()
                    return log_id

        except Exception as e:
            logger.error(f"❌ Failed to log detection event: {e}")
            return None

    # =========================================================================
    # RULES MANAGEMENT
    # =========================================================================

    def save_rule(self, rule_id: str, rule_name: str, protocol: str,
                  rule_type: str, conditions: Dict, actions: Dict,
                  severity: str = 'medium', enabled: bool = True,
                  description: str = None) -> Optional[int]:
        """Save detection rule to database"""
        try:
            # Convert actions dict to action string (database has singular "action" column)
            # If actions is a dict, extract the primary action or convert to string
            if isinstance(actions, dict):
                # Try to get the first action key or convert entire dict to string
                action = actions.get('action', actions.get('type', 'alert'))
                if not isinstance(action, str):
                    action = 'alert'  # Default fallback
            elif isinstance(actions, str):
                action = actions
            else:
                action = 'alert'  # Default

            with self.get_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute("""
                        INSERT INTO detection_rules
                        (rule_id, rule_name, protocol, rule_type, conditions, action,
                         severity, enabled, description)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                        ON CONFLICT (rule_id) DO UPDATE SET
                            rule_name = EXCLUDED.rule_name,
                            protocol = EXCLUDED.protocol,
                            rule_type = EXCLUDED.rule_type,
                            conditions = EXCLUDED.conditions,
                            action = EXCLUDED.action,
                            severity = EXCLUDED.severity,
                            enabled = EXCLUDED.enabled,
                            description = EXCLUDED.description,
                            updated_at = CURRENT_TIMESTAMP
                        RETURNING id
                    """, (rule_id, rule_name, protocol, rule_type,
                          Json(conditions), action, severity, enabled, description))

                    rule_db_id = cur.fetchone()[0]
                    conn.commit()
                    return rule_db_id

        except Exception as e:
            logger.error(f"❌ Failed to save rule {rule_id}: {e}")
            return None

    def load_all_rules(self, protocol: str = None, enabled_only: bool = True) -> List[Dict[str, Any]]:
        """Load detection rules from database"""
        try:
            if protocol:
                if enabled_only:
                    query = """
                        SELECT rule_id, rule_name, protocol, rule_type, conditions, action,
                               severity, enabled, description
                        FROM detection_rules
                        WHERE protocol = %s AND enabled = TRUE
                        ORDER BY protocol, rule_name
                    """
                    results = self.execute_query(query, (protocol,), fetch_all=True)
                else:
                    query = """
                        SELECT rule_id, rule_name, protocol, rule_type, conditions, action,
                               severity, enabled, description
                        FROM detection_rules
                        WHERE protocol = %s
                        ORDER BY protocol, rule_name
                    """
                    results = self.execute_query(query, (protocol,), fetch_all=True)
            else:
                if enabled_only:
                    query = """
                        SELECT rule_id, rule_name, protocol, rule_type, conditions, action,
                               severity, enabled, description
                        FROM detection_rules
                        WHERE enabled = TRUE
                        ORDER BY protocol, rule_name
                    """
                    results = self.execute_query(query, fetch_all=True)
                else:
                    query = """
                        SELECT rule_id, rule_name, protocol, rule_type, conditions, action,
                               severity, enabled, description
                        FROM detection_rules
                        ORDER BY protocol, rule_name
                    """
                    results = self.execute_query(query, fetch_all=True)

            return results if results else []

        except Exception as e:
            logger.error(f"❌ Failed to load rules: {e}")
            return []

    def migrate_rules_from_yaml(self, yaml_path: str) -> bool:
        """Migrate rules from YAML file to database"""
        try:
            import yaml

            with open(yaml_path, 'r', encoding='utf-8') as f:
                rules_data = yaml.safe_load(f)

            if not rules_data or 'protocols' not in rules_data:
                logger.error("❌ Invalid rules.yaml format")
                return False

            rules_count = 0
            for protocol, protocol_rules in rules_data['protocols'].items():
                if not protocol_rules or 'rules' not in protocol_rules:
                    continue

                for rule in protocol_rules['rules']:
                    rule_id = f"{protocol}_{rule.get('name', 'unnamed')}".replace(' ', '_').lower()

                    self.save_rule(
                        rule_id=rule_id,
                        rule_name=rule.get('name', 'Unnamed'),
                        protocol=protocol,
                        rule_type=rule.get('type', 'heuristic'),
                        conditions=rule.get('condition', {}),
                        actions=rule.get('action', {}),
                        severity=rule.get('severity', 'medium'),
                        enabled=rule.get('enabled', True),
                        description=rule.get('description', '')
                    )
                    rules_count += 1

            logger.info(f"✅ Migrated {rules_count} rules from {yaml_path} to database")
            return True

        except Exception as e:
            logger.error(f"❌ Failed to migrate rules from YAML: {e}")
            return False

    def close(self):
        """Close all connections in the pool"""
        if self.pool:
            self.pool.closeall()
            logger.info("✅ Database connection pool closed")


# Singleton instance
_db_instance = None


def get_db() -> Database:
    """Get singleton database instance"""
    global _db_instance
    if _db_instance is None:
        _db_instance = Database()
    return _db_instance


# Example usage
if __name__ == "__main__":
    print("\n" + "="*70)
    print("DATABASE MODULE - TESTING")
    print("="*70 + "\n")

    try:
        db = get_db()

        # Test connection
        if db.test_connection():
            print("[OK] Database connection successful!")

            # Test configuration
            db.save_config('test_key', {'value': 'test'}, 'test', 'Test config')
            config = db.load_config('test_key')
            print(f"[OK] Config test: {config}")

            # Get stats
            stats = db.get_dashboard_stats()
            print(f"[OK] Dashboard stats: {stats}")

        else:
            print("[ERROR] Database connection failed!")

    except Exception as e:
        print(f"[ERROR] Error: {e}")
