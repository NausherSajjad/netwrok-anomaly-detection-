#!/usr/bin/env python3
"""
Enhanced Live Anomaly Detector with False Positive Reduction
Fixes KeyError issues and provides continuous monitoring with detailed anomaly reporting
"""

import os
import json
import logging
import numpy as np
import pandas as pd
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Any, Optional, Tuple
import joblib
from tqdm import tqdm
import threading
import time
import hashlib
from collections import defaultdict
import ipaddress
from urllib.parse import urlparse
import re
import fnmatch
from database import get_db

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

class AnomalyDetector:
    """
    Enhanced live anomaly detector with continuous monitoring, detailed reporting,
    and advanced false positive reduction
    """
    
    def __init__(self, models_dir: str = "trained_models",
                 results_dir: str = "detection_results",
                 config_path: str = "comprehensive_thresholds.json"):
        self.models_dir = Path(models_dir)
        self.results_dir = Path(results_dir)
        self.results_dir.mkdir(exist_ok=True)
        self.live_log_path = self.results_dir / 'live_anomalies.log'
        self._live_log_lock = threading.Lock()
        self.config_path = config_path

        # Initialize database connection
        self.db = get_db()
        logger.info("✅ Database connection initialized for anomaly detection")

        # Model storage
        self.isolation_forest_models = {}
        self.slips_ocsvm_models = {}
        self.scalers = {}
        self.metadata = {}

        # Load trained models from database
        self._load_trained_models()

        # Load configuration from database (with fallback to comprehensive_thresholds.json)
        self.config = self._load_config_from_db()
        self.thresholds = self.config.get('detection_thresholds', {})
        self.ml_thresholds = self.config.get('ml_thresholds', {})
        self.interpretation_guidelines = self.config.get('interpretation_guidelines', {})
        
        # False positive reduction configuration
        self.fp_config = self.config.get('false_positive_reduction', {})
        self.whitelists = self.fp_config.get('whitelists', {})
        self.query_filters = self.fp_config.get('query_filters', {})
        self.protocol_thresholds = self.fp_config.get('protocol_specific_thresholds', {})
        self.auto_exclusion = self.fp_config.get('auto_exclusion', {})
        self.severity_adjustment = self.fp_config.get('severity_adjustment', {})
        
        # Line-level tracking for continuous monitoring
        self.file_positions = {}  # Track last read position for each file
        self.position_file = self.results_dir / 'file_positions.json'
        self._load_file_positions()
        
        # File rotation settings
        self.max_log_size_mb = self.config.get('log_rotation', {}).get('max_size_mb', 100)
        self.max_log_files = self.config.get('log_rotation', {}).get('max_files', 5)
        
        # Statistics for false positive reduction
        self.fp_stats = {
            'whitelisted_anomalies': 0,
            'filtered_queries': 0,
            'severity_adjusted': 0,
            'auto_excluded': 0
        }
        

    def _load_file_positions(self):
        """Load saved file positions from database"""
        try:
            query = "SELECT file_path, last_position FROM file_positions"
            results = self.db.execute_query(query)

            if results:
                self.file_positions = {r['file_path']: r['last_position'] for r in results}
                logger.info(f"📂 Loaded {len(self.file_positions)} file positions from database")
            else:
                self.file_positions = {}
                logger.info("📂 No existing file positions found in database")

        except Exception as e:
            logger.warning(f"⚠️ Could not load file positions from database: {e}")
            self.file_positions = {}
            # Fallback: Try loading from JSON file if database fails
            try:
                if self.position_file.exists():
                    with open(self.position_file, 'r') as f:
                        self.file_positions = json.load(f)
                    logger.info(f"📂 Loaded {len(self.file_positions)} file positions from fallback file")
            except:
                pass

    def _save_file_positions(self):
        """Save current file positions to database"""
        try:
            for file_path, position in self.file_positions.items():
                query = """
                    INSERT INTO file_positions (file_path, last_position, updated_at)
                    VALUES (%s, %s, CURRENT_TIMESTAMP)
                    ON CONFLICT (file_path) DO UPDATE
                    SET last_position = EXCLUDED.last_position,
                        updated_at = CURRENT_TIMESTAMP
                """
                self.db.execute_query(query, (file_path, position), fetch_all=False)

            logger.debug(f"💾 Saved {len(self.file_positions)} file positions to database")

        except Exception as e:
            logger.error(f"❌ Could not save file positions to database: {e}")
            # Fallback: Save to JSON file
            try:
                with open(self.position_file, 'w') as f:
                    json.dump(self.file_positions, f, indent=2)
                logger.warning("⚠️  File positions saved to fallback file")
            except:
                pass
    
    def _load_config(self, config_path: str) -> dict:
        """Load configuration from file"""
        try:
            with open(config_path, 'r') as f:
                return json.load(f)
        except Exception as e:
            logger.error(f"Error loading config: {e}")
            return self._get_default_config()
    
    def _get_default_config(self) -> dict:
        """Get default configuration if config file is missing"""
        return {
            'detection_thresholds': {
                'conn': {
                    'long_connection_seconds': 3600,
                    'high_data_transfer_bytes': 10000000,
                    'port_scan_threshold': 20,
                    'connection_frequency_threshold': 100,
                    'data_exfiltration_ratio': 10.0
                },
                'dns': {
                    'high_traffic_queries': 1000,
                    'dga_entropy_threshold': 3.5,
                    'dns_tunneling_threshold': 100
                }
            },
            'ml_thresholds': {
                'isolation_forest': {
                    'anomaly_score_threshold': -0.1,
                    'high_severity_threshold': -0.3
                },
                'slips_ocsvm': {
                    'anomaly_score_threshold': -0.1,
                    'high_severity_threshold': -0.3
                }
            },
            'interpretation_guidelines': {
                'conn': {
                    'long_connection': 'Connection duration exceeds normal threshold. Normal: < 1 hour, Current: {duration}s',
                    'high_data_transfer': 'Data transfer exceeds normal threshold. Normal: < 10MB, Current: {bytes} bytes'
                },
                'dns': {
                    'high_entropy': 'DNS query has high entropy (potential DGA). Entropy: {entropy} (Normal: < 3.5)',
                    'dns_tunneling': 'Long DNS query (potential tunneling). Length: {length} (Normal: < 100)'
                }
            },
            'log_rotation': {
                'max_size_mb': 100,
                'max_files': 5
            },
            'false_positive_reduction': {
                'whitelists': {
                    'trusted_ips': [],
                    'trusted_domains': [],
                    'trusted_services': [],
                    'trusted_user_agents': []
                },
                'query_filters': {
                    'dns_benign_patterns': [],
                    'http_benign_patterns': [],
                    'ssl_benign_patterns': []
                },
                'protocol_specific_thresholds': {},
                'auto_exclusion': {
                    'enabled': False,
                    'exclude_private_ips': False,
                    'exclude_localhost': False,
                    'exclude_common_ports': []
                },
                'severity_adjustment': {
                    'reduce_severity_for_whitelisted': False,
                    'reduce_severity_for_private_ips': False,
                    'reduce_severity_for_common_patterns': False
                }
            }
        }

    def _load_trained_models(self):
        """Load all trained models and scalers from PostgreSQL database"""
        logger.info("🔧 Loading trained models from database...")

        try:
            # Get list of all active models from database
            active_models = self.db.get_active_models()

            if not active_models:
                logger.warning("⚠️  No trained models found in database")
                return

            protocols_loaded = set()

            for model_record in active_models:
                protocol = model_record['protocol']
                model_type = model_record['model_type']

                try:
                    # Load model from database
                    model, metadata = self.db.load_model(protocol, model_type)

                    if model is not None:
                        if model_type == 'isolation_forest':
                            self.isolation_forest_models[protocol] = model
                        elif model_type == 'slips_ocsvm':
                            self.slips_ocsvm_models[protocol] = model

                        # Store metadata - keep model-specific data (thresholds, scores) separate
                        if protocol not in self.metadata:
                            self.metadata[protocol] = {}

                        # Store model-specific metadata (threshold, score stats) under model_type key
                        self.metadata[protocol][model_type] = {
                            'threshold': metadata.get('threshold'),
                            'score_mean': metadata.get('score_mean'),
                            'score_std': metadata.get('score_std'),
                            'score_min': metadata.get('score_min'),
                            'score_max': metadata.get('score_max'),
                            'score_percentiles': metadata.get('score_percentiles', {}),
                            'contamination': metadata.get('contamination')
                        }

                        # Merge common fields (feature_names, etc.) to root level for backwards compatibility
                        for key in ['feature_names', 'feature_columns', 'training_samples', 'zeek_field_names']:
                            if key in metadata and key not in self.metadata[protocol]:
                                self.metadata[protocol][key] = metadata[key]

                        protocols_loaded.add(protocol)

                except Exception as e:
                    logger.error(f"  ❌ Error loading {model_type} for {protocol}: {e}")

            # Load scalers for each protocol
            for protocol in protocols_loaded:
                try:
                    scaler_result = self.db.load_scaler(protocol)
                    if scaler_result is not None and 'scaler' in scaler_result:
                        self.scalers[protocol] = scaler_result['scaler']
                        logger.info(f"  ✅ Loaded scaler for {protocol}")
                except Exception as e:
                    logger.warning(f"  ⚠️  No scaler found for {protocol}: {e}")

            logger.info(f"📊 Successfully loaded models for {len(protocols_loaded)} protocols from database")

            # Log details
            for protocol in sorted(protocols_loaded):
                models = []
                if protocol in self.isolation_forest_models:
                    models.append("IsolationForest")
                if protocol in self.slips_ocsvm_models:
                    models.append("SLIPS-SVM")

                # Check metadata
                has_metadata = "✅ Metadata" if protocol in self.metadata else "❌ No metadata"
                feature_count = len(self.metadata.get(protocol, {}).get('feature_names', [])) if protocol in self.metadata else 0

                logger.info(f"  ✅ {protocol}: {' + '.join(models)} | {has_metadata} ({feature_count} features)")

        except Exception as e:
            logger.error(f"❌ Error loading models from database: {e}")

    def _load_config_from_db(self) -> dict:
        """
        Load configuration from PostgreSQL database with fallback to comprehensive_thresholds.json file
        Priority: Database → comprehensive_thresholds.json file → hardcoded defaults
        """
        try:
            # STEP 1: Try loading from database first
            try:
                all_configs = self.db.load_all_configs()

                if all_configs:
                    # Merge all threshold configurations
                    merged_config = {}

                    for config_key, config_value in all_configs.items():
                        if config_key.startswith('thresholds_'):
                            # Remove 'thresholds_' prefix
                            key = config_key.replace('thresholds_', '')
                            merged_config[key] = config_value

                    logger.info(f"✅ Loaded {len(merged_config)} configuration sections from DATABASE")
                    return merged_config
                else:
                    logger.info("⚠️ No configurations found in database, falling back to config file")
            except Exception as db_error:
                logger.warning(f"⚠️ Could not load config from database: {db_error}, falling back to config file")

            # STEP 2: Fallback to comprehensive_thresholds.json file
            if os.path.exists(self.config_path):
                try:
                    with open(self.config_path, 'r') as f:
                        config = json.load(f)
                    logger.info(f"✅ Loaded configuration from FILE: {self.config_path}")
                    return config
                except Exception as file_error:
                    logger.warning(f"⚠️ Could not load config file {self.config_path}: {file_error}, using defaults")
            else:
                logger.warning(f"⚠️ Config file not found: {self.config_path}, using defaults")

            # STEP 3: Fallback to hardcoded defaults
            logger.info("⚠️ Using hardcoded default configuration")
            return self._get_default_config()

        except Exception as e:
            logger.error(f"❌ Unexpected error in config loading: {e}, using defaults")
            return self._get_default_config()
    
    def start_continuous_monitoring(self, current_folder: str, check_interval: int = 30):
        """
        Start continuous monitoring of the current folder
        check_interval: seconds between checks for new files
        """
        logger.info(f"🔄 Starting continuous monitoring of: {current_folder}")
        logger.info(f"⏰ Check interval: {check_interval} seconds")
        logger.info(f"📏 Log rotation: {self.max_log_size_mb}MB max, {self.max_log_files} files")
        
        current_path = Path(current_folder)
        if not current_path.exists():
            logger.error(f"❌ Current folder not found: {current_folder}")
            return
        
        try:
            while True:
                # Check for new content in existing files and new files
                new_content = self._discover_new_content(current_path)
                
                if new_content:
                    logger.info(f"📁 Found new content in {len(new_content)} protocol files")
                    
                    # Process new content
                    for protocol, content_data in new_content.items():
                        if content_data['lines']:
                            logger.info(f"🔍 Processing {protocol} protocol with {len(content_data['lines'])} new lines")
                            self._process_protocol_content(protocol, content_data)
                
                # Save positions periodically
                self._save_file_positions()
                
                # Log false positive reduction statistics
                self._log_fp_reduction_stats()
                
                # Wait before next check
                time.sleep(check_interval)
                
        except KeyboardInterrupt:
            logger.info("🛑 Continuous monitoring stopped by user")
            self._save_file_positions()
        except Exception as e:
            logger.error(f"❌ Error in continuous monitoring: {e}")
            self._save_file_positions()
    
    def _save_anomaly_to_db(self, anomaly: Dict[str, Any]):
        """Save a single anomaly to database"""
        try:
            timestamp = datetime.now()

            # Extract IPs and ports from anomaly dict
            fields = anomaly.get('fields', {})
            source_ip = fields.get('id.orig_h') or anomaly.get('src_ip') or anomaly.get('source_ip')
            dest_ip = fields.get('id.resp_h') or anomaly.get('dst_ip') or anomaly.get('dest_ip')
            source_port = fields.get('id.orig_p') or anomaly.get('src_port') or anomaly.get('source_port')
            dest_port = fields.get('id.resp_p') or anomaly.get('dst_port') or anomaly.get('dest_port')

            # Convert ports to int
            try:
                source_port = int(source_port) if source_port else None
            except (ValueError, TypeError):
                source_port = None
            try:
                dest_port = int(dest_port) if dest_port else None
            except (ValueError, TypeError):
                dest_port = None

            # Determine anomaly type
            anomaly_type = anomaly.get('anomaly_type') or anomaly.get('detection_type', 'ml_detection')

            # Validate IP addresses - BOTH must be valid (client needs both for frontend)
            valid_source_ip = source_ip and self._is_valid_ip(source_ip)
            valid_dest_ip = dest_ip and self._is_valid_ip(dest_ip)

            # Skip if EITHER IP is missing or invalid (frontend needs both)
            if not valid_source_ip or not valid_dest_ip:
                logger.debug(f"⚠️ Skipping anomaly - need both valid IPs (source: '{source_ip}', dest: '{dest_ip}')")
                return  # Skip this anomaly

            # Insert to database
            self.db.insert_anomaly(
                timestamp=timestamp,
                protocol=anomaly.get('protocol', 'unknown'),
                detection_method=anomaly.get('detection_method', 'ml'),
                severity=anomaly.get('severity', 'medium'),
                source_ip=source_ip,
                dest_ip=dest_ip,
                source_port=source_port,
                dest_port=dest_port,
                anomaly_type=anomaly_type,
                if_score=anomaly.get('if_score') or anomaly.get('score'),
                slips_score=anomaly.get('slips_score'),
                explanation=anomaly.get('explanation') or anomaly.get('reason'),
                raw_log_data=anomaly,
                source_file=anomaly.get('file'),
                line_number=anomaly.get('line')
            )
        except Exception as e:
            logger.error(f"❌ Failed to save anomaly to database: {e}")

    def detect_anomalies(self, data_paths: List[str]) -> Dict[str, Any]:
        """
        Detect anomalies in the given data paths
        """
        try:
            results = {
                'anomalies': [],
                'total_processed': 0,
                'protocols_processed': [],
                'timestamp': datetime.now().isoformat()
            }

            # Log available trained models
            iso_protocols = list(self.isolation_forest_models.keys())
            slips_protocols = list(self.slips_ocsvm_models.keys())
            all_protocols = list(set(iso_protocols + slips_protocols))
            logger.info(f"🎯 Trained models available for {len(all_protocols)} protocols:")
            for p in sorted(all_protocols):
                models = []
                if p in iso_protocols:
                    models.append("IsolationForest")
                if p in slips_protocols:
                    models.append("SLIPS-SVM")
                logger.info(f"   ✅ {p}: {' + '.join(models)}")

            # Discover all log files and group by protocol
            protocol_files_map = {}

            for data_path in data_paths:
                if os.path.isdir(data_path):
                    logger.info(f"📂 Discovering log files in: {data_path}")

                    all_files = os.listdir(data_path)
                    log_files = [f for f in all_files if f.endswith('.log') or f.endswith('.log.gz')]
                    logger.info(f"📄 Found {len(log_files)} log files in directory")

                    if not log_files:
                        logger.warning(f"⚠️  No .log or .log.gz files found in {data_path}")
                        continue

                    for file_name in log_files:
                        # Extract protocol from filename (removes timestamp suffixes)
                        protocol = self._extract_protocol_from_filename(file_name)
                        logger.info(f"🔍 File: {file_name} → Extracted protocol: '{protocol}'")

                        # Check if we have a trained model for this protocol
                        if protocol in self.isolation_forest_models or protocol in self.slips_ocsvm_models:
                            file_path = os.path.join(data_path, file_name)

                            if protocol not in protocol_files_map:
                                protocol_files_map[protocol] = []
                            protocol_files_map[protocol].append(file_path)
                            logger.info(f"   ✅ MATCHED! Will process with {protocol} models")
                        else:
                            logger.warning(f"   ⏭️  SKIPPED! No trained model for protocol '{protocol}'")

            # Process files by protocol
            for protocol, file_paths in protocol_files_map.items():
                results['protocols_processed'].append(protocol)
                logger.info(f"📄 Processing {len(file_paths)} file(s) for protocol: {protocol.upper()}")

                for file_path in file_paths:
                    logger.info(f"  🔍 Processing: {os.path.basename(file_path)}")
                    file_results = self._process_single_file(file_path, protocol)

                    # Save anomalies to database
                    file_anomalies = file_results.get('anomalies', [])
                    for anomaly in file_anomalies:
                        self._save_anomaly_to_db(anomaly)

                    results['anomalies'].extend(file_anomalies)
                    results['total_processed'] += file_results.get('total_processed', 0)

                    logger.info(f"  ✅ Processed {file_results.get('total_processed', 0)} records, found {len(file_anomalies)} anomalies")

            logger.info(f"✅ Detection complete: {len(results['anomalies'])} anomalies found and saved to database")
            logger.info(f"📊 Protocols processed: {', '.join(results['protocols_processed'])}")
            return results
        except Exception as e:
            logger.error(f"❌ Error in detect_anomalies: {e}")
            return {'error': str(e)}

    def detect_live_anomalies(self, parent_dir: str) -> Dict[str, Any]:
        """
        Detect anomalies in live data (single pass)
        """
        try:
            current_folder = os.path.join(parent_dir, 'current')
            if not os.path.exists(current_folder):
                return {'error': f'Current folder not found: {current_folder}'}
            
            # Single pass detection
            new_content = self._discover_new_content(Path(current_folder))
            results = {
                'anomalies': [],
                'total_processed': 0,
                'protocols_processed': [],
                'timestamp': datetime.now().isoformat()
            }
            
            for protocol, content_data in new_content.items():
                if content_data['lines']:
                    results['protocols_processed'].append(protocol)
                    self._process_protocol_content(protocol, content_data)
                    results['total_processed'] += len(content_data['lines'])
            
            return results
        except Exception as e:
            logger.error(f"❌ Error in detect_live_anomalies: {e}")
            return {'error': str(e)}

    def detect_live_anomalies_continuous(self, parent_dir: str, check_interval: int = 30, max_runs: int = None) -> Dict[str, Any]:
        """
        Detect anomalies in live data continuously
        """
        try:
            current_folder = os.path.join(parent_dir, 'current')
            if not os.path.exists(current_folder):
                return {'error': f'Current folder not found: {current_folder}'}
            
            # Start continuous monitoring
            self.start_continuous_monitoring(current_folder, check_interval)
            
            return {
                'status': 'continuous_monitoring_started',
                'check_interval': check_interval,
                'current_folder': current_folder,
                'timestamp': datetime.now().isoformat()
            }
        except Exception as e:
            logger.error(f"❌ Error in detect_live_anomalies_continuous: {e}")
            return {'error': str(e)}

    def _process_single_file(self, file_path: str, protocol: str) -> Dict[str, Any]:
        """
        Process a single file for anomaly detection (handles .gz files)
        FIXED: Deduplicates anomalies - same record flagged by multiple methods counted only once
        """
        try:
            import gzip

            # Check if file is gzipped
            if file_path.endswith('.gz'):
                with gzip.open(file_path, 'rt', encoding='utf-8', errors='ignore') as f:
                    lines = f.readlines()
            else:
                with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                    lines = f.readlines()

            df = self._parse_lines_to_dataframe(lines, protocol)
            if df is None or df.empty:
                return {'anomalies': [], 'total_processed': 0}

            # Extract features
            X, feature_names = self._extract_features(df, protocol)
            if X is None:
                return {'anomalies': [], 'total_processed': len(lines)}

            # ============================================================
            # DEDUPLICATION FIX: Track anomalies by line number
            # ============================================================
            anomaly_map = {}  # Key: line number, Value: merged anomaly record

            # Apply ML detection
            ml_anomalies = self._apply_ml_detection(protocol, X, df, [file_path])
            for anomaly in ml_anomalies:
                line_num = anomaly.get('line', 0)
                if line_num not in anomaly_map:
                    # First detection for this line
                    anomaly_map[line_num] = anomaly
                else:
                    # Already detected - merge information
                    existing = anomaly_map[line_num]
                    # Combine detection methods
                    existing_method = existing.get('detection_method', '')
                    new_method = anomaly.get('model', 'ml')
                    existing['detection_method'] = f"{existing_method}+{new_method}"

                    # Add scores if available
                    if 'score' in anomaly:
                        if anomaly.get('model') == 'isolation_forest':
                            existing['if_score'] = anomaly['score']
                        elif anomaly.get('model') == 'slips_ocsvm':
                            existing['slips_score'] = anomaly['score']

                    # Upgrade severity if higher
                    if self._compare_severity(anomaly.get('severity', 'medium'), existing.get('severity', 'medium')) > 0:
                        existing['severity'] = anomaly['severity']

            # Apply rule-based detection
            rule_anomalies = self._apply_rule_based_detection(protocol, df, [file_path])
            for anomaly in rule_anomalies:
                line_num = anomaly.get('line', 0)
                if line_num not in anomaly_map:
                    # First detection for this line
                    anomaly_map[line_num] = anomaly
                else:
                    # Already detected by ML - add rule-based info
                    existing = anomaly_map[line_num]
                    # Combine detection methods
                    existing_method = existing.get('detection_method', '')
                    existing['detection_method'] = f"{existing_method}+rule_based"

                    # Add rule reasons if not already present
                    if 'reasons' in anomaly and 'rule_reasons' not in existing:
                        existing['rule_reasons'] = anomaly.get('reasons', [])

                    # Upgrade severity if higher
                    if self._compare_severity(anomaly.get('severity', 'medium'), existing.get('severity', 'medium')) > 0:
                        existing['severity'] = anomaly['severity']

                    # Update explanation to show multiple detection methods
                    existing['explanation'] = f"Multiple detection methods: {existing['detection_method']}"

            # Convert map to list (deduplicated)
            deduplicated_anomalies = list(anomaly_map.values())

            return {
                'anomalies': deduplicated_anomalies,
                'total_processed': len(lines)
            }
        except Exception as e:
            logger.error(f"❌ Error processing file {file_path}: {e}")
            return {'anomalies': [], 'total_processed': 0}

    def _compare_severity(self, sev1: str, sev2: str) -> int:
        """Compare two severity levels. Returns: 1 if sev1 > sev2, -1 if sev1 < sev2, 0 if equal"""
        severity_levels = {'low': 1, 'medium': 2, 'high': 3, 'critical': 4}
        level1 = severity_levels.get(sev1.lower(), 2)
        level2 = severity_levels.get(sev2.lower(), 2)
        if level1 > level2:
            return 1
        elif level1 < level2:
            return -1
        else:
            return 0
    
    def _discover_new_content(self, current_folder: Path) -> Dict[str, Dict]:
        """Discover new content in log files using line-level tracking"""
        new_content = defaultdict(lambda: {'lines': [], 'file_paths': []})
        
        for file_path in current_folder.glob("*.log"):
            file_key = str(file_path)
            last_position = self.file_positions.get(file_key, 0)
            
            try:
                current_size = file_path.stat().st_size
                
                # Check if file has new content
                if current_size > last_position:
                    # Read only new content
                    new_lines = self._read_new_lines(file_path, last_position)
                    
                    if new_lines:
                        # Extract protocol from filename
                        protocol = self._extract_protocol_from_filename(file_path.name)
                        
                        if protocol and protocol in self.isolation_forest_models:
                            new_content[protocol]['lines'].extend(new_lines)
                            if file_path not in new_content[protocol]['file_paths']:
                                new_content[protocol]['file_paths'].append(str(file_path))
                            
                            # Update position
                            self.file_positions[file_key] = current_size
                            logger.debug(f"📄 New content in {file_path.name}: {len(new_lines)} lines")
                
                elif current_size < last_position:
                    # File was truncated/rotated, reset position
                    logger.info(f"🔄 File {file_path.name} was rotated, resetting position")
                    self.file_positions[file_key] = 0
                    
            except Exception as e:
                logger.error(f"❌ Error checking {file_path}: {e}")
        
        return dict(new_content)
    
    def _read_new_lines(self, file_path: Path, last_position: int) -> List[str]:
        """Read only new lines from a file starting from last_position"""
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                # Seek to last position
                f.seek(last_position)
                
                # Read new lines
                new_lines = []
                for line in f:
                    line = line.strip()
                    if line and not line.startswith('#'):
                        new_lines.append(line)
                
                return new_lines
                
        except Exception as e:
            logger.error(f"❌ Error reading new lines from {file_path}: {e}")
            return []
    
    def _extract_protocol_from_filename(self, filename: str) -> str:
        """Extract protocol name from filename, removing timestamp suffixes"""
        # Remove extension first
        base_name = filename.replace('.log.gz', '').replace('.log', '')

        # Handle timestamped files in various formats:
        # - conn.12:00:00-13:00:00
        # - conn.00_00_00-01_00_00
        # - conn%3A12%3A00%3A00-13%3A00%3A00
        if '%3A' in base_name or ':' in base_name or '_' in base_name:
            parts = base_name.split('.')
            if len(parts) >= 2:
                # First part is the protocol
                protocol = parts[0].lower()
                logger.debug(f"Extracted protocol '{protocol}' from timestamped filename '{filename}'")
                return protocol

        # Simple filename without timestamp
        protocol = base_name.lower()
        logger.debug(f"Extracted protocol '{protocol}' from filename '{filename}'")
        return protocol
    
    def _process_protocol_content(self, protocol: str, content_data: Dict):
        """Process new content for a specific protocol"""
        try:
            lines = content_data['lines']
            file_paths = content_data['file_paths']
            
            if not lines:
                logger.warning(f"⚠️ No new lines found for {protocol}")
                return
            
            # Parse the new lines into DataFrame
            df = self._parse_lines_to_dataframe(lines, protocol)
            if df is None or df.empty:
                logger.warning(f"⚠️ No valid data parsed for {protocol}")
                return
            
            logger.info(f"📊 Processing {len(df)} new records for {protocol}")
            
            # Extract features
            X, feature_names = self._extract_features(df, protocol)
            if X is None or X.shape[0] == 0:
                logger.warning(f"⚠️ No features extracted for {protocol}")
                return
            
            # Apply ML detection
            ml_anomalies = self._apply_ml_detection(protocol, X, df, file_paths)
            
            # Apply rule-based detection
            rule_anomalies = self._apply_rule_based_detection(protocol, df, file_paths)
            
            # Combine and save results
            all_anomalies = ml_anomalies + rule_anomalies
            
            if all_anomalies:
                self._save_detailed_anomalies(protocol, all_anomalies, file_paths)
                self._write_to_live_log(all_anomalies)
                
                logger.info(f"🚨 {protocol.upper()}: {len(all_anomalies)} anomalies detected")
            else:
                logger.info(f"✅ {protocol.upper()}: No anomalies detected")
                
        except Exception as e:
            logger.error(f"❌ Error processing {protocol}: {e}")
    
    def _parse_lines_to_dataframe(self, lines: List[str], protocol: str) -> Optional[pd.DataFrame]:
        """Parse raw lines into DataFrame with proper field names"""
        try:
            # Get field names from metadata or use defaults
            field_names = self._get_field_names(protocol)
            
            if not field_names:
                logger.warning(f"⚠️ No field names available for {protocol}")
                return None
            
            # Parse lines into data
            data_lines = []
            for line in lines:
                if line and not line.startswith('#'):
                    parts = line.split('\t')
                    if len(parts) >= len(field_names):
                        data_lines.append(parts[:len(field_names)])
                    else:
                        # Pad with empty strings if line is too short
                        padded = parts + [''] * (len(field_names) - len(parts))
                        data_lines.append(padded)
            
            if not data_lines:
                return None
            
            # Create DataFrame
            df = pd.DataFrame(data_lines)
            if len(field_names) <= len(df.columns):
                df.columns = field_names[:len(df.columns)]
            return df
            
        except Exception as e:
            logger.error(f"❌ Error parsing lines for {protocol}: {e}")
            return None
    
    def _get_field_names(self, protocol: str) -> List[str]:
        """Get field names for a protocol from metadata or defaults"""
        try:
            # Try to get from database metadata first (NEW: primary source)
            if protocol in self.metadata:
                zeek_field_names = self.metadata[protocol].get('zeek_field_names')
                if zeek_field_names:
                    logger.info(f"✅ Using Zeek field names from database for {protocol}: {len(zeek_field_names)} fields")
                    return zeek_field_names

            # Fallback: Try to get from file metadata
            metadata_file = self.models_dir / protocol / 'metadata.json'
            if metadata_file.exists():
                with open(metadata_file, 'r') as f:
                    metadata = json.load(f)
                zeek_field_names = metadata.get('zeek_field_names') or metadata.get('field_names', [])
                if zeek_field_names:
                    logger.info(f"✅ Using field names from file metadata for {protocol}: {len(zeek_field_names)} fields")
                    return zeek_field_names
            
            # Fallback to common field names - COMPLETE MAPPING
            common_fields = {
                # Core protocols
                'conn': ['ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 'proto', 'service', 'duration', 'orig_bytes', 'resp_bytes', 'conn_state', 'local_orig', 'local_resp', 'missed_bytes', 'history', 'orig_pkts', 'orig_ip_bytes', 'resp_pkts', 'resp_ip_bytes', 'tunnel_parents'],
                'dns': ['ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 'proto', 'trans_id', 'rtt', 'query', 'qclass', 'qclass_name', 'qtype', 'qtype_name', 'rcode', 'rcode_name', 'AA', 'TC', 'RD', 'RA', 'Z', 'answers', 'TTLs', 'rejected'],
                'http': ['ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 'trans_depth', 'method', 'host', 'uri', 'referrer', 'user_agent', 'request_body_len', 'response_body_len', 'status_code', 'status_msg', 'info_code', 'info_msg', 'tags', 'username', 'password', 'proxied', 'orig_fuids', 'orig_filenames', 'orig_mime_types', 'resp_fuids', 'resp_filenames', 'resp_mime_types'],
                'ssl': ['ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 'version', 'cipher', 'curve', 'server_name', 'resumed', 'last_alert', 'next_protocol', 'established', 'cert_chain_fuids', 'client_cert_chain_fuids', 'subject', 'issuer', 'client_subject', 'client_issuer', 'san_dns', 'san_uri', 'san_email', 'san_ip', 'validity_not_before', 'validity_not_after'],
                'ssh': ['ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 'version', 'auth_success', 'auth_attempts', 'direction', 'client', 'server', 'cipher_alg', 'mac_alg', 'compression_alg', 'kex_alg', 'host_key_alg', 'host_key'],
                'smtp': ['ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 'trans_depth', 'helo', 'mailfrom', 'rcptto', 'date', 'from', 'to', 'reply_to', 'msg_id', 'in_reply_to', 'subject', 'x_originating_ip', 'first_received', 'second_received', 'last_reply', 'path', 'user_agent', 'tls', 'fuids', 'is_webmail'],
                
                # System and monitoring
                'stats': ['ts', 'peer', 'mem', 'pkts_proc', 'bytes_recv', 'pkts_dropped', 'pkts_link', 'pkt_lag', 'events_proc', 'events_queued', 'active_tcp_conns', 'active_udp_conns', 'active_icmp_conns', 'tcp_conns', 'udp_conns', 'icmp_conns', 'timers', 'active_timers', 'files', 'active_files', 'dns_requests', 'active_dns_requests', 'reassem_tcp_size', 'reassem_file_size', 'reassem_frag_size', 'reassem_unknown_size', 'mem_events', 'mem_connections', 'mem_timers', 'mem_dns_requests', 'mem_reassem_tcp', 'mem_reassem_file', 'mem_reassem_frag', 'mem_reassem_unknown'],
                'capture_loss': ['ts', 'ts_delta', 'peer', 'gaps', 'acks'],
                'analyzer': ['ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 'analyzer', 'message'],
                'telemetry': ['ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 'telemetry_type', 'telemetry_data'],
                'weird': ['ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 'name', 'addl', 'notice', 'peer'],
                'notice': ['ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 'fuid', 'file_mime_type', 'file_desc', 'proto', 'note', 'msg', 'sub', 'src', 'dst', 'p', 'n', 'peer_descr', 'actions', 'suppress_for', 'dropped', 'remote_location_country_code', 'remote_location_region', 'remote_location_city', 'remote_location_lat', 'remote_location_lon'],
                'dpd': ['ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 'proto', 'analyzer', 'failure_reason'],
                'stderr': ['ts', 'message'],
                
                # File and data protocols
                'files': ['ts', 'fuid', 'tx_hosts', 'rx_hosts', 'conn_uids', 'source', 'depth', 'analyzers', 'mime_type', 'filename', 'duration', 'local_orig', 'is_orig', 'seen_bytes', 'total_bytes', 'missing_bytes', 'overflow_bytes', 'timedout', 'parent_fuid', 'md5', 'sha1', 'sha256', 'extracted', 'extracted_cutoff', 'extracted_size'],
                'pe': ['ts', 'fuid', 'machine', 'compile_ts', 'os', 'subsystem', 'is_exe', 'is_64bit', 'uses_aslr', 'uses_dep', 'uses_code_integrity', 'uses_seh', 'has_import_table', 'has_export_table', 'has_cert_table', 'has_debug_data', 'section_names'],
                'x509': ['ts', 'fuid', 'serial', 'subject', 'issuer', 'not_valid_before', 'not_valid_after', 'key_alg', 'sig_alg', 'key_type', 'key_length', 'exponent', 'curve', 'san', 'basic_constraints_ca', 'basic_constraints_path_len'],
                'software': ['ts', 'host', 'software_type', 'name', 'version', 'unparsed_version', 'addl'],
                'known_hosts': ['ts', 'host', 'host_key_type', 'host_key', 'comment'],
                'known_certs': ['ts', 'host', 'port_num', 'subject', 'issuer_subject', 'cert_hash', 'san'],
                'known_services': ['ts', 'host', 'port_num', 'port_proto', 'service', 'addl'],
                
                # Network protocols
                'ftp': ['ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 'user', 'password', 'command', 'arg', 'mime_type', 'file_size', 'reply_code', 'reply_msg', 'data_channel_passive', 'data_channel_orig_h', 'data_channel_resp_h', 'data_channel_resp_p', 'cwd', 'reply_codes', 'reply_msgs'],
                'dhcp': ['ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 'client_addr', 'assigned_addr', 'lease_time', 'message_type'],
                'ntp': ['ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 'version', 'mode', 'stratum', 'poll', 'precision', 'root_delay', 'root_dispersion', 'ref_id', 'ref_time', 'orig_time', 'recv_time', 'xmit_time'],
                'sip': ['ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 'trans_depth', 'method', 'uri', 'date', 'request_from', 'request_to', 'response_from', 'response_to', 'call_id', 'seq', 'subject', 'request_path', 'response_path', 'user_agent', 'status_code', 'status_msg', 'warning', 'request_body_len', 'response_body_len'],
                'snmp': ['ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 'version', 'community', 'get_requests', 'get_bulk_requests', 'get_responses', 'set_requests', 'display_string'],
                'radius': ['ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 'username', 'mac', 'remote_ip', 'connect_info', 'reply_msg', 'result', 'ttl', 'logoff_time', 'policy_type', 'session_id'],
                'rdp': ['ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 'cookie', 'result', 'security_protocol', 'client_version', 'desktop_width', 'desktop_height', 'req_color_depth', 'cert_type', 'cert_count', 'cert_permanent', 'encryption_level', 'channel_count', 'channel_names'],
                'mqtt_connect': ['ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 'client_id', 'username', 'password', 'will_topic', 'will_message', 'will_qos', 'will_retain', 'keep_alive', 'clean_session'],
                'quic': ['ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 'version', 'client_version', 'udp_payload_size', 'server_name', 'alpn'],
                'websocket': ['ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 'key', 'origin', 'subprotocols', 'client_extensions', 'server_extensions'],
                'tunnel': ['ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 'tunnel_type', 'action', 'client', 'server', 'encrypted'],
                
                # Authentication and directory services
                'kerberos': ['ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 'request_type', 'client', 'service', 'success', 'error_msg', 'from', 'till', 'cipher', 'forwardable', 'renewable', 'client_cert_subject', 'client_cert_issuer', 'server_cert_subject', 'server_cert_issuer'],
                'ntlm': ['ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 'username', 'hostname', 'domainname', 'server_nb_computer_name', 'server_dns_computer_name', 'server_tree_name', 'success'],
                'ldap': ['ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 'message_id', 'opcode', 'result_code', 'result_msg', 'object', 'argument'],
                'ldap_search': ['ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 'message_id', 'scope', 'deref', 'attributes', 'base_object', 'filter', 'extensions'],
                
                # Database protocols
                'mysql': ['ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 'cmd', 'arg', 'success', 'rows', 'response_size'],
                
                # File sharing protocols
                'smb_files': ['ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 'fuid', 'action', 'path', 'name', 'size', 'prev_name', 'times_accessed', 'times_created', 'times_modified', 'times_changed'],
                'smb_mapping': ['ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 'path', 'service', 'native_file_system'],
                
                # Other protocols
                'ocsp': ['ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 'status_code', 'status_string', 'cert_status', 'revocation_time', 'revocation_reason', 'this_update', 'next_update', 'responder_id'],
                'socks': ['ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 'version', 'user', 'password', 'client_auth', 'status', 'request_host', 'request_port', 'bound_host', 'bound_port'],
                'syslog': ['ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 'facility', 'severity', 'message'],
                'loaded_scripts': ['ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 'name', 'version', 'description']
            }
            
            field_names = common_fields.get(protocol, [])
            if field_names:
                logger.info(f"✅ Using default field names for {protocol}: {len(field_names)} fields")
                return field_names
            else:
                logger.warning(f"⚠️ No field names available for {protocol}")
                return []
            
        except Exception as e:
            logger.error(f"❌ Error getting field names for {protocol}: {e}")
            return []
    
    def _extract_features(self, df: pd.DataFrame, protocol: str) -> Tuple[Optional[np.ndarray], List[str]]:
        """Extract features from DataFrame using the same method as training, robust to bad data and field mismatches"""
        try:
            # Try to get metadata from database first (loaded during initialization)
            metadata = None
            if protocol in self.metadata:
                metadata = self.metadata[protocol]
                logger.info(f"✅ Using metadata from database for {protocol}")
            else:
                # Fallback: Load metadata from file
                metadata_file = self.models_dir / protocol / 'metadata.json'
                if not metadata_file.exists():
                    logger.warning(f"⚠️ No metadata found for {protocol}, using generic feature extraction")
                    return self._extract_generic_features(df, protocol)
                with open(metadata_file, 'r') as f:
                    metadata = json.load(f)
                logger.info(f"✅ Using metadata from file for {protocol}")

            expected_features = metadata.get('feature_names', [])
            if not expected_features:
                logger.warning(f"⚠️ No feature names in metadata for {protocol}")
                return self._extract_generic_features(df, protocol)
            # Build feature matrix row by row, robustly
            feature_matrix = np.zeros((len(df), len(expected_features)))
            for feat_idx, feat_name in enumerate(expected_features):
                # Numeric feature
                if feat_name.startswith(f"{protocol}_numeric_"):
                    field = feat_name[len(f"{protocol}_numeric_"):]
                    if field in df.columns:
                        values = pd.to_numeric(df[field], errors='coerce').fillna(0).values
                        feature_matrix[:, feat_idx] = values
                    else:
                        feature_matrix[:, feat_idx] = 0
                # String length feature
                elif feat_name.startswith(f"{protocol}_strlen_"):
                    field = feat_name[len(f"{protocol}_strlen_"):]
                    if field in df.columns:
                        str_len = df[field].astype(str).str.len().fillna(0).values
                        feature_matrix[:, feat_idx] = str_len
                    else:
                        feature_matrix[:, feat_idx] = 0
                # Large transfer flag
                elif feat_name.startswith(f"{protocol}_large_transfer_"):
                    field = feat_name[len(f"{protocol}_large_transfer_"):]
                    if field in df.columns:
                        values = pd.to_numeric(df[field], errors='coerce').fillna(0)
                        large_flag = (values > 1_000_000_000).astype(int).values
                        feature_matrix[:, feat_idx] = large_flag
                    else:
                        feature_matrix[:, feat_idx] = 0
                # Fallback for missing/unknown features
                else:
                    feature_matrix[:, feat_idx] = 0
            # Final check: feature count must match scaler/model
            if protocol in self.scalers:
                scaler_n = self.scalers[protocol].mean_.shape[0]
                if feature_matrix.shape[1] != scaler_n:
                    logger.error(f"❌ Feature count mismatch for {protocol}: extracted {feature_matrix.shape[1]}, scaler expects {scaler_n}. Skipping.")
                    return None, []
            return feature_matrix, expected_features
        except Exception as e:
            logger.error(f"❌ Error extracting features for {protocol}: {e}")
            return None, []
    
    def _extract_generic_features(self, df: pd.DataFrame, protocol: str) -> Tuple[Optional[np.ndarray], List[str]]:
        """Fallback generic feature extraction with IP address handling"""
        try:
            features = []
            feature_names = []

            # Get IP columns from config
            ip_columns = self.config.get('feature_extraction', {}).get('ip_columns', ['id.orig_h', 'id.resp_h'])

            # Get configured features for this protocol from comprehensive_thresholds.json
            protocol_feature_fields = self.config.get('protocol_feature_fields', {})
            cols_to_process = protocol_feature_fields.get(protocol, None)

            # Determine which columns to process
            if cols_to_process is not None:
                # ✅ Protocol is configured - use specified fields
                logger.info(f"[{protocol}] ✅ Generic extraction using CONFIGURED fields from comprehensive_thresholds.json: {cols_to_process}")
            else:
                # ❌ Protocol NOT configured - SKIP (no fallback to ALL columns!)
                logger.warning(f"[{protocol}] ⚠️ Protocol NOT CONFIGURED in comprehensive_thresholds.json['protocol_feature_fields'] - SKIPPING detection")
                logger.info(f"[{protocol}] 💡 To detect this protocol, add '{protocol}': [...fields...] to comprehensive_thresholds.json['protocol_feature_fields']")
                return np.array([]), []

            # Process each column
            for col in cols_to_process:
                # Skip if column doesn't exist in dataframe
                if col not in df.columns:
                    logger.debug(f"[{protocol}] Configured field '{col}' not found in data, skipping")
                    continue
                if df[col].dtype in ['int64', 'float64']:
                    # Numeric column
                    features.append(df[col].fillna(0).values)
                    feature_names.append(f"{protocol}_numeric_{col}")
                elif col in ip_columns:
                    # IP address column - extract features
                    ip_features = self._extract_ip_features(df[col])
                    for i, feat in enumerate(ip_features):
                        features.append(feat)
                        feature_names.append(f"{protocol}_ip_{col}_feat_{i}")
                else:
                    # String column - extract features
                    features.append(df[col].astype(str).str.len().fillna(0).values)
                    feature_names.append(f"{protocol}_strlen_{col}")
                    
                    # Check for digits
                    features.append(df[col].astype(str).str.contains(r'\d').astype(int).fillna(0).values)
                    feature_names.append(f"{protocol}_has_digits_{col}")
                    
                    # Check for special characters
                    features.append(df[col].astype(str).str.contains(r'[^a-zA-Z0-9\s]').astype(int).fillna(0).values)
                    feature_names.append(f"{protocol}_has_special_{col}")
            
            if features:
                X = np.column_stack(features)
                return X, feature_names
            
            return None, []
            
        except Exception as e:
            logger.error(f"❌ Error in generic feature extraction: {e}")
            return None, []
    
    def _extract_ip_features(self, ip_series: pd.Series) -> List[np.ndarray]:
        """Extract features from IP addresses"""
        try:
            features = []
            
            # Convert to string and handle NaN
            ip_str = ip_series.astype(str)
            ip_str = ip_str.fillna('0.0.0.0')
            
            # Feature 1: Is private IP (0/1)
            is_private = ip_str.apply(lambda x: self._is_private_ip(x)).astype(int).values
            features.append(is_private)
            
            # Feature 2: IP version (4 or 6)
            ip_version = ip_str.apply(lambda x: self._get_ip_version(x)).values
            features.append(ip_version)
            
            # Feature 3: Has valid IP format (0/1)
            is_valid = ip_str.apply(lambda x: self._is_valid_ip(x)).astype(int).values
            features.append(is_valid)
            
            # Feature 4: IP string length
            ip_length = ip_str.str.len()
            ip_length = ip_length.fillna(0).values
            features.append(ip_length)
            
            return features
            
        except Exception as e:
            logger.error(f"❌ Error extracting IP features: {e}")
            # Return default features
            n = len(ip_series)
            return [np.zeros(n), np.ones(n) * 4, np.ones(n), np.zeros(n)]
    
    def _is_private_ip(self, ip_str: str) -> bool:
        """Check if IP is private"""
        try:
            if not self._is_valid_ip(ip_str):
                return False
            ip = ipaddress.ip_address(ip_str)
            return ip.is_private
        except:
            return False
    
    def _get_ip_version(self, ip_str: str) -> int:
        """Get IP version (4 or 6)"""
        try:
            if not self._is_valid_ip(ip_str):
                return 4
            ip = ipaddress.ip_address(ip_str)
            return ip.version
        except:
            return 4
    
    def _is_valid_ip(self, ip_str: str) -> bool:
        """Check if string is valid IP"""
        try:
            ipaddress.ip_address(ip_str)
            return True
        except:
            return False
    
    def _apply_ml_detection(self, protocol: str, X: np.ndarray, df: pd.DataFrame, file_paths: List[str]) -> List[Dict]:
        """Apply machine learning detection with false positive reduction"""
        anomalies = []
        
        try:
            # Scale features if scaler exists
            if protocol in self.scalers:
                X_scaled = self.scalers[protocol].transform(X)
            else:
                X_scaled = X
            
            # Apply Isolation Forest
            if protocol in self.isolation_forest_models:
                iso_scores = self.isolation_forest_models[protocol].score_samples(X_scaled)

                # Use fixed threshold from config (client's original approach)
                iso_threshold = self.ml_thresholds['isolation_forest']['anomaly_score_threshold']

                # DIAGNOSTIC: Log score statistics
                logger.info(f"🔍 {protocol.upper()} Isolation Forest Scores:")
                logger.info(f"   Min: {iso_scores.min():.4f}, Max: {iso_scores.max():.4f}, Mean: {iso_scores.mean():.4f}")
                logger.info(f"   Threshold: {iso_threshold:.4f}, Samples below threshold: {(iso_scores < iso_threshold).sum()}/{len(iso_scores)}")

                for idx, score in enumerate(iso_scores):
                    if score < iso_threshold:
                        row_data = df.iloc[idx].to_dict()
                        
                        # Apply false positive reduction
                        is_whitelisted, whitelist_reason = self._is_whitelisted(row_data, protocol)
                        is_benign, benign_reason = self._is_benign_query(row_data, protocol)
                        should_exclude, exclude_reason = self._should_auto_exclude(row_data, protocol)
                        
                        # Skip if auto-excluded
                        if should_exclude:
                            self.fp_stats['auto_excluded'] += 1
                            logger.debug(f"🔇 Auto-excluded {protocol} anomaly: {exclude_reason}")
                            continue
                        
                        # Create anomaly with false positive reduction info
                        anomaly = self._create_ml_anomaly(
                            protocol, df.iloc[idx], file_paths, 
                            'isolation_forest', score, idx
                        )
                        
                        # Add false positive reduction metadata
                        anomaly['fp_reduction'] = {
                            'is_whitelisted': is_whitelisted,
                            'whitelist_reason': whitelist_reason,
                            'is_benign_query': is_benign,
                            'benign_reason': benign_reason,
                            'should_exclude': should_exclude,
                            'exclude_reason': exclude_reason
                        }
                        
                        # Adjust severity if needed
                        original_severity = anomaly['severity']
                        adjusted_severity = self._adjust_severity(original_severity, row_data, protocol)
                        anomaly['severity'] = adjusted_severity
                        
                        if adjusted_severity != original_severity:
                            self.fp_stats['severity_adjusted'] += 1
                            anomaly['fp_reduction']['severity_adjusted'] = True
                            anomaly['fp_reduction']['original_severity'] = original_severity
                        
                        # Skip if whitelisted and configured to do so
                        if is_whitelisted and self.auto_exclusion.get('exclude_whitelisted_patterns', False):
                            self.fp_stats['whitelisted_anomalies'] += 1
                            logger.debug(f"🔇 Whitelisted {protocol} anomaly: {whitelist_reason}")
                            continue
                        
                        # Skip if benign query and configured to do so
                        if is_benign and self.auto_exclusion.get('exclude_whitelisted_patterns', False):
                            self.fp_stats['filtered_queries'] += 1
                            logger.debug(f"🔇 Filtered benign {protocol} query: {benign_reason}")
                            continue
                        
                        anomalies.append(anomaly)
            
            # Apply SLIPS One-Class SVM
            if protocol in self.slips_ocsvm_models:
                slips_scores = self.slips_ocsvm_models[protocol].score_samples(X_scaled)

                # Use fixed threshold from config (client's original approach)
                slips_threshold = self.ml_thresholds['slips_ocsvm']['anomaly_score_threshold']

                # DIAGNOSTIC: Log score statistics
                logger.info(f"🔍 {protocol.upper()} SLIPS OCSVM Scores:")
                logger.info(f"   Min: {slips_scores.min():.4f}, Max: {slips_scores.max():.4f}, Mean: {slips_scores.mean():.4f}")
                logger.info(f"   Threshold: {slips_threshold:.4f}, Samples below threshold: {(slips_scores < slips_threshold).sum()}/{len(slips_scores)}")

                for idx, score in enumerate(slips_scores):
                    if score < slips_threshold:
                        row_data = df.iloc[idx].to_dict()
                        
                        # Apply false positive reduction
                        is_whitelisted, whitelist_reason = self._is_whitelisted(row_data, protocol)
                        is_benign, benign_reason = self._is_benign_query(row_data, protocol)
                        should_exclude, exclude_reason = self._should_auto_exclude(row_data, protocol)
                        
                        # Skip if auto-excluded
                        if should_exclude:
                            self.fp_stats['auto_excluded'] += 1
                            logger.debug(f"🔇 Auto-excluded {protocol} anomaly: {exclude_reason}")
                            continue
                        
                        # Create anomaly with false positive reduction info
                        anomaly = self._create_ml_anomaly(
                            protocol, df.iloc[idx], file_paths, 
                            'slips_ocsvm', score, idx
                        )
                        
                        # Add false positive reduction metadata
                        anomaly['fp_reduction'] = {
                            'is_whitelisted': is_whitelisted,
                            'whitelist_reason': whitelist_reason,
                            'is_benign_query': is_benign,
                            'benign_reason': benign_reason,
                            'should_exclude': should_exclude,
                            'exclude_reason': exclude_reason
                        }
                        
                        # Adjust severity if needed
                        original_severity = anomaly['severity']
                        adjusted_severity = self._adjust_severity(original_severity, row_data, protocol)
                        anomaly['severity'] = adjusted_severity
                        
                        if adjusted_severity != original_severity:
                            self.fp_stats['severity_adjusted'] += 1
                            anomaly['fp_reduction']['severity_adjusted'] = True
                            anomaly['fp_reduction']['original_severity'] = original_severity
                        
                        # Skip if whitelisted and configured to do so
                        if is_whitelisted and self.auto_exclusion.get('exclude_whitelisted_patterns', False):
                            self.fp_stats['whitelisted_anomalies'] += 1
                            logger.debug(f"🔇 Whitelisted {protocol} anomaly: {whitelist_reason}")
                            continue
                        
                        # Skip if benign query and configured to do so
                        if is_benign and self.auto_exclusion.get('exclude_whitelisted_patterns', False):
                            self.fp_stats['filtered_queries'] += 1
                            logger.debug(f"🔇 Filtered benign {protocol} query: {benign_reason}")
                            continue
                        
                        anomalies.append(anomaly)
            
        except Exception as e:
            logger.error(f"❌ Error in ML detection for {protocol}: {e}")
        
        return anomalies
    
    def _create_ml_anomaly(self, protocol: str, row: pd.Series, file_paths: List[str], 
                          model: str, score: float, idx: int) -> Dict:
        """Create ML anomaly record"""
        # Find which file this record came from
        file_path = row.attrs.get('file_path', file_paths[0] if file_paths else 'unknown')
        
        try:
            threshold = self.ml_thresholds[model.replace('_', '')]['anomaly_score_threshold']
        except KeyError:
            threshold = -0.1  # Default threshold
        
        return {
            'protocol': protocol,
            'file': file_path,
            'line': idx + 1,  # Approximate line number
            'fields': row.to_dict(),
            'detection_method': 'ml',
            'model': model,
            'score': float(score),
            'severity': self._determine_ml_severity(score, model),
            'timestamp': datetime.now().isoformat(),
            'explanation': f"ML model {model} detected anomaly with score {score:.4f}",
            'threshold': threshold
        }
    
    def _determine_ml_severity(self, score: float, model: str) -> str:
        """Determine severity based on ML score"""
        try:
            if model == 'isolation_forest':
                threshold = self.ml_thresholds['isolation_forest']['high_severity_threshold']
            elif model == 'slips_ocsvm':
                threshold = self.ml_thresholds['slips_ocsvm']['high_severity_threshold']
            else:
                # Default threshold for unknown models
                threshold = -0.3
            
            if score < threshold:
                return 'high'
            else:
                return 'medium'
        except KeyError as e:
            logger.warning(f"⚠️ Missing threshold for model {model}: {e}")
            return 'medium'
    
    def _apply_rule_based_detection(self, protocol: str, df: pd.DataFrame, file_paths: List[str]) -> List[Dict]:
        """Apply hardcoded rule-based detection"""
        anomalies = []

        try:
            if protocol == 'conn':
                anomalies.extend(self._detect_conn_anomalies(df, file_paths))
            elif protocol == 'dns':
                anomalies.extend(self._detect_dns_anomalies(df, file_paths))
            elif protocol == 'http':
                anomalies.extend(self._detect_http_anomalies(df, file_paths))
            elif protocol == 'ssl':
                anomalies.extend(self._detect_ssl_anomalies(df, file_paths))
            elif protocol == 'ssh':
                anomalies.extend(self._detect_ssh_anomalies(df, file_paths))
            else:
                # Generic detection for other protocols
                anomalies.extend(self._detect_generic_anomalies(df, file_paths, protocol))

        except Exception as e:
            logger.error(f"❌ Error in rule-based detection for {protocol}: {e}")

        return anomalies

    def _apply_yaml_rules(self, protocol: str, df: pd.DataFrame, file_paths: List[str]) -> List[Dict]:
        """Apply rules from rules.yaml to dataframe"""
        anomalies = []

        try:
            # Filter rules for this protocol
            protocol_rules = [r for r in self.rules
                            if r.get('enabled', True)
                            and protocol.lower() in [p.lower() for p in r.get('protocols', [])]]

            if not protocol_rules:
                logger.debug(f"No YAML rules found for protocol: {protocol}")
                return []

            logger.info(f"🔍 Applying {len(protocol_rules)} YAML rules for {protocol}")

            for rule in protocol_rules:
                rule_id = rule.get('id', 'unknown')
                rule_type = rule.get('type', 'row')

                if rule_type == 'row':
                    # Row-based rules: check conditions on each row
                    conditions = rule.get('where', [])
                    if not conditions:
                        continue

                    for idx, row in df.iterrows():
                        if self._check_rule_conditions(row, conditions):
                            anomaly = self._create_rule_anomaly(
                                protocol, row, file_paths,
                                reasons=[f"Rule '{rule_id}' triggered"],
                                actual_values={},
                                threshold_values={},
                                idx=idx,
                                severity=rule.get('severity', 'medium')
                            )
                            anomalies.append(anomaly)

                elif rule_type == 'builtin':
                    # Builtin rules are handled separately (would need state tracking)
                    logger.debug(f"Builtin rule '{rule_id}' requires state tracking - skipping in basic detection")

            logger.info(f"✅ YAML rules detected {len(anomalies)} anomalies for {protocol}")

        except Exception as e:
            logger.error(f"❌ Error applying YAML rules for {protocol}: {e}")

        return anomalies

    def _check_rule_conditions(self, row: pd.Series, conditions: list) -> bool:
        """Check if row matches all rule conditions"""
        try:
            for cond in conditions:
                col = cond.get('col')
                op = cond.get('op')
                value = cond.get('value')

                if col not in row or pd.isna(row[col]):
                    return False

                row_val = row[col]

                # Convert types if needed
                try:
                    if isinstance(value, (int, float)):
                        row_val = float(row_val)
                    elif isinstance(value, str):
                        row_val = str(row_val)
                except:
                    return False

                # Apply operator
                if op == '>=':
                    if not (row_val >= value):
                        return False
                elif op == '>':
                    if not (row_val > value):
                        return False
                elif op == '<=':
                    if not (row_val <= value):
                        return False
                elif op == '<':
                    if not (row_val < value):
                        return False
                elif op == '==':
                    if not (row_val == value):
                        return False
                elif op == '!=':
                    if not (row_val != value):
                        return False
                elif op == 'in':
                    if row_val not in value:
                        return False
                elif op == 'not_in':
                    if row_val in value:
                        return False
                elif op == 'contains':
                    # Case-sensitive substring check
                    if str(value) not in str(row_val):
                        return False
                elif op == 'icontains':
                    # Case-insensitive substring check
                    if str(value).lower() not in str(row_val).lower():
                        return False
                elif op == 'startswith':
                    # Check if string starts with value
                    if not str(row_val).startswith(str(value)):
                        return False
                elif op == 'endswith':
                    # Check if string ends with value
                    if not str(row_val).endswith(str(value)):
                        return False
                elif op == 'is_private_ip':
                    # Check if IP is private
                    try:
                        import ipaddress
                        ip = ipaddress.ip_address(str(row_val))
                        is_private = ip.is_private
                        if value and not is_private:
                            return False
                        elif not value and is_private:
                            return False
                    except:
                        return False
                elif op == 'in_cidrs':
                    # Check if IP is in CIDR ranges
                    try:
                        import ipaddress
                        ip = ipaddress.ip_address(str(row_val))
                        in_range = False
                        for cidr in value:
                            network = ipaddress.ip_network(cidr, strict=False)
                            if ip in network:
                                in_range = True
                                break
                        if not in_range:
                            return False
                    except:
                        return False
                elif op == 'entropy_gt':
                    # Check if string entropy is greater than threshold
                    try:
                        import math
                        from collections import Counter
                        string_val = str(row_val)
                        if not string_val:
                            return False
                        counter = Counter(string_val)
                        length = len(string_val)
                        entropy = -sum((count/length) * math.log2(count/length) for count in counter.values())
                        if not (entropy > value):
                            return False
                    except:
                        return False
                elif op == 'regex':
                    # Regex pattern matching
                    try:
                        import re
                        if not re.search(str(value), str(row_val)):
                            return False
                    except:
                        return False
                else:
                    logger.warning(f"Unknown operator: {op}")
                    return False

            return True  # All conditions passed

        except Exception as e:
            logger.debug(f"Error checking rule conditions: {e}")
            return False
    
    def _detect_conn_anomalies(self, df: pd.DataFrame, file_paths: List[str]) -> List[Dict]:
        """Detect connection anomalies with false positive reduction"""
        anomalies = []
        thresholds = self._get_protocol_thresholds('conn')
        
        for idx, row in df.iterrows():
            row_data = row.to_dict()
            
            # Apply false positive reduction checks
            is_whitelisted, whitelist_reason = self._is_whitelisted(row_data, 'conn')
            should_exclude, exclude_reason = self._should_auto_exclude(row_data, 'conn')
            
            # Skip if auto-excluded
            if should_exclude:
                self.fp_stats['auto_excluded'] += 1
                logger.debug(f"🔇 Auto-excluded conn anomaly: {exclude_reason}")
                continue
            
            reasons = []
            actual_values = {}
            threshold_values = {}
            
            # Check duration
            if 'duration' in row and pd.notna(row['duration']):
                try:
                    duration = float(row['duration'])
                    if duration > thresholds['long_connection_seconds']:
                        reasons.append('long_connection')
                        actual_values['duration'] = duration
                        threshold_values['duration'] = thresholds['long_connection_seconds']
                except:
                    pass
            
            # Check data transfer
            if 'orig_bytes' in row and 'resp_bytes' in row:
                try:
                    orig_bytes = float(row['orig_bytes']) if pd.notna(row['orig_bytes']) else 0
                    resp_bytes = float(row['resp_bytes']) if pd.notna(row['resp_bytes']) else 0
                    total_bytes = orig_bytes + resp_bytes
                    
                    if total_bytes > thresholds['high_data_transfer_bytes']:
                        reasons.append('high_data_transfer')
                        actual_values['total_bytes'] = total_bytes
                        threshold_values['total_bytes'] = thresholds['high_data_transfer_bytes']
                        
                    # Check data exfiltration
                    if orig_bytes > 0 and resp_bytes > 0:
                        ratio = orig_bytes / resp_bytes
                        if ratio > thresholds['data_exfiltration_ratio']:
                            reasons.append('data_exfiltration')
                            actual_values['ratio'] = ratio
                            threshold_values['ratio'] = thresholds['data_exfiltration_ratio']
                except:
                    pass
            
            if reasons:
                # Skip if whitelisted and configured to do so
                if is_whitelisted and self.auto_exclusion.get('exclude_whitelisted_patterns', False):
                    self.fp_stats['whitelisted_anomalies'] += 1
                    logger.debug(f"🔇 Whitelisted conn anomaly: {whitelist_reason}")
                    continue
                
                anomaly = self._create_rule_anomaly(
                    'conn', row, file_paths, reasons, actual_values, threshold_values, idx
                )
                
                # Add false positive reduction metadata
                anomaly['fp_reduction'] = {
                    'is_whitelisted': is_whitelisted,
                    'whitelist_reason': whitelist_reason,
                    'should_exclude': should_exclude,
                    'exclude_reason': exclude_reason
                }
                
                # Adjust severity if needed
                original_severity = anomaly['severity']
                adjusted_severity = self._adjust_severity(original_severity, row_data, 'conn')
                anomaly['severity'] = adjusted_severity
                
                if adjusted_severity != original_severity:
                    self.fp_stats['severity_adjusted'] += 1
                    anomaly['fp_reduction']['severity_adjusted'] = True
                    anomaly['fp_reduction']['original_severity'] = original_severity
                
                anomalies.append(anomaly)
        
        return anomalies
    
    def _detect_dns_anomalies(self, df: pd.DataFrame, file_paths: List[str]) -> List[Dict]:
        """Detect DNS anomalies with false positive reduction"""
        anomalies = []
        thresholds = self._get_protocol_thresholds('dns')
        
        for idx, row in df.iterrows():
            row_data = row.to_dict()
            
            # Apply false positive reduction checks
            is_whitelisted, whitelist_reason = self._is_whitelisted(row_data, 'dns')
            is_benign, benign_reason = self._is_benign_query(row_data, 'dns')
            should_exclude, exclude_reason = self._should_auto_exclude(row_data, 'dns')
            
            # Skip if auto-excluded
            if should_exclude:
                self.fp_stats['auto_excluded'] += 1
                logger.debug(f"🔇 Auto-excluded dns anomaly: {exclude_reason}")
                continue
            
            # Skip if benign query and configured to do so
            if is_benign and self.auto_exclusion.get('exclude_whitelisted_patterns', False):
                self.fp_stats['filtered_queries'] += 1
                logger.debug(f"🔇 Filtered benign dns query: {benign_reason}")
                continue
            
            reasons = []
            actual_values = {}
            threshold_values = {}
            
            # Check query length
            if 'query' in row and pd.notna(row['query']):
                query = str(row['query'])
                if len(query) > thresholds['dns_tunneling_threshold']:
                    reasons.append('dns_tunneling')
                    actual_values['query_length'] = len(query)
                    threshold_values['query_length'] = thresholds['dns_tunneling_threshold']
                
                # Check entropy
                entropy = self._calculate_entropy(query)
                if entropy > thresholds['dga_entropy_threshold']:
                    reasons.append('high_entropy')
                    actual_values['entropy'] = entropy
                    threshold_values['entropy'] = thresholds['dga_entropy_threshold']
            
            if reasons:
                # Skip if whitelisted and configured to do so
                if is_whitelisted and self.auto_exclusion.get('exclude_whitelisted_patterns', False):
                    self.fp_stats['whitelisted_anomalies'] += 1
                    logger.debug(f"🔇 Whitelisted dns anomaly: {whitelist_reason}")
                    continue
                
                anomaly = self._create_rule_anomaly(
                    'dns', row, file_paths, reasons, actual_values, threshold_values, idx
                )
                
                # Add false positive reduction metadata
                anomaly['fp_reduction'] = {
                    'is_whitelisted': is_whitelisted,
                    'whitelist_reason': whitelist_reason,
                    'is_benign_query': is_benign,
                    'benign_reason': benign_reason,
                    'should_exclude': should_exclude,
                    'exclude_reason': exclude_reason
                }
                
                # Adjust severity if needed
                original_severity = anomaly['severity']
                adjusted_severity = self._adjust_severity(original_severity, row_data, 'dns')
                anomaly['severity'] = adjusted_severity
                
                if adjusted_severity != original_severity:
                    self.fp_stats['severity_adjusted'] += 1
                    anomaly['fp_reduction']['severity_adjusted'] = True
                    anomaly['fp_reduction']['original_severity'] = original_severity
                
                anomalies.append(anomaly)
        
        return anomalies
    
    def _detect_http_anomalies(self, df: pd.DataFrame, file_paths: List[str]) -> List[Dict]:
        """Detect HTTP anomalies"""
        anomalies = []
        thresholds = self.thresholds['http']
        
        for idx, row in df.iterrows():
            reasons = []
            actual_values = {}
            threshold_values = {}
            
            # Check HTTP method
            if 'method' in row and pd.notna(row['method']):
                method = str(row['method']).upper()
                if method in thresholds['weird_methods']:
                    reasons.append('weird_method')
                    actual_values['method'] = method
                    threshold_values['method'] = 'Standard methods (GET, POST)'
            
            # Check URI
            if 'uri' in row and pd.notna(row['uri']):
                uri = str(row['uri']).lower()
                for suspicious_uri in thresholds['suspicious_uris']:
                    if suspicious_uri in uri:
                        reasons.append('suspicious_uri')
                        actual_values['uri'] = uri
                        threshold_values['uri'] = f'Contains {suspicious_uri}'
                        break
            
            if reasons:
                anomaly = self._create_rule_anomaly(
                    'http', row, file_paths, reasons, actual_values, threshold_values, idx
                )
                anomalies.append(anomaly)
        
        return anomalies
    
    def _detect_ssl_anomalies(self, df: pd.DataFrame, file_paths: List[str]) -> List[Dict]:
        """Detect SSL anomalies"""
        anomalies = []
        thresholds = self.thresholds['ssl']
        
        for idx, row in df.iterrows():
            reasons = []
            actual_values = {}
            threshold_values = {}
            
            # Check for self-signed certificates
            if 'subject' in row and 'issuer' in row:
                if pd.notna(row['subject']) and pd.notna(row['issuer']):
                    if str(row['subject']) == str(row['issuer']):
                        reasons.append('self_signed')
                        actual_values['subject'] = str(row['subject'])
                        actual_values['issuer'] = str(row['issuer'])
                        threshold_values['certificate'] = 'Subject should not equal issuer'
            
            if reasons:
                anomaly = self._create_rule_anomaly(
                    'ssl', row, file_paths, reasons, actual_values, threshold_values, idx
                )
                anomalies.append(anomaly)
        
        return anomalies
    
    def _detect_ssh_anomalies(self, df: pd.DataFrame, file_paths: List[str]) -> List[Dict]:
        """Detect SSH anomalies"""
        anomalies = []
        thresholds = self.thresholds['ssh']
        
        for idx, row in df.iterrows():
            reasons = []
            actual_values = {}
            threshold_values = {}
            
            # Check for authentication failures
            if 'auth_success' in row and pd.notna(row['auth_success']):
                if str(row['auth_success']).lower() == 'false':
                    reasons.append('auth_failure')
                    actual_values['auth_success'] = str(row['auth_success'])
                    threshold_values['auth_success'] = 'Should be true'
            
            if reasons:
                anomaly = self._create_rule_anomaly(
                    'ssh', row, file_paths, reasons, actual_values, threshold_values, idx
                )
                anomalies.append(anomaly)
        
        return anomalies
    
    def _detect_generic_anomalies(self, df: pd.DataFrame, file_paths: List[str], protocol: str) -> List[Dict]:
        """Detect generic anomalies for other protocols"""
        anomalies = []
        # Use high_entropy_fields from config
        high_entropy_fields = self.config.get('high_entropy_fields', {}).get(protocol, [])
        if not high_entropy_fields:
            return anomalies  # Skip if no fields specified
        for idx, row in df.iterrows():
            reasons = []
            actual_values = {}
            threshold_values = {}
            # Check for high entropy only in specified fields
            for col in high_entropy_fields:
                if col in row and pd.notna(row[col]) and isinstance(row[col], str):
                    entropy = self._calculate_entropy(str(row[col]))
                    if entropy > 3.5:  # High entropy threshold (can be made protocol-specific if needed)
                        reasons.append('high_entropy')
                        actual_values[col] = entropy
                        threshold_values[col] = 3.5
                        break
            if reasons:
                anomaly = self._create_rule_anomaly(
                    protocol, row, file_paths, reasons, actual_values, threshold_values, idx
                )
                anomalies.append(anomaly)
        return anomalies
    
    def _create_rule_anomaly(self, protocol: str, row: pd.Series, file_paths: List[str],
                           reasons: List[str], actual_values: Dict, threshold_values: Dict, idx: int,
                           severity: str = None) -> Dict:
        """Create rule-based anomaly record"""
        file_path = row.attrs.get('file_path', file_paths[0] if file_paths else 'unknown')

        # Create explanation
        explanation_parts = []
        for reason in reasons:
            if reason in self.interpretation_guidelines.get(protocol, {}):
                template = self.interpretation_guidelines[protocol][reason]
                try:
                    explanation = template.format(**actual_values)
                    explanation_parts.append(explanation)
                except:
                    explanation_parts.append(f"Rule violation: {reason}")
            else:
                explanation_parts.append(f"Rule violation: {reason}")

        explanation = "; ".join(explanation_parts)

        # Use provided severity or default logic
        if severity is None:
            severity = 'high' if len(reasons) > 1 else 'medium'

        return {
            'protocol': protocol,
            'file': file_path,
            'line': idx + 1,
            'fields': row.to_dict(),
            'detection_method': 'rule_based',
            'reasons': reasons,
            'severity': severity,
            'timestamp': datetime.now().isoformat(),
            'explanation': explanation,
            'actual_values': actual_values,
            'threshold_values': threshold_values
        }
    
    def _calculate_entropy(self, text: str) -> float:
        """Calculate Shannon entropy of a string"""
        if not text:
            return 0.0
        
        # Count character frequencies
        char_counts = {}
        for char in text:
            char_counts[char] = char_counts.get(char, 0) + 1
        
        # Calculate entropy
        length = len(text)
        entropy = 0.0
        
        for count in char_counts.values():
            probability = count / length
            if probability > 0:
                entropy -= probability * np.log2(probability)
        
        return entropy
    
    def _save_detailed_anomalies(self, protocol: str, anomalies: List[Dict], file_paths: List[str]):
        """Save detailed anomalies to database (primary) and file (backup)"""
        timestamp_now = datetime.now()

        # Primary: Save to database
        try:
            for anomaly in anomalies:
                # Prepare details with matched_rules inside
                details_dict = dict(anomaly)
                details_dict['matched_rules'] = anomaly.get('reasons', [])

                # Extract and validate IP addresses
                fields = anomaly.get('fields', {})
                source_ip = fields.get('id.orig_h') or fields.get('orig_h')
                dest_ip = fields.get('id.resp_h') or fields.get('resp_h')

                # Validate - BOTH must be valid (client needs both for frontend)
                valid_source_ip = source_ip and self._is_valid_ip(source_ip)
                valid_dest_ip = dest_ip and self._is_valid_ip(dest_ip)

                # Skip if EITHER IP is missing or invalid (following client's original approach)
                if not valid_source_ip or not valid_dest_ip:
                    logger.debug(f"Skipping heuristic anomaly - need both valid IPs (source: '{source_ip}', dest: '{dest_ip}')")
                    continue  # Skip this anomaly

                self.db.insert_heuristic_detection(
                    detection_type=anomaly.get('detection_method', 'unknown'),
                    timestamp=timestamp_now,
                    source_ip=source_ip,
                    dest_ip=dest_ip,
                    protocol=protocol,
                    severity=anomaly.get('severity', 'medium'),
                    details=details_dict  # Full anomaly details with matched_rules in JSONB
                )
            logger.info(f"✅ Saved {len(anomalies)} detailed anomalies to database")
        except Exception as e:
            logger.error(f"❌ Error saving detailed anomalies to database: {e}")

        # Backup: Save to file for debugging
        try:
            timestamp_str = timestamp_now.strftime("%Y%m%d_%H%M%S")
            filename = f"detailed_live_anomalies_{protocol}_{timestamp_str}.json"
            filepath = self.results_dir / filename

            with open(filepath, 'w') as f:
                json.dump({
                    'protocol': protocol,
                    'timestamp': timestamp_str,
                    'files_processed': file_paths,
                    'total_anomalies': len(anomalies),
                    'anomalies': anomalies
                }, f, indent=2, default=str)

            logger.debug(f"💾 Backup saved to: {filepath}")

        except Exception as e:
            logger.warning(f"⚠️  Could not save backup file: {e}")
    
    def _is_valid_ip(self, ip_str: str) -> bool:
        """Check if string is a valid IP address"""
        try:
            import ipaddress
            ipaddress.ip_address(ip_str)
            return True
        except (ValueError, AttributeError):
            return False

    def _write_to_live_log(self, anomalies: List[Dict]):
        """Write anomalies to PostgreSQL database"""
        try:
            timestamp = datetime.now()

            for anomaly in anomalies:
                # Extract IP addresses from fields dict (for ML anomalies) or top level (for rule-based)
                fields = anomaly.get('fields', {})
                source_ip = anomaly.get('src_ip') or fields.get('id.orig_h') or fields.get('orig_h')
                dest_ip = anomaly.get('dst_ip') or fields.get('id.resp_h') or fields.get('resp_h')
                source_port = anomaly.get('src_port') or fields.get('id.orig_p') or fields.get('orig_p')
                dest_port = anomaly.get('dst_port') or fields.get('id.resp_p') or fields.get('resp_p')

                # Validate IP addresses - skip if invalid
                if source_ip and not self._is_valid_ip(source_ip):
                    logger.warning(f"⚠️ Invalid source_ip '{source_ip}' - skipping anomaly. Fields: {list(fields.keys())[:5]}")
                    continue
                if dest_ip and not self._is_valid_ip(dest_ip):
                    logger.warning(f"⚠️ Invalid dest_ip '{dest_ip}' - skipping anomaly")
                    continue

                # Insert anomaly into database
                self.db.insert_anomaly(
                    timestamp=timestamp,
                    protocol=anomaly.get('protocol', 'unknown'),
                    detection_method=anomaly.get('detection_method', 'ml'),
                    severity=anomaly.get('severity', 'medium'),
                    source_ip=source_ip,
                    dest_ip=dest_ip,
                    source_port=int(source_port) if source_port and str(source_port).isdigit() else None,
                    dest_port=int(dest_port) if dest_port and str(dest_port).isdigit() else None,
                    anomaly_type=anomaly.get('anomaly_type', 'unknown'),
                    if_score=anomaly.get('if_score'),
                    slips_score=anomaly.get('slips_score'),
                    explanation=anomaly.get('explanation'),
                    raw_log_data=anomaly  # Store full anomaly as JSONB
                )

            logger.info(f"✅ Saved {len(anomalies)} anomalies to database")

        except Exception as e:
            logger.error(f"❌ Error saving anomalies to database: {e}")
            # Fallback to file logging if database fails
            self._write_to_live_log_file_fallback(anomalies)

    def _write_to_live_log_file_fallback(self, anomalies: List[Dict]):
        """Fallback: Write to file if database fails"""
        try:
            with self._live_log_lock:
                timestamp = datetime.now().isoformat()
                with open(self.live_log_path, 'a', encoding='utf-8') as f:
                    for anomaly in anomalies:
                        log_entry = {'timestamp': timestamp, 'anomaly': anomaly}
                        f.write(json.dumps(log_entry) + '\n')
                logger.warning("⚠️  Anomalies saved to file (database unavailable)")
        except Exception as e:
            logger.error(f"❌ Fallback file logging failed: {e}")
    
    def _rotate_live_log(self):
        """Rotate the live anomalies log file"""
        try:
            logger.info(f"🔄 Rotating live log (current size: {self.live_log_path.stat().st_size / (1024*1024):.1f}MB)")
            
            # Remove oldest backup if we have too many
            for i in range(self.max_log_files - 1, 0, -1):
                old_file = self.results_dir / f'live_anomalies.log.{i}'
                if old_file.exists():
                    if i == self.max_log_files - 1:
                        # Remove the oldest
                        old_file.unlink()
                    else:
                        # Move to next number
                        new_file = self.results_dir / f'live_anomalies.log.{i + 1}'
                        old_file.rename(new_file)
            
            # Move current log to .1
            backup_file = self.results_dir / 'live_anomalies.log.1'
            if self.live_log_path.exists():
                self.live_log_path.rename(backup_file)
            
            logger.info("✅ Live log rotation completed")
            
        except Exception as e:
            logger.error(f"❌ Error rotating live log: {e}")

    def _is_whitelisted(self, data: Dict, protocol: str) -> Tuple[bool, str]:
        """
        Check if data should be whitelisted based on IP, domain, service, or user agent
        Returns: (is_whitelisted, reason)
        """
        # Check trusted IPs
        for ip_field in ['id.orig_h', 'id.resp_h', 'orig_h', 'resp_h']:
            if ip_field in data:
                ip = str(data[ip_field])
                if ip in self.whitelists.get('trusted_ips', []):
                    return True, f"Trusted IP: {ip}"
        
        # Check trusted domains (DNS, HTTP, SSL)
        for domain_field in ['query', 'host', 'server_name']:
            if domain_field in data:
                domain = str(data[domain_field]).lower()
                for trusted_domain in self.whitelists.get('trusted_domains', []):
                    if trusted_domain.startswith('*.'):
                        pattern = trusted_domain[2:]  # Remove '*.'
                        if domain.endswith(pattern):
                            return True, f"Trusted domain pattern: {trusted_domain}"
                    elif domain == trusted_domain:
                        return True, f"Trusted domain: {trusted_domain}"
        
        # Check trusted services
        for service_field in ['service', 'proto']:
            if service_field in data:
                service = str(data[service_field]).lower()
                if service in self.whitelists.get('trusted_services', []):
                    return True, f"Trusted service: {service}"
        
        # Check trusted user agents (HTTP)
        if 'user_agent' in data:
            ua = str(data['user_agent'])
            for trusted_ua in self.whitelists.get('trusted_user_agents', []):
                if trusted_ua in ua:
                    return True, f"Trusted user agent pattern: {trusted_ua}"
        
        return False, ""
    
    def _is_benign_query(self, data: Dict, protocol: str) -> Tuple[bool, str]:
        """
        Check if query/data matches benign patterns that should be filtered
        Returns: (is_benign, reason)
        """
        if protocol == 'dns' and 'query' in data:
            query = str(data['query']).lower()
            for pattern in self.query_filters.get('dns_benign_patterns', []):
                if pattern.startswith('*.'):
                    pattern_suffix = pattern[2:]
                    if query.endswith(pattern_suffix):
                        return True, f"Benign DNS pattern: {pattern}"
                elif pattern in query:
                    return True, f"Benign DNS pattern: {pattern}"
        
        elif protocol == 'http' and 'uri' in data:
            uri = str(data['uri']).lower()
            for pattern in self.query_filters.get('http_benign_patterns', []):
                if pattern in uri:
                    return True, f"Benign HTTP pattern: {pattern}"
        
        elif protocol == 'ssl' and 'server_name' in data:
            server_name = str(data['server_name']).lower()
            for pattern in self.query_filters.get('ssl_benign_patterns', []):
                if pattern.startswith('*.'):
                    pattern_suffix = pattern[2:]
                    if server_name.endswith(pattern_suffix):
                        return True, f"Benign SSL pattern: {pattern}"
        
        return False, ""
    
    def _should_auto_exclude(self, data: Dict, protocol: str) -> Tuple[bool, str]:
        """
        Check if data should be automatically excluded based on auto_exclusion rules
        Returns: (should_exclude, reason)
        """
        if not self.auto_exclusion.get('enabled', False):
            return False, ""
        
        # Exclude private IPs
        if self.auto_exclusion.get('exclude_private_ips', False):
            for ip_field in ['id.orig_h', 'id.resp_h', 'orig_h', 'resp_h']:
                if ip_field in data:
                    try:
                        ip = ipaddress.ip_address(str(data[ip_field]))
                        if ip.is_private:
                            return True, f"Private IP: {ip}"
                    except ValueError:
                        pass
        
        # Exclude localhost
        if self.auto_exclusion.get('exclude_localhost', False):
            for ip_field in ['id.orig_h', 'id.resp_h', 'orig_h', 'resp_h']:
                if ip_field in data:
                    ip = str(data[ip_field])
                    if ip in ['127.0.0.1', '::1', 'localhost']:
                        return True, f"Localhost: {ip}"
        
        # Exclude common ports
        if self.auto_exclusion.get('exclude_common_ports', False):
            common_ports = self.auto_exclusion.get('exclude_common_ports', [])
            for port_field in ['id.orig_p', 'id.resp_p', 'orig_p', 'resp_p']:
                if port_field in data:
                    try:
                        port = int(data[port_field])
                        if port in common_ports:
                            return True, f"Common port: {port}"
                    except (ValueError, TypeError):
                        pass
        
        return False, ""
    
    def _adjust_severity(self, severity: str, data: Dict, protocol: str) -> str:
        """
        Adjust severity based on whitelisting and other factors
        """
        if not self.severity_adjustment.get('reduce_severity_for_whitelisted', False):
            return severity
        
        # Check if this should have reduced severity
        should_reduce = False
        
        # Reduce severity for whitelisted items
        is_whitelisted, _ = self._is_whitelisted(data, protocol)
        if is_whitelisted and self.severity_adjustment.get('reduce_severity_for_whitelisted', False):
            should_reduce = True
        
        # Reduce severity for private IPs
        if self.severity_adjustment.get('reduce_severity_for_private_ips', False):
            for ip_field in ['id.orig_h', 'id.resp_h', 'orig_h', 'resp_h']:
                if ip_field in data:
                    try:
                        ip = ipaddress.ip_address(str(data[ip_field]))
                        if ip.is_private:
                            should_reduce = True
                            break
                    except ValueError:
                        pass
        
        # Reduce severity for common patterns
        if self.severity_adjustment.get('reduce_severity_for_common_patterns', False):
            is_benign, _ = self._is_benign_query(data, protocol)
            if is_benign:
                should_reduce = True
        
        if should_reduce:
            severity_map = {
                'critical': 'high',
                'high': 'medium',
                'medium': 'low',
                'low': 'low'
            }
            return severity_map.get(severity, severity)
        
        return severity
    
    def _get_protocol_thresholds(self, protocol: str) -> Dict:
        """
        Get protocol-specific thresholds, falling back to default thresholds
        """
        default_thresholds = self.thresholds.get(protocol, {})
        protocol_thresholds = self.protocol_thresholds.get(protocol, {})
        
        # Merge protocol-specific thresholds with defaults
        merged_thresholds = default_thresholds.copy()
        merged_thresholds.update(protocol_thresholds)
        
        return merged_thresholds
    
    def _log_fp_reduction_stats(self):
        """Log false positive reduction statistics"""
        if any(self.fp_stats.values()):
            logger.info("📊 False Positive Reduction Statistics:")
            logger.info(f"  🔇 Auto-excluded: {self.fp_stats['auto_excluded']}")
            logger.info(f"  🔇 Whitelisted: {self.fp_stats['whitelisted_anomalies']}")
            logger.info(f"  🔇 Filtered queries: {self.fp_stats['filtered_queries']}")
            logger.info(f"  ⚖️ Severity adjusted: {self.fp_stats['severity_adjusted']}")
            
            # Reset stats for next cycle
            self.fp_stats = {
                'whitelisted_anomalies': 0,
                'filtered_queries': 0,
                'severity_adjusted': 0,
                'auto_excluded': 0
            }
    
    def _print_fp_reduction_config(self):
        """Print false positive reduction configuration summary"""
        logger.info("🛡️ False Positive Reduction Configuration:")
        logger.info(f"  ✅ Whitelists enabled: {len(self.whitelists.get('trusted_ips', []))} IPs, {len(self.whitelists.get('trusted_domains', []))} domains")
        logger.info(f"  ✅ Query filters enabled: {len(self.query_filters.get('dns_benign_patterns', []))} DNS patterns, {len(self.query_filters.get('http_benign_patterns', []))} HTTP patterns")
        logger.info(f"  ✅ Auto-exclusion enabled: {self.auto_exclusion.get('enabled', False)}")
        logger.info(f"  ✅ Severity adjustment enabled: {self.severity_adjustment.get('reduce_severity_for_whitelisted', False)}")
        
        # Show protocol-specific threshold adjustments
        if self.protocol_thresholds:
            logger.info("  📏 Protocol-specific thresholds:")
            for protocol, thresholds in self.protocol_thresholds.items():
                logger.info(f"    {protocol}: {len(thresholds)} adjusted thresholds")

def main():
    """Main function for running enhanced live detection with false positive reduction"""
    print("🔍 Enhanced Live Anomaly Detection System with False Positive Reduction")
    print("=" * 70)
    
    # Initialize detector
    detector = AnomalyDetector(
        models_dir="trained_models",
        results_dir="detection_results",
        config_path="comprehensive_thresholds.json"
    )
    
    # Print false positive reduction configuration
    detector._print_fp_reduction_config()
    
    # Start continuous monitoring
    # Use environment variable or default to the expected path
    current_folder = os.environ.get('CURRENT_FOLDER', "/home/ubuntu/NSA/current")
    
    print(f"\n🔄 Starting continuous monitoring of: {current_folder}")
    print("📊 Features:")
    print("   - Continuous file monitoring")
    print("   - Detailed anomaly explanations")
    print("   - Threshold comparisons")
    print("   - Real-time anomaly streaming")
    print("   - Protocol-specific rules")
    print("   - False positive reduction")
    print("   - Whitelisting and query filtering")
    print("   - Auto-exclusion and severity adjustment")
    
    print(f"\n📝 Live anomalies will be streamed to: detection_results/live_anomalies.log")
    print("🛑 Press Ctrl+C to stop monitoring")
    
    # Start monitoring
    detector.start_continuous_monitoring(current_folder, check_interval=30)

if __name__ == "__main__":
    main() 