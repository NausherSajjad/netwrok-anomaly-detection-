#!/usr/bin/env python3
"""
Improved Live Anomaly Detection System
=====================================

This script monitors the /home/ubuntu/NSA/current folder for new Zeek logs
and runs anomaly detection on them using the trained models.
It uses a config file to control all parameters and features.

Usage:
    python3 improved_live_detector.py --current-dir /home/ubuntu/NSA/current --models-dir trained_models
"""

import os
import sys
import json
import logging
import pandas as pd
import numpy as np
from pathlib import Path
from typing import List, Dict, Any, Optional, Tuple, Set
import pickle
import argparse
import time
import hashlib
from datetime import datetime
import threading
import gzip
import re
from sklearn.ensemble import IsolationForest
from sklearn.svm import OneClassSVM
from sklearn.preprocessing import StandardScaler

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('anomaly_detection.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

class ConfigManager:
    """Manages configuration loading and validation."""
    
    def __init__(self, config_file: str = "config.json"):
        self.config_file = config_file
        self.config = self._load_config()
        
    def _load_config(self) -> Dict[str, Any]:
        """Load configuration from JSON file."""
        try:
            with open(self.config_file, 'r') as f:
                config = json.load(f)
            logger.info(f"✅ Loaded configuration from {self.config_file}")
            return config
        except FileNotFoundError:
            logger.error(f"❌ Config file not found: {self.config_file}")
            sys.exit(1)
        except json.JSONDecodeError as e:
            logger.error(f"❌ Invalid JSON in config file: {e}")
            sys.exit(1)
    
    def get(self, key: str, default=None):
        """Get configuration value."""
        keys = key.split('.')
        value = self.config
        for k in keys:
            if isinstance(value, dict) and k in value:
                value = value[k]
            else:
                return default
        return value

class FileTracker:
    """
    Tracks processed lines in files to avoid reprocessing.
    Uses line position tracking for continuously appended files.
    """
    
    def __init__(self, tracker_file: str = "processed_files.json"):
        self.tracker_file = tracker_file
        self.processed_files = self._load_tracker()
    
    def _load_tracker(self) -> Dict[str, Any]:
        """Load the file tracker from disk."""
        if os.path.exists(self.tracker_file):
            try:
                with open(self.tracker_file, 'r') as f:
                    return json.load(f)
            except Exception as e:
                logger.error(f"Error loading tracker: {e}")
        return {"file_positions": {}, "last_check": None}
    
    def _save_tracker(self):
        """Save the file tracker to disk."""
        try:
            with open(self.tracker_file, 'w') as f:
                json.dump(self.processed_files, f, indent=2)
        except Exception as e:
            logger.error(f"Error saving tracker: {e}")
    
    def get_last_position(self, file_path: str) -> int:
        """Get the last processed line position for a file."""
        return self.processed_files.get("file_positions", {}).get(file_path, 0)
    
    def update_position(self, file_path: str, new_position: int):
        """Update the last processed line position for a file."""
        if "file_positions" not in self.processed_files:
            self.processed_files["file_positions"] = {}
        
        old_position = self.processed_files["file_positions"].get(file_path, 0)
        self.processed_files["file_positions"][file_path] = new_position
        
        logger.info(f"📊 Updated position for {file_path}: {old_position:,} -> {new_position:,}")
        self._save_tracker()

    def reset_positions(self):
        """Reset all file positions (for testing)."""
        self.processed_files["file_positions"] = {}
        self._save_tracker()
        logger.info("🔄 Reset all file positions")

class ImprovedLiveAnomalyDetector:
    """
    Improved live anomaly detection system that uses config file and fixes all issues.
    """
    
    def __init__(self, current_dir: str, models_dir: str, config_file: str = "config.json"):
        """Initialize the improved live detector."""
        self.current_dir = Path(current_dir)
        self.models_dir = Path(models_dir)
        self.config = ConfigManager(config_file)
        self.file_tracker = FileTracker()
        self.models = {}
        self.scalers = {}
        self.feature_columns = {}
        self.output_dir = Path(self.config.get("anomaly_detection.output_directory", "anomaly_results"))
        self.output_dir.mkdir(exist_ok=True)
        # Incremental read safety cap (bytes per scan)
        self.max_read_bytes_per_scan: int = int(self.config.get("anomaly_detection.max_read_bytes_per_scan", 50 * 1024 * 1024))
        
        # Load enabled/disabled protocols
        self.enabled_protocols = set(self.config.get("protocols.enabled", []))
        self.excluded_protocols = set(self.config.get("protocols.excluded", []))
        
        logger.info(f"✅ Enabled protocols: {len(self.enabled_protocols)}")
        logger.info(f"❌ Excluded protocols: {len(self.excluded_protocols)}")
        
        self.load_models()
        
    def _num(self, row: pd.Series, key: str, default: float = 0.0) -> float:
        """Safely convert a row value to float for numeric comparisons."""
        try:
            if key not in row:
                return default
            val = row[key]
            if val is None:
                return default
            # Use pandas conversion to handle strings/NaN gracefully
            num = pd.to_numeric(val, errors='coerce')
            if pd.isna(num):
                return default
            return float(num)
        except Exception:
            return default

    def load_models(self):
        """Load all trained models."""
        logger.info("📖 Loading trained models...")
        
        if not self.models_dir.exists():
            logger.error(f"❌ Models directory does not exist: {self.models_dir}")
            return
        
        # Look for both .pkl files and individual .joblib files
        model_files = list(self.models_dir.glob("*.pkl"))
        joblib_files = list(self.models_dir.glob("*.joblib"))
        
        if not model_files and not joblib_files:
            logger.warning("⚠️ No trained models found!")
            return
        
        logger.info(f"📁 Found {len(model_files)} .pkl files and {len(joblib_files)} .joblib files")
        
        loaded_count = 0
        for model_file in model_files:
            try:
                # Extract protocol name from filename (remove _models suffix)
                protocol = model_file.stem
                if protocol.endswith('_models'):
                    protocol = protocol[:-7]  # Remove '_models' suffix
                
                # Skip if protocol is excluded
                if protocol in self.excluded_protocols:
                    logger.info(f"⏭️ Skipping excluded protocol: {protocol}")
                    continue
                
                with open(model_file, 'rb') as f:
                    model_data = pickle.load(f)
                
                # Handle different model structures - support both Isolation Forest and Slips SVM
                if 'isolation_forest' in model_data and 'one_class_svm' in model_data:
                    # Store both models with consistent naming
                    self.models[f"{protocol}_isolation_forest"] = model_data.get('isolation_forest')
                    self.models[f"{protocol}_slips_svm"] = model_data.get('one_class_svm')
                    # Also store the primary model with just the protocol name for backward compatibility
                    self.models[protocol] = model_data.get('isolation_forest')  # Use Isolation Forest as primary
                    logger.info(f"✅ Loaded both Isolation Forest and Slips SVM for {protocol}")
                elif 'isolation_forest' in model_data:
                    self.models[f"{protocol}_isolation_forest"] = model_data.get('isolation_forest')
                    self.models[protocol] = model_data.get('isolation_forest')
                    logger.info(f"✅ Loaded Isolation Forest for {protocol}")
                elif 'one_class_svm' in model_data:
                    self.models[f"{protocol}_slips_svm"] = model_data.get('one_class_svm')
                    self.models[protocol] = model_data.get('one_class_svm')
                    logger.info(f"✅ Loaded Slips SVM for {protocol}")
                elif 'model' in model_data:
                    self.models[protocol] = model_data.get('model')
                    logger.info(f"✅ Loaded generic model for {protocol}")
                else:
                    logger.warning(f"⚠️ No model found in {model_file}")
                    continue
                
                self.scalers[protocol] = model_data.get('scaler')
                self.feature_columns[protocol] = model_data.get('feature_columns', [])
                
                loaded_count += 1
                logger.info(f"✅ Loaded model for {protocol}")
                
            except Exception as e:
                logger.error(f"❌ Error loading model {model_file}: {e}")
        
        logger.info(f"📊 Loaded {loaded_count} models from .pkl files")
        
        # Now load individual .joblib files
        joblib_loaded = 0
        for joblib_file in joblib_files:
            try:
                # Extract protocol name from filename (e.g., "conn/isolation_forest.joblib" -> "conn")
                protocol = joblib_file.parent.name
                model_type = joblib_file.stem  # isolation_forest, slips_ocsvm, scaler
                
                # Skip if protocol is excluded
                if protocol in self.excluded_protocols:
                    logger.info(f"⏭️ Skipping excluded protocol: {protocol}")
                    continue
                
                # Load the model
                with open(joblib_file, 'rb') as f:
                    model = pickle.load(f)
                
                # Store based on model type
                if model_type == 'isolation_forest':
                    self.models[f"{protocol}_isolation_forest"] = model
                    self.models[protocol] = model  # Primary model
                    logger.info(f"✅ Loaded Isolation Forest for {protocol} from .joblib")
                elif model_type == 'slips_ocsvm':
                    self.models[f"{protocol}_slips_svm"] = model
                    logger.info(f"✅ Loaded Slips SVM for {protocol} from .joblib")
                elif model_type == 'scaler':
                    self.scalers[protocol] = model
                    logger.info(f"✅ Loaded scaler for {protocol} from .joblib")
                
                joblib_loaded += 1
                
            except Exception as e:
                logger.error(f"❌ Error loading .joblib file {joblib_file}: {e}")
        
        logger.info(f"📊 Loaded {loaded_count} models from .pkl files and {joblib_loaded} models from .joblib files")
        logger.info(f"🔍 Available models: {list(self.models.keys())}")
    
    def read_zeek_log_incremental(self, log_file_path: Path) -> pd.DataFrame:
        """
        Read Zeek log file incrementally, only processing new lines.
        Uses byte position tracking to avoid reprocessing.
        """
        try:
            # Get last processed position
            last_position = self.file_tracker.get_last_position(str(log_file_path))
            
            # Check if file exists and get current size
            if not log_file_path.exists():
                logger.warning(f"⚠️ File not found: {log_file_path}")
                return pd.DataFrame()
            
            current_size = log_file_path.stat().st_size
            
            # If file size is less than last position, file was rotated
            if current_size < last_position:
                logger.info(f"🔄 File appears to have been rotated: {log_file_path}")
                last_position = 0
            
            # If no new content, return empty DataFrame
            if current_size <= last_position:
                logger.info(f"📖 No new content in {log_file_path.name} (size: {current_size}, last: {last_position})")
                return pd.DataFrame()
            
            logger.info(f"📖 Reading incremental data from {log_file_path.name}...")
            logger.info(f"📊 File size: {current_size:,} bytes, last position: {last_position:,} bytes")
            new_bytes_total = current_size - last_position
            logger.info(f"📊 New content size: {new_bytes_total:,} bytes")
            # Limit per-scan read to avoid huge memory/CPU spikes
            read_len = min(new_bytes_total, self.max_read_bytes_per_scan)
            
            # Read only new content
            new_lines = []
            header_line = ""
            
            with open(log_file_path, 'r', encoding='utf-8') as f:
                f.seek(last_position)
                
                # Read only up to the capped length from the last position
                file_content = f.read(read_len)
                # Ensure we end on a newline boundary to avoid partial line
                last_nl = file_content.rfind('\n')
                if last_nl != -1:
                    file_content = file_content[:last_nl+1]
                    new_position = last_position + last_nl + 1
                else:
                    # No full line yet; wait for next scan
                    logger.info("⏭️ No newline found in capped chunk; deferring to next scan")
                    return pd.DataFrame()
                
                # If we're not at the beginning, we need to find the start of the next complete line
                if last_position > 0:
                    # Find the first newline in the content we just read
                    first_newline = file_content.find('\n')
                    if first_newline != -1:
                        # Skip to the next line to avoid reading partial lines
                        file_content = file_content[first_newline + 1:]
                    else:
                        # No newline found, this might be a partial line
                        logger.warning(f"⚠️ Reading from middle of file, might miss partial line: {log_file_path.name}")
                        return pd.DataFrame()
                
                # Check if we have enough content to parse
                if len(file_content.strip()) < 100:  # Minimum content needed
                    logger.debug(f"⏭️ Insufficient new content in {log_file_path.name}")
                    return pd.DataFrame()
                
                # Try to find the #fields line in the new content first
                fields_start = file_content.find('#fields')
                if fields_start == -1:
                    # If not found in new content, try to read the header from the beginning of the file
                    logger.info(f"🔍 #fields not found in new content, reading header from file start: {log_file_path.name}")
                    try:
                        with open(log_file_path, 'r', encoding='utf-8') as header_f:
                            # Read first few lines to find the header
                            header_lines = []
                            for _ in range(10):  # Read first 10 lines
                                line = header_f.readline()
                                if not line:
                                    break
                                header_lines.append(line)
                            
                            # Look for #fields in the header lines
                            for line in header_lines:
                                if line.startswith('#fields'):
                                    fields_line = line.strip()
                                    break
                            else:
                                logger.warning(f"⚠️ Could not find '#fields' header in {log_file_path.name}")
                                return pd.DataFrame()
                    except Exception as e:
                        logger.error(f"❌ Error reading header from file start: {e}")
                        return pd.DataFrame()
                else:
                    # Found #fields in new content
                    fields_end = file_content.find('\n', fields_start)
                    if fields_end == -1:
                        fields_end = len(file_content)
                    fields_line = file_content[fields_start:fields_end].strip()
                
                if fields_line:
                    # Split the fields line by tabs and clean up
                    header_line = fields_line.split('\t')
                    # Remove the '#fields' prefix
                    if header_line and header_line[0] == '#fields':
                        header_line = header_line[1:]
                    
                    # Clean up header (remove any empty strings)
                    header_line = [h.strip() for h in header_line if h.strip()]
                    
                    logger.info(f"📊 Found {len(header_line)} fields in {log_file_path.name}")
                    
                    # Process data lines (skip comment lines)
                    # For incremental reading, we only process the new data lines
                    lines = file_content.split('\n')
                    
                    for line in lines:
                        if line.strip() and not line.startswith('#'):
                            # Split by tabs and clean up
                            data_line = line.split('\t')
                            # Clean up data line (remove any empty strings and trailing tabs)
                            data_line = [d.strip() for d in data_line if d.strip()]
                            # Remove trailing empty elements that might be caused by trailing tabs
                            while data_line and not data_line[-1]:
                                data_line.pop()
                            
                            # Ensure data line has same number of columns as header
                            if len(data_line) == len(header_line):
                                new_lines.append(data_line)
                            elif len(data_line) > len(header_line):
                                # Truncate extra columns
                                data_line = data_line[:len(header_line)]
                                new_lines.append(data_line)
                                logger.debug(f"⚠️ Truncated extra columns in {log_file_path.name}: {len(data_line)} columns")
                            else:
                                # Pad with empty values
                                while len(data_line) < len(header_line):
                                    data_line.append('')
                                new_lines.append(data_line)
                                logger.debug(f"⚠️ Padded missing columns in {log_file_path.name}: {len(data_line)} columns")
            
            if not header_line:
                logger.warning(f"⚠️ Could not find '#fields' header in {log_file_path.name}")
                return pd.DataFrame()
            
            if not new_lines:
                logger.info(f"📖 No new data lines found in {log_file_path.name}")
                return pd.DataFrame()
            
            # Create DataFrame from new lines only
            # Use all header columns (don't remove the first one)
            df = pd.DataFrame(new_lines, columns=header_line)
            
            # Update position tracker only if we actually processed new lines
            self.file_tracker.update_position(str(log_file_path), new_position)
            
            logger.info(f"📊 Read {len(new_lines)} new lines from {log_file_path.name}")
            logger.info(f"📊 DataFrame shape: {df.shape}")
            logger.info(f"📊 Updated position to: {new_position:,} bytes")
            return df
            
        except Exception as e:
            logger.error(f"❌ Error reading log file {log_file_path}: {e}")
            return pd.DataFrame()
    
    def extract_features_for_detection(self, df: pd.DataFrame, protocol: str) -> pd.DataFrame:
        """
        Extract features for anomaly detection using stored feature columns from training.
        """
        logger.info(f"🔧 Feature extraction for {protocol}:")
        logger.info(f"   • Input columns: {list(df.columns)}")
        
        # Check if we have stored feature columns from training
        if protocol in self.feature_columns and self.feature_columns[protocol]:
            logger.info(f"   • Using stored feature columns from training: {len(self.feature_columns[protocol])} features")
            return self._extract_features_using_stored_columns(df, protocol)
        
        # Fallback to config-based feature extraction
        logger.warning(f"⚠️ No stored feature columns for {protocol}, using config-based extraction")
        features_df = df.copy()
        common_features = []
        
        # Get feature configuration for this protocol
        protocol_features = self.config.get(f"features.{protocol}")
        
        if not protocol_features:
            logger.warning(f"⚠️ No feature configuration found for {protocol}, using defaults")
            # Use default feature extraction
            return self._extract_default_features(features_df, protocol)
        
        # Extract numeric features
        numeric_features = protocol_features.get("numeric", [])
        logger.info(f"   • Numeric features: {numeric_features}")
        for col in numeric_features:
            if col in features_df.columns:
                features_df[col] = pd.to_numeric(features_df[col], errors='coerce').fillna(0)
                common_features.append(col)
                logger.debug(f"     ✓ Processed numeric feature: {col}")
            else:
                logger.warning(f"     ⚠️ Numeric feature not found: {col}")
        
        # Extract categorical features (one-hot encoding)
        categorical_features = protocol_features.get("categorical", [])
        logger.info(f"   • Categorical features: {categorical_features}")
        for col in categorical_features:
            if col in features_df.columns:
                dummies = pd.get_dummies(features_df[col], prefix=col)
                features_df = pd.concat([features_df, dummies], axis=1)
                common_features.extend(dummies.columns.tolist())
                logger.debug(f"     ✓ Processed categorical feature: {col} -> {len(dummies.columns)} dummy columns")
            else:
                logger.warning(f"     ⚠️ Categorical feature not found: {col}")
        
        # Extract text features (length extraction)
        text_features = protocol_features.get("text", [])
        logger.info(f"   • Text features: {text_features}")
        for col in text_features:
            if col in features_df.columns:
                features_df[f'{col}_length'] = features_df[col].astype(str).str.len().fillna(0)
                common_features.append(f'{col}_length')
                logger.debug(f"     ✓ Processed text feature: {col} -> {col}_length")
            else:
                logger.warning(f"     ⚠️ Text feature not found: {col}")
        
        # Extract derived features
        derived_features = protocol_features.get("derived", [])
        logger.info(f"   • Derived features: {derived_features}")
        for feature in derived_features:
            if feature == "bytes_per_packet" and "orig_bytes" in features_df.columns and "orig_pkts" in features_df.columns:
                features_df['bytes_per_packet'] = features_df['orig_bytes'] / (features_df['orig_pkts'] + 1)
                common_features.append('bytes_per_packet')
                logger.debug(f"     ✓ Created derived feature: bytes_per_packet")
            
            elif feature == "suspicious_state" and "conn_state" in features_df.columns:
                features_df['suspicious_state'] = features_df['conn_state'].isin(['S0', 'REJ', 'RSTO', 'RSTOS0']).astype(int)
                common_features.append('suspicious_state')
                logger.debug(f"     ✓ Created derived feature: suspicious_state")
            
            elif feature == "service_account" and "username" in features_df.columns:
                features_df['service_account'] = features_df['username'].str.contains('svc_|service|admin', case=False).astype(int)
                common_features.append('service_account')
                logger.debug(f"     ✓ Created derived feature: service_account")
            
            elif feature == "auth_failure" and "success" in features_df.columns:
                features_df['auth_failure'] = (features_df['success'] == False).astype(int)
                common_features.append('auth_failure')
                logger.debug(f"     ✓ Created derived feature: auth_failure")
            
            elif feature == "non_standard_port" and "id.resp_p" in features_df.columns:
                if protocol == "quic":
                    features_df['non_standard_port'] = (features_df['id.resp_p'] != 443).astype(int)
                elif protocol == "ssh":
                    features_df['non_standard_port'] = (features_df['id.resp_p'] != 22).astype(int)
                elif protocol == "sip":
                    features_df['non_standard_port'] = (features_df['id.resp_p'] != 5060).astype(int)
                elif protocol == "syslog":
                    features_df['non_standard_port'] = (features_df['id.resp_p'] != 514).astype(int)
                elif protocol == "mysql":
                    features_df['non_standard_port'] = (features_df['id.resp_p'] != 3306).astype(int)
                common_features.append('non_standard_port')
                logger.debug(f"     ✓ Created derived feature: non_standard_port for {protocol}")
                common_features.append('non_standard_port')
            
            elif feature == "suspicious_method" and "method" in features_df.columns:
                if protocol == "http":
                    features_df['suspicious_method'] = features_df['method'].isin(['PUT', 'DELETE', 'OPTIONS']).astype(int)
                elif protocol == "sip":
                    features_df['suspicious_method'] = features_df['method'].isin(['OPTIONS', 'INVITE']).astype(int)
                common_features.append('suspicious_method')
            
            elif feature == "large_post" and "request_body_len" in features_df.columns:
                features_df['large_post'] = (pd.to_numeric(features_df['request_body_len'], errors='coerce') > 1000000).astype(int)
                common_features.append('large_post')
            
            elif feature == "weak_key" and "key_length" in features_df.columns:
                features_df['weak_key'] = features_df['key_length'].astype(str).str.isdigit().astype(int) & \
                                        (pd.to_numeric(features_df['key_length'], errors='coerce') < 2048).astype(int)
                common_features.append('weak_key')
            
            elif feature == "suspicious_mime" and "mime_type" in features_df.columns:
                features_df['suspicious_mime'] = features_df['mime_type'].str.contains('exe|zip|vbs|scr', case=False).astype(int)
                common_features.append('suspicious_mime')
            
            elif feature == "large_file" and "total_bytes" in features_df.columns:
                features_df['large_file'] = (pd.to_numeric(features_df['total_bytes'], errors='coerce') > 10000000).astype(int)
                common_features.append('large_file')
            
            elif feature == "error_reply" and "reply_code" in features_df.columns:
                features_df['error_reply'] = features_df['reply_code'].str.startswith('5').astype(int)
                common_features.append('error_reply')
            
            elif feature == "external_recipient" and "to" in features_df.columns:
                features_df['external_recipient'] = features_df['to'].str.contains('@').astype(int)
                common_features.append('external_recipient')
            
            elif feature == "high_auth_attempts" and "auth_attempts" in features_df.columns:
                features_df['high_auth_attempts'] = (features_df['auth_attempts'] > 5).astype(int)
                common_features.append('high_auth_attempts')
            
            elif feature == "rare_tunnel_type" and "tunnel_type" in features_df.columns:
                features_df['rare_tunnel_type'] = features_df['tunnel_type'].isin(['IPIP', 'VXLAN', 'L2TP']).astype(int)
                common_features.append('rare_tunnel_type')
            
            elif feature == "suspicious_ws_port" and "id.resp_p" in features_df.columns:
                features_df['suspicious_ws_port'] = features_df['id.resp_p'].isin([8080, 4444, 9001, 53]).astype(int)
                common_features.append('suspicious_ws_port')
            
            elif feature == "unusual_lease" and "lease_time" in features_df.columns:
                features_df['unusual_lease'] = (pd.to_numeric(features_df['lease_time'], errors='coerce') > 86400).astype(int)
                common_features.append('unusual_lease')
            
            elif feature == "no_analyzer" and "analyzer" in features_df.columns:
                features_df['no_analyzer'] = features_df['analyzer'].isna().astype(int)
                common_features.append('no_analyzer')
            
            elif feature == "weak_community" and "community" in features_df.columns:
                features_df['weak_community'] = features_df['community'].isin(['public', 'private']).astype(int)
                common_features.append('weak_community')
            
            elif feature == "has_set_requests" and "set_requests" in features_df.columns:
                features_df['has_set_requests'] = (pd.to_numeric(features_df['set_requests'], errors='coerce') > 0).astype(int)
                common_features.append('has_set_requests')
            
            elif feature == "unusual_stratum" and "stratum" in features_df.columns:
                features_df['unusual_stratum'] = (pd.to_numeric(features_df['stratum'], errors='coerce') > 4).astype(int)
                common_features.append('unusual_stratum')
            
            elif feature == "suspicious_cmd" and "cmd" in features_df.columns:
                features_df['suspicious_cmd'] = features_df['cmd'].isin(['drop', 'load', 'outfile']).astype(int)
                common_features.append('suspicious_cmd')
            
            elif feature == "failed_operation" and "result_code" in features_df.columns:
                features_df['failed_operation'] = (pd.to_numeric(features_df['result_code'], errors='coerce') != 0).astype(int)
                common_features.append('failed_operation')
            
            elif feature == "non_standard_ldap_port" and "id.resp_p" in features_df.columns:
                features_df['non_standard_ldap_port'] = ~features_df['id.resp_p'].isin([389, 636]).astype(int)
                common_features.append('non_standard_ldap_port')
            
            elif feature == "broad_scope" and "scope" in features_df.columns:
                features_df['broad_scope'] = (features_df['scope'] == 'subtree').astype(int)
                common_features.append('broad_scope')
            
            elif feature == "new_service":
                features_df['new_service'] = 1
                common_features.append('new_service')
        
        # Store feature columns for this protocol
        self.feature_columns[protocol] = common_features
        
        if common_features:
            logger.info(f"📊 Extracted {len(common_features)} features for {protocol}")
            return features_df[common_features]
        else:
            logger.warning(f"⚠️ No features extracted for {protocol}")
            return pd.DataFrame()
    
    def _extract_default_features(self, df: pd.DataFrame, protocol: str) -> pd.DataFrame:
        """Extract default features when no specific configuration is available."""
        features_df = df.copy()
        common_features = []
        
        # Default numeric features
        numeric_features = []
        if 'duration' in features_df.columns:
            numeric_features.append('duration')
        if 'orig_bytes' in features_df.columns:
            numeric_features.append('orig_bytes')
        if 'resp_bytes' in features_df.columns:
            numeric_features.append('resp_bytes')
        if 'id.resp_p' in features_df.columns:
            numeric_features.append('id.resp_p')
        if 'id.orig_p' in features_df.columns:
            numeric_features.append('id.orig_p')
        
        # Default categorical features
        categorical_features = []
        if 'proto' in features_df.columns:
            categorical_features.append('proto')
        if 'service' in features_df.columns:
            categorical_features.append('service')
        if 'success' in features_df.columns:
            categorical_features.append('success')
        
        # Default text features
        text_features = []
        if 'id.orig_h' in features_df.columns:
            text_features.append('id.orig_h')
        if 'id.resp_h' in features_df.columns:
            text_features.append('id.resp_h')
        if 'host' in features_df.columns:
            text_features.append('host')
        if 'user_agent' in features_df.columns:
            text_features.append('user_agent')
        
        # Convert numeric features
        for col in numeric_features:
            if col in features_df.columns:
                features_df[col] = pd.to_numeric(features_df[col], errors='coerce').fillna(0)
                common_features.append(col)
        
        # Categorical features (one-hot encoding)
        for col in categorical_features:
            if col in features_df.columns:
                dummies = pd.get_dummies(features_df[col], prefix=col)
                features_df = pd.concat([features_df, dummies], axis=1)
                common_features.extend(dummies.columns.tolist())
        
        # Text features (length extraction)
        for col in text_features:
            if col in features_df.columns:
                features_df[f'{col}_length'] = features_df[col].astype(str).str.len().fillna(0)
                common_features.append(f'{col}_length')
        
        # Fallback: use all numeric columns if no features extracted
        if not common_features:
            numeric_cols = features_df.select_dtypes(include=[np.number]).columns.tolist()
            if numeric_cols:
                common_features = numeric_cols
                logger.info(f"📊 Using {len(numeric_cols)} numeric columns for {protocol}")
            else:
                # Extract length features from all text columns
                text_cols = features_df.select_dtypes(include=['object']).columns.tolist()
                for col in text_cols:
                    if col not in common_features:
                        features_df[f'{col}_length'] = features_df[col].astype(str).str.len().fillna(0)
                        common_features.append(f'{col}_length')
                logger.info(f"📊 Using {len(common_features)} length features for {protocol}")
        
        # Store feature columns for this protocol
        self.feature_columns[protocol] = common_features
        
        if common_features:
            return features_df[common_features]
        else:
            return pd.DataFrame()
    
    def _extract_features_using_stored_columns(self, df: pd.DataFrame, protocol: str) -> pd.DataFrame:
        """
        Extract features using the exact same feature columns that were used during training.
        """
        logger.info(f"🔧 Extracting features using stored columns for {protocol}")
        
        # Get the stored feature columns from training
        stored_features = self.feature_columns[protocol]
        logger.info(f"   • Stored features: {stored_features}")
        
        # Create a copy of the dataframe
        features_df = df.copy()
        
        # Extract all possible features that might be in the stored list
        extracted_features = {}
        
        # Process each stored feature
        for feature in stored_features:
            if feature.endswith('_length'):
                # Text length feature
                base_col = feature[:-7]  # Remove '_length' suffix
                if base_col in df.columns:
                    features_df[feature] = df[base_col].astype(str).str.len().fillna(0)
                    extracted_features[feature] = True
                else:
                    logger.warning(f"     ⚠️ Base column not found for length feature: {base_col}")
                    features_df[feature] = 0  # Default value
                    extracted_features[feature] = True
            
            elif feature.startswith('method_'):
                # Method categorical feature
                method_value = feature[7:]  # Remove 'method_' prefix
                if 'method' in df.columns:
                    features_df[feature] = (df['method'] == method_value).astype(int)
                    extracted_features[feature] = True
                else:
                    logger.warning(f"     ⚠️ Method column not found")
                    features_df[feature] = 0
                    extracted_features[feature] = True
            
            elif feature.startswith('status_code_'):
                # Status code categorical feature
                status_value = feature[12:]  # Remove 'status_code_' prefix
                if 'status_code' in df.columns:
                    # compare as string and numeric to be safe
                    features_df[feature] = ((df['status_code'].astype(str) == status_value) |
                                             (pd.to_numeric(df['status_code'], errors='coerce') == pd.to_numeric(status_value, errors='coerce'))).astype(int)
                    extracted_features[feature] = True
                else:
                    logger.warning(f"     ⚠️ Status code column not found")
                    features_df[feature] = 0
                    extracted_features[feature] = True

            elif feature.startswith('service_'):
                # One-hot service feature stored from training
                service_value = feature[len('service_'):]
                if 'service' in df.columns:
                    features_df[feature] = (df['service'].astype(str) == service_value).astype(int)
                    extracted_features[feature] = True
                else:
                    logger.warning("     ⚠️ Service column not found")
                    features_df[feature] = 0
                    extracted_features[feature] = True

            elif feature.startswith('proto_'):
                # One-hot proto feature stored from training
                proto_value = feature[len('proto_'):]
                if 'proto' in df.columns:
                    features_df[feature] = (df['proto'].astype(str) == proto_value).astype(int)
                    extracted_features[feature] = True
                else:
                    logger.warning("     ⚠️ Proto column not found")
                    features_df[feature] = 0
                    extracted_features[feature] = True

            elif feature == 'bytes_per_packet':
                base1, base2 = 'orig_bytes', 'orig_pkts'
                if base1 in df.columns and base2 in df.columns:
                    ob = pd.to_numeric(df[base1], errors='coerce').fillna(0)
                    op = pd.to_numeric(df[base2], errors='coerce').fillna(0)
                    features_df[feature] = ob / (op + 1)
                    extracted_features[feature] = True
                else:
                    features_df[feature] = 0
                    extracted_features[feature] = True
            
            elif feature in df.columns:
                # Direct column match - ensure numeric
                features_df[feature] = pd.to_numeric(df[feature], errors='coerce').fillna(0)
                extracted_features[feature] = True
            
            else:
                # Feature not found, set to 0
                logger.warning(f"     ⚠️ Feature not found: {feature}")
                features_df[feature] = 0
                extracted_features[feature] = True
        
        # Select only the stored features in the correct order
        final_features = []
        for feature in stored_features:
            if feature in features_df.columns:
                final_features.append(feature)
            else:
                logger.warning(f"     ⚠️ Feature missing from final dataframe: {feature}")
        
        logger.info(f"   • Successfully extracted {len(final_features)} features")
        logger.info(f"   • Final features: {final_features}")
        
        return features_df[final_features]
    
    def _classify_ip(self, ip: str) -> str:
        """
        Classify IP address as internal, external, DMZ, or organization.
        """
        if not ip or pd.isna(ip):
            return "unknown"
        
        ip = str(ip).strip()
        
        # Get network classification from config
        internal_subnets = self.config.get("network_classification.internal_subnets", [])
        dmz_subnets = self.config.get("network_classification.dmz_subnets", [])
        external_indicators = self.config.get("network_classification.external_indicators", [])
        org_ranges = self.config.get("network_classification.organization_ranges", [])
        
        # Check internal subnets
        for subnet in internal_subnets:
            if self._ip_in_subnet(ip, subnet):
                return "internal"
        
        # Check DMZ subnets
        for subnet in dmz_subnets:
            if self._ip_in_subnet(ip, subnet):
                return "dmz"
        
        # Check organization ranges
        for subnet in org_ranges:
            if self._ip_in_subnet(ip, subnet):
                return "organization"
        
        # Check external indicators
        if ip in external_indicators:
            return "external"
        
        # Default to external for unknown IPs
        return "external"
    
    def _ip_in_subnet(self, ip: str, subnet: str) -> bool:
        """
        Check if IP is in subnet using simple string matching.
        For production, use ipaddress module for proper CIDR handling.
        """
        try:
            if '/' not in subnet:
                return ip == subnet
            
            network, bits = subnet.split('/')
            bits = int(bits)
            
            # Simple implementation - for production use ipaddress module
            if bits == 8:  # /8
                return ip.startswith(network.split('.')[0] + '.')
            elif bits == 16:  # /16
                return ip.startswith('.'.join(network.split('.')[:2]) + '.')
            elif bits == 24:  # /24
                return ip.startswith('.'.join(network.split('.')[:3]) + '.')
            elif bits == 32:  # /32
                return ip == network
            else:
                return ip == network
        except:
            return False
    
    def _explain_anomaly(self, row: pd.Series, protocol: str) -> str:
        """
        Generate human-readable explanation for why an anomaly was detected.
        """
        explanations = []
        
        # Add model detection information
        if 'if_detected' in row and row['if_detected'] == 1:
            explanations.append("Isolation Forest detected")
        if 'svm_detected' in row and row['svm_detected'] == 1:
            explanations.append("Slips SVM detected")
        
        # Protocol-specific anomaly explanations
        if protocol == 'http':
            if 'method_POST' in row and self._num(row, 'method_POST') == 1:
                explanations.append("POST request detected")
            if 'status_code_404' in row and self._num(row, 'status_code_404') == 1:
                explanations.append("404 error response")
            if self._num(row, 'request_body_len') > 10000:
                explanations.append("Large request body")
            if self._num(row, 'user_agent_length') > 100:
                explanations.append("Unusual user agent")
            if self._num(row, 'host_length') > 50:
                explanations.append("Long hostname")
                
        elif protocol == 'dns':
            if self._num(row, 'query_length') > 50:
                explanations.append("Long DNS query")
            if 'qtype_255' in row and self._num(row, 'qtype_255') == 1:
                explanations.append("ANY DNS query type")
            if self._num(row, 'query_length') < 5:
                explanations.append("Very short DNS query")
                
        elif protocol == 'ssh':
            if 'auth_failure' in row and self._num(row, 'auth_failure') == 1:
                explanations.append("Authentication failure")
            if 'high_auth_attempts' in row and self._num(row, 'high_auth_attempts') == 1:
                explanations.append("High authentication attempts")
            if 'non_standard_ssh_port' in row and self._num(row, 'non_standard_ssh_port') == 1:
                explanations.append("Non-standard SSH port")
            if 'auth_success' in row and str(row['auth_success']).lower() in ['false','0','no']:
                explanations.append("Failed SSH authentication")
                
        elif protocol == 'conn':
            # High data transfer detection
            if 'high_data_transfer' in row and self._num(row, 'high_data_transfer') == 1:
                explanations.append("High data transfer detected")
            if self._num(row, 'orig_bytes') > 1_000_000:
                explanations.append(f"Large data transfer: {int(self._num(row, 'orig_bytes')):,} bytes")
            if self._num(row, 'resp_bytes') > 1_000_000:
                explanations.append(f"Large response data: {int(self._num(row, 'resp_bytes')):,} bytes")
            
            # Long session detection
            if 'long_session' in row and self._num(row, 'long_session') == 1:
                explanations.append("Long session duration")
            if self._num(row, 'duration') > 3600:
                explanations.append(f"Long connection: {self._num(row, 'duration'):.0f} seconds")
            
            # New connection detection
            if 'new_connection' in row and row['new_connection'] == 1:
                explanations.append("New connection pattern")
            
            # Enhanced IP classification explanations
            if 'orig_ip_type' in row and 'resp_ip_type' in row:
                orig_type = row['orig_ip_type']
                resp_type = row['resp_ip_type']
                
                if orig_type == 'internal' and resp_type == 'external':
                    explanations.append("Internal to external connection")
                elif orig_type == 'external' and resp_type == 'internal':
                    explanations.append("External to internal connection")
                elif orig_type == 'internal' and resp_type == 'internal':
                    explanations.append("Internal to internal connection")
                elif orig_type == 'external' and resp_type == 'external':
                    explanations.append("External to external connection")
            
            # Cross-network connection detection
            if 'cross_network_connection' in row and row['cross_network_connection'] == 1:
                explanations.append("Cross-network connection detected")
            
            # High session count from host
            if 'high_session_count' in row and self._num(row, 'high_session_count') == 1:
                explanations.append("High session count from source host")
            
            # Service-specific anomalies
            if 'service' in row:
                if row['service'] == 'unknown':
                    explanations.append("Unknown service")
                elif row['service'] not in ['http', 'https', 'dns', 'ssh', 'ftp', 'smtp']:
                    explanations.append(f"Unusual service: {row['service']}")
            
            # Protocol-specific anomalies
            if 'proto' in row and row['proto'] not in ['tcp', 'udp']:
                explanations.append(f"Unusual protocol: {row['proto']}")
            
            # Bytes per packet ratio
            if self._num(row, 'bytes_per_packet') > 1000:
                explanations.append(f"High bytes per packet: {self._num(row, 'bytes_per_packet'):.0f}")
                
        elif protocol == 'ntlm':
            if 'auth_failure' in row and row['auth_failure'] == 1:
                explanations.append("NTLM authentication failure")
            if 'service_account' in row and row['service_account'] == 1:
                explanations.append("Service account authentication")
            if 'success' in row and row['success'] == False:
                explanations.append("Failed NTLM authentication")
                
        elif protocol == 'smtp':
            if 'external_recipient' in row and row['external_recipient'] == 1:
                explanations.append("External email recipient")
            if 'from_length' in row and row['from_length'] > 50:
                explanations.append("Long sender address")
            if 'to_length' in row and row['to_length'] > 50:
                explanations.append("Long recipient address")
                
        elif protocol == 'ftp':
            if 'reply_code' in row and row['reply_code'] >= 500:
                explanations.append("FTP server error")
            if 'file_size' in row and row['file_size'] > 10000000:
                explanations.append("Large file transfer")
            if 'user_length' in row and row['user_length'] > 20:
                explanations.append("Unusual username length")
                
        elif protocol == 'sip':
            if 'suspicious_method' in row and self._num(row, 'suspicious_method') == 1:
                explanations.append("Suspicious SIP method")
            if 'non_standard_sip_port' in row and self._num(row, 'non_standard_sip_port') == 1:
                explanations.append("Non-standard SIP port")
            if self._num(row, 'response_body_len') > 10000:
                explanations.append("Large SIP response")
                
        elif protocol == 'ldap':
            if self._num(row, 'result_code') >= 50:
                explanations.append("LDAP server error")
            if 'opcode' in row and row['opcode'] not in ['bind', 'search']:
                explanations.append("Unusual LDAP operation")
            if self._num(row, 'response_size') > 10000:
                explanations.append("Large LDAP response")
                
        elif protocol == 'kerberos':
            if 'auth_failure' in row and self._num(row, 'auth_failure') == 1:
                explanations.append("Kerberos authentication failure")
            if 'request_type' in row and row['request_type'] == 'TGS':
                explanations.append("Ticket-Granting Service request")
            if 'success' in row and str(row['success']).lower() in ['false','0','no']:
                explanations.append("Failed Kerberos authentication")
                
        elif protocol == 'mysql':
            if 'cmd' in row and row['cmd'] in ['drop', 'delete', 'update']:
                explanations.append("Potentially destructive SQL command")
            if self._num(row, 'rows') > 1000:
                explanations.append("Large result set")
            if self._num(row, 'response_size') > 100000:
                explanations.append("Large MySQL response")
                
        elif protocol == 'dhcp':
            if self._num(row, 'lease_time') > 86400:
                explanations.append("Unusually long DHCP lease")
            if self._num(row, 'host_name_length') > 50:
                explanations.append("Long hostname in DHCP")
            if 'client_addr' in row and row['client_addr'] == '0.0.0.0':
                explanations.append("Invalid DHCP client address")
                
        elif protocol == 'snmp':
            if self._num(row, 'version') == 1:
                explanations.append("Deprecated SNMP version")
            if self._num(row, 'community_length') < 3:
                explanations.append("Weak SNMP community string")
            if self._num(row, 'get_requests') > 100:
                explanations.append("High SNMP request volume")
                
        elif protocol == 'ntp':
            if self._num(row, 'stratum') > 10:
                explanations.append("High NTP stratum level")
            if self._num(row, 'version') < 3:
                explanations.append("Deprecated NTP version")
            if self._num(row, 'root_delay') > 1000:
                explanations.append("High NTP root delay")
                
        elif protocol == 'quic':
            if 'non_standard_port' in row and self._num(row, 'non_standard_port') == 1:
                explanations.append("QUIC on non-standard port")
            if self._num(row, 'id.resp_p') != 443 and 'id.resp_p' in row:
                explanations.append("QUIC not on standard HTTPS port")
                
        elif protocol == 'x509':
            if self._num(row, 'key_length') < 2048:
                explanations.append("Weak certificate key length")
            if 'not_valid_after' in row:
                # Check if certificate is expired or near expiry
                explanations.append("Certificate validity issue")
                
        elif protocol == 'tunnel':
            if 'tunnel_type' in row and row['tunnel_type'] not in ['ipip', 'gre']:
                explanations.append("Unusual tunnel type")
            if 'id.orig_h' in row and 'id.resp_h' in row:
                if row['id.orig_h'] == row['id.resp_h']:
                    explanations.append("Self-tunneling detected")
                    
        elif protocol == 'files':
            if self._num(row, 'total_bytes') > 10000000:
                explanations.append("Large file transfer")
            if self._num(row, 'missing_bytes') > 0:
                explanations.append("Incomplete file transfer")
            if 'mime_type' in row and row['mime_type'] in ['application/x-executable', 'application/x-msdownload']:
                explanations.append("Executable file transfer")
                
        elif protocol == 'known_services':
            if 'port_proto' in row and row['port_proto'] not in ['tcp', 'udp']:
                explanations.append("Unusual transport protocol")
            if 'service' in row and row['service'] in ['unknown', '']:
                explanations.append("Unknown service on port")
                
        # Generic explanations based on anomaly score
        if 'anomaly_score' in row:
            score = row['anomaly_score']
            if score < -0.5:
                explanations.append("High anomaly score")
            elif score < -0.2:
                explanations.append("Moderate anomaly score")
        
        if not explanations:
            explanations.append("Unusual pattern detected")
            
        return "; ".join(explanations)
    
    def detect_anomalies(self, df: pd.DataFrame, protocol: str) -> pd.DataFrame:
        """
        Detect anomalies using both Isolation Forest and Slips SVM models with detailed logging.
        """
        logger.info(f"🔬 Starting anomaly detection for {protocol} protocol")
        logger.info(f"📊 Input data: {len(df)} entries, {len(df.columns)} columns")
        
        if protocol not in self.models:
            logger.warning(f"⚠️ No model available for {protocol}")
            return pd.DataFrame()
        
        try:
            # Extract features
            logger.info(f"🔧 Extracting features for {protocol}...")
            features_df = self.extract_features_for_detection(df, protocol)
            
            if features_df.empty:
                logger.warning(f"⚠️ No features extracted for {protocol}")
                return pd.DataFrame()
            
            logger.info(f"✅ Features extracted: {len(features_df.columns)} feature columns")
            logger.info(f"📋 Feature columns: {list(features_df.columns)}")
            
            # Check for both models - now with consistent naming
            isolation_forest_model = self.models.get(f"{protocol}_isolation_forest")
            slips_svm_model = self.models.get(f"{protocol}_slips_svm")
            # Fallback to primary model if specific models not found
            primary_model = self.models.get(protocol)
            scaler = self.scalers.get(protocol)
            
            if isolation_forest_model is None and slips_svm_model is None and primary_model is None:
                logger.warning(f"⚠️ No models available for {protocol}")
                return pd.DataFrame()
            
            # Use primary model if specific models not found
            if isolation_forest_model is None and primary_model is not None:
                isolation_forest_model = primary_model
            if slips_svm_model is None and primary_model is not None:
                slips_svm_model = primary_model
            
            if scaler is None:
                logger.warning(f"⚠️ Scaler not available for {protocol}")
                return pd.DataFrame()
            
            # Log model information
            models_used = []
            if isolation_forest_model:
                models_used.append("Isolation Forest")
            if slips_svm_model:
                models_used.append("Slips SVM")
            logger.info(f"🤖 Using models: {', '.join(models_used)} for {protocol}")
            
            # Align columns to scaler expectation length if possible
            logger.info(f"⚖️ Scaling features using {type(scaler).__name__}...")
            try:
                X_scaled = scaler.transform(features_df)
            except Exception as e:
                logger.warning(f"⚠️ Scaler transform failed ({e}), attempting safe alignment")
                # Try to rebuild DataFrame with scaler.n_features_in_ if available
                if hasattr(scaler, 'n_features_in_') and scaler.n_features_in_ <= features_df.shape[1]:
                    X_scaled = scaler.transform(features_df.iloc[:, :scaler.n_features_in_])
                    features_df = features_df.iloc[:, :scaler.n_features_in_]
                else:
                    raise
            
            # Predict anomalies using both models
            logger.info(f"🔮 Running predictions on {len(X_scaled)} samples...")
            
            # Isolation Forest prediction
            if isolation_forest_model and hasattr(isolation_forest_model, 'predict'):
                if_predictions = isolation_forest_model.predict(X_scaled)
                if_scores = isolation_forest_model.decision_function(X_scaled) if hasattr(isolation_forest_model, 'decision_function') else None
                logger.info(f"   • Isolation Forest predictions completed")
            else:
                if_predictions = None
                if_scores = None
            
            # Slips SVM prediction
            if slips_svm_model and hasattr(slips_svm_model, 'predict'):
                svm_predictions = slips_svm_model.predict(X_scaled)
                svm_scores = slips_svm_model.decision_function(X_scaled) if hasattr(slips_svm_model, 'decision_function') else None
                logger.info(f"   • Slips SVM predictions completed")
            else:
                svm_predictions = None
                svm_scores = None
            
            # Combine predictions (anomaly if either model flags it)
            anomaly_indices = np.zeros(len(X_scaled), dtype=bool)
            if if_predictions is not None:
                anomaly_indices |= (if_predictions == -1)
            if svm_predictions is not None:
                anomaly_indices |= (svm_predictions == -1)

            # Guard: if 100% anomalies, likely feature mismatch; fall back to prediction thresholding
            if anomaly_indices.sum() == len(X_scaled) and len(X_scaled) > 0:
                logger.warning("⚠️ 100% anomalies predicted; applying fallback thresholding to reduce false positives")
                if if_predictions is not None and if_scores is not None:
                    # Keep top 10% most anomalous as anomalies
                    k = max(1, int(0.1 * len(if_scores)))
                    idx = np.argsort(if_scores)[:k]  # most negative
                    anomaly_indices = np.zeros(len(X_scaled), dtype=bool)
                    anomaly_indices[idx] = True
                elif svm_predictions is not None:
                    # If only SVM, keep 10% of predicted -1
                    idx_all = np.where(svm_predictions == -1)[0]
                    k = max(1, int(0.1 * len(idx_all)))
                    anomaly_indices = np.zeros(len(X_scaled), dtype=bool)
                    anomaly_indices[idx_all[:k]] = True
            
            # Calculate statistics
            total_samples = len(X_scaled)
            anomaly_samples = anomaly_indices.sum()
            normal_samples = total_samples - anomaly_samples
            anomaly_percentage = (anomaly_samples / total_samples) * 100
            
            logger.info(f"📈 Prediction results for {protocol}:")
            logger.info(f"   • Total samples: {total_samples:,}")
            logger.info(f"   • Normal samples: {normal_samples:,} ({normal_samples/total_samples*100:.2f}%)")
            logger.info(f"   • Anomaly samples: {anomaly_samples:,} ({anomaly_percentage:.2f}%)")
            
            if not (if_predictions is not None or svm_predictions is not None):
                logger.warning(f"⚠️ No valid models for {protocol}")
                return pd.DataFrame()
            
            # Filter anomalies
            anomalies_df = df[anomaly_indices].copy()
            
            if not anomalies_df.empty:
                # Add model detection information
                anomalies_df['if_detected'] = 0
                anomalies_df['svm_detected'] = 0
                
                if if_predictions is not None:
                    anomalies_df['if_detected'] = (if_predictions[anomaly_indices] == -1).astype(int)
                if svm_predictions is not None:
                    anomalies_df['svm_detected'] = (svm_predictions[anomaly_indices] == -1).astype(int)
                
                # Add anomaly scores
                if if_scores is not None:
                    anomalies_df['if_score'] = if_scores[anomaly_indices]
                if svm_scores is not None:
                    anomalies_df['svm_score'] = svm_scores[anomaly_indices]
                
                # Calculate combined score
                scores = []
                for i in range(len(anomalies_df)):
                    if_score = if_scores[anomaly_indices][i] if if_scores is not None else 0
                    svm_score = svm_scores[anomaly_indices][i] if svm_scores is not None else 0
                    scores.append(min(if_score, svm_score))  # More negative = more anomalous
                
                anomalies_df['anomaly_score'] = scores
                
                # Log score statistics
                if scores:
                    min_score = min(scores)
                    max_score = max(scores)
                    avg_score = sum(scores) / len(scores)
                    logger.info(f"📊 Anomaly score statistics:")
                    logger.info(f"   • Min score: {min_score:.4f}")
                    logger.info(f"   • Max score: {max_score:.4f}")
                    logger.info(f"   • Avg score: {avg_score:.4f}")
                
                # Log detailed anomaly information
                logger.warning(f"🚨 ANOMALY DETECTED in {protocol}!")
                logger.warning(f"   • File: {protocol} log")
                logger.warning(f"   • Anomalies found: {len(anomalies_df)}")
                logger.warning(f"   • Models used: {', '.join(models_used)}")
                logger.warning(f"   • Detection rate: {anomaly_percentage:.2f}%")
                
                # Add anomaly explanations
                logger.warning(f"🔍 ANOMALY EXPLANATIONS:")
                for i, (idx, row) in enumerate(anomalies_df.head(5).iterrows()):
                    logger.warning(f"   Anomaly #{i+1}:")
                    explanation = self._explain_anomaly(row, protocol)
                    logger.warning(f"     • Explanation: {explanation}")
                    
                    # Show key fields for context
                    key_fields = ['ts', 'uid', 'id.orig_h', 'id.resp_h', 'id.resp_p']
                    for field in key_fields:
                        if field in row:
                            logger.warning(f"     • {field}: {row[field]}")
                    
                    # Show anomaly scores
                    if 'anomaly_score' in row:
                        logger.warning(f"     • Anomaly Score: {row['anomaly_score']:.4f}")
                    if 'if_score' in row:
                        logger.warning(f"     • IF Score: {row['if_score']:.4f}")
                    if 'svm_score' in row:
                        logger.warning(f"     • SVM Score: {row['svm_score']:.4f}")
                    
                    # Show which models detected it
                    if 'if_detected' in row and row['if_detected'] == 1:
                        logger.warning(f"     • Detected by: Isolation Forest")
                    if 'svm_detected' in row and row['svm_detected'] == 1:
                        logger.warning(f"     • Detected by: Slips SVM")
                
                # Add anomaly explanations to the DataFrame
                anomalies_df['anomaly_explanation'] = anomalies_df.apply(
                    lambda row: self._explain_anomaly(row, protocol), axis=1
                )
                
                # Log summary statistics
                logger.warning(f"📊 ANOMALY SUMMARY for {protocol}:")
                logger.warning(f"   • Total anomalies: {len(anomalies_df)}")
                logger.warning(f"   • Detection rate: {anomaly_percentage:.2f}%")
                logger.warning(f"   • Models used: {', '.join(models_used)}")
                
                # Show top anomaly types
                if 'anomaly_explanation' in anomalies_df.columns:
                    top_explanations = anomalies_df['anomaly_explanation'].value_counts().head(3)
                    logger.warning(f"   • Top anomaly types:")
                    for explanation, count in top_explanations.items():
                        logger.warning(f"     - {explanation}: {count} occurrences")
                
            else:
                logger.info(f"✅ No anomalies detected in {protocol}")
                logger.info(f"   • Models: {', '.join(models_used)}")
                logger.info(f"   • Detection rate: 0.00%")
            
            return anomalies_df
            
        except Exception as e:
            logger.error(f"❌ Error detecting anomalies for {protocol}: {e}")
            import traceback
            logger.error(f"🔍 Full traceback: {traceback.format_exc()}")
            return pd.DataFrame()
    
    def process_log_file(self, log_file_path: Path):
        """
        Process a single log file for anomaly detection with detailed logging.
        """
        # Extract protocol from filename
        protocol = log_file_path.name.split('.')[0]
        
        logger.info(f"🔍 {'='*60}")
        logger.info(f"🔍 PROCESSING FILE: {log_file_path.name}")
        logger.info(f"🔍 Protocol: {protocol}")
        logger.info(f"🔍 File size: {log_file_path.stat().st_size:,} bytes")
        logger.info(f"🔍 {'='*60}")
        
        # Skip excluded protocols
        if protocol in self.excluded_protocols:
            logger.info(f"⏭️ Skipping excluded protocol: {protocol}")
            return
        
        # Skip if protocol not enabled
        if protocol not in self.enabled_protocols:
            logger.info(f"⏭️ Skipping disabled protocol: {protocol}")
            return
        
        # Check if model exists
        if protocol not in self.models:
            logger.warning(f"⚠️ No trained model available for {protocol}")
            return
        
        logger.info(f"🔍 Processing {protocol} log: {log_file_path.name}")
        
        # Read only new lines from log file
        logger.info(f"📖 Reading incremental data from {log_file_path.name}...")
        df = self.read_zeek_log_incremental(log_file_path)
        
        if df.empty:
            logger.info(f"⏭️ No new content in {log_file_path.name}")
            return
        
        logger.info(f"📊 Data loaded successfully:")
        logger.info(f"   • Rows: {len(df):,}")
        logger.info(f"   • Columns: {len(df.columns)}")
        logger.info(f"   • Memory usage: {df.memory_usage(deep=True).sum() / 1024 / 1024:.2f} MB")
        
        # Detect anomalies
        logger.info(f"🔬 Starting anomaly detection process...")
        anomalies_df = self.detect_anomalies(df, protocol)
        
        # Save anomalies if found
        if not anomalies_df.empty:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_file = self.output_dir / f"anomalies_{protocol}_{timestamp}.csv"
            anomalies_df.to_csv(output_file, index=False)
            
            logger.warning(f"🚨 ANOMALY RESULTS SAVED:")
            logger.warning(f"   • File: {output_file}")
            logger.warning(f"   • Anomalies: {len(anomalies_df)}")
            logger.warning(f"   • Protocol: {protocol}")
            logger.warning(f"   • Timestamp: {timestamp}")
            
            # Log detailed anomaly information
            logger.warning(f"📋 Anomaly details:")
            for i, (idx, row) in enumerate(anomalies_df.head(3).iterrows()):
                logger.warning(f"   Anomaly #{i+1}:")
                for col in anomalies_df.columns[:5]:  # Show first 5 columns
                    if col in row:
                        logger.warning(f"     • {col}: {row[col]}")
        else:
            logger.info(f"✅ No anomalies detected in {protocol}")
            logger.info(f"   • Processed: {len(df):,} entries")
            logger.info(f"   • Protocol: {protocol}")
            logger.info(f"   • Status: Clean")
        
        logger.info(f"🔍 {'='*60}")
        logger.info(f"🔍 COMPLETED: {log_file_path.name}")
        logger.info(f"🔍 {'='*60}")
    
    def scan_current_directory(self):
        """
        Scan the current directory for new log files.
        """
        logger.info("🔍 Scanning current directory for new log files...")
        
        # Find all .log files in current directory
        log_files = list(self.current_dir.glob('*.log'))
        
        if not log_files:
            logger.info("📁 No .log files found in current directory")
            return
        
        logger.info(f"📁 Found {len(log_files)} log files")
        
        # Debug: Show current positions for all files
        logger.info("📊 Current file positions:")
        for log_file in log_files:
            current_pos = self.file_tracker.get_last_position(str(log_file))
            current_size = log_file.stat().st_size
            logger.info(f"   • {log_file.name}: position={current_pos:,}, size={current_size:,}, diff={current_size-current_pos:,}")
        
        # Process each log file (smallest deltas first)
        files_with_diff = []
        for lf in log_files:
            current_pos = self.file_tracker.get_last_position(str(lf))
            files_with_diff.append((lf, lf.stat().st_size - current_pos))
        for log_file, _ in sorted(files_with_diff, key=lambda t: t[1]):
            self.process_log_file(log_file)

        # Post-scan maintenance
        self._rotate_anomaly_results()
        self._cleanup_current_dir()

    def _rotate_anomaly_results(self):
        """Rotate/compress anomaly CSVs based on config log_rotation settings."""
        try:
            lr = self.config.get("log_rotation", {}) or {}
            if not lr.get("enabled", True):
                return
            backup_count = int(lr.get("backup_count", 5))
            max_days = int(lr.get("max_days_to_keep", 30))
            do_compress = bool(lr.get("compression", True))
            now = time.time()

            # Group files per protocol prefix anomalies_{proto}_*.csv
            csv_files = list(self.output_dir.glob("anomalies_*.csv"))
            by_proto: Dict[str, list[Path]] = {}
            for p in csv_files:
                name = p.name
                proto = name.split('_')[1] if '_' in name else 'generic'
                by_proto.setdefault(proto, []).append(p)

            for proto, files in by_proto.items():
                files.sort(key=lambda p: p.stat().st_mtime, reverse=True)
                # Keep most recent backup_count; prune the rest
                for old in files[backup_count:]:
                    age_days = (now - old.stat().st_mtime) / 86400
                    if age_days > max_days:
                        try:
                            old.unlink()
                            logger.info(f"🧹 Removed old anomaly file: {old}")
                        except Exception as e:
                            logger.warning(f"⚠️ Failed to remove {old}: {e}")
                    elif do_compress and not old.with_suffix(old.suffix + '.gz').exists():
                        try:
                            import gzip, shutil
                            gz = old.with_suffix(old.suffix + '.gz')
                            with open(old, 'rb') as fin, gzip.open(gz, 'wb') as fout:
                                shutil.copyfileobj(fin, fout)
                            old.unlink()
                            logger.info(f"🗜️ Compressed anomaly file: {gz}")
                        except Exception as e:
                            logger.warning(f"⚠️ Compression failed for {old}: {e}")
        except Exception as e:
            logger.warning(f"⚠️ Error during anomaly result rotation: {e}")

    def _cleanup_current_dir(self):
        """Clean up very old Zeek logs in current dir to prevent disk fill (optional)."""
        try:
            lr = self.config.get("log_rotation", {}) or {}
            if not lr.get("cleanup_old_files", True):
                return
            max_days = int(lr.get("max_days_to_keep", 30))
            cutoff = time.time() - max_days * 86400
            # Only touch files not modified recently (avoid rotating active ones)
            safety_cut = time.time() - 2 * 3600  # untouched for 2h
            for p in self.current_dir.glob('*.log'):
                try:
                    mtime = p.stat().st_mtime
                    if mtime < cutoff and mtime < safety_cut:
                        p.unlink()
                        logger.info(f"🧹 Removed old Zeek log: {p}")
                except Exception as e:
                    logger.warning(f"⚠️ Failed to remove {p}: {e}")
        except Exception as e:
            logger.warning(f"⚠️ Error during current dir cleanup: {e}")
    
    def run_continuous_monitoring(self, scan_interval: int = 30):
        """
        Run continuous monitoring of the current directory.
        """
        logger.info(f"🚀 Starting continuous monitoring of {self.current_dir}")
        logger.info(f"⏰ Scan interval: {scan_interval} seconds")
        
        try:
            while True:
                self.scan_current_directory()
                time.sleep(scan_interval)
                
        except KeyboardInterrupt:
            logger.info("⏹️ Monitoring stopped by user")
        except Exception as e:
            logger.error(f"❌ Error in monitoring: {e}")

def main():
    parser = argparse.ArgumentParser(description="Improved Live Anomaly Detection System")
    parser.add_argument("--current-dir", default="/home/ubuntu/NSA/current", 
                       help="Directory to monitor for new log files")
    parser.add_argument("--models-dir", default="trained_models", 
                       help="Directory containing trained models")
    parser.add_argument("--config-file", default="config.json", 
                       help="Configuration file path")
    parser.add_argument("--scan-interval", type=int, default=30, 
                       help="Scan interval in seconds (default: 30)")
    parser.add_argument("--single-scan", action="store_true", 
                       help="Run single scan instead of continuous monitoring")
    parser.add_argument("--reset-positions", action="store_true", 
                       help="Reset all file positions before starting")
    
    args = parser.parse_args()
    
    # Validate inputs
    if not os.path.exists(args.current_dir):
        logger.error(f"❌ Current directory does not exist: {args.current_dir}")
        sys.exit(1)
    
    if not os.path.exists(args.models_dir):
        logger.error(f"❌ Models directory does not exist: {args.models_dir}")
        sys.exit(1)
    
    if not os.path.exists(args.config_file):
        logger.error(f"❌ Config file does not exist: {args.config_file}")
        sys.exit(1)
    
    # Initialize detector
    detector = ImprovedLiveAnomalyDetector(args.current_dir, args.models_dir, args.config_file)
    
    # Reset positions if requested
    if args.reset_positions:
        detector.file_tracker.reset_positions()
    
    if args.single_scan:
        # Run single scan
        detector.scan_current_directory()
    else:
        # Run continuous monitoring
        detector.run_continuous_monitoring(args.scan_interval)

if __name__ == '__main__':
    main()
